#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""An InstantSend lock on a spend of a masternode collateral holds against a withdrawal address.

A transaction that gives a collateral a withdrawal address spends nothing of a payment made
from the collateral, and from the next block makes that payment invalid. So it conflicts with
the payment's lock as a second spend of the coins would: in the mempool, when the lock arrives,
in a block, and for a block that was connected before the lock was learnt. The payer holds the
collateral's key (which consents to the address), so this is the payer double-spending a locked
payment with one block that leaves the payment out.

That is the only way a lock and an address meet. No lock is signed for a collateral that has an
address, and an address is replaced and never removed, so a collateral that has had an address
is never the input of a lock: what a node decides about a lock does not depend on which later
block it has seen. The cases that began with a removal cannot be made, and a node that is a
block behind a first address, a change of address or a reorganisation ends where the others do."""

import base64
import time

from test_framework.address import key_to_p2pkh
from test_framework.key import ECKey
from test_framework.messages import COutPoint, CInv, hash256, msg_inv, msg_isdlock, msg_tx, ser_string, tx_from_hex, uint256_from_str
from test_framework.p2p import P2PInterface
from test_framework.pqmn import (
    LOCK_UNKNOWN,
    NoClockJumpInFlight,
    PqKey,
    PqMasternode,
    ROLE_OWNER,
    block_with,
    owner_update_raw,
    setup_wallets,
    spend_collaterals,
    take_coin,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet_util import bytes_to_wif

PQMN_HEIGHT = 150
MSG_TX = 1
MSG_ISDLOCK = 31


class LockHolder(P2PInterface):
    """A peer that has a transaction and its InstantSend lock, and gives them to whoever asks"""

    def __init__(self, tx, lock):
        super().__init__()
        self.tx = tx
        self.lock = lock
        self.lock_hash = uint256_from_str(hash256(lock.serialize()))
        self.tx_requests = 0

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.hash == self.tx.sha256:
                self.tx_requests += 1
                self.send_message(msg_tx(self.tx))
            elif inv.hash == self.lock_hash:
                self.send_message(self.lock)

    def announce_tx(self):
        self.send_message(msg_inv([CInv(MSG_TX, self.tx.sha256)]))

    def announce_lock(self):
        self.send_message(msg_inv([CInv(MSG_ISDLOCK, self.lock_hash)]))


class PqmnInstantSendTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # the last node is the masternode, which is the whole quorum
        self.set_dash_test_params(4, 1, [["-llmqtestinstantsenddip0024=llmq_test_instantsend",
                                          f"-pqmnactivationheight={PQMN_HEIGHT}"]] * 4)
        self.set_dash_llmq_test_params(1, 1)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def locked_on(self, n, txid):
        return n.getislocks([txid])[0] != "None"

    def refused_by_all(self, raw_tx, reason):
        """A block with the transaction, made for each node apart: none connects it"""
        for i, n in enumerate(self.nodes):
            assert_equal(n.submitblock(block_with(self.nodes[0], raw_tx, time_offset=1 + i)), reason)

    def holder_of(self, n, raw_tx, lock):
        """A peer of `n` that has the transaction and its lock, as a node that kept them has.
        It announces the transaction and gives it when asked."""
        tx = tx_from_hex(raw_tx)
        tx.rehash()
        holder = n.add_p2p_connection(LockHolder(tx, msg_isdlock(
            1, [COutPoint(int(i["txid"], 16), i["vout"]) for i in lock["inputs"]],
            int(lock["txid"], 16), int(lock["cycleHash"], 16), bytes.fromhex(lock["signature"]))))
        holder.announce_tx()
        holder.sync_with_ping()
        self.bump_mocktime(30)  # a transaction is asked of an inbound peer after a delay, counted from the announcement
        holder.wait_until(lambda: holder.tx_requests == 1)
        holder.sync_with_ping()
        return holder

    def new_masternode(self, port, withdrawal=""):
        """A masternode with a lattice owner key"""
        mn = PqMasternode(self, self.bank, self.wallet, port)
        mn.owner_key = PqKey(self.nodes[0], ROLE_OWNER)
        self.bury_tx(self.nodes[0], mn.pq_register({"owner": mn.owner_key.seed}, withdrawal,
                                                    consent=mn.sign_consent(withdrawal) if withdrawal else ""))
        return mn

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum_single_member()
        if node.getblockcount() < PQMN_HEIGHT:
            self.generate(node, PQMN_HEIGHT - node.getblockcount())
        assert node.getdeploymentinfo()["deployments"]["pqmn"]["active"]
        self.bank, self.wallet = setup_wallets(self, node)
        bank, wallet = self.bank, self.wallet
        merchant = self.nodes[1].getnewaddress()
        withdrawal = wallet.getnewaddress()

        self.log.info("A masternode with a lattice owner key; a transaction that gives it a withdrawal address waits in every mempool")
        mn = PqMasternode(self, bank, wallet, 22001)
        mn.owner_key = PqKey(node, ROLE_OWNER)
        self.bury_tx(node, mn.pq_register({"owner": mn.owner_key.seed}))
        set_address = owner_update_raw(node, bank, mn, mn.owner_key, lock_address=withdrawal, fee=100000, consent=mn.sign_consent(withdrawal))
        set_address_txid = node.sendrawtransaction(set_address)
        self.sync_mempools()

        self.log.info("The collateral pays a merchant and the payment is locked: the lock takes the address out of every mempool")
        pay = spend_collaterals(bank, [mn], {merchant: 1000})
        pay_txid = node.sendrawtransaction(pay)
        self.wait_for_instantlock(pay_txid)
        for n in self.nodes:
            self.wait_until(lambda n=n: set_address_txid not in n.getrawmempool())
            assert pay_txid in n.getrawmempool()
            assert_raises_rpc_error(-26, "tx-txlock-conflict", n.sendrawtransaction, set_address)
        assert self.nodes[1].gettransaction(pay_txid)["instantlock"]

        self.log.info("A block with the address and without the payment conflicts with the lock on every node")
        node.prioritisetransaction(pay_txid, -100000000)
        self.bump_mocktime(10 * 60 + 1)
        free_set_address = owner_update_raw(node, bank, mn, mn.owner_key, lock_address=withdrawal, consent=mn.sign_consent(withdrawal))
        self.refused_by_all(free_set_address, "conflict-tx-lock")
        template = node.getblocktemplate()
        assert_equal([tx["hash"] for tx in template["transactions"] if tx["hash"] in (pay_txid, set_address_txid)], [])
        for n in self.nodes:
            assert self.locked_on(n, pay_txid)
            assert_equal(mn.state(n)["pq"]["withdrawalAddressSet"], False)

        self.log.info("... and a block with both is one in which the payment is still valid: the address comes to nothing")
        node.prioritisetransaction(pay_txid, 100000000)
        self.bump_mocktime(6)  # a block template is kept for five seconds
        assert_equal(node.submitblock(block_with(node, free_set_address, pay)), None)
        self.sync_blocks()
        for n in self.nodes:
            assert_equal(n.getrawtransaction(pay_txid, 1)["confirmations"], 1)
            assert self.locked_on(n, pay_txid)
            assert not mn.listed(n)
        assert_equal(self.nodes[1].getreceivedbyaddress(merchant), 1000)

        self.log.info("A node that connects the block with the address before it learns the lock gives the block up for the lock")
        late = PqMasternode(self, bank, wallet, 22002)
        late.owner_key = PqKey(node, ROLE_OWNER)
        self.bury_tx(node, late.pq_register({"owner": late.owner_key.seed}))
        late_set = owner_update_raw(node, bank, late, late.owner_key, lock_address=withdrawal, consent=late.sign_consent(withdrawal))
        late_pay = spend_collaterals(bank, [late], {merchant: 1000})
        self.sync_all()
        lone = self.nodes[2]
        self.isolate_node(2)
        assert_equal(lone.submitblock(block_with(lone, late_set)), None)
        assert_equal(late.state(lone)["pq"]["withdrawalAddressSet"], True)
        setting_block = lone.getbestblockhash()
        late_pay_txid = node.sendrawtransaction(late_pay)
        self.wait_for_instantlock(late_pay_txid, nodes=[node, self.nodes[1]])
        assert not self.locked_on(lone, late_pay_txid)
        assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", lone.sendrawtransaction, late_pay)
        self.reconnect_isolated_node(2, 0)
        # the payment and its lock were announced while the node was away: a peer that kept them brings them
        holder = self.holder_of(lone, late_pay, node.getislocks([late_pay_txid])[0])
        assert late_pay_txid not in lone.getrawmempool()
        assert_equal(lone.getbestblockhash(), setting_block)
        holder.announce_lock()
        self.wait_until(lambda: lone.getbestblockhash() != setting_block)
        self.wait_until(lambda: self.locked_on(lone, late_pay_txid), timeout=60)
        assert late_pay_txid in lone.getrawmempool()
        assert_equal(late.state(lone)["pq"]["withdrawalAddressSet"], False)
        assert_raises_rpc_error(-26, "tx-txlock-conflict", lone.sendrawtransaction, late_set)
        self.bump_mocktime(1)
        self.generate(node, 1)
        for n in self.nodes:
            assert_equal(n.getrawtransaction(late_pay_txid, 1)["confirmations"], 1)
            assert not late.listed(n)
        assert setting_block in [tip["hash"] for tip in lone.getchaintips() if tip["status"] in ("invalid", "conflicting")]

        self.log.info("Any coin of the size of a collateral: its locked payment holds against a registration on it and an address for that")
        key = ECKey()
        key.generate()
        coin_address = key_to_p2pkh(key.get_pubkey().get_bytes())
        coin_wif = bytes_to_wif(key.get_bytes())
        fee_address = wallet.getnewaddress()
        coin_txid = bank.sendmany("", {coin_address: 1000, fee_address: 5})
        self.bury_tx(node, coin_txid)
        coin_vout = next(o["n"] for o in bank.getrawtransaction(coin_txid, 1)["vout"] if o["value"] == 1000)
        fee_coin = take_coin(bank)
        raw = bank.createrawtransaction([{"txid": coin_txid, "vout": coin_vout}, {"txid": fee_coin["txid"], "vout": fee_coin["vout"]}],
                                        {merchant: 1000, bank.getrawchangeaddress(): float(fee_coin["amount"]) - 0.001})
        coin_pay = bank.signrawtransactionwithwallet(bank.signrawtransactionwithkey(raw, [coin_wif])["hex"])["hex"]
        coin_pay_txid = node.sendrawtransaction(coin_pay)
        self.wait_for_instantlock(coin_pay_txid)
        for n in self.nodes:
            n.prioritisetransaction(coin_pay_txid, -100000000)
        prepared = wallet.protx("register_prepare", coin_txid, coin_vout, ["127.0.0.1:22101"], wallet.getnewaddress(),
                                wallet.bls("generate")["public"], wallet.getnewaddress(), 0, wallet.getnewaddress(), fee_address)
        # no mempool takes a registration on a coin that a transaction it holds spends: a miner puts it in a block
        registration_tx = tx_from_hex(prepared["tx"])
        assert_equal(registration_tx.vExtraPayload[-1], 0)
        consent = base64.b64decode(wallet.signmessagewithprivkey(coin_wif, prepared["signMessage"]))
        registration_tx.vExtraPayload = registration_tx.vExtraPayload[:-1] + ser_string(consent)
        registration_raw = wallet.signrawtransactionwithwallet(registration_tx.serialize().hex())["hex"]
        assert_raises_rpc_error(-26, "protx-dup", node.sendrawtransaction, registration_raw)
        self.restart_node(2, self.extra_args[2] + ["-persistmempool=0"])
        lone.setmocktime(self.mocktime)
        assert_equal(lone.getrawmempool(), [])
        assert self.locked_on(lone, coin_pay_txid)
        registration = lone.sendrawtransaction(registration_raw)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(lone, 1, sync_fun=self.no_op)
        self.connect_nodes(2, 0)
        self.sync_blocks()
        assert_equal(node.getrawtransaction(registration, 1)["confirmations"], 1)
        assert coin_pay_txid in node.getrawmempool()
        coin_mn = PqMasternode.__new__(PqMasternode)
        coin_mn.wallet, coin_mn.pro_tx_hash, coin_mn.fee_address = wallet, registration, wallet.getnewaddress()
        coin_mn.collateral_txid, coin_mn.collateral_vout, coin_mn.collateral_wif, coin_mn.collateral_address = coin_txid, coin_vout, coin_wif, coin_address
        self.bury_tx(node, bank.sendtoaddress(coin_mn.fee_address, 1))
        assert coin_pay_txid in node.getrawmempool()
        self.log.info("... the registration alone changes nothing for the payment, and the address is refused")
        coin_consent = coin_mn.sign_consent(withdrawal)
        assert_raises_rpc_error(None, "tx-txlock-conflict", coin_mn.pq_register, {"owner": PqKey(node, ROLE_OWNER).seed}, withdrawal,
                                consent=coin_consent)
        coin_owner_key = PqKey(node, ROLE_OWNER)
        self.bury_tx(node, coin_mn.pq_register({"owner": coin_owner_key.seed}))
        self.refused_by_all(owner_update_raw(node, bank, coin_mn, coin_owner_key, lock_address=withdrawal, consent=coin_consent),
                            "conflict-tx-lock")
        for n in self.nodes:
            n.prioritisetransaction(coin_pay_txid, 100000000)
        self.bump_mocktime(1)
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(coin_pay_txid, 1)["confirmations"], 1)

        self.log.info("The quorum is a block behind the block that sets an address: its lock on a payment makes every node give that block up")
        behind = self.new_masternode(22003)
        behind_set = owner_update_raw(node, bank, behind, behind.owner_key, lock_address=withdrawal, consent=behind.sign_consent(withdrawal))
        behind_pay = spend_collaterals(bank, [behind], {merchant: 1000})
        self.sync_all()
        signer, ahead = self.nodes[3], self.nodes[:3]
        self.isolate_node(3)
        before_setting = node.getbestblockhash()
        assert_equal(node.submitblock(block_with(node, behind_set)), None)
        self.sync_blocks(ahead)
        setting_block = node.getbestblockhash()
        for n in ahead:
            assert_equal(behind.state(n)["pq"]["withdrawalAddressSet"], True)
            assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", n.sendrawtransaction, behind_pay)
        behind_pay_txid = signer.sendrawtransaction(behind_pay)
        self.wait_until(lambda: self.locked_on(signer, behind_pay_txid), timeout=60)
        holder = self.holder_of(node, behind_pay, signer.getislocks([behind_pay_txid])[0])
        assert_equal(node.getbestblockhash(), setting_block)
        holder.announce_lock()
        for n in ahead:
            self.wait_until(lambda n=n: n.getbestblockhash() == before_setting, timeout=60)
        # the node that was given the payment has it again, and passes it on after the delay of a relay
        self.wait_until(lambda: behind_pay_txid in node.getrawmempool(), timeout=60)
        self.bump_mocktime(30)
        self.sync_mempools(ahead)
        for n in ahead:
            self.wait_until(lambda n=n: self.locked_on(n, behind_pay_txid), timeout=60)
            assert behind_pay_txid in n.getrawmempool()
            assert_equal(behind.state(n)["pq"]["withdrawalAddressSet"], False)
            # the block stays out for as long as the node holds the lock, whatever asks for it again
            n.reconsiderblock(setting_block)
            assert_equal(n.getbestblockhash(), before_setting)
            assert self.locked_on(n, behind_pay_txid)
        self.log.info("... which the quorum's node refuses when it hears of it")
        assert_equal(signer.submitblock(node.getblock(setting_block, 0)), "conflict-tx-lock")
        holder.peer_disconnect()
        self.reconnect_isolated_node(3, 0)
        self.bump_mocktime(1)
        self.generate(node, 1)
        for n in self.nodes:
            assert_equal(n.getrawtransaction(behind_pay_txid, 1)["confirmations"], 1)
            assert not behind.listed(n)

        self.log.info("A reorganisation takes the block with the address away: the coin has no address, and a lock on its payment "
                      "holds against that block as against any block that sets one")
        undone = self.new_masternode(22004)
        # (made before the block: its fee coin must not be one that the block to be taken away made)
        undone_pay = spend_collaterals(bank, [undone], {merchant: 1000})
        assert_equal(node.submitblock(block_with(node, owner_update_raw(node, bank, undone, undone.owner_key, lock_address=withdrawal,
                                                                         consent=undone.sign_consent(withdrawal)))), None)
        self.sync_blocks()
        setting_block = node.getbestblockhash()
        before = node.getblockheader(setting_block)["previousblockhash"]
        for n in self.nodes:
            assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", n.sendrawtransaction, undone_pay)
            n.invalidateblock(setting_block)
            assert_equal(n.getbestblockhash(), before)
            assert_equal(undone.state(n)["pq"]["withdrawalAddressSet"], False)
        undone_pay_txid = node.sendrawtransaction(undone_pay)
        self.wait_for_instantlock(undone_pay_txid)
        for n in self.nodes:
            n.reconsiderblock(setting_block)
            assert_equal(n.getbestblockhash(), before)
            assert self.locked_on(n, undone_pay_txid)
        self.bump_mocktime(1)
        self.generate(node, 1)
        for n in self.nodes:
            assert_equal(n.getrawtransaction(undone_pay_txid, 1)["confirmations"], 1)
            assert not undone.listed(n)

        self.log.info("A collateral that has an address has one until it is spent: nothing removes it, with the block that set it "
                      "fresh, old or under a ChainLock, and no payment from it is locked")
        kept = self.new_masternode(22005, withdrawal)
        removal = owner_update_raw(node, bank, kept, kept.owner_key, lock_op=LOCK_UNKNOWN)
        paid_removal = owner_update_raw(node, bank, kept, kept.owner_key, fee=100000, lock_op=LOCK_UNKNOWN)
        elsewhere = spend_collaterals(bank, [kept], {merchant: 1000})

        def nothing_frees_it():
            self.sync_blocks()
            self.refused_by_all(removal, "bad-protx-pq-withdrawal")
            for n in self.nodes:
                assert_raises_rpc_error(-26, "bad-protx-pq-withdrawal", n.sendrawtransaction, paid_removal)
                assert_raises_rpc_error(-1, None, n.protx, "pq_clear_withdrawal_address", kept.pro_tx_hash, kept.owner_key.seed)
                assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", n.sendrawtransaction, elsewhere)
                assert_equal(kept.state(n)["pq"]["withdrawalAddress"], withdrawal)

        nothing_frees_it()

        self.log.info("... also when it is spent to its address: a transaction that is in a block is asked for a lock again, and by then "
                      "its masternode has left the list. A node a block behind would hold that lock against the block that set the address")
        spent = self.new_masternode(22006, withdrawal)
        self.generate(node, 3)  # every input is old enough for a lock: only the address stands against one
        spent_txid = node.sendrawtransaction(spend_collaterals(bank, [spent], {withdrawal: 1000}))
        # (a lock that is made may be dropped again at once, under a ChainLock: what the quorum's node does is in its log)
        with self.nodes[3].assert_debug_log([f"txid={spent_txid}: spent a masternode collateral that had a predefined withdrawal address"],
                                            unexpected_msgs=[f"TrySignInputLocks -- txid={spent_txid}"]):
            self.bury_tx(node, spent_txid)
            assert not spent.listed(node)
            assert not self.wait_until(lambda: any(self.locked_on(n, spent_txid) for n in self.nodes), timeout=4, do_assert=False)
            self.bump_mocktime(1)
            self.generate(node, 2)
            assert not self.wait_until(lambda: any(self.locked_on(n, spent_txid) for n in self.nodes), timeout=2, do_assert=False)

        self.generate(node, 8)  # a lock is kept for six blocks: the block that set the address is older than any lock a node weighs
        nothing_frees_it()
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.bump_mocktime(1)
        self.generate(node, 1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        nothing_frees_it()

        self.log.info("A change of the address and a node that is a block behind it: a spend to either address is locked by nobody")
        second = wallet.getnewaddress()
        to_first = spend_collaterals(bank, [kept], {withdrawal: 1000})
        to_second = spend_collaterals(bank, [kept], {second: 1000})
        self.sync_all()
        # the node loses its peers and stays open to one that the test brings
        self.isolate_node(2)
        lone.setnetworkactive(True)
        assert_equal(node.submitblock(block_with(node, owner_update_raw(node, bank, kept, kept.owner_key, lock_address=second,
                                                                         consent=kept.sign_consent(second)))), None)
        current = [self.nodes[0], self.nodes[1], self.nodes[3]]
        self.sync_blocks(current)
        assert_raises_rpc_error(-26, "bad-collateral-withdrawal-address", node.sendrawtransaction, to_first)
        to_second_txid = node.sendrawtransaction(to_second)
        self.log.info("... behind the change the spend to the old address is valid, and the one to the new address is refused without a score")
        to_first_txid = lone.sendrawtransaction(to_first)
        peer = lone.add_p2p_connection(P2PInterface())
        peer.send_message(msg_tx(tx_from_hex(to_second)))
        peer.sync_with_ping()
        assert_equal(lone.getrawmempool(), [to_first_txid])
        self.sync_mempools(current)
        self.bump_mocktime(30)
        time.sleep(3)
        peer.sync_with_ping()
        assert not any(self.locked_on(n, txid) for n in self.nodes for txid in (to_first_txid, to_second_txid))
        peer.peer_disconnect()
        self.log.info("... and with the change the node has what the others have")
        self.connect_nodes(2, 0)
        self.sync_blocks()
        self.wait_until(lambda: to_first_txid not in lone.getrawmempool())
        with self.nodes[3].assert_debug_log([], unexpected_msgs=[f"TrySignInputLocks -- txid={to_second_txid}"]):
            self.bump_mocktime(10 * 60 + 1)
            self.generate(node, 1)
            for n in self.nodes:
                assert_equal(n.getrawtransaction(to_second_txid, 1)["confirmations"], 1)
                assert not kept.listed(n)
                assert_equal(n.getbestblockhash(), node.getbestblockhash())
            assert_equal(node.gettxout(to_second_txid, 0)["scriptPubKey"]["address"], second)
            assert not self.wait_until(lambda: any(self.locked_on(n, to_second_txid) for n in self.nodes), timeout=4, do_assert=False)


if __name__ == '__main__':
    PqmnInstantSendTest().main()
