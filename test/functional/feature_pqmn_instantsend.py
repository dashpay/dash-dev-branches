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
payment with one block that leaves the payment out."""

import base64
import time

from test_framework.address import key_to_p2pkh
from test_framework.key import ECKey
from test_framework.messages import COutPoint, CInv, hash256, msg_inv, msg_isdlock, msg_tx, ser_string, tx_from_hex, uint256_from_str
from test_framework.p2p import P2PInterface
from test_framework.pqmn import (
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

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum_single_member()
        if node.getblockcount() < PQMN_HEIGHT:
            self.generate(node, PQMN_HEIGHT - node.getblockcount())
        assert node.getdeploymentinfo()["deployments"]["pqmn"]["active"]
        bank, wallet = setup_wallets(self, node)
        merchant = self.nodes[1].getnewaddress()
        withdrawal = wallet.getnewaddress()

        self.log.info("A masternode with a lattice owner key; a transaction that gives it a withdrawal address waits in every mempool")
        mn = PqMasternode(self, bank, wallet, 22001)
        mn.owner_key = PqKey(node, ROLE_OWNER)
        self.bury_tx(node, mn.pq_register({"owner": mn.owner_key.seed}))
        set_address = owner_update_raw(node, bank, mn, mn.owner_key, lock_address=withdrawal, fee=100000)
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
        free_set_address = owner_update_raw(node, bank, mn, mn.owner_key, lock_address=withdrawal)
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
        late_set = owner_update_raw(node, bank, late, late.owner_key, lock_address=withdrawal)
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
        lock = node.getislocks([late_pay_txid])[0]
        late_pay_tx = tx_from_hex(late_pay)
        late_pay_tx.rehash()
        holder = lone.add_p2p_connection(LockHolder(late_pay_tx, msg_isdlock(
            1, [COutPoint(int(i["txid"], 16), i["vout"]) for i in lock["inputs"]],
            int(lock["txid"], 16), int(lock["cycleHash"], 16), bytes.fromhex(lock["signature"]))))
        holder.announce_tx()
        self.bump_mocktime(30)  # a transaction is asked of an inbound peer after a delay
        holder.wait_until(lambda: holder.tx_requests == 1)
        holder.sync_with_ping()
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
        assert_raises_rpc_error(None, "tx-txlock-conflict", coin_mn.pq_register, {"owner": PqKey(node, ROLE_OWNER).seed}, withdrawal)
        coin_owner_key = PqKey(node, ROLE_OWNER)
        self.bury_tx(node, coin_mn.pq_register({"owner": coin_owner_key.seed}))
        self.refused_by_all(owner_update_raw(node, bank, coin_mn, coin_owner_key, lock_address=withdrawal), "conflict-tx-lock")
        for n in self.nodes:
            n.prioritisetransaction(coin_pay_txid, 100000000)
        self.bump_mocktime(1)
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(coin_pay_txid, 1)["confirmations"], 1)

        self.log.info("A payment from a collateral whose address was removed is locked once the block that removed it is settled")
        freed = [PqMasternode(self, bank, wallet, 22003 + i) for i in range(2)]
        for mn in freed:
            mn.owner_key = PqKey(node, ROLE_OWNER)
            self.bury_tx(node, mn.pq_register({"owner": mn.owner_key.seed}, withdrawal))
        self.generate(node, 2)
        assert_equal(node.submitblock(block_with(node, *[owner_update_raw(node, bank, mn, mn.owner_key, clear_lock=True) for mn in freed])), None)
        self.sync_blocks()
        for mn in freed:
            assert_equal(mn.state(node)["pq"]["withdrawalAddressSet"], False)
        early_pay_txid = node.sendrawtransaction(spend_collaterals(bank, [freed[0]], {merchant: 1000}))
        self.sync_mempools()
        time.sleep(3)
        assert not any(self.locked_on(n, early_pay_txid) for n in self.nodes)
        # ... before that it is confirmed by a block, as a payment without a lock is
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 2)
        assert_equal(node.getrawtransaction(early_pay_txid, 1)["confirmations"], 2)
        self.wait_for_instantlock(node.sendrawtransaction(spend_collaterals(bank, [freed[1]], {merchant: 1000})))


if __name__ == '__main__':
    PqmnInstantSendTest().main()
