#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a node does with an InstantSend lock on a payment from a collateral does not depend on its tip.

Two members of a three-member quorum lock a payment from a collateral at a block where the
collateral has no withdrawal address. Meanwhile the chain goes on elsewhere, one event a block:
a new registration on the collateral, its first address, another address, a revocation (which
bans the masternode), the collateral spent to its address or moved into a new registration,
and a block after that. One node stands at each of those blocks, the third member of the quorum
at the block that spent the collateral, and each is given the lock where it stands. Every one
of them must give up the same block, the one that first gave the collateral an address,
whatever came after it: also the nodes for which the collateral is spent and its masternode,
with the address, gone from the list. Then they meet, the payment is mined, and its block gets
its ChainLock on one chain."""

import copy

from test_framework.messages import COutPoint, msg_clsig, msg_isdlock, tx_from_hex
from test_framework.pqmn import (
    LockHolder,
    NoClockJumpInFlight,
    PqKey,
    PqMasternode,
    ROLE_OPERATOR,
    ROLE_OWNER,
    ROLE_VOTING,
    fund_fee_addresses,
    owner_update_raw,
    register_external,
    setup_wallets,
    spend_collaterals,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

PQMN_HEIGHT = 150
EVENTS = ("registered anew", "first address", "second address", "revoked", "spent", "one block more")
SETTING = EVENTS.index("first address")


class PqmnInstantSendTipsTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # node 0 mines; nodes 1 to 4 and the first masternode (node 5) stand at a block each;
        # the other two masternodes (nodes 6 and 7) are the two members that sign
        self.set_dash_test_params(8, 3, [["-llmqtestinstantsenddip0024=llmq_test_instantsend",
                                          f"-pqmnactivationheight={PQMN_HEIGHT}"]] * 8)
        self.set_dash_llmq_test_params(3, 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def locked_on(self, n, txid):
        return n.getislocks([txid])[0] != "None"

    def holder_of(self, n, raw_tx, lock):
        """A peer of `n` that has the transaction and its lock, as a node that kept them has"""
        tx = tx_from_hex(raw_tx)
        tx.rehash()
        return n.add_p2p_connection(LockHolder(tx, msg_isdlock(
            1, [COutPoint(int(i["txid"], 16), i["vout"]) for i in lock["inputs"]],
            int(lock["txid"], 16), int(lock["cycleHash"], 16), bytes.fromhex(lock["signature"]))))

    def give_tx(self, holder):
        holder.announce_tx()
        holder.sync_with_ping()
        self.bump_mocktime(30)  # a transaction is asked of an inbound peer after a delay, counted from the announcement
        holder.wait_until(lambda: holder.tx_requests >= 1)
        holder.sync_with_ping()

    def registered_anew(self, mn, port):
        """The masternode of a new registration on the collateral of `mn`, with a lattice owner
        key; its transaction waits in the miner's mempool"""
        node, wallet = self.nodes[0], self.wallet
        anew = copy.copy(mn)
        anew.owner_address, anew.voting_address = wallet.getnewaddress(), wallet.getnewaddress()
        anew.bls = wallet.bls("generate")
        anew.service = f"127.0.0.1:{port}"
        anew.fee_address = self.fees.pop()
        anew.owner_key = PqKey(node, ROLE_OWNER)
        anew.pro_tx_hash = register_external(wallet, mn.collateral_txid, mn.collateral_vout, mn.collateral_wif, anew.service,
                                             anew.owner_address, anew.bls["public"], anew.voting_address, anew.payout_address,
                                             anew.fee_address, {"owner": anew.owner_key.seed})
        return anew

    def moved(self, mn, destination):
        """The collateral of `mn` moved into a new registration at its withdrawal address"""
        node, wallet = self.nodes[0], self.wallet
        keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        partial = wallet.protx("pq_move", mn.pro_tx_hash, mn.owner_key.seed, destination, [mn.service], mn.owner_address,
                               mn.bls["public"], mn.voting_address, 0, mn.payout_address,
                               {role: key.seed for role, key in keys.items()}, self.fees.pop(), False)
        signed = self.bank.signrawtransactionwithkey(partial, [mn.collateral_wif])
        assert signed["complete"]
        return signed["hex"]

    def walk(self, last_event, port):
        node, bank, wallet = self.nodes[0], self.bank, self.wallet
        standing, signers = self.nodes[:6], self.nodes[6:]
        self.log.info(f"A collateral whose masternode is registered anew, given an address and another, revoked and {last_event}")
        first = PqMasternode(self, bank, wallet, port)
        merchant = self.nodes[1].getnewaddress()
        address, second_address = wallet.getnewaddress(), wallet.getnewaddress()
        pay = spend_collaterals(bank, [first], {merchant: 1000})
        self.bump_mocktime(1)
        start = self.generate(node, 1)[0]
        self.wait_for_chainlocked_block_all_nodes(start)

        self.log.info("Two members of the quorum stay at this block; every other node gets the blocks that follow, as far as it is to stand")
        for i in range(len(standing)):
            self.isolate_node(i)
        blocks, hashes = [], []

        def next_block(*txids):
            """A block of the miner with these transactions of its mempool, which it takes once
            they are ten minutes old"""
            self.bump_mocktime(10 * 60 + 1)
            hashes.append(self.generate(node, 1, sync_fun=self.no_op)[0])
            blocks.append(node.getblock(hashes[-1], 0))
            # (next to the coinbase and the commitments of the quorums' mining window)
            assert_equal({tx["txid"] for tx in node.getblock(hashes[-1], 2)["tx"] if tx["type"] not in (5, 6)}, set(txids))

        def owner_sets(to):
            return node.sendrawtransaction(owner_update_raw(node, bank, mn, mn.owner_key, lock_address=to, fee=50000,
                                                            consent=mn.sign_consent(to)))

        mn = self.registered_anew(first, port + 1)
        next_block(mn.pro_tx_hash)
        next_block(owner_sets(address))
        next_block(owner_sets(second_address))
        next_block(wallet.protx("revoke", mn.pro_tx_hash, mn.bls["secret"], 1, mn.fee_address))
        assert mn.state(node)["PoSeBanHeight"] > 0
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], second_address)
        if last_event == "spent to its address":
            spend = spend_collaterals(bank, [mn], {second_address: 1000})
        else:
            spend = self.moved(mn, second_address)
        next_block(node.sendrawtransaction(spend))
        assert not mn.listed(node)
        next_block()
        assert_equal(len(blocks), len(EVENTS))
        # nodes 1 to 4 stand at the first four of the blocks, the quorum's third member at the
        # block that spent the collateral, the miner at the last
        heights = {1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 0: 6}
        for i, height in heights.items():
            for block in blocks[:height]:
                if i != 0:
                    assert_equal(self.nodes[i].submitblock(block), None)
            assert_equal(self.nodes[i].getbestblockhash(), hashes[height - 1])
        before_address, setting_block = hashes[SETTING - 1], hashes[SETTING]

        self.log.info("The two members lock a payment from the collateral, which has no address where they are")
        pay_txid = signers[0].sendrawtransaction(pay)
        self.wait_for_instantlock(pay_txid, nodes=signers)
        lock = signers[0].getislocks([pay_txid])[0]
        for n in signers:
            assert_equal(n.getbestblockhash(), start)
            n.setnetworkactive(False)

        self.log.info("Each of the others is given the lock where it stands, and ends at the block before the first address")
        holders = []
        for i, height in heights.items():
            n = self.nodes[i]
            n.setnetworkactive(True)
            holder = self.holder_of(n, pay, lock)
            holders.append(holder)
            # A node for which the collateral is spent keeps a payment from it that it is given
            # as an orphan, and asks nobody for it again while it does (as for any spent coin).
            # The quorum's member hears of the lock first; the miner of the payment first, and
            # comes to the others' chain with the ChainLock below.
            lock_first, has_payment = EVENTS[height - 1] == "spent", i != 0
            if not lock_first:
                self.give_tx(holder)
            assert_equal(n.getbestblockhash(), hashes[height - 1])
            with n.assert_debug_log([f"gave collateral {first.collateral_txid}-{first.collateral_vout} a withdrawal address",
                                     f"invalidating block {setting_block}"] if height > SETTING else [],
                                    unexpected_msgs=[f"invalidating block {h}" for h in hashes if h != setting_block]):
                holder.announce_lock()
                self.wait_until(lambda n=n: n.getbestblockhash() == before_address, timeout=60)
                if lock_first:
                    self.give_tx(holder)
                if has_payment:
                    self.wait_until(lambda n=n: self.locked_on(n, pay_txid), timeout=60)
            assert_equal(mn.state(n)["pq"]["withdrawalAddressSet"], False)
            if has_payment:
                self.wait_until(lambda n=n: pay_txid in n.getrawmempool(), timeout=60)
                # the block stays out for as long as the node holds the lock, whatever asks for it again
                if height > SETTING:
                    n.reconsiderblock(setting_block)
                else:
                    assert_equal(n.submitblock(blocks[SETTING]), "conflict-tx-lock")
                assert_equal(n.getbestblockhash(), before_address)

        self.log.info("They meet: one chain, on which the payment is mined and its block gets its ChainLock")
        for holder in holders:
            holder.peer_disconnect()
        with_payment = self.nodes[1:]
        for i in range(2, 6):
            self.connect_nodes(i, 1)
        for i in (6, 7):
            self.reconnect_isolated_node(i, 1)
        self.sync_blocks(with_payment)
        for n in signers:
            assert_equal(n.submitblock(blocks[SETTING]), "conflict-tx-lock")
        self.bump_mocktime(30)
        self.sync_mempools(with_payment)
        self.bump_mocktime(1)
        tip = self.generate(self.nodes[1], 1, sync_fun=lambda: self.sync_blocks(with_payment))[0]
        # the members sign for a block once what is in the chain without a lock is ten minutes old to them
        self.bump_mocktime(10 * 60 + 1)
        for n in with_payment:
            self.wait_for_chainlocked_block(n, tip, timeout=60)
        # The miner, which is back on the blocks it made or will be with the next block it
        # hears of, is given the block and its ChainLock. (By a peer made here: a node that
        # holds the lock disconnects a peer that offers it the headers of the other chain, as
        # it does for any chain it holds a lock against, before or after it has passed the
        # ChainLock on.)
        node.submitblock(self.nodes[1].getblock(tip, 0))
        chainlock = self.nodes[1].getbestchainlock()
        assert_equal(chainlock["blockhash"], tip)
        self.holder_of(node, pay, lock).give_chainlock(
            msg_clsig(chainlock["height"], int(tip, 16), bytes.fromhex(chainlock["signature"])))
        self.wait_for_chainlocked_block(node, tip, timeout=60)
        node.disconnect_p2ps()
        self.connect_nodes(0, 1)
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
            assert_equal(n.getrawtransaction(pay_txid, 1)["confirmations"], 1)
            assert not mn.listed(n) and not first.listed(n)
        self.sync_mempools()

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        if len(node.quorum("list")["llmq_test_instantsend"]) == 0:
            self.mine_quorum(llmq_type_name="llmq_test_instantsend", llmq_type=104)
        # the quorums stay as they are: the masternodes registered below run no node
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        if node.getblockcount() < PQMN_HEIGHT:
            self.generate(node, PQMN_HEIGHT - node.getblockcount())
        assert node.getdeploymentinfo()["deployments"]["pqmn"]["active"]
        self.bank, self.wallet = setup_wallets(self, node)
        self.fees = fund_fee_addresses(self, self.bank, self.wallet, 4)

        self.walk("spent to its address", 22201)
        self.walk("moved into a new registration", 22211)


if __name__ == '__main__':
    PqmnInstantSendTipsTest().main()
