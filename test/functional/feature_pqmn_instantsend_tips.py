#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a node does with an InstantSend lock on a payment from a collateral does not depend on its tip.

Two members of a three-member quorum lock a payment from a collateral at a block where the
collateral has no withdrawal address. Meanwhile the chain goes on elsewhere, one event a block:
a new registration on the collateral, its first address, another address, a revocation (which
bans the masternode), the collateral spent to its address or moved into a new registration,
and then more blocks than locks are kept for where there are no ChainLocks. One node stands at
each of the events, the third member of the quorum at the block that spent the collateral, one
node a block after it and the miner at the last block, and each is given the payment and then
the lock where it stands; the node a block after the spend is started again first and is given
the lock alone. Every one of them must give up the same block, the one that first gave the
collateral an address, whatever came after it and however long ago, and hold the lock on the
payment against it: also the nodes for which the collateral is spent and its masternode, with
the address, gone from the list, which were offered the payment when it could only be an
orphan to them. Then they meet, the payment is mined, and its block gets its ChainLock on one
chain."""

import copy

from test_framework.messages import COutPoint, msg_isdlock, tx_from_hex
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
from test_framework.util import assert_equal, force_finish_mnsync

PQMN_HEIGHT = 150
EVENTS = ("registered anew", "first address", "second address", "revoked", "spent")
SETTING = EVENTS.index("first address")
KEPT = 6  # nInstantSendKeepLock of regtest
DEEP = KEPT + 2  # blocks after the one that spent the collateral


class PqmnInstantSendTipsTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # node 0 mines; nodes 1 to 5 and the first masternode (node 6) stand at a block each;
        # the other two masternodes (nodes 7 and 8) are the two members that sign. Node 1 finds
        # a mined transaction by its index, the others do not.
        args = [["-llmqtestinstantsenddip0024=llmq_test_instantsend", f"-pqmnactivationheight={PQMN_HEIGHT}"] for _ in range(9)]
        args[1].append("-txindex=1")
        self.set_dash_test_params(9, 3, args)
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

    def next_block(self, blocks, hashes, *txids):
        """A block of the miner, which no other node gets, with these transactions of its
        mempool, which it takes once they are ten minutes old"""
        node = self.nodes[0]
        self.bump_mocktime(10 * 60 + 1)
        hashes.append(self.generate(node, 1, sync_fun=self.no_op)[0])
        blocks.append(node.getblock(hashes[-1], 0))
        # (next to the coinbase and the commitments of the quorums' mining window)
        assert_equal({tx["txid"] for tx in node.getblock(hashes[-1], 2)["tx"] if tx["type"] not in (5, 6)}, set(txids))

    def owner_sets(self, mn, to):
        node = self.nodes[0]
        return node.sendrawtransaction(owner_update_raw(node, self.bank, mn, mn.owner_key, lock_address=to, fee=50000,
                                                        consent=mn.sign_consent(to)))

    def walk(self, last_event, port):
        node, bank, wallet = self.nodes[0], self.bank, self.wallet
        standing, members = self.nodes[:7], self.nodes[6:]
        signers = members[1:]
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
            self.next_block(blocks, hashes, *txids)

        def owner_sets(to):
            return self.owner_sets(mn, to)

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
        for _ in range(DEEP):
            next_block()
        # Nodes 1 to 4 stand at the first four of the blocks, the quorum's third member at the
        # block that spent the collateral, node 5 one block after it, the miner at the last:
        # further past the spend, and past the first address, than locks are kept for where
        # there are no ChainLocks (there is none above the block the two members stay at).
        heights = {1: 1, 2: 2, 3: 3, 4: 4, 6: 5, 5: 6, 0: len(blocks)}
        assert len(blocks) - (EVENTS.index("spent") + 1) > KEPT
        for i, height in heights.items():
            for block in blocks[:height]:
                if i != 0:
                    assert_equal(self.nodes[i].submitblock(block), None)
            assert_equal(self.nodes[i].getbestblockhash(), hashes[height - 1])
        before_address, setting_block = hashes[SETTING - 1], hashes[SETTING]
        # Node 5 starts again where it stands: it remembers no transaction it saw mined, has
        # no orphan and no peer that announced the payment
        restarted = 5
        self.restart_node(restarted)
        force_finish_mnsync(self.nodes[restarted])
        assert_equal(self.nodes[restarted].getbestblockhash(), hashes[heights[restarted] - 1])

        self.log.info("The two members lock a payment from the collateral, which has no address where they are")
        pay_txid = signers[0].sendrawtransaction(pay)
        self.wait_for_instantlock(pay_txid, nodes=signers)
        lock = signers[0].getislocks([pay_txid])[0]
        for n in signers:
            assert_equal(n.getbestblockhash(), start)
            n.setnetworkactive(False)

        self.log.info("Each of the others is given the payment and then the lock where it stands, and ends at the block before the first address")
        holders = []
        for i, height in heights.items():
            n = self.nodes[i]
            n.setnetworkactive(True)
            holder = self.holder_of(n, pay, lock)
            holders.append(holder)
            # Where the collateral is spent the payment is kept as an orphan, elsewhere above the
            # setting block it is refused for the address. Once the lock has made the node give
            # those blocks up it tries the orphan again, and asks its peer again for the other.
            # The node that started again is given the lock alone, and asks whoever gave it
            # the lock for the payment.
            keeps_orphan = height > EVENTS.index("spent") and i != restarted
            if i != restarted:
                with n.assert_debug_log([f"stored orphan tx {pay_txid}"] if keeps_orphan else []):
                    self.give_tx(holder)
            assert_equal(n.getbestblockhash(), hashes[height - 1])
            with n.assert_debug_log([f"gave collateral {first.collateral_txid}-{first.collateral_vout} a withdrawal address",
                                     f"invalidating block {setting_block}"] if height > SETTING else [],
                                    unexpected_msgs=[f"invalidating block {h}" for h in hashes if h != setting_block]):
                holder.announce_lock()
                self.wait_until(lambda n=n: n.getbestblockhash() == before_address, timeout=60)
                self.wait_until(lambda n=n: self.locked_on(n, pay_txid), timeout=60)
            assert pay_txid in n.getrawmempool()
            assert_equal(holder.tx_requests, 1 if keeps_orphan or i == restarted or height <= SETTING else 2)
            if keeps_orphan:
                # the blocks it gave up are not candidates again: the payment was in its mempool before they could be
                assert_equal([t["status"] for t in n.getchaintips() if t["hash"] == hashes[height - 1]], ["invalid"])
            assert_equal(mn.state(n)["pq"]["withdrawalAddressSet"], False)
            # the block stays out for as long as the node holds the lock, whatever asks for it again
            if height > SETTING:
                n.reconsiderblock(setting_block)
            else:
                assert_equal(n.submitblock(blocks[SETTING]), "conflict-tx-lock")
            assert_equal(n.getbestblockhash(), before_address)

        self.meet(holders, members, signers, blocks[SETTING], pay_txid, [mn, first])

    def mined_payment(self, port):
        """The payment pays the address that the chain elsewhere gives the collateral, so it is
        valid there and mined above the block that gave it: a node that has that block learns
        of the lock only afterwards, and gives the setting block up as every other node does."""
        node, bank, wallet = self.nodes[0], self.bank, self.wallet
        members = self.nodes[6:]
        signers = members[1:]
        self.log.info("A payment from a collateral to the address it is given elsewhere, mined there above the block that gives it")
        first = PqMasternode(self, bank, wallet, port)
        address = wallet.getnewaddress()
        pay = spend_collaterals(bank, [first], {address: 1000})
        self.bump_mocktime(1)
        start = self.generate(node, 1)[0]
        self.wait_for_chainlocked_block_all_nodes(start)
        for i in range(7):
            self.isolate_node(i)
        blocks, hashes = [], []
        mn = self.registered_anew(first, port + 1)
        self.next_block(blocks, hashes, mn.pro_tx_hash)
        self.next_block(blocks, hashes, self.owner_sets(mn, address))
        setting = 1
        pay_txid = node.sendrawtransaction(pay)
        self.next_block(blocks, hashes, pay_txid)
        self.next_block(blocks, hashes)
        assert not mn.listed(node)
        # node 2 stands at the setting block, node 1 (which has a transaction index) and the
        # miner past the payment's block
        heights = {2: setting + 1, 1: len(blocks), 0: len(blocks)}
        for i, height in heights.items():
            for block in blocks[:height]:
                if i != 0:
                    assert_equal(self.nodes[i].submitblock(block), None)
            assert_equal(self.nodes[i].getbestblockhash(), hashes[height - 1])

        self.log.info("The two members lock the payment, where the collateral has no address")
        assert_equal(signers[0].sendrawtransaction(pay), pay_txid)
        self.wait_for_instantlock(pay_txid, nodes=signers)
        lock = signers[0].getislocks([pay_txid])[0]
        for n in signers:
            assert_equal(n.getbestblockhash(), start)
            n.setnetworkactive(False)

        # node 1 finds the payment in its block by its index: that is the way it takes
        self.wait_until(lambda: self.nodes[1].getrawtransaction(pay_txid, True).get("blockhash") == hashes[setting + 1])

        self.log.info("The node at the setting block is given the payment and the lock, the others the lock alone")
        holders = []
        for i, height in heights.items():
            n = self.nodes[i]
            n.setnetworkactive(True)
            holder = self.holder_of(n, pay, lock)
            holders.append(holder)
            if height <= setting + 1:
                self.give_tx(holder)
            with n.assert_debug_log([f"gave collateral {first.collateral_txid}-{first.collateral_vout} a withdrawal address",
                                     f"invalidating block {hashes[setting]}"],
                                    unexpected_msgs=[f"invalidating block {h}" for h in hashes if h != hashes[setting]]):
                holder.announce_lock()
                self.wait_until(lambda n=n: n.getbestblockhash() == hashes[setting - 1], timeout=60)
                self.wait_until(lambda n=n: self.locked_on(n, pay_txid), timeout=60)
            assert pay_txid in n.getrawmempool()

        self.meet(holders, members, signers, blocks[setting], pay_txid, [mn, first])

    def meet(self, holders, members, signers, setting_raw, pay_txid, masternodes):
        node = self.nodes[0]
        self.log.info("They meet: one chain, on which the payment is mined and its block gets its ChainLock")
        for holder in holders:
            holder.peer_disconnect()
        for i in range(1, 9):
            self.reconnect_isolated_node(i, 0)
        self.sync_blocks()
        for n in signers:
            assert_equal(n.submitblock(setting_raw), "conflict-tx-lock")
        self.bump_mocktime(30)
        self.sync_mempools()
        # the three members talk to each other again before they are asked to sign: what a
        # member signs for a block is announced once to the members it is connected to
        def members_connected():
            self.bump_mocktime(1)  # a masternode tries a member again that it could not reach, after a while of its clock
            return all(sum(1 for peer in n.getpeerinfo() if peer.get("verified_proregtx_hash")) >= 2 for n in members)

        self.wait_until(members_connected, timeout=60, sleep=0.5)
        self.bump_mocktime(1)
        tip = self.generate(node, 1)[0]
        # the members sign for a block once what is in the chain without a lock is ten minutes old to them
        self.bump_mocktime(10 * 60 + 1)
        # (asked of the members, which make it: a node that is sent a ChainLock it did not ask
        # for drops it, which a slow node now and then does to one that two peers offer)
        for n in members:
            self.wait_for_chainlocked_block(n, tip, timeout=60)
        self.sync_blocks()
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
            assert_equal(n.getrawtransaction(pay_txid, 1)["confirmations"], 1)
            assert not any(mn.listed(n) for mn in masternodes)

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
        self.fees = fund_fee_addresses(self, self.bank, self.wallet, 5)

        self.walk("spent to its address", 22201)
        self.walk("moved into a new registration", 22211)
        self.mined_payment(22221)


if __name__ == '__main__':
    PqmnInstantSendTipsTest().main()
