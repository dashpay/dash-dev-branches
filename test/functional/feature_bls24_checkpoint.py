#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a node does with a lock and a ChainLock of BLS12-381 for a block that its release gives.

A release made after the switch has a checkpoint above blocks that locks and ChainLocks of BLS12-381 once
bound, and a node that syncs through them years later is where a forger of that curve would send one. The
rule: a lock of BLS12-381 binds nothing in a block at or below the last checkpoint, whatever the tip of the
node that has it, and a ChainLock of BLS12-381 at or below it is left aside.

Nobody here can forge. The lock that stands in for a forged one is a genuine lock on a transaction whose
double spend the chain has: mined while InstantSend was turned off, in a block with a ChainLock. Nodes that
are kept apart are given that chain block by block, the lock, and the ChainLocks, with a checkpoint at the
block of the double spend (-testcheckpoint) and without one.
"""

from test_framework.messages import COIN, msg_clsig
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error, force_finish_mnsync

from feature_bls24_overlap import Bls24OverlapTest
from feature_bls24_quorums import (
    ACTIVATION_HEIGHT,
    ChainLockPeer,
    DKG_INTERVAL,
    LLMQ_TEST_BLS24,
    LLMQ_TEST_DIP0024_BLS24,
    SIG_SIZE_BLS24_509,
)

SPORK_OFF = 4070908800


class Bls24CheckpointTest(Bls24OverlapTest):
    def set_test_params(self):
        super().set_test_params()

    def set_instantsend(self, enabled):
        value = 0 if enabled else SPORK_OFF
        self.nodes[0].sporkupdate("SPORK_2_INSTANTSEND_ENABLED", value)
        self.wait_until(lambda: all(n.spork("show")["SPORK_2_INSTANTSEND_ENABLED"] == value for n in self.connected))

    def mine_double_spend(self, raw_tx):
        """A block of the network with the double spend of a locked transaction, and its ChainLock"""
        node = self.nodes[0]
        block_hash = self.mine_apart(node, [raw_tx])
        self.sync_blocks(self.connected)
        for n in self.connected:
            self.wait_for_chainlocked_block(n, block_hash, timeout=120)
        best = node.getbestchainlock()
        assert_equal(best["blockhash"], block_hash)
        # Below the switch: a ChainLock of BLS12-381
        assert_equal(len(best["signature"]), 2 * 96)
        return msg_clsig(best["height"], int(best["blockhash"], 16), bytes.fromhex(best["signature"]))

    def restart_with_checkpoint(self, n, height):
        index = self.nodes.index(n)
        self.restart_node(index, self.extra_args[0] + [f"-testcheckpoint={height}:{self.nodes[0].getblockhash(height)}"])
        force_finish_mnsync(n)

    def offer_chainlock(self, n, clsig):
        peer = n.add_p2p_connection(ChainLockPeer())
        force_finish_mnsync(n)
        peer.announce_clsig(clsig)
        peer.sync_with_ping()
        self.bump_mocktime(1)
        peer.sync_with_ping()
        n.disconnect_p2ps()

    def give_block(self, n, height):
        return n.submitblock(self.nodes[0].getblock(self.nodes[0].getblockhash(height), 0))

    def with_transaction(self, n, txid):
        if txid not in n.getrawmempool():
            n.sendrawtransaction(self.raw[txid])

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.wait_for_sporks_same()
        self.test_before_activation()
        self.activate_by_name("bls24", expected_activation_height=ACTIVATION_HEIGHT)
        self.test_key_registration()
        self.test_dkg_on_bls24()
        self.test_chainlocks_before_switch()
        self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        self.connected = list(self.nodes)
        self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24", llmq_type=LLMQ_TEST_DIP0024_BLS24)
        D = node.getdeploymentinfo()["deployments"]["bls24"]["bls24_switch"]["next_decision_height"]
        S = D + DKG_INTERVAL
        # The block with the first double spend, which is the checkpoint, and the one after it with the second
        C = node.getblockcount() + 1
        assert_greater_than(D, C + 1)

        self.log.info(f"Below block {C}: three nodes are set apart, and three transactions get their locks of BLS12-381")
        without_rule, below, at_checkpoint = (self.node_apart() for _ in range(3))
        given, above, late = (self.pay_from_deep(node.getnewaddress()) for _ in range(3))
        self.wait_for_instantlock(given, above, late, nodes=self.connected, timeout=120)
        lock1 = {txid: node.getislocks([txid])[0] for txid in (given, above, late)}
        for txid in lock1:
            assert_equal(lock1[txid]["hex"][:2], "01")
            node.prioritisetransaction(txid, -COIN)
        self.raw = {txid: node.getrawtransaction(txid) for txid in lock1}
        spend_given, spend_above = self.double_spend(given), self.double_spend(above)

        self.log.info(f"InstantSend is off for two blocks: {C} has the double spend of one locked transaction, {C + 1} of another, each with a ChainLock")
        self.set_instantsend(False)
        clsig_at = self.mine_double_spend(spend_given)
        assert_equal(node.getblockcount(), C)
        clsig_above = self.mine_double_spend(spend_above)
        self.set_instantsend(True)
        self.mine_to(S - 1)
        assert_equal(node.getdeploymentinfo()["deployments"]["bls24"]["signing_height"], S)

        self.log.info("Without a checkpoint: the node that syncs is given the transaction and its lock, and refuses the chain's block")
        self.with_transaction(without_rule, given)
        self.offer_locks(without_rule, [lock1[given]])
        self.wait_for_lock(without_rule, lock1[given], final=True)
        assert_equal(self.give_block(without_rule, C), "conflict-tx-lock")
        assert_equal(without_rule.getblockcount(), C - 1)

        self.log.info(f"With the checkpoint at {C}, a node below it: the lock binds nothing in block {C}, and binds block {C + 1} as it always did")
        self.restart_with_checkpoint(below, C)
        for txid in (given, above):
            self.with_transaction(below, txid)
        self.offer_locks(below, [lock1[given], lock1[above]])
        for txid in (given, above):
            self.wait_for_lock(below, lock1[txid], final=True)
        assert_equal(self.give_block(below, C), None)
        assert_equal(below.getblockcount(), C)
        assert_equal(self.give_block(below, C + 1), "conflict-tx-lock")
        assert_equal(below.getblockcount(), C)

        self.log.info(f"With the checkpoint at {C}, a node whose tip is the checkpoint: the lock does not take the block back")
        self.restart_with_checkpoint(at_checkpoint, C)
        self.give_main(at_checkpoint, C)
        with at_checkpoint.assert_debug_log([f"txid={given}"], unexpected_msgs=["invalidating block"]):
            self.offer_locks(at_checkpoint, [lock1[given]])
            self.let_work(4)
        assert_equal(at_checkpoint.getblockcount(), C)
        # The transaction of the lock spends what the block spent: there is nothing to give the node with it
        assert_raises_rpc_error(-25, "bad-txns-inputs-missingorspent", at_checkpoint.sendrawtransaction, self.raw[given])
        assert_equal(self.give_block(at_checkpoint, C + 1), None)
        assert_equal(at_checkpoint.getblockcount(), C + 1)

        self.log.info(f"A ChainLock of BLS12-381 at the checkpoint is left aside; one above it is taken, and ends the lock that kept block {C + 1} out")
        with below.assert_debug_log(["CLSIG of BLS12-381 at or below the last checkpoint"]):
            self.offer_chainlock(below, clsig_at)
        assert_equal(self.chainlock_height(below), -1)
        self.offer_chainlock(below, clsig_above)
        self.wait_until(lambda: self.chainlock_height(below) == C + 1)
        self.wait_until(lambda: below.getblockcount() == C + 1)
        self.log.info("Without a checkpoint the ChainLock of that block is taken, and the block with it")
        self.offer_chainlock(without_rule, clsig_at)
        self.wait_until(lambda: self.chainlock_height(without_rule) == C)
        self.wait_until(lambda: without_rule.getblockcount() == C)

        self.log.info(f"A release whose checkpoint is the block below the switch {S}: once its chain has decided, a node takes no lock of BLS12-381")
        self.restart_with_checkpoint(below, S - 1)
        for n in (below, without_rule):
            self.give_main(n, D)
            assert self.decided(n)
            self.with_transaction(n, late)
            self.offer_locks(n, [lock1[late]])
        self.wait_for_lock(without_rule, lock1[late], final=False)
        self.let_work(4)
        assert_equal(self.lock_version(below, late), None)
        # It syncs on to the checkpoint and past it
        self.mine_to(S + 1)
        self.give_main(below, S + 1)
        assert_equal(len(node.getbestchainlock()["signature"]), 2 * SIG_SIZE_BLS24_509)


if __name__ == '__main__':
    Bls24CheckpointTest().main()
