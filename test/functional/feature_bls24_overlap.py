#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Between the block that decides the switch to BLS24-509 and the switch, a node is no worse at getting an
InstantSend lock than a node without the curve is.

Every node here that is kept apart has the blocks and the locks it is given, by a peer of the test's own or by
hand, so that what it ends up with shows what the node did with them:

- a peer that proved no masternode key relays genuine locks of BLS24-509 and then worthless ones: the genuine
  ones are taken, those that were verified before the worthless ones and those that were dropped with them, which
  are asked for again from another peer; a signature that is no point of the curve ends the connection;
- a worthless lock of BLS24-509 that reaches a node first, while its chain has not decided, does not keep the
  genuine one out;
- a node that lost the locks it held (a restart, a kill, a reindex) asks its peers for the lock of BLS24-509 of
  what waits in its mempool, by the transaction, and a peer answers from its database;
- a lock of BLS12-381 is taken until a ChainLock at or above the block below the switch is known, whatever
  headers the node was given;
- the lock of BLS12-381 is kept beside the lock of BLS24-509 that took its place, and binds a chain that
  does not decide the switch: a branch mined by a node that never had the commitments of the cycle's quorums;
- the wallet's notification comes again with the lock of BLS24-509;
- a node builds a block template at every tip around the deciding block and around the switch, and refuses
  the double spend of what a lock binds.
"""

from decimal import Decimal
from io import BytesIO
import os
import time

from test_framework.authproxy import JSONRPCException
from test_framework.messages import (
    CInv,
    COIN,
    COutPoint,
    hash256,
    msg_clsigbls24,
    msg_getdata,
    msg_inv,
    msg_isdlock,
    msg_notfound,
    uint256_from_str,
)
from test_framework.p2p import P2PInterface
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    force_finish_mnsync,
    get_datadir_path,
    initialize_datadir,
)

from feature_bls24_quorums import (
    ACTIVATION_HEIGHT,
    Bls24QuorumsTest,
    ChainLockPeer,
    DKG_INTERVAL,
    LLMQ_TEST_BLS24,
    LLMQ_TEST_DIP0024_BLS24,
    SIG_SIZE_BLS24_509,
)

MSG_ISDLOCK = 31
# Transactions whose two locks wait for them at a node. A node that took one of the two, whichever its hash map
# gave it first, would pass with half of them: with eight, once in 256 runs
LOCKS_FIRST = 8


def lock_message(lock, signature=None):
    message = msg_isdlock()
    message.deserialize(BytesIO(bytes.fromhex(lock["hex"])))
    if signature is not None:
        message.sig = signature
    return message


def lock_hash(lock):
    return uint256_from_str(hash256(bytes.fromhex(lock["hex"])))


class LockPeer(P2PInterface):
    """Records which locks it is asked for, by their hash or by their transaction, sends those it was given and
    says that it has none of the others, as a node does, and records the locks it is sent"""
    def __init__(self, answers=True):
        super().__init__()
        self.answers = answers
        self.asked = []
        self.locks = {}
        self.received = {}
        self.received_all = []

    def give(self, lock):
        self.locks[lock_hash(lock)] = lock_message(lock)
        self.locks[int(lock["txid"], 16)] = lock_message(lock)

    def on_getdata(self, message):
        asked = [inv for inv in message.inv if inv.type == MSG_ISDLOCK]
        self.asked.extend(inv.hash for inv in asked)
        if not self.answers:
            return
        for inv in asked:
            if inv.hash in self.locks:
                self.send_message(self.locks[inv.hash])
        missing = [inv for inv in asked if inv.hash not in self.locks]
        if missing:
            self.send_message(msg_notfound(missing))

    def on_isdlock(self, message):
        self.received[message.txid] = message
        self.received_all.append(message)


class Bls24OverlapTest(Bls24QuorumsTest):
    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--skip", dest="skip", default="",
                            help="Parts to leave out, separated by commas: score, relayed, share, masternode, first, restart, served, notify, kill, "
                                 "reindex, branch, header, chainlock, window. For running a later part on a node that fails an earlier one")

    def set_test_params(self):
        super().set_test_params()

    def runs(self, part):
        return part not in self.options.skip.split(",")

    def node_apart(self, apart=True, extra_args=None):
        if extra_args is None:
            return super().node_apart(apart)
        index = len(self.nodes)
        datadir = initialize_datadir(self.options.tmpdir, index, self.chain, self.disable_autoconnect)
        self.append_dip3_config(datadir)
        self.add_dynamically_node(self.extra_args[0] + extra_args)
        self.start_node(index)
        added = self.nodes[index]
        self.connect_nodes(index, 0)
        self.sync_blocks([self.nodes[0], added])
        force_finish_mnsync(added)
        if apart:
            self.disconnect_nodes(index, 0)
        return added

    def pay_from_deep(self, address):
        """A payment of the controller's wallet that spends one output from far below the blocks this test
        forks at, so that it is valid on every branch here"""
        node = self.nodes[0]
        utxo = next(u for u in node.listunspent(60) if u["amount"] > 2)
        node.lockunspent(False, [{"txid": utxo["txid"], "vout": utxo["vout"]}])
        raw = node.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}],
                                        {address: 1, node.getrawchangeaddress(): str(utxo["amount"] - 1 - Decimal("0.001"))})
        return node.sendrawtransaction(node.signrawtransactionwithwallet(raw)["hex"])

    @staticmethod
    def chainlock_height(n):
        try:
            return n.getbestchainlock()["height"]
        except JSONRPCException:
            return -1

    def set_chainlocks(self, enabled):
        value = 0 if enabled else 4070908800
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", value)
        self.wait_until(lambda: all(n.spork("show")["SPORK_19_CHAINLOCKS_ENABLED"] == value for n in self.connected))

    def mine_to(self, height):
        node = self.nodes[0]
        while node.getblockcount() < height:
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=lambda: self.sync_blocks(self.connected))

    def give_main(self, apart, height, fork_height=None):
        """As give_blocks, also for a node that is on another branch from fork_height"""
        node = self.nodes[0]
        for h in range(fork_height or apart.getblockcount() + 1, height + 1):
            apart.submitblock(node.getblock(node.getblockhash(h), 0))
        assert_equal(apart.getbestblockhash(), node.getblockhash(height))
        force_finish_mnsync(apart)

    def lock_version(self, n, txid):
        known = n.getislocks([txid])
        return None if known == ["None"] else int(known[0]["hex"][:2], 16)

    def decided(self, n):
        return "signing_height" in n.getdeploymentinfo()["deployments"]["bls24"]

    def let_work(self, seconds=12):
        """Time for the thread that verifies locks"""
        for _ in range(seconds):
            self.bump_mocktime(1)
            time.sleep(0.25)

    def template_and_refusals(self, n, height, binding):
        """At this tip the node builds a block template that passes its own check, and refuses a block with the
        double spend of each transaction that a lock it has binds in the next block"""
        assert_equal(n.getblockcount(), height)
        template = n.getblocktemplate()
        assert_equal(template["height"], height + 1)
        for txid in binding:
            self.refuses_block_with(n, self.spends[txid])

    def run_test(self):
        node = self.nodes[0]
        self.window_over = False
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

        self.log.info("A miner leaves before the DKG of the cycle's quorums on BLS24-509: it never has their commitments")
        # A block carries the last ChainLock in its coinbase, and a node that has one above a fork does not leave
        # its chain. For the branch that this miner will mine to be one that nodes can move to, there are no
        # ChainLocks from here until that branch has been looked at.
        self.connected = list(self.nodes)
        for n in self.connected:
            self.wait_for_chainlocked_block(n, node.getbestblockhash())
        self.set_chainlocks(False)
        lone_miner = self.node_apart()
        self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24", llmq_type=LLMQ_TEST_DIP0024_BLS24)
        commitment_height = min(node.getblock(node.quorum("info", LLMQ_TEST_DIP0024_BLS24, quorum_hash)["minedBlock"])["height"]
                                for quorum_hash in node.quorum("list")["llmq_test_dip0024_bls24"])
        assert_greater_than(commitment_height, lone_miner.getblockcount())
        info = node.getdeploymentinfo()["deployments"]["bls24"]
        assert info["bls24_switch"]["ready"]
        D = info["bls24_switch"]["next_decision_height"]
        S = D + DKG_INTERVAL
        self.mine_to(D - 2)

        self.log.info(f"Two blocks below the deciding block {D}: nodes are set apart, and transactions get their locks of BLS12-381")
        names = ["first_come", "restarted", "killed", "stayed", "reindexed", "reindexed_chainstate",
                 "both", "both_reversed", "bls12_only", "builder"]
        apart = {name: self.node_apart() for name in names}
        notify_file = os.path.join(self.options.tmpdir, "locked.txt")
        # The node whose wallet is notified is also the one a peer relays locks to
        notified = self.node_apart(extra_args=[f"-instantsendnotify=echo %s >> {notify_file}"])
        notified.createwallet("notified")
        with_transactions = [n for n in apart.values() if n != apart["builder"]] + [notified]
        connected = self.connected
        # The node that stays up is the one whose block templates are looked at, tip by tip
        stayed = apart["stayed"]

        tx_names = ["relayed0", "relayed1", "relayed2", "relayed3", "first_come", "restarted", "killed", "reindexed",
                    "branch", "header", "late", "bls12_only", "both", "capped", "from_masternode", "undecodable"]
        # Transactions whose locks of both curves reach a node before they do
        locks_first = [f"locks_first{i}" for i in range(LOCKS_FIRST)]
        tx = {name: self.pay_from_deep(node.getnewaddress()) for name in tx_names + locks_first}
        tx["notified"] = self.pay_from_deep(notified.getnewaddress())
        txids = list(tx.values())
        self.wait_for_instantlock(*txids, nodes=connected, timeout=120)
        lock1 = {txid: node.getislocks([txid])[0] for txid in txids}
        self.spends = {txid: self.double_spend(txid) for txid in txids}
        for txid in txids:
            assert_equal(lock1[txid]["hex"][:2], "01")
            node.prioritisetransaction(txid, -COIN)
            for n in with_transactions:
                if n == apart["both_reversed"] and txid in [tx[name] for name in locks_first]:
                    continue
                n.sendrawtransaction(node.getrawtransaction(txid))
        self.offer_locks(apart["first_come"], [lock1[tx["first_come"]]])
        self.offer_locks(apart["restarted"], [lock1[tx["restarted"]]])
        self.offer_locks(apart["killed"], [lock1[tx["killed"]]])
        for name in ("reindexed", "reindexed_chainstate"):
            self.offer_locks(apart[name], [lock1[tx["reindexed"]]])
        for name in ("both", "bls12_only"):
            self.offer_locks(apart[name], [lock1[tx["branch"]]])
        self.offer_locks(stayed, [lock1[tx[name]] for name in ("killed", "bls12_only", "both")])
        self.offer_locks(notified, [lock1[tx["notified"]]])
        self.wait_for_lock(notified, lock1[tx["notified"]], final=True)
        self.wait_until(lambda: os.path.exists(notify_file))
        assert notified.gettransaction(tx["notified"])["instantlock"]
        with open(notify_file, encoding="utf8") as f:
            assert_equal(f.read().split(), [tx["notified"]])
        bound = [tx[name] for name in ("killed", "bls12_only", "both")]
        for txid in bound:
            self.wait_for_lock(stayed, lock1[txid], final=True)
        self.template_and_refusals(stayed, D - 2, bound)
        assert_equal(node.getblocktemplate()["height"], D - 1)

        self.mine_to(D - 1)
        self.give_main(stayed, D - 1)
        self.template_and_refusals(stayed, D - 1, bound)
        assert_equal(node.getblocktemplate()["height"], D)

        # Three of the five masternodes come back without their mempools: of the four members of the quorum that
        # locks on BLS24-509, which needs three, two or three have the locks of BLS12-381 and not the transactions.
        # A member signs again for what is in its mempool, so until the members asked their peers for such
        # transactions nothing of this test was locked again from here on.
        self.log.info("Three masternodes lose their mempools and keep their locks")
        lost = self.mninfo[:3]
        for mn in lost:
            self.stop_node(mn.nodeIdx)
            os.remove(os.path.join(get_datadir_path(self.options.tmpdir, mn.nodeIdx), self.chain, "mempool.dat"))
        for mn in lost:
            self.start_masternode(mn)
        for mn in lost:
            self.connect_nodes(mn.nodeIdx, 0)
        self.sync_blocks(connected)
        for mn in lost:
            assert_equal(mn.get_node(self).getrawmempool(), [])
            assert_equal(self.lock_version(mn.get_node(self), txids[0]), 1)

        self.log.info("The deciding block: the quorums on BLS24-509 lock again what waits")
        self.mine_to(D)
        assert_equal(node.getdeploymentinfo()["deployments"]["bls24"]["signing_height"], S)
        with lost[0].get_node(self).assert_debug_log(["which has a lock of BLS12-381 and is not here"], timeout=120):
            self.bump_mocktime(31)

        def locked_again():
            self.bump_mocktime(1)
            return all(self.lock_version(n, txid) == 2 for n in connected for txid in txids)
        self.wait_until(locked_again, timeout=300)
        lock2 = {txid: node.getislocks([txid])[0] for txid in txids}
        tx["bls24_only"] = self.pay_from_deep(node.getnewaddress())
        self.wait_for_instantlock(tx["bls24_only"], nodes=connected, timeout=120)
        node.prioritisetransaction(tx["bls24_only"], -COIN)
        lock2[tx["bls24_only"]] = node.getislocks([tx["bls24_only"]])[0]
        assert_equal(lock2[tx["bls24_only"]]["hex"][:2], "02")
        self.spends[tx["bls24_only"]] = self.double_spend(tx["bls24_only"])
        # A signature of the curve that is not the lock's: another lock's

        def worthless(txid):
            other = next(t for t in txids if t != txid)
            return lock_message(lock2[txid], signature=bytes.fromhex(lock2[other]["signature"]))

        self.give_main(notified, D)
        if self.runs("relayed"):
            self.test_relayed_locks(notified, [tx[f"relayed{i}"] for i in range(4)], [tx["bls12_only"], tx["both"]], lock2, worthless)
        if self.runs("share"):
            self.test_share_of_the_queue(notified, tx["capped"], lock2)
        if self.runs("masternode"):
            self.test_masternode_peer(notified, tx["from_masternode"], lock2)
            self.test_undecodable_from_a_masternode(notified, tx["undecodable"], lock2)
        if self.runs("first"):
            self.test_worthless_lock_first(apart["first_come"], D, tx["first_come"], lock2, worthless)
        if self.runs("restart"):
            self.test_restart_while_holding(apart["restarted"], D, tx["restarted"], lock2)
        if self.runs("served"):
            self.test_served_by_transaction(tx["restarted"], lock1, lock2)
        if self.runs("notify"):
            self.test_notified_again(notified, D, tx["notified"], lock2, notify_file)
        if self.runs("kill"):
            self.test_killed_at_the_deciding_block(apart["killed"], stayed, D, tx["killed"], lock2)
        else:
            self.give_main(stayed, D)
            self.offer_locks(stayed, [lock2[tx["killed"]]])
            self.wait_for_lock(stayed, lock2[tx["killed"]], final=True)

        stayed.sendrawtransaction(node.getrawtransaction(tx["bls24_only"]))
        self.offer_locks(stayed, [lock2[tx["both"]], lock2[tx["bls24_only"]]])
        self.wait_for_lock(stayed, lock2[tx["both"]], final=True)
        self.wait_for_lock(stayed, lock2[tx["bls24_only"]], final=True)
        assert_equal(self.lock_version(stayed, tx["bls12_only"]), 1)
        bound = [tx[name] for name in ("killed", "bls12_only", "both", "bls24_only")]
        self.template_and_refusals(stayed, D, bound)
        assert_equal(node.getblocktemplate()["height"], D + 1)

        self.mine_to(D + 1)
        self.give_main(stayed, D + 1)
        self.template_and_refusals(stayed, D + 1, bound)
        if self.runs("reindex"):
            self.test_reindex_inside_the_overlap(apart["reindexed"], apart["reindexed_chainstate"], stayed, D + 1,
                                                 tx["reindexed"], lock1, lock2)
        if self.runs("branch"):
            # The nodes that lost their locks to a reindex have them again from a node, the kept one with them
            late = [apart["reindexed"], apart["reindexed_chainstate"]] if self.runs("reindex") else []
            self.test_branch_that_does_not_decide(lone_miner, apart, commitment_height, D, tx["branch"],
                                                  [tx[name] for name in locks_first], lock1, lock2, late, tx["reindexed"])

        self.set_chainlocks(True)
        self.mine_to(D + 2)
        self.give_main(stayed, D + 2)
        self.template_and_refusals(stayed, D + 2, bound)
        # Two more nodes, which know that there are ChainLocks again, and have none of these locks
        for name in ("no_header", "with_header"):
            apart[name] = self.node_apart()
            for txid in (tx["header"], tx["late"]):
                apart[name].sendrawtransaction(node.getrawtransaction(txid))
                assert_equal(self.lock_version(apart[name], txid), None)
        self.mine_to(S - 3)
        self.give_main(stayed, S - 3)
        self.template_and_refusals(stayed, S - 3, bound)
        assert_equal(node.getblocktemplate()["height"], S - 2)

        self.mine_to(S - 2)
        self.give_main(stayed, S - 2)
        self.template_and_refusals(stayed, S - 2, bound)
        if self.runs("header"):
            self.test_header_at_the_switch(apart, lone_miner, commitment_height, S, tx["header"], lock1)

        self.log.info("The block below the switch, and its ChainLock")
        self.mine_to(S - 1)
        for n in connected:
            self.wait_for_chainlocked_block(n, node.getbestblockhash(), timeout=120)
        # From the switch a lock of BLS12-381 binds nothing: the node that has that lock alone refuses nothing with it
        bound = [tx[name] for name in ("killed", "both", "bls24_only")]
        self.give_main(stayed, S - 1)
        self.template_and_refusals(stayed, S - 1, bound)
        if self.runs("chainlock"):
            self.test_chainlock_below_the_switch(apart["no_header"], apart["with_header"], S, tx["late"], lock1)
        for name, part in (("first_come", "first"), ("restarted", "restart")):
            if self.runs(part):
                self.give_main(apart[name], S - 1)
                assert_equal(self.lock_version(apart[name], tx[name]), 2)
                self.refuses_block_with(apart[name], self.spends[tx[name]])
        self.refuses_block_with(node, self.spends[tx["first_come"]])
        if self.runs("kill"):
            self.test_killed_at_the_switch(apart["killed"], stayed, S, tx["killed"], lock2)

        for height in (S, S + 1, S + 2):
            self.mine_to(height)
            self.give_main(stayed, height)
            self.template_and_refusals(stayed, height, bound)
            assert_equal(node.getblocktemplate()["height"], height + 1)
        if self.runs("branch"):
            for n in (apart["both"], apart["both_reversed"]):
                self.give_main(n, S + 2, fork_height=commitment_height)
                self.refuses_block_with(n, self.spends[tx["branch"]])
        if self.runs("window"):
            self.test_after_the_window(stayed, S, lock2, worthless)

    def wait_until_asked(self, honest, txid, lock2):
        """A lock that the node did not take from one peer is asked for from another that has it: by its
        transaction while the node lists its mempool, and after that when the other peer announces it, as
        every peer that has a lock does"""
        wanted = int(txid, 16)
        if self.window_over:
            wanted = lock_hash(lock2[txid])
            honest.send_message(msg_inv([CInv(MSG_ISDLOCK, wanted)]))

        def asked():
            self.bump_mocktime(5)
            return wanted in honest.asked
        self.wait_until(asked, timeout=60)

    def test_after_the_window(self, victim, S, lock2, worthless):
        self.log.info("A window after the switch a node no longer lists its mempool to ask for locks: what it dropped unverified with a peer is asked for all the same, and what it did not take is taken from the next peer that announces it")
        node = self.nodes[0]
        height = S + DKG_INTERVAL + 1
        self.mine_to(height)
        self.give_main(victim, height)
        self.window_over = True
        new = [self.pay_from_deep(node.getnewaddress()) for _ in range(8)]
        self.wait_for_instantlock(*new, nodes=self.connected, timeout=120)
        for txid in new:
            lock2[txid] = node.getislocks([txid])[0]
            assert_equal(lock2[txid]["hex"][:2], "02")
            self.spends[txid] = self.double_spend(txid)
            node.prioritisetransaction(txid, -COIN)
            victim.sendrawtransaction(node.getrawtransaction(txid))
            assert_equal(self.lock_version(victim, txid), None)
        self.test_relayed_locks(victim, new[:4], new[4:6], lock2, worthless)
        self.test_share_of_the_queue(victim, new[6], lock2)
        self.test_masternode_peer(victim, new[7], lock2)
        self.test_banned_masternode_peer(victim, new[7], lock2)

    def test_banned_masternode_peer(self, victim, txid, lock2):
        self.log.info("A masternode that is banned is a peer without a key: two of its locks are verified to a batch, where a valid masternode has eight")
        node = self.nodes[0]
        mn = self.mninfo[2]
        fee_source = node.getnewaddress()
        node.sendtoaddress(fee_source, 1)
        for _ in range(2):
            # A transaction without a lock is mined once it is ten minutes old
            self.bump_mocktime(10 * 60 + 1)
            self.generate(node, 1, sync_fun=lambda: self.sync_blocks(self.connected))
            if node.protx("info", mn.proTxHash)["state"]["PoSeBanHeight"] == -1:
                node.protx("revoke", mn.proTxHash, self.bls24_keys[mn.proTxHash]["secret"], 1, fee_source)
        assert_greater_than(node.protx("info", mn.proTxHash)["state"]["PoSeBanHeight"], 0)
        self.give_main(victim, node.getblockcount())
        peer = self.as_masternode(victim, mn)
        victim.setinstantsendworkeractive(False)
        for message in self.unsigned_locks(lock2[txid], 20, 7):
            peer.send_message(message)
        peer.sync_with_ping()
        offset = os.path.getsize(victim.debug_log_path)
        with victim.assert_debug_log(["verification failed"], timeout=30):
            victim.setinstantsendworkeractive(True)
            self.bump_mocktime(1)
        self.let_work(6)
        assert_equal(self.verified_since(victim, offset), 2)
        victim.disconnect_p2ps()

    def test_relayed_locks(self, victim, group, later, lock2, worthless):
        self.log.info("A peer without a masternode key relays genuine locks of BLS24-509 and then worthless ones: the genuine ones are taken")

        def has(txids):
            def has_them():
                # The node asks a peer for the locks it has not got every two seconds
                self.bump_mocktime(5)
                return all(self.has_lock(victim, lock2[txid]) for txid in txids)
            return has_them

        if self.runs("score"):
            # With a signature that is no point of the curve: scored as a malformed lock is when its turn comes, and
            # the connection ends. It is no verdict on the peer's other locks: the genuine one beside it is taken
            cycle_hash = int(lock2[group[0]]["cycleHash"], 16)
            undecodable = msg_isdlock(2, [COutPoint(0xdead00, 0)], 0xbeef00, cycle_hash, b"\x01" * SIG_SIZE_BLS24_509)
            peer = victim.add_p2p_connection(LockPeer())
            force_finish_mnsync(victim)
            victim.setinstantsendworkeractive(False)
            peer.send_message(lock_message(lock2[group[0]]))
            peer.send_message(undecodable)
            peer.sync_with_ping()
            with victim.assert_debug_log(["Misbehaving: peer="], timeout=30):
                victim.setinstantsendworkeractive(True)
                peer.wait_for_disconnect()
            self.wait_until(has(group[:1]), timeout=60)
            victim.disconnect_p2ps()

        attacker = victim.add_p2p_connection(LockPeer())
        honest = victim.add_p2p_connection(LockPeer())
        for txid in group:
            honest.give(lock2[txid])
        force_finish_mnsync(victim)
        victim.setinstantsendworkeractive(False)
        for txid in group:
            attacker.send_message(lock_message(lock2[txid]))
        # With a signature of the curve that is not theirs: verified, refused, scored. What the peer has waiting
        # then is not verified for it
        for txid in group[:2]:
            attacker.send_message(worthless(txid))
        attacker.sync_with_ping()
        honest.send_message(msg_inv([CInv(MSG_ISDLOCK, lock_hash(lock2[txid])) for txid in group]))
        honest.sync_with_ping()
        victim.setinstantsendworkeractive(True)
        # The genuine ones that were dropped with the worthless ones are asked for again, by their transactions,
        # of a peer that has them
        self.wait_until(has(group), timeout=60)
        for txid in group:
            assert self.is_locked(victim, txid)
            self.refuses_block_with(victim, self.spends[txid])

        self.log.info("From a peer whose lock was just refused nothing is verified for a minute: what it relays is asked for from another peer")
        victim.disconnect_p2ps()
        second = victim.add_p2p_connection(LockPeer())
        honest = victim.add_p2p_connection(LockPeer())
        for txid in later:
            honest.give(lock2[txid])
        force_finish_mnsync(victim)
        with victim.assert_debug_log(["verification failed"], timeout=30):
            second.send_message(worthless(later[0]))
            second.sync_with_ping()
            self.bump_mocktime(1)
        for txid in later:
            assert_equal(self.lock_version(victim, txid), None)
            second.send_message(lock_message(lock2[txid]))
        second.sync_with_ping()
        for txid in later:
            self.wait_until_asked(honest, txid, lock2)
        self.wait_until(has(later), timeout=60)
        victim.disconnect_p2ps()

    def unsigned_locks(self, lock, count, salt):
        """Locks of BLS24-509 on transactions that do not exist, with the signature of another lock: a point of the
        group, which the quorum of the cycle did not make for them"""
        cycle_hash, signature = int(lock["cycleHash"], 16), bytes.fromhex(lock["signature"])
        return [msg_isdlock(2, [COutPoint(0x5a17 + 1000 * salt + i, 0)], 0x7a17 + 1000 * salt + i, cycle_hash, signature) for i in range(count)]

    def test_share_of_the_queue(self, victim, txid, lock2):
        self.log.info("A peer has a sixteenth of the queue of unverified locks: a lock that finds it full is asked for from another peer")
        filler = victim.add_p2p_connection(LockPeer())
        honest = victim.add_p2p_connection(LockPeer())
        honest.give(lock2[txid])
        force_finish_mnsync(victim)
        victim.setinstantsendworkeractive(False)
        for message in self.unsigned_locks(lock2[txid], 64, 1):
            filler.send_message(message)
        filler.sync_with_ping()
        with victim.assert_debug_log(["64 locks of the peer wait already"]):
            filler.send_message(lock_message(lock2[txid]))
            filler.sync_with_ping()
        # While the peer's others still wait, unverified
        self.wait_until_asked(honest, txid, lock2)
        victim.setinstantsendworkeractive(True)
        self.wait_for_lock(victim, lock2[txid], final=True)
        victim.disconnect_p2ps()

    def as_masternode(self, victim, mn):
        """A connection to the node that has proved the operator key of the masternode"""
        peer = victim.add_p2p_connection(LockPeer())
        force_finish_mnsync(victim)
        peer_id = [p for p in victim.getpeerinfo() if p["subver"] == peer.strSubVer][-1]["id"]
        assert victim.mnauth(peer_id, mn.proTxHash, mn.pubKeyOperator)
        return peer

    @staticmethod
    def verified_since(victim, offset):
        with open(victim.debug_log_path, encoding="utf8") as log:
            log.seek(offset)
            return sum(int(line.split("count=")[1].split(",")[0]) for line in log if "verified locks. count=" in line)

    def test_undecodable_from_a_masternode(self, victim, txid, lock2):
        self.log.info("A lock whose signature is no point of the group says of its source what one that is refused says: nothing of that masternode is verified for a minute, on whatever connection")
        mn = self.mninfo[1]
        cycle_hash = int(lock2[txid]["cycleHash"], 16)
        peer = self.as_masternode(victim, mn)
        with victim.assert_debug_log(["Misbehaving: peer="], timeout=30):
            peer.send_message(msg_isdlock(2, [COutPoint(0xdead01, 0)], 0xbeef01, cycle_hash, b"\x01" * SIG_SIZE_BLS24_509))
            peer.wait_for_disconnect()
        victim.disconnect_p2ps()
        honest = victim.add_p2p_connection(LockPeer())
        honest.give(lock2[txid])
        peer = self.as_masternode(victim, mn)
        offset = os.path.getsize(victim.debug_log_path)
        assert_equal(self.lock_version(victim, txid) in (None, 1), True)
        peer.send_message(lock_message(lock2[txid]))
        peer.sync_with_ping()
        self.wait_until_asked(honest, txid, lock2)
        self.wait_for_lock(victim, lock2[txid], final=True)
        # The one that the other peer sent, and none of the masternode's
        assert_equal(self.verified_since(victim, offset), 1)
        victim.disconnect_p2ps()

    def test_masternode_peer(self, victim, txid, lock2):
        self.log.info("A peer that proved a masternode's key and sends locks that no quorum signed: eight are verified, and nothing more for that masternode for a minute, on whatever connection")
        mn = self.mninfo[0]

        def as_masternode():
            return self.as_masternode(victim, mn)

        def verified_since(offset):
            return self.verified_since(victim, offset)
        peer = as_masternode()
        victim.setinstantsendworkeractive(False)
        for message in self.unsigned_locks(lock2[txid], 20, 2):
            peer.send_message(message)
        peer.sync_with_ping()
        offset = os.path.getsize(victim.debug_log_path)
        with victim.assert_debug_log(["verification failed"], timeout=30):
            victim.setinstantsendworkeractive(True)
            self.bump_mocktime(1)
        self.let_work(6)
        assert_equal(verified_since(offset), 8)
        # The same masternode on a new connection: what it sends is not verified for it. A lock that it relays is
        # asked for from another peer
        victim.disconnect_p2ps()
        honest = victim.add_p2p_connection(LockPeer())
        honest.give(lock2[txid])
        peer = as_masternode()
        offset = os.path.getsize(victim.debug_log_path)
        for message in self.unsigned_locks(lock2[txid], 20, 3):
            peer.send_message(message)
        peer.send_message(lock_message(lock2[txid]))
        peer.sync_with_ping()
        self.wait_until_asked(honest, txid, lock2)
        self.wait_for_lock(victim, lock2[txid], final=True)
        # The one that the other peer sent, and none of the masternode's
        assert_equal(verified_since(offset), 1)
        victim.disconnect_p2ps()

    def test_worthless_lock_first(self, n, D, txid, lock2, worthless):
        self.log.info("A worthless lock of BLS24-509 reaches a node first, while its chain has not decided: the genuine one is held beside it")
        assert not self.decided(n)
        first = n.add_p2p_connection(P2PInterface())
        force_finish_mnsync(n)
        first.send_message(worthless(txid))
        first.sync_with_ping()
        second = n.add_p2p_connection(P2PInterface())
        second.send_message(lock_message(lock2[txid]))
        second.sync_with_ping()
        assert_equal(self.lock_version(n, txid), 1)
        n.disconnect_p2ps()
        self.give_main(n, D)
        self.wait_for_lock(n, lock2[txid], final=True)
        self.refuses_block_with(n, self.spends[txid])

    def test_restart_while_holding(self, n, D, txid, lock2):
        self.log.info("A node is restarted while it holds a lock of BLS24-509, and a peer names transactions that do not exist: when its chain decides it asks for the lock of what it has, and for nothing else")
        assert not self.decided(n)
        self.offer_locks(n, [lock2[txid]])
        assert_equal(self.lock_version(n, txid), 1)
        self.restart_node(n.index)
        force_finish_mnsync(n)
        assert_equal(self.lock_version(n, txid), 1)
        assert txid in n.getrawmempool()
        # The first peer of the node, which it asks first: it names transactions, and answers nothing
        junk = n.add_p2p_connection(LockPeer(answers=False))
        peer = n.add_p2p_connection(LockPeer())
        peer.give(lock2[txid])
        force_finish_mnsync(n)
        named = self.unsigned_locks(lock2[txid], 200, 4)
        for message in named:
            junk.send_message(message)
        for _ in range(len(named) // 100 + 1):
            junk.sync_with_ping()
        self.give_main(n, D)
        # Once the chain has decided: a lock of it is verified and refused, and it names more
        with n.assert_debug_log(["verification failed"], timeout=30):
            junk.send_message(self.unsigned_locks(lock2[txid], 1, 5)[0])
            junk.sync_with_ping()
            self.bump_mocktime(1)
        for message in self.unsigned_locks(lock2[txid], 100, 6):
            junk.send_message(message)
        junk.sync_with_ping()
        junk.sync_with_ping()

        def asked():
            self.bump_mocktime(5)
            return int(txid, 16) in peer.asked
        self.wait_until(asked, timeout=60)
        self.wait_for_lock(n, lock2[txid], final=True)
        self.refuses_block_with(n, self.spends[txid])
        # No peer was asked for anything but the locks of what the node has itself
        own = {int(t, 16) for t in n.getrawmempool()}
        for _ in range(6):
            self.bump_mocktime(5)
            time.sleep(0.2)
        assert set(junk.asked) | set(peer.asked) <= own, "asked for the lock of a transaction that only a peer named"
        n.disconnect_p2ps()

    def test_served_by_transaction(self, txid, lock1, lock2):
        self.log.info("A node answers a request for the lock of BLS24-509 of a transaction from its database, and sends the lock of BLS12-381 that it keeps beside it")
        node = self.nodes[0]
        peer = node.add_p2p_connection(LockPeer())
        peer.send_message(msg_getdata([CInv(MSG_ISDLOCK, int(txid, 16))]))
        peer.wait_until(lambda: len(peer.received_all) == 2)
        assert_equal([message.serialize().hex() for message in peer.received_all], [lock2[txid]["hex"], lock1[txid]["hex"]])
        # Of a transaction that has none it has nothing to send
        peer.send_message(msg_getdata([CInv(MSG_ISDLOCK, 0x1234)]))
        peer.sync_with_ping()
        assert_equal(list(peer.received), [int(txid, 16)])
        node.disconnect_p2ps()

    def test_notified_again(self, n, D, txid, lock2, notify_file):
        self.log.info("The wallet is notified of the lock of BLS12-381 and again of the lock of BLS24-509; between the two the transaction is not final")
        self.give_main(n, D)
        assert not n.gettransaction(txid)["instantlock"]
        assert not self.is_locked(n, txid)
        self.offer_locks(n, [lock2[txid]])
        self.wait_for_lock(n, lock2[txid], final=True)

        def notified_twice():
            with open(notify_file, encoding="utf8") as f:
                return f.read().split() == [txid, txid]
        self.wait_until(notified_twice)
        assert n.gettransaction(txid)["instantlock"]

    def recover_from_peer(self, n, txid, lock2):
        """With a peer that has the lock of BLS24-509, the node asks for it by the transaction and has it"""
        peer = n.add_p2p_connection(LockPeer())
        peer.give(lock2[txid])
        force_finish_mnsync(n)

        def asked():
            # The node lists what it has no lock for at each block and once a minute, and asks every two seconds
            self.bump_mocktime(5)
            return int(txid, 16) in peer.asked
        self.wait_until(asked, timeout=60)
        self.wait_for_lock(n, lock2[txid], final=True)
        n.disconnect_p2ps()

    def recover_from_node(self, n, source, txid, lock2):
        """Connected to a node that has the lock of BLS24-509, the node asks it for the lock by the transaction and has it"""
        self.connect_nodes(n.index, source.index)
        force_finish_mnsync(n)

        def has_it():
            self.bump_mocktime(5)
            return self.has_lock(n, lock2[txid])
        self.wait_until(has_it, timeout=60)
        self.disconnect_nodes(n.index, source.index)

    def test_killed_at_the_deciding_block(self, killed, stayed, D, txid, lock2):
        self.log.info("A node is killed below the deciding block with a lock of BLS12-381 stored and one of BLS24-509 held: it ends as the node that stayed up")
        # What a node has written of its chain when it is killed is what it wrote at its last flush: this one has
        # been stopped once, so that it has a chain to come back to
        self.restart_node(killed.index)
        force_finish_mnsync(killed)
        flushed_height = killed.getblockcount()
        for n in (killed, stayed):
            assert not self.decided(n)
            self.offer_locks(n, [lock2[txid]])
            assert_equal(self.lock_version(n, txid), 1)
        killed.kill_process()
        self.start_node(killed.index)
        force_finish_mnsync(killed)
        assert_equal(killed.getblockcount(), flushed_height)
        assert_equal(self.lock_version(killed, txid), 1)
        # What it had in its mempool went with it
        if txid not in killed.getrawmempool():
            killed.sendrawtransaction(self.nodes[0].getrawtransaction(txid))
        for n in (killed, stayed):
            self.give_main(n, D)
        self.wait_for_lock(stayed, lock2[txid], final=True)
        self.recover_from_peer(killed, txid, lock2)
        assert_equal(killed.getislocks([txid]), stayed.getislocks([txid]))
        for n in (killed, stayed):
            self.refuses_block_with(n, self.spends[txid])

    def test_killed_at_the_switch(self, killed, stayed, S, txid, lock2):
        self.log.info("A node is killed below the switch with the locks of both curves stored: it ends as the node that stayed up")
        self.give_main(killed, S - 1)
        assert_equal(killed.getislocks([txid]), stayed.getislocks([txid]))
        killed.kill_process()
        self.start_node(killed.index)
        force_finish_mnsync(killed)
        # Its chain is as it was when it last wrote it, below the deciding block, and its locks are those it had
        self.log.info(f"After the kill the node is at {killed.getblockcount()} and has {killed.getislocks([txid])}")
        assert_greater_than(S - 1, killed.getblockcount())
        if txid not in killed.getrawmempool():
            killed.sendrawtransaction(self.nodes[0].getrawtransaction(txid))
        self.give_main(killed, S - 1)
        if self.lock_version(killed, txid) != 2:
            # What was written last may not have reached the disk
            self.recover_from_peer(killed, txid, lock2)
        assert_equal(killed.getislocks([txid]), stayed.getislocks([txid]))
        self.mine_to(S)
        for n in (killed, stayed):
            self.give_main(n, S)
            assert self.is_locked(n, txid)
            self.refuses_block_with(n, self.spends[txid])

    def test_reindex_inside_the_overlap(self, reindexed, reindexed_chainstate, stayed, height, txid, lock1, lock2):
        self.log.info("A node is started with -reindex, another with -reindex-chainstate, between the deciding block and the switch")
        assert_equal(stayed.getblockcount(), height)
        self.offer_locks(stayed, [lock1[txid]])
        self.offer_locks(stayed, [lock2[txid]])
        self.wait_for_lock(stayed, lock2[txid], final=True)
        for n, option in ((reindexed, "-reindex"), (reindexed_chainstate, "-reindex-chainstate")):
            self.give_main(n, height)
            self.offer_locks(n, [lock2[txid]])
            self.wait_for_lock(n, lock2[txid], final=True)
            self.restart_node(n.index, extra_args=self.extra_args[0] + [option])
            self.wait_until(lambda: n.getblockcount() == height, timeout=120)
            force_finish_mnsync(n)
            self.log.info(f"After {option} the node has {n.getislocks([txid])} for the transaction, and {len(n.getrawmempool())} transactions in its mempool")
            if txid not in n.getrawmempool():
                n.sendrawtransaction(self.nodes[0].getrawtransaction(txid))
            if self.lock_version(n, txid) != 2:
                # From a node that has both locks, which sends the one of BLS12-381 that it keeps with the other
                self.recover_from_node(n, stayed, txid, lock2)
            assert_equal(n.getislocks([txid]), stayed.getislocks([txid]))
            assert self.is_locked(n, txid)
            self.refuses_block_with(n, self.spends[txid])
        self.refuses_block_with(stayed, self.spends[txid])

    def test_branch_that_does_not_decide(self, lone_miner, apart, commitment_height, D, txid, locks_first, lock1, lock2,
                                         late, late_txid):
        self.log.info("A branch without the commitments of the cycle's quorums does not decide the switch: the lock of BLS12-381 binds it on every node that had one")
        node = self.nodes[0]
        both, both_reversed, bls12_only, builder = (apart[name] for name in ("both", "both_reversed", "bls12_only", "builder"))
        for n in (both, both_reversed, bls12_only, builder):
            self.give_main(n, D + 1)
            # No ChainLock above the fork keeps the node on the chain that decided
            assert_greater_than(commitment_height, self.chainlock_height(n))
        # One node has the lock of BLS12-381 and then that of BLS24-509, one the other way round, one the first alone
        self.offer_locks(both, [lock2[txid]])
        self.offer_locks(both_reversed, [lock2[txid]])
        self.wait_for_lock(both_reversed, lock2[txid], final=True)
        self.offer_locks(both_reversed, [lock1[txid]])
        for n in (both, both_reversed):
            self.wait_for_lock(n, lock2[txid], final=True)
            self.refuses_block_with(n, self.spends[txid])
        assert_equal(self.lock_version(bls12_only, txid), 1)
        # And for some transactions it has both locks before it has the transaction. Which of the two waiting locks
        # a node finds first when the transaction comes is a matter of its own hash map: it takes both
        for early in locks_first:
            assert early not in both_reversed.getrawmempool()
            self.offer_locks(both_reversed, [lock1[early], lock2[early]])
        for early in locks_first:
            both_reversed.sendrawtransaction(node.getrawtransaction(early))
            self.wait_for_lock(both_reversed, lock2[early], final=True)

        self.give_main(lone_miner, commitment_height - 1)
        while lone_miner.getblockcount() < D + 3:
            self.bump_mocktime(1)
            self.generate(lone_miner, 1, sync_fun=self.no_op)
        assert not self.decided(lone_miner)
        branch = [lone_miner.getblock(lone_miner.getblockhash(h), 0) for h in range(commitment_height, D + 4)]
        for n in (both, both_reversed, bls12_only, builder, *late):
            for raw in branch:
                n.submitblock(raw)
            assert_equal(n.getbestblockhash(), lone_miner.getbestblockhash())
            assert not self.decided(n)
        # The block that spends the input otherwise is refused by each of the three, as by a node that only ever had
        # the lock of BLS12-381
        self.bump_mocktime(1)
        double_spend_block = builder.getblock(self.generateblock(builder, node.getnewaddress(), [self.spends[txid]], sync_fun=self.no_op)["hash"], 0)
        for n in (both, both_reversed, bls12_only):
            assert txid in n.getrawmempool()
            assert_equal(n.submitblock(double_spend_block), "conflict-tx-lock")
            assert_equal(n.getbestblockhash(), lone_miner.getbestblockhash())
            self.refuses_block_with(n, self.spends[txid])
            # On that chain the transaction is final by the lock of BLS12-381
            assert self.is_locked(n, txid)
        for early in locks_first:
            assert early in both_reversed.getrawmempool()
            self.refuses_block_with(both_reversed, self.spends[early])
            assert self.is_locked(both_reversed, early)
        # A node that came by its locks late, by asking a node for them, has the one that binds this branch too
        for n in late:
            assert_equal(self.lock_version(n, late_txid), 2)
            self.refuses_block_with(n, self.spends[late_txid])
            assert self.is_locked(n, late_txid)

    def test_header_at_the_switch(self, apart, header_miner, commitment_height, S, txid, lock1):
        self.log.info("A lock of BLS12-381 two blocks below the switch: taken by a node that knows a header at the switch as by one that knows none")
        no_header, with_header, builder = (apart[name] for name in ("no_header", "with_header", "builder"))
        for n in (no_header, with_header):
            self.give_main(n, S - 2)
        # The two that were on the branch that did not decide are back on this chain
        for n in (header_miner, builder):
            self.give_main(n, S - 2, fork_height=commitment_height if self.runs("branch") else None)
        side_branch = [self.mine_apart(header_miner, []) for _ in range(2)]
        assert_equal(header_miner.getblockcount(), S)
        for block_hash in side_branch:
            with_header.submitheader(header_miner.getblockheader(block_hash, False))
        assert any(tip["height"] == S and tip["status"] == "headers-only" for tip in with_header.getchaintips())
        for n in (no_header, with_header):
            assert_equal(self.lock_version(n, txid), None)
            self.offer_locks(n, [lock1[txid]])
            self.wait_for_lock(n, lock1[txid], final=False)
        # And the block below the switch that spends it otherwise is refused by both
        self.bump_mocktime(1)
        double_spend_block = builder.getblock(self.generateblock(builder, self.nodes[0].getnewaddress(), [self.spends[txid]], sync_fun=self.no_op)["hash"], 0)
        assert_equal(builder.getblockcount(), S - 1)
        for n in (no_header, with_header):
            assert_equal(n.submitblock(double_spend_block), "conflict-tx-lock")
            assert_equal(n.getblockcount(), S - 2)

    def test_chainlock_below_the_switch(self, without_chainlock, with_chainlock, S, txid, lock1):
        self.log.info("A lock of BLS12-381 is taken until the node knows a ChainLock of the block below the switch, and not after")
        node = self.nodes[0]
        best = node.getbestchainlock()
        assert_equal(best["height"], S - 1)
        for n in (without_chainlock, with_chainlock):
            self.give_main(n, S - 1)
            assert_equal(self.lock_version(n, txid), None)
        peer = with_chainlock.add_p2p_connection(ChainLockPeer())
        force_finish_mnsync(with_chainlock)
        # The block below the switch is the first that the quorums on BLS24-509 lock
        assert_equal(len(best["signature"]), 2 * SIG_SIZE_BLS24_509)
        peer.announce_clsig(msg_clsigbls24(best["height"], int(best["blockhash"], 16), bytes.fromhex(best["signature"])))
        self.wait_until(lambda: with_chainlock.getbestchainlock()["height"] == S - 1)
        with_chainlock.disconnect_p2ps()
        for n in (without_chainlock, with_chainlock):
            self.offer_locks(n, [lock1[txid]])
        self.wait_for_lock(without_chainlock, lock1[txid], final=False)
        self.let_work(4)
        assert_equal(self.lock_version(with_chainlock, txid), None)


if __name__ == '__main__':
    Bls24OverlapTest().main()
