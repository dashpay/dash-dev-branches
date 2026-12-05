#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""How a node comes by the locks of BLS24-509 of its mempool while peers work against it.

Between the block that decides the switch and the switch, a node asks its peers for the lock of BLS24-509 of
every transaction of its mempool that has none. It asks for nothing else: nothing is kept, queued or asked
for under a transaction that only a peer has named. Each node here has four transactions with a lock of
BLS12-381 alone, one peer that has their locks of BLS24-509, and peers that:

- have been refused once and then name thousands of transactions that do not exist;
- fill what the node holds before its chain has decided, and leave;
- fill it from four connections with worthless locks on the node's own transactions, so that a genuine lock
  finds no room;
- come, send a batch of worthless locks and leave, for as long as the node is looked at;
- fill the queue of unverified locks from sixteen connections;
- connect fifty times and answer nothing, where the node has eight peers of its own choice that do;
- are a peer of the node's own choice and answer nothing, where the node has one more that does.

Each node ends with its four locks and refuses the block at the switch that spends an input of one of them
otherwise. The time each takes is logged, in seconds of the nodes' clock.
"""

import random
import time

from test_framework.messages import COIN, COutPoint, msg_isdlock
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal, assert_greater_than, force_finish_mnsync

from feature_bls24_overlap import Bls24OverlapTest, LockPeer, lock_message
from feature_bls24_quorums import (
    ACTIVATION_HEIGHT,
    DKG_INTERVAL,
    LLMQ_TEST_BLS24,
    LLMQ_TEST_DIP0024_BLS24,
    SIG_SIZE_BLS24_509,
)

# Transactions that do not exist, named by one peer at a time
JUNK = 4096
OWN = 4
# More than one request for locks names (48)
MANY = 60
# What a node holds of one connection before its chain has decided, of four times as many in all
HELD_PER_PEER = 4096


class Bls24DeliveryTest(Bls24OverlapTest):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--measure", dest="measure", default=False, action="store_true",
                            help="Log what each node has after two minutes instead of failing when it has not got its locks: for a binary without the rule")

    def junk_locks(self, lock, count):
        """Locks of BLS24-509 on transactions that do not exist, with the signature of another lock"""
        cycle_hash, signature = int(lock["cycleHash"], 16), bytes.fromhex(lock["signature"])
        return [msg_isdlock(2, [COutPoint(self.rng.getrandbits(256), 0)], self.rng.getrandbits(256), cycle_hash, signature)
                for _ in range(count)]

    def send_many(self, peer, messages):
        for i, message in enumerate(messages):
            peer.send_message(message)
            if i % 500 == 499:
                peer.sync_with_ping()
        # A node answers a ping after a hundred of the messages that it takes before others
        for _ in range(len(messages) // 100 + 1):
            peer.sync_with_ping()

    def refused_once(self, n, peer, worthless):
        """The peer sends a lock that is verified and refused: nothing of it is verified for a minute"""
        with n.assert_debug_log(["verification failed"], timeout=60):
            peer.send_message(worthless)
            peer.sync_with_ping()
            for _ in range(10):
                self.bump_mocktime(1)
                time.sleep(0.2)

    def honest_peer(self, n, own, outbound_index=None):
        peer = LockPeer()
        if outbound_index is None:
            n.add_p2p_connection(peer)
        else:
            n.add_outbound_p2p_connection(peer, p2p_idx=outbound_index, connection_type="outbound-full-relay")
        for txid in own:
            peer.give(self.lock2[txid])
        return peer

    def seconds_to_locks(self, n, own, limit=120, each_step=None):
        """Seconds of the nodes' clock until the node has the locks of BLS24-509 of its transactions, or None"""
        for step in range(limit // 2):
            if all(self.lock_version(n, txid) == 2 for txid in own):
                return 2 * step
            if each_step is not None:
                each_step(step)
            self.bump_mocktime(2)
            time.sleep(0.3)
        return None

    def check(self, label, n, own, seconds, peers):
        have = sum(self.lock_version(n, txid) == 2 for txid in own)
        asked = set().union(*(set(peer.asked) for peer in peers))
        named_by_peers = len(asked - {int(txid, 16) for txid in n.getrawmempool()})
        self.log.info(f"RESULT {label}: {have} of {len(own)} locks after {seconds if seconds is not None else 'more than 120'} s; "
                      f"peers were asked for {len(asked)} transactions, {named_by_peers} of them not of the node's mempool")
        if self.options.measure:
            return
        assert_equal(have, len(own))
        assert_equal(named_by_peers, 0)

    def refuses_at_the_switch(self, label, n, own, S):
        self.give_main(n, S - 1)
        tip = n.getbestblockhash()
        try:
            self.refuses_block_with(n, self.spends[own[0]])
            self.log.info(f"RESULT {label}: refuses block {S} with the double spend")
        except AssertionError:
            if not self.options.measure:
                raise
            self.log.info(f"RESULT {label}: ACCEPTS block {S} with the double spend")
            n.invalidateblock(n.getbestblockhash())
            assert_equal(n.getbestblockhash(), tip)

    def run_test(self):
        node = self.nodes[0]
        self.rng = random.Random(5)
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
        self.mine_to(D - 2)

        names = ["named", "held", "store", "hit_and_run", "queue", "silent"]
        victims = {name: self.node_apart() for name in names}
        own = {name: [self.pay_from_deep(node.getnewaddress()) for _ in range(OWN)] for name in names}
        other = self.pay_from_deep(node.getnewaddress())
        txids = [txid for name in names for txid in own[name]] + [other]
        self.wait_for_instantlock(*txids, nodes=self.connected, timeout=120)
        lock1 = {txid: node.getislocks([txid])[0] for txid in txids}
        self.spends = {txid: self.double_spend(txid) for txid in txids}
        for txid in txids:
            node.prioritisetransaction(txid, -COIN)
        for name, n in victims.items():
            for txid in own[name]:
                n.sendrawtransaction(node.getrawtransaction(txid))
            self.offer_locks(n, [lock1[txid] for txid in own[name]])
            for txid in own[name]:
                self.wait_for_lock(n, lock1[txid], final=True)

        self.mine_to(D)

        def locked_again():
            self.bump_mocktime(1)
            return all(self.lock_version(n, txid) == 2 for n in self.connected for txid in txids)
        self.wait_until(locked_again, timeout=300)
        self.lock2 = {txid: node.getislocks([txid])[0] for txid in txids}

        def worthless(of):
            """The lock of a transaction with the signature of another: a point of the group that no quorum made for it"""
            donor = other if of != other else own["named"][0]
            return lock_message(self.lock2[of], signature=bytes.fromhex(self.lock2[donor]["signature"]))

        self.log.info(f"A peer fills what a node holds while its chain has not decided, with {JUNK} locks on transactions that do not exist and one on each that the node has, and leaves")
        n, mine = victims["held"], own["held"]
        assert not self.decided(n)
        filler = n.add_p2p_connection(P2PInterface())
        force_finish_mnsync(n)
        self.send_many(filler, self.junk_locks(self.lock2[other], JUNK) + [worthless(txid) for txid in mine])
        filler.peer_disconnect()
        filler.wait_for_disconnect()
        honest = self.honest_peer(n, mine)
        self.give_main(n, D)
        self.check("held", n, mine, self.seconds_to_locks(n, mine), [honest])
        n.disconnect_p2ps()

        self.log.info(f"Four connections fill what a node holds, {HELD_PER_PEER} worthless locks each on the transactions that the node has: a genuine lock finds no room")
        n, mine = victims["store"], own["store"]
        assert not self.decided(n)
        fillers = [n.add_p2p_connection(P2PInterface()) for _ in range(4)]
        force_finish_mnsync(n)
        for filler in fillers:
            self.send_many(filler, [lock_message(self.lock2[mine[i % OWN]], signature=self.rng.randbytes(SIG_SIZE_BLS24_509))
                                    for i in range(HELD_PER_PEER)])
        honest = self.honest_peer(n, mine)
        force_finish_mnsync(n)
        with n.assert_debug_log(["no room to hold"]):
            honest.send_message(lock_message(self.lock2[mine[0]]))
            honest.sync_with_ping()
        for filler in fillers:
            filler.peer_disconnect()
            filler.wait_for_disconnect()
        self.give_main(n, D)
        self.check("full store", n, mine, self.seconds_to_locks(n, mine), [honest])
        n.disconnect_p2ps()

        self.log.info(f"A peer that has been refused once names {JUNK} transactions that do not exist")
        n, mine = victims["named"], own["named"]
        self.give_main(n, D)
        attacker = n.add_p2p_connection(LockPeer())
        force_finish_mnsync(n)
        self.refused_once(n, attacker, worthless(other))
        self.send_many(attacker, self.junk_locks(self.lock2[other], JUNK))
        honest = self.honest_peer(n, mine)
        force_finish_mnsync(n)
        self.check("named", n, mine, self.seconds_to_locks(n, mine), [attacker, honest])
        # A minute later it is refused once more, and names the same again
        self.bump_mocktime(61)
        self.refused_once(n, attacker, worthless(mine[0]))
        self.send_many(attacker, self.junk_locks(self.lock2[other], JUNK))
        self.let_work(4)
        if not self.options.measure:
            asked = set(attacker.asked) | set(honest.asked)
            assert_equal(asked - {int(txid, 16) for txid in n.getrawmempool()}, set())

        self.log.info("Connections that send 64 worthless locks and leave, one every two seconds for as long as the node is looked at")
        n, mine = victims["hit_and_run"], own["hit_and_run"]
        self.give_main(n, D)

        def hit_and_run(step):
            peer = n.add_p2p_connection(P2PInterface())
            # On transactions that do not exist, and on those that the node has
            for message in self.junk_locks(self.lock2[other], 60) + [worthless(txid) for txid in mine]:
                peer.send_message(message)
            peer.sync_with_ping()
            peer.peer_disconnect()
            peer.wait_for_disconnect()
        for step in range(8):
            hit_and_run(step)
        honest = self.honest_peer(n, mine)
        force_finish_mnsync(n)
        self.check("hit and run", n, mine, self.seconds_to_locks(n, mine, each_step=hit_and_run), [honest])
        n.disconnect_p2ps()

        self.log.info("Sixteen connections fill the queue of unverified locks, 64 each")
        n, mine = victims["queue"], own["queue"]
        self.give_main(n, D)
        n.setinstantsendworkeractive(False)
        fillers = [n.add_p2p_connection(P2PInterface()) for _ in range(16)]
        force_finish_mnsync(n)
        for filler in fillers:
            for message in self.junk_locks(self.lock2[other], 64):
                filler.send_message(message)
            filler.sync_with_ping()
        honest = self.honest_peer(n, mine)
        force_finish_mnsync(n)
        with n.assert_debug_log(["pending islock queue full (1024)"]):
            honest.send_message(lock_message(self.lock2[mine[0]]))
            honest.sync_with_ping()
        n.setinstantsendworkeractive(True)
        self.check("full queue", n, mine, self.seconds_to_locks(n, mine), [honest])
        n.disconnect_p2ps()

        self.log.info("Fifty connections to the node that answer nothing, and eight that the node made, to peers that have the locks")
        n, mine = victims["silent"], own["silent"]
        silent = [n.add_p2p_connection(LockPeer(answers=False)) for _ in range(50)]
        chosen = [self.honest_peer(n, mine, outbound_index=i) for i in range(8)]
        force_finish_mnsync(n)
        self.give_main(n, D)
        seconds = self.seconds_to_locks(n, mine)
        asked_silent = sum(len(peer.asked) > 0 for peer in silent)
        self.log.info(f"RESULT silent: {asked_silent} of the 50 that answer nothing were asked, {sum(len(peer.asked) > 0 for peer in chosen)} of the 8 others")
        self.check("silent", n, mine, seconds, silent + chosen)
        if not self.options.measure:
            assert_equal(asked_silent, 0)
            assert_greater_than(10, seconds)
        n.disconnect_p2ps()

        self.log.info("A peer that the node chose answers nothing: after ten seconds it is passed over, and is asked for nothing more")
        # On a node that is done with its own case, with transactions that are new to it: the ports of thirteen
        # nodes and eight peers that a node connects to would overlap
        n = victims["held"]
        mine = [self.pay_from_deep(node.getnewaddress()) for _ in range(OWN)]
        self.wait_for_instantlock(*mine, nodes=self.connected, timeout=120)
        for txid in mine:
            self.lock2[txid] = node.getislocks([txid])[0]
            assert_equal(self.lock2[txid]["hex"][:2], "02")
            n.sendrawtransaction(node.getrawtransaction(txid))
        # The one that connected first is asked first
        mute = n.add_outbound_p2p_connection(LockPeer(answers=False), p2p_idx=0, connection_type="outbound-full-relay")
        honest = self.honest_peer(n, mine, outbound_index=1)
        force_finish_mnsync(n)
        # The node lists what is new in its mempool once a minute. The same transactions are asked of the next peer
        # two seconds after the first, whether the first has answered or not
        seconds = self.seconds_to_locks(n, mine)
        self.log.info(f"RESULT unanswered: the peer that answers nothing was asked for {len(set(mute.asked))} transactions, the other for {len(set(honest.asked))}")
        self.check("unanswered", n, mine, seconds, [mute, honest])
        if not self.options.measure:
            assert_equal(set(mute.asked), {int(txid, 16) for txid in mine})
            assert_equal(set(honest.asked), {int(txid, 16) for txid in mine})
            with n.assert_debug_log(["no answer of peer="], timeout=30):
                self.let_work(12)
            # A transaction that comes after that is asked of the peer that answers, and not of the other
            late = self.pay_from_deep(node.getnewaddress())
            self.wait_for_instantlock(late, nodes=self.connected, timeout=120)
            self.lock2[late] = node.getislocks([late])[0]
            n.sendrawtransaction(node.getrawtransaction(late))
            honest.give(self.lock2[late])
            assert self.seconds_to_locks(n, [late]) is not None
            assert int(late, 16) in honest.asked
            assert_equal(set(mute.asked), {int(txid, 16) for txid in mine})
        n.disconnect_p2ps()

        self.log.info("The eight peers that a node chose all say that they have no lock, and a peer that connected to it has them")
        # A peer that answers that it has nothing has had its turn for the transaction and has settled nothing: when
        # each of the eight has, the peers that connected to the node are asked. On a node that is done with its own
        # case, as above.
        n = victims["store"]
        mine = [self.pay_from_deep(node.getnewaddress()) for _ in range(OWN)]
        self.wait_for_instantlock(*mine, nodes=self.connected, timeout=120)
        for txid in mine:
            self.lock2[txid] = node.getislocks([txid])[0]
            n.sendrawtransaction(node.getrawtransaction(txid))
        liars = [n.add_outbound_p2p_connection(LockPeer(), p2p_idx=i, connection_type="outbound-full-relay") for i in range(8)]
        honest = self.honest_peer(n, mine)
        force_finish_mnsync(n)
        seconds = self.seconds_to_locks(n, mine)
        self.log.info(f"RESULT liars: the eight were asked for {[len(peer.asked) for peer in liars]} transactions, the peer that connected to the node for {len(set(honest.asked))}")
        self.check("liars", n, mine, seconds, liars + [honest])
        if not self.options.measure:
            assert seconds is not None
            # Each of the eight once for each transaction, two seconds apart, after the list of at most a minute ago
            assert_greater_than(100, seconds)
            for peer in liars:
                assert_equal(sorted(peer.asked), sorted(int(txid, 16) for txid in mine))
            assert_equal(set(honest.asked), {int(txid, 16) for txid in mine})
        n.disconnect_p2ps()

        self.log.info("A chosen peer that has answered for everything that is left passes its turn to the next")
        # Two chosen peers and more transactions than one request names. The first peer says that it has no lock,
        # the second has them all. When the second has delivered what it was asked for, what is left is what the
        # first has answered for and the second was not asked for yet, and the turn is the first's.
        n = victims["named"]
        many = [self.pay_from_deep(node.getnewaddress()) for _ in range(MANY)]
        self.wait_for_instantlock(*many, nodes=self.connected, timeout=240)
        for txid in many:
            self.lock2[txid] = node.getislocks([txid])[0]
            n.sendrawtransaction(node.getrawtransaction(txid))
        liar = n.add_outbound_p2p_connection(LockPeer(), p2p_idx=0, connection_type="outbound-full-relay")
        honest = self.honest_peer(n, many, outbound_index=1)
        force_finish_mnsync(n)
        seconds = self.seconds_to_locks(n, many)
        self.log.info(f"RESULT turn: the peer without locks was asked for {len(set(liar.asked))} transactions, the peer that has them for {len(set(honest.asked))}")
        self.check("turn", n, many, seconds, [liar, honest])
        n.disconnect_p2ps()

        self.log.info("At the switch each node refuses the block that spends an input of a transaction it has the lock of")
        self.mine_to(S - 1)
        for name in names:
            self.refuses_at_the_switch(name, victims[name], own[name], S)


if __name__ == '__main__':
    Bls24DeliveryTest().main()
