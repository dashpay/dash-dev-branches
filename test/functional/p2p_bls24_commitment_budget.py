#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a node asks the peers that connected to it for, of final commitments, where the bls24 deployment is active.

Sixteen commitments that nobody announced to it before, between one tip and the next. An announcement costs its
sender nothing, so a peer that announces many must not take that number from the others:
- one peer is asked for four at a tip, and what it announces beyond that is kept for it and asked for at the tips
  that follow, a peer at a time in turn: an announcement that was passed over is asked for one tip later, not never;
- a peer that was asked four times in a row and sent nothing has its address remembered, and is asked only for
  what the others leave. Four, because an honest peer is asked in vain too: for a commitment that was mined since,
  or that a better one of its quorum replaced.
Before the deployment is active every announcement is asked for, as on develop.
"""

import random

from test_framework.messages import CInv, msg_inv, msg_notfound
from test_framework.p2p import NetworkThread, P2PInterface, P2P_SERVICES
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

MSG_QUORUM_FINAL_COMMITMENT = 21
ACTIVATION = 300
PER_TIP = 16
PER_PEER = 4
# After this long a request that was not answered has run out (GETDATA_TX_INTERVAL)
REQUEST_SECONDS = 60


class Announcer(P2PInterface):
    """Connects from an address of its own, announces commitments that do not exist and records what it is asked
    for. It sends none."""
    def __init__(self, source):
        super().__init__()
        self.source = source
        self.asked = set()

    def peer_connect(self, *, services=P2P_SERVICES, send_version, dstaddr, dstport, net, timeout_factor, supports_v2_p2p, uacomment=None):
        assert not supports_v2_p2p
        self.peer_connect_helper(dstaddr, dstport, net, timeout_factor, uacomment)
        loop = NetworkThread.network_event_loop
        coroutine = loop.create_connection(lambda: self, host=dstaddr, port=dstport, local_addr=(self.source, 0))
        if send_version:
            self.peer_connect_send_version(services)
        return lambda: loop.call_soon_threadsafe(loop.create_task, coroutine)

    def on_getdata(self, message):
        self.asked.update(inv.hash for inv in message.inv if inv.type == MSG_QUORUM_FINAL_COMMITMENT)

    def announce(self, count=1):
        hashes = [random.getrandbits(256) for _ in range(count)]
        self.send_message(msg_inv([CInv(MSG_QUORUM_FINAL_COMMITMENT, h) for h in hashes]))
        self.sync_with_ping()
        return hashes

    def asked_of(self, hashes):
        self.sync_with_ping()
        return len(self.asked & set(hashes))


class CommitmentBudgetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-bls24activationheight={ACTIVATION}"]]

    def connect(self, last_byte):
        return self.nodes[0].add_p2p_connection(Announcer(f"127.0.0.{last_byte}"), supports_v2_p2p=False)

    def new_tip(self, *peers):
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        for peer in peers:
            peer.sync_with_ping()

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 10, sync_fun=self.no_op)
        flooder, honest = self.connect(2), self.connect(3)

        self.log.info("Before activation every announcement is asked for")
        junk = flooder.announce(PER_TIP)
        wanted = honest.announce()
        assert_equal(flooder.asked_of(junk), PER_TIP)
        assert_equal(honest.asked_of(wanted), 1)
        self.generate(node, ACTIVATION + 5 - node.getblockcount(), sync_fun=self.no_op)
        assert node.getdeploymentinfo()["deployments"]["bls24"]["active"]

        self.log.info("A peer that announces sixteen at every tip is asked for four of them, and another peer's one at the same tip")
        self.new_tip(flooder, honest)
        first = flooder.announce(PER_TIP)
        wanted = honest.announce()
        assert_equal(honest.asked_of(wanted), 1)
        assert_equal(flooder.asked_of(first), PER_PEER)
        # At the next tip its four are of what was kept for it at the tip before
        self.new_tip(flooder, honest)
        second = flooder.announce(PER_TIP)
        wanted = honest.announce()
        assert_equal(honest.asked_of(wanted), 1)
        assert_equal(flooder.asked_of(first), 2 * PER_PEER)
        assert_equal(flooder.asked_of(second), 0)

        self.log.info("It sent none of them: from then it is asked for what the others leave, of what was kept for it")
        self.bump_mocktime(REQUEST_SECONDS + 1)
        flooder.sync_with_ping()
        # The other peer of this test sends nothing either, so from here it is another one, at another address
        honest.peer_disconnect()
        honest.wait_for_disconnect()
        honest = self.connect(4)
        self.new_tip(flooder, honest)
        assert_equal(flooder.asked_of(first), 3 * PER_PEER)
        third = flooder.announce(PER_TIP)
        wanted = honest.announce(PER_PEER)
        assert_equal(flooder.asked_of(second + third), 0)
        assert_equal(honest.asked_of(wanted), PER_PEER)
        # The peer is still connected: it is not punished, it comes last
        assert flooder.is_connected

        self.log.info("Peers at five addresses use up a tip's number: the announcement of the peer that came after them is asked for at the next tip")
        many = [self.connect(10 + i) for i in range(5)]
        self.new_tip(flooder, honest, *many)
        junk = [peer.announce(PER_TIP) for peer in many]
        wanted = honest.announce()
        # Four went to the first peer, of what was kept for it, and four to each of three of these
        assert_equal([peer.asked_of(hashes) for peer, hashes in zip(many, junk)], [PER_PEER, PER_PEER, PER_PEER, 0, 0])
        assert_equal(honest.asked_of(wanted), 0)
        self.new_tip(flooder, honest, *many)
        assert_equal(honest.asked_of(wanted), 1)
        # One of each peer that has announcements kept, in turn, until the tip's number is used up
        assert all(peer.asked_of(hashes) >= 1 for peer, hashes in zip(many[3:], junk[3:]))
        assert_equal(sum(peer.asked_of(hashes) for peer, hashes in zip(many, junk)) + honest.asked_of(wanted),
                     3 * PER_PEER + PER_TIP)

        self.log.info("A peer that was asked once in vain is asked again at once: an honest peer is, for a commitment that was mined since")
        node.disconnect_p2ps()
        crowd = [self.connect(20 + i) for i in range(17)]
        self.new_tip(*crowd)
        once = [peer.announce() for peer in crowd]
        assert_equal([peer.asked_of(hashes) for peer, hashes in zip(crowd, once)], [1] * PER_TIP + [0])
        self.new_tip(*crowd)
        assert_equal(crowd[-1].asked_of(once[-1]), 1)
        self.bump_mocktime(REQUEST_SECONDS + 1)
        for peer in crowd:
            peer.sync_with_ping()
        self.new_tip(*crowd)
        again = [peer.announce() for peer in crowd[:PER_TIP]]
        assert_equal([peer.asked_of(hashes) for peer, hashes in zip(crowd, again)], [1] * PER_TIP)

        self.log.info("Seventeen peers that were asked four times and sent nothing announce more: a peer that has sent nothing wrong is asked at the same tip")
        self.new_tip(*crowd)
        more = [peer.announce(PER_PEER) for peer in crowd]
        for _ in range(4):
            self.new_tip(*crowd)
        assert_equal([peer.asked_of(hashes) for peer, hashes in zip(crowd, more)], [PER_PEER] * len(crowd))
        self.bump_mocktime(REQUEST_SECONDS + 1)
        for peer in crowd:
            peer.sync_with_ping()
        honest = self.connect(5)
        self.new_tip(honest, *crowd)
        twice = [peer.announce(2) for peer in crowd]
        wanted = honest.announce()
        assert_equal(sum(peer.asked_of(hashes) for peer, hashes in zip(crowd, twice)), 0)
        assert_equal(honest.asked_of(wanted), 1)
        # What was kept for them is asked for at the next tip, of which nobody else needs anything
        self.new_tip(honest, *crowd)
        assert_equal(sum(peer.asked_of(hashes) for peer, hashes in zip(crowd, twice)), PER_TIP)

        self.log.info("A peer that says it has none of what another peer was asked for says nothing of that peer")
        node.disconnect_p2ps()
        silent, accomplice = self.connect(40), self.connect(41)
        self.new_tip(silent, accomplice)
        asked = silent.announce(PER_PEER)
        assert_equal(silent.asked_of(asked), PER_PEER)
        accomplice.send_message(msg_notfound([CInv(MSG_QUORUM_FINAL_COMMITMENT, h) for h in asked]))
        accomplice.sync_with_ping()
        self.bump_mocktime(REQUEST_SECONDS + 1)
        silent.sync_with_ping()
        accomplice.sync_with_ping()
        # The four requests that ran out are the first peer's: it comes last, and the other does not
        self.new_tip(silent, accomplice)
        more = silent.announce(PER_PEER)
        wanted = accomplice.announce()
        assert_equal(silent.asked_of(more), 0)
        assert_equal(accomplice.asked_of(wanted), 1)

        self.log.info("A peer that the node chose is asked whatever the others have used up")
        outbound = node.add_outbound_p2p_connection(Announcer("127.0.0.1"), p2p_idx=5, connection_type="outbound-full-relay")
        outbound.asked = set()
        wanted = [random.getrandbits(256)]
        outbound.send_message(msg_inv([CInv(MSG_QUORUM_FINAL_COMMITMENT, wanted[0])]))
        assert_equal(outbound.asked_of(wanted), 1)


if __name__ == '__main__':
    CommitmentBudgetTest().main()
