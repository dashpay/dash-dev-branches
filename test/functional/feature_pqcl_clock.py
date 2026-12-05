#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The signer of ChainLock certificates (deployment "pqcl") and a clock that runs.

Every other test of the deployment gives its nodes a mock time, which stands still
and is read differently by the code that asks the peers what time it is. This one
does not: the node's clock is the system's, set forward and back while it runs
(setclockoffset), as a time source would set it.

- a clock that is set, back or forward, by minutes or by hours, again and again,
  costs a key nothing: the peers the node was connected to before answer after,
  or, when it has dropped them itself because they looked timed out, the peers it
  connects to next find its clock where the setting left it;
- a clock that was set forward and that the peers a node connects to then find
  right is what a process looks like that was resumed from a snapshot with its
  clock put right: the key gives its floor up;
- a clock that was not set and that those peers find behind is what such a
  process looks like with its clock left as it was: the same;
- peers that such a process has connected to before its clock is set right say
  where the clock is, like any others: that they were there before says nothing;
- a node that asks no peer (-pqclfloorpeers=0) takes a clock that is set forward
  by more than a cycle of blocks for a process that was resumed;
- the clocks of all nodes set forward at once, by a fault of what gives them the
  time, cost every member its floor: its peers' clocks are then ahead of where
  its own would be had it alone been set. At once where the setting is longer
  than a connection may be silent and the member's connections are closed for
  it (the nodes run with a -peertimeout under which they are, as off this
  framework), and otherwise when the peers the node chose have been replaced.
  Set back at once, they cost nothing.
"""

import re
import signal
import time

from test_framework.messages import msg_ping
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    force_finish_mnsync,
)

ACTIVATION = 20
#: Seconds between blocks: two of them are what a clock may be behind, or be set by, unnoticed
SPACING = 150
#: Blocks one attestation quorum of the chain serves
CYCLE = 8
FLOOR_PEERS = 2
#: Seconds after which a node looks at whether a connection has timed out, as off this framework
PEER_TIMEOUT = 60
#: Seconds for which a connection may be silent
CONNECTION_TIMEOUT = 20 * 60
GIVEN_UP = "No key attests a new height until it has a new floor"


class QuietPeer(P2PInterface):
    """A peer that can stop answering: what is at the other end of a connection that a
    process resumed from a snapshot has of its earlier self. Such a connection goes on
    looking alive for as long as what had arrived on it is read; here, for as long as the
    peer says something of its own (speak)."""
    def __init__(self):
        super().__init__()
        self.gone = False

    def on_ping(self, message):
        if not self.gone:
            super().on_ping(message)

    def speak(self):
        self.send_message(msg_ping(nonce=1))


class PQCLClockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 4
        self.setup_clean_chain = True
        self.disable_mocktime = True
        self.extra_args = [[f"-pqclactivationheight={ACTIVATION}", "-debug=pqcl", f"-pqclfloorpeers={FLOOR_PEERS}"]
                           for _ in range(self.num_nodes)]

    def setup_network(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        for i in range(1, self.num_nodes):
            self.start_node(i)
        # A signer runs on a node that is a masternode's
        self.extra_args[0].append(f"-masternodeblsprivkey={self.nodes[1].bls('generate')['secret']}")
        self.start_node(0)
        for i in range(1, self.num_nodes):
            self.connect_nodes(0, i)

    def status(self):
        return self.nodes[0].pqcl("status")

    def new_key(self):
        """A key that has a floor to lose"""
        key_id = self.nodes[0].pqcl("keygen", "mldsa65")["keyId"]
        assert_equal(self.floor(key_id), 0)
        return key_id

    def floor(self, key_id):
        return next(key for key in self.nodes[0].pqcl("listkeys") if key["keyId"] == key_id).get("floor")

    def set_clock(self, offset):
        """Sets the member's clock and waits until its signer has looked at it and waits for nobody."""
        self.nodes[0].setclockoffset(offset)

        def settled():
            status = self.status()
            return abs(status.get("signerClockOffset", 10**9) + offset) <= 3 and "signerWaits" not in status
        self.wait_until(settled, timeout=60)

    def peer_with_clock(self, ahead, peer=None):
        """A peer whose clock is this many seconds ahead of the system's"""
        peer = peer or P2PInterface()
        send_version = peer.peer_connect_send_version

        def send_version_with_its_clock(services):
            send_version(services)
            peer.on_connection_send_msg.nTime = int(time.time()) + ahead
        peer.peer_connect_send_version = send_version_with_its_clock
        return peer

    def set_every_clock(self, offset):
        for node in self.nodes:
            node.setclockoffset(offset)

    def settled(self, reading=None):
        """The signer has every peer, waits for nobody and, if asked, finds its clock this many
        seconds behind theirs."""
        status = self.status()
        if status.get("signerPeers") != self.num_nodes - 1 or "signerWaits" in status:
            return False
        return reading is None or abs(status.get("signerClockOffset", 10**9) - reading) <= 3

    def wait_settled(self, reading=None):
        try:
            self.wait_until(lambda: self.settled(reading), timeout=60)
        except AssertionError:
            self.log.error(f"The signer does not settle: {self.status()} {self.nodes[0].getpeerinfo()}")
            raise

    def replace_peers(self):
        """The member's outbound peers are replaced by others, whose clocks are the same nodes'"""
        for i in range(1, self.num_nodes):
            self.disconnect_nodes(0, i)
        for i in range(1, self.num_nodes):
            self.connect_nodes(0, i)

    def wait_for_jump(self, seconds):
        """The signer has seen its clock set by about this much and waits for somebody to say what that was."""
        def waits():
            found = re.search(r"the clock was set by (-?\d+) seconds", self.status().get("signerWaits", ""))
            return found is not None and abs(int(found.group(1)) - seconds) <= 2
        self.wait_until(waits, timeout=60)

    def run_test(self):
        node = self.nodes[0]
        self.generate(self.nodes[1], ACTIVATION + 5)
        key_id = self.new_key()
        self.wait_until(lambda: self.status().get("signerPeers") == 3 and "signerClockOffset" in self.status())
        assert_equal(abs(self.status()["signerClockOffset"]) <= 3, True)

        self.log.info("Whoever gives a member the time sets its clock back and right again: it keeps its floor")
        with node.assert_debug_log([], unexpected_msgs=[GIVEN_UP]):
            for _ in range(3):
                self.set_clock(-(2 * SPACING + 60))
                self.set_clock(0)
            assert_equal(self.floor(key_id), 0)

        self.log.info("The same in steps that are too small to wait for anybody")
        with node.assert_debug_log([], unexpected_msgs=[GIVEN_UP]):
            for offset in (-200, -400, -600, -800, -600, -400, -200, 0):
                self.set_clock(offset)
            assert_equal(self.floor(key_id), 0)

        self.log.info("Set forward by hours with its connections gone: the peers it connects to next say that this is all")
        # A node whose clock goes forward by more than a connection's timeout drops, within a
        # second, every connection on which nothing came and went in that second: most of them.
        hours = 4 * 60 * 60
        with node.assert_debug_log([], unexpected_msgs=[GIVEN_UP]):
            node.setnetworkactive(False)
            self.wait_until(lambda: self.status()["signerPeers"] == 0, timeout=60)
            node.setclockoffset(hours)
            self.wait_for_jump(hours)
            assert_equal(self.floor(key_id), 0)
            node.setnetworkactive(True)
            for i in range(1, self.num_nodes):
                self.connect_nodes(0, i)
            self.wait_until(lambda: self.status()["signerPeers"] == 3 and "signerWaits" not in self.status(), timeout=60)
            assert_equal(abs(self.status()["signerClockOffset"] + hours) <= 3, True)
            # Held there, and set back: that the connections it has now see through
            time.sleep(6)
            self.set_clock(0)
            assert_equal(self.floor(key_id), 0)

        self.log.info("A process that was resumed from a snapshot, its clock set right: the peers it connects to find it right")
        # Its clock was the snapshot's, behind by the snapshot's age, and nobody knew. Set
        # forward by that much it is right, which is behind where such a setting leaves a
        # clock that was right before. Here the system's clock is the snapshot's.
        age = 2 * SPACING + 120
        node.setnetworkactive(False)
        self.wait_until(lambda: self.status()["signerPeers"] == 0, timeout=60)
        node.setclockoffset(age)
        self.wait_for_jump(age)
        assert_equal(self.floor(key_id), 0)
        node.setnetworkactive(True)
        with node.assert_debug_log(["behind the clocks of the outbound peers it has connected to", GIVEN_UP], timeout=60):
            for p2p_idx in range(FLOOR_PEERS):
                node.add_outbound_p2p_connection(self.peer_with_clock(age), p2p_idx=p2p_idx)
        assert_equal(self.floor(key_id), None)

        self.log.info("With its clock left as it was, the peers it connects to say that it is behind")
        key_id = self.new_key()
        behind = 2 * SPACING + 100
        node.disconnect_p2ps()
        self.wait_until(lambda: self.status()["signerPeers"] == 0, timeout=60)
        with node.assert_debug_log(["behind the clocks of the outbound peers it has connected to", GIVEN_UP], timeout=60):
            for p2p_idx in range(FLOOR_PEERS):
                node.add_outbound_p2p_connection(self.peer_with_clock(age + behind), p2p_idx=FLOOR_PEERS + p2p_idx)
        assert_equal(self.floor(key_id), None)
        assert_equal(abs(self.status()["signerClockOffset"] - behind) <= 3, True)
        # A clock that stays as wrong as it is says nothing new, to these peers or to others
        key_id = self.new_key()
        with node.assert_debug_log([], unexpected_msgs=[GIVEN_UP]):
            node.add_outbound_p2p_connection(self.peer_with_clock(age + behind), p2p_idx=2 * FLOOR_PEERS)
            time.sleep(12)
            assert_equal(self.floor(key_id), 0)

        self.log.info("A snapshot that has peers again before its clock is set right: they say where the clock is")
        # A clock that is right, and three peers that find it so
        node.disconnect_p2ps()
        self.wait_until(lambda: self.status()["signerPeers"] == 0, timeout=60)
        node.setclockoffset(0)
        earlier = [node.add_outbound_p2p_connection(self.peer_with_clock(0, QuietPeer()), p2p_idx=p2p_idx)
                   for p2p_idx in range(3)]
        self.wait_until(lambda: self.status()["signerPeers"] == 3 and "signerWaits" not in self.status(), timeout=60)
        key_id = self.new_key()
        time.sleep(6)
        assert_equal(self.floor(key_id), 0)
        # The process is resumed from a snapshot of some minutes ago: nobody is at the other
        # end of its connections, which look alive to it for a while. Its clock is the
        # snapshot's, so the peers it connects to now find it behind, and are outnumbered at
        # first. Then its machine sets the clock right. The new peers were there before that
        # and answer after it, as the peers of a process that ran on do. What they say is that
        # the clock is behind where such a setting would have left a clock that was right.
        # The connections of before look alive all the while and answer no ping: by their
        # readings, which moved with the setting, the clock is where it should be.
        with node.assert_debug_log(["behind the clocks of the outbound peers it has connected to", GIVEN_UP]):
            def speak():
                for peer in earlier:
                    peer.speak()
            for peer in earlier:
                peer.gone = True
            for p2p_idx in range(FLOOR_PEERS):
                speak()
                node.add_outbound_p2p_connection(self.peer_with_clock(age), p2p_idx=3 + p2p_idx)
            speak()
            node.setclockoffset(age)
            for _ in range(40):
                if self.floor(key_id) is None:
                    break
                speak()
                time.sleep(1)
        assert_equal(self.floor(key_id), None)

        self.log.info("A node that asks no peer takes a clock set forward by more than a cycle for a snapshot that was resumed")
        node.disconnect_p2ps()
        self.restart_node(0, extra_args=[arg for arg in self.extra_args[0] if not arg.startswith("-pqclfloorpeers")] +
                          ["-pqclfloorpeers=0"])
        key_id = self.new_key()
        with node.assert_debug_log([], unexpected_msgs=[GIVEN_UP]):
            node.setclockoffset(CYCLE * SPACING - 60)
            time.sleep(7)
            assert_equal(self.floor(key_id), 0)
        with node.assert_debug_log(["this node was not running, or its clock was set", GIVEN_UP], timeout=60):
            node.setclockoffset(2 * CYCLE * SPACING)
        assert_equal(self.floor(key_id), None)

        self.log.info("Every clock set forward at once by more than a connection may be silent: the connections made after it say that the member is behind")
        # What a fault of a time service does that all hosts use. The framework starts its
        # nodes with a -peertimeout under which no connection ever times out; these look at
        # their connections as nodes do, by the clock that is set.
        for i in range(self.num_nodes):
            self.restart_node(i, extra_args=self.extra_args[i] + [f"-peertimeout={PEER_TIMEOUT}", "-debug=net"])
            # A node that is still fetching the masternode data drops the peer it has it from
            force_finish_mnsync(self.nodes[i])
        everyone = list(range(1, self.num_nodes))
        for i in everyone:
            self.connect_nodes(0, i)
        key_id = self.new_key()
        self.wait_settled()
        step = CONNECTION_TIMEOUT + 10 * 60
        expected = ["behind the clocks of the outbound peers it has connected to",
                    "or its peers' clocks were set forward with its own", GIVEN_UP]
        # A node looks at its connections once a second and closes those on which nothing was
        # sent and received for longer than they may be silent, by the clock that was set. By
        # the same clock it finds every ping due: a connection on which the ping is answered
        # before the node looks stays. Here no answer comes in time, as from peers that are
        # far away or busy: they are held up for that moment.
        with node.assert_debug_log([f"timeout: {step // 100}"] + expected, timeout=60):
            try:
                for peer in self.nodes[1:]:
                    peer.process.send_signal(signal.SIGSTOP)
                node.setclockoffset(step)
                self.wait_until(lambda: node.getconnectioncount() == 0, timeout=30)
            finally:
                for peer in self.nodes[1:]:
                    peer.process.send_signal(signal.SIGCONT)
            for peer in self.nodes[1:]:
                peer.setclockoffset(step)
            # The nodes find each other again
            for i in everyone:
                self.connect_nodes(0, i)
        assert_equal(self.floor(key_id), None)
        self.wait_settled(reading=0)

        self.log.info("By less than that: the connections of before say nothing against it, the peers that replace them do")
        key_id = self.new_key()
        step += CONNECTION_TIMEOUT // 2
        with node.assert_debug_log([], unexpected_msgs=[GIVEN_UP, "socket sending timeout"]):
            self.set_every_clock(step)
            # What the member knows of its peers' clocks it read before, and carries
            self.wait_settled(reading=-(CONNECTION_TIMEOUT // 2))
            time.sleep(6)
            assert_equal(self.floor(key_id), 0)
        with node.assert_debug_log(expected, timeout=60):
            self.replace_peers()
        assert_equal(self.floor(key_id), None)
        self.wait_settled(reading=0)

        self.log.info("Every clock set back at once costs nothing, with the peers of before or with others")
        key_id = self.new_key()
        with node.assert_debug_log([], unexpected_msgs=[GIVEN_UP]):
            self.set_every_clock(step - CONNECTION_TIMEOUT // 2)
            self.wait_settled(reading=CONNECTION_TIMEOUT // 2)
            self.replace_peers()
            self.wait_settled(reading=0)
            time.sleep(12)
            assert_equal(self.floor(key_id), 0)


if __name__ == '__main__':
    PQCLClockTest().main()
