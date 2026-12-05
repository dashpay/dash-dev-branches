#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The signer of ChainLock certificates (deployment "pqcl") against what happens to its node.

One run per signature scheme (--scheme=mldsa65 or --scheme=xmss):

- a member that restarts attests no height it may have attested before: its
  restart floor lies a cycle above every block the node ever connected;
- headers a peer sends, of blocks the node never connected, do not move that
  floor by more than a cycle, with the journal or without it;
- a member started from a copy of its whole data directory does not take the
  tip of that copy for the network's: it sets its floor once it has caught up,
  above everything it attested since the copy was made;
- nor does it take one peer's word for where the network is: a single peer
  that feeds it a recent-looking chain of its own gets no floor out of it;
- a member whose clock jumps by more than a cycle of blocks was not running in
  between (a machine put back to a snapshot): it forgets its floor and waits
  for a new one, as after a restart;
- so does a member whose clock is brought forward a little at a time, which
  shows no jump: it had no peers of its own choosing to vouch for the time in
  between, or the peers it connects to have clocks that are ahead of its own;
- a member that hears from no peer of its own choosing attests no new height,
  and goes on with the floor it has when one is back;
- a member whose clock is ahead finds every tip old and says so;
- a second node that runs with a copy of a member's key is found out when what
  it attested arrives, and the key stops attesting there.
"""

import shutil
import time

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import (
    CBlockHeader,
    CInv,
    MSG_PQCL_ATT,
    msg_getdata,
    msg_headers,
    msg_pqclatt,
)
from test_framework.p2p import P2PInterface
from test_framework.pqcl import PQCLTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    force_finish_mnsync,
)

QUORUM_SIZE = 4
THRESHOLD = 3
CYCLE = 8
ACTIVATION = 330
ENFORCE_HEIGHT = ACTIVATION + 40
PUSHED_HEADERS = 40
#: Seconds between blocks on a real network
SPACING = 150
SPORK_OFF = 4070908800


class AttestationPeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.attestations = []
        self.requested = set()

    def on_inv(self, message):
        """Asks for nothing by itself."""

    def on_pqclatt(self, message):
        self.attestations.append(message)

    def on_getdata(self, message):
        for inv in message.inv:
            self.requested.add(inv.hash)


class PQCLSignerTest(PQCLTestFramework):
    CYCLE = CYCLE

    def set_test_params(self):
        # node 0: controller and miner. node 1: a plain full node. 5 masternodes.
        self.set_dash_test_params(7, 5)

    def setup_network(self):
        args = [
            f"-pqclactivationheight={ACTIVATION}",
            f"-pqclparams={self.options.scheme}:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{ENFORCE_HEIGHT}",
            "-debug=pqcl",
        ]
        for extra in self.extra_args:
            extra.extend(args)
        super().setup_network()

    def mine_to(self, height):
        while self.nodes[0].getblockcount() < height:
            self.mine(min(40, height - self.nodes[0].getblockcount()))

    def key_info(self, mn, key_id=None, node=None):
        key_id = key_id or self.registered_key(mn)["keyId"]
        return next(key for key in (node or mn.get_node(self)).pqcl("listkeys") if key["keyId"] == key_id)

    def set_aside(self, nodes):
        """Masternodes open quorum connections to each other on their own. Where a member is to
        have the peers the test gives it and no other, the rest of them are off the network."""
        for node in nodes:
            node.setnetworkactive(False)
        for node in nodes:
            self.wait_until(lambda: node.getconnectioncount() == 0)

    def bring_back(self, nodes):
        for node in nodes:
            node.setnetworkactive(True)
            for other in (0, self.plain.index):
                self.connect_running(node.index, other)

    def restart_member(self, mn, before_start=None, connect=True, extra_args=None):
        self.stop_node(mn.nodeIdx)
        if before_start:
            before_start()
        self.start_masternode(mn, extra_args=extra_args)
        node = mn.get_node(self)
        force_finish_mnsync(node)
        if connect:
            for other in (0, self.plain.index):
                self.connect_running(mn.nodeIdx, other)
            self.sync_blocks()
        return node

    def wait_for_floor(self, mn, max_blocks=3):
        """The floor is set when the member first finds itself in a quorum after its restart."""
        for _ in range(max_blocks + 1):
            info = self.key_info(mn)
            if "floor" in info:
                return info
            self.mine(1)
        raise AssertionError("no restart floor was set")

    def run_test(self):
        node0 = self.nodes[0]
        self.plain = self.plain_node()
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, self.plain.index)
        self.fee_addr = node0.getnewaddress()
        for _ in range(8):
            node0.sendtoaddress(self.fee_addr, 1)
        self.mine_transactions()
        node0.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node0.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        node0.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()

        self.log.info("Until the deployment is in force a masternode that has a key asks its peers nothing")
        assert_greater_than(ACTIVATION - 1, node0.getblockcount())
        early = self.mninfo[-1].get_node(self)
        early.pqcl("keygen", self.options.scheme, 10)
        witness = self.stand_by(early)
        for _ in range(2):
            witness.sync_with_ping()
        pings = witness.message_count["ping"]
        for _ in range(4):
            early.mockscheduler(5)
            witness.sync_with_ping()
        assert_equal(witness.message_count["ping"], pings)
        early.disconnect_p2ps()

        self.mine_to(ACTIVATION)
        # As many keys as the quorum has seats: the members are the same in every cycle
        for mn in self.mninfo[:QUORUM_SIZE]:
            self.register_key(mn)
        self.mine_transactions()
        self.mine_to(ENFORCE_HEIGHT + 2 * CYCLE)
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested())
        members = [m["proTxHash"] for m in node0.pqcl("quorum")["members"]]
        seated = [mn for mn in self.mninfo if mn.proTxHash in members]
        assert_equal(len(seated), QUORUM_SIZE)

        self.log.info("A peer sends headers of blocks that will never be connected; members restart, one without its journal")
        # Enough of them to stop certificates: one more than the quorum can do without
        targets = seated[:QUORUM_SIZE - THRESHOLD + 1]
        tip_hash = node0.getbestblockhash()
        tip_height = node0.getblockcount()
        tip_time = node0.getblock(tip_hash)["time"]
        headers = []
        prev = int(tip_hash, 16)
        for i in range(PUSHED_HEADERS):
            block = create_block(prev, create_coinbase(tip_height + 1 + i), tip_time + 1 + i, version=0x20000000)
            block.solve()
            headers.append(CBlockHeader(block))
            prev = block.sha256
        pushed_top = tip_height + PUSHED_HEADERS
        for mn in targets:
            node = mn.get_node(self)
            peer = node.add_p2p_connection(P2PInterface())
            peer.send_and_ping(msg_headers(headers))
            assert_equal(node.getblockheader(headers[-1].hash)["height"], pushed_top)
            node.disconnect_p2ps()
            # Not a branch the node would wait on: headers in its block index and no more
            node.invalidateblock(headers[0].hash)
        for n, mn in enumerate(targets):
            journal = self.key_dir(mn.get_node(self), self.registered_key(mn)["keyId"]) / "journal.dat"
            node = self.restart_member(mn, journal.unlink if n == 1 else None)
            assert (pushed_top, "headers-only") in [(tip["height"], tip["status"]) for tip in node.getchaintips()]
        self.mine(1)
        for n, mn in enumerate(targets):
            info = self.wait_for_floor(mn)
            tip = node0.getblockcount()
            self.log.info(f"member {mn.proTxHash[:8]}: floor {info['floor']}, tip {tip}, highest header {pushed_top}, "
                          f"journal {'lost' if info['journalLost'] else 'kept'}")
            assert_equal(info["journalLost"], n == 1)
            # A cycle above what the node connected, and at most a cycle more for the headers
            assert_greater_than(info["floor"], tip)
            assert_greater_than(tip + 2 * CYCLE + 2, info["floor"])
            assert_greater_than(pushed_top, info["floor"])
        self.log.info("They attest again within two cycles, long before the height the peer named")
        resumed = self.mine_until_attested(max_blocks=3 * CYCLE)
        assert_greater_than(pushed_top - CYCLE, node0.getblock(resumed)["height"])
        self.wait_for_chainlocked_block_all_nodes(resumed)
        # The two may have set their floors a block apart, and a certificate needs one of them
        while node0.getblockcount() < max(self.key_info(mn)["floor"] for mn in targets):
            self.mine(1)
        for mn in targets:
            self.wait_until(lambda: self.key_info(mn).get("highestAttestedHeight", -1) >= self.key_info(mn)["floor"], timeout=30)
        self.log.info("The headers are still in the block index after another restart, and still do not count")
        self.restart_member(targets[0])
        self.mine(1)
        info = self.wait_for_floor(targets[0])
        assert_greater_than(node0.getblockcount() + 2 * CYCLE + 2, info["floor"])

        self.log.info("Without such headers the floor is one cycle above the tip")
        clean = seated[-1]
        before = self.key_info(clean)
        assert_greater_than(before["attestedHeights"], 0)
        self.restart_member(clean)
        restart_tip = node0.getblockcount()
        self.mine(1)
        info = self.wait_for_floor(clean)
        # One cycle above the tip the member had when it set the floor, and no header moved it
        assert_greater_than(info["floor"], restart_tip + CYCLE)
        assert_greater_than(node0.getblockcount() + 2 + CYCLE, info["floor"])
        assert_greater_than(info["floor"], before["highestAttestedHeight"])
        assert_equal(info["attestedHeights"], before["attestedHeights"])
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested(max_blocks=3 * CYCLE))

        self.log.info("A member is put back on a copy of its data directory that is a day of blocks old")
        restored = clean
        node = restored.get_node(self)
        datadir = node.datadir_path / self.chain
        backup = node.datadir_path / "copy-of-the-day-before"
        self.stop_node(restored.nodeIdx)
        shutil.copytree(datadir, backup)
        copy_height = node0.getblockcount()
        self.restart_member(restored)
        # Blocks at the pace of a real network, so that the copy's tip is as old as it would be
        blocks_since = 4 * CYCLE
        for _ in range(blocks_since):
            self.bump_mocktime(SPACING)
            self.generate(node0, 1, sync_fun=self.sync_blocks)
        self.wait_until(lambda: self.key_info(restored)["highestAttestedHeight"] > copy_height + 2 * CYCLE, timeout=30)
        attested_since_copy = self.key_info(restored)["highestAttestedHeight"]
        self.stop_node(restored.nodeIdx)
        shutil.rmtree(datadir)
        shutil.copytree(backup, datadir)

        self.log.info("Started on it, alone, it does not take the copy's tip for the network's")
        masternodes = [mn.get_node(self) for mn in self.mninfo if mn != restored]
        self.set_aside(masternodes)
        node = self.restart_member(restored, connect=False)
        assert_equal(node.getblockcount(), copy_height)
        self.wait_until(lambda: "waiting for a recent block" in node.pqcl("status").get("signer", ""), timeout=30)
        info = self.key_info(restored, node=node)
        assert "floor" not in info, info
        assert_greater_than(copy_height + 1, info["highestAttestedHeight"])
        self.log.info("Back on the network, its floor lies above everything it attested since the copy was made")
        self.bring_back(masternodes)
        for other in (0, self.plain.index):
            self.connect_running(restored.nodeIdx, other)
        self.sync_blocks()
        self.bump_mocktime(SPACING)
        self.generate(node0, 1, sync_fun=self.sync_blocks)
        info = self.wait_for_floor(restored)
        assert_greater_than(info["floor"], attested_since_copy)
        assert_greater_than(info["floor"], copy_height + blocks_since)
        # Nothing was attested again on the way up
        assert_greater_than(copy_height + 1, info["highestAttestedHeight"])
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested(max_blocks=3 * CYCLE))

        self.log.info("Put back on the copy again, it is fed a chain by the one peer it has")
        # The peer builds on the copy's tip, with block times that reach the present: to the
        # member that chain is recent, and it is all the member is told. Two peers of its own
        # choosing have to say where the network is before the member believes it.
        for _ in range(3 * CYCLE):
            if self.key_info(restored)["highestAttestedHeight"] > info["floor"]:
                break
            self.mine(1)
        attested_since_copy = max(attested_since_copy, self.key_info(restored)["highestAttestedHeight"])
        network_tip = node0.getblockcount()
        # The peer is a node on the same copy, without the key: it knows of no later certificate
        # that would keep it from building there. It is no masternode: a connection to a
        # masternode's address that does not authenticate as that masternode is dropped.
        feeder = self.plain
        feeder_datadir = feeder.datadir_path / self.chain
        feeder_own = feeder.datadir_path / "own"
        self.stop_node(feeder.index)
        self.stop_node(restored.nodeIdx)
        bystanders = [mn.get_node(self) for mn in self.mninfo if mn != restored]
        self.set_aside(bystanders)
        feeder_datadir.rename(feeder_own)
        shutil.copytree(backup, feeder_datadir)
        shutil.rmtree(feeder_datadir / "pqcl" / "keys")
        shutil.rmtree(datadir)
        shutil.copytree(backup, datadir)
        self.start_node(feeder.index)
        assert_equal(feeder.getblockcount(), copy_height)
        fed = 2 * CYCLE
        self.generate(feeder, fed, sync_fun=self.no_op)
        node = self.restart_member(restored, connect=False, extra_args=["-pqclfloorpeers=2"])
        self.connect_running(restored.nodeIdx, feeder.index)
        self.sync_blocks([node, feeder])
        assert_equal(node.getblockcount(), copy_height + fed)
        assert_greater_than(network_tip, copy_height + fed + CYCLE)
        # More blocks from the peer: the member has a recent tip and one peer that vouches for it
        for _ in range(CYCLE + 2):
            self.bump_mocktime(1, nodes=[node, feeder])
            self.generate(feeder, 1, sync_fun=lambda: self.sync_blocks([node, feeder]))
        self.wait_until(lambda: "waiting for 2 outbound peers" in node.pqcl("status").get("signer", ""), timeout=30)
        assert "(1 have" in node.pqcl("status")["signer"]
        fed_info = self.key_info(restored, node=node)
        assert "floor" not in fed_info, fed_info
        assert_greater_than(copy_height + 1, fed_info["highestAttestedHeight"])
        # A second peer, which has the network's chain: the member follows it. The first peer has
        # announced nothing of that chain, so it is one peer again, and still no floor.
        self.connect_running(restored.nodeIdx, 0)
        self.sync_blocks([node, node0])
        self.bump_mocktime(SPACING, nodes=[n for n in self.nodes if n.index != feeder.index])
        self.generate(node0, 1, sync_fun=lambda: self.sync_blocks([node, node0]))
        # What the signer says of this tip, not of an earlier one
        self.wait_until(lambda: node.pqcl("status")["signerHeight"] == node.getblockcount(), timeout=30)
        assert "waiting for 2 outbound peers" in node.pqcl("status")["signer"]
        assert "floor" not in self.key_info(restored, node=node)
        # With the network back there are two and more that say where it is
        self.stop_node(feeder.index)
        shutil.rmtree(feeder_datadir)
        feeder_own.rename(feeder_datadir)
        self.start_node(feeder.index)
        force_finish_mnsync(feeder)
        self.connect_running(feeder.index, 0)
        self.bring_back(bystanders)
        self.connect_running(restored.nodeIdx, self.plain.index)
        self.sync_blocks()
        self.bump_mocktime(SPACING)
        self.generate(node0, 1, sync_fun=self.sync_blocks)
        info = self.wait_for_floor(restored)
        assert_greater_than(info["floor"], attested_since_copy)
        assert_greater_than(copy_height + 1, info["highestAttestedHeight"])
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested(max_blocks=3 * CYCLE))

        self.log.info("A member's clock jumps by more than a cycle of blocks: it was not running in between")
        # A machine put back to a snapshot, memory and disk: the process goes on where the
        # snapshot was taken, with the journal and the floor of that moment, and nothing in it
        # says so until its clock is put right. Here the member's clock stands still and its
        # network is off while the others go on; then the clock is set and the network returns.
        suspended = seated[2]
        node = suspended.get_node(self)
        self.wait_until(lambda: "floor" in self.key_info(suspended), timeout=30)
        before = self.key_info(suspended)
        self.isolate_node(node.index)
        others = [n for n in self.nodes if n.index != node.index]
        missed = 2 * CYCLE
        for _ in range(missed):
            self.bump_mocktime(SPACING, nodes=others)
            self.generate(node0, 1, sync_fun=lambda: self.sync_blocks(others))
        assert_equal(self.key_info(suspended)["floor"], before["floor"])
        with node.assert_debug_log(["this node was not running, or its clock was set"], timeout=30):
            self.bump_mocktime(1)
        assert "floor" not in self.key_info(suspended)
        node.setnetworkactive(True)
        for other in (0, self.plain.index):
            self.connect_running(node.index, other)
        self.sync_blocks()
        # What its earlier self attested in the meantime is not in its journal: it attests none
        # of the blocks it catches up with, and nothing below a floor a cycle above the tip
        self.bump_mocktime(SPACING)
        self.generate(node0, 1, sync_fun=self.sync_blocks)
        info = self.wait_for_floor(suspended)
        assert_greater_than(info["floor"], node0.getblockcount() - 2 + CYCLE)
        assert_greater_than(info["floor"], before["highestAttestedHeight"] + missed)
        assert_equal(info["highestAttestedHeight"], before["highestAttestedHeight"])
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested(max_blocks=3 * CYCLE))

        def fall_behind(mn):
            """The member's network is off and its clock stands still while the others go on.
            Returns its key as it was, and its clock."""
            node = mn.get_node(self)
            self.wait_until(lambda: "floor" in self.key_info(mn), timeout=30)
            before = self.key_info(mn)
            self.isolate_node(node.index)
            others = [n for n in self.nodes if n.index != node.index]
            member_time = self.mocktime
            for _ in range(2 * CYCLE):
                self.bump_mocktime(SPACING, nodes=others)
                self.generate(node0, 1, sync_fun=lambda: self.sync_blocks(others))
            assert_equal(self.key_info(mn)["floor"], before["floor"])
            return before, member_time

        def slew(node, member_time):
            """The clock is brought forward to the others' in steps of half a cycle of block
            intervals, with a look of the signer after each: no look sees a jump."""
            with node.assert_debug_log([], unexpected_msgs=["this node was not running, or its clock was set"]):
                while member_time < self.mocktime:
                    member_time = min(member_time + CYCLE * SPACING // 2, self.mocktime)
                    node.setmocktime(member_time)
                    node.mockscheduler(5)
                    time.sleep(1)

        def no_floor_of_before(mn):
            """The floor is gone, or is the one the member got since: a cycle above the tip it has now."""
            return self.key_info(mn).get("floor", node0.getblockcount() + CYCLE + 1) > node0.getblockcount() + CYCLE

        def back_with_a_new_floor(mn, before):
            self.sync_blocks()
            assert no_floor_of_before(mn)
            self.bump_mocktime(SPACING)
            self.generate(node0, 1, sync_fun=self.sync_blocks)
            info = self.wait_for_floor(mn)
            assert_greater_than(info["floor"], node0.getblockcount() - 2 + CYCLE)
            assert_greater_than(info["floor"], before["highestAttestedHeight"] + 2 * CYCLE)
            assert_equal(info["highestAttestedHeight"], before["highestAttestedHeight"])
            self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested(max_blocks=3 * CYCLE))

        self.log.info("The clock is brought forward a little at a time while the member has no peers")
        # What a time daemon does that slews: no two looks at the clock are a cycle apart. For
        # the time the member had no peer of its own choosing, it has its own clock's word
        # alone that it was running, and that is the clock a snapshot brings back.
        suspended = seated[3]
        node = suspended.get_node(self)
        before, member_time = fall_behind(suspended)
        slew(node, member_time)
        assert_equal(self.key_info(suspended)["floor"], before["floor"])
        with node.assert_debug_log(["outbound peers answered: for that time nothing but this node's own clock"], timeout=30):
            node.setnetworkactive(True)
            for other in (0, self.plain.index):
                self.connect_running(node.index, other)
        back_with_a_new_floor(suspended, before)

        self.log.info("The clock is brought forward a little at a time after the member is back on the network")
        # Then the peers it connects to say what its own clock does not: theirs are ahead
        suspended = seated[2]
        node = suspended.get_node(self)
        before, member_time = fall_behind(suspended)
        with node.assert_debug_log(["behind the clocks of the outbound peers it has connected to"], timeout=30):
            node.setnetworkactive(True)
            for other in (0, self.plain.index):
                self.connect_running(node.index, other)
        assert_equal(node.pqcl("status")["signerClockOffset"], self.mocktime - member_time)
        assert no_floor_of_before(suspended)
        slew(node, member_time)
        back_with_a_new_floor(suspended, before)
        # The peers that said so have had their say: the new floor stands while they are its peers
        assert "floor" in self.key_info(suspended)

        self.log.info("A member that no peer of its own choosing answers attests no new height")
        alone = seated[2]
        node = alone.get_node(self)
        while self.key_info(alone)["floor"] > node0.getblockcount():
            self.mine(1)
        self.wait_until(lambda: self.key_info(alone)["highestAttestedHeight"] == node0.getblockcount(), timeout=30)
        before = self.key_info(alone)
        bystanders = [mn.get_node(self) for mn in self.mninfo if mn != alone]
        self.set_aside(bystanders + [self.plain, node])
        # Node 0 chooses the member: to the member that is a peer it did not choose
        node.setnetworkactive(True)
        self.connect_running(0, node.index)
        self.bump_mocktime(SPACING, nodes=[node0, node])
        self.generate(node0, 1, sync_fun=lambda: self.sync_blocks([node0, node]))
        self.wait_until(lambda: "waiting for 1 outbound peers that answer" in node.pqcl("status").get("signer", ""),
                        timeout=30)
        status = node.pqcl("status")
        assert_equal((status["signerPeers"], status["signerHeight"]), (0, node0.getblockcount()))
        assert_equal(self.key_info(alone), before)
        # With a peer of its own it goes on where it was: it has not been away for a cycle. The
        # tip that came while it waited is attested when the wait ends, without another block
        self.plain.setnetworkactive(True)
        self.connect_running(node.index, self.plain.index)
        self.wait_until(lambda: self.key_info(alone)["highestAttestedHeight"] == node0.getblockcount(), timeout=30)
        assert_equal(self.key_info(alone)["attestedHeights"], before["attestedHeights"] + 1)
        assert "waiting" not in node.pqcl("status").get("signer", "")
        self.bump_mocktime(SPACING, nodes=[node0, node])
        self.generate(node0, 1, sync_fun=lambda: self.sync_blocks([node0, node]))
        self.wait_until(lambda: self.key_info(alone)["highestAttestedHeight"] == node0.getblockcount(), timeout=30)
        assert_equal(self.key_info(alone)["attestedHeights"], before["attestedHeights"] + 2)
        assert_equal(self.key_info(alone)["floor"], before["floor"])
        self.connect_running(self.plain.index, 0)
        # The clocks of the nodes that were set aside are where they were two blocks ago: a member
        # that came back so would find its peers' clocks ahead of its own, and may give up its floor
        for behind in bystanders + [self.plain]:
            behind.setmocktime(self.mocktime)
        self.bring_back(bystanders)
        self.sync_blocks()
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested(max_blocks=3 * CYCLE))

        self.log.info("A tip that waited is put to the tests of a tip again: locked against meanwhile, it is not attested")
        # The certificate is the lock here: one for a block the member does not have is a lock
        # at that height all the same. Whether SPORK_19 has BLS ChainLocks on makes no difference.
        assert node0.pqcl("status")["enforced"]
        for spork_19 in (0, SPORK_OFF):
            node0.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", spork_19)
            self.wait_for_sporks_same()
            self.wait_until(lambda: self.key_info(alone)["highestAttestedHeight"] == node0.getblockcount(), timeout=30)
            before = self.key_info(alone)
            others = [other for other in self.nodes if other is not node]
            self.set_aside([node])
            # The network goes on without the member: the three others are a threshold
            self.bump_mocktime(SPACING)
            locked = self.generate(node0, 1, sync_fun=lambda: self.sync_blocks(others))[0]
            self.wait_for_cert(locked, others)
            cert = node0.pqcl("getcert", node0.getblockcount())
            assert_equal(cert["blockHash"], locked)
            # The member has another block at that height, and waits with it for a peer of its own
            own = self.generate(node, 1, sync_fun=self.no_op)[0]
            assert own != locked

            def waits_with_its_block():
                status = node.pqcl("status")
                return "waiting for 1 outbound peers that answer" in status.get("signer", "") and status["signerHeight"] == cert["height"]
            self.wait_until(waits_with_its_block, timeout=30)
            assert_equal(self.key_info(alone), before)
            assert node.pqcl("submitcert", cert["hex"])["accepted"]
            assert_equal(node.getbestblockhash(), own)
            # The wait ends, with a peer that has neither block. The member looks at its tip again
            # every five seconds, and every time finds a lock at its height that is not its block
            self.set_aside(others)
            node.setnetworkactive(True)
            self.stand_by(node)
            # It says so, and no longer waits
            self.wait_until(lambda: node.pqcl("status").get("signer") == "not signed: a lock at or above this height is held",
                            timeout=60)
            assert_greater_than(node.pqcl("status")["signerPeers"], 0)
            assert_equal(node.pqcl("status")["signerHeight"], cert["height"])
            assert_equal(node.getbestblockhash(), own)
            assert_equal(self.key_info(alone), before)
            # Back among the others it takes the locked block, and attests that
            node.disconnect_p2ps()
            for other in (node0, self.plain):
                other.setnetworkactive(True)
            self.connect_running(self.plain.index, 0)
            self.bring_back(bystanders + [node])
            self.sync_blocks()
            self.wait_until(lambda: self.key_info(alone)["highestAttestedHeight"] == cert["height"], timeout=30)
            assert_equal(self.key_info(alone)["attestedHeights"], before["attestedHeights"] + 1)
            self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested(max_blocks=3 * CYCLE))
        node0.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()

        self.log.info("A member whose clock is ahead finds every tip old, and says so")
        # Under a mock time, as here. With a clock that runs it asks its peers what time it is
        # (feature_pqcl_clock.py).
        fast = seated[3]
        ahead = 6 * SPACING
        node = self.restart_member(fast, lambda: setattr(fast.get_node(self), "mocktime", self.mocktime + ahead))
        self.generate(node0, 1, sync_fun=self.sync_blocks)
        self.wait_until(lambda: "waiting for a recent block" in node.pqcl("status").get("signer", ""), timeout=30)
        assert f"this node's clock is {ahead} seconds ahead of its outbound peers' clocks" in node.pqcl("status")["signer"]
        assert_equal(node.pqcl("status")["signerClockOffset"], -ahead)
        assert "floor" not in self.key_info(fast)
        # Put right, it gets its floor like any member that restarts
        self.bump_mocktime(1)
        self.generate(node0, 1, sync_fun=self.sync_blocks)
        self.wait_for_floor(fast)
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested(max_blocks=3 * CYCLE))

        self.log.info("With a clock that runs, a member whose clock is ahead asks its peers what time it is")
        # The clocks of this test stand still, and a node reads its peers' clocks once then.
        # This member is given the system's clock, which runs, and is years ahead of the
        # others': by its own clock every tip is years old, and whoever kept its clock a
        # quarter of an hour fast would keep it from ever having a floor again.
        fast = seated[3]
        node = self.restart_member(fast, connect=False)
        node.setmocktime(0)
        for other in (0, self.plain.index):
            self.connect_running(fast.nodeIdx, other)
        self.sync_blocks()
        self.generate(node0, 1, sync_fun=self.sync_blocks)
        # The node takes the jump of its clock for a reason to synchronise its masternode data
        # anew, which takes it half a minute
        self.wait_until(lambda: "floor" in self.key_info(fast), timeout=120)
        # What the signer goes by is what the peers' clocks said when they connected: years
        # behind this node's. (The clocks of the test's nodes are not all the same second.)
        offsets = [peer["timeoffset"] for peer in node.getpeerinfo() if not peer["inbound"]]
        assert_greater_than(-max(offsets), 365 * 24 * 60 * 60)
        assert min(offsets) - 10 <= node.pqcl("status")["signerClockOffset"] <= max(offsets) + 10
        assert_greater_than(self.key_info(fast)["floor"], node0.getblockcount() - 2 + CYCLE)
        # Back on the test's clock
        self.restart_member(fast)
        self.generate(node0, 1, sync_fun=self.sync_blocks)
        self.wait_for_floor(fast)
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested(max_blocks=3 * CYCLE))

        self.log.info("A second node gets a copy of a member's key directory and attests with it")
        victim, host = seated[0], seated[1]
        key_id = self.registered_key(victim)["keyId"]
        victim_node = victim.get_node(self)

        def copy_key():
            shutil.copytree(self.key_dir(victim_node, key_id), self.key_dir(host.get_node(self), key_id))
        # This node is to attest while it is cut off, which a node that asks its peers does not
        host_node = self.restart_member(host, copy_key, extra_args=["-pqclfloorpeers=0"])
        assert_equal(len(host_node.pqcl("listkeys")), 2)
        # Both keys get their floor while the node has peers to ask where the network is
        self.mine(1)
        for _ in range(4):
            if all("floor" in key for key in host_node.pqcl("listkeys")):
                break
            self.mine(1)
        assert all("floor" in key for key in host_node.pqcl("listkeys"))
        # While the copy waits out its floor, neither hears what the other attests: the second
        # node is off the network and is handed the blocks
        self.isolate_node(host.nodeIdx)
        others = [n for n in self.nodes if n.index != host.nodeIdx]
        for _ in range(2 * CYCLE + 4):
            block_hash = self.mine(1, others)[0]
            host_node.submitblock(node0.getblock(block_hash, 0))
        self.wait_until(lambda: self.key_info(victim, key_id, host_node)["attestedHeights"] > 0, timeout=30)
        for node in (victim_node, host_node):
            assert not self.key_info(victim, key_id, node)["twinDetected"]
            assert_equal(node.pqcl("status")["keysWithTwin"], [])

        self.log.info("The two see different blocks at one height: each attests its own")
        self.bump_mocktime(1)
        on_network = self.generate(node0, 1, sync_fun=lambda: self.sync_blocks(others))[0]
        height = node0.getblockcount()
        own = self.generate(host_node, 1, sync_fun=self.no_op)[0]
        assert on_network != own
        assert_equal(host_node.getblockcount(), height)
        for node in (victim_node, host_node):
            self.wait_until(lambda: self.key_info(victim, key_id, node)["highestAttestedHeight"] == height, timeout=30)

        self.log.info("What the member attested reaches the second node: the copy is found out and stops")
        fetch = victim_node.add_p2p_connection(AttestationPeer())
        wanted = msg_pqclatt(height, int(on_network, 16), int(victim.proTxHash, 16))
        fetch.send_message(msg_getdata([CInv(MSG_PQCL_ATT, wanted.inv_id())]))
        fetch.wait_until(lambda: len(fetch.attestations) == 1)
        attestation = fetch.attestations[0]
        assert_equal(attestation.inv_id(), wanted.inv_id())
        victim_node.disconnect_p2ps()
        host_node.submitblock(node0.getblock(on_network, 0))
        assert_equal(host_node.getbestblockhash(), own)
        host_node.setnetworkactive(True)
        peer = host_node.add_p2p_connection(AttestationPeer())
        with host_node.assert_debug_log(["ANOTHER SIGNER IS USING KEY " + key_id]):
            self.announce(host_node, peer, MSG_PQCL_ATT, attestation.inv_id())
            peer.send_message(attestation)
            peer.sync_with_ping()
        assert self.key_info(victim, key_id, host_node)["twinDetected"]
        assert_equal(host_node.pqcl("status")["keysWithTwin"], [key_id])
        own_key = self.key_info(host, node=host_node)
        assert not own_key["twinDetected"]
        host_node.disconnect_p2ps()
        self.isolate_node(host.nodeIdx)
        stopped_at = self.key_info(victim, key_id, host_node)["attestedHeights"]
        self.generate(host_node, 2, sync_fun=self.no_op)
        self.wait_until(lambda: self.key_info(host, node=host_node)["attestedHeights"] > own_key["attestedHeights"], timeout=30)
        assert_equal(self.key_info(victim, key_id, host_node)["attestedHeights"], stopped_at)
        # The member itself has seen nothing of the copy and goes on
        assert not self.key_info(victim)["twinDetected"]


if __name__ == '__main__':
    PQCLSignerTest().main()
