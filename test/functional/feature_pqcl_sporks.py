#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ChainLock certificates (deployment "pqcl") and the sporks.

A spork is a message signed with an ECDSA key. From the height at which the
ChainLock is a certificate, nothing between a new tip and an enforced
certificate waits for one:

- with SPORK_19 off, set to a time to come, to a number that reads as a height
  to come, or on without signing, every block of a cycle is attested, gets its
  certificate and is locked by it on every node;
- a tip with a transaction that InstantSend has not locked is attested when
  the transaction is ten minutes old, as a BLS ChainLock waits for it, and
  the tip is looked at again for that whatever SPORK_19 says: on, off, on
  without signing;
- a node that holds a certificate as its lock keeps to it at any tip, below the
  enforcement height and below the activation as well: taken there, it comes
  back; a BLS signature for a higher block is nothing to it, and a higher
  certificate is its next lock.
"""

import time

from test_framework.messages import hash256, ser_string
from test_framework.pqcl import PQCLTestFramework, ZERO_SIG
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
    set_node_times,
)

QUORUM_SIZE = 4
THRESHOLD = 3
CYCLE = 8
MIN_ACTIVATION_HEIGHT = 250
# No height at which the version bit can become active is fewer than eight blocks below it
ENFORCE_HEIGHT = 318
OFF = 4070908800
#: Seconds after which a transaction that InstantSend has not locked counts as safe
WAIT_FOR_ISLOCK = 10 * 60


class PQCLSporksTest(PQCLTestFramework):
    def set_test_params(self):
        # node 0: controller and miner. 4 masternodes. node 5: a plain full node.
        self.set_dash_test_params(6, 4)

    def setup_network(self):
        for args in self.extra_args:
            args.extend([f"-vbparams=pqcl:{self.mocktime}:999999999999:{MIN_ACTIVATION_HEIGHT}:10:8:6:5:0",
                         f"-pqclparams={self.options.scheme}:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{ENFORCE_HEIGHT}",
                         "-debug=pqcl", "-debug=chainlocks"])
        super().setup_network()

    def set_spork(self, name, value):
        self.nodes[0].sporkupdate(name, value)
        self.wait_for_sporks_same()

    def locked_by_its_certificate(self, block_hash):
        self.wait_for_cert(block_hash)
        self.wait_for_chainlocked_block_all_nodes(block_hash)
        for node in self.nodes:
            best = node.getbestchainlock()
            assert_equal((best["blockhash"], best["signature"], best["proof_scheme"]), (block_hash, ZERO_SIG, self.options.scheme))

    def run_test(self):
        node0 = self.nodes[0]
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, 1)
        self.fee_addr = node0.getnewaddress()
        for _ in range(8):
            node0.sendtoaddress(self.fee_addr, 1)
        self.mine_transactions()

        self.log.info("To the enforcement stage, with BLS ChainLocks on the way")
        self.set_spork("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.mine_quorum()
        self.set_spork("SPORK_17_QUORUM_DKG_ENABLED", OFF)
        self.activate_by_name("pqcl")
        stages = node0.pqcl("status")["stages"]
        activation, enforcement = stages["activationHeight"], stages["enforcementHeight"]
        assert_equal(enforcement, ENFORCE_HEIGHT)
        for mn in self.mninfo:
            self.register_key(mn)
        self.mine_transactions()
        self.mine(2 * CYCLE)
        assert node0.pqcl("quorum")["valid"]
        assert_greater_than(enforcement, node0.getblockcount())
        while node0.getblockcount() < enforcement:
            self.mine(1)
        self.locked_by_its_certificate(self.mine_until_attested())

        self.log.info("With SPORK_19 off, set to a time or a height to come, or on without signing: a certificate for every block of a cycle, and it is the lock")
        # A spork's value is a time. A number meant as a height is a time long past: on, and
        # nothing signed with BLS
        for value in (OFF, self.mocktime + 365 * 24 * 60 * 60, node0.getblockcount() + 1000, 1):
            self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", value)
            for _ in range(CYCLE + 1):
                self.locked_by_its_certificate(self.mine(1)[0])
            assert_equal(node0.pqcl("getcert")["height"], node0.getblockcount())

        self.log.info("A tip with a transaction that InstantSend has not locked is looked at again whatever SPORK_19 says")
        # InstantSend is on and nobody signs for it. Such a transaction counts as safe when a
        # node has known it for ten minutes, and a miner that follows the rules leaves it out
        # until then.
        self.set_spork("SPORK_2_INSTANTSEND_ENABLED", 1)
        members = self.nodes[1:]
        for value in (0, OFF, 1, 0):
            self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", value)
            txid = node0.sendtoaddress(node0.getnewaddress(), 1)
            self.sync_mempools()
            # To the miner alone the transaction is ten minutes old. The members' clocks are
            # where they were.
            members_time = self.mocktime
            self.bump_mocktime(WAIT_FOR_ISLOCK + 1, nodes=[node0])
            tip = self.generate(node0, 1, sync_fun=self.sync_blocks)[0]
            assert txid in node0.getblock(tip)["tx"]
            # Each member has looked at the tip, and looks again every five seconds
            for member in members:
                member.syncwithvalidationinterfacequeue()
            time.sleep(7)
            assert_greater_than(node0.getblockcount(), node0.pqcl("getcert")["height"])
            # Now it is to the members as well. No block comes and no clock moves from here on:
            # nothing but the look that a member takes at its tip every five seconds attests it
            set_node_times(members, members_time + WAIT_FOR_ISLOCK + 1)
            self.wait_until(lambda: node0.pqcl("getcert")["blockHash"] == tip, timeout=60)
            self.locked_by_its_certificate(tip)
            self.bump_mocktime(1)
            self.locked_by_its_certificate(self.mine(1)[0])
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", OFF)
        self.set_spork("SPORK_2_INSTANTSEND_ENABLED", OFF)
        self.locked_by_its_certificate(self.mine(1)[0])

        self.log.info("A node that holds a certificate keeps to it at any tip: taken below the enforcement height or the activation, it comes back")
        # SPORK_19 is off. Below the enforcement height nothing but the lock itself says that
        # locks count, and below the block under the activation the node does not know the
        # stages of its chain.
        plain = self.plain_node()
        others = [node for node in self.nodes if node is not plain]
        held = plain.getbestchainlock()
        assert_equal(held["blockhash"], plain.getbestblockhash())
        self.isolate_node(plain.index)
        for height in (enforcement - 1, activation - 2):
            plain.invalidateblock(plain.getblockhash(height))
            self.wait_until(lambda: plain.getbestblockhash() == held["blockhash"], timeout=60)
            assert_equal(plain.getbestchainlock()["blockhash"], held["blockhash"])
        # What it mines conflicts with nothing: its tip is the locked block
        self.generate(plain, 1, sync_fun=self.no_op)
        own = plain.getbestblockhash()

        self.log.info("A BLS signature for a higher block is not its lock, a higher certificate is")
        higher = self.mine(2, others)[-1]
        self.wait_for_cert(higher, others)
        cert = node0.pqcl("getcert")
        assert_equal((cert["blockHash"], cert["height"]), (higher, held["height"] + 2))
        # The BLS quorum signs a ChainLock for a block above both: nobody takes it. Both nodes are
        # at tips that know the height to be one of certificates; at a tip that does not, the
        # certificate a node holds says the same (the unit case
        # a_certificate_is_the_lock_whatever_the_spork_says)
        bls_height = cert["height"] + 1
        request_id = hash256(ser_string(b"clsig") + bls_height.to_bytes(4, "little"))[::-1].hex()
        msg_hash = "ab" * 32
        bls_quorum = node0.quorum("selectquorum", 100, request_id)["quorumHash"]
        for mn in self.mninfo:
            mn.get_node(self).quorum("sign", 100, request_id, msg_hash, bls_quorum)
        signers = [mn.get_node(self) for mn in self.mninfo]
        # A masternode that is not in that quorum does not get the signature
        self.wait_until(lambda: any(node.quorum("hasrecsig", 100, request_id, msg_hash) for node in signers), timeout=60)
        signer = next(node for node in signers if node.quorum("hasrecsig", 100, request_id, msg_hash))
        signature = signer.quorum("getrecsig", 100, request_id, msg_hash)["sig"]
        for node in (plain, node0):
            assert_equal(node.submitchainlock(msg_hash, signature, bls_height), node.getbestchainlock()["height"])
        assert_equal(plain.getbestchainlock()["blockhash"], held["blockhash"])
        assert_equal(node0.getbestchainlock()["blockhash"], higher)
        # The certificate reaches the node before the block does: it builds nothing below it
        assert plain.pqcl("submitcert", cert["hex"])["accepted"]
        assert_equal(plain.getbestblockhash(), own)
        assert_raises_rpc_error(-1, "would conflict with ChainLockSig", self.generate, plain, 1, sync_fun=self.no_op)
        self.reconnect_isolated_node(plain.index, 0)
        self.wait_until(lambda: plain.getbestblockhash() == higher, timeout=60)
        self.wait_for_chainlocked_block(plain, higher)
        self.locked_by_its_certificate(self.mine(1)[0])


if __name__ == '__main__':
    PQCLSporksTest().main()
