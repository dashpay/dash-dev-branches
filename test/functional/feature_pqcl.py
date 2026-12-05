#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ChainLocks as certificates of masternode attestations (deployment "pqcl").

One run per signature scheme (--scheme=mldsa65 or --scheme=xmss):

- before activation nothing is new: attestation keys cannot be registered and
  ChainLocks are BLS signatures;
- after activation masternodes register attestation keys, and certificates
  form next to the BLS ChainLock without replacing it;
- from the enforcement stage a certificate is the ChainLock: the coinbase
  carries none, a longer chain that conflicts with a certificate is rejected,
  and a BLS signature locks nothing;
- a certificate forms with exactly the threshold online and not below it;
- invalid, replayed and wrong-quorum certificates are rejected;
- two certificates on conflicting branches, at one height and the next, leave
  no two nodes apart: the higher one wins everywhere, and the displaced lock
  is on record;
- the best certificate survives a restart, a signer restarted mid-cycle
  continues without signing a height twice, and a new node learns the lock;
- a light client gets the keys a list entry names by id.
"""

import os

from test_framework.messages import (
    CInv,
    MSG_PQCL_ATT,
    msg_attkeys,
    msg_generic,
    msg_getattkeys,
    msg_getdata,
    msg_pqclatt,
    msg_pqclcert,
)
from test_framework.authproxy import JSONRPCException
from test_framework.p2p import P2PInterface
from test_framework.pqcl import PQCLTestFramework, ZERO_SIG
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
    force_finish_mnsync,
    softfork_active,
)

QUORUM_SIZE = 4
THRESHOLD = 3
CYCLE = 8
MIN_ACTIVATION_HEIGHT = 250
# A height of the chain parameters, whenever the version bit locks in. No height at which the
# bit can become active (a multiple of its window of ten blocks) is fewer than eight below it.
ENFORCE_HEIGHT = 348


class CollectingPeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.attestations = []
        self.keys = None

    def on_pqclatt(self, message):
        self.attestations.append(message)

    def on_attkeys(self, message):
        self.keys = message.keys


class PQCLTest(PQCLTestFramework):
    CYCLE = CYCLE

    def cut_off(self, nodes):
        """setnetworkactive(False) returns before the connections are closed, and a block mined
        in between still goes out over them."""
        for node in nodes:
            node.setnetworkactive(False)
        for node in nodes:
            self.wait_until(lambda: node.getconnectioncount() == 0)

    def has_cert(self, node, height):
        try:
            return node.pqcl("getcert")["height"] >= height
        except JSONRPCException:
            return False

    def certificate_from_signers(self, source, blocks, signers):
        """What any node can do with a threshold of attestations: ask each signer for its
        attestation of a block and put them together. The signers are cut off from the network
        and are left so: one is reachable at a time, and no two of them meet. Each is handed
        `blocks` of `source`, the last of which it is to attest, once a peer of its own choosing
        stands by: a signer that hears from none attests nothing it has no record of."""
        block_hash = blocks[-1]
        height = source.getblock(block_hash)["height"]
        quorum = source.pqcl("quorum", height)
        order = [member["proTxHash"] for member in quorum["members"]]
        cert = msg_pqclcert(quorum["schemeId"], height, int(block_hash, 16), [False] * len(order), [])
        sigs = {}
        for mn in signers:
            node = mn.get_node(self)
            node.setnetworkactive(True)
            self.stand_by(node)
            self.wait_until(lambda: node.pqcl("status")["signerPeers"] > 0)
            for handed in blocks:
                node.submitblock(source.getblock(handed, 0))
            assert_equal(node.getbestblockhash(), block_hash)
            peer = node.add_p2p_connection(CollectingPeer())
            wanted = msg_pqclatt(height, int(block_hash, 16), int(mn.proTxHash, 16))
            peer.send_message(msg_getdata([CInv(MSG_PQCL_ATT, wanted.inv_id())]))
            # The node also announces what other members attested, and the peer asks for all of it
            peer.wait_until(lambda: any(att.inv_id() == wanted.inv_id() for att in peer.attestations))
            sigs[order.index(mn.proTxHash)] = next(att.sig for att in peer.attestations if att.inv_id() == wanted.inv_id())
            node.disconnect_p2ps()
            self.cut_off([node])
        for index in sorted(sigs):
            cert.signers[index] = True
            cert.sigs.append(sigs[index])
        assert_equal(signers[0].get_node(self).pqcl("verifycert", cert.serialize().hex()), {"valid": True})
        return cert.serialize().hex()

    def set_test_params(self):
        # node 0: controller and miner. 4 masternodes. node 5: a plain full node.
        self.set_dash_test_params(6, 4)

    def setup_network(self):
        common = [
            f"-vbparams=pqcl:{self.mocktime}:999999999999:{MIN_ACTIVATION_HEIGHT}:10:8:6:5:0",
            f"-pqclparams={self.options.scheme}:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{ENFORCE_HEIGHT}",
            "-debug=pqcl", "-debug=chainlocks",
        ]
        for args in self.extra_args:
            args.extend(common)
        self.alert_file = os.path.join(self.options.tmpdir, "alert.txt")
        self.extra_args[0].append(f"-alertnotify=echo %s > {self.alert_file}")
        super().setup_network()

    def run_test(self):
        node0 = self.nodes[0]
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, 1)

        self.fee_addr = node0.getnewaddress()
        for _ in range(8):
            node0.sendtoaddress(self.fee_addr, 1)
        self.mine_transactions()

        self.log.info("Before activation: BLS ChainLocks, and no attestation keys")
        node0.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node0.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        # No DKG is paced by this test from here on, and one that runs unattended punishes
        # whoever is late: on a slow build that is a member, and a punished member fails the
        # check of the next mine_quorum() or, banned, leaves the attestation quorum.
        node0.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        tip = self.mine(1)[0]
        self.wait_for_chainlocked_block_all_nodes(tip)
        best = node0.getbestchainlock()
        assert best["signature"] != ZERO_SIG
        assert "scheme" not in best and "proof" not in best
        status = node0.pqcl("status")
        assert not status["active"] and not status["enforced"]
        assert_equal(status["stages"]["activationHeight"], None)
        assert_equal(status["stages"]["enforcementHeight"], None)
        assert_equal(status["configuredEnforcementHeight"], ENFORCE_HEIGHT)
        assert_equal(status["configuredFreezeHeight"], None)
        assert not softfork_active(node0, "pqcl")
        assert_equal(node0.pqcl("status")["scheme"], self.options.scheme)
        self.register_key(self.mninfo[0], expect_error="bad-proupatt-too-early")
        assert_raises_rpc_error(-8, "pqcl is not active at this height", node0.pqcl, "quorum")
        assert "pq_test" not in node0.quorum("listextended")
        self.log.info("Its messages are unknown message types: not read, not answered, not held against the sender")
        peer = node0.add_p2p_connection(CollectingPeer())
        with node0.assert_debug_log([], unexpected_msgs=["Misbehaving", "unrequested pqcl", "pqattest"]):
            for msgtype in (b"pqclatt", b"pqclcert", b"getattkeys"):
                peer.send_message(msg_generic(msgtype, b"\x01\x02\x03"))
            peer.send_message(msg_pqclatt(node0.getblockcount(), int(tip, 16), 0x1234, 1, b"\x05" * 3309))
            peer.send_message(msg_getattkeys([0x1234]))
            peer.sync_with_ping()
        assert peer.is_connected and peer.keys is None
        node0.disconnect_p2ps()

        self.log.info("Activate pqcl: keys can be registered")
        self.activate_by_name("pqcl")
        status = node0.pqcl("status")
        assert status["active"] and not status["enforced"] and not status["frozen"]
        activation = status["stages"]["activationHeight"]
        enforcement = status["stages"]["enforcementHeight"]
        # Not a distance from the activation, which miners decide
        assert_equal(enforcement, ENFORCE_HEIGHT)
        assert_greater_than(enforcement, activation)
        assert_equal(status["stages"]["freezeHeight"], None)
        assert_equal(status["registeredKeys"], 0)

        keys = {}
        for mn in self.mninfo[:THRESHOLD]:
            keys[mn.proTxHash] = self.register_key(mn)
        self.mine_transactions()
        for mn in self.mninfo[:THRESHOLD]:
            info = node0.protx("info", mn.proTxHash)
            registered = info["state"]["attestationKeys"]
            assert_equal(len(registered), 1)
            assert_equal(registered[0]["keyId"], keys[mn.proTxHash]["keyId"])
            assert_equal(registered[0]["scheme"], self.options.scheme)
            assert_equal(registered[0]["pubKey"], keys[mn.proTxHash]["pubKey"])
            assert_equal(registered[0]["startHeight"], keys[mn.proTxHash]["startHeight"])
            assert_greater_than(registered[0]["registeredHeight"], activation)
            assert "attestationKeysFrozen" not in info["state"]
        assert "attestationKeys" not in node0.protx("info", self.mninfo[3].proTxHash)["state"]
        assert_equal(node0.pqcl("status")["registeredKeys"], THRESHOLD)

        self.log.info("A key sits in one slot at a time: its signer and the chain both refuse a second one")
        first = self.mninfo[0]
        assert_raises_rpc_error(-8, "This key is registered for masternode", first.get_node(self).pqcl,
                                "registration", first.proTxHash, keys[first.proTxHash]["keyId"])
        assert_raises_rpc_error(-1, "bad-proupatt-dup-key", node0.protx, "pqcl_register", first.proTxHash,
                                keys[first.proTxHash]["registration"], first.keyOperator, self.fee_addr)
        self.log.info("A registration needs the operator key of its masternode")
        other = self.mninfo[3]
        if self.options.scheme == "xmss":
            # The height an XMSS key's first one-time key stands for is fixed when the key is made
            assert_raises_rpc_error(-8, "start_height must not be negative", other.get_node(self).pqcl, "keygen",
                                    "xmss", 10, 2, -1)
            new_key = other.get_node(self).pqcl("keygen", "xmss", 10, 2, node0.getblockcount() + 5)
            assert_equal(new_key["startHeight"], node0.getblockcount() + 5)
            assert_equal(new_key["lastHeight"], new_key["startHeight"] + 1023)
            assert_equal(len(new_key["pubKey"]), 2 * (68 + 48))
        else:
            assert_raises_rpc_error(-8, "start_height must be 0", other.get_node(self).pqcl, "keygen", "mldsa65", 16, 2, 7)
            new_key = other.get_node(self).pqcl("keygen", "mldsa65")
            assert_equal(new_key["startHeight"], 0)
        registration = other.get_node(self).pqcl("registration", other.proTxHash, new_key["keyId"])
        # The proof of possession is a stateless signature in both schemes: asking again costs
        # nothing, gives another valid proof, and the key and its start height are what they were.
        repeated = other.get_node(self).pqcl("registration", other.proTxHash, new_key["keyId"])
        assert_equal(repeated["startHeight"], new_key["startHeight"])
        assert_equal(registration["startHeight"], new_key["startHeight"])
        assert_equal(repeated["keyId"], registration["keyId"])
        assert repeated["registration"] != registration["registration"]
        assert_raises_rpc_error(-8, "the operator key does not belong", node0.protx, "pqcl_register", other.proTxHash,
                                registration["registration"], first.keyOperator, self.fee_addr)
        assert_raises_rpc_error(-8, "made for another masternode", node0.protx, "pqcl_register", first.proTxHash,
                                registration["registration"], first.keyOperator, self.fee_addr)

        self.log.info("With fewer keys than quorum seats there is no quorum and no certificate")
        self.mine(2 * CYCLE)
        assert not node0.pqcl("status")["tipQuorum"]["valid"]
        assert_raises_rpc_error(-1, "No certificate found", node0.pqcl, "getcert")

        self.log.info("With the fourth key registered a quorum forms from the next cycle on")
        node0.protx("pqcl_register", other.proTxHash, registration["registration"], other.keyOperator, self.fee_addr)
        keys[other.proTxHash] = new_key
        self.mine_transactions()
        self.mine(2 * CYCLE)
        quorum = node0.pqcl("quorum")
        assert quorum["valid"]
        assert_equal(len(quorum["members"]), QUORUM_SIZE)
        assert_equal(quorum["threshold"], THRESHOLD)
        assert_equal(sorted(m["proTxHash"] for m in quorum["members"]), sorted(mn.proTxHash for mn in self.mninfo))
        assert_equal(quorum["workBlockHeight"], quorum["height"] - 8)
        for member in quorum["members"]:
            assert_equal(member["attestationKey"]["keyId"], keys[member["proTxHash"]]["keyId"])
        listed = node0.quorum("listextended")["pq_test"]
        assert_greater_than(len(listed), 0)
        assert quorum["quorumHash"] in listed[0]
        info = node0.quorum("info", quorum["llmqType"], quorum["quorumHash"])
        assert_equal(info["members"], quorum["members"])
        assert "quorumPublicKey" not in info

        self.log.info("Shadow stage: certificates form, the ChainLock is still the BLS signature")
        assert_greater_than(enforcement, node0.getblockcount() + 2 * CYCLE)
        shadow = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(shadow)
        best = node0.getbestchainlock()
        assert_equal(best["blockhash"], shadow)
        assert best["signature"] != ZERO_SIG and "scheme" not in best
        cert = node0.pqcl("getcert")
        assert_equal(cert["blockHash"], shadow)
        assert_equal(cert["scheme"], self.options.scheme)
        assert_greater_than(cert["signerCount"], THRESHOLD - 1)
        assert node0.pqcl("verifycert", cert["hex"])["valid"]
        coinbase = node0.getblock(self.mine(1)[0], 2)["tx"][0]["cbTx"]
        assert coinbase["bestCLSignature"] != ZERO_SIG

        self.log.info("Enforcement stage: the certificate is the ChainLock")
        while node0.getblockcount() < enforcement - 2:
            self.mine(1)
        assert not node0.pqcl("status")["enforced"]
        self.mine(1)
        assert node0.pqcl("status")["enforced"]
        first_enforced = self.mine(1)[0]
        assert_equal(node0.getblockcount(), enforcement)
        locked = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(locked)
        for node in self.nodes:
            best = node.getbestchainlock()
            assert_equal(best["blockhash"], locked)
            assert_equal(best["signature"], ZERO_SIG)
            assert_equal(best["proof_scheme"], self.options.scheme)
            cert = node.pqcl("getcert")
            assert_equal(best["proof_hash"], cert["hash"])
            assert node.verifychainlock(locked, best["proof"])
            assert node.verifychainlock(locked, best["proof_hash"], best["height"])
        self.log.info("The coinbase carries no ChainLock from the first enforced block on")
        for block_hash in (first_enforced, locked):
            coinbase = node0.getblock(block_hash, 2)["tx"][0]["cbTx"]
            assert_equal(coinbase["bestCLSignature"], ZERO_SIG)
            assert_equal(coinbase["bestCLHeightDiff"], 0)

        self.log.info("A BLS signature is not a ChainLock anymore")
        locked_height = node0.getblock(locked)["height"]
        assert not node0.verifychainlock(locked, cert["hex"][:-2] + ("00" if cert["hex"][-2:] != "00" else "01"))
        assert_equal(node0.submitchainlock(locked, ZERO_SIG, locked_height), locked_height)

        self.log.info("BLS quorums still form after enforcement, and sign")
        node0.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        quorum_hash = self.mine_quorum()
        node0.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        assert_greater_than(node0.quorum("info", 100, quorum_hash)["height"], enforcement)
        request_id, msg_hash = "33" * 32, "44" * 32
        for mn in self.mninfo:
            mn.get_node(self).quorum("sign", 100, request_id, msg_hash, quorum_hash)
        self.wait_for_recovered_sig(request_id, msg_hash)
        rec_sig = self.mninfo[0].get_node(self).quorum("getrecsig", 100, request_id, msg_hash)
        assert_equal(rec_sig["quorumHash"], quorum_hash)
        assert node0.quorum("verify", 100, request_id, msg_hash, rec_sig["sig"], quorum_hash)
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested())

        self.log.info("Members attest a block and, before any of them has its certificate, a heavier branch")
        # No member attests two blocks at one height, and yet there is a certificate for a block
        # and one for a block that is not its child. It takes a threshold of members who are kept
        # from seeing each other's attestations and are shown the other branch in time.
        plain = self.plain_node()
        signers = self.mninfo[:THRESHOLD]
        self.cut_off(self.nodes)
        for mn in signers:
            force_finish_mnsync(mn.get_node(self))
        self.bump_mocktime(1)
        first_block = self.generate(node0, 1, sync_fun=self.no_op)[0]
        first_height = node0.getblockcount()
        first_cert = self.certificate_from_signers(node0, [first_block], signers)
        branch = self.generate(plain, 2, sync_fun=self.no_op)
        assert branch[0] != first_block
        second_cert = self.certificate_from_signers(plain, branch, signers)
        self.log.info("One node has the first certificate, another the second: each has locked its block")
        assert node0.pqcl("submitcert", first_cert)["accepted"]
        assert plain.pqcl("submitcert", second_cert)["accepted"]
        assert_equal(node0.getbestchainlock()["blockhash"], first_block)
        assert_equal(plain.getbestchainlock()["blockhash"], branch[1])
        assert_equal(node0.getbestchainlock()["height"] + 1, plain.getbestchainlock()["height"])
        self.log.info("A third has the first, and is handed the second before it has seen a header of that branch")
        late = self.mninfo[THRESHOLD].get_node(self)
        late.submitblock(node0.getblock(first_block, 0))
        assert late.pqcl("submitcert", first_cert)["accepted"]
        assert_equal(late.getbestchainlock()["blockhash"], first_block)
        assert late.pqcl("submitcert", second_cert)["accepted"]
        assert_equal(late.getbestblockhash(), first_block)
        self.log.info("Restarted while it waits for that block, it still holds the lock and takes no lower one")
        late_mn = self.mninfo[THRESHOLD]
        self.stop_node(late_mn.nodeIdx)
        self.start_masternode(late_mn)
        late = late_mn.get_node(self)
        self.cut_off([late])
        force_finish_mnsync(late)
        assert_equal(late.pqcl("getcert")["blockHash"], branch[1])
        assert_equal(late.getbestchainlock()["blockhash"], branch[1])
        assert_equal(late.getbestblockhash(), first_block)
        assert not late.pqcl("submitcert", first_cert)["accepted"]
        self.log.info("When they meet, the higher certificate wins on both and the lower lock is given up")
        for node in (node0, plain):
            node.setnetworkactive(True)
        self.connect_running(node0.index, plain.index)
        # The certificate is judged without its block, by the quorum both branches share
        self.wait_until(lambda: node0.getbestchainlock()["blockhash"] == branch[1], timeout=30)
        assert_equal(plain.getbestchainlock()["blockhash"], branch[1])
        assert not plain.pqcl("submitcert", first_cert)["accepted"]
        # Headers that conflict with the lock that was replaced are let in until the certified
        # block is among them
        late.setnetworkactive(True)
        self.connect_running(late.index, plain.index)
        self.wait_until(lambda: late.getbestblockhash() == branch[1], timeout=30)
        assert_equal(late.getbestchainlock()["blockhash"], branch[1])
        assert_equal(late.getblock(first_block)["confirmations"], -1)
        # The headers of the other branch were refused while the first lock held: the next block
        # brings them again
        self.bump_mocktime(1, nodes=[node0, plain])
        tip = self.generate(plain, 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: node0.getbestblockhash() == tip, timeout=30)
        assert_equal(node0.getblock(first_block)["confirmations"], -1)
        # A displaced lock is counted when the node is told of its new tip
        for node in (node0, plain):
            node.syncwithvalidationinterfacequeue()
        assert_equal(node0.pqcl("status")["displacedLocks"], 1)
        assert_equal(plain.pqcl("status")["displacedLocks"], 0)
        self.log.info("Whoever acted on the lock that was given up is told where warnings are read")
        assert "A ChainLock was displaced" in str(node0.getblockchaininfo()["warnings"])
        assert first_block in str(node0.getnetworkinfo()["warnings"])
        assert "A ChainLock was displaced" not in str(plain.getblockchaininfo()["warnings"])
        self.wait_until(lambda: os.path.exists(self.alert_file) and os.path.getsize(self.alert_file) > 0, timeout=10)
        with open(self.alert_file, encoding="utf8") as alert:
            assert "A ChainLock was displaced" in alert.read()
        assert_equal(first_height + 2, node0.getblockcount())
        for node in self.nodes:
            node.setnetworkactive(True)
        for i in range(1, len(self.nodes)):
            self.ensure_connected(i, 0)
            if i > 1:
                self.ensure_connected(i, 1)
        for node in self.nodes:
            force_finish_mnsync(node)
        self.sync_blocks()
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested())

        self.log.info("Invalid certificates are rejected")
        good = node0.pqcl("getcert")
        mangled = good["hex"][:-2] + ("00" if good["hex"][-2:] != "00" else "01")
        assert_equal(node0.pqcl("verifycert", mangled), {"valid": False, "error": "bad-signature"})
        assert_raises_rpc_error(-22, "does not decode", node0.pqcl, "verifycert", good["hex"][:-2])
        assert_raises_rpc_error(-22, "does not decode", node0.pqcl, "verifycert", good["hex"] + "00")
        replay = node0.pqcl("submitcert", good["hex"])
        assert not replay["accepted"]

        self.log.info("A longer chain that conflicts with a certificate is rejected")
        plain = self.plain_node()
        self.isolate_node(plain.index)
        honest = self.mine_until_attested(nodes=[n for n in self.nodes if n is not plain])
        fork = self.generate(plain, 3, sync_fun=self.no_op)
        assert_equal(plain.getbestblockhash(), fork[-1])
        self.reconnect_isolated_node(plain.index, 0)
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, plain.index)
        self.wait_until(lambda: plain.getbestblockhash() == node0.getbestblockhash(), timeout=30)
        self.wait_for_chainlocked_block(plain, honest)
        assert_equal(node0.getbestblockhash(), self.nodes[1].getbestblockhash())
        for node in self.nodes:
            assert fork[-1] != node.getbestblockhash()

        self.log.info("A certificate of another cycle's block does not verify for this one")
        current = node0.pqcl("getcert")
        retarget = dict(current)
        # Same signatures, claimed for the next height: the signed message differs.
        next_block = self.mine(1)[0]
        hex_cert = current["hex"]
        height_le = int(current["height"]).to_bytes(4, "little").hex()
        next_height_le = int(current["height"] + 1).to_bytes(4, "little").hex()
        forged = hex_cert[:4] + next_height_le + bytes.fromhex(next_block)[::-1].hex() + hex_cert[4 + 8 + 64:]
        assert_equal(hex_cert[4:12], height_le)
        assert_equal(node0.pqcl("verifycert", forged)["error"], "bad-signature")
        assert not node0.pqcl("submitcert", forged)["accepted"]
        del retarget

        self.log.info("With exactly the threshold online a certificate still forms")
        stopped = self.mninfo[0]
        self.stop_node(stopped.nodeIdx)
        online = [n for i, n in enumerate(self.nodes) if i != stopped.nodeIdx]
        at_threshold = self.mine_until_attested(nodes=online)
        assert_equal(node0.pqcl("getcert")["signerCount"], THRESHOLD)
        self.wait_for_chainlocked_block(node0, at_threshold)

        self.log.info("Below the threshold no certificate forms and the block is not locked")
        second = self.mninfo[1]
        self.stop_node(second.nodeIdx)
        online = [n for n in online if n.index != second.nodeIdx]
        unlocked = self.mine(1, online)[0]
        self.wait_for_chainlocked_block(node0, unlocked, expected=False, timeout=6)
        assert_equal(node0.getbestchainlock()["blockhash"], at_threshold)

        self.log.info("A restarted signer resumes, and its journal has every height it signed once")
        self.start_masternode(second)
        self.connect_running(second.nodeIdx, 0)
        self.connect_running(second.nodeIdx, 1 if second.nodeIdx != 1 else 2)
        restarted = second.get_node(self)
        listed = restarted.pqcl("listkeys")
        assert_equal(len(listed), 1)
        assert_equal(listed[0]["proTxHash"], second.proTxHash)
        assert not listed[0]["journalLost"]
        attested_before = listed[0]["attestedHeights"]
        assert_greater_than(attested_before, 0)
        online = [n for i, n in enumerate(self.nodes) if i != stopped.nodeIdx]
        resumed = self.mine_until_attested(nodes=online)
        self.wait_for_chainlocked_block(node0, resumed)
        assert_greater_than(restarted.pqcl("listkeys")[0]["attestedHeights"], attested_before)
        assert_equal(restarted.pqcl("listkeys")[0]["floor"] > node0.getblock(unlocked)["height"], True)

        self.log.info("A journal put back as it was right after key generation costs nothing but the restart floor")
        key_id = keys[second.proTxHash]["keyId"]
        journal = restarted.datadir_path / self.chain / "pqcl" / "keys" / key_id / "journal.dat"
        self.stop_node(second.nodeIdx)
        with open(journal, "r+b") as f:
            f.truncate(36)  # the header: what a copy made right after key generation holds
        self.start_masternode(second)
        self.connect_running(second.nodeIdx, 0)
        self.connect_running(second.nodeIdx, 1 if second.nodeIdx != 1 else 2)
        restarted = second.get_node(self)
        listed = restarted.pqcl("listkeys")[0]
        assert not listed["journalLost"] and not listed["twinDetected"] and not listed["journalFailed"]
        assert_equal(listed["attestedHeights"], 0)
        # Whatever the key signs that is not an attestation, it signs without a record of
        # earlier signatures: there is none to be out of date
        prepared, authorization = self.prepare_exit(second.proTxHash, restarted)
        assert authorization != self.authorize(restarted, prepared)
        self.log.info("It still attests, from above everything it may have signed")
        self.wait_for_chainlocked_block(node0, self.mine_until_attested(nodes=online))
        listed = restarted.pqcl("listkeys")[0]
        assert_greater_than(listed["attestedHeights"], 0)
        assert_greater_than(listed["floor"], node0.getblock(resumed)["height"])

        self.log.info("The best certificate survives a restart and is enforced again")
        best_before = plain.getbestchainlock()
        self.restart_node(plain.index)
        best_after = plain.getbestchainlock()
        assert_equal(best_after["blockhash"], best_before["blockhash"])
        assert_equal(best_after["proof_hash"], best_before["proof_hash"])
        assert plain.getblock(best_after["blockhash"])["chainlock"]
        self.connect_running(plain.index, 1 if stopped.nodeIdx != 1 else 2)
        self.connect_running(plain.index, 0)

        self.log.info("Masternode list diffs name the keys by id, and the list root commits to the ids")
        diff = node0.protx("diff", 1, node0.getblockcount())
        with_keys = [entry for entry in diff["mnList"] if "attestationKeys" in entry]
        assert_equal(len(with_keys), QUORUM_SIZE)
        for entry in with_keys:
            assert_equal(entry["attestationKeys"][0]["keyId"], keys[entry["proRegTxHash"]]["keyId"])
            assert "pubKey" not in entry["attestationKeys"][0]
        self.log.info("A client fetches the keys by id and checks them against the ids")
        peer = node0.add_p2p_connection(CollectingPeer())
        wanted = [entry["attestationKeys"][0]["keyId"] for entry in with_keys]
        peer.send_message(msg_getattkeys([int(key_id, 16) for key_id in wanted] + [0x1234]))
        peer.wait_until(lambda: peer.keys is not None)
        assert_equal(sorted(msg_attkeys.key_id(scheme, pubkey) for scheme, _, pubkey in peer.keys), sorted(wanted))
        assert_equal(sorted(pubkey.hex() for _, _, pubkey in peer.keys), sorted(key["pubKey"] for key in keys.values()))
        with node0.assert_debug_log(["oversized getattkeys"]):
            peer.send_message(msg_getattkeys([1] * 401))
            peer.sync_with_ping()
        node0.disconnect_p2ps()

        self.log.info("A general signature by an attestation key verifies against the registered key")
        signer = self.mninfo[2]
        request_id = "11" * 32
        msg_hash = "22" * 32
        if self.options.scheme == "mldsa65":
            signed = signer.get_node(self).pqcl("sign", "platform/vote", request_id, msg_hash)
            assert node0.pqcl("verifysig", signer.proTxHash, "platform/vote", request_id, msg_hash, signed["signature"])
            assert not node0.pqcl("verifysig", signer.proTxHash, "platform/other", request_id, msg_hash, signed["signature"])
            assert not node0.pqcl("verifysig", self.mninfo[3].proTxHash, "platform/vote", request_id, msg_hash, signed["signature"])
        else:
            assert_raises_rpc_error(-5, "no stateless attestation key", signer.get_node(self).pqcl, "sign",
                                    "platform/vote", request_id, msg_hash)

        self.log.info("A certificate for a competing block takes a node there by way of the fork block: what waited stays")
        network = [node for node in online if node.index != plain.index]
        self.wait_for_chainlocked_block(node0, self.mine_until_attested(nodes=online))
        holder = self.mninfo[2]
        _, registration = self.new_registration(holder)
        self.cut_off([plain])
        # Both blocks have the registration of the key, and the key's exit waits for either tip.
        # The fork block has no place for it: the key is not in the slot there.
        register_hex = node0.protx("pqcl_register", holder.proTxHash, registration, holder.keyOperator, self.fee_addr, False)
        for node in (node0, plain):
            node.sendrawtransaction(register_hex)
        self.sync_mempools(network)
        self.bump_mocktime(10 * 60 + 1, nodes=online)
        own = self.generate(plain, 1, sync_fun=self.no_op)[0]
        block = self.mine(1, network)[0]
        assert own != block
        for node, block_hash in ((plain, own), (node0, block)):
            assert_equal(self.mempool(node), [])
            assert_equal(node.getbestblockhash(), block_hash)
        self.wait_for_cert(block, network)
        cert = node0.pqcl("getcert", node0.getblockcount())
        assert_equal(cert["blockHash"], block)
        exit_hex = self.exit_key(holder.proTxHash, holder.get_node(self), submit=False)
        exit_txid = plain.sendrawtransaction(exit_hex)
        assert_equal(plain.submitblock(node0.getblock(block, 0)), "inconclusive")
        assert_equal(plain.getbestblockhash(), own)
        plain.pqcl("submitcert", cert["hex"])
        self.wait_until(lambda: plain.getbestblockhash() == block)
        plain.syncwithvalidationinterfacequeue()
        assert_equal(self.mempool(plain), [exit_txid])
        plain.setnetworkactive(True)
        for node in network:
            self.ensure_connected(node.index, plain.index)
        self.sync_blocks(online)

        self.log.info("A stored certificate is the lock under the parameters it was verified under, and under no others")
        stored = plain.pqcl("getcert")
        assert_equal(stored["blockHash"], node0.pqcl("getcert")["blockHash"])
        args = self.extra_args[plain.index]
        other_threshold = [arg.replace(f":{QUORUM_SIZE}:{THRESHOLD}:", f":{QUORUM_SIZE}:{THRESHOLD - 1}:") for arg in args]
        assert other_threshold != args
        self.stop_node(plain.index)
        with plain.assert_debug_log(["the stored certificates were verified under other parameters"]):
            self.start_node(plain.index, extra_args=other_threshold)
            assert_raises_rpc_error(-1, "No certificate found", plain.pqcl, "getcert")
        # Back under the chain's parameters it has none to load, and takes the network's
        self.restart_node(plain.index, extra_args=args)
        assert_raises_rpc_error(-1, "No certificate found", plain.pqcl, "getcert")
        force_finish_mnsync(plain)
        self.connect_running(plain.index, 0)
        self.wait_until(lambda: self.has_cert(plain, stored["height"]), timeout=30)


if __name__ == '__main__':
    PQCLTest().main()
