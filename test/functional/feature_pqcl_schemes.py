#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ChainLock certificates (deployment "pqcl") on a chain that registers keys of one scheme.

The chain here registers ML-DSA-65 keys and no other (-pqclregschemes=mldsa65):

- parameters that put certificates under a scheme the chain registers no key
  of are refused at start;
- no RPC makes, signs for or submits an XMSS key, and an XMSS key that is in
  the data directory already is listed, attests nothing and gets no tree;
- an XMSS registration made by a node that does register XMSS keys is refused
  as a transaction, from a peer and in a block;
- certificates form and are enforced with ML-DSA-65 keys alone.

Then what the set of schemes is to a chain that has keys: with an XMSS key in
a slot, nodes started with the smaller set go on (the set is asked of new
registrations only), the key leaves its slot under them, and a node that
validates the chain again under the smaller set stops below the block that
registered the key.
"""

import shutil

from test_framework.messages import CBlock, from_hex, msg_tx, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.pqcl import PQCLTestFramework, ZERO_SIG
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error

QUORUM_SIZE = 3
THRESHOLD = 2
CYCLE = 8
ACTIVATION = 260
ENFORCE_HEIGHT = 312
ONLY_MLDSA = "-pqclregschemes=mldsa65"
BOTH = "-pqclregschemes=mldsa65,xmss"


class PQCLSchemesTest(PQCLTestFramework):
    CYCLE = CYCLE

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # node 0: controller and miner. 3 masternodes. node 4: a plain node that is, for a while,
        # a node of a chain that registers both schemes.
        self.set_dash_test_params(5, 3)

    def setup_network(self):
        self.options.scheme = "mldsa65"
        for args in self.extra_args:
            args.extend([f"-pqclactivationheight={ACTIVATION}",
                         f"-pqclparams=mldsa65:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{ENFORCE_HEIGHT}", ONLY_MLDSA, "-debug=pqcl"])
        super().setup_network()

    def args_with(self, index, schemes):
        return [arg for arg in self.extra_args[index] if not arg.startswith("-pqclregschemes")] + [schemes]

    def restart_with(self, index, schemes, more=()):
        self.stop_node(index)
        self.start_node(index, extra_args=self.args_with(index, schemes) + list(more))

    def not_registrable(self, key_id):
        """What a node says at every start about a key of a scheme its chain does not register."""
        return (f"Warning: Attestation key {key_id} is of a scheme or tree height that this chain does not register. "
                "It attests nothing; its tree is not computed.")

    def hand_block(self, source, target, block_hash):
        assert_equal(target.submitblock(source.getblock(block_hash, 0)), None)
        assert_equal(target.getbestblockhash(), block_hash)

    def run_test(self):
        node0, other = self.nodes[0], self.nodes[4]
        self.fee_addr = node0.getnewaddress()
        for _ in range(12):
            node0.sendtoaddress(self.fee_addr, 1)
        self.mine_transactions()
        while node0.getblockcount() < ACTIVATION:
            self.mine(min(40, ACTIVATION - node0.getblockcount()))
        status = node0.pqcl("status")
        assert status["active"]
        assert_equal((status["scheme"], status["registrationSchemes"]), ("mldsa65", ["mldsa65"]))
        first, second, third = self.mninfo

        self.log.info("Certificates of a scheme the chain registers no key of: the node does not start")
        self.stop_node(other.index)
        for scheme, schemes in (("xmss", "mldsa65"), ("mldsa65", "xmss")):
            bad = [arg for arg in self.extra_args[other.index] if not arg.startswith(("-pqclparams", "-pqclregschemes"))]
            bad += [f"-pqclparams={scheme}:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}", f"-pqclregschemes={schemes}"]
            other.assert_start_raises_init_error(
                bad, "on a chain that registers no key of that scheme", match=ErrorMatch.PARTIAL_REGEX)
        other.assert_start_raises_init_error(
            self.args_with(other.index, "-pqclregschemes=mldsa65,slhdsa"), "Invalid -pqclregschemes scheme",
            match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("A node of a chain that registers both schemes makes an XMSS key and its registration")
        self.start_node(other.index, extra_args=self.args_with(other.index, BOTH))
        assert_equal(other.pqcl("status")["registrationSchemes"], ["mldsa65", "xmss"])
        other.createwallet(wallet_name="other", load_on_startup=True)
        other_addr = other.getnewaddress()
        funding = node0.sendtoaddress(other_addr, 5)
        self.bump_mocktime(10 * 60 + 1)
        funding_block = self.generate(node0, 1, sync_fun=self.no_op)[0]
        assert funding in node0.getblock(funding_block)["tx"]
        self.hand_block(node0, other, funding_block)
        xmss_key = other.pqcl("keygen", "xmss", 10)
        assert xmss_key["registrable"]
        xmss_registration = other.pqcl("registration", second.proTxHash, xmss_key["keyId"])["registration"]
        xmss_tx = other.protx("pqcl_register", second.proTxHash, xmss_registration, second.keyOperator, other_addr, False)
        assert other.testmempoolaccept([xmss_tx])[0]["allowed"]

        self.log.info("This chain refuses it: as a transaction, from a peer, in a block")
        assert_equal(node0.testmempoolaccept([xmss_tx])[0]["reject-reason"], "bad-proupatt-scheme")
        assert_raises_rpc_error(-1, "bad-proupatt-scheme", node0.protx, "pqcl_register", second.proTxHash,
                                xmss_registration, second.keyOperator, self.fee_addr)
        sender = node0.add_p2p_connection(P2PInterface())
        with node0.assert_debug_log(["bad-proupatt-scheme"]):
            sender.send_message(msg_tx(tx_from_hex(xmss_tx)))
            sender.sync_with_ping()
        assert_equal(self.mempool(node0), [])
        node0.disconnect_p2ps()
        tip = node0.getbestblockhash()
        mined = self.generate(node0, 1, sync_fun=self.no_op)[0]
        block = from_hex(CBlock(), node0.getblock(mined, 0))
        node0.invalidateblock(mined)
        assert_equal(node0.getbestblockhash(), tip)
        block.vtx.append(tx_from_hex(xmss_tx))
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        assert_equal(node0.submitblock(block.serialize().hex()), "bad-proupatt-scheme")
        assert_equal(node0.getbestblockhash(), tip)
        node0.reconsiderblock(mined)
        assert_equal(node0.getbestblockhash(), mined)

        self.log.info("No RPC of this chain makes an XMSS key or signs for one")
        signer = first.get_node(self)
        assert_raises_rpc_error(-8, "this chain registers no xmss key", signer.pqcl, "keygen", "xmss", 10)
        assert_raises_rpc_error(-8, "this chain registers no xmss key", node0.pqcl, "keygen", "xmss")
        assert_raises_rpc_error(-8, "the masternode has no key of this scheme", node0.protx, "pqcl_prepare_exit",
                                first.proTxHash, "xmss", self.fee_addr)
        assert_equal(signer.pqcl("listkeys"), [])

        self.log.info("An XMSS key that is in the data directory already: listed, without a tree, and it attests nothing")
        self.stop_node(other.index)
        self.stop_node(first.nodeIdx)
        key_dir = self.key_dir(signer, xmss_key["keyId"])
        key_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(self.key_dir(other, xmss_key["keyId"]), key_dir)
        (key_dir / "tree.dat").unlink()
        with signer.assert_debug_log([f"Attestation key {xmss_key['keyId']} is of a scheme or tree height that this chain "
                                      "does not register"]):
            self.start_masternode(first)
        for index in (0, second.nodeIdx):
            self.connect_running(first.nodeIdx, index)
        signer = first.get_node(self)
        listed = signer.pqcl("listkeys")
        assert_equal(len(listed), 1)
        assert_equal((listed[0]["keyId"], listed[0]["registrable"], listed[0]["tree"]), (xmss_key["keyId"], False, "none"))
        assert not (key_dir / "tree.dat").exists()
        assert_raises_rpc_error(-8, "this chain registers no key of this scheme or XMSS tree height", signer.pqcl,
                                "registration", first.proTxHash, xmss_key["keyId"])

        self.log.info("ML-DSA-65 keys alone make the quorum, its certificates and, from enforcement on, the ChainLock")
        self.start_node(other.index, extra_args=self.extra_args[other.index])
        for index in range(4):
            self.connect_running(other.index, index)
        self.sync_blocks()
        keys = {mn.proTxHash: self.register_key(mn) for mn in self.mninfo}
        self.mine_transactions()
        for mn in self.mninfo:
            slots = node0.protx("info", mn.proTxHash)["state"]["attestationKeys"]
            assert_equal([(key["scheme"], key["keyId"]) for key in slots], [("mldsa65", keys[mn.proTxHash]["keyId"])])
        self.mine(2 * CYCLE)
        quorum = node0.pqcl("quorum")
        assert_equal(sorted(member["proTxHash"] for member in quorum["members"]), sorted(mn.proTxHash for mn in self.mninfo))
        assert_equal({member["attestationKey"]["scheme"] for member in quorum["members"]}, {"mldsa65"})
        attested = self.mine_until_attested()
        assert_equal(node0.pqcl("getcert")["scheme"], "mldsa65")
        # The XMSS key has no seat and is not asked: the node that holds it attests with nothing
        assert_equal([key["attestedHeights"] for key in signer.pqcl("listkeys") if key["scheme"] == "xmss"], [0])
        while node0.getblockcount() < ENFORCE_HEIGHT:
            self.mine(min(CYCLE, ENFORCE_HEIGHT - node0.getblockcount()))
        attested = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(attested)
        best = node0.getbestchainlock()
        assert_equal((best["signature"], best["proof_scheme"]), (ZERO_SIG, "mldsa65"))

        self.log.info("The set of schemes is fixed for a chain that has keys: an XMSS key is registered under the larger set")
        # Two nodes are the network from here on, and both are started with both schemes
        self.stop_node(first.nodeIdx, expected_stderr=self.not_registrable(xmss_key["keyId"]))
        for mn in (second, third):
            self.stop_node(mn.nodeIdx)
        for index in (0, other.index):
            self.restart_with(index, BOTH)
        self.connect_running(other.index, 0)
        late_key = node0.pqcl("keygen", "xmss", 10)
        late_registration = node0.pqcl("registration", second.proTxHash, late_key["keyId"])["registration"]
        node0.protx("pqcl_register", second.proTxHash, late_registration, second.keyOperator, self.fee_addr)
        pair = [node0, other]
        registered_block = self.mine_transactions(nodes=pair)
        registered_height = node0.getblockcount()
        assert_equal(sorted(key["scheme"] for key in node0.protx("info", second.proTxHash)["state"]["attestationKeys"]),
                     ["mldsa65", "xmss"])
        self.mine(3, nodes=pair)

        self.log.info("Nodes started with the smaller set afterwards go on from where they are")
        for index in (0, other.index):
            self.restart_with(index, ONLY_MLDSA)
        self.connect_running(other.index, 0)
        for node in pair:
            assert_equal(node.pqcl("status")["registrationSchemes"], ["mldsa65"])
            assert_equal(len(node.protx("info", second.proTxHash)["state"]["attestationKeys"]), 2)
        listed = {key["keyId"]: key for key in node0.pqcl("listkeys")}[late_key["keyId"]]
        assert_equal((listed["registrable"], listed["tree"], listed["proTxHash"]), (False, "none", second.proTxHash))
        self.log.info("The key leaves its slot: an exit is taken whatever the scheme, and a key signs it without its tree")
        assert_raises_rpc_error(-8, "this chain registers no xmss key", node0.pqcl, "keygen", "xmss", 10)
        exit_tx = self.exit_key(second.proTxHash, node0, scheme="xmss")
        self.sync_mempools(pair)
        exit_block = self.mine_transactions(nodes=pair)
        for node in pair:
            assert_equal([key["scheme"] for key in node.protx("info", second.proTxHash)["state"]["attestationKeys"]],
                         ["mldsa65"])
            assert_equal(node.pqcl("txstatus", exit_tx, exit_block)["status"], "applied")

        self.log.info("A node that validates the chain again under the smaller set stops below the registration")
        self.restart_with(other.index, ONLY_MLDSA, more=["-reindex"])
        self.wait_until(lambda: any(tip["status"] == "invalid" for tip in other.getchaintips()), timeout=120)
        assert_equal(other.getblockcount(), registered_height - 1)
        assert_equal(other.getblockheader(registered_block)["confirmations"], -1)
        self.stop_node(0, expected_stderr=self.not_registrable(late_key["keyId"]))


if __name__ == '__main__':
    PQCLSchemesTest().main()
