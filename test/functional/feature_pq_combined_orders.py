#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Lattice masternode keys, quorums on BLS24-509 and ChainLock certificates on one network, in other orders.

feature_pq_combined.py takes the order a devnet is expected to take with InstantSend left on
BLS12-381. This test (written by the reviewer of the combined branch) takes others:

--order 153    quorums on BLS24-509 first, then the lattice keys, then the certificates
--order 315    certificates first and enforced, then the switch to BLS24-509, then the lattice keys
--order 513is  lattice keys, BLS24-509, certificates, with InstantSend moving to the quorums on
               BLS24-509 at the switch, every masternode restarted after enforcement, and a node
               that starts from nothing

After every stage every node has the same tip, the same masternode list and the same best
ChainLock."""

import shutil

from test_framework.pqcl import PQCLTestFramework, ZERO_SIG
from test_framework.pqmn import PqKey, ROLE_OPERATOR, ROLE_OWNER, ROLE_VOTING
from test_framework.util import (
    append_config,
    assert_equal,
    assert_greater_than,
)

DKG_INTERVAL = 24
V24_HEIGHT = 250
PQMN_HEIGHT = 300
BLS24_HEIGHT = 15 * DKG_INTERVAL
SWITCH_DELAY = DKG_INTERVAL
PQCL_HEIGHT = 520
PQCL_HEIGHT_EARLY = 370
ENFORCE_AFTER = 96

QUORUM_SIZE = 4
THRESHOLD = 3
CYCLE = 8

LLMQ_TEST_BLS24 = 110
SCHEME_BLS12_381 = 0
SCHEME_BLS24_509 = 1


class PqCombinedTest(PQCLTestFramework):
    CYCLE = CYCLE

    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--order", dest="order", default="153", choices=["153", "315", "513is"],
                            help="Activation order: 153 = BLS24-509, lattice keys, certificates; 315 = certificates (enforced), BLS24-509, lattice keys")

    def set_test_params(self):
        # node 0: controller and miner. 5 masternodes. node 6: a plain full node.
        self.set_dash_test_params(7, 5)

    def setup_network(self):
        self.options.scheme = "mldsa65"
        if self.options.order == "153":
            self.bls24_height, self.pqmn_height, self.pqcl_height = 12 * DKG_INTERVAL, 480, 560
        elif self.options.order == "315":
            self.pqcl_height, self.bls24_height, self.pqmn_height = 300, 18 * DKG_INTERVAL, 600
        else:
            self.pqmn_height, self.bls24_height, self.pqcl_height = 400, 22 * DKG_INTERVAL, 760
        self.enforce_height = self.pqcl_height + (2 * ENFORCE_AFTER if self.options.order == "513is" else ENFORCE_AFTER)
        common = [
            f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0",
            f"-pqmnactivationheight={self.pqmn_height}",
            f"-bls24activationheight={self.bls24_height}",
            f"-bls24switchdelay={SWITCH_DELAY}",
            # ChainLocks and EHF signals move, to llmq_test_bls24: the other roles stay
            *([] if self.options.order == "513is" else ["-llmqinstantsenddip0024bls24=none"]),
            "-llmqplatformbls24=none",
            f"-pqclactivationheight={self.pqcl_height}",
            f"-pqclparams=mldsa65:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{self.enforce_height}",
            "-debug=pqcl", "-debug=chainlocks",
        ]
        for args in self.extra_args:
            args.extend(common)
        super().setup_network()

    @staticmethod
    def short(obj):
        return {k: (v if len(str(v)) < 70 else str(v)[:40] + "...") for k, v in obj.items()}

    def mine_to(self, height):
        node = self.nodes[0]
        while node.getblockcount() < height:
            self.mine(min(10, height - node.getblockcount()))

    def one_chain(self):
        """Every node has the controller's tip and its masternode list"""
        def states(node):
            return {mn["proTxHash"]: mn["state"] for mn in node.protx("list", "registered", True)}

        tip = self.nodes[0].getbestblockhash()
        listed = states(self.nodes[0])
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), tip)
            assert_equal(states(node), listed)
        assert_equal([state["PoSeBanHeight"] for state in listed.values()], [-1] * len(listed))

    def chainlocked_tip(self, scheme=None):
        tip = self.mine(1)[0]
        self.wait_for_chainlocked_block_all_nodes(tip)
        for node in self.nodes:
            best = node.getbestchainlock()
            assert_equal(best["blockhash"], tip)
            if scheme is not None:
                assert_equal(best["scheme"], scheme)
        return tip

    def restart_masternodes(self, lines):
        """Every masternode gets a line of configuration of its own and is started again"""
        for mn in self.mninfo:
            append_config(mn.get_node(self).datadir_path, [lines[mn.proTxHash]])
            self.stop_node(mn.nodeIdx)
            self.start_masternode(mn)
            self.connect_nodes(mn.nodeIdx, 0)
        self.sync_blocks()
        for mn in self.mninfo:
            self.wait_until(lambda: mn.get_node(self).masternode("status")["state"] == "READY")

    def fund(self, count):
        node = self.nodes[0]
        addresses = [node.getnewaddress() for _ in range(count)]
        node.sendmany("", {address: 1 for address in addresses})
        self.mine_transactions()
        return addresses

    def register_lattice_keys(self):
        node = self.nodes[0]
        self.log.info("Every masternode registers its lattice owner, voting and operator keys and a withdrawal address")
        fees = self.fund(len(self.mninfo))
        self.pq = {}
        for mn, fee in zip(self.mninfo, fees):
            keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
            self.pq[mn.proTxHash] = keys
            result = node.protx("pq_register", mn.proTxHash, {role: key.seed for role, key in keys.items()},
                                node.getnewaddress(), "", fee)
            assert "txid" in result, result
        self.mine_transactions()
        for mn in self.mninfo:
            state = node.protx("info", mn.proTxHash)["state"]["pq"]
            keys = self.pq[mn.proTxHash]
            assert_equal((state["ownerKeyId"], state["votingKeyId"], state["operatorKeyId"], state["withdrawalAddressSet"]),
                         (keys["owner"].key_id_hex, keys["voting"].key_id_hex, keys["operator"].key_id_hex, True))
            status = mn.get_node(self).masternode("status")["pqOperatorKey"]
            assert status["missing"] and status["status"].startswith("MISSING"), status
        self.restart_masternodes({mn.proTxHash: f"masternodepqkey={self.pq[mn.proTxHash]['operator'].seed}" for mn in self.mninfo})
        for mn in self.mninfo:
            status = mn.get_node(self).masternode("status")["pqOperatorKey"]
            assert_equal((status["missing"], status["status"]), (False, "ok"))
            self.wait_until(lambda: any(peer.get("verified_proregtx_hash") == mn.proTxHash and peer.get("verified_pq_operator_key")
                                        for peer in node.getpeerinfo()))
        counts = node.protx("pq_status")
        self.log.info(f"protx pq_status: {counts}")

    def register_bls24_keys(self):
        node = self.nodes[0]
        self.log.info("Every masternode registers an operator key on BLS24-509")
        fees = self.fund(len(self.mninfo))
        self.bls24_keys = {}
        for mn, fee in zip(self.mninfo, fees):
            key = node.bls24("generate")
            self.bls24_keys[mn.proTxHash] = key
            node.protx("update_bls24_key", mn.proTxHash, key["secret"], mn.keyOperator, fee)
        self.mine_bls24_key_changes(self.mninfo)
        for mn in self.mninfo:
            assert_equal(node.protx("info", mn.proTxHash)["state"]["pubKeyOperatorBls24"], self.bls24_keys[mn.proTxHash]["public"])
        self.restart_masternodes({mn.proTxHash: f"masternodebls24privkey={self.bls24_keys[mn.proTxHash]['secret']}" for mn in self.mninfo})
        for mn in self.mninfo:
            # the lattice operator key still authenticates the masternode beside the new key
            self.wait_until(lambda: any(peer.get("verified_proregtx_hash") == mn.proTxHash and
                                        (peer.get("verified_pq_operator_key") or not hasattr(self, "pq"))
                                        for peer in node.getpeerinfo()))

    def register_attestation_keys(self):
        node = self.nodes[0]
        self.log.info("Every masternode makes an ML-DSA-65 attestation key and its operator registers it")
        self.fee_addr = node.getnewaddress()
        for _ in range(len(self.mninfo) + 1):
            node.sendtoaddress(self.fee_addr, 1)
        self.mine_transactions()
        self.att_keys = {mn.proTxHash: self.register_key(mn) for mn in self.mninfo}
        self.mine_transactions()
        for mn in self.mninfo:
            registered = node.protx("info", mn.proTxHash)["state"]["attestationKeys"]
            assert_equal([(key["scheme"], key["keyId"]) for key in registered], [("mldsa65", self.att_keys[mn.proTxHash]["keyId"])])
        assert_equal(node.pqcl("status")["registeredKeys"], len(self.mninfo))

    def stage_bls24(self, certificates_enforced):
        node = self.nodes[0]
        self.log.info("Quorums on BLS24-509")
        assert_greater_than(self.bls24_height, node.getblockcount())
        self.mine_to(self.bls24_height)
        assert node.getdeploymentinfo()["deployments"]["bls24"]["active"]
        self.register_bls24_keys()
        self.one_chain()
        for _ in range(2):
            self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        if self.options.order == "513is":
            self.islock_check("before the switch, after BLS24-509 keys", "01")
            self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24", llmq_type=112)
        status = node.getdeploymentinfo()["deployments"]["bls24"]["bls24_switch"]
        self.log.info(f"bls24_switch: {status}")
        assert status["ready"], status
        switch_height = self.decide_bls24_switch(node)
        self.log.info(f"The switch is decided for {switch_height}")
        self.mine_to(switch_height + 2)
        if certificates_enforced:
            locked = self.mine_until_attested()
            self.wait_for_chainlocked_block_all_nodes(locked)
            for n in self.nodes:
                best = n.getbestchainlock()
                self.log.info(f"node {n.index} best ChainLock after the switch under certificates: {self.short(best)}")
                assert_equal((best["blockhash"], best["proof_scheme"]), (locked, "mldsa65"))
        else:
            self.chainlocked_tip(SCHEME_BLS24_509)
        payload = node.getblock(node.getbestblockhash(), 2)["tx"][0]["cbTx"]
        self.log.info(f"coinbase payload after the switch: {self.short(payload)}")
        assert_equal((payload["version"], payload["bls24SwitchHeight"]), (5, switch_height))
        self.one_chain()

    def islock_check(self, what, version_hex=None):
        node = self.nodes[0]
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        lock = node.getislocks([txid])[0]
        self.log.info(f"InstantSend {what}: lock version {lock['hex'][:2]} on every node")
        if version_hex is not None:
            assert_equal(lock["hex"][:2], version_hex)
        for n in self.nodes:
            self.wait_until(lambda: n.getislocks([txid])[0] != "None")
        self.mine_transactions()
        return txid

    def stage_pqmn(self):
        node = self.nodes[0]
        self.log.info("Lattice masternode keys")
        assert_greater_than(self.pqmn_height, node.getblockcount())
        self.mine_to(self.pqmn_height)
        assert node.getdeploymentinfo()["deployments"]["pqmn"]["active"]
        self.register_lattice_keys()
        self.one_chain()

    def stage_pqcl(self, enforce):
        node = self.nodes[0]
        self.log.info("ChainLock certificates")
        assert_greater_than(self.pqcl_height, node.getblockcount())
        self.mine_to(self.pqcl_height)
        assert node.pqcl("status")["active"]
        self.register_attestation_keys()
        self.one_chain()
        self.mine(2 * CYCLE)
        quorum = node.pqcl("quorum")
        assert quorum["valid"], quorum
        shadow = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(shadow)
        for n in self.nodes:
            best = n.getbestchainlock()
            assert_equal(best["blockhash"], shadow)
            assert "proof" not in best
        self.one_chain()
        if not enforce:
            return
        self.log.info("Enforcement stage")
        assert_greater_than(self.enforce_height, node.getblockcount())
        self.mine_to(self.enforce_height - 1)
        self.mine(1)
        locked = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(locked)
        for n in self.nodes:
            best = n.getbestchainlock()
            self.log.info(f"node {n.index} best ChainLock: {self.short(best)}")
            assert_equal((best["blockhash"], best["signature"], best["proof_scheme"]), (locked, ZERO_SIG, "mldsa65"))
            assert n.verifychainlock(locked, best["proof"])
        self.mine(2)
        self.one_chain()

    def stage_pqcl_enforce_only(self):
        self.log.info("Enforcement stage")
        self.mine_to(self.enforce_height - 1)
        self.mine(1)
        locked = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(locked)
        for n in self.nodes:
            best = n.getbestchainlock()
            assert_equal((best["blockhash"], best["signature"], best["proof_scheme"]), (locked, ZERO_SIG, "mldsa65"))
        self.one_chain()

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        self.chainlocked_tip()
        self.activate_by_name("v24", expected_activation_height=V24_HEIGHT)
        if self.options.order == "513is":
            self.mine_cycle_quorum()
            self.islock_check("before any activation", "01")
            self.stage_pqmn()
            self.mine_cycle_quorum()
            self.islock_check("with lattice keys", "01")
            self.stage_bls24(certificates_enforced=False)
            self.islock_check("after the switch", None)
            self.stage_pqcl(enforce=False)
            self.islock_check("certificates in the shadow stage", None)
            self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24", llmq_type=112)
            self.islock_check("after a new BLS24-509 cycle", None)
            self.stage_pqcl_enforce_only()
        elif self.options.order == "153":
            self.stage_bls24(certificates_enforced=False)
            self.stage_pqmn()
            self.bump_mocktime(10 * 60 + 1)
            self.chainlocked_tip(SCHEME_BLS24_509)
            self.stage_pqcl(enforce=True)
        else:
            self.stage_pqcl(enforce=True)
            self.stage_bls24(certificates_enforced=True)
            self.stage_pqmn()
            self.bump_mocktime(10 * 60 + 1)
            locked = self.mine_until_attested()
            self.wait_for_chainlocked_block_all_nodes(locked)

        self.log.info("A masternode with every key updates its service by its key on BLS24-509 and its lattice key")
        mn = self.mninfo[0]
        fee = self.fund(2)
        update = node.protx("update_service", mn.proTxHash, [f"127.0.0.1:{mn.nodePort}"], self.bls24_keys[mn.proTxHash]["secret"],
                            "", fee[1], True, self.pq[mn.proTxHash]["operator"].seed)
        mined = self.mine_transactions()
        assert update in node.getblock(mined)["tx"]
        self.one_chain()

        self.log.info("Every masternode restarts: the floor and the best ChainLock come back from the chain")
        for mn in self.mninfo:
            self.stop_node(mn.nodeIdx)
            self.start_masternode(mn)
            self.connect_nodes(mn.nodeIdx, 0)
        self.sync_blocks()
        tip = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(tip)
        self.one_chain()

        self.log.info("A node that starts from nothing arrives at the same chain and the same best ChainLock")
        fresh = self.plain_node()
        self.stop_node(fresh.index)
        for path in ("blocks", "chainstate", "evodb", "llmq", "indexes", "pqcl"):
            shutil.rmtree(fresh.chain_path / path, ignore_errors=True)
        self.start_node(fresh.index)
        self.connect_running(fresh.index, 0)
        self.sync_blocks([node, fresh])
        self.one_chain()
        tip = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(tip)
        assert_equal(fresh.getbestchainlock()["blockhash"], tip)
        self.one_chain()


if __name__ == '__main__':
    PqCombinedTest().main()
