#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Lattice masternode keys, quorums on BLS24-509 and ChainLock certificates on one network.

The order is the one a devnet takes: the lattice keys activate and every masternode registers its
three keys and its withdrawal address; the quorums on BLS24-509 activate, every masternode
registers a key on that curve and the chain decides the switch; the certificates activate, every
masternode registers an ML-DSA-65 attestation key, certificates form beside the ChainLocks of the
quorums on BLS24-509 and, from the enforcement height, are the ChainLocks. At every stage every
node, the masternodes and a node that is none, is on one chain with one best ChainLock.

--register-before-switch registers the attestation keys before the switch height instead of after it."""

import shutil

from test_framework.pqcl import PQCLTestFramework, ZERO_SIG
from test_framework.pqmn import PqKey, ROLE_OPERATOR, ROLE_OWNER, ROLE_VOTING
from test_framework.util import (
    append_config,
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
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
        parser.add_argument("--register-before-switch", dest="early", action="store_true",
                            help="The attestation keys are registered before the switch to the quorums on BLS24-509")

    def set_test_params(self):
        # node 0: controller and miner. 5 masternodes. node 6: a plain full node.
        self.set_dash_test_params(7, 5)

    def setup_network(self):
        self.options.scheme = "mldsa65"
        self.pqmn_height = PQMN_HEIGHT
        self.bls24_height = BLS24_HEIGHT
        self.pqcl_height = PQCL_HEIGHT_EARLY if self.options.early else PQCL_HEIGHT
        self.enforce_height = (PQCL_HEIGHT if self.options.early else PQCL_HEIGHT) + ENFORCE_AFTER
        for args in self.extra_args:
            args.append(f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0")
            args.extend(self.schedule())
        super().setup_network()

    def schedule(self):
        """The options that schedule the three features: the same on every node"""
        return [
            f"-pqmnactivationheight={self.pqmn_height}",
            f"-bls24activationheight={self.bls24_height}",
            f"-bls24switchdelay={SWITCH_DELAY}",
            # ChainLocks and EHF signals move, to llmq_test_bls24: the other roles stay
            "-llmqinstantsenddip0024bls24=none",
            "-llmqplatformbls24=none",
            f"-pqclactivationheight={self.pqcl_height}",
            f"-pqclparams=mldsa65:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{self.enforce_height}",
            "-debug=pqcl", "-debug=chainlocks",
        ]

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

    def update_service(self, mn, fee):
        """The masternode's service is updated: refused by its key of BLS12-381, sent by its key on BLS24-509"""
        node = self.nodes[0]
        seed = self.pq[mn.proTxHash]["operator"].seed
        assert_raises_rpc_error(-8, "operatorKey must be its secret key", node.protx, "update_service", mn.proTxHash,
                                [f"127.0.0.1:{mn.nodePort}"], mn.keyOperator, "", fee[0], True, seed)
        return node.protx("update_service", mn.proTxHash, [f"127.0.0.1:{mn.nodePort}"], self.bls24_keys[mn.proTxHash]["secret"],
                          "", fee[1], True, seed)

    #: Whether the masternodes were given their lattice and BLS24-509 operator secrets before the keys are registered
    keys_in_conf = False

    def make_keys(self):
        """Every masternode's lattice keys and its operator key on BLS24-509, made once"""
        if hasattr(self, "pq"):
            return
        node = self.nodes[0]
        self.pq = {mn.proTxHash: {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING),
                                  "operator": PqKey(node, ROLE_OPERATOR)} for mn in self.mninfo}
        self.bls24_keys = {mn.proTxHash: node.bls24("generate") for mn in self.mninfo}

    def key_lines(self, mn):
        """What a masternode's dash.conf gets"""
        return [f"masternodepqkey={self.pq[mn.proTxHash]['operator'].seed}",
                f"masternodebls24privkey={self.bls24_keys[mn.proTxHash]['secret']}"]

    def register_lattice_keys(self):
        node = self.nodes[0]
        self.log.info("Every masternode registers its lattice owner, voting and operator keys and a withdrawal address")
        fees = self.fund(len(self.mninfo))
        self.make_keys()
        for mn, fee in zip(self.mninfo, fees):
            keys = self.pq[mn.proTxHash]
            result = node.protx("pq_register", mn.proTxHash, {role: key.seed for role, key in keys.items()},
                                node.getnewaddress(), "", fee)
            assert "txid" in result, result
        self.mine_transactions()
        for mn in self.mninfo:
            state = node.protx("info", mn.proTxHash)["state"]["pq"]
            keys = self.pq[mn.proTxHash]
            assert_equal((state["ownerKeyId"], state["votingKeyId"], state["operatorKeyId"], state["withdrawalAddressSet"]),
                         (keys["owner"].key_id_hex, keys["voting"].key_id_hex, keys["operator"].key_id_hex, True))
            if not self.keys_in_conf:
                status = mn.get_node(self).masternode("status")["pqOperatorKey"]
                assert status["missing"] and status["status"].startswith("MISSING"), status
        if not self.keys_in_conf:
            self.restart_masternodes({mn.proTxHash: self.key_lines(mn)[0] for mn in self.mninfo})
        for mn in self.mninfo:
            status = mn.get_node(self).masternode("status")["pqOperatorKey"]
            assert_equal((status["missing"], status["status"]), (False, "ok"))
            if self.keys_in_conf:
                # A connection made before the key was mined is kept for a while on the BLS key alone: a new one shows both
                self.disconnect_nodes(mn.nodeIdx, 0)
                self.connect_nodes(mn.nodeIdx, 0)
            self.wait_until(lambda: any(peer.get("verified_proregtx_hash") == mn.proTxHash and peer.get("verified_pq_operator_key")
                                        for peer in node.getpeerinfo()))
        counts = node.protx("pq_status")
        self.log.info(f"protx pq_status: {counts}")

    def register_bls24_keys(self):
        node = self.nodes[0]
        self.log.info("Every masternode registers an operator key on BLS24-509")
        fees = self.fund(len(self.mninfo))
        for mn, fee in zip(self.mninfo, fees):
            node.protx("update_bls24_key", mn.proTxHash, self.bls24_keys[mn.proTxHash]["secret"], mn.keyOperator, fee)
        self.mine_bls24_key_changes(self.mninfo)
        for mn in self.mninfo:
            assert_equal(node.protx("info", mn.proTxHash)["state"]["pubKeyOperatorBls24"], self.bls24_keys[mn.proTxHash]["public"])
        if not self.keys_in_conf:
            self.restart_masternodes({mn.proTxHash: self.key_lines(mn)[1] for mn in self.mninfo})
        for mn in self.mninfo:
            # the lattice operator key still authenticates the masternode beside the new key
            self.wait_until(lambda: any(peer.get("verified_proregtx_hash") == mn.proTxHash and peer.get("verified_pq_operator_key")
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

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        self.chainlocked_tip()
        self.activate_by_name("v24", expected_activation_height=V24_HEIGHT)
        self.run_sequence()

    def run_sequence(self):
        node = self.nodes[0]
        self.log.info("Lattice masternode keys")
        self.mine_to(self.pqmn_height)
        deployments = node.getdeploymentinfo()["deployments"]
        assert_equal((deployments["pqmn"]["active"], deployments["bls24"]["active"], deployments["pqcl"]["active"]), (True, False, False))
        self.register_lattice_keys()
        self.one_chain()
        self.mine_quorum()
        self.chainlocked_tip()
        assert_greater_than(self.bls24_height, node.getblockcount())

        self.log.info("Quorums on BLS24-509")
        self.mine_to(self.bls24_height)
        assert node.getdeploymentinfo()["deployments"]["bls24"]["active"]
        self.chainlocked_tip(SCHEME_BLS12_381)
        self.register_bls24_keys()
        self.one_chain()
        if self.options.early:
            self.mine_to(self.pqcl_height)
            assert node.pqcl("status")["active"]
            self.register_attestation_keys()
            self.one_chain()
        for _ in range(2):
            self.mine_quorum(llmq_type_name="llmq_test_bls24", llmq_type=LLMQ_TEST_BLS24)
        status = node.getdeploymentinfo()["deployments"]["bls24"]["bls24_switch"]
        self.log.info(f"bls24_switch: {status}")
        assert status["ready"], status
        switch_height = self.decide_bls24_switch(node)
        self.log.info(f"The switch is decided for {switch_height}")
        self.chainlocked_tip(SCHEME_BLS12_381)
        self.mine_to(switch_height + 2)
        self.chainlocked_tip(SCHEME_BLS24_509)
        payload = node.getblock(node.getbestblockhash(), 2)["tx"][0]["cbTx"]
        assert_equal((payload["version"], payload["bls24SwitchHeight"]), (5, switch_height))
        self.log.info(f"coinbase payload after the switch: {self.short(payload)}")
        self.one_chain()
        assert_greater_than(self.enforce_height - 3 * CYCLE, node.getblockcount())

        self.log.info("ChainLock certificates")
        if not self.options.early:
            assert_greater_than(self.pqcl_height, node.getblockcount())
            self.mine_to(self.pqcl_height)
            assert node.pqcl("status")["active"]
            self.register_attestation_keys()
            self.one_chain()
        self.mine(2 * CYCLE)
        quorum = node.pqcl("quorum")
        assert quorum["valid"], quorum
        assert_equal(len(quorum["members"]), QUORUM_SIZE)

        self.log.info("Shadow stage: certificates form, the ChainLock is the signature of the quorum on BLS24-509")
        assert_greater_than(self.enforce_height, node.getblockcount() + 2 * CYCLE)
        shadow = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(shadow)
        for n in self.nodes:
            best = n.getbestchainlock()
            assert_equal((best["blockhash"], best["scheme"]), (shadow, SCHEME_BLS24_509))
            assert best["signature"] != ZERO_SIG and "proof" not in best
            assert_equal(n.pqcl("getcert")["blockHash"], shadow)
        cert = node.pqcl("getcert")
        assert_equal(cert["scheme"], "mldsa65")
        assert node.pqcl("verifycert", cert["hex"])["valid"]
        self.one_chain()

        self.log.info("Enforcement stage: the certificate is the ChainLock")
        self.mine_to(self.enforce_height - 1)
        assert node.pqcl("status")["enforced"]
        self.mine(1)
        locked = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(locked)
        for n in self.nodes:
            best = n.getbestchainlock()
            self.log.info(f"node {n.index} best ChainLock: {self.short(best)}")
            assert_equal((best["blockhash"], best["signature"], best["proof_scheme"]), (locked, ZERO_SIG, "mldsa65"))
            assert n.verifychainlock(locked, best["proof"])
        self.mine(2)
        payload = node.getblock(node.getbestblockhash(), 2)["tx"][0]["cbTx"]
        self.log.info(f"coinbase payload after enforcement: {self.short(payload)}")
        self.one_chain()

        self.log.info("A masternode with every key updates its service by its key on BLS24-509 and its lattice key")
        mn = self.mninfo[0]
        fee = self.fund(2)
        update = self.update_service(mn, fee)
        mined = self.mine_transactions()
        assert update in node.getblock(mined)["tx"]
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
