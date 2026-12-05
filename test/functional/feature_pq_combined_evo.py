#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The order of feature_pq_combined.py on a network whose masternodes are all Evo masternodes.

No regular masternode: every quorum, the Platform quorum among them, is drawn from Evo masternodes,
and every registration of a lattice key, of a key on BLS24-509 and of an attestation key is one of
an Evo masternode. The Platform quorum stays on BLS12-381 (-llmqplatformbls24=none): it forms and
signs before any of the features, and again after the switch to the quorums on BLS24-509 and with
ChainLock certificates enforced."""

from feature_pq_combined import DKG_INTERVAL, ENFORCE_AFTER, PqCombinedTest, V24_HEIGHT
from test_framework.pqcl import PQCLTestFramework
from test_framework.util import (
    assert_equal,
    softfork_active,
)

EVO_COUNT = 5
LLMQ_TEST_PLATFORM = 106


class PqCombinedEvoTest(PqCombinedTest):
    def set_test_params(self):
        # node 0: controller and miner. node 1: a plain full node. The Evo masternodes are added to them.
        self.set_dash_test_params(2, 0, evo_count=EVO_COUNT)

    def setup_network(self):
        self.options.scheme = "mldsa65"
        self.pqmn_height = 25 * DKG_INTERVAL
        self.bls24_height = self.pqmn_height + 3 * DKG_INTERVAL
        self.pqcl_height = self.bls24_height + 160
        self.enforce_height = self.pqcl_height + ENFORCE_AFTER
        for args in self.extra_args:
            args.append(f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0")
            args.extend(self.schedule())
        PQCLTestFramework.setup_network(self)

    def platform_quorum_signs(self, what):
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_test_platform", llmq_type=LLMQ_TEST_PLATFORM)
        members = self.nodes[0].quorum("info", LLMQ_TEST_PLATFORM, quorum_hash)["members"]
        evo = {mn.proTxHash for mn in self.mninfo}
        assert all(member["proTxHash"] in evo for member in members)
        request_id = f"{self.nodes[0].getblockcount():064x}"
        message_hash = self.nodes[0].getbestblockhash()
        recsig = self.get_recovered_sig(request_id, message_hash, llmq_type=LLMQ_TEST_PLATFORM, use_platformsign=True)
        assert_equal(len(recsig["sig"]), 2 * 96)
        self.log.info(f"{what}: a Platform quorum of Evo masternodes formed at {self.nodes[0].getblockcount()} and signed with BLS12-381")

    def update_service(self, mn, fee):
        node = self.nodes[0]
        return node.protx("update_service_evo", mn.proTxHash, [f"127.0.0.1:{mn.nodePort}"], self.bls24_keys[mn.proTxHash]["secret"],
                          "f" * 40, 22821, 22822, "", fee[1], True, self.pq[mn.proTxHash]["operator"].seed)

    def run_test(self):
        node = self.nodes[0]
        self.connect_nodes(1, 0)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        for _ in range(EVO_COUNT):
            info = self.dynamically_add_masternode(evo=True)
            self.extra_args.append(list(self.extra_args[0]))
            self.bump_mocktime(1)
            self.generate(node, 8, sync_fun=self.sync_blocks)
            self.dynamically_evo_update_service(info)
        counts = node.masternode("count")
        self.log.info(f"masternode count: {counts}")
        assert_equal((counts["detailed"]["regular"]["total"], counts["detailed"]["evo"]["total"]), (0, EVO_COUNT))
        if not softfork_active(node, "v24"):
            self.activate_by_name("v24")
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        self.chainlocked_tip()
        self.platform_quorum_signs("Before any of the features")
        assert self.pqmn_height > node.getblockcount(), node.getblockcount()

        self.run_sequence()

        self.platform_quorum_signs("After the switch and with certificates enforced")
        self.chainlocked_tip()
        self.one_chain()
        for mn in node.protx("list", "registered", True):
            assert_equal((mn["type"], mn["state"]["PoSeBanHeight"]), ("Evo", -1))


if __name__ == '__main__':
    PqCombinedEvoTest().main()
