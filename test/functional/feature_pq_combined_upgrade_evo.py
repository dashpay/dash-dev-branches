#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""feature_pq_combined_upgrade.py on a network whose masternodes are all Evo masternodes.

The Evo masternodes are registered and started on the earlier build (--olddashd), as those of a
network that exists are. Then as feature_pq_combined_upgrade.py, with its options."""

from feature_pq_combined_evo import EVO_COUNT, PqCombinedEvoTest
from feature_pq_combined_upgrade import PqCombinedUpgradeTest
from test_framework.util import assert_equal


class PqCombinedUpgradeEvoTest(PqCombinedUpgradeTest):
    update_service = PqCombinedEvoTest.update_service

    def set_test_params(self):
        self.set_dash_test_params(2, 0, evo_count=EVO_COUNT)

    def build_network(self):
        node = self.nodes[0]
        self.connect_nodes(1, 0)
        for _ in range(EVO_COUNT):
            info = self.dynamically_add_masternode(evo=True)
            self.extra_args.append(list(self.extra_args[0]))
            self.bump_mocktime(1)
            self.generate(node, 8, sync_fun=self.sync_blocks)
            self.dynamically_evo_update_service(info)
        counts = node.masternode("count")["detailed"]
        assert_equal((counts["regular"]["total"], counts["evo"]["total"]), (0, EVO_COUNT))

    def run_test(self):
        super().run_test()
        for mn in self.nodes[0].protx("list", "registered", True):
            assert_equal((mn["type"], mn["state"]["PoSeBanHeight"]), ("Evo", -1))


if __name__ == '__main__':
    PqCombinedUpgradeEvoTest().main()
