#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A network takes the schedule of post-quantum outputs up one node at a time.

Three nodes in a line, the first of which mines, start without the deployment and are
restarted with it one after the other, as a devnet or a testnet is that rolls an option. A
node that has the schedule and a node that does not speak the same protocol version, and
until witnesses are active there is nothing with a witness to ask for: transactions and
blocks go both ways between them at every step of the roll. A request for witnesses is one
that a node without the schedule does not know and leaves unanswered, so none is sent
before the activation.

Once every node has the schedule the miner's blocks signal, the deployment activates, and a
spend of a post-quantum output crosses the network with its witness.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

WINDOW = 10
PQ_ARGS = [f"-pqvbparams=pq:0:9999999999:0:{WINDOW}:8"]


class PQWitnessRollTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 3
        self.extra_args = [[]] * 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_line()

    def connect_line(self):
        self.connect_nodes(1, 0)
        self.connect_nodes(2, 1)

    def crosses(self, sender, label):
        """A payment made on one end reaches the pool of every node, and a block with it every node."""
        txid = sender.sendtoaddress(sender.getnewaddress(), Decimal("0.1"))

        def in_every_pool():
            # An announcement goes out a while after the transaction came in
            self.bump_mocktime(30)
            return all(txid in node.getrawmempool() for node in self.nodes)

        self.wait_until(in_every_pool, timeout=60)
        block = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: all(node.getbestblockhash() == block for node in self.nodes), timeout=60)
        self.log.info(f"  {label}: a payment and its block reached every node")

    def run_test(self):
        miner, middle, far = self.nodes
        # Coins at both ends
        miner.sendtoaddress(far.getnewaddress(), 10)
        self.generate(miner, 1, sync_fun=self.sync_all)

        self.log.info("No node has the schedule")
        self.crosses(miner, "from the miner")
        self.crosses(far, "to the miner")

        for index, name in ((1, "the node in the middle"), (2, "the node at the far end"), (0, "the miner")):
            self.log.info(f"{name} is restarted with the schedule")
            self.restart_node(index, extra_args=PQ_ARGS)
            self.connect_line()
            assert_equal(self.nodes[index].getpqinfo()["active"], False)
            self.crosses(miner, "from the miner")
            self.crosses(far, "to the miner")

        self.log.info("Every node has it: the miner's blocks signal, and the deployment activates")
        blocks = 0
        while not miner.getpqinfo()["active"]:
            self.generate(miner, 1, sync_fun=self.sync_blocks)
            blocks += 1
            assert blocks <= 4 * WINDOW
        assert all(node.getpqinfo()["active"] for node in self.nodes)
        self.crosses(far, "an ordinary payment")

        self.log.info("A spend of a post-quantum output crosses the network with its witness")
        address = far.pqgetnewaddress()
        paid = far.sendtoaddress(address, 2)
        self.reached_miner(paid)
        self.generate(miner, 1, sync_fun=self.sync_blocks)
        vout = next(o["n"] for o in far.gettransaction(paid, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == address)
        raw = far.createrawtransaction([{"txid": paid, "vout": vout}], {far.getnewaddress(): Decimal("1.999")})
        signed = far.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        spend = far.sendrawtransaction(signed["hex"])
        self.reached_miner(spend)
        with_witness = miner.getrawtransaction(spend, True)
        assert "txinwitness" in with_witness["vin"][0]
        block = self.generate(miner, 1, sync_fun=self.sync_blocks)[0]
        assert_equal(far.getblock(block, 1)["witnesses"], True)
        assert spend in far.getblock(block, 1)["tx"]

    def reached_miner(self, txid):
        def there():
            self.bump_mocktime(30)
            return txid in self.nodes[0].getrawmempool()

        self.wait_until(there, timeout=60)


if __name__ == '__main__':
    PQWitnessRollTest().main()
