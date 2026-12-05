#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node that refuses a transaction for one of its mempool tells its peers of it, once.

The nodes that have one of two spends of an input learn of the other from that, also those none of whose
peers has it: the node says of its own transaction that it is contested (the debug log is where that shows),
and relays the one it refused to the peers, which do the same. A second spend is not relayed again, one that
is not signed for the input says nothing, and neither does a test of acceptance.
"""

from decimal import Decimal

from test_framework.messages import msg_tx
from test_framework.p2p import P2PInterface, P2PTxInvStore
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet, MiniWalletMode


class ConflictingSpendTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3

    def marked(self, node, spend, of):
        with open(node.debug_log_path, encoding="utf-8") as log:
            return f"{spend} spends an input of {of}, which is in the mempool and is contested from now" in log.read()

    def run_test(self):
        # A line: the last node has no peer but the middle one
        near, middle, far = self.nodes
        wallet = MiniWallet(near, mode=MiniWalletMode.RAW_P2PK)
        self.generate(wallet, 4)
        self.generate(near, 100)

        def two_spends(third=False):
            utxo = wallet.get_utxo()
            spends = [wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=Decimal(rate))
                      for rate in ["0.003", "0.004", "0.005"][:3 if third else 2]]
            near.sendrawtransaction(spends[0]["hex"])
            self.sync_mempools()
            return spends

        listener = middle.add_p2p_connection(P2PTxInvStore())
        sender = middle.add_p2p_connection(P2PInterface())

        def announced(spend):
            self.bump_mocktime(5)
            listener.sync_with_ping()
            return int(spend["txid"], 16) in listener.tx_invs_received

        self.log.info("Another spend, sent to the node in the middle: all three know of it")
        first, second, third = two_spends(third=True)
        sender.send_and_ping(msg_tx(second["tx"]))
        assert self.marked(middle, second["txid"], first["txid"])

        def everywhere():
            self.bump_mocktime(5)
            return all(self.marked(node, second["txid"], first["txid"]) for node in self.nodes)
        self.wait_until(everywhere)
        self.wait_until(lambda: announced(second))
        for node in self.nodes:
            assert_equal(node.getrawmempool(), [first["txid"]])

        self.log.info("A third spend of the same input is refused and goes no further")
        sender.send_and_ping(msg_tx(third["tx"]))
        for _ in range(3):
            assert not announced(third)
        for node in self.nodes:
            assert not self.marked(node, third["txid"], first["txid"])

        self.log.info("A spend that is not signed for the input says nothing of the transaction")
        first, second = two_spends()
        forged = second["tx"]
        forged.vout[0].nValue -= 1
        forged.rehash()
        with middle.assert_debug_log(["txn-mempool-conflict"], unexpected_msgs=["contested from now"]):
            sender.send_and_ping(msg_tx(forged))
        for _ in range(3):
            assert not announced({"txid": forged.hash})

        self.log.info("Neither does a test of acceptance")
        first, second = two_spends()
        with middle.assert_debug_log([], unexpected_msgs=["contested from now"]):
            assert_equal(middle.testmempoolaccept([second["hex"]])[0]["reject-reason"], "txn-mempool-conflict")
        assert not announced(second)

        self.log.info("The transaction that is mined is the one the nodes had")
        self.generate(near, 1)
        for node in self.nodes:
            assert_equal(node.getrawmempool(), [])


if __name__ == '__main__':
    ConflictingSpendTest().main()
