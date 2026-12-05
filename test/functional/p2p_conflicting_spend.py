#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node that refuses a transaction for one of its mempool tells its peers of it, once.

The nodes that have one of two spends of an input learn of the other from that, also those none of whose
peers has it: the node says of its own transaction that it is contested (getmempoolentry), and relays the one
it refused to the peers, which do the same. A second spend is not relayed again, one that is not signed for
the input says nothing, and neither does a test of acceptance. A node that is restarted knows it still.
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

    def contested(self, node, tx):
        return node.getmempoolentry(tx["txid"])["contested"]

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
        assert not any(self.contested(node, first) for node in self.nodes)
        sender.send_and_ping(msg_tx(second["tx"]))
        assert self.contested(middle, first)

        def everywhere():
            self.bump_mocktime(5)
            return all(self.contested(node, first) for node in self.nodes)
        self.wait_until(everywhere)
        self.wait_until(lambda: announced(second))
        for node in self.nodes:
            assert_equal(node.getrawmempool(), [first["txid"]])

        self.log.info("A third spend of the same input is refused and goes no further")
        sender.send_and_ping(msg_tx(third["tx"]))
        for _ in range(3):
            assert not announced(third)

        self.log.info("A node that is restarted knows it of the transactions it loads again")
        self.restart_node(2)
        assert_equal(far.getrawmempool(), [first["txid"]])
        assert self.contested(far, first)
        self.connect_nodes(2, 1)

        self.log.info("A spend that is not signed for the input says nothing of the transaction")
        contested_before = first
        first, second = two_spends()
        forged = second["tx"]
        forged.vout[0].nValue -= 1
        forged.rehash()
        with middle.assert_debug_log(["txn-mempool-conflict"]):
            sender.send_and_ping(msg_tx(forged))
        for _ in range(3):
            assert not announced({"txid": forged.hash})
        assert not any(self.contested(node, first) for node in self.nodes)

        self.log.info("Neither does a test of acceptance")
        assert_equal(middle.testmempoolaccept([second["hex"]])[0]["reject-reason"], "txn-mempool-conflict")
        assert not announced(second)
        assert not self.contested(middle, first)
        assert all(self.contested(node, contested_before) for node in self.nodes)

        self.log.info("The transaction that is mined is the one the nodes had")
        self.generate(near, 1)
        for node in self.nodes:
            assert_equal(node.getrawmempool(), [])


if __name__ == '__main__':
    ConflictingSpendTest().main()
