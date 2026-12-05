#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Whether ML-DSA-44 keys are a key type of post-quantum outputs is a parameter of the chain.

A release has the scheme; a chain takes it up from a height of its own, or never (the default
on every network but regtest). Below that height, with post-quantum outputs active:
- the wallet makes no address of the type `mldsa`;
- a key of the type in a leaf is a key of a type that is not assigned: a spend with any
  signature is valid in a block, and is not relayed.
From the height on the wallet makes such addresses and spends from them, and a signature for
such a key is verified: taking the scheme up narrows what is valid, and nothing else.
"""

from decimal import Decimal

from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, tx_from_hex
from test_framework.script import CScript, OP_CHECKSIG, pq_output_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

WINDOW = 10
PQ_ARGS = [f"-pqvbparams=pq:0:9999999999:0:{WINDOW}:8", "-acceptnonstdtxn=1", "-rpcserialversion=1"]
MLDSA_HEIGHT = 260
CONTROL = bytes([0xd1])
# A leaf with one key of the type of ML-DSA-44, which is nobody's key
MLDSA_KEY = bytes([0x20]) + bytes(range(256)) * 5 + bytes(32)
LEAF = bytes(CScript([MLDSA_KEY, OP_CHECKSIG]))
OUTPUT = pq_output_script(LEAF)


class PQMlDsaHeightTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 3
        # The first two take the scheme up at a height, the third never does
        self.extra_args = [PQ_ARGS + [f"-pqmldsaheight={MLDSA_HEIGHT}"]] * 2 + [PQ_ARGS + ["-pqmldsaheight=-1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        # The third node has other rules from the height on: it is alone
        self.connect_nodes(0, 1)

    def coins(self, node, count):
        paying = CTransaction()
        paying.nVersion = 2
        paying.vout = [CTxOut(COIN, OUTPUT) for _ in range(count)]
        funded = node.signrawtransactionwithwallet(node.fundrawtransaction(paying.serialize().hex())["hex"])["hex"]
        txid = node.sendrawtransaction(funded)
        self.generate(node, 1, sync_fun=self.no_op)
        return [(int(txid, 16), n) for n, out in enumerate(tx_from_hex(funded).vout) if out.scriptPubKey == OUTPUT]

    def spend_with_any_signature(self, node, coin):
        tx = CTransaction()
        tx.nVersion = 2
        txin = CTxIn(COutPoint(*coin))
        txin.set_witness([b"\x01", LEAF, CONTROL])
        tx.vin = [txin]
        tx.vout = [CTxOut(COIN - 100000, bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"]))]
        tx.rehash()
        return tx.serialize().hex()

    def run_test(self):
        assert_equal(len(MLDSA_KEY), 1313)
        for node in (self.nodes[0], self.nodes[2]):
            while not node.getpqinfo()["active"]:
                self.generate(node, 1, sync_fun=self.no_op)
            assert_greater_than(MLDSA_HEIGHT - 20, node.getblockcount())
        self.sync_blocks(self.nodes[:2])

        for node in (self.nodes[0], self.nodes[2]):
            self.log.info("Where the chain has not taken ML-DSA-44 up, the wallet makes no address with such a key")
            assert_equal(node.getpqinfo()["mldsa44"], False)
            assert_equal(node.getdeploymentinfo()["pq_retirement"]["mldsa44"], False)
            assert_raises_rpc_error(-4, "ML-DSA-44 is not a key type of post-quantum outputs on this chain", node.pqgetnewaddress, "", "mldsa")
            # the other types as ever
            for kind in ("shrincs", "slhdsa", "hybrid"):
                assert_equal(node.validateaddress(node.pqgetnewaddress("", kind))["isvalid"], True)

            self.log.info("A key of its type is a key of a type that is not assigned: any signature spends in a block, none is relayed")
            coins = self.coins(node, 2)
            spend = self.spend_with_any_signature(node, coins[0])
            assert_equal(node.testmempoolaccept([spend])[0]["reject-reason"], "non-mandatory-script-verify-flag (Public key type reserved for upgrades)")
            self.generateblock(node, node.getnewaddress(), [spend], sync_fun=self.no_op)
            assert_equal(node.gettxout(tx_from_hex(spend).rehash(), 0)["confirmations"], 1)
            node.later_coin = coins[1]
        self.sync_blocks(self.nodes[:2])

        node, other, never = self.nodes
        self.log.info(f"From height {MLDSA_HEIGHT} a chain that takes the scheme up has it")
        self.generate(node, MLDSA_HEIGHT - 1 - node.getblockcount(), sync_fun=lambda: self.sync_blocks(self.nodes[:2]))
        assert_equal(node.getpqinfo()["mldsa44"], True)
        assert_equal(other.getpqinfo()["mldsa44"], True)
        # A signature is now verified: what anyone could spend, nobody can
        spend = self.spend_with_any_signature(node, node.later_coin)
        assert_equal(node.testmempoolaccept([spend])[0]["reject-reason"], "mandatory-script-verify-flag-failed (Invalid signature size for the public key type)")
        assert_raises_rpc_error(-25, "block-validation-failed", self.generateblock, node, node.getnewaddress(), [spend])
        # and the wallet has the address type: paid to, spent from, and the other node agrees
        address = node.pqgetnewaddress("", "mldsa")
        txid = node.sendtoaddress(address, 2)
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))
        vout = next(o["n"] for o in node.gettransaction(txid, True, True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == address)
        raw = node.createrawtransaction([{"txid": txid, "vout": vout}], {node.getnewaddress(): Decimal("1.999")})
        signed = node.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        witness = tx_from_hex(signed["hex"]).vin[0].scriptWitness.stack
        assert_equal((len(witness[0]), len(witness[1])), (2421, 1317))
        spend_txid = node.sendrawtransaction(signed["hex"])
        self.sync_mempools(self.nodes[:2])
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))
        assert_equal(other.gettxout(spend_txid, 0)["confirmations"], 1)

        self.log.info("A chain that never takes it up stays as it was at any height")
        self.generate(never, MLDSA_HEIGHT + 5 - never.getblockcount(), sync_fun=self.no_op)
        assert_equal(never.getpqinfo()["mldsa44"], False)
        assert_raises_rpc_error(-4, "ML-DSA-44 is not a key type", never.pqgetnewaddress, "", "mldsa")
        spend = self.spend_with_any_signature(never, never.later_coin)
        self.generateblock(never, never.getnewaddress(), [spend], sync_fun=self.no_op)
        assert_equal(never.gettxout(tx_from_hex(spend).rehash(), 0)["confirmations"], 1)

        self.log.info("A data directory keeps the height that its blocks were judged by: a node is not started on it with another")
        tip = node.getbestblockhash()
        assert_equal(node.pqgetwalletinfo()["warnings"], [])
        self.stop_node(0)
        for other_height, said in ((MLDSA_HEIGHT - 1, str(MLDSA_HEIGHT - 1)), (-1, r"-1 \(never\)")):
            node.assert_start_raises_init_error(
                extra_args=PQ_ARGS + [f"-pqmldsaheight={other_height}"],
                expected_msg=f"from height {MLDSA_HEIGHT}, and this node is started with height {said}.*rebuild the database with -reindex",
                match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0)
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("With -reindex the blocks are judged again, by the height that is given, and that one is kept")
        self.restart_node(0, extra_args=PQ_ARGS + ["-pqmldsaheight=-1", "-reindex"])
        self.wait_until(lambda: node.getbestblockhash() == tip)
        assert_equal(node.getpqinfo()["mldsa44"], False)
        # The wallet holds addresses with an ML-DSA leaf that nobody checks now, and says so
        warnings = node.pqgetwalletinfo()["warnings"]
        assert_equal(len(warnings), 1)
        assert "has given out addresses of the type mldsa (1)" in warnings[0], warnings
        self.stop_node(0)
        node.assert_start_raises_init_error(
            extra_args=PQ_ARGS + [f"-pqmldsaheight={MLDSA_HEIGHT}"],
            expected_msg=rf"from height -1 \(never\), and this node is started with height {MLDSA_HEIGHT}",
            match=ErrorMatch.PARTIAL_REGEX)


if __name__ == '__main__':
    PQMlDsaHeightTest().main()
