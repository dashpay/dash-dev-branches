#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

'''
feature_llmq_chainlocks_withheld.py

A transaction that creates a P2PK or bare multisig output is accepted by every node but withheld by nodes with the
default policy: they do not announce or serve it, and do not put it in their block templates. A miner that permits
such transactions still mines them, and the masternodes, which saw the transaction when it was relayed to them, sign
the ChainLock of that block as of any other. The network has InstantSend enabled but no InstantSend quorum, so
ChainLocks depend on when the masternodes first saw each transaction.
'''

from decimal import Decimal

from test_framework.messages import COIN, COutPoint, CInv, CTransaction, CTxIn, CTxOut, msg_getdata, tx_from_hex
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.script_util import key_to_p2pk_script, keys_to_multisig_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class InvRecorder(P2PInterface):
    def __init__(self):
        super().__init__()
        self.tx_invs = set()

    def on_inv(self, message):
        self.tx_invs.update(inv.hash for inv in message.inv if inv.type == 1)


class ChainLocksWithheldTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # node0 mines with the policy of earlier versions; the masternodes have this version's defaults
        self.set_dash_test_params(5, 4, [["-permitp2pk=1", "-permitbaremultisig=1"]] + [[]] * 4)
        self.set_dash_llmq_test_params(3, 2)
        # Before v20 InstantSend uses a quorum type this test never mines
        self.delay_v20_and_mn_rr(2000)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def create_tx(self, kind):
        node = self.nodes[0]
        utxo = next(u for u in node.listunspent() if u['amount'] > 10 and u['txid'] not in self.spent)
        self.spent.add(utxo['txid'])
        pubkey = bytes.fromhex(node.getaddressinfo(node.getnewaddress())['pubkey'])
        script = key_to_p2pk_script(pubkey) if kind == "p2pk" else keys_to_multisig_script([pubkey], k=1)
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(utxo['txid'], 16), utxo['vout']))]
        tx.vout = [CTxOut(COIN, script), CTxOut(int((utxo['amount'] - Decimal('1.001')) * COIN), bytes.fromhex(utxo['scriptPubKey']))]
        raw = node.signrawtransactionwithwallet(tx.serialize().hex())['hex']
        return raw, tx_from_hex(raw).rehash()

    def send(self, raw, txid):
        self.nodes[0].sendrawtransaction(raw)

        # Inventory is trickled at random times on mocktime
        def everywhere():
            self.bump_mocktime(5)
            return all(txid in n.getrawmempool() for n in self.nodes)
        self.wait_until(everywhere, timeout=30)

    def chainlocked(self, block_hash):
        return all(n.getbestchainlock()['blockhash'] == block_hash for n in self.nodes)

    def run_test(self):
        self.spent = set()
        node = self.nodes[0]
        mn = self.mninfo[0].get_node(self)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        self.generate(node, 1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())

        for kind in ("p2pk", "bare-multisig"):
            self.log.info(f"A transaction creating a {kind} output is accepted by every node")
            raw, txid = self.create_tx(kind)
            assert_equal(mn.testmempoolaccept([raw])[0]['reject-reason'], kind)
            assert_raises_rpc_error(-26, kind, mn.sendrawtransaction, raw)
            recorder = mn.add_p2p_connection(InvRecorder())
            control = node.add_p2p_connection(InvRecorder())
            self.send(raw, txid)

            self.log.info("A node with the default policy neither announces nor serves nor mines it")
            # By the time the permissive node has announced it, so would have the masternode
            self.wait_until(lambda: int(txid, 16) in control.tx_invs, timeout=30)
            # Inventory is trickled at random intervals of five seconds on average
            self.bump_mocktime(60)
            # Invs a node sends in the same round as a pong arrive after it
            recorder.sync_with_ping()
            recorder.sync_with_ping()
            with p2p_lock:
                assert int(txid, 16) not in recorder.tx_invs
            node.disconnect_p2ps()
            recorder.send_and_ping(msg_getdata([CInv(1, int(txid, 16))]))
            with p2p_lock:
                assert_equal(recorder.message_count['tx'], 0)
            mn.disconnect_p2ps()
            self.bump_mocktime(601)
            assert txid not in [t['hash'] for t in mn.getblocktemplate()['transactions']]
            assert txid in [t['hash'] for t in node.getblocktemplate()['transactions']]

            self.log.info("The permissive miner mines it and the block is ChainLocked")
            block = self.generate(node, 1)[0]
            assert txid in node.getblock(block)['tx']
            self.wait_until(lambda: self.chainlocked(block), timeout=30)

        self.log.info("ChainLocks keep up while every block carries such a transaction")
        for k in range(3):
            raw, txid = self.create_tx("p2pk" if k % 2 == 0 else "bare-multisig")
            self.send(raw, txid)
            self.bump_mocktime(601)
            block = self.generate(node, 1)[0]
            assert txid in node.getblock(block)['tx']
            self.wait_until(lambda: self.chainlocked(block), timeout=30)


if __name__ == '__main__':
    ChainLocksWithheldTest().main()
