#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""One chain after the retirement of ECDSA-only spending, whatever lock a node holds.

A payment with an input that rests on ECDSA alone was locked by InstantSend
before the retirement was foreseeable. A miner puts it in its next block,
whatever it pays, and the block is ChainLocked. One that no miner took for
the whole grace period leaves at the retirement, and from that block its
lock binds nothing: no node keeps it, and a node that never had it (one
that was rebuilt, one that came later) decides every block as the others
do. Its post-quantum input is spent again in a block that every node
accepts and the masternodes ChainLock: with the masternodes as they were,
with every masternode rebuilt and new quorums, and for a node that synced
from the first block after it all.
"""

import shutil
import time
from decimal import Decimal

from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, get_datadir_path

GRACE = 12
REBUILT = 1
REFUSED_FOR_A_LOCK = "conflict-tx-lock"


class PQRetiredLocksTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.tripwire_key = ECKey()
        self.tripwire_key.generate()
        self.pq_args = [
            "-pqvbparams=pq:0:9999999999:0:10:8",
            f"-pqretirementgrace={GRACE}",
            f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
            "-whitelist=127.0.0.1",
        ]
        self.set_dash_test_params(6, 4, [self.pq_args] * 6)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def has_lock(self, n, txid):
        return n.getislocks([txid])[0] != "None"

    def mine(self, node, count=1):
        for _ in range(count):
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.sync_blocks)

    def coin_of(self, txid, address):
        decoded = self.nodes[0].gettransaction(txid, True, True)["decoded"]
        return {"txid": txid, "vout": next(o["n"] for o in decoded["vout"] if o["scriptPubKey"].get("address") == address)}

    def spend_again(self, coin):
        node = self.nodes[0]
        raw = node.createrawtransaction([coin], {node.pqgetnewaddress(): Decimal(3) - Decimal("0.0001")})
        signed = node.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        return signed["hex"]

    def one_chain(self, chainlocked=True):
        """Every node is at the same block, has refused no block, and has it ChainLocked."""
        tip = self.nodes[0].getbestblockhash()
        self.sync_blocks()
        if chainlocked:
            self.wait_for_chainlocked_block_all_nodes(tip, timeout=60)
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
            assert_equal([t for t in n.getchaintips() if t["status"] == "invalid"], [])
            assert_equal(n.getpqinfo(), self.nodes[0].getpqinfo())
            assert REFUSED_FOR_A_LOCK not in n.debug_log_path.read_text(encoding="utf-8")

    def wait_for_masternode_connections(self):
        """Masternodes that all started again have to find each other before a quorum is made:
        what a member sends reaches only those it is connected to at that moment."""
        def settled():
            self.bump_mocktime(6)
            time.sleep(0.5)
            return all(c["connected"] for mn in self.mninfo for quorum in mn.get_node(self).quorum("dkgstatus")["quorumConnections"]
                       for c in quorum.get("quorumConnections", []) if c.get("outbound"))
        self.wait_until(lambda: all([settled() for _ in range(3)]), timeout=120)

    def reconnect(self, index):
        for i in range(len(self.nodes)):
            if i != index:
                self.connect_nodes(index, i)

    def run_test(self):
        node = self.nodes[0]
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, 1)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        while not node.getpqinfo()["active"]:
            self.generate(node, 1)

        tripwire_script = key_to_p2pkh_script(self.tripwire_key.get_pubkey().get_bytes())
        funding = CTransaction()
        funding.nVersion = 2
        funding.vout = [CTxOut(5 * COIN, tripwire_script)]
        funded = node.signrawtransactionwithwallet(node.fundrawtransaction(funding.serialize().hex())["hex"])["hex"]
        bounty_txid = node.sendrawtransaction(funded)
        bounty_vout = next(o["n"] for o in node.decoderawtransaction(funded)["vout"] if o["scriptPubKey"]["hex"] == tripwire_script.hex())
        coins = []
        for _ in range(3):
            pq_address, legacy_address = node.pqgetnewaddress(), node.getnewaddress()
            coins.append((self.coin_of(node.sendtoaddress(legacy_address, 3), legacy_address), self.coin_of(node.sendtoaddress(pq_address, 3), pq_address)))
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        self.mine_cycle_quorum()
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=60)

        self.log.info("Three payments with a legacy and a post-quantum input are locked before the tripwire is spent")
        merchant = self.nodes[REBUILT].getnewaddress()
        payments = []
        for legacy_coin, pq_coin in coins:
            sent = node.send(outputs={merchant: 4}, options={"inputs": [legacy_coin, pq_coin], "add_inputs": False, "add_to_wallet": False})
            payments.append(node.sendrawtransaction(sent["hex"]))
        self.wait_for_instantlock(*payments, timeout=60)
        taken, left_a, left_b = payments
        # The miner of this test will not have two of them in its blocks. The third it says nothing about.
        for txid in (left_a, left_b):
            node.prioritisetransaction(txid, -COIN)

        claim = CTransaction()
        claim.nVersion = 2
        claim.vin = [CTxIn(COutPoint(int(bounty_txid, 16), bounty_vout))]
        claim.vout = [CTxOut(5 * COIN - 10000, tripwire_script)]
        sighash, err = LegacySignatureHash(tripwire_script, claim, 0, SIGHASH_ALL)
        assert err is None
        claim.vin[0].scriptSig = CScript([self.tripwire_key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL]), self.tripwire_key.get_pubkey().get_bytes()])
        self.wait_for_instantlock(node.sendrawtransaction(claim.serialize().hex()), timeout=60)
        # The block with the proof is made before anybody knows of a retirement, by the order of fees
        node.prioritisetransaction(taken, -COIN)
        self.mine(node)
        node.prioritisetransaction(taken, COIN)
        retirement = node.getpqinfo()["retirement_height"]
        assert_equal(retirement, node.getblockcount() + GRACE)
        assert_equal([node.gettransaction(txid)["confirmations"] for txid in payments], [0] * 3)

        self.log.info("The next block has the locked payment that its miner said nothing about, and is ChainLocked")
        self.mine(node)
        assert_equal([node.gettransaction(txid)["confirmations"] for txid in payments], [1, 0, 0])
        self.one_chain()

        self.log.info("At the retirement the two that no block took leave, and no node keeps a lock of theirs")
        self.mine(node, retirement - 1 - node.getblockcount())
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        for n in self.nodes:
            self.wait_until(lambda: left_a not in n.getrawmempool() and left_b not in n.getrawmempool())
            n.syncwithvalidationinterfacequeue()
            assert_equal([self.has_lock(n, txid) for txid in (left_a, left_b)], [False, False])
        self.one_chain()

        self.log.info("A node that was rebuilt mines another spend of one payment's post-quantum input: every node takes the block")
        self.restart_node(REBUILT, extra_args=self.pq_args + ["-reindex"])
        self.reconnect(REBUILT)
        self.wait_until(lambda: self.nodes[REBUILT].getbestblockhash() == node.getbestblockhash(), timeout=120)
        again_a = self.spend_again(coins[1][1])
        for n in self.nodes:
            assert_equal(n.testmempoolaccept([again_a])[0]["allowed"], True)
        respent_a = self.nodes[REBUILT].sendrawtransaction(again_a)
        self.sync_mempools()
        # A payment that has no lock is in a block when it has waited ten minutes
        self.bump_mocktime(10 * 60 + 1)
        block_a = self.generate(self.nodes[REBUILT], 1, sync_fun=self.sync_blocks)[0]
        assert respent_a in node.getblock(block_a)["tx"]
        self.one_chain()

        self.log.info("Every masternode is rebuilt, new quorums form, and the other input is spent again in a ChainLocked block")
        for mn in self.mninfo:
            self.stop_node(mn.nodeIdx)
            # With every masternode rebuilt there is nobody to ask for what the old quorums held, and
            # the connections made to ask would replace others while a new quorum is being made
            self.start_masternode(mn, extra_args=["-reindex", "-llmq-data-recovery=0"])
            # Masternodes find each other; a second connection between two of them would be dropped
            for i in (0, REBUILT):
                self.connect_nodes(mn.nodeIdx, i)
        self.wait_until(lambda: all(n.getbestblockhash() == node.getbestblockhash() for n in self.nodes), timeout=120)
        for mn in self.mninfo:
            force_finish_mnsync(mn.get_node(self))
        self.wait_for_sporks_same()
        self.mine(node)
        self.one_chain(chainlocked=False)
        self.wait_for_masternode_connections()
        # A rebuilt masternode has its share of no quorum from before. ChainLocks are signed by one
        # of the two newest quorums of their type, so there have to be two that were made since.
        for _ in range(2):
            self.mine_quorum()
        again_b = self.spend_again(coins[2][1])
        for n in self.nodes:
            assert_equal(n.testmempoolaccept([again_b])[0]["allowed"], True)
        respent_b = node.sendrawtransaction(again_b)
        self.sync_mempools()
        self.bump_mocktime(10 * 60 + 1)
        block_b = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        assert respent_b in node.getblock(block_b)["tx"]
        self.one_chain()

        self.log.info("A node that starts from the first block after all that comes to the same chain")
        late = len(self.nodes)
        self.dynamically_initialize_datadir(late)
        # The helper gives a new node a copy of the chain. This one is to fetch every block itself.
        for entry in ("blocks", "chainstate", "indexes", "evodb"):
            shutil.rmtree(get_datadir_path(self.options.tmpdir, late) / self.chain / entry, ignore_errors=True)
        self.add_dynamically_node(self.pq_args)
        self.start_node(late)
        assert_equal(self.nodes[late].getblockcount(), 0)
        self.reconnect(late)
        self.wait_until(lambda: self.nodes[late].getbestblockhash() == node.getbestblockhash(), timeout=180)
        force_finish_mnsync(self.nodes[late])
        self.mine(node)
        self.one_chain()
        for txid in (left_a, left_b):
            assert_equal(node.gettransaction(txid)["confirmations"] < 0, True)


if __name__ == '__main__':
    PQRetiredLocksTest().main()
