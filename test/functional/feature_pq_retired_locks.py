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

A lock of a payment that stays valid goes on binding after the retirement,
whatever the payment's size: as many payments on top of each other as a
mempool holds, with as many inputs as fit, and a block that spends an input
of the last one otherwise is refused by every node that has the lock.
"""

import shutil
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey, TaggedHash
from test_framework.p2p import P2PInterface
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, from_hex, msg_isdlock
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, get_datadir_path

GRACE = 12
# A post-quantum output whose tree is one leaf, the script OP_TRUE, and the script that spends it:
# the leaf script and the control block of a tree with nothing else in it
ANYONE_SCRIPT = bytes([0x52, 0x20]) + TaggedHash("DashPQ/leaf", bytes([0xd0, 1, 0x51]))
ANYONE_SPEND = bytes(CScript([bytes([0x51]), bytes([0xd1])]))
REBUILT = 1
# The most transactions a mempool holds on top of each other, and inputs for each of them so that
# together they are more than 2000
PACKAGE = 25
INPUTS_EACH = 81
SMALL_VALUE = 20000
REFUSED_FOR_A_LOCK = "conflict-tx-lock"
NOT_JUDGED_IN_FULL = "was not found void within the limits of the mempool: it stands"


class PQRetiredLocksTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--reorg", action="store_true",
                            help="The other part of this test: a reorganisation across the retirement, with a node that got a lock only when its transaction was in a block")

    def set_test_params(self):
        self.tripwire_key = ECKey()
        self.tripwire_key.generate()
        self.pq_args = [
            "-pqvbparams=pq:0:9999999999:0:10:8",
            f"-pqretirementgrace={GRACE}",
            f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
            "-whitelist=127.0.0.1",
        ]
        # The second node gets no transaction it was not there for: it does not ask for the mempools of the others
        self.set_dash_test_params(6, 4, [self.pq_args, self.pq_args + ["-syncmempool=0"]] + [self.pq_args] * 4)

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
        coins = self.prepare()
        if self.options.reorg:
            self.a_reorganisation_across_the_retirement(coins)
        else:
            self.one_chain_after_the_retirement(coins)

    def prepare(self):
        """Post-quantum outputs active, quorums for InstantSend and ChainLocks, a bounty at the tripwire
        key, and pairs of a legacy and a post-quantum coin."""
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
        self.bounty = (bounty_txid, bounty_vout)
        coins = []
        for _ in range(3):
            pq_address, legacy_address = node.pqgetnewaddress(), node.getnewaddress()
            coins.append((self.coin_of(node.sendtoaddress(legacy_address, 3), legacy_address), self.coin_of(node.sendtoaddress(pq_address, 3), pq_address)))
        # An output with a tree of one leaf that anyone can spend, for transactions made by hand
        anyone = CTransaction()
        anyone.nVersion = 2
        anyone.vout = [CTxOut(COIN, ANYONE_SCRIPT)]
        anyone_hex = node.signrawtransactionwithwallet(node.fundrawtransaction(anyone.serialize().hex())["hex"])["hex"]
        self.anyone_root = node.sendrawtransaction(anyone_hex)
        self.anyone_vout = next(o["n"] for o in node.decoderawtransaction(anyone_hex)["vout"] if o["scriptPubKey"]["hex"] == ANYONE_SCRIPT.hex())
        # And many small ones, for payments with as many inputs as a mempool holds on top of each other
        small = CTransaction()
        small.nVersion = 2
        small.vout = [CTxOut(SMALL_VALUE, ANYONE_SCRIPT)] * (PACKAGE * INPUTS_EACH)
        small_hex = node.signrawtransactionwithwallet(node.fundrawtransaction(small.serialize().hex())["hex"])["hex"]
        self.small_root = node.sendrawtransaction(small_hex)
        self.small_vouts = [o["n"] for o in node.decoderawtransaction(small_hex)["vout"] if o["scriptPubKey"]["hex"] == ANYONE_SCRIPT.hex()]
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        self.mine_cycle_quorum()
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=60)
        return coins

    def wait_for_lock_on(self, nodes, txid):
        """As wait_for_instantlock, for the nodes that are there."""
        def locked():
            try:
                return all(n.getrawtransaction(txid, True)["instantlock"] for n in nodes)
            except JSONRPCException:
                return False
        self.wait_until(locked, timeout=60)

    def spend_tripwire(self, nodes=None):
        """The proof of the tripwire, sent and locked. The block that takes it makes a retirement foreseeable."""
        node = self.nodes[0]
        tripwire_script = key_to_p2pkh_script(self.tripwire_key.get_pubkey().get_bytes())
        claim = CTransaction()
        claim.nVersion = 2
        claim.vin = [CTxIn(COutPoint(int(self.bounty[0], 16), self.bounty[1]))]
        claim.vout = [CTxOut(5 * COIN - 10000, tripwire_script)]
        sighash, err = LegacySignatureHash(tripwire_script, claim, 0, SIGHASH_ALL)
        assert err is None
        claim.vin[0].scriptSig = CScript([self.tripwire_key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL]), self.tripwire_key.get_pubkey().get_bytes()])
        self.wait_for_lock_on(nodes or self.nodes, node.sendrawtransaction(claim.serialize().hex()))

    def pay_mixed(self, legacy_coin, pq_coin, address):
        node = self.nodes[0]
        sent = node.send(outputs={address: 4}, options={"inputs": [legacy_coin, pq_coin], "add_inputs": False, "add_to_wallet": False})
        return node.sendrawtransaction(sent["hex"])

    def one_chain_after_the_retirement(self, coins):
        node = self.nodes[0]
        self.log.info("Three payments with a legacy and a post-quantum input are locked before the tripwire is spent")
        merchant = self.nodes[REBUILT].getnewaddress()
        payments = []
        for legacy_coin, pq_coin in coins:
            payments.append(self.pay_mixed(legacy_coin, pq_coin, merchant))
        self.wait_for_instantlock(*payments, timeout=60)
        taken, left_a, left_b = payments
        # The miner of this test will not have two of them in its blocks. The third it says nothing about.
        for txid in (left_a, left_b):
            node.prioritisetransaction(txid, -COIN)

        self.spend_tripwire()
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

        self.log.info("A node starts again without its mempool: it has the locks of the other two and not the payments")
        rebuilt = self.nodes[REBUILT]
        self.restart_node(REBUILT, extra_args=self.pq_args + ["-syncmempool=0", "-persistmempool=0"])
        self.reconnect(REBUILT)
        force_finish_mnsync(rebuilt)
        assert_equal(rebuilt.getrawmempool(), [])
        assert_equal([self.has_lock(rebuilt, txid) for txid in (left_a, left_b)], [True, True])

        self.log.info("At the retirement the two that no block took leave, and no node keeps a lock of theirs")
        self.mine(node, retirement - 1 - node.getblockcount())
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        for n in self.nodes:
            self.wait_until(lambda: left_a not in n.getrawmempool() and left_b not in n.getrawmempool())
            n.syncwithvalidationinterfacequeue()
            assert_equal([self.has_lock(n, txid) for txid in (left_a, left_b)], [False, False])
        self.one_chain()
        # The node that had the locks and not the payments takes another spend of what one of them spent, as any other node does
        assert_equal(rebuilt.testmempoolaccept([self.spend_again(coins[1][1])])[0]["allowed"], True)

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

        self.log.info("A chain of locked payments, each spending three outputs of the one before: what conflicts with one is refused at once")
        previous, outputs, value = self.anyone_root, [self.anyone_vout], COIN
        chain = []
        for _ in range(20):
            link = CTransaction()
            link.nVersion = 2
            link.vin = [CTxIn(COutPoint(int(previous, 16), n), ANYONE_SPEND) for n in outputs]
            link.vout = [CTxOut((value - 20000) // 3, ANYONE_SCRIPT)] * 3
            previous, outputs, value = node.sendrawtransaction(link.serialize().hex()), [0, 1, 2], (value - 20000) // 3 * 3
            self.wait_for_instantlock(previous, timeout=60)
            chain.append(previous)
        conflicting = CTransaction()
        conflicting.nVersion = 2
        conflicting.vin = [CTxIn(COutPoint(int(chain[-2], 16), 0), ANYONE_SPEND)]
        conflicting.vout = [CTxOut(100000, ANYONE_SCRIPT)]
        # Whether the lock of the last link binds is asked of every lock down the chain. Asked
        # once for each of them, that is twenty questions; asked once for each way down, three
        # to the power of nineteen.
        for n in self.nodes:
            with n.assert_debug_log([], unexpected_msgs=[NOT_JUDGED_IN_FULL]):
                assert_equal(n.testmempoolaccept([conflicting.serialize().hex()])[0]["reject-reason"], "tx-txlock-conflict")

        self.log.info("As many locked payments on top of each other as a mempool holds, with 2025 inputs between them: the lock of the last binds, in the mempool and in a block")
        small = [COutPoint(int(self.small_root, 16), n) for n in self.small_vouts]
        previous, value = None, 0
        for _ in range(PACKAGE):
            own = [small.pop() for _ in range(INPUTS_EACH - (1 if previous else 0))]
            link = CTransaction()
            link.nVersion = 2
            link.vin = [CTxIn(outpoint, ANYONE_SPEND) for outpoint in ([COutPoint(int(previous, 16), 0)] if previous else []) + own]
            value += SMALL_VALUE * (len(own) - 1)
            link.vout = [CTxOut(value, ANYONE_SCRIPT)]
            previous = node.sendrawtransaction(link.serialize().hex())
            self.sync_mempools()

            def locked():
                self.bump_mocktime(1)
                return all(n.getrawtransaction(previous, True)["instantlock"] for n in self.nodes)
            self.wait_until(locked, timeout=300, sleep=0.5)
        assert_equal(node.getmempoolentry(previous)["ancestorcount"], PACKAGE)
        one_more = CTransaction()
        one_more.nVersion = 2
        one_more.vin = [CTxIn(COutPoint(int(previous, 16), 0), ANYONE_SPEND)]
        one_more.vout = [CTxOut(value - SMALL_VALUE, ANYONE_SCRIPT)]
        assert_equal(node.testmempoolaccept([one_more.serialize().hex()])[0]["reject-reason"], "too-long-mempool-chain")
        conflicting = CTransaction()
        conflicting.nVersion = 2
        conflicting.vin = [CTxIn(own[0], ANYONE_SPEND)]
        conflicting.vout = [CTxOut(SMALL_VALUE // 2, ANYONE_SCRIPT)]
        conflicting.rehash()
        # A peer can send such a transaction as often as it likes, so for its mempool a node does
        # not go through 25 locks and 2025 outputs each time. Where it has the payments it asks
        # nothing: what is in the mempool can be in a block.
        for n in self.nodes:
            with n.assert_debug_log([], unexpected_msgs=[NOT_JUDGED_IN_FULL]):
                assert_equal(n.testmempoolaccept([conflicting.serialize().hex()])[0]["reject-reason"], "tx-txlock-conflict")
        # Where it has the locks and not the payments it looks a little way, and a lock that it has
        # not found void by then stands
        self.restart_node(REBUILT, extra_args=self.pq_args + ["-syncmempool=0", "-persistmempool=0"])
        rebuilt = self.nodes[REBUILT]
        assert_equal(rebuilt.getrawmempool(), [])
        assert self.has_lock(rebuilt, previous)
        with rebuilt.assert_debug_log([NOT_JUDGED_IN_FULL]):
            assert_equal(rebuilt.testmempoolaccept([conflicting.serialize().hex()])[0]["reject-reason"], "tx-txlock-conflict")
        self.log.info("A node that lost the lock mines a block with that spend: every node that has the lock judges it in full and refuses the block, and the next ChainLock ends it")
        tip = node.getbestblockhash()
        self.stop_node(REBUILT)
        self.start_node(REBUILT, extra_args=self.pq_args + ["-reindex", "-persistmempool=0"])
        self.wait_until(lambda: rebuilt.getbestblockhash() == tip, timeout=120)
        assert_equal(rebuilt.getrawmempool(), [])
        assert not self.has_lock(rebuilt, previous)
        rebuilt.sendrawtransaction(conflicting.serialize().hex())
        self.bump_mocktime(10 * 60 + 1)
        refused = self.generate(rebuilt, 1, sync_fun=self.no_op)[0]
        assert conflicting.hash in rebuilt.getblock(refused)["tx"]
        self.reconnect(REBUILT)
        holders = [n for n in self.nodes if n is not rebuilt]
        for n in holders:
            self.wait_until(lambda: {"invalid"} == {t["status"] for t in n.getchaintips() if t["hash"] == refused})
            assert_equal(n.getbestblockhash(), tip)
            assert REFUSED_FOR_A_LOCK in n.debug_log_path.read_text(encoding="utf-8")
        self.mine(node)
        settled = node.getbestblockhash()
        assert previous in node.getblock(settled)["tx"]
        self.wait_for_chainlocked_block_all_nodes(settled, timeout=60)
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), settled)
            assert_equal(n.getrawtransaction(previous, True)["confirmations"], 1)

    def a_reorganisation_across_the_retirement(self, coins):
        node, late = self.nodes[0], self.nodes[REBUILT]
        masternodes = self.nodes[2:]
        self.log.info("A payment with a legacy input is locked while one node is away, and kept out of blocks until the last block before the retirement")
        self.isolate_node(REBUILT)
        connected = [node] + masternodes
        legacy_coin, pq_coin = coins[0]
        payment = self.pay_mixed(legacy_coin, pq_coin, node.getnewaddress())
        self.wait_for_lock_on(connected, payment)
        node.prioritisetransaction(payment, -COIN)
        self.spend_tripwire(connected)
        self.bump_mocktime(1)
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(connected))
        retirement = node.getpqinfo()["retirement_height"]
        # A reorganisation of a block with a ChainLock is no reorganisation: there are none for this part
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        while node.getblockcount() < retirement - 2:
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=lambda: self.sync_blocks(connected))
        assert_equal(node.gettransaction(payment)["confirmations"], 0)
        # The node that was away comes back. Nobody sends it the payment again, or its lock.
        self.reconnect_isolated_node(REBUILT, 0)
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, REBUILT)
        self.sync_blocks()
        self.wait_for_sporks_same()
        assert payment not in late.getrawmempool()
        assert not self.has_lock(late, payment)

        node.prioritisetransaction(payment, COIN)
        self.bump_mocktime(1)
        last_of_grace = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        assert payment in node.getblock(last_of_grace)["tx"]
        assert_equal((node.getblockcount(), node.getpqinfo()["ecdsa_retired"]), (retirement - 1, True))
        # Now the lock reaches it: for a transaction that it has only ever seen in a block
        peer = late.add_p2p_connection(P2PInterface())
        peer.send_and_ping(from_hex(msg_isdlock(), node.getislocks([payment])[0]["hex"]))
        self.wait_until(lambda: self.has_lock(late, payment))
        late.disconnect_p2ps()

        self.log.info("Another branch leaves that block out and spends the payment's post-quantum input otherwise: every node follows it")
        self.isolate_node(0)
        node.invalidateblock(last_of_grace)
        self.wait_until(lambda: payment in node.getrawmempool())
        self.bump_mocktime(1)
        self.generateblock(node, node.getnewaddress(), [], sync_fun=self.no_op)
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        self.wait_until(lambda: payment not in node.getrawmempool())
        respent = node.sendrawtransaction(self.spend_again(pq_coin))
        self.bump_mocktime(10 * 60 + 1)
        other_branch = self.generate(node, 2, sync_fun=self.no_op)
        assert respent in node.getblock(other_branch[0])["tx"]
        node.reconsiderblock(last_of_grace)
        assert_equal(node.getbestblockhash(), other_branch[-1])
        self.reconnect_isolated_node(0, REBUILT)
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, 0)
        # The node that holds the lock without ever having had the payment in its mempool, the
        # masternodes that had it there, and the node that made the branch: one chain
        self.sync_blocks(timeout=60)
        for n in self.nodes:
            assert n.getrawtransaction(respent, True)["confirmations"] > 0
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        # Masternodes sign a ChainLock over a transaction without a lock when they have known it for ten minutes
        self.bump_mocktime(10 * 60 + 1)
        self.mine(node)
        self.one_chain()


if __name__ == '__main__':
    PQRetiredLocksTest().main()
