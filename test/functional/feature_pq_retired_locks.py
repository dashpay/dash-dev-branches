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
import sys
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey, TaggedHash
from test_framework.p2p import P2PInterface
from test_framework.messages import CInv, COIN, COutPoint, CTransaction, CTxIn, CTxOut, from_hex, hash256, msg_getdata, msg_inv, msg_isdlock, msg_tx, tx_from_hex, uint256_from_str
from test_framework.script import CScript, LegacySignatureHash, OP_RETURN, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync, get_datadir_path

GRACE = 12
# A post-quantum output whose tree is one leaf, the script OP_TRUE, and the script that spends it:
# the leaf script and the control block of a tree with nothing else in it
ANYONE_SCRIPT = bytes([0x52, 0x20]) + TaggedHash("DashPQ/leaf", bytes([0xd0, 1, 0x51]))
ANYONE_SPEND = bytes(CScript([bytes([0x51]), bytes([0xd1])]))
REBUILT = 1
# (with --blockfirst) the node that prunes
PRUNED = 5
MSG_ISDLOCK = 31
# How many blocks a lock waits for its transaction once ECDSA is retired
LOCK_WAITS = 24
# The most transactions a mempool holds on top of each other, and inputs for each of them so that
# together they are more than 2000
PACKAGE = 25
INPUTS_EACH = 81
SMALL_VALUE = 20000
REFUSED_FOR_A_LOCK = "conflict-tx-lock"
RETIRED = "mandatory-script-verify-flag-failed (Spend relies on ECDSA alone after ECDSA was retired)"
NOT_JUDGED_IN_FULL = "was not found void within the limits of the mempool: it stands"


class Announcer(P2PInterface):
    """Announces a transaction and then its lock, as a node of the base version does, and gives what it is asked for"""
    def __init__(self, tx_hex, lock_hex):
        super().__init__()
        self.tx, self.lock = tx_from_hex(tx_hex), from_hex(msg_isdlock(), lock_hex)
        self.tx.rehash()
        self.lock_hash = uint256_from_str(hash256(self.lock.serialize()))
        self.asked_for = []

    def announce(self):
        self.send_message(msg_inv([CInv(1, self.tx.sha256), CInv(MSG_ISDLOCK, self.lock_hash)]))

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.hash == self.tx.sha256:
                self.asked_for.append("transaction")
                self.send_message(msg_tx(self.tx))
            elif inv.hash == self.lock_hash:
                self.asked_for.append("lock")
                self.send_message(self.lock)


class PQRetiredLocksTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--reorg", action="store_true",
                            help="The other part of this test: a reorganisation across the retirement, with a node that got a lock only when its transaction was in a block")
        parser.add_argument("--replay", action="store_true",
                            help="A third part: the locks of payments that the retirement removed are sent to nodes again, at once and 150 blocks later")
        parser.add_argument("--latelock", action="store_true",
                            help="A fourth part: after the retirement a node gets a valid payment in a block and its lock afterwards, and is offered a branch without that block")
        parser.add_argument("--package", action="store_true",
                            help="A fifth part: after the retirement a package holds a payment that a lock waits for, between what conflicts with it and what spends from both")
        parser.add_argument("--blockfirst", action="store_true",
                            help="A seventh part: a block spends an output, and the lock of another spend of it comes afterwards, in every order with its payment: with ECDSA retired a node does what it does before the retirement")
        parser.add_argument("--retroactive", action="store_true",
                            help="An eighth part: once a retirement is foreseen, masternodes make no lock for a payment through ECDSA alone that they find in a block, as they make none for it in the mempool")
        parser.add_argument("--waited", action="store_true",
                            help="A sixth part: a lock reaches two nodes at different heights, and its payment both of them later: what they hold does not depend on when each learned of the lock, before the retirement and after it")

    def set_test_params(self):
        self.tripwire_key = ECKey()
        self.tripwire_key.generate()
        self.pq_args = [
            "-pqvbparams=pq:0:9999999999:0:10:8",
            f"-pqretirementgrace={GRACE}",
            f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
            "-whitelist=127.0.0.1",
        ]
        # The second node gets no transaction it was not there for: it does not ask for the mempools of the others.
        # One part of the test has a third node that is no masternode.
        nodes = 11 if "--blockfirst" in sys.argv else 8 if "--waited" in sys.argv else 7 if "--latelock" in sys.argv else 6
        args = [self.pq_args, self.pq_args + ["-syncmempool=0"]] + [self.pq_args] * (nodes - 2)
        if "--blockfirst" in sys.argv:
            # One of the nodes prunes, and so has no index of transactions
            args[PRUNED] = self.pq_args + ["-prune=1", "-fastprune", "-txindex=0"]
        self.set_dash_test_params(nodes, 4, args)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def has_lock(self, n, txid):
        return n.getislocks([txid])[0] != "None"

    def lock_processed(self, n, txid):
        """How often the node has taken up a lock for this transaction: what it says of every lock, before it decides anything."""
        return sum(1 for line in n.debug_log_path.read_text(encoding="utf-8").splitlines()
                   if f"ProcessInstantSendLock -- txid={txid}" in line and "processing islock" in line)

    def serves_lock(self, n, lock_hex):
        """Whether the node gives a peer this lock when asked: it does for a lock it keeps, also for one that waits for its transaction."""
        peer = n.add_p2p_connection(P2PInterface())
        peer.send_and_ping(msg_getdata([CInv(MSG_ISDLOCK, uint256_from_str(hash256(from_hex(msg_isdlock(), lock_hex).serialize())))]))
        served = "isdlock" in peer.last_message
        peer.peer_disconnect()
        peer.wait_for_disconnect()
        return served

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
        elif self.options.replay:
            self.locks_of_removed_payments_sent_again(coins)
        elif self.options.latelock:
            self.a_lock_that_comes_after_its_block(coins)
        elif self.options.package:
            self.a_package_with_a_payment_that_a_lock_waits_for(coins)
        elif self.options.waited:
            self.a_lock_that_waited_longer_at_one_node_than_at_another(coins)
        elif self.options.blockfirst:
            self.a_lock_that_comes_after_a_block_that_spent_its_output(coins)
        elif self.options.retroactive:
            self.payments_that_masternodes_find_in_a_block(coins)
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
        self.claim_hex = None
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

    def tripwire_claim(self):
        """The proof of the tripwire, made once: every branch that spends the bounty spends it with these bytes."""
        if self.claim_hex is None:
            tripwire_script = key_to_p2pkh_script(self.tripwire_key.get_pubkey().get_bytes())
            claim = CTransaction()
            claim.nVersion = 2
            claim.vin = [CTxIn(COutPoint(int(self.bounty[0], 16), self.bounty[1]))]
            claim.vout = [CTxOut(5 * COIN - 10000, tripwire_script)]
            sighash, err = LegacySignatureHash(tripwire_script, claim, 0, SIGHASH_ALL)
            assert err is None
            claim.vin[0].scriptSig = CScript([self.tripwire_key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL]), self.tripwire_key.get_pubkey().get_bytes()])
            self.claim_hex = claim.serialize().hex()
        return self.claim_hex

    def spend_tripwire(self, nodes=None):
        """The proof of the tripwire, sent and locked. The block that takes it makes a retirement foreseeable."""
        self.wait_for_lock_on(nodes or self.nodes, self.nodes[0].sendrawtransaction(self.tripwire_claim()))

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
        # (Its wallet, which the payments pay, is not to put them back: a wallet does that at a
        # start for a payment it does not take for locked, and while the node's start is still
        # importing blocks no payment counts as locked.)
        self.restart_node(REBUILT, extra_args=self.pq_args + ["-syncmempool=0", "-persistmempool=0", "-walletbroadcast=0"])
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
        self.restart_node(REBUILT, extra_args=self.pq_args + ["-syncmempool=0", "-persistmempool=0", "-walletbroadcast=0"])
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

    def cut_off(self, index):
        # Not the framework's disconnect_nodes: it finds a peer by "testnode1" in its name, which
        # is in "testnode10" too, and this test runs eleven nodes
        def peers(n, other):
            return [peer["id"] for peer in n.getpeerinfo() if "(testnode{})".format(other) in peer["subver"]]
        n = self.nodes[index]
        for i in range(len(self.nodes)):
            if i == index:
                continue
            for peer_id in peers(n, i):
                try:
                    n.disconnectnode(nodeid=peer_id)
                except JSONRPCException as e:
                    if e.error["code"] != -29:  # RPC_CLIENT_NODE_NOT_CONNECTED
                        raise
            self.wait_until(lambda: not peers(n, i) and not peers(self.nodes[i], index), timeout=10)

    def without_chainlocks(self, without):
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800 if without else 0)
        self.wait_for_sporks_same()

    def locks_of_removed_payments_sent_again(self, coins):
        node = self.nodes[0]
        self.log.info("Payments that the retirement will remove are locked before the tripwire is spent: with a legacy input, and through the ECDSA leaf of a two-leaf address")
        two_leaf = node.pqgetnewaddress("", "fallback")
        # (the wallet is not to pay for them with the coins of this test)
        prepared = [coin for pair in coins for coin in pair]
        node.lockunspent(False, prepared)
        two_leaf_coins = [self.coin_of(node.sendtoaddress(two_leaf, 3), two_leaf) for _ in range(3)]
        node.lockunspent(True, prepared)
        self.bump_mocktime(10 * 60 + 1)
        self.mine(node)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=60)
        merchant = self.nodes[REBUILT].getnewaddress()
        # Two of each: one for now, one for 150 blocks later
        rounds = []
        for (legacy_coin, pq_coin), two_leaf_coin in zip(coins[:2], two_leaf_coins):
            mixed = self.pay_mixed(legacy_coin, pq_coin, merchant)
            by_ecdsa_leaf = self.spend_again(two_leaf_coin)
            # While no retirement is in sight the wallet spends that address through its ECDSA leaf
            assert len(node.decoderawtransaction(by_ecdsa_leaf)["vin"][0]["scriptSig"]["hex"]) < 1000
            rounds.append({"payments": [mixed, node.sendrawtransaction(by_ecdsa_leaf)], "coins": [pq_coin, two_leaf_coin]})
        # And one whose output nobody spends again: its lock will wait without end
        parked_raw = self.spend_again(two_leaf_coins[2])
        parked = node.sendrawtransaction(parked_raw)
        doomed = [txid for r in rounds for txid in r["payments"]] + [parked]
        self.wait_for_instantlock(*doomed, timeout=60)
        parked_lock = node.getislocks([parked])[0]["hex"]
        for r in rounds:
            r["locks"] = [node.getislocks([txid])[0]["hex"] for txid in r["payments"]]
            r["raw"] = [node.getrawtransaction(txid) for txid in r["payments"]]
        # The miner of this test will not have them in its blocks
        for txid in doomed:
            node.prioritisetransaction(txid, -COIN)
        self.spend_tripwire()
        self.mine(node)
        retirement = node.getpqinfo()["retirement_height"]
        self.mine(node, retirement - 1 - node.getblockcount())
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        for n in self.nodes:
            self.wait_until(lambda: not any(txid in n.getrawmempool() for txid in doomed))
            n.syncwithvalidationinterfacequeue()
            assert_equal([self.has_lock(n, txid) for txid in doomed], [False] * len(doomed))
        self.one_chain()

        def asked_for_when_announced(announcer):
            """How often the node asks the peer for the payment when the peer announces it once more"""
            before = announcer.asked_for.count("transaction")
            announcer.send_message(msg_inv([CInv(1, announcer.tx.sha256)]))
            for _ in range(4):
                announcer.sync_with_ping()
                self.bump_mocktime(3)
                time.sleep(0.5)
            announcer.sync_with_ping()
            return announcer.asked_for.count("transaction") - before

        def sent_again(r, by_peer_of, with_block_from, label):
            """Whoever kept the locks sends them and the payments to one node after the payer has
            spent the post-quantum inputs again, first while those spends are in the mempools,
            then when a block without a ChainLock holds them."""
            respent = [node.sendrawtransaction(self.spend_again(coin)) for coin in r["coins"]]
            self.sync_mempools()
            target = self.nodes[by_peer_of]
            peer = target.add_p2p_connection(P2PInterface())
            for lock in r["locks"]:
                peer.send_and_ping(from_hex(msg_isdlock(), lock))
            # The node has taken up both locks
            self.wait_until(lambda: all(self.lock_processed(target, txid) > 0 for txid in r["payments"]))
            target.syncwithvalidationinterfacequeue()
            self.bump_mocktime(1)
            time.sleep(1)
            # Trying the payments changes nothing in the mempool, and neither does a peer that sends them
            reasons = [target.testmempoolaccept([raw])[0]["reject-reason"] for raw in r["raw"]]
            assert_equal(reasons, ["txn-mempool-conflict", RETIRED])
            assert all(txid in target.getrawmempool() for txid in respent)
            # The lock that names a legacy output binds nothing by what the chain shows: it was
            # dropped. The one that names a post-quantum output waits for its transaction.
            log = target.debug_log_path.read_text(encoding="utf-8")
            assert f"txid={r['payments'][0]}" in log and "names an output that is not post-quantum and binds nothing with ECDSA retired: dropped" in log
            assert_equal([self.serves_lock(target, lock) for lock in r["locks"]], [False, True])
            for raw in r["raw"]:
                peer.send_and_ping(msg_tx(tx_from_hex(raw)))
            assert peer.is_connected
            self.bump_mocktime(1)
            time.sleep(1)
            for n in self.nodes:
                assert all(txid in n.getrawmempool() for txid in respent), label
                assert not any(txid in n.getrawmempool() for txid in r["payments"])
            target.disconnect_p2ps()

            # A block takes the new spends, and has no ChainLock yet. The locks reach another node.
            self.without_chainlocks(True)
            self.bump_mocktime(10 * 60 + 1)
            block = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
            assert all(txid in node.getblock(block)["tx"] for txid in respent)
            holder = self.nodes[with_block_from]
            holder.syncwithvalidationinterfacequeue()
            invalidated = holder.debug_log_path.read_text(encoding="utf-8").count("invalidating block")
            peer = holder.add_p2p_connection(P2PInterface())
            for lock in r["locks"]:
                peer.send_and_ping(from_hex(msg_isdlock(), lock))
            self.bump_mocktime(1)
            time.sleep(2)
            # And the payments themselves, which a node refuses for the input that the block spent
            for raw in r["raw"]:
                peer.send_and_ping(msg_tx(tx_from_hex(raw)))
            time.sleep(1)
            holder.syncwithvalidationinterfacequeue()
            holder.disconnect_p2ps()
            # No node holds the block against a lock that binds nothing
            assert_equal(holder.debug_log_path.read_text(encoding="utf-8").count("invalidating block"), invalidated)
            assert_equal([n.getbestblockhash() for n in self.nodes], [block] * len(self.nodes))
            assert_equal([self.has_lock(n, txid) for n in self.nodes for txid in r["payments"]], [False] * (2 * len(self.nodes)))
            self.without_chainlocks(False)
            self.mine(node)
            self.one_chain()

        self.log.info("A node that was rebuilt does not remember the locks: they are sent to it, and nothing follows")
        for index in (REBUILT, 2):
            self.restart_node(index, extra_args=self.pq_args + ["-reindex"] + (["-syncmempool=0"] if index == REBUILT else []))
            self.reconnect(index)
        self.wait_until(lambda: all(n.getbestblockhash() == node.getbestblockhash() for n in self.nodes), timeout=120)
        for index in (REBUILT, 2):
            force_finish_mnsync(self.nodes[index])

        self.log.info("A lock waits for a payment through an ECDSA leaf, which can never come: while it is in the queue a node asks for the payment whenever a peer announces it")
        keeper = self.nodes[REBUILT]
        taken_up = self.lock_processed(keeper, parked)
        announcer = keeper.add_p2p_connection(Announcer(parked_raw, parked_lock))
        announcer.send_and_ping(announcer.lock)
        self.wait_until(lambda: self.lock_processed(keeper, parked) > taken_up)
        # (the node says that it takes a lock up before it has queued it)
        self.wait_until(lambda: self.serves_lock(keeper, parked_lock))
        # (as the base version does for a lock that waits: the payment is refused each time, for its scripts, and nobody is scored)
        assert_equal([asked_for_when_announced(announcer), asked_for_when_announced(announcer)], [1, 1])
        assert_equal(keeper.testmempoolaccept([parked_raw])[0]["reject-reason"], RETIRED)
        assert announcer.is_connected
        keeper.disconnect_p2ps()

        sent_again(rounds[0], by_peer_of=2, with_block_from=REBUILT, label="a rebuilt node")

        self.log.info("A lock that waits for a payment that can never come does not wait for good")
        # The output it names was spent through its other leaf, in a block that is under a
        # ChainLock now: the chain has decided, and the lock is forgotten on both nodes
        waiting = rounds[0]["locks"][1]
        for index in (2, REBUILT):
            self.nodes[index].syncwithvalidationinterfacequeue()
            assert "a block under a ChainLock spent what it names for another transaction: forgotten" in self.nodes[index].debug_log_path.read_text(encoding="utf-8")
            assert_equal(self.serves_lock(self.nodes[index], waiting), False)
            # and is not taken up when it is sent again
            taken_up = self.lock_processed(self.nodes[index], rounds[0]["payments"][1])
            peer = self.nodes[index].add_p2p_connection(P2PInterface())
            peer.send_and_ping(from_hex(msg_isdlock(), waiting))
            self.bump_mocktime(1)
            time.sleep(1)
            assert_equal(self.lock_processed(self.nodes[index], rounds[0]["payments"][1]), taken_up)
            assert_equal(self.serves_lock(self.nodes[index], waiting), False)
            self.nodes[index].disconnect_p2ps()

        self.log.info("150 blocks later no node remembers them: they are sent to nodes that were never rebuilt, and nothing follows")
        self.mine(node, 150)
        self.one_chain()

        self.log.info("The lock whose output nobody spent was set aside: the node has it, and asks for its payment as for any payment it has refused, once after a block")
        assert any(f"txid={parked}" in line and "set aside" in line for line in keeper.debug_log_path.read_text(encoding="utf-8").splitlines())
        assert not any(f"txid={parked}" in line and "forgotten" in line for line in keeper.debug_log_path.read_text(encoding="utf-8").splitlines())
        assert keeper.gettxout(two_leaf_coins[2]["txid"], two_leaf_coins[2]["vout"]) is not None
        assert_equal(self.serves_lock(keeper, parked_lock), False)
        taken_up = self.lock_processed(keeper, parked)
        announcer = keeper.add_p2p_connection(Announcer(parked_raw, parked_lock))
        announcer.send_and_ping(announcer.lock)
        self.bump_mocktime(1)
        time.sleep(1)
        assert_equal(self.lock_processed(keeper, parked), taken_up)
        assert_equal([asked_for_when_announced(announcer), asked_for_when_announced(announcer), asked_for_when_announced(announcer)], [1, 0, 0])
        # and once more after the next block, which is when a node forgets what it has refused
        self.mine(node)
        self.sync_blocks()
        assert_equal([asked_for_when_announced(announcer), asked_for_when_announced(announcer)], [1, 0])
        assert announcer.is_connected
        keeper.disconnect_p2ps()
        assert_equal([self.has_lock(n, parked) for n in self.nodes], [False] * len(self.nodes))
        sent_again(rounds[1], by_peer_of=3, with_block_from=4, label="150 blocks later")

        self.log.info("A node that gets such a lock only after the ChainLock that decided against it keeps it apart from the locks that wait")
        # Nothing it names is left in the chain, and nothing the node has says that it could come
        # back. It takes no place among the locks that wait in the queue or were set aside from it.
        # (Every node here was sent the lock before that ChainLock, by relay: one that restarts has forgotten it.)
        unseen = "names no output that this node sees in the chain or on its way there: set aside among the last 256 such"
        late, waiting, payment = self.nodes[REBUILT], rounds[1]["locks"][1], rounds[1]["payments"][1]
        self.restart_node(REBUILT, extra_args=self.pq_args + ["-syncmempool=0"])
        self.reconnect(REBUILT)
        force_finish_mnsync(late)
        self.mine(node)
        self.one_chain()
        late.syncwithvalidationinterfacequeue()
        self.send_lock(late, waiting, payment)
        taken_up = self.lock_processed(late, payment)
        # Sent again, it is known
        peer = late.add_p2p_connection(P2PInterface())
        peer.send_and_ping(from_hex(msg_isdlock(), waiting))
        self.bump_mocktime(1)
        time.sleep(1)
        late.disconnect_p2ps()
        log = late.debug_log_path.read_text(encoding="utf-8")
        assert_equal(sum(1 for line in log.splitlines() if f"txid={payment}" in line and unseen in line), 1)
        assert_equal(self.lock_processed(late, payment), taken_up)
        assert_equal((self.serves_lock(late, waiting), self.has_lock(late, payment)), (False, False))

        self.log.info("The lock of a payment that spends from one the node has not got yet is kept the same way, and joined to the payment when it comes")
        # What a node sees of it is the same: nothing it names is in the chain or on its way there
        holders = [n for n in self.nodes if n is not late]
        self.cut_off(REBUILT)
        parent_hex = self.spend_again(coins[2][1])
        parent = node.sendrawtransaction(parent_hex)
        child_raw = node.createrawtransaction([{"txid": parent, "vout": 0}], {node.pqgetnewaddress(): Decimal(3) - Decimal("0.0002")})
        child_hex = node.signrawtransactionwithwallet(child_raw)["hex"]
        child = node.sendrawtransaction(child_hex)
        self.wait_for_lock_on(holders, parent)
        self.wait_for_lock_on(holders, child)
        child_lock = node.getislocks([child])[0]["hex"]
        self.send_lock(late, child_lock, child)
        assert any(f"txid={child}" in line and unseen in line for line in late.debug_log_path.read_text(encoding="utf-8").splitlines())
        assert_equal(self.serves_lock(late, child_lock), False)
        peer = late.add_p2p_connection(P2PInterface())
        for raw in (parent_hex, child_hex):
            peer.send_and_ping(msg_tx(tx_from_hex(raw)))
        self.wait_until(lambda: self.is_locked(late, child), timeout=30)
        assert_equal((self.has_lock(late, child), self.is_locked(late, parent)), (True, False))
        late.disconnect_p2ps()
        self.reconnect(REBUILT)
        self.mine(node)
        self.one_chain()

    def a_package_with_a_payment_that_a_lock_waits_for(self, coins):
        node, target = self.nodes[0], self.nodes[2]
        others = [n for n in self.nodes if n is not target]
        self.log.info("ECDSA is retired")
        self.spend_tripwire()
        self.mine(node)
        self.mine(node, node.getpqinfo()["retirement_height"] - 1 - node.getblockcount())
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        self.one_chain()

        self.log.info("A node with a full mempool has a spend of a post-quantum output and a child of it; a lock waits for another spend of that output")
        self.restart_node(2, extra_args=self.pq_args + ["-maxmempool=5", "-datacarriersize=100000"])
        self.reconnect(2)
        force_finish_mnsync(target)
        self.sync_blocks()
        self.cut_off(2)
        # Filled with transactions that anyone can make: what the node asks of a transaction
        # is then more than the relay minimum
        relay_fee = target.getmempoolinfo()["minrelaytxfee"]
        small = iter(self.small_vouts)
        while target.getmempoolinfo()["mempoolminfee"] <= relay_fee * 3:
            filler = CTransaction()
            filler.nVersion = 2
            filler.vin = [CTxIn(COutPoint(int(self.small_root, 16), next(small)), ANYONE_SPEND) for _ in range(14)]
            filler.vout = [CTxOut(0, CScript([OP_RETURN, bytes(67000)]))]
            try:
                target.sendrawtransaction(filler.serialize().hex(), 0)
            except JSONRPCException as refused:
                assert "mempool min fee not met" in refused.error["message"] or "mempool full" in refused.error["message"], refused.error

        def signed(inputs, fee, parents=()):
            spent = [{"txid": i, "vout": 0} if isinstance(i, str) else i for i in inputs]
            value = sum(Decimal(str(parent["vout"][0]["value"])) for parent in parents) + Decimal(3) * (len(spent) - len(parents))
            raw = node.createrawtransaction(spent, {node.pqgetnewaddress(): value - fee})
            prevtxs = [{"txid": parent["txid"], "vout": 0, "scriptPubKey": parent["vout"][0]["scriptPubKey"]["hex"], "amount": parent["vout"][0]["value"]} for parent in parents]
            result = node.signrawtransactionwithwallet(raw, prevtxs)
            assert result["complete"], result
            return result["hex"], node.decoderawtransaction(result["hex"])

        pq_coin = coins[0][1]
        conflict_hex, conflict = signed([pq_coin], Decimal("0.01"))
        child_hex, child = signed([conflict["txid"]], Decimal("0.02"), [conflict])
        for tx_hex in (conflict_hex, child_hex):
            target.sendrawtransaction(tx_hex)
        # Another spend of that output, which pays what the others ask and less than this node does
        locked_hex, locked = signed([pq_coin], Decimal("0.0001"))
        node.sendrawtransaction(locked_hex)
        self.wait_for_lock_on(others, locked["txid"])
        peer = target.add_p2p_connection(P2PInterface())
        peer.send_and_ping(from_hex(msg_isdlock(), node.getislocks([locked["txid"]])[0]["hex"]))
        self.wait_until(lambda: self.lock_processed(target, locked["txid"]) > 0)
        time.sleep(1)
        assert_equal(target.testmempoolaccept([locked_hex])[0]["reject-reason"], "mempool min fee not met")
        # (trying it has removed nothing)
        mempool = target.getrawmempool()
        assert conflict["txid"] in mempool and child["txid"] in mempool

        self.log.info("In a package nothing gives way: one with the locked payment is refused, and the mempool is as it was")
        def refused_whole(package, failed_txid, reason):
            before = sorted(target.getrawmempool())
            fee_before = target.getmempoolinfo()["mempoolminfee"]
            for tried in target.testmempoolaccept(package):
                assert not tried.get("allowed", False), tried
            try:
                target.submitpackage(package)
                raise AssertionError("the package was taken")
            except JSONRPCException as refused:
                assert_equal(refused.error["message"], f"{failed_txid} failed: {reason}")
            assert_equal(sorted(target.getrawmempool()), before)
            assert_equal(target.getmempoolinfo()["mempoolminfee"], fee_before)

        def spending_both(first, second, fee):
            value = first["vout"][0]["value"] + second["vout"][0]["value"] - fee
            raw = node.createrawtransaction([{"txid": first["txid"], "vout": 0}, {"txid": second["txid"], "vout": 0}], {node.pqgetnewaddress(): value})
            result = node.signrawtransactionwithwallet(raw, [{"txid": parent["txid"], "vout": 0, "scriptPubKey": parent["vout"][0]["scriptPubKey"]["hex"],
                                                              "amount": parent["vout"][0]["value"]} for parent in (first, second)])
            assert result["complete"], result
            return result["hex"]

        # The child that the mempool has, the locked payment, and a payment that spends from
        # both and pays for the locked one. If what conflicts with the locked payment gave way
        # here, the child would go with it, and the last payment's input with the child.
        refused_whole([child_hex, locked_hex, spending_both(child, locked, Decimal("0.05"))], locked["txid"], "txn-mempool-conflict")
        # The same with a member the mempool does not have yet, which pays too little alone:
        # it would be added, and removed again when the locked payment is, and the locked
        # payment would be in the mempool for a fee that a member which is then refused paid
        other_child_hex, other_child = signed([child["txid"]], Decimal("0.0001"), [child])
        assert_equal(target.testmempoolaccept([other_child_hex])[0]["reject-reason"], "mempool min fee not met")
        # (the first member that failed is named, with why it did: nothing was looked at as a package)
        refused_whole([other_child_hex, locked_hex, spending_both(other_child, locked, Decimal("0.2"))], other_child["txid"], "mempool min fee not met")
        after_hex, after = signed([locked["txid"]], Decimal("0.05"), [locked])
        assert_equal(target.testmempoolaccept([locked_hex, after_hex])[0]["reject-reason"], "txn-mempool-conflict")
        mempool = target.getrawmempool()
        assert conflict["txid"] in mempool and child["txid"] in mempool and locked["txid"] not in mempool

        self.log.info("Alone, the locked payment makes what conflicts with it give way, when it pays what the node asks")
        assert_raises_rpc_error(-26, "mempool min fee not met", target.sendrawtransaction, locked_hex)
        assert conflict["txid"] in target.getrawmempool()
        target.prioritisetransaction(locked["txid"], COIN // 100)
        assert_equal(target.sendrawtransaction(locked_hex), locked["txid"])
        mempool = target.getrawmempool()
        assert locked["txid"] in mempool
        assert not any(txid in mempool for txid in (conflict["txid"], child["txid"]))
        # Everything the mempool holds spends what is there
        for txid in mempool:
            for vin in target.getrawtransaction(txid, True)["vin"]:
                assert vin["txid"] in mempool or target.gettxout(vin["txid"], vin["vout"], False) is not None
        self.wait_until(lambda: self.has_lock(target, locked["txid"]), timeout=30)
        # What spends from the locked payment is taken after it
        assert_equal(target.sendrawtransaction(after_hex), after["txid"])
        target.disconnect_p2ps()

        self.log.info("The node joins the others again and a block takes the locked payment")
        self.restart_node(2, extra_args=self.pq_args)
        self.reconnect(2)
        force_finish_mnsync(target)
        self.mine(node)
        assert locked["txid"] in node.getblock(node.getbestblockhash())["tx"]
        self.one_chain()

    def send_lock(self, n, lock_hex, txid):
        taken_up = self.lock_processed(n, txid)
        peer = n.add_p2p_connection(P2PInterface())
        peer.send_and_ping(from_hex(msg_isdlock(), lock_hex))
        self.wait_until(lambda: self.lock_processed(n, txid) > taken_up, timeout=30)
        n.disconnect_p2ps()

    def locked_payment(self, coin, holders):
        """A payment that the holders have locked and no miner takes, another spend of its coin, and the lock"""
        node = self.nodes[0]
        pay_hex, other_hex = self.spend_again(coin), self.spend_again(coin)
        pay = node.sendrawtransaction(pay_hex)
        node.prioritisetransaction(pay, -COIN)
        self.wait_for_lock_on(holders, pay)
        return pay, pay_hex, other_hex, node.getislocks([pay])[0]["hex"]

    def is_locked(self, n, txid):
        try:
            return n.getrawtransaction(txid, True)["instantlock"]
        except JSONRPCException:
            return None

    def announced_by_a_peer(self, n, pay, pay_hex, lock_hex):
        peer = n.add_p2p_connection(Announcer(pay_hex, lock_hex))
        peer.announce()

        def arrived():
            self.bump_mocktime(3)
            return self.is_locked(n, pay)
        self.wait_until(arrived, timeout=60)
        n.disconnect_p2ps()
        return sorted(peer.asked_for)

    def a_lock_that_waited_longer_at_one_node_than_at_another(self, coins):
        """Nothing a node decides about whether a lock binds may depend on when that node learned of the
        lock or of its transaction. A lock whose payment spends post-quantum outputs alone binds after
        the retirement as before it. It reaches one node 25 blocks before the payment and another 5
        blocks before it; both get the payment at the same block. With ECDSA retired a lock that has
        waited 24 blocks leaves the queue from which peers are served, and waits on."""
        node = self.nodes[0]
        early, late, miner = 1, 2, 3
        holders = [node] + [mn.get_node(self) for mn in self.mninfo]
        for index in (early, late, miner):
            force_finish_mnsync(self.nodes[index])
        # Post-quantum coins for the payments below, made while legacy coins can still pay for them
        pq_coins = [coins[i][1] for i in range(3)]
        for _ in range(3):
            address = node.pqgetnewaddress()
            pq_coins.append(self.coin_of(node.sendtoaddress(address, 3), address))
        self.mine(node)

        def advance(count):
            # The three nodes hear of nothing but the blocks
            for _ in range(count):
                self.bump_mocktime(1)
                block = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(holders))[0]
                raw = node.getblock(block, 0)
                for index in (early, late, miner):
                    self.nodes[index].submitblock(raw)
                    assert_equal(self.nodes[index].getbestblockhash(), block)

        send_lock, is_locked = self.send_lock, self.is_locked

        def locked_payment(coin):
            return self.locked_payment(coin, holders)

        def lock_at_two_heights(coin, retired):
            assert_equal(node.getpqinfo()["ecdsa_retired"], retired)
            for index in (early, late, miner):
                self.cut_off(index)
            a, b, c = self.nodes[early], self.nodes[late], self.nodes[miner]
            pay, pay_hex, other_hex, lock_hex = locked_payment(coin)
            send_lock(a, lock_hex, pay)
            advance(LOCK_WAITS - 4)
            send_lock(b, lock_hex, pay)
            advance(5)
            seen = {}
            # What peers get of a lock that waits: this is all that the length of the wait changes
            seen["given to a peer that asks"] = (self.serves_lock(a, lock_hex), self.serves_lock(b, lock_hex))
            set_aside = [f"txid={pay}" in line and "set aside" in line for line in a.debug_log_path.read_text(encoding="utf-8").splitlines()]
            assert_equal(any(set_aside), retired)
            for n in (a, b):
                n.sendrawtransaction(pay_hex)
            self.wait_until(lambda: is_locked(a, pay) and is_locked(b, pay), timeout=60)
            seen["locked"] = (is_locked(a, pay), is_locked(b, pay))
            seen["has the lock"] = (self.has_lock(a, pay), self.has_lock(b, pay))
            seen["another spend of the coin"] = tuple(n.testmempoolaccept([other_hex])[0].get("reject-reason") for n in (a, b))
            # A miner that never heard of the payment or its lock takes the other spend
            c.sendrawtransaction(other_hex)
            self.bump_mocktime(10 * 60 + 1)
            tip = a.getbestblockhash()
            block = self.generate(c, 1, sync_fun=self.no_op)[0]
            raw = c.getblock(block, 0)
            seen["a block with the other spend"] = (a.submitblock(raw), b.submitblock(raw))
            seen["stays at its tip"] = (a.getbestblockhash() == tip, b.getbestblockhash() == tip)
            # One chain again: the miner gives its block up, and the payment is mined
            for index in (early, late, miner):
                self.reconnect(index)
            c.invalidateblock(block)
            node.prioritisetransaction(pay, COIN)
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.sync_blocks)
            assert_equal(len(set(n.getbestblockhash() for n in self.nodes)), 1)
            return seen

        self.log.info("Before the retirement: the base version's rule")
        before = lock_at_two_heights(pq_coins[0], retired=False)
        assert_equal(before, {"given to a peer that asks": (True, True), "locked": (True, True), "has the lock": (True, True),
                              "another spend of the coin": ("tx-txlock-conflict", "tx-txlock-conflict"),
                              "a block with the other spend": (REFUSED_FOR_A_LOCK, REFUSED_FOR_A_LOCK), "stays at its tip": (True, True)})

        self.spend_tripwire()
        self.mine(node)
        self.mine(node, node.getpqinfo()["retirement_height"] - 1 - node.getblockcount())
        assert node.getpqinfo()["ecdsa_retired"]

        self.log.info("With ECDSA retired the two nodes hold the same, and the same as before the retirement")
        after = lock_at_two_heights(pq_coins[1], retired=True)
        assert_equal(after, before | {"given to a peer that asks": (False, True)})

        announced_by_a_peer = self.announced_by_a_peer

        self.log.info("The payment comes as a node sends it: announced, and its lock announced right after it")
        a = self.nodes[early]
        self.cut_off(early)
        pay, pay_hex, _, lock_hex = locked_payment(pq_coins[2])
        send_lock(a, lock_hex, pay)
        for _ in range(LOCK_WAITS + 1):
            self.bump_mocktime(1)
            a.submitblock(node.getblock(self.generate(node, 1, sync_fun=lambda: self.sync_blocks(holders + [self.nodes[late], self.nodes[miner]]))[0], 0))
        assert_equal(self.serves_lock(a, lock_hex), False)
        # It has the lock and does not ask for it again, and the payment is locked when it is there
        assert_equal(announced_by_a_peer(a, pay, pay_hex, lock_hex), ["transaction"])
        assert_equal((is_locked(a, pay), self.has_lock(a, pay)), (True, True))

        self.log.info("The payment comes in a block and from no peer: the lock that was set aside is joined to it there")
        pay, pay_hex, _, lock_hex = locked_payment(pq_coins[5])
        send_lock(a, lock_hex, pay)
        for _ in range(LOCK_WAITS + 1):
            self.bump_mocktime(1)
            a.submitblock(node.getblock(self.generate(node, 1, sync_fun=lambda: self.sync_blocks(holders + [self.nodes[late], self.nodes[miner]]))[0], 0))
        assert_equal((self.serves_lock(a, lock_hex), is_locked(a, pay)), (False, None))
        node.prioritisetransaction(pay, COIN)
        self.bump_mocktime(1)
        with_payment = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(holders + [self.nodes[late], self.nodes[miner]]))[0]
        assert pay in node.getblock(with_payment)["tx"]
        a.submitblock(node.getblock(with_payment, 0))
        assert_equal(a.getbestblockhash(), with_payment)
        self.wait_until(lambda: is_locked(a, pay), timeout=30)
        assert_equal(self.has_lock(a, pay), True)

        self.log.info("A node that was restarted between the lock and the payment has forgotten the lock, and takes it again")
        pay, pay_hex, _, lock_hex = locked_payment(pq_coins[3])
        send_lock(a, lock_hex, pay)
        self.restart_node(early, extra_args=self.pq_args + ["-syncmempool=0"])
        force_finish_mnsync(a)
        assert_equal(self.serves_lock(a, lock_hex), False)
        assert_equal(announced_by_a_peer(a, pay, pay_hex, lock_hex), ["lock", "transaction"])
        assert_equal((is_locked(a, pay), self.has_lock(a, pay)), (True, True))

        self.log.info("A lock that is sent to a node that has its payment is taken, whatever came before")
        pay, pay_hex, _, lock_hex = locked_payment(pq_coins[4])
        a.sendrawtransaction(pay_hex)
        assert_equal(is_locked(a, pay), False)
        send_lock(a, lock_hex, pay)
        self.wait_until(lambda: is_locked(a, pay), timeout=30)

        self.reconnect(early)
        for txid in node.getrawmempool():
            node.prioritisetransaction(txid, COIN)
        self.mine(node)
        # One chain, ChainLocked. (The blocks with the other spends were refused by the two nodes
        # and given up by their miner: those are the only refused blocks.)
        tip = node.getbestblockhash()
        self.wait_for_chainlocked_block_all_nodes(tip, timeout=60)
        assert_equal([n.getbestblockhash() for n in self.nodes], [tip] * len(self.nodes))
        assert_equal(node.getrawmempool(), [])

    def a_lock_that_comes_after_a_block_that_spent_its_output(self, coins):
        """A block spends an output, and the lock of another spend of it comes afterwards. One node
        has lock and payment before the block and refuses the block. The others have the block
        first, or the lock without the payment first, and get the rest in every order.

        Before the retirement the base version's rule is in force: a node gives the block up when
        the lock comes, without marking it invalid, and has the lock if the payment then enters its
        mempool. With ECDSA retired the same holds, field by field, for a lock of a quorum that was
        formed when the retirement was already set: its signers made no lock for a transaction that
        the retirement makes invalid, so it is taken at its word without its payment. A lock of an
        older quorum can be one that binds nothing, and acts on nothing until its payment is here."""
        node = self.nodes[0]
        first, late, miner, wire, lock_first = 1, 2, 3, 4, 6
        apart = (first, late, miner, wire, PRUNED, lock_first)
        block_lock_payment, block_lock_rpc = ("block", "lock", "payment"), ("block", "lock", "payment by RPC")
        block_lock, block_payment_lock, lock_block_payment = ("block", "lock"), ("block", "payment", "lock"), ("lock", "block", "payment")
        orders_of = {1: {late: block_lock_payment, wire: block_payment_lock, PRUNED: block_lock_payment, lock_first: lock_block_payment},
                     2: {late: block_lock_rpc, wire: block_lock, PRUNED: block_payment_lock, lock_first: lock_block_payment}}
        holders = [node] + [mn.get_node(self) for mn in self.mninfo]
        for index in apart:
            force_finish_mnsync(self.nodes[index])
        pq_coins = [coins[i][1] for i in range(3)]
        for _ in range(9):
            address = node.pqgetnewaddress()
            pq_coins.append(self.coin_of(node.sendtoaddress(address, 3), address))
        self.mine(node)
        pq_coins = iter(pq_coins)

        binds = {"locked": True, "has the lock": True, "another spend of the coin": "tx-txlock-conflict", "is before the block": True,
                 "the block, tried again": "invalid"}
        without_the_lock = {"locked": None, "has the lock": False, "the block, tried again": "active"}
        gave_the_block_up = dict(without_the_lock, **{"another spend of the coin": "txn-already-in-mempool", "is before the block": True})
        kept_the_block = dict(without_the_lock, **{"another spend of the coin": "txn-already-known", "is before the block": False})

        def expected(taken_at_its_word, order, retired):
            """What a node ends with. taken_at_its_word: the base version's rule, which is also the
            rule with ECDSA retired for a lock of a quorum formed since the retirement was set."""
            if not taken_at_its_word:
                return kept_the_block
            if order in (block_lock_payment, block_lock_rpc):
                return binds
            if order == block_payment_lock and retired:
                # The one place where a node does more with ECDSA retired than before: the
                # payment that waits among the orphans is offered to the mempool again
                return binds
            if order == lock_block_payment:
                # Nothing makes a node look at a waiting lock again when a block comes
                return kept_the_block
            # block_lock: the payment never comes, and the block is back when it is tried again.
            # block_payment_lock: the payment was refused for its spent input before the lock came,
            # and the base version does not offer it to the mempool again.
            return gave_the_block_up

        def held(n, pay, other_hex, parent, blocks):
            """What a node holds of the payment and its lock, where it is, and what it does with
            the block when it tries it again (which a node does when the next block comes)"""
            seen = {"locked": self.is_locked(n, pay), "has the lock": self.has_lock(n, pay),
                    "another spend of the coin": n.testmempoolaccept([other_hex])[0].get("reject-reason"),
                    "is before the block": n.getbestblockhash() == parent}
            n.reconsiderblock(blocks[0])
            seen["the block, tried again"] = next(tip["status"] for tip in n.getchaintips() if tip["hash"] in blocks)
            return seen

        def block_then_lock(taken_at_its_word, since_the_retirement_was_set, depth, at_the_boundary=False):
            for index in apart:
                self.cut_off(index)
            a, c = self.nodes[first], self.nodes[miner]
            pay, pay_hex, other_hex, lock_hex = self.locked_payment(next(pq_coins), holders)
            if since_the_retirement_was_set is not None:
                info = node.getpqinfo()
                cycle_height = node.getblock(node.getislocks([pay])[0]["cycleHash"])["height"]
                assert_equal(cycle_height >= info["retirement_height"] - GRACE, since_the_retirement_was_set)
            self.send_lock(a, lock_hex, pay)
            a.sendrawtransaction(pay_hex)
            self.wait_until(lambda: self.is_locked(a, pay), timeout=30)
            # A miner that never heard of the payment or its lock takes the other spend, and builds on it
            other = c.sendrawtransaction(other_hex)
            self.bump_mocktime(10 * 60 + 1)
            parent = c.getbestblockhash()
            blocks = []
            for _ in range(depth):
                blocks.append(self.generate(c, 1, sync_fun=self.no_op)[0])
                self.bump_mocktime(1)
            assert other in c.getblock(blocks[0])["tx"]
            raws = [c.getblock(block, 0) for block in blocks]
            assert_equal(a.submitblock(raws[0]), REFUSED_FOR_A_LOCK)
            for raw in raws[1:]:
                a.submitblock(raw)
            assert_equal(held(a, pay, other_hex, parent, blocks), binds)
            for index, order in orders_of[depth].items():
                n = self.nodes[index]
                label = f"{', '.join(order)}{' (pruning)' if index == PRUNED else ''}"
                want = expected(taken_at_its_word, order, since_the_retirement_was_set is not None)
                peer = n.add_p2p_connection(Announcer(pay_hex, lock_hex))
                # Each is sent when the node has what came before it
                for which in order:
                    if which == "block":
                        for raw in raws:
                            assert_equal(n.submitblock(raw), None)
                        assert_equal(n.getbestblockhash(), blocks[-1])
                        if at_the_boundary:
                            # The blocks are from before the retirement, and the node's tip is one after which ECDSA is retired
                            assert n.getblockcount() < n.getpqinfo()["retirement_height"] and n.getpqinfo()["ecdsa_retired"]
                    elif which == "lock":
                        taken_up = self.lock_processed(n, pay)
                        peer.send_message(peer.lock)
                        self.wait_until(lambda: self.lock_processed(n, pay) > taken_up, timeout=30)
                        if order[0] == "block" and order[1] == "lock":
                            # Whether the node gives the block up for the lock alone
                            self.wait_until(lambda: n.getbestblockhash() == parent, timeout=10 if taken_at_its_word else 2, do_assert=False)
                            assert_equal(n.getbestblockhash() == parent, taken_at_its_word)
                    elif which == "payment":
                        peer.send_and_ping(msg_tx(peer.tx))
                    else:
                        if taken_at_its_word:
                            assert_equal(n.sendrawtransaction(pay_hex), pay)
                        else:
                            assert_raises_rpc_error(-25, "bad-txns-inputs-missingorspent", n.sendrawtransaction, pay_hex)
                    n.syncwithvalidationinterfacequeue()
                self.wait_until(lambda: self.is_locked(n, pay), timeout=30 if want["locked"] else 3, do_assert=False)
                seen = held(n, pay, other_hex, parent, blocks)
                self.log.info(f"  {depth} deep; {label}: {seen}")
                assert_equal(seen, want)
                n.disconnect_p2ps()
            # One chain again: the miner gives its blocks up, and the payment is mined
            for index in apart:
                self.reconnect(index)
            c.invalidateblock(blocks[0])
            node.prioritisetransaction(pay, COIN)
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.sync_blocks)
            assert_equal(len(set(n.getbestblockhash() for n in self.nodes)), 1)

        def restarted_after_the_block():
            for index in apart:
                self.cut_off(index)
            n, c = self.nodes[late], self.nodes[miner]
            pay, pay_hex, other_hex, lock_hex = self.locked_payment(next(pq_coins), holders)
            c.sendrawtransaction(other_hex)
            self.bump_mocktime(10 * 60 + 1)
            parent = c.getbestblockhash()
            block = self.generate(c, 1, sync_fun=self.no_op)[0]
            assert_equal(n.submitblock(c.getblock(block, 0)), None)
            # (what the node has of the chain is on disk before it stops)
            n.gettxoutsetinfo()
            self.restart_node(late, extra_args=self.pq_args + ["-syncmempool=0"])
            force_finish_mnsync(n)
            assert_equal(n.getbestblockhash(), block)
            peer = n.add_p2p_connection(Announcer(pay_hex, lock_hex))
            taken_up = self.lock_processed(n, pay)
            peer.send_message(peer.lock)
            self.wait_until(lambda: self.lock_processed(n, pay) > taken_up, timeout=30)
            peer.send_and_ping(msg_tx(peer.tx))
            n.syncwithvalidationinterfacequeue()
            time.sleep(2)
            seen = held(n, pay, other_hex, parent, [block])
            n.disconnect_p2ps()
            for index in apart:
                self.reconnect(index)
            c.invalidateblock(block)
            node.prioritisetransaction(pay, COIN)
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.sync_blocks)
            self.log.info(f"  a node restarted after the block: {seen}")
            # Which blocks spent what, for other transactions than a lock's, a node knows of the
            # blocks it has connected since it started: it holds nothing against this one.
            # (It does not have the block's transactions at hand either, after its start.)
            assert_equal(seen, dict(kept_the_block, **{"another spend of the coin": "missing-inputs"}))

        self.log.info("Before the retirement: the base version's rule")
        assert not node.getpqinfo()["ecdsa_retired"]
        for depth in (1, 2):
            block_then_lock(True, None, depth)
        restarted_after_the_block()

        self.spend_tripwire()
        self.mine(node)
        retirement = node.getpqinfo()["retirement_height"]
        self.log.info("At the boundary: a block from before the retirement is given up for a lock by the rule of before the retirement, also when the lock comes at a tip after which ECDSA is retired")
        # What a node decides about a block does not depend on its tip when the lock comes: the
        # same lock and the same blocks, one block earlier, are the case above
        self.mine(node, retirement - 3 - node.getblockcount())
        block_then_lock(True, False, 2, at_the_boundary=True)
        assert_equal(node.getblockcount(), retirement - 2)
        block_then_lock(True, False, 1, at_the_boundary=True)
        assert_equal(node.getblockcount(), retirement - 1)
        assert node.getpqinfo()["ecdsa_retired"]
        self.log.info("With ECDSA retired, a lock of a quorum from before the retirement was set, and a block for which ECDSA is retired: nothing is given up for it without its payment")
        block_then_lock(False, False, 1)

        self.mine_cycle_quorum()
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=60)
        self.log.info("With ECDSA retired, a lock of a quorum formed since: as before the retirement")
        for depth in (1, 2):
            block_then_lock(True, True, depth)
        restarted_after_the_block()

        self.log.info("Locks of payments that are long in the chain are sent to a node that has no index of transactions: they take no place among the locks that wait")
        for index in apart:
            self.cut_off(index)
        old = [self.locked_payment(next(pq_coins), holders) for _ in range(3)]
        for pay, _, _, _ in old:
            node.prioritisetransaction(pay, COIN)
        self.bump_mocktime(1)
        mined_in = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(holders))[0]
        assert all(pay in node.getblock(mined_in)["tx"] for pay, _, _, _ in old)
        self.wait_for_chainlocked_block(node, mined_in, timeout=60)
        for index in apart:
            self.reconnect(index)
        self.sync_blocks()
        # (a node that was apart hears of a ChainLock with the next one)
        self.mine(node)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=60)
        without_index, with_index = self.nodes[PRUNED], self.nodes[wire]
        for n in (without_index, with_index):
            n.syncwithvalidationinterfacequeue()
        assert_raises_rpc_error(-5, "No such mempool transaction", without_index.getrawtransaction, old[0][0])
        unseen = "names no output that this node sees in the chain or on its way there: set aside among the last 256 such"
        for sent in (1, 2):
            for n in (without_index, with_index):
                peer = n.add_p2p_connection(P2PInterface())
                for pay, _, _, lock_hex in old:
                    peer.send_and_ping(from_hex(msg_isdlock(), lock_hex))
                # The node with an index finds the payment in its ChainLocked block each time, as the base
                # version does. The node without one takes the lock up once, and knows it from then on.
                self.wait_until(lambda: all(self.lock_processed(n, pay) == (sent if n is with_index else 1) for pay, _, _, _ in old), timeout=30)
                self.bump_mocktime(1)
                n.syncwithvalidationinterfacequeue()
                n.disconnect_p2ps()
            time.sleep(1)
            log = without_index.debug_log_path.read_text(encoding="utf-8")
            assert_equal([sum(1 for line in log.splitlines() if f"txid={pay}" in line and unseen in line) for pay, _, _, _ in old], [1] * 3)
            assert_equal([self.lock_processed(without_index, pay) for pay, _, _, _ in old], [1] * 3)
            log = with_index.debug_log_path.read_text(encoding="utf-8")
            assert_equal([sum(1 for line in log.splitlines() if f"txlock={pay}" in line and "already got a ChainLock" in line) for pay, _, _, _ in old], [sent] * 3)
            for n in (without_index, with_index):
                assert_equal([self.serves_lock(n, lock_hex) for _, _, _, lock_hex in old], [False] * 3)
                assert_equal([self.has_lock(n, pay) for pay, _, _, _ in old], [False] * 3)
        # They were never among the locks that wait in the queue, from which a lock is set aside after 24 blocks
        self.mine(node, LOCK_WAITS + 2)
        self.sync_blocks()
        without_index.syncwithvalidationinterfacequeue()
        log = without_index.debug_log_path.read_text(encoding="utf-8")
        assert not any(f"txid={pay}" in line and "waited for its transaction since block" in line for pay, _, _, _ in old for line in log.splitlines())

        # One chain, ChainLocked
        self.mine(node)
        tip = node.getbestblockhash()
        self.wait_for_chainlocked_block_all_nodes(tip, timeout=60)
        assert_equal([n.getbestblockhash() for n in self.nodes], [tip] * len(self.nodes))
        assert_equal(node.getrawmempool(), [])

    def a_lock_that_comes_after_its_block(self, coins):
        node, miner_without, late = self.nodes[0], self.nodes[REBUILT], self.nodes[2]
        holders = [node] + [mn.get_node(self) for mn in self.mninfo]
        self.log.info("ECDSA is retired")
        self.spend_tripwire()
        self.mine(node)
        self.mine(node, node.getpqinfo()["retirement_height"] - 1 - node.getblockcount())
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        self.one_chain()

        self.log.info("A node gets a post-quantum payment only in a block, and its lock afterwards")
        self.without_chainlocks(True)
        self.sync_blocks()
        self.cut_off(2)
        self.cut_off(REBUILT)
        pq_coin = coins[0][1]
        # Two spends of one output, signed while the wallet has it
        payment_hex, other_spend_hex = self.spend_again(pq_coin), self.spend_again(pq_coin)
        payment = node.sendrawtransaction(payment_hex)
        self.wait_for_lock_on(holders, payment)
        lock = node.getislocks([payment])[0]["hex"]
        self.bump_mocktime(1)
        with_payment = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(holders))[0]
        assert payment in node.getblock(with_payment)["tx"]
        late.submitblock(node.getblock(with_payment, 0))
        assert_equal(late.getbestblockhash(), with_payment)
        late.syncwithvalidationinterfacequeue()
        assert_equal(self.has_lock(late, payment), False)
        # (what the node has of the chain is on disk before it is killed below)
        late.gettxoutsetinfo()
        peer = late.add_p2p_connection(P2PInterface())
        peer.send_and_ping(from_hex(msg_isdlock(), lock))
        self.wait_until(lambda: self.has_lock(late, payment), timeout=30)
        late.disconnect_p2ps()

        self.log.info("The node is killed and starts again: the lock is there with what it needs to bind, in one write")
        late.kill_process()
        log_before = len(late.debug_log_path.read_text(encoding="utf-8"))
        self.start_node(2, extra_args=self.pq_args)
        force_finish_mnsync(late)
        assert_equal(late.getbestblockhash(), with_payment)
        # (a node that was killed has to hear of the sporks again before it reports any lock)
        self.connect_nodes(2, 0)
        self.wait_for_sporks_same()
        self.cut_off(2)
        assert_equal(self.has_lock(late, payment), True)
        # Nobody sent it the lock a second time
        assert "ISDLOCK txid=" not in late.debug_log_path.read_text(encoding="utf-8")[log_before:]

        self.log.info("A miner that never had the payment builds on the block before it, with another spend of the same output")
        other_spend = miner_without.sendrawtransaction(other_spend_hex)
        self.bump_mocktime(10 * 60 + 1)
        branch = self.generate(miner_without, 1, sync_fun=self.no_op)
        assert other_spend in miner_without.getblock(branch[0])["tx"]
        self.bump_mocktime(1)
        branch += self.generate(miner_without, 1, sync_fun=self.no_op)
        # The node that has the lock refuses that branch, as every node with the lock does and
        # as it would before any retirement, and keeps the lock
        with late.assert_debug_log([REFUSED_FOR_A_LOCK]):
            for block in branch:
                late.submitblock(miner_without.getblock(block, 0))
        late.syncwithvalidationinterfacequeue()
        assert_equal(late.getbestblockhash(), with_payment)
        assert_equal(self.has_lock(late, payment), True)
        for holder in holders:
            holder.submitblock(miner_without.getblock(branch[0], 0))
            assert_equal(holder.getbestblockhash(), with_payment)

        self.log.info("The next ChainLock settles it for the miner too")
        self.reconnect(2)
        self.reconnect(REBUILT)
        self.without_chainlocks(False)
        self.bump_mocktime(10 * 60 + 1)
        for _ in range(3):
            self.bump_mocktime(1)
            self.generate(node, 1, sync_fun=self.no_op)
        tip = node.getbestblockhash()
        self.wait_for_chainlocked_block_all_nodes(tip, timeout=60)
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
            assert n.getrawtransaction(payment, True)["confirmations"] > 0

    def payments_that_masternodes_find_in_a_block(self, coins):
        """Masternodes sign a lock for every transaction of a block that has neither a lock nor a
        ChainLock. Once a retirement is foreseen they sign none for a transaction that the
        retirement makes invalid: the block may leave the chain again, and if that is after the
        retirement the transaction can be in no block any more. Its lock would bind nothing, signed
        by a quorum of which every node takes a lock at its word. In the mempool the record of the
        transaction says so; of a transaction in a block the masternode asks the same, by what it
        noted while the transaction was in its mempool, or by the scripts."""
        node, miner = self.nodes[0], self.nodes[REBUILT]
        holders = [n for n in self.nodes if n is not miner]
        two_leaf = node.pqgetnewaddress("", "fallback")
        prepared = [coin for pair in coins for coin in pair]
        node.lockunspent(False, prepared)
        two_leaf_coins = [self.coin_of(node.sendtoaddress(two_leaf, 3), two_leaf) for _ in range(2)]
        node.lockunspent(True, prepared)
        self.bump_mocktime(10 * 60 + 1)
        self.mine(node)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash(), timeout=60)
        # Signed while no retirement is in sight: the wallet spends that address through its ECDSA leaf
        seen_in_mempools_hex, only_in_a_block_hex = [self.spend_again(coin) for coin in two_leaf_coins]
        for raw in (seen_in_mempools_hex, only_in_a_block_hex):
            assert len(node.decoderawtransaction(raw)["vin"][0]["scriptSig"]["hex"]) < 1000
        post_quantum_hex = self.spend_again(coins[0][1])

        self.spend_tripwire()
        self.mine(node)
        assert_equal((node.getpqinfo()["instantsend_cutoff"], node.getpqinfo()["ecdsa_retired"]), (True, False))
        self.without_chainlocks(True)

        self.log.info("A payment through an ECDSA leaf is in every mempool, without a lock; a miner that is apart mines it with another like it and a post-quantum payment that no masternode has seen")
        seen_in_mempools = node.sendrawtransaction(seen_in_mempools_hex)
        self.sync_mempools()
        self.cut_off(REBUILT)
        only_in_a_block = miner.sendrawtransaction(only_in_a_block_hex)
        post_quantum = miner.sendrawtransaction(post_quantum_hex)
        # A miner takes a payment without a lock when it has had it for ten minutes
        self.bump_mocktime(10 * 60 + 1)
        assert_equal([self.has_lock(n, seen_in_mempools) for n in holders], [False] * len(holders))
        block = self.generate(miner, 1, sync_fun=self.no_op)[0]
        assert_equal(sorted(miner.getblock(block)["tx"][1:]), sorted([seen_in_mempools, only_in_a_block, post_quantum]))
        assert miner.getblockcount() < node.getpqinfo()["retirement_height"] - 1
        self.reconnect(REBUILT)
        self.sync_blocks()

        self.log.info("The masternodes lock the post-quantum payment they found in the block, and neither of the other two")
        self.wait_for_lock_on(self.nodes, post_quantum)
        for _ in range(5):
            self.bump_mocktime(1)
            time.sleep(1)
        for n in self.nodes:
            n.syncwithvalidationinterfacequeue()
            assert_equal([self.has_lock(n, txid) for txid in (seen_in_mempools, only_in_a_block, post_quantum)], [False, False, True])

        self.without_chainlocks(False)
        # Masternodes sign a ChainLock over a transaction without a lock when they have known it for ten minutes
        self.bump_mocktime(10 * 60 + 1)
        self.mine(node)
        self.one_chain()

    def a_branch_with_the_retirement_that_the_chain_left(self, coins):
        node, late = self.nodes[0], self.nodes[REBUILT]
        holders = [node] + self.nodes[2:]
        self.log.info("A node mines a branch of its own that spends the tripwire, and a block at the retirement on it; the others have a longer branch without the tripwire")
        # (no ChainLock decides between the branches)
        self.without_chainlocks(True)
        legacy_coin, pq_coin = coins[2]
        # The block at the retirement spends the payment's post-quantum input otherwise. (The spend
        # pays no fee and has an output below the dust limit: it is in no mempool when its block
        # leaves the chain.)
        raw = node.createrawtransaction([pq_coin], [{node.pqgetnewaddress(): Decimal(3) - Decimal("0.00000001")}, {node.getnewaddress(): Decimal("0.00000001")}])
        respent = node.signrawtransactionwithwallet(raw)
        assert respent["complete"]
        self.cut_off(REBUILT)
        payment = self.pay_mixed(legacy_coin, pq_coin, node.getnewaddress())
        self.wait_for_lock_on(holders, payment)
        payment_hex = node.getrawtransaction(payment)
        lock_hex = node.getislocks([payment])[0]["hex"]
        fork = late.getblockcount()
        late.sendrawtransaction(self.tripwire_claim())
        # (a miner takes a transaction without a lock when it has known it for ten minutes)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(late, 1, sync_fun=self.no_op)
        retirement = late.getpqinfo()["retirement_height"]
        while late.getblockcount() < retirement - 1:
            self.bump_mocktime(1)
            self.generate(late, 1, sync_fun=self.no_op)
        assert_equal(late.getpqinfo()["ecdsa_retired"], True)
        self.bump_mocktime(1)
        left = self.generateblock(late, late.getnewaddress(), [respent["hex"]], sync_fun=self.no_op)["hash"]
        assert_equal(late.getblockcount(), retirement)

        # The others' branch, one block longer, from where the node left them
        for _ in range(retirement - fork + 1):
            self.bump_mocktime(1)
            block = self.generateblock(node, node.getnewaddress(), [], sync_fun=lambda: self.sync_blocks(holders))["hash"]
            late.submitblock(node.getblock(block, 0))
        assert_equal(late.getbestblockhash(), node.getbestblockhash())
        assert_equal((late.getpqinfo()["active"], late.getpqinfo()["ecdsa_retired"]), (True, False))
        assert_equal(next(tip["status"] for tip in late.getchaintips() if tip["hash"] == left), "valid-fork")

        self.log.info("The lock of a payment with a legacy input reaches the node with its payment: the block at the retirement of the branch it left is not held against it")
        late.sendrawtransaction(payment_hex)
        self.send_lock(late, lock_hex, payment)
        self.wait_until(lambda: self.is_locked(late, payment))
        # (it would bind nothing in that block: it names a legacy output)
        assert_equal(next(tip["status"] for tip in late.getchaintips() if tip["hash"] == left), "valid-fork")
        assert f"invalidating block {left}" not in late.debug_log_path.read_text(encoding="utf-8")

    def a_reorganisation_across_the_retirement(self, coins):
        node, late = self.nodes[0], self.nodes[REBUILT]
        masternodes = self.nodes[2:]
        self.a_branch_with_the_retirement_that_the_chain_left(coins)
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

        self.log.info("A lock is set aside on a node, and a reorganisation takes the retirement back: the lock is still held there, joined to its payment, and binds when the retirement has come again")
        holders = [node] + masternodes
        self.cut_off(REBUILT)
        pay, pay_hex, other_hex, lock_hex = self.locked_payment(coins[1][1], holders)
        self.send_lock(late, lock_hex, pay)
        for _ in range(LOCK_WAITS + 1):
            self.bump_mocktime(1)
            late.submitblock(node.getblock(self.generate(node, 1, sync_fun=lambda: self.sync_blocks(holders))[0], 0))
        assert any(f"txid={pay}" in line and "set aside" in line for line in late.debug_log_path.read_text(encoding="utf-8").splitlines())
        assert_equal((self.serves_lock(late, lock_hex), self.is_locked(late, pay)), (False, None))
        # Every node gives up the chain from the last block before the retirement on, and the
        # other block at that height, which the first part left behind
        boundary = node.getblockhash(retirement - 1)
        for n in self.nodes:
            n.invalidateblock(boundary)
            n.invalidateblock(last_of_grace)
        assert_equal([n.getblockcount() for n in self.nodes], [retirement - 2] * len(self.nodes))
        assert_equal((node.getpqinfo()["ecdsa_retired"], late.getpqinfo()["ecdsa_retired"]), (False, False))
        late.sendrawtransaction(pay_hex)
        self.wait_until(lambda: self.is_locked(late, pay), timeout=30)
        assert_equal(self.has_lock(late, pay), True)
        # The retirement comes again, on another branch: the node holds what the others hold
        self.reconnect(REBUILT)
        self.bump_mocktime(10 * 60 + 1)
        self.mine(node, 3)
        assert_equal((node.getpqinfo()["ecdsa_retired"], late.getpqinfo()["ecdsa_retired"]), (True, True))
        for n in (node, late):
            assert_equal((self.is_locked(n, pay), self.has_lock(n, pay), n.testmempoolaccept([other_hex])[0].get("reject-reason")),
                         (True, True, "tx-txlock-conflict"))
        node.prioritisetransaction(pay, COIN)
        self.mine(node)
        assert pay in node.getblock(node.getbestblockhash())["tx"]

        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        # Masternodes sign a ChainLock over a transaction without a lock when they have known it for ten minutes
        self.bump_mocktime(10 * 60 + 1)
        self.mine(node)
        # One chain under a ChainLock. (What every node gave up above is the one refused branch.)
        tip = node.getbestblockhash()
        self.sync_blocks()
        self.wait_for_chainlocked_block_all_nodes(tip, timeout=60)
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
            assert_equal(n.getpqinfo(), node.getpqinfo())


if __name__ == '__main__':
    PQRetiredLocksTest().main()
