#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ChainLock certificates (deployment "pqcl"): what the mempool holds together, a block applies together.

Attestation key updates (ProUpAttTx) about one masternode are drawn at random,
two or three at a time: registrations by the operator key and exits before the
freeze, replacements by the key in the slot and exits after it, in either of
the masternode's two slots. They are sent through the mempool. Then:

- of two that name one slot the mempool keeps the first and refuses the second;
- a block that holds every one the mempool kept, in the order the miner chose
  and in an order drawn at random, is valid and is the same block but for that
  order: the masternode list it commits to is the same;
- every transaction of that block took effect: the key is in its slot since
  that block, or the slot is empty, on the node that built the block and on a
  node that was handed it. `pqcl txstatus` says "applied" for each;
- a block that is disconnected hands its updates back to the mempool;
- a block that is built by hand can hold what the mempool would not: behind a
  replacement, the exit of the key it replaced. The block is valid, the exit
  changes nothing, and `pqcl txstatus` says "ignored".

The draw follows the test framework's --randomseed.
"""

import random

from test_framework.messages import CBlock, COIN, from_hex, tx_from_hex
from test_framework.pqcl import PQCLTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

QUORUM_SIZE = 3
THRESHOLD = 2
CYCLE = 8
ACTIVATION = 330
FREEZE_HEIGHT = ACTIVATION + 60
ROUNDS = 8
SCHEMES = ("mldsa65", "xmss")
TRANSACTION_QUORUM_COMMITMENT = 6
TRANSACTION_PROVIDER_UPDATE_ATTESTATION = 13


class PQCLMempoolTest(PQCLTestFramework):
    def set_test_params(self):
        # node 0: controller and miner; it holds every attestation key. 3 masternodes.
        self.set_dash_test_params(4, 3)

    def setup_network(self):
        for args in self.extra_args:
            args.extend([
                f"-pqclactivationheight={ACTIVATION}",
                f"-pqclparams={self.options.scheme}:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:-1:{FREEZE_HEIGHT}",
            ])
        super().setup_network()

    def slots(self, mn, node=None):
        keys = (node or self.nodes[0]).protx("info", mn.proTxHash)["state"].get("attestationKeys", [])
        return {key["scheme"]: (key["keyId"], key["registeredHeight"]) for key in keys}

    def draw(self, mn, frozen):
        """One update about the masternode, as (kind, scheme, key id, what sends it)."""
        node0 = self.nodes[0]
        held = self.slots(mn)
        scheme = random.choice(SCHEMES)
        if scheme in held and random.random() < (0.2 if frozen else 0.35):
            return "exit", scheme, held[scheme][0], lambda: self.exit_key(mn.proTxHash, node0, scheme=scheme)
        if frozen and scheme not in held:
            scheme = next(iter(held))
        key = node0.pqcl("keygen", scheme, 10)
        registration = node0.pqcl("registration", mn.proTxHash, key["keyId"])["registration"]
        if frozen:
            return "replacement", scheme, key["keyId"], lambda: self.rotate_key(mn.proTxHash, registration, node0)
        return "registration", scheme, key["keyId"], lambda: node0.protx("pqcl_register", mn.proTxHash, registration,
                                                                         mn.keyOperator, self.fee_addr)

    def without_fee(self, tx_hex):
        """The same transaction with its fee added to its change. A block that holds it besides
        the miner's own then owes its payees exactly what the miner's block does."""
        node0 = self.nodes[0]
        tx = tx_from_hex(tx_hex)
        fee = sum(int(node0.gettxout(f"{txin.prevout.hash:064x}", txin.prevout.n)["value"] * COIN) for txin in tx.vin)
        fee -= sum(txout.nValue for txout in tx.vout)
        tx.vout[0].nValue += fee
        for txin in tx.vin:
            txin.scriptSig = b""
        signed = node0.signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"]
        return signed["hex"]

    def mine_in_two_orders(self, expected, behind=()):
        """Mine the mempool on node 0, cut off. Then take that block back and hand node 0 the same
        block with its updates in another order, followed by the transactions `behind` (hex),
        which no mempool has. Returns the hash of the block that stays."""
        node0 = self.nodes[0]
        self.isolate_node(0)
        # A miner takes a transaction that is not InstantSend-locked once it is ten minutes old
        self.bump_mocktime(10 * 60 + 1)
        mined = self.generate(node0, 1, sync_fun=self.no_op)[0]
        block = from_hex(CBlock(), node0.getblock(mined, 0))
        for tx in block.vtx:
            tx.rehash()
        head = [tx for tx in block.vtx[1:] if tx.nType == TRANSACTION_QUORUM_COMMITMENT]
        updates = [tx for tx in block.vtx[1:] if tx.nType == TRANSACTION_PROVIDER_UPDATE_ATTESTATION]
        assert_equal(len(block.vtx), 1 + len(head) + len(updates))
        assert_equal(sorted(tx.hash for tx in updates), sorted(expected))
        assert_equal(self.mempool(node0), [])

        node0.invalidateblock(mined)
        assert_equal(sorted(self.mempool(node0)), sorted(expected))
        reordered = updates[:]
        while len(reordered) > 1 and reordered == updates:
            random.shuffle(reordered)
        block.vtx = [block.vtx[0]] + head + reordered + [tx_from_hex(tx_hex) for tx_hex in behind]
        block.hashMerkleRoot = block.calc_merkle_root()
        block.nTime += 1
        block.solve()
        assert_equal(node0.submitblock(block.serialize().hex()), None)
        assert_equal(node0.getbestblockhash(), block.hash)
        assert_equal(self.mempool(node0), [])
        self.log.info("  mined as %s, kept as %s", [tx.hash[:8] for tx in updates], [tx.hash[:8] for tx in reordered])

        node0.setnetworkactive(True)
        for index in range(1, len(self.nodes)):
            self.connect_running(index, 0)
        self.sync_blocks()
        return block.hash

    def round(self, mn, frozen):
        node0, other = self.nodes[0], self.nodes[1]
        before = self.slots(mn)
        expected = dict(before)
        pending = {}
        height = node0.getblockcount() + 1
        for _ in range(random.choice((2, 3))):
            kind, scheme, key_id, send = self.draw(mn, frozen)
            if scheme in pending:
                # The mempool does not hold two updates of one slot: a block would apply one of them
                assert_raises_rpc_error(-26, "protx-dup", send)
                self.log.info("  %s of %s refused: its slot has a pending update", kind, scheme)
                continue
            txid = send()
            assert_equal(node0.getmempoolentry(txid)["depends"], [])
            assert_equal(node0.pqcl("txstatus", txid)["status"], "pending")
            pending[scheme] = (txid, kind)
            if kind == "exit":
                del expected[scheme]
            else:
                expected[scheme] = (key_id, height)
            self.log.info("  %s of %s by %s: %s", kind, scheme, "its key" if frozen or kind == "exit" else "the operator", txid[:8])
        self.sync_mempools()

        block_hash = self.mine_in_two_orders([txid for txid, _ in pending.values()])
        assert_equal(node0.getblockcount(), height)
        for node in (node0, other):
            assert_equal(self.slots(mn, node), expected)
            for txid, kind in pending.values():
                status = node.pqcl("txstatus", txid, block_hash)
                assert_equal((kind, status["status"], status["height"]), (kind, "applied", height))
            assert_equal(self.mempool(node), [])
        return len(pending)

    def run_test(self):
        node0 = self.nodes[0]
        self.log.info("PRNG state follows --randomseed; a failing draw is reproduced with the seed logged above")
        self.fee_addr = node0.getnewaddress()
        for _ in range(8 * ROUNDS):
            node0.sendtoaddress(self.fee_addr, 1)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node0, 1)
        while node0.getblockcount() < ACTIVATION:
            self.mine(min(40, ACTIVATION - node0.getblockcount()))
        assert node0.pqcl("status")["active"]

        self.log.info("Before the freeze: registrations by the operator key and exits")
        applied = 0
        for index in range(ROUNDS):
            mn = random.choice(self.mninfo)
            self.log.info(" round %d, masternode %s", index, mn.proTxHash[:8])
            applied += self.round(mn, frozen=False)
        assert_greater_than(FREEZE_HEIGHT - 4, node0.getblockcount())

        # Every masternode goes into the freeze with a key in each slot
        for mn in self.mninfo:
            for scheme in set(SCHEMES) - set(self.slots(mn)):
                key = node0.pqcl("keygen", scheme, 10)
                registration = node0.pqcl("registration", mn.proTxHash, key["keyId"])["registration"]
                node0.protx("pqcl_register", mn.proTxHash, registration, mn.keyOperator, self.fee_addr)
        self.mine_transactions()
        for mn in self.mninfo:
            assert_equal(sorted(self.slots(mn)), sorted(SCHEMES))
        while node0.getblockcount() < FREEZE_HEIGHT:
            self.mine(min(40, FREEZE_HEIGHT - node0.getblockcount()))
        assert node0.pqcl("status")["frozen"]

        self.log.info("After the freeze: replacements by the key in the slot and exits")
        for index in range(ROUNDS):
            candidates = [mn for mn in self.mninfo if self.slots(mn)]
            if not candidates:
                break
            mn = random.choice(candidates)
            self.log.info(" round %d, masternode %s", index, mn.proTxHash[:8])
            applied += self.round(mn, frozen=True)
        self.log.info("%d updates mined, each in two orders, each applied", applied)
        assert_greater_than(applied, 2 * ROUNDS)

        self.log.info("A block built by hand: behind a replacement, the exit of the key it replaced")
        mn = next(mn for mn in self.mninfo if self.slots(mn))
        scheme, (old_key, _) = sorted(self.slots(mn).items())[0]
        new_key = node0.pqcl("keygen", scheme, 10)
        registration = node0.pqcl("registration", mn.proTxHash, new_key["keyId"])["registration"]
        replacement = self.rotate_key(mn.proTxHash, registration, node0)
        exit_hex = self.exit_key(mn.proTxHash, node0, scheme=scheme, submit=False)
        # The mempool has no place for it; a miner that takes it from elsewhere can mine it
        assert_equal(node0.testmempoolaccept([exit_hex])[0]["reject-reason"], "protx-dup")
        exit_hex = self.without_fee(exit_hex)
        exit_tx = tx_from_hex(exit_hex).rehash()
        self.sync_mempools()
        block_hash = self.mine_in_two_orders([replacement], behind=[exit_hex])
        assert exit_tx in node0.getblock(block_hash)["tx"]
        for node in (node0, self.nodes[1]):
            assert_equal(self.slots(mn, node)[scheme], (new_key["keyId"], node0.getblockcount()))
            assert_equal(node.pqcl("txstatus", replacement, block_hash)["status"], "applied")
            assert_equal(node.pqcl("txstatus", exit_tx, block_hash)["status"], "ignored")


if __name__ == '__main__':
    PQCLMempoolTest().main()
