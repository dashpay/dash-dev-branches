#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ChainLock certificates (deployment "pqcl"): a reorganisation leaves the mempool that a node
has which was never on the other branch.

One run per signature scheme (--scheme=mldsa65 or --scheme=xmss). Which attestation key
update (ProUpAttTx) a block can hold depends on its height: none before the activation, by
operator key until the freeze, by the key in the slot from the freeze on, and nothing about
a slot that the freeze block is about to empty. A reorganisation takes a node through tips
on which the answer is another than on the tip it ends on. What the node holds afterwards
has to be the answer of the last tip alone.

Each step here has updates waiting in the mempool and others in blocks, and then hands the
nodes a longer branch that forks below a height where the rule changes:

- the activation, from a tip below it and from a tip above it;
- the height from which certificates are enforced, which changes nothing here;
- the freeze: onto the block below it, where the next block is the freeze block; from below
  it to above it; and from above it through blocks below it.

After each step the mempool of the node that holds the wallet and of a node that follows it
is compared with the mempool of a node that was set up anew on the new branch and was then
given every transaction the others had: those that waited first, then those of the blocks
that were disconnected.

A node comes to the other branch in one of three ways (--path):

- branch: it is handed the blocks in their order, and reorganises when the branch is the
  longer one;
- invalidate: it has the other branch as far as its own goes, and its own is then declared
  invalid, as a ChainLock for the other branch does it. The node goes by way of the fork
  block, where its mempool is made to agree with that tip, to the other branch;
- headers: it has the headers of the branch and gets its blocks from the top down, as when
  they are fetched from several peers. It reorganises to the first block that has more work
  than its tip and goes on from there.
"""

import shutil

from test_framework.authproxy import JSONRPCException
from test_framework.pqcl import PQCLTestFramework
from test_framework.util import assert_equal, assert_greater_than

QUORUM_SIZE = 6
THRESHOLD = 5
CYCLE = 8
ACTIVATION = 330
ENFORCE_HEIGHT = 345
FREEZE_HEIGHT = 362
CONTEST_WINDOW = 4
HOLDERS = 5
SPECIAL_TX_HEAD = (5, 6)


class PQCLReorgTest(PQCLTestFramework):
    CYCLE = CYCLE

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--path", dest="path", default="branch", choices=["branch", "invalidate", "headers"],
                            help="How a node comes to the other branch (default: %(default)s)")

    def set_test_params(self):
        # node 0: wallet of every key. node 1 follows it. node 2 builds the other branch.
        # node 3 is set up anew on that branch each time.
        self.set_dash_test_params(4, 0)

    def setup_network(self):
        for args in self.extra_args:
            args.extend([
                f"-pqclactivationheight={ACTIVATION}",
                # More seats than there are keys: no certificate stands in the way of a branch
                f"-pqclparams={self.options.scheme}:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{ENFORCE_HEIGHT}:{FREEZE_HEIGHT}:"
                f"{CONTEST_WINDOW}",
                "-debug=pqcl",
            ])
        super().setup_network()

    def mine_to(self, height):
        while self.nodes[0].getblockcount() < height:
            self.mine(min(40, height - self.nodes[0].getblockcount()), nodes=self.nodes[:3])

    def confirm(self):
        return self.mine_transactions(nodes=self.nodes[:3])

    def register(self, mn):
        """A key for the masternode's slot, registered by its operator key. Returns the transaction id."""
        node0 = self.nodes[0]
        key = node0.pqcl("keygen", self.options.scheme, 10)
        registration = node0.pqcl("registration", mn.proTxHash, key["keyId"])["registration"]
        return node0.protx("pqcl_register", mn.proTxHash, registration, mn.keyOperator, self.fee_addr)

    def rotate(self, mn):
        """The same by the key in the slot."""
        node0 = self.nodes[0]
        key = node0.pqcl("keygen", self.options.scheme, 10)
        registration = node0.pqcl("registration", mn.proTxHash, key["keyId"])["registration"]
        return self.rotate_key(mn.proTxHash, registration, node0)

    def leave(self, mn):
        return self.exit_key(mn.proTxHash, self.nodes[0])

    def transactions(self, node, block_hash):
        return [tx["hex"] for tx in node.getblock(block_hash, 2)["tx"] if tx["type"] not in SPECIAL_TX_HEAD]

    def anew(self, builder):
        """Node 3 with nothing but the builder's chain: no mempool, and no block of another branch."""
        fresh = self.nodes[3]
        self.stop_node(3)
        shutil.rmtree(fresh.datadir_path / self.chain)
        fresh.mocktime = self.mocktime
        self.start_node(3, extra_args=self.extra_args[3] + ["-disablewallet"])
        for height in range(1, builder.getblockcount() + 1):
            fresh.submitblock(builder.getblock(builder.getblockhash(height), 0))
        assert_equal(fresh.getbestblockhash(), builder.getbestblockhash())
        assert_equal(self.mempool(fresh), [])
        return fresh

    def reorganise(self, fork_height, new_height, expected, include=None):
        """Nodes 0 and 1 are handed a branch from above `fork_height` to `new_height`, of empty
        blocks but for `include` ({height: [transaction ids]}). `expected` are the updates of
        this test that their mempools then hold."""
        node0, follower, builder, _ = self.nodes
        self.sync_mempools([node0, follower])
        old_height = node0.getblockcount()
        old_first = node0.getblockhash(fork_height + 1)
        assert_greater_than(new_height, old_height)
        assert_greater_than(old_height, fork_height)
        # Parents ahead of their children
        entries = node0.getrawmempool(True)
        waiting = sorted(self.mempool(node0), key=lambda txid: entries[txid]["ancestorcount"])
        waiting = [node0.getrawtransaction(txid) for txid in waiting]
        disconnected = []
        for height in range(fork_height + 1, old_height + 1):
            disconnected += self.transactions(node0, node0.getblockhash(height))
        include = include or {}

        for node in self.nodes[:3]:
            node.setnetworkactive(False)
        for node in self.nodes[:3]:
            self.wait_until(lambda: node.getconnectioncount() == 0)
        # The builder starts with an empty mempool, and gets back what the blocks it gives up
        # held. A miner takes a transaction that is not InstantSend-locked once it is ten
        # minutes old: its blocks are empty but for the one that is to hold what `include` names.
        self.restart_node(2, extra_args=self.extra_args[2] + ["-persistmempool=0"])
        assert_equal(self.mempool(builder), [])
        self.bump_mocktime(1, nodes=self.nodes[:3])
        builder.invalidateblock(builder.getblockhash(fork_height + 1))
        branch = []
        for height in range(fork_height + 1, new_height + 1):
            if height in include:
                assert_equal(sorted(self.mempool(builder)), sorted(include[height]))
                self.bump_mocktime(10 * 60 + 1, nodes=self.nodes[:3])
            branch += self.generate(builder, 1, sync_fun=self.no_op)
            assert_equal(len(self.transactions(builder, branch[-1])), len(include.get(height, [])))
        assert_equal(builder.getblockcount(), new_height)
        for node in (node0, follower):
            if self.options.path == "invalidate":
                known = branch[:old_height - fork_height]
                for block_hash in known:
                    node.submitblock(builder.getblock(block_hash, 0))
                # Of two tips with the same work a node stays on the one it saw first
                assert_equal(node.getblockhash(fork_height + 1), old_first)
                node.invalidateblock(old_first)
                assert_equal(node.getbestblockhash(), known[-1])
            if self.options.path == "headers":
                for block_hash in branch:
                    node.submitheader(builder.getblockheader(block_hash, False))
                for block_hash in reversed(branch):
                    node.submitblock(builder.getblock(block_hash, 0))
            else:
                for block_hash in branch:
                    node.submitblock(builder.getblock(block_hash, 0))
            assert_equal(node.getbestblockhash(), branch[-1])
            node.syncwithvalidationinterfacequeue()

        fresh = self.anew(builder)
        offered = waiting + disconnected
        accepted = True
        while accepted:
            accepted = False
            # From the top after each one that went in: what waited keeps its place ahead of
            # what a block had, as on a node that reorganises
            for tx_hex in offered:
                try:
                    fresh.sendrawtransaction(tx_hex, 0)
                except JSONRPCException:
                    continue
                offered.remove(tx_hex)
                accepted = True
                break
        reference = sorted(self.mempool(fresh))
        for node in (node0, follower):
            assert_equal(sorted(self.mempool(node)), reference)
        assert_equal(sorted(txid for txid in reference if txid in self.updates), sorted(expected))
        self.log.info("  %d -> %d over %d: %d transactions wait, %d of them updates", old_height, new_height, fork_height,
                      len(reference), len(expected))

        for node in self.nodes[:3]:
            node.setnetworkactive(True)
        for index in (1, 2):
            self.connect_running(index, 0)
        self.sync_blocks(self.nodes[:3])

    def run_test(self):
        node0 = self.nodes[0]
        holders = [self.dynamically_prepare_masternode(len(self.nodes) + i) for i in range(HOLDERS)]
        first, second, third, fourth, fifth = holders
        self.fee_addr = node0.getnewaddress()
        for _ in range(3):
            for _ in range(20):
                node0.sendtoaddress(self.fee_addr, 1)
            self.confirm()
        assert_greater_than(ACTIVATION - 5, node0.getblockcount())
        self.updates = set()

        def update(make, mn):
            txid = make(mn)
            self.updates.add(txid)
            return txid

        def confirm():
            block_hash = self.confirm()
            assert_equal(self.mempool(node0), [])
            return block_hash

        self.log.info("A registration that waits below the activation, over a branch from further below")
        self.mine_to(ACTIVATION - 1)
        first_registration = update(self.register, first)
        self.reorganise(ACTIVATION - 4, ACTIVATION, [first_registration])
        confirm()
        assert_equal(node0.getblockcount(), ACTIVATION + 1)

        self.log.info("From above the activation through blocks below it")
        second_registration = update(self.register, second)
        confirm()
        waiting = [update(self.register, third), update(self.register, fifth)]
        # Of the key whose registration goes back into the mempool: gone with the block
        update(self.leave, first)
        self.reorganise(ACTIVATION - 3, ACTIVATION + 3, [first_registration, second_registration] + waiting)
        confirm()
        assert_equal(node0.pqcl("status")["registeredKeys"], 4)

        self.log.info("Across the enforcement height: nothing changes for an update")
        self.mine_to(ENFORCE_HEIGHT - 1)
        in_block = update(self.register, fourth)
        confirm()
        self.mine_to(ENFORCE_HEIGHT + 1)
        waiting = [update(self.leave, first), update(self.register, second)]
        self.reorganise(ENFORCE_HEIGHT - 3, ENFORCE_HEIGHT + 2, [in_block] + waiting)
        confirm()
        assert_equal(node0.pqcl("status")["registeredKeys"], 4)

        self.log.info("Onto the block below the freeze: the next block is the freeze block")
        self.mine_to(FREEZE_HEIGHT - 4)
        # In the contest window: the freeze empties the slot
        in_window = update(self.register, first)
        confirm()
        assert_equal(node0.getblockcount(), FREEZE_HEIGHT - 3)
        self.mine_to(FREEZE_HEIGHT - 2)
        update(self.leave, first)
        stays = update(self.leave, second)
        update(self.register, third)
        # The branch has the registration as well, a block later and still in the window. On its
        # tip the exit of that key is for the freeze block, which no miner is to be given; the
        # registration by operator key is for no block at all.
        self.reorganise(FREEZE_HEIGHT - 6, FREEZE_HEIGHT - 1, [stays], include={FREEZE_HEIGHT - 2: [in_window]})

        self.log.info("From below the freeze to above it")
        rotation = update(self.rotate, third)
        # The branch is without the registration of the window, which the freeze has overtaken
        self.reorganise(FREEZE_HEIGHT - 5, FREEZE_HEIGHT + 1, [stays, rotation])
        assert node0.pqcl("status")["frozen"]
        confirm()
        assert_equal(node0.pqcl("status")["registeredKeys"], 3)

        self.log.info("From above the freeze through blocks below it")
        second_rotation = update(self.rotate, fourth)
        confirm()
        assert_equal(node0.getblockcount(), FREEZE_HEIGHT + 3)
        waiting = update(self.rotate, fifth)
        # By keys that are in their slots through the two blocks above only
        update(self.rotate, third)
        update(self.leave, fourth)
        self.reorganise(FREEZE_HEIGHT - 3, FREEZE_HEIGHT + 4, [stays, rotation, second_rotation, waiting])
        confirm()
        status = node0.pqcl("status")
        assert_equal((status["frozen"], status["registeredKeys"]), (True, 3))
        for node in self.nodes[:3]:
            assert_equal(node.getbestblockhash(), node0.getbestblockhash())


if __name__ == '__main__':
    PQCLReorgTest().main()
