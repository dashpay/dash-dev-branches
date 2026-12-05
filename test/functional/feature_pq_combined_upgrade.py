#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A running network is upgraded to this build and then takes the order of feature_pq_combined.py.

The network starts on an earlier build (--olddashd, a dashd without any of the features): five
masternodes, quorums, ChainLocks and InstantSend. Then, with the network live:

- one masternode is restarted on this build on its data directory, without a new option: it starts,
  has the same masternode list, authenticates to and is authenticated by nodes of the earlier
  build, takes part in a DKG with them, and ChainLocks and InstantSend locks go on;
- every other node follows, one at a time;
- every node is restarted with the options that schedule the features, at heights above the tip,
  and the network takes the order of feature_pq_combined.py to its end;
- a node that stayed on the earlier build, and a node of this build that was not given the options,
  stop at the first block they cannot read; with the build and the options they follow the chain
  again, and the test says what that takes.

Skipped without --olddashd."""

import re
import time

from feature_pq_combined import DKG_INTERVAL, ENFORCE_AFTER, PqCombinedTest, V24_HEIGHT
from test_framework.pqcl import PQCLTestFramework
from test_framework.test_framework import SkipTest
from test_framework.test_node import ErrorMatch
from test_framework.util import (
    append_config,
    assert_equal,
    assert_greater_than,
    force_finish_mnsync,
    initialize_datadir,
    softfork_active,
)

TRANSACTION_PROVIDER_UPDATE_PQ = 19
NEEDS_REINDEX = "The block database was written without the pqmn deployment past the height"
V24_ARG = f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0"


class PqCombinedUpgradeTest(PqCombinedTest):
    keys_in_conf = True

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--flagday", dest="flagday", action="store_true",
                            help="Every node is stopped and started on this build at once, and the sporks are signed again")
        parser.add_argument("--olddashd", dest="olddashd", default=None,
                            help="dashd of an earlier build without the features, on which the network starts")

    def set_test_params(self):
        super().set_test_params()

    def setup_chain(self):
        if not self.options.olddashd:
            raise SkipTest("--olddashd not given")
        # Also the chain of the cache is the earlier build's
        self.new_binary = self.options.bitcoind
        self.options.bitcoind = self.options.olddashd
        super().setup_chain()

    def setup_network(self):
        self.options.scheme = "mldsa65"
        for args in self.extra_args:
            args.append(V24_ARG)
        PQCLTestFramework.setup_network(self)

    def protocol(self, node):
        return node.getnetworkinfo()["protocolversion"]

    def check_live(self, what):
        """A payment is locked and a block is ChainLocked on every node"""
        node = self.nodes[0]
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        tip = self.mine(1)[0]
        self.wait_for_chainlocked_block_all_nodes(tip)
        self.log.info(f"{what}: InstantSend lock and ChainLock on every node at height {node.getblockcount()}")

    def verified_peers(self, node):
        return {peer["verified_proregtx_hash"] for peer in node.getpeerinfo() if peer.get("verified_proregtx_hash")}

    def restart(self, index, binary=None, more_args=(), args=None):
        """The node is stopped and started on its data directory, on another build, with more options or with `args`"""
        node = self.nodes[index]
        mn = next((mn for mn in self.mninfo if mn.nodeIdx == index), None)
        self.stop_node(index)
        if binary is not None:
            node.binary = binary
            node.args[0] = binary
        if args is not None:
            self.extra_args[index] = list(args)
        self.extra_args[index].extend(more_args)
        if mn is not None:
            self.start_masternode(mn)
        else:
            self.start_node(index, extra_args=self.extra_args[index])
            force_finish_mnsync(node)
        if index == 0:
            for other in range(1, len(self.nodes)):
                self.connect_nodes(other, 0)
        else:
            self.connect_nodes(index, 0)
        self.sync_blocks()
        if mn is not None:
            self.wait_until(lambda: node.masternode("status")["state"] == "READY")

    def flag_day(self):
        """Every node is stopped, then every node is started on this build: no network of both builds in between"""
        node = self.nodes[0]
        self.log.info(f"spork show before: {node.spork('show')}")
        tip = node.getbestblockhash()
        for index in range(len(self.nodes) - 1, -1, -1):
            self.stop_node(index)
        for index, n in enumerate(self.nodes):
            n.binary = self.new_binary
            n.args[0] = self.new_binary
            mn = next((mn for mn in self.mninfo if mn.nodeIdx == index), None)
            if mn is not None:
                self.start_masternode(mn)
            else:
                self.start_node(index, extra_args=self.extra_args[index])
                force_finish_mnsync(n)
            assert_equal(n.getbestblockhash(), tip)
        for index in range(1, len(self.nodes)):
            self.connect_nodes(index, 0)
        self.sync_blocks()
        self.one_chain()
        self.log.info(f"Every node started on this build on its data directory. spork show on the controller: {node.spork('show')}")
        self.log.info(f"spork show on a masternode: {self.mninfo[0].get_node(self).spork('show')}")
        # What the earlier build signed is not valid to this one: the holder of the spork key signs again
        for name, value in (("SPORK_17_QUORUM_DKG_ENABLED", 0), ("SPORK_19_CHAINLOCKS_ENABLED", 0), ("SPORK_2_INSTANTSEND_ENABLED", 0)):
            node.sporkupdate(name, value)
        self.wait_for_sporks_same()
        self.log.info(f"After sporkupdate by the controller, on a masternode: {self.mninfo[0].get_node(self).spork('show')}")
        self.mine_quorum()
        self.check_live("Every node on this build after a flag day and new sporks")

        plain = self.plain_node()
        self.stop_node(plain.index)
        plain.binary = self.options.olddashd
        plain.args[0] = self.options.olddashd
        try:
            self.start_node(plain.index, extra_args=self.extra_args[plain.index])
            self.log.info(f"The earlier build opens a data directory that this build ran on: height {plain.getblockcount()}, "
                          f"tip {'the same' if plain.getbestblockhash() == node.getbestblockhash() else 'ANOTHER'}, "
                          f"{len(plain.protx('list', 'registered'))} masternodes listed, spork show {plain.spork('show')}")
            self.stop_node(plain.index)
        except Exception as e:
            self.log.info(f"The earlier build does NOT open a data directory that this build ran on: {e}")
        plain.binary = self.new_binary
        plain.args[0] = self.new_binary
        self.start_node(plain.index, extra_args=self.extra_args[plain.index])
        force_finish_mnsync(plain)
        self.connect_nodes(plain.index, 0)
        self.sync_blocks()
        # The earlier build dropped the sporks it could not verify, and the framework ends the sync that asks for them
        for name, value in (("SPORK_17_QUORUM_DKG_ENABLED", 0), ("SPORK_19_CHAINLOCKS_ENABLED", 0), ("SPORK_2_INSTANTSEND_ENABLED", 0)):
            node.sporkupdate(name, value)
        self.wait_for_sporks_same()

    def refusal(self, node):
        """What the node's log says of the block it refused"""
        with open(node.debug_log_path, encoding="utf-8") as log:
            lines = [line for line in log if "ERROR" in line and ("bad-" in line or "invalid" in line.lower())]
        return re.sub(r"^\S+ (\(mocktime: \d+\) )?", "", lines[-1].strip())[:400] if lines else "(nothing logged)"

    def late_node(self, binary, what, first_unreadable):
        """A node that follows the chain on `binary` without the options, then gets this build and the options"""
        node0 = self.nodes[0]
        index = len(self.nodes)
        initialize_datadir(self.options.tmpdir, index, self.chain, self.disable_autoconnect)
        self.options.bitcoind = binary
        self.add_nodes(1, extra_args=[[V24_ARG]])
        self.options.bitcoind = self.new_binary
        self.extra_args.append([V24_ARG])
        late = self.nodes[index]
        self.start_node(index, extra_args=self.extra_args[index])
        force_finish_mnsync(late)
        self.connect_running(index, 0)
        self.wait_until(lambda: late.getblockcount() == first_unreadable - 1, timeout=120)
        time.sleep(3)
        assert_equal(late.getblockcount(), first_unreadable - 1)
        self.log.info(f"{what}: stops at {late.getblockcount()}, below the first block with a lattice key registration "
                      f"({first_unreadable}): {self.refusal(late)}")
        tips = [tip for tip in late.getchaintips() if tip["status"] != "active"]
        self.log.info(f"{what}: its other chain tips: {[(tip['height'], tip['status']) for tip in tips]}")

        self.stop_node(index)
        late.binary = self.new_binary
        late.args[0] = self.new_binary
        self.extra_args[index].extend(self.schedule())
        # Its block database is past the height at which the lattice keys activate, and was written without them
        late.assert_start_raises_init_error(self.extra_args[index], NEEDS_REINDEX, match=ErrorMatch.PARTIAL_REGEX)
        self.log.info(f"{what}: with this build and the options it does not start: \"{NEEDS_REINDEX} ... Rebuild the database with -reindex.\"")
        self.start_node(index, extra_args=self.extra_args[index] + ["-reindex"])
        force_finish_mnsync(late)
        self.connect_running(index, 0)

        def follows():
            return late.getbestblockhash() == node0.getbestblockhash()
        self.wait_until(follows, timeout=60, do_assert=False)
        if follows():
            self.log.info(f"{what}: started once with -reindex it follows the chain again")
        else:
            self.log.info(f"{what}: with this build and the options it stays at {late.getblockcount()}: the block is "
                          "marked invalid in its block index")
            late.reconsiderblock(node0.getblockhash(first_unreadable))
            self.wait_until(follows, timeout=120)
            self.log.info(f"{what}: after reconsiderblock <hash of block {first_unreadable}> it follows the chain again")
        assert_equal({mn["proTxHash"]: mn["state"] for mn in late.protx("list", "registered", True)},
                     {mn["proTxHash"]: mn["state"] for mn in node0.protx("list", "registered", True)})
        self.wait_until(lambda: late.getbestchainlock()["blockhash"] == node0.getbestchainlock()["blockhash"], timeout=60,
                        do_assert=False)
        self.log.info(f"{what}: best ChainLock {late.getbestchainlock()['height']}, the controller's {node0.getbestchainlock()['height']}")

    def build_network(self):
        """What a variant adds to the network of the earlier build before anything is measured"""

    def run_test(self):
        node = self.nodes[0]
        self.build_network()
        old_protocol = self.protocol(node)
        self.log.info(f"The network starts on {node.getnetworkinfo()['subversion']}, protocol {old_protocol}")
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        if not softfork_active(node, "v24"):
            self.activate_by_name("v24", expected_activation_height=V24_HEIGHT)
        self.mine_cycle_quorum()
        self.check_live("Every node on the earlier build")

        if self.options.flagday:
            self.flag_day()
            new_protocol = self.protocol(node)
        else:
            self.log.info("One masternode is restarted on this build, on its data directory and without a new option")
            first = self.mninfo[0]
            first_node = first.get_node(self)
            self.restart(first.nodeIdx, binary=self.new_binary)
            new_protocol = self.protocol(first_node)
            self.log.info(f"It runs {first_node.getnetworkinfo()['subversion']}, protocol {new_protocol}")
            assert_greater_than(new_protocol, old_protocol)
            deployments = first_node.getdeploymentinfo()["deployments"]
            assert not any(name in deployments for name in ("pqmn", "bls24", "pqcl", "pq", "adaptive_blocksize")), list(deployments)
            self.one_chain()
            self.mine_quorum()
            self.wait_until(lambda: first.proTxHash in self.verified_peers(node))
            others = {mn.proTxHash for mn in self.mninfo[1:]}
            self.wait_until(lambda: self.verified_peers(first_node) & others)
            assert any(first.proTxHash in self.verified_peers(mn.get_node(self)) for mn in self.mninfo[1:])
            self.log.info(f"It is a verified masternode to the controller and to masternodes of the earlier build, and "
                          f"{len(self.verified_peers(first_node) & others)} of them are verified to it; a DKG with all of them completed")
            self.check_live("One masternode on this build")
            self.one_chain()

            self.log.info("Every other node follows, one at a time, the controller last")
            for index in [mn.nodeIdx for mn in self.mninfo[1:]] + [self.plain_node().index, 0]:
                self.restart(index, binary=self.new_binary)
                self.check_live(f"Node {index} restarted on this build")
        assert_equal({self.protocol(n) for n in self.nodes}, {new_protocol})
        self.mine_quorum()
        self.check_live("Every node on this build, no option")
        self.one_chain()

        height = node.getblockcount()
        self.pqmn_height = (height // DKG_INTERVAL + 3) * DKG_INTERVAL
        self.bls24_height = self.pqmn_height + 3 * DKG_INTERVAL
        self.pqcl_height = self.bls24_height + 160
        self.enforce_height = self.pqcl_height + ENFORCE_AFTER
        self.log.info(f"At height {height} every node is restarted with the options: lattice keys at {self.pqmn_height}, "
                      f"BLS24-509 at {self.bls24_height}, certificates at {self.pqcl_height}, enforced at {self.enforce_height}")
        self.restart(0, more_args=self.schedule())
        self.check_live("Node 0 restarted with the options")
        # A masternode gets its two operator secrets in the same restart, before either key is registered
        self.make_keys()
        for mn in self.mninfo:
            append_config(mn.get_node(self).datadir_path, self.key_lines(mn))
        for index in [mn.nodeIdx for mn in self.mninfo] + [self.plain_node().index]:
            self.restart(index, more_args=self.schedule())
            self.check_live(f"Node {index} restarted with the options")
        self.log.info(f"masternode status of one that holds the secrets before its keys are registered: "
                      f"{self.mninfo[0].get_node(self).masternode('status').get('pqOperatorKey')}")
        deployments = node.getdeploymentinfo()["deployments"]
        assert_equal([deployments[name]["active"] for name in ("pqmn", "bls24", "pqcl")], [False] * 3)
        self.check_live("Every node with the options, before the first height")
        self.one_chain()

        self.log.info("Before the first height a node can go back to the earlier build, on the same data directory")
        # (Not after a flag day: the earlier build is then one that cannot share a network with this one)
        for index in () if self.options.flagday else (self.plain_node().index, self.mninfo[-1].nodeIdx):
            with_options = list(self.extra_args[index])
            conf = self.nodes[index].datadir_path / "dash.conf"
            with_keys = conf.read_text()
            conf.write_text("".join(line for line in with_keys.splitlines(keepends=True)
                                    if not line.startswith(("masternodepqkey=", "masternodebls24privkey="))))
            self.restart(index, binary=self.options.olddashd, args=[arg for arg in with_options if arg not in self.schedule()])
            assert_equal(self.protocol(self.nodes[index]), old_protocol)
            self.check_live(f"Node {index} back on the earlier build")
            self.one_chain()
            conf.write_text(with_keys)
            self.restart(index, binary=self.new_binary, args=with_options)
            self.check_live(f"Node {index} on this build with the options again")
        self.one_chain()
        assert_greater_than(self.pqmn_height, node.getblockcount())

        self.run_sequence()

        first_unreadable = next(h for h in range(self.pqmn_height, node.getblockcount())
                                if any(tx["type"] == TRANSACTION_PROVIDER_UPDATE_PQ for tx in node.getblock(node.getblockhash(h), 2)["tx"]))
        self.late_node(self.options.olddashd, "A node of the earlier build", first_unreadable)
        self.late_node(self.new_binary, "A node of this build without the options", first_unreadable)


if __name__ == '__main__':
    PqCombinedUpgradeTest().main()
