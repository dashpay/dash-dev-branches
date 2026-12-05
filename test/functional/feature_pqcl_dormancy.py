#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ChainLock certificates (deployment "pqcl") while the deployment is not active.

Until the deployment is active for the next block, special transaction type 13
is what it is to a node that has never heard of it: an unknown type with the
payload limit of every other type. Three nodes of one network are offered
transactions of that type with payloads on both sides of both limits, as a
transaction over RPC and over P2P, with inputs the node has and with inputs it
has not, and in a block:

- node 0 has no deployment parameters at all;
- node 1 has the deployment scheduled, far ahead;
- node 2 has it active.

Nodes 0 and 1 answer as a node without the deployment does: the same reject
reason, the sender scored and disconnected, nothing kept in the orphan pool.
Node 0 also refuses the block at the same stage. Node 1 refuses a block with a
payload of 10,001 to 33,000 bytes one stage later, when it knows the height;
neither stores it. The 33,000-byte limit is node 2's alone.

Then node 0's data directory, written without any parameters, is opened with
the deployment active below its tip: it holds no attestation data, and opens.
With certificates enforced fewer blocks above that activation than the
registration lead, the node does not start.

Once that chain has had an attestation key, its data directory opens with the
deployment and with nothing else, also after the key has left its slot: what
is in the blocks stays there.

With --develop=<dashd> a node of that binary joins, the answers of nodes 0 and
1 are compared with its own instead of with the constants here, and the step
before the last is also made with the data directory that binary wrote (the
last is then left out: no block with a key is for that node).
"""

import shutil

from test_framework.messages import CBlock, COutPoint, CTransaction, CTxIn, CTxOut, from_hex, msg_tx, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync, initialize_datadir

TYPE_UNKNOWN = "bad-txns-type"
OVERSIZE = "bad-txns-payload-oversize"
MAX_TX_EXTRA_PAYLOAD = 10000
MAX_ATTESTATION_PAYLOAD = 33000
SIZES = (9000, MAX_TX_EXTRA_PAYLOAD, MAX_TX_EXTRA_PAYLOAD + 1, 20000, MAX_ATTESTATION_PAYLOAD, MAX_ATTESTATION_PAYLOAD + 1, 60000)
SCHEDULED = ["-pqclactivationheight=100000", "-pqclparams=xmss:4:3:8:100050:100100:5"]
ACTIVE = ["-pqclactivationheight=1", "-pqclparams=xmss:4:3:8"]
#: getblock of a block that failed before its header was indexed, and of one whose header was
NO_HEADER = (-5, "Block not found")
NO_DATA = (-1, "Block not found on disk")


class PQCLDormancyTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--develop", dest="develop", default=None,
                            help="dashd of a build without the deployment, to compare with")

    def set_test_params(self):
        self.set_dash_test_params(3, 0, extra_args=[[], SCHEDULED, ACTIVE])

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def is_active(self, node):
        return node.getdeploymentinfo()["deployments"].get("pqcl", {}).get("active", False)

    def type13(self, size, with_inputs):
        tx = CTransaction()
        tx.nVersion = 3
        tx.nType = 13
        tx.vExtraPayload = bytes((i * 7 + 3) & 0xff for i in range(size))
        if not with_inputs:
            tx.vin = [CTxIn(COutPoint(0x1234567890abcdef, 0))]
            tx.vout = [CTxOut(100000, self.script)]
            return tx.serialize().hex()
        tx.vin = [CTxIn(COutPoint(int(self.utxo["txid"], 16), self.utxo["vout"]))]
        tx.vout = [CTxOut(int((self.utxo["amount"] - 1) * 100000000), self.script)]
        signed = self.nodes[0].signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"], signed
        return signed["hex"]

    def over_rpc(self, node, tx_hex):
        result = node.testmempoolaccept([tx_hex])[0]
        assert not result["allowed"]
        return result["reject-reason"]

    def over_p2p(self, node, tx_hex):
        """Returns (sender disconnected, transaction kept as an orphan)."""
        peer = node.add_p2p_connection(P2PInterface())
        log = node.datadir_path / self.chain / "debug.log"
        offset = log.stat().st_size
        peer.send_message(msg_tx(tx_from_hex(tx_hex)))
        try:
            peer.wait_for_disconnect(timeout=5)
        except AssertionError:
            peer.sync_with_ping()
        with open(log, encoding="utf8", errors="replace") as file:
            file.seek(offset)
            orphan = "stored orphan tx" in file.read()
        disconnected = not peer.is_connected
        node.disconnect_p2ps()
        return disconnected, orphan

    def in_block(self, node, tx_hex):
        """A block next to the tip that also holds the transaction.
        Returns (what submitblock says, what getblock says of it afterwards)."""
        block = from_hex(CBlock(), node.getblock(node.getbestblockhash(), 0))
        block.vtx.append(tx_from_hex(tx_hex))
        block.hashMerkleRoot = block.calc_merkle_root()
        block.nTime += 1
        block.solve()
        result = node.submitblock(block.serialize().hex())
        for stored in (NO_HEADER, NO_DATA):
            try:
                assert_raises_rpc_error(*stored, node.getblock, block.hash)
                return result, stored
            except AssertionError:
                continue
        return result, "stored"

    def answers(self, node, size):
        return {
            "rpc": self.over_rpc(node, self.type13(size, True)),
            "rpc, inputs unknown": self.over_rpc(node, self.type13(size, False)),
            "p2p": self.over_p2p(node, self.type13(size, True)),
            "p2p, inputs unknown": self.over_p2p(node, self.type13(size, False)),
            "block": self.in_block(node, self.type13(size, True)),
        }

    def without_the_deployment(self, size):
        """What a build without the deployment answers."""
        reason = TYPE_UNKNOWN if size <= MAX_TX_EXTRA_PAYLOAD else OVERSIZE
        scored = (True, False)
        # The payload limit is checked without context, the type with it
        return {"rpc": reason, "rpc, inputs unknown": reason, "p2p": scored, "p2p, inputs unknown": scored,
                "block": (reason, NO_DATA if size <= MAX_TX_EXTRA_PAYLOAD else NO_HEADER)}

    def run_test(self):
        node0, scheduled, active = self.nodes
        develop = None
        if self.options.develop:
            initialize_datadir(self.options.tmpdir, 3, self.chain)
            self.add_nodes(1, binary=[self.options.develop])
            develop = self.nodes[3]
            self.start_node(3)
            force_finish_mnsync(develop)
            self.connect_nodes(3, 0)
            self.sync_blocks()
            self.log.info("Comparing with %s", develop.getnetworkinfo()["subversion"])
        assert not self.is_active(node0) and not self.is_active(scheduled) and self.is_active(active)
        # Without parameters the deployment is not one the node lists
        assert "pqcl" not in node0.getdeploymentinfo()["deployments"]

        self.script = bytes.fromhex(node0.getaddressinfo(node0.getnewaddress())["scriptPubKey"])
        self.utxo = next(utxo for utxo in node0.listunspent() if utxo["amount"] > 1)

        self.log.info("Type 13 with a payload on both sides of both limits")
        for size in SIZES:
            expected = self.answers(develop, size) if develop else self.without_the_deployment(size)
            if develop:
                assert_equal(expected, self.without_the_deployment(size))
            assert_equal(self.answers(node0, size), expected)
            # With the deployment scheduled, a block is checked without context for the limit it
            # may one day have, and with context for the one it has
            late = MAX_TX_EXTRA_PAYLOAD < size <= MAX_ATTESTATION_PAYLOAD
            expected_scheduled = dict(expected, block=(expected["block"][0], NO_DATA if late else expected["block"][1]))
            assert_equal(self.answers(scheduled, size), expected_scheduled)
            self.log.info("  %5d bytes: %s; block %s, %s", size, expected["rpc"], expected["block"][1][1],
                          "one stage later where scheduled" if late else "at the same stage where scheduled")

            # Where the deployment is active the type is known and its payload may be larger
            reason = self.over_rpc(active, self.type13(size, True))
            block_result, _ = self.in_block(active, self.type13(size, True))
            if size <= MAX_ATTESTATION_PAYLOAD:
                assert reason not in (TYPE_UNKNOWN, OVERSIZE), reason
                assert block_result not in (TYPE_UNKNOWN, OVERSIZE), block_result
            else:
                assert_equal((reason, block_result), (OVERSIZE, OVERSIZE))

        self.log.info("All of them go on with one chain")
        self.generate(node0, 2)
        self.generate(active, 1)

        self.log.info("A database written without the deployment opens with the deployment active below its tip")
        tip_height = node0.getblockcount()
        late_activation = [f"-pqclactivationheight={tip_height - 20}", "-pqclparams=xmss:4:3:8"]
        self.stop_node(0)
        # Not with certificates enforced before the registration lead (8 blocks) is over
        for enforce_height in (tip_height - 20, tip_height - 13):
            node0.assert_start_raises_init_error(
                [late_activation[0], f"{late_activation[1]}:{enforce_height}"],
                "come too soon after the activation", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0, extra_args=late_activation)
        assert self.is_active(node0)
        assert_equal(node0.getblockcount(), tip_height)
        self.connect_nodes(0, 2)
        self.generate(node0, 1, sync_fun=lambda: self.sync_blocks([node0, active]))
        self.restart_node(0, extra_args=late_activation)
        if develop:
            # The same with the database the other build wrote, and that build opens this one's
            self.stop_node(0)
            self.stop_node(3)
            ours, theirs = (node.datadir_path / self.chain for node in (node0, develop))
            aside = node0.datadir_path / "aside"
            for source, target in ((ours, aside), (theirs, ours), (aside, theirs)):
                shutil.move(source, target)
            self.start_node(0, extra_args=late_activation)
            self.start_node(3)
            assert self.is_active(node0)
            for index in (0, 3):
                force_finish_mnsync(self.nodes[index])
                self.connect_nodes(index, 2)
            self.generate(active, 1)
            self.log.info("  also with the data directory of the other build, and the other way round")
            return

        self.log.info("A database that has held an attestation key opens with the deployment, and not without")
        for index in (1, 2):
            self.connect_nodes(0, index)
        mn = self.dynamically_prepare_masternode(len(self.nodes))
        fee_addr = node0.getnewaddress()
        for _ in range(3):
            node0.sendtoaddress(fee_addr, 1)
        self.bury_tx(node0, node0.sendtoaddress(fee_addr, 1))
        with_key = [node0, active]

        def mine_update(txid):
            self.sync_mempools(with_key)
            self.bump_mocktime(10 * 60 + 1)
            block_hash = self.generate(node0, 1, sync_fun=lambda: self.sync_blocks(with_key))[0]
            assert txid in node0.getblock(block_hash)["tx"]

        def refused_without_the_deployment():
            self.stop_node(0)
            for args in ([], ["-pqclparams=xmss:4:3:8"]):
                node0.assert_start_raises_init_error(args, "this node is started without the deployment",
                                                     match=ErrorMatch.PARTIAL_REGEX)
            self.start_node(0, extra_args=late_activation)
            self.connect_nodes(0, 2)

        key_id = node0.pqcl("keygen", "xmss", 10)["keyId"]
        registration = node0.pqcl("registration", mn.proTxHash, key_id)["registration"]
        mine_update(node0.protx("pqcl_register", mn.proTxHash, registration, mn.keyOperator, fee_addr))
        # Node 1 has the deployment far ahead and does not take the block
        assert_equal(scheduled.getblockcount(), node0.getblockcount() - 1)
        refused_without_the_deployment()
        assert_equal(node0.protx("info", mn.proTxHash)["state"]["attestationKeys"][0]["keyId"], key_id)
        prepared = node0.protx("pqcl_prepare_exit", mn.proTxHash, "xmss", fee_addr)
        mine_update(node0.protx("pqcl_submit", prepared, node0.pqcl("authorize", prepared, f"exit:{key_id}")["authorization"]))
        assert "attestationKeys" not in node0.protx("info", mn.proTxHash)["state"]
        self.log.info("Nor after the key has left: the blocks that had it are what they were")
        refused_without_the_deployment()
        assert_equal(node0.getbestblockhash(), active.getbestblockhash())


if __name__ == '__main__':
    PQCLDormancyTest().main()
