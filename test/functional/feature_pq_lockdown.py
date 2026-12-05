#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The miner lockdown, and masternodes with post-quantum scripts.

Miners signal the lockdown only when they ask to. Once enough of a window
signals, ECDSA-only spending is retired a grace period after the lockdown
activates, with no tripwire proof.

Masternode payout and collateral scripts may be post-quantum outputs from a
height of their own. After ECDSA is retired, the registered set changes only
through transactions whose inputs authorise the change: a provider
transaction that an owner's ECDSA key or an operator's BLS key authorises
is refused.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

WINDOW = 10
GRACE = 12
MN_PAYOUT_HEIGHT = 460
LOCKDOWN_BIT = 1 << 19
PQ_BIT = 1 << 18


class PQLockdownTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 2
        self.pq_args = [
            f"-pqvbparams=pq:0:9999999999:0:{WINDOW}:8",
            f"-pqvbparams=pq_lockdown:0:9999999999:0:{WINDOW}:8",
            f"-pqretirementgrace={GRACE}",
            f"-pqmnpayoutheight={MN_PAYOUT_HEIGHT}",
        ]
        self.extra_args = [self.pq_args, self.pq_args + ["-pqlockdownsignal"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def funded_address(self, amount, pq=False):
        node = self.nodes[0]
        address = node.pqgetnewaddress() if pq else node.getnewaddress()
        node.sendtoaddress(address, amount)
        self.generate(node, 1)
        return address

    def register(self, collateral_address, payout, fund_address, *, port):
        node = self.nodes[0]
        bls = node.bls("generate")
        owner = node.getnewaddress()
        return node.protx("register_fund", collateral_address, [f"127.0.0.1:{port}"], owner, bls["public"],
                          owner, 0, payout, fund_address), bls

    def signalled(self, block_hash):
        return (self.nodes[0].getblockheader(block_hash)["version"] & LOCKDOWN_BIT) != 0

    def run_test(self):
        node, signalling_node = self.nodes

        self.log.info("Post-quantum outputs activate; the lockdown is signalled only by miners that ask")
        assert_equal(node.getpqinfo()["lockdown_signal"], False)
        assert_equal(signalling_node.getpqinfo()["lockdown_signal"], True)
        first = self.generate(node, 1)[0]
        assert (node.getblockheader(first)["version"] & PQ_BIT) != 0
        assert not self.signalled(first)
        assert self.signalled(self.generate(signalling_node, 1)[0])
        self.generate(node, 430 - node.getblockcount())
        assert_equal(node.getpqinfo()["active"], True)
        lockdown = node.getdeploymentinfo()["deployments"]["pq_lockdown"]
        assert_equal(lockdown["active"], False)
        assert_equal(lockdown["bip9"]["status"], "started")
        # A miner that did not ask is not offered the bit either: software that sets every
        # available bit must not signal that ECDSA is broken by accident
        template = node.getblocktemplate()
        assert_equal(template["version"] & LOCKDOWN_BIT, 0)
        assert "pq_lockdown" not in template["vbavailable"]
        template = signalling_node.getblocktemplate()
        assert template["version"] & LOCKDOWN_BIT
        assert_equal(template["vbavailable"]["pq_lockdown"], 19)
        assert_equal(node.setpqlockdownsignal(True), True)
        assert_equal(node.getblocktemplate()["vbavailable"]["pq_lockdown"], 19)
        assert_equal(node.setpqlockdownsignal(False), False)
        assert "pq_lockdown" not in node.getblocktemplate()["vbavailable"]
        assert "lockdown_height" not in node.getpqinfo()

        self.log.info("Before their own height, masternode scripts cannot be post-quantum outputs")
        self.generate(node, 10)
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        pq_payout = node.pqgetnewaddress()
        legacy_payout = node.getnewaddress()
        assert_raises_rpc_error(-1, "bad-protx-payee", self.register, node.getnewaddress(), pq_payout, self.funded_address(1001), port=20001)
        assert_raises_rpc_error(-1, "bad-protx-collateral-dest", self.register, node.pqgetnewaddress(), legacy_payout, self.funded_address(1001), port=20001)
        legacy_mn, _ = self.register(node.getnewaddress(), legacy_payout, self.funded_address(1001), port=20001)
        self.generate(node, 1)
        assert_raises_rpc_error(-1, "bad-protx-payee", node.protx, "update_registrar", legacy_mn, "", "", pq_payout, self.funded_address(1))
        info = node.protx("info", legacy_mn)
        assert_equal(info["state"]["payoutAddress"], legacy_payout)
        assert "pqPayoutAddress" not in info["state"]

        self.log.info("From that height they can, and the address fields other software reads keep their meaning")
        reorg_funds = self.funded_address(1001)
        fee_source = self.funded_address(1)
        fee_coin = [{"txid": u["txid"], "vout": u["vout"]} for u in node.listunspent(1, 9999999, [fee_source, reorg_funds])]
        self.generate(node, MN_PAYOUT_HEIGHT - 4 - node.getblockcount())
        # A registration that is as valid under the rules of the next block as it was under
        # those before stays in the mempool when they change. Its collateral is in a block: the
        # mempool takes no registration whose collateral is still waiting in it.
        node.lockunspent(False, fee_coin)
        early_collateral = node.sendtoaddress(node.getnewaddress(), 1000)
        early_vout = next(o["n"] for o in node.gettransaction(early_collateral, True, True)["decoded"]["vout"] if o["value"] == 1000)
        node.lockunspent(True, fee_coin)
        collateral_block = self.generate(node, 1)[0]
        bls = node.bls("generate")
        owner = node.getnewaddress()
        prepared = node.protx("register_prepare", early_collateral, early_vout, ["127.0.0.1:20008"], owner, bls["public"], owner, 0,
                              node.getnewaddress(), fee_source)
        signature = node.signmessage(prepared["collateralAddress"], prepared["signMessage"])
        for n in self.nodes:
            n.invalidateblock(collateral_block)
        assert early_collateral in node.getrawmempool()
        assert_raises_rpc_error(-1, "bad-protx-collateral", node.protx, "register_submit", prepared["tx"], signature)
        for n in self.nodes:
            n.reconsiderblock(collateral_block)
            assert_equal(n.getbestblockhash(), collateral_block)
        early_mn = node.protx("register_submit", prepared["tx"], signature)
        self.sync_mempools()
        self.generateblock(node, node.getnewaddress(), [])
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        self.generateblock(node, node.getnewaddress(), [])
        assert_equal(node.getblockcount(), MN_PAYOUT_HEIGHT - 1)
        assert_equal(node.getpqinfo()["masternode_payouts"], True)
        for n in self.nodes:
            assert_equal(n.getrawmempool(), [early_mn])
        self.generate(node, 1)
        assert_equal(node.protx("info", early_mn)["collateralHash"], early_collateral)
        # A registration that is waiting when a reorganisation takes the chain back below that
        # height cannot be in the next block any more, and leaves the mempool
        self.disconnect_nodes(0, 1)
        waiting, _ = self.register(node.pqgetnewaddress(), pq_payout, reorg_funds, port=20009)
        assert waiting in node.getrawmempool()
        tip = node.getbestblockhash()
        gate_block = node.getblockhash(MN_PAYOUT_HEIGHT - 1)
        node.invalidateblock(gate_block)
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        assert waiting not in node.getrawmempool()
        self.generateblock(node, node.getnewaddress(), [], sync_fun=self.no_op)
        node.invalidateblock(node.getbestblockhash())
        node.reconsiderblock(gate_block)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getpqinfo()["masternode_payouts"], True)
        self.connect_nodes(0, 1)
        pq_collateral = node.pqgetnewaddress()
        pq_mn, pq_mn_bls = self.register(pq_collateral, pq_payout, self.funded_address(1001), port=20002)
        self.generate(node, 1)
        info = node.protx("info", pq_mn)
        assert_equal(info["state"]["pqPayoutAddress"], pq_payout)
        assert "payoutAddress" not in info["state"]
        assert_equal(info["pqCollateralAddress"], pq_collateral)
        assert "collateralAddress" not in info
        assert_equal(info["state"]["ownerAddress"], node.protx("info", pq_mn)["state"]["ownerAddress"])
        # The registered masternode with legacy scripts is reported as before
        info = node.protx("info", legacy_mn)
        assert_equal(info["state"]["payoutAddress"], legacy_payout)
        assert "pqCollateralAddress" not in info
        # A masternode moves its payouts to a post-quantum address
        second_payout = node.pqgetnewaddress("", "slhdsa")
        node.protx("update_registrar", legacy_mn, "", "", second_payout, self.funded_address(1))
        self.generate(node, 1)
        info = node.protx("info", legacy_mn)
        assert_equal(info["state"]["pqPayoutAddress"], second_payout)
        assert "payoutAddress" not in info["state"]
        diff = node.protx("listdiff", node.getblockcount() - 1, node.getblockcount())
        updated = next(mn for mn in diff["updatedMNs"] if legacy_mn in mn)[legacy_mn]
        assert_equal(updated["pqPayoutAddress"], second_payout)
        assert "payoutAddress" not in updated

        self.log.info("Blocks pay masternodes at post-quantum addresses")
        paid = set()
        for _ in range(12):
            block = node.getblock(self.generate(node, 1)[0], 2)
            for out in block["tx"][0]["vout"]:
                if out["scriptPubKey"]["type"] == "pqmerkleroot":
                    paid.add(out["scriptPubKey"]["address"])
        assert_equal(paid, {pq_payout, second_payout})
        winners = [payee for block in node.masternode("payments", node.getbestblockhash(), -3)
                   for masternode in block["masternodes"] for payee in masternode["payees"]]
        assert any("pqAddress" in payee and payee["address"] == "" for payee in winners), winners

        self.log.info("A window with too few signalling blocks does not lock the miners in")
        pq_funds = node.pqgetnewaddress()
        node.sendtoaddress(pq_funds, 5000)
        self.generate(node, WINDOW - 1 - node.getblockcount() % WINDOW)
        assert_equal(node.setpqlockdownsignal(True), True)
        blocks = self.generate(node, 7)
        assert all(self.signalled(b) for b in blocks)
        assert_equal(node.setpqlockdownsignal(False), False)
        self.generate(node, 3)
        assert_equal(node.getdeploymentinfo()["deployments"]["pq_lockdown"]["bip9"]["status_next"], "started")

        self.log.info("A window with enough of them does")
        node.setpqlockdownsignal(True)
        self.generate(node, 8)
        node.setpqlockdownsignal(False)
        self.generate(node, 2)
        assert_equal(node.getdeploymentinfo()["deployments"]["pq_lockdown"]["bip9"]["status_next"], "locked_in")
        assert "lockdown_height" not in node.getpqinfo()
        self.generate(node, WINDOW)
        lockdown_height = node.getblockcount() + 1
        info = node.getpqinfo()
        assert_equal(node.getdeploymentinfo()["deployments"]["pq_lockdown"]["active"], True)
        assert_equal(info["lockdown_height"], lockdown_height)
        assert_equal(info["retirement_height"], lockdown_height + GRACE)
        assert_equal(info["ecdsa_retired"], False)
        assert "tripwire_height" not in info
        assert_equal(signalling_node.getpqinfo() | {"lockdown_signal": False}, info)

        self.log.info("During the grace period a masternode owner can still act with an ECDSA key")
        third_payout = node.pqgetnewaddress()
        node.protx("update_registrar", pq_mn, "", "", third_payout, self.funded_address(1))
        self.generate(node, 1)
        assert_equal(node.protx("info", pq_mn)["state"]["pqPayoutAddress"], third_payout)
        # Collateral for a registration that will come too late
        external_collateral = node.getnewaddress()
        collateral_txid = node.sendtoaddress(external_collateral, 1000)
        collateral_vout = next(o["n"] for o in node.gettransaction(collateral_txid, True, True)["decoded"]["vout"] if o["value"] == 1000)
        operator_fees = node.pqgetnewaddress()
        node.sendtoaddress(operator_fees, 10)
        self.generate(node, lockdown_height + GRACE - 2 - node.getblockcount())

        self.log.info("An operator's update that is waiting in the mempool when ECDSA is retired leaves it")
        waiting = node.protx("update_service", pq_mn, ["127.0.0.1:20005"], pq_mn_bls["secret"], "", operator_fees)
        self.sync_mempools()
        assert_equal(node.getpqinfo()["ecdsa_retired"], False)
        self.generateblock(node, node.getnewaddress(), [])
        for n in self.nodes:
            assert waiting not in n.getrawmempool()

        self.log.info("After the retirement, provider transactions that rest on an ECDSA key are refused")
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        fee_source = node.pqgetnewaddress()
        node.sendtoaddress(fee_source, 10)
        self.generate(node, 1)
        assert_raises_rpc_error(-1, "bad-protx-ecdsa-retired", node.protx, "update_registrar", pq_mn, "", "", pq_payout, fee_source)
        bls = node.bls("generate")
        owner = node.getnewaddress()
        assert_raises_rpc_error(-1, "bad-protx-ecdsa-retired", node.protx, "register", collateral_txid, collateral_vout, ["127.0.0.1:20003"],
                                owner, bls["public"], owner, 0, pq_payout, fee_source)

        self.log.info("So are the operator's transactions, which rest on a BLS key")
        assert_raises_rpc_error(-1, "bad-protx-bls-retired", node.protx, "update_service", pq_mn, ["127.0.0.1:20005"], pq_mn_bls["secret"], "", fee_source)
        assert_raises_rpc_error(-1, "bad-protx-bls-retired", node.protx, "revoke", pq_mn, pq_mn_bls["secret"], 1, fee_source)
        assert_equal(node.protx("info", pq_mn)["state"]["addresses"]["core_p2p"], ["127.0.0.1:20002"])

        self.log.info("A registration that brings its collateral still works, and a collateral can be taken back")
        new_funds = node.pqgetnewaddress()
        node.sendtoaddress(new_funds, 1001)
        self.generate(node, 1)
        late_mn, _ = self.register(node.pqgetnewaddress(), node.pqgetnewaddress(), new_funds, port=20004)
        self.generate(node, 1)
        assert_equal(node.protx("info", late_mn)["state"]["addresses"]["core_p2p"], ["127.0.0.1:20004"])
        assert_equal(len(node.protx("list", "registered")), 4)
        # Spending the post-quantum collateral removes the masternode: the one change of the
        # registered set that an owner can still make to a masternode that exists
        collateral = node.protx("info", pq_mn)
        node.lockunspent(True, [{"txid": collateral["collateralHash"], "vout": collateral["collateralIndex"]}])
        raw = node.createrawtransaction([{"txid": collateral["collateralHash"], "vout": collateral["collateralIndex"]}],
                                        {node.pqgetnewaddress(): Decimal("999.9")})
        node.sendrawtransaction(node.signrawtransactionwithwallet(raw)["hex"])
        self.generate(node, 1)
        assert_equal(len(node.protx("list", "registered")), 3)
        # A wallet that holds legacy coins alone has nothing left to spend
        assert_raises_rpc_error(-6, "Insufficient funds", signalling_node.sendtoaddress, pq_payout, Decimal("0.1"))


if __name__ == '__main__':
    PQLockdownTest().main()
