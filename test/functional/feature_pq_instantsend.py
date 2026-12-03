#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend and Platform withdrawals at the retirement of ECDSA-only spending.

An InstantSend lock tells the recipient that a payment is final. A payment
that rests on ECDSA alone and is not in a block when the retirement comes
can never be in one. So masternodes stop locking such payments a few blocks
before the retirement, wallets stop counting them as final from the same
block, and what is left in the mempools at the retirement leaves them
together with its lock. A withdrawal from Platform that a quorum signed and
that is still waiting then leaves the same way. Payments from post-quantum
outputs are locked throughout. From the block that schedules the retirement
a masternode may be paid at a post-quantum address, whatever height was set
for that, so that its owner can move the payouts before legacy outputs freeze.
"""

import time
from decimal import Decimal

from test_framework.asset_locks import AssetLocksMixin
from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet_util import generate_keypair

WINDOW = 10
GRACE = 12
CUTOFF = 4
RETIRED = "mandatory-script-verify-flag-failed (Spend relies on ECDSA alone after ECDSA was retired)"
QUORUM_RETIRED = "bad-assetunlocktx-retired"
NOT_LOCKED = "not locked, the retirement of ECDSA-only spending is too close"


class PQInstantSendTest(AssetLocksMixin, DashTestFramework):
    def set_test_params(self):
        self.tripwire_key = ECKey()
        self.tripwire_key.generate()
        self.set_asset_locks_test_params([
            f"-pqvbparams=pq:0:9999999999:0:{WINDOW}:8",
            f"-pqretirementgrace={GRACE}",
            f"-pqislockcutoff={CUTOFF}",
            f"-pqtesttripwirekey={self.tripwire_key.get_pubkey().get_bytes().hex()}",
        ])

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine_empty(self, count=1):
        """Blocks of a miner that takes nothing from the mempool."""
        node = self.nodes[0]
        for _ in range(count):
            self.bump_mocktime(1)
            self.generateblock(node, node.getnewaddress(), [], sync_fun=self.sync_blocks)

    def pay(self, coins, address, amount):
        """A payment from exactly these coins of the first node's wallet, with change to the kind of address the wallet uses now."""
        node = self.nodes[0]
        sent = node.send(outputs={address: amount}, options={"inputs": coins, "add_inputs": False, "add_to_wallet": False})
        assert sent["complete"]
        return node.sendrawtransaction(sent["hex"])

    def credit_pool(self):
        node = self.nodes[0]
        return node.getblock(node.getbestblockhash())["cbTx"]["creditPoolBalance"]

    def view(self, wallet, txid):
        tx = wallet.gettransaction(txid)
        return {key: tx[key] for key in ("confirmations", "instantlock", "trusted")}

    def run_test(self):
        node, receiver = self.nodes[0], self.nodes[1]
        self.set_sporks()
        for _ in range(2):
            self.dynamically_add_masternode(evo=True)
        while not node.getpqinfo()["active"]:
            self.generate(node, 1)

        self.log.info("Coins of both kinds, credits on Platform, a quorum that signs for it")
        withdrawal_key, withdrawal_pubkey = generate_keypair(wif=True)
        node.importprivkey(withdrawal_key)
        pq_address = node.pqgetnewaddress()
        tripwire_script = key_to_p2pkh_script(self.tripwire_key.get_pubkey().get_bytes())
        funding = CTransaction()
        funding.nVersion = 2
        funding.vout = [CTxOut(5 * COIN, tripwire_script)]
        funded = node.signrawtransactionwithwallet(node.fundrawtransaction(funding.serialize().hex())["hex"])["hex"]
        bounty_txid = node.sendrawtransaction(funded)
        bounty_vout = next(o["n"] for o in node.decoderawtransaction(funded)["vout"] if o["scriptPubKey"]["hex"] == tripwire_script.hex())
        legacy_address = node.getnewaddress()
        pq_txids = [node.sendtoaddress(pq_address, 3) for _ in range(3)]
        legacy_txids = [node.sendtoaddress(legacy_address, 3) for _ in range(5)]
        lock_coin = node.listunspent(query_options={"minimumAmount": 20})[0]
        self.send_tx(self.create_assetlock(lock_coin, 15 * COIN, withdrawal_pubkey))
        owner_fees = node.getnewaddress()
        node.sendtoaddress(owner_fees, 1)
        self.generate(node, 3)
        self.mine_quorum_2_nodes()

        def coins_of(txids, address):
            return [{"txid": u["txid"], "vout": u["vout"]} for u in node.listunspent(1, 9999999, [address]) if u["txid"] in txids]
        pq_coins = coins_of(pq_txids, pq_address)
        legacy_coins = coins_of(legacy_txids, legacy_address)
        assert_equal((len(pq_coins), len(legacy_coins)), (3, 5))
        pool = self.credit_pool()
        assert pool >= 15

        node.sporkupdate("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.wait_for_sporks_same()

        self.log.info("No height was set from which masternodes may be paid at post-quantum addresses")
        mover = self.mninfo[0]
        pq_payout = node.pqgetnewaddress()
        assert_equal(node.getpqinfo()["masternode_payouts"], False)
        assert_raises_rpc_error(-1, "bad-protx-payee", node.protx, "update_registrar", mover.proTxHash, "", "", pq_payout, owner_fees)

        self.log.info("The tripwire is spent: the retirement has its height")
        claim = CTransaction()
        claim.nVersion = 2
        claim.vin = [CTxIn(COutPoint(int(bounty_txid, 16), bounty_vout))]
        claim.vout = [CTxOut(5 * COIN - 10000, tripwire_script)]
        sighash, err = LegacySignatureHash(tripwire_script, claim, 0, SIGHASH_ALL)
        assert err is None
        claim.vin[0].scriptSig = CScript([self.tripwire_key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL]), self.tripwire_key.get_pubkey().get_bytes()])
        # A miner takes a transaction that is not locked only after it has waited a while
        self.wait_for_instantlock(node.sendrawtransaction(claim.serialize().hex()))
        self.generate(node, 1)
        retirement = node.getpqinfo()["retirement_height"]
        assert_equal(retirement, node.getblockcount() + GRACE)
        assert_equal(node.getpqinfo()["instantsend_cutoff_height"], retirement - CUTOFF)
        cutoff_tip = retirement - CUTOFF - 1

        self.log.info("From that block they may: the grace period is when an owner moves the payouts to a script that will not be frozen")
        assert_equal(node.getpqinfo()["masternode_payouts"], True)
        node.protx("update_registrar", mover.proTxHash, "", "", pq_payout, owner_fees)
        # A miner takes a transaction that gets no lock after ten minutes
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        assert_equal(node.protx("info", mover.proTxHash)["state"]["pqPayoutAddress"], pq_payout)

        self.log.info("Well before it, a payment that rests on ECDSA alone is locked and counts as final")
        receiver_address = receiver.getnewaddress()
        had = receiver.getbalances()["mine"]["trusted"]
        early = self.pay([legacy_coins.pop()], receiver_address, 1)
        mixed = self.pay([legacy_coins.pop(), pq_coins[0]], receiver_address, 4)
        self.wait_for_instantlock(early, mixed)
        assert_equal(self.view(receiver, early), {"confirmations": 0, "instantlock": True, "trusted": True})
        assert_equal(self.view(receiver, mixed), {"confirmations": 0, "instantlock": True, "trusted": True})
        withdrawal = self.create_assetunlock(501, COIN, withdrawal_pubkey)
        withdrawal_txid = self.send_tx(withdrawal)
        assert_equal(node.getassetunlockstatuses(["501"])[0]["status"], "mempooled")

        self.log.info("No block takes them. From a few blocks before the retirement the wallet no longer counts them as final")
        assert node.getblockcount() < cutoff_tip - 1
        self.mine_empty(cutoff_tip - 1 - node.getblockcount())
        assert_equal(self.view(receiver, early)["trusted"], True)
        self.mine_empty()
        assert_equal(node.getblockcount(), cutoff_tip)
        for txid in (early, mixed):
            # The lock still keeps a conflicting spend out; it no longer says the payment will be mined
            assert_equal(self.view(receiver, txid), {"confirmations": 0, "instantlock": True, "trusted": False})
        assert_equal(receiver.getbalances()["mine"]["trusted"], had)

        self.log.info("Masternodes lock no further payment of that kind, and go on locking post-quantum ones")
        signer = self.mninfo[0].get_node(self)
        with signer.assert_debug_log(expected_msgs=[NOT_LOCKED]):
            late = self.pay([legacy_coins.pop()], receiver_address, 1)
            late_pq = self.pay([pq_coins[1]], receiver_address, 1)
            self.wait_for_instantlock(late_pq)
        # Nor a payment from a post-quantum output that only exists if a payment of that kind
        # is mined: the change of the first one, which was locked in time
        early_change = next(o["n"] for o in node.gettransaction(early, True, True)["decoded"]["vout"]
                            if o["scriptPubKey"]["address"] != receiver_address)
        with signer.assert_debug_log(expected_msgs=[NOT_LOCKED]):
            child = self.pay([{"txid": early, "vout": early_change}], receiver_address, 1)
            later_pq = self.pay([pq_coins[2]], receiver_address, 1)
            self.wait_for_instantlock(later_pq)
        self.bump_mocktime(30)
        time.sleep(3)
        for n in self.nodes:
            for txid in (late, child):
                assert_equal(n.getrawtransaction(txid, True)["instantlock"], False)
        for txid in (late, child):
            assert_equal(self.view(receiver, txid), {"confirmations": 0, "instantlock": False, "trusted": False})
        for txid in (late_pq, later_pq):
            assert_equal(self.view(receiver, txid), {"confirmations": 0, "instantlock": True, "trusted": True})
        # Until the retirement they are as valid as ever, and a miner that takes them settles the matter
        assert_equal(node.testmempoolaccept([node.gettransaction(late)["hex"]])[0]["reject-reason"], "txn-already-in-mempool")

        self.log.info("At the retirement what no block took leaves the mempools, and the locks go with it")
        self.mine_empty(retirement - 1 - node.getblockcount())
        assert_equal(node.getpqinfo()["ecdsa_retired"], True)
        gone = (early, mixed, late, child, withdrawal_txid)
        for n in self.nodes:
            self.wait_until(lambda: not any(txid in n.getrawmempool() for txid in gone))
            assert late_pq in n.getrawmempool() and later_pq in n.getrawmempool()
            for txid in gone:
                assert_raises_rpc_error(-5, "No such mempool or blockchain transaction", n.getrawtransaction, txid)
        for n in (node, receiver):
            n.syncwithvalidationinterfacequeue()
        for txid in (early, mixed, late, child):
            assert_equal(self.view(receiver, txid), {"confirmations": 0, "instantlock": False, "trusted": False})
            assert_equal(node.gettransaction(txid)["details"][0]["abandoned"], True)
        balances = receiver.getbalances()["mine"]
        assert_equal(balances["trusted"], had + Decimal(2))
        assert_equal(balances["untrusted_pending"], 0)
        for txid in (early, late):
            assert_equal(node.testmempoolaccept([node.gettransaction(txid)["hex"]])[0]["reject-reason"], RETIRED)

        self.log.info("The post-quantum coin of a payment that also spent an ECDSA coin can be spent again")
        again = self.pay([pq_coins[0]], receiver_address, 2)
        self.sync_mempools()
        for n in self.nodes:
            assert again in n.getrawmempool()
        # Masternodes signed that input for the payment that is gone, and sign an input for one
        # transaction only: this one gets no lock and confirms the ordinary way
        assert_equal(self.view(receiver, again), {"confirmations": 0, "instantlock": False, "trusted": False})

        self.log.info("The withdrawal was not paid and cannot be: the credits stay where they are")
        assert_equal(node.getassetunlockstatuses(["501"])[0]["status"], "unknown")
        assert_equal(node.testmempoolaccept([withdrawal.serialize().hex()])[0]["reject-reason"], QUORUM_RETIRED)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 2)
        # The pool grows with every block and was not paid out of
        assert self.credit_pool() > pool
        assert_equal(node.getassetunlockstatuses(["501"])[0]["status"], "unknown")
        for txid in (again, late_pq, later_pq):
            assert_equal(receiver.gettransaction(txid)["confirmations"], 2)
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), node.getbestblockhash())
            assert_equal(n.getpqinfo(), node.getpqinfo())


if __name__ == '__main__':
    PQInstantSendTest().main()
