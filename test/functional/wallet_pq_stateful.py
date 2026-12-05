#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Stateful SHRINCS signing in the wallet.

A SHRINCS key signs small signatures with states that must never be used
twice. A wallet does that only when its user asked for it, in the session
that created the wallet. Every way of ending up with a second wallet file
that holds the same keys and states leaves at most one of them signing
statefully. Where nothing in the wallet can prevent a second signer, a copy
of the whole data directory, both notice as soon as they see each other's
signature, in a block, in the mempool or in a transaction their node
refuses as a double spend, and move the coins of the key that signed twice.
A state is taken for a signature that is sent, and for nothing else.

What a node refuses as a double spend it checks itself, the same way whatever
wallets it has: it runs the scripts of the inputs that may carry such a
signature, holds a failing one against the peer, and tells its wallets only
of signatures that verified. A wallet compares.

A key that a wallet makes after it was allowed to sign statefully may have
been made and used before by a copy of the wallet, in a block this wallet
went through without knowing the script. Such a key signs stateless until
the wallet has looked through the chain for it.
"""

import json
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
from decimal import Decimal

from test_framework.messages import CBlockHeader, CInv, COIN, MSG_TX, from_hex, msg_headers, msg_inv, msg_tx, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error, get_rpc_proxy

WINDOW = 10
# A wallet signs with a state only once a peer that its node connected to has shown the block at
# the node's tip. The nodes of this test are told not to wait, but for the part that is about it.
PEERLESS = "-pqstatefulwithoutpeer"
PQ_ARGS = [f"-pqvbparams=pq:0:9999999999:0:{WINDOW}:8", PEERLESS]
PROMISE = "this is the only copy and it will never be restored from a copy"

SHRINCS_FIRST_SIG = 548
SHRINCS_LAST_STATEFUL_SIG = 4619
SHRINCS_STATELESS_SIG = 5777


def shrincs_signature(node, tx_hex, vin=0):
    """The SHRINCS signature of one input, without its hash type byte."""
    elements = [bytes.fromhex(item) for item in node.decoderawtransaction(tx_hex)["vin"][vin]["txinwitness"]]
    return max(elements[:-2], key=len)[:-1]


def pq_records(wallet_file):
    """Every record a wallet file keeps for its post-quantum keys, states and permit."""
    database = sqlite3.connect(f"file:{wallet_file}?mode=ro", uri=True)
    try:
        return {bytes(key): bytes(value) for key, value in database.execute("SELECT key, value FROM main") if bytes(key)[1:3] == b"pq"}
    finally:
        database.close()


def state_of(signature):
    """The state a stateful signature of a wallet key was made with, or None for a stateless one."""
    if len(signature) > SHRINCS_LAST_STATEFUL_SIG:
        return None
    # A wallet key is a spine of 255 nodes with one leaf hanging off each and two at its end.
    # The signature starts with the height of its leaf, 16 bytes of randomness, and the index
    # of the leaf at that height, which is 1 for every leaf but the very last.
    height = signature[0]
    index_size = (min(255 - height, 64) + 7) // 8
    index = int.from_bytes(signature[17:17 + index_size], "big")
    return 254 - height if index == 1 else 255


class Asked(P2PInterface):
    """A peer that notes what it is asked for, and sends none of it."""
    def __init__(self):
        super().__init__()
        self.asked = []

    def on_getdata(self, message):
        self.asked.extend(inv.hash for inv in message.inv)


class Recorder(P2PInterface):
    """A peer that notes what the node sends it."""
    def __init__(self):
        super().__init__()
        self.seen = []

    def on_message(self, message):
        self.seen.append((message.msgtype.decode(), repr(message)))
        super().on_message(message)


# What the node says of a refused transaction whose scripts it ran (CheckRefusedPQSpend)
SCRIPTS_RUN = re.compile(r"CheckRefusedPQSpend: [0-9a-f]{64}: (\d+) scripts run with (\d+) signature checks that had not passed before, (\d+) signatures made with a state verified")
SIGNATURES_TOLD = re.compile(r"PQStatefulSignaturesVerified: (\d+) of \d+ signatures are told")
NOT_AT_HAND = "which is not at hand: its scripts are not run"
LEFT_UNLOOKED_AT = "the rest left unlooked at"


class PQStatefulWalletTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 3
        # The third node prunes, to have a wallet it cannot load
        # and the second has an index of block filters, with which a wallet scans by itself
        self.extra_args = [PQ_ARGS, PQ_ARGS + ["-blockfilterindex=1"], PQ_ARGS + ["-prune=1", "-fastprune", "-txindex=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_wallet_tool()

    def stateful_wallet(self, node, name):
        node.createwallet(name)
        wallet = node.get_wallet_rpc(name)
        assert_equal(wallet.pqsetstateful(True, PROMISE), True)
        return wallet

    def fund(self, address, count, amount=2, sync=True):
        """Coins at the address, from the first node's default wallet. Returns their outpoints."""
        funder = self.nodes[0].get_wallet_rpc(self.default_wallet_name)
        outpoints = []
        for _ in range(count):
            txid = funder.sendtoaddress(address, amount)
            tx = funder.gettransaction(txid, True, True)["decoded"]
            outpoints.append({"txid": txid, "vout": next(o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == address)})
        self.generate(self.nodes[0], 1, sync_fun=self.sync_all if sync else self.no_op)
        return outpoints

    def spend(self, wallet, outpoint, amount=2, fee=Decimal("0.01")):
        raw = wallet.createrawtransaction([outpoint], {self.dest: Decimal(amount) - fee})
        signed = wallet.signrawtransactionwithwallet(raw)
        assert signed["complete"], signed
        return signed["hex"]

    def burn_states(self, wallet, outpoint, count, amount=2):
        """Use up states of the address of the coin: each signature of a different transaction takes one."""
        for i in range(count):
            self.spend(wallet, outpoint, amount, Decimal("0.01") + Decimal(i + 1) / COIN)

    def states_taken(self, wallet):
        return sum(a.get("shrincs_state", 0) for a in wallet.pqgetwalletinfo(True)["addresses"])

    def pq_inputs(self, node, tx_hex):
        """How many inputs of the transaction carry a post-quantum signature."""
        return sum(1 for vin in node.decoderawtransaction(tx_hex)["vin"] if sum(len(item) for item in vin.get("txinwitness", [])) > 1000)

    def copy_to_other_datadir(self, name):
        """What a copy of the whole data directory does: the wallet file and the permit outside it."""
        node, other = self.nodes[:2]
        shutil.copytree(self.wallet_dir(node, name), self.wallet_dir(other, name))
        (other.chain_path / "pqpermits").mkdir(exist_ok=True)
        for permit in (node.chain_path / "pqpermits").iterdir():
            shutil.copy(permit, other.chain_path / "pqpermits" / permit.name)

    def one_state_for_each_signature_sent(self, node):
        self.log.info("A payment takes one state for each input it sends, and nothing else takes any")
        budget = self.stateful_wallet(node, "budget")
        address = budget.pqgetnewaddress()
        self.fund(address, 12, 2)
        dest2 = node.get_wallet_rpc(self.default_wallet_name).getnewaddress()

        def check(label, action, *, expect_none=False):
            before = self.states_taken(budget)
            tx_hex = action()
            used = self.states_taken(budget) - before
            signed = 0 if expect_none else self.pq_inputs(node, tx_hex)
            self.log.info(f"  {label}: {used} states for {signed} signed inputs")
            assert_equal(used, signed)
            return tx_hex

        def sent(txid):
            return budget.gettransaction(txid)["hex"]

        def refused(*args):
            assert_raises_rpc_error(-6, "Insufficient funds", budget.sendtoaddress, *args)

        first = check("sendtoaddress, one coin", lambda: sent(budget.sendtoaddress(self.dest, 1)))
        assert_equal(self.pq_inputs(node, first), 1)
        check("sendtoaddress, two coins", lambda: sent(budget.sendtoaddress(self.dest, 3)))
        check("sendmany", lambda: sent(budget.sendmany("", {self.dest: 1, dest2: Decimal("0.5")})))
        check("send", lambda: sent(budget.send(outputs={self.dest: 1})["txid"]))
        check("send that is not broadcast", lambda: budget.send(outputs={self.dest: 1}, options={"add_to_wallet": False})["hex"])
        check("a payment that fails", lambda: refused(self.dest, 1000), expect_none=True)
        funded = check("fundrawtransaction", lambda: budget.fundrawtransaction(budget.createrawtransaction([], {self.dest: 1}))["hex"], expect_none=True)
        signed = check("signrawtransactionwithwallet", lambda: budget.signrawtransactionwithwallet(funded)["hex"])
        again = check("the same transaction signed again", lambda: budget.signrawtransactionwithwallet(funded)["hex"], expect_none=True)
        assert_equal(again, signed)
        # A copy of the signed transaction without its witnesses, which is what an RPC gives of a
        # transaction unless it is asked for more, is not signed afresh: that would be another
        # transaction with another txid, and another state of the key
        without_witnesses = tx_from_hex(signed).serialize_without_witness().hex()
        assert without_witnesses != signed

        def refused_to_sign_again(sign):
            result = sign(without_witnesses)
            assert_equal(result["complete"], False)
            assert_equal(result["hex"], without_witnesses)
            assert_equal(len(result["errors"]), self.pq_inputs(node, signed))
            for error in result["errors"]:
                assert "already signed and its witness was stripped" in error["error"], error
            return result["hex"]

        check("a copy without its witnesses", lambda: refused_to_sign_again(budget.signrawtransactionwithwallet), expect_none=True)
        check("the same with a key", lambda: refused_to_sign_again(lambda tx: node.signrawtransactionwithkey(tx, [])), expect_none=True)
        again = check("the whole transaction signed again", lambda: budget.signrawtransactionwithwallet(signed)["hex"], expect_none=True)
        assert_equal(again, signed)
        # Whatever else puts the inputs of a transaction together keeps a witness that is whole,
        # makes no second signature and takes no state

        def kept(label, action, expected=signed):
            assert_equal(check(label, action, expect_none=True), expected)

        kept("combinerawtransaction of the signed transaction alone", lambda: node.combinerawtransaction([signed]))
        kept("with a copy without witnesses after it", lambda: node.combinerawtransaction([signed, without_witnesses]))
        kept("with that copy before it", lambda: node.combinerawtransaction([without_witnesses, signed]))
        kept("with the unsigned transaction before it", lambda: node.combinerawtransaction([funded, signed]))
        # Where no copy is whole, the one without its witnesses stays known as signed
        kept("combinerawtransaction without a whole copy", lambda: node.combinerawtransaction([funded, without_witnesses]), without_witnesses)
        kept("combinerawtransaction of the unsigned transaction", lambda: node.combinerawtransaction([funded]), funded)
        check("what was combined is not signed again", lambda: refused_to_sign_again(lambda tx: budget.signrawtransactionwithwallet(node.combinerawtransaction([tx]))), expect_none=True)
        # A copy of another transaction that spends the same coins has nothing to give
        same_coins = [{"txid": vin["txid"], "vout": vin["vout"]} for vin in node.decoderawtransaction(funded)["vin"]]
        another = check("another transaction of the same coins", lambda: budget.signrawtransactionwithwallet(node.createrawtransaction(same_coins, {self.dest: Decimal("0.5")}))["hex"])
        for copy in (another, tx_from_hex(another).serialize_without_witness().hex()):
            kept("combinerawtransaction with a copy of another transaction", lambda: node.combinerawtransaction([funded, copy]), funded)

        prevtxs = []
        for vin in node.decoderawtransaction(signed)["vin"]:
            spent = node.gettxout(vin["txid"], vin["vout"])
            prevtxs.append({"txid": vin["txid"], "vout": vin["vout"], "scriptPubKey": spent["scriptPubKey"]["hex"], "amount": spent["value"]})
        without_amounts = [{name: value for name, value in prevtx.items() if name != "amount"} for prevtx in prevtxs]
        for label, sign in (("signrawtransactionwithkey", lambda outputs: node.signrawtransactionwithkey(signed, [], outputs)),
                            ("signrawtransactionwithwallet", lambda outputs: budget.signrawtransactionwithwallet(signed, outputs))):
            def whole(outputs):
                result = sign(outputs)
                assert_equal(result["complete"], True)
                return result["hex"]

            kept(f"{label} told the spent outputs", lambda: whole(prevtxs))
            # The signature covers the amounts: one that is not given is the chain's
            kept(f"{label} told them without their amounts", lambda: whole(without_amounts))
            wrong = [dict(prevtx, amount=prevtx["amount"] + 1) for prevtx in prevtxs]
            check(f"{label} told another amount than the chain's", lambda: assert_raises_rpc_error(-22, "Previous output amount mismatch", sign, wrong), expect_none=True)
        assert_raises_rpc_error(-8, "Missing amount for a post-quantum output", node.signrawtransactionwithkey, funded, [], [dict(without_amounts[0], txid="55" * 32)])
        # dash-tx signs with the keys that it is given and has no chain: it is told of the
        # deployment as a node is. An input that it has no key for stays as it came
        dash_tx = self.config["environment"]["BUILDDIR"] + "/src/dash-tx" + self.config["environment"]["EXEEXT"]
        if os.path.isfile(dash_tx):
            def by_dash_tx(outputs, tx=signed):
                args = [dash_tx, f"-chain={self.chain}", PQ_ARGS[0], tx, "set=privatekeys:[]", "set=prevtxs:" + json.dumps(outputs, default=str), "sign=ALL"]
                return subprocess.run(args, check=True, capture_output=True, text=True).stdout.strip()

            kept("dash-tx told the spent outputs", lambda: by_dash_tx(prevtxs))
            kept("dash-tx told them without their amounts", lambda: by_dash_tx(without_amounts))
            kept("dash-tx given a copy without witnesses", lambda: by_dash_tx(prevtxs, without_witnesses), without_witnesses)

        refunded = check("fundrawtransaction of the signed transaction", lambda: budget.fundrawtransaction(signed, {"add_inputs": False, "fee_rate": 0})["hex"], expect_none=True)
        inputs_before = {(vin["txid"], vin["vout"]): (vin["scriptSig"]["hex"], vin["txinwitness"]) for vin in node.decoderawtransaction(signed)["vin"]}
        inputs_after = {(vin["txid"], vin["vout"]): (vin["scriptSig"]["hex"], vin.get("txinwitness")) for vin in node.decoderawtransaction(refunded)["vin"]}
        assert_equal(inputs_after, inputs_before)
        # A transaction that also spends an output that is gone. The signature of the
        # post-quantum input covers that output too, so nothing tells whether it is whole: it stays
        funder = node.get_wallet_rpc(self.default_wallet_name)
        ours = budget.listunspent(1, 9999999, [address])[0]
        theirs = funder.listunspent(1)[0]
        both = [{"txid": coin["txid"], "vout": coin["vout"]} for coin in (ours, theirs)]
        shared = node.createrawtransaction(both, {self.dest: ours["amount"] + theirs["amount"] - Decimal("0.01")})
        shared = check("a transaction with an input of another wallet", lambda: budget.signrawtransactionwithwallet(shared)["hex"])
        shared = funder.signrawtransactionwithwallet(shared)
        assert_equal(shared["complete"], True)
        elsewhere = funder.signrawtransactionwithwallet(node.createrawtransaction(both[1:], {self.dest: theirs["amount"] - Decimal("0.01")}))
        node.sendrawtransaction(elsewhere["hex"])
        self.generate(node, 1)

        def with_an_input_gone():
            result = budget.signrawtransactionwithwallet(shared["hex"])
            assert_equal(result["complete"], False)
            assert any("Input not found or already spent" in error["error"] for error in result["errors"]), result["errors"]
            return result["hex"]

        kept("the same once the other input's output is spent", with_an_input_gone, shared["hex"])
        # A transaction of a type that is never written with witnesses would lose the signature
        # it was given: none is made. (Below DIP0003 the type field of a version 2 transaction
        # says nothing else; 9 is the type of an asset unlock.)
        assert_equal(funded[:8], "02000000")
        typed = "02000900" + funded[8:]

        def not_signed(tx):
            result = budget.signrawtransactionwithwallet(tx)
            assert_equal(result["complete"], False)
            assert_equal(result["hex"], tx)
            for error in result["errors"]:
                assert "has no witnesses" in error["error"], error
            return tx

        check("a transaction of a type without witnesses", lambda: not_signed(typed), expect_none=True)
        psbt = check("walletcreatefundedpsbt", lambda: budget.walletcreatefundedpsbt([], {self.dest: 1})["psbt"], expect_none=True)
        check("walletprocesspsbt that does not sign", lambda: budget.walletprocesspsbt(psbt, False)["psbt"], expect_none=True)
        processed = check("walletprocesspsbt", lambda: node.finalizepsbt(budget.walletprocesspsbt(psbt)["psbt"])["hex"])
        again = check("the same PSBT processed again", lambda: node.finalizepsbt(budget.walletprocesspsbt(psbt)["psbt"])["hex"], expect_none=True)
        assert_equal(again, processed)
        signed_psbt = budget.walletprocesspsbt(psbt)["psbt"]
        for copies in ([psbt, signed_psbt], [signed_psbt, psbt], [signed_psbt, signed_psbt]):
            kept("combinepsbt and finalizepsbt", lambda: node.finalizepsbt(node.combinepsbt(copies))["hex"], processed)
        kept("finalizepsbt of what is final", lambda: node.finalizepsbt(node.finalizepsbt(signed_psbt, False)["psbt"])["hex"], processed)
        # A PSBT is made of a signed transaction only by whoever says that its signatures may go
        assert_raises_rpc_error(-22, "Inputs must not have scriptSigs and scriptWitnesses", node.converttopsbt, signed)
        # What was signed is on record in the wallet file: it is the same signature after a restart
        node.unloadwallet("budget")
        node.loadwallet("budget")
        again = check("the same transaction signed after the wallet was loaded again", lambda: budget.signrawtransactionwithwallet(funded)["hex"], expect_none=True)
        assert_equal(again, signed)
        swept = check("sendall", lambda: sent(budget.sendall([self.dest])["txid"]))
        assert_greater_than(self.pq_inputs(node, swept), 2)
        self.generate(node, 1)
        # CoinJoin signs a collateral for every session and hardly ever sends it, and mixes
        # pay-to-pubkey-hash coins alone: a coin of a post-quantum address is not offered to it
        funder = node.get_wallet_rpc(self.default_wallet_name)
        legacy = budget.getnewaddress()
        for amount in (Decimal("0.0002"), Decimal("0.00100001")):
            funder.sendtoaddress(address, amount)
            funder.sendtoaddress(legacy, amount)
        self.generate(node, 1)
        assert_equal(len(budget.listunspent(1, 9999999, [address])), 2)
        for coin_type in (2, 5):
            assert_equal([u["address"] for u in budget.listunspent(1, 9999999, [], True, {"coinType": coin_type})], [legacy])
        budget.unloadwallet()

    def stateless_while_behind_the_chain(self, node, other):
        self.log.info("A wallet that is behind the chain signs stateless until it has caught up")
        late = self.stateful_wallet(node, "late")
        address = late.pqgetnewaddress()
        coins = self.fund(address, 2)
        self.disconnect_nodes(0, 1)
        blocks = self.generate(other, 3, sync_fun=self.no_op)
        # The node knows of blocks it does not have yet, as one put back from a snapshot does
        for block in blocks:
            node.submitheader(other.getblockheader(block, False))
        info = late.pqgetwalletinfo(True)
        assert_equal(info["stateful_allowed"], True)
        assert any("until this wallet has caught up with the chain" in warning for warning in info["warnings"]), info["warnings"]
        before = self.states_taken(late)
        assert_equal(state_of(shrincs_signature(node, self.spend(late, coins[0]))), None)
        # It pays for the size it signs with
        sized = late.send(outputs={self.dest: 1}, options={"inputs": [coins[0]], "add_inputs": False, "fee_rate": 1, "add_to_wallet": False})
        assert_equal(state_of(shrincs_signature(node, sized["hex"])), None)
        assert_greater_than(self.fee_of(node, sized["hex"], 2) + 1, node.decoderawtransaction(sized["hex"])["vsize"])
        assert_equal(self.states_taken(late), before)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.wait_until(lambda: late.pqgetwalletinfo()["warnings"] == [])
        assert_equal(state_of(shrincs_signature(node, self.spend(late, coins[1]))), 0)
        late.unloadwallet()

    def fee_of(self, node, tx_hex, input_total):
        decoded = node.decoderawtransaction(tx_hex)
        return int((Decimal(input_total) - sum(Decimal(str(o["value"])) for o in decoded["vout"])) * COIN)

    def reused(self, wallet):
        return sorted(a["address"] for a in wallet.pqgetwalletinfo(True)["addresses"] if a.get("shrincs_reused"))

    def twins(self, name, addresses, coins=1):
        """A stateful wallet with coins at some addresses, and a copy of its whole data directory on the second node."""
        node, other = self.nodes[:2]
        wallet = self.stateful_wallet(node, name)
        made = [wallet.pqgetnewaddress() for _ in range(addresses)]
        funded = [self.fund(address, coins) for address in made]
        self.sync_blocks()
        node.unloadwallet(name)
        self.copy_to_other_datadir(name)
        node.loadwallet(name)
        other.loadwallet(name)
        copy = other.get_wallet_rpc(name)
        assert_equal(wallet.pqgetwalletinfo()["stateful_allowed"], True)
        assert_equal(copy.pqgetwalletinfo()["stateful_allowed"], True)
        return wallet, copy, made, funded

    def twins_that_spend_the_same_coin(self, node, other):
        self.log.info("Two copies spend the same coin: each node refuses the other's transaction, and hands it to its wallet")
        # Each way the other copy's transaction can be refused, with a pair of its own: what
        # one piece of evidence does to a wallet leaves nothing for the next to show
        for way in ("fee", "block", "mempool"):
            pair, other_pair, (address, quiet_address), ((coin,), _) = self.twins(f"pair_{way}", 2)
            self.disconnect_nodes(0, 1)
            here = self.spend(pair, coin)
            there = self.spend(other_pair, coin, fee=Decimal("0.00000001") if way == "fee" else Decimal("0.02"))
            assert_equal(state_of(shrincs_signature(node, here)), 0)
            assert_equal(state_of(shrincs_signature(node, there)), 0)
            assert here != there

            if way == "mempool":
                # Anyone can have a transaction refused as a double spend of a coin of this
                # wallet. One that carries no signature is a conflict and nothing else. In one
                # that carries the wallet's own signature of another transaction the node
                # finds a script that fails, and no wallet is told of it.
                node.sendrawtransaction(here)
                unsigned = node.createrawtransaction([coin], {self.dest: Decimal("1.9")})
                replayed = tx_from_hex(unsigned)
                replayed.vin[0].set_witness(tx_from_hex(here).vin[0].scriptWitness.stack)
                assert_raises_rpc_error(-26, "txn-mempool-conflict", node.sendrawtransaction, unsigned)
                assert_raises_rpc_error(-26, "mandatory-script-verify-flag-failed (Invalid signature in a post-quantum leaf script)", node.sendrawtransaction, replayed.serialize().hex())
                pair.syncwithvalidationinterfacequeue()
                assert_equal(pair.pqgetwalletinfo()["stateful_allowed"], True)
                assert_equal(self.reused(pair), [])
                # The other copy's comes while this one's is in the mempool: a conflict
                assert_raises_rpc_error(-26, "txn-mempool-conflict", node.sendrawtransaction, there)
            elif way == "block":
                # It comes after this one's is in a block: its coin is spent
                node.sendrawtransaction(here)
                self.generate(node, 1, sync_fun=self.no_op)
                assert_raises_rpc_error(-25, "bad-txns-inputs-missingorspent", node.sendrawtransaction, there)
            else:
                # It is refused for a reason of its own, before this copy has sent what it
                # signed with the same state
                assert_raises_rpc_error(-26, "min relay fee not met", node.sendrawtransaction, there)
            self.wait_until(lambda: self.reused(pair) == [address])
            info = pair.pqgetwalletinfo()
            assert_equal(info["stateful_allowed"], False)
            assert "another wallet signs with this seed" in info["stateful_ended"]

            if way == "mempool":
                # The other copy is shown this one's transaction the same way, before any block holds it
                other.sendrawtransaction(there)
                assert_raises_rpc_error(-26, "txn-mempool-conflict", other.sendrawtransaction, here)
                self.wait_until(lambda: self.reused(other_pair) == [address])
                # What is left at the address, and what still arrives, is moved. An address
                # whose key signed nothing keeps its coins.
                self.generate(node, 1, sync_fun=self.no_op)
                late = self.fund(address, 1, sync=False)[0]
                self.wait_until(lambda: pair.gettransaction(late["txid"])["confirmations"] > 0)
                self.wait_until(lambda: pair.listunspent(0, 9999999, [address]) == [])
                self.generate(node, 2, sync_fun=self.no_op)
                assert_equal(len(pair.listunspent(1, 9999999, [quiet_address])), 1)
            other_pair.unloadwallet()
            pair.unloadwallet()
            self.connect_nodes(0, 1)
            self.generate(node, 1, sync_fun=self.sync_blocks)
            self.wait_until(lambda: all(n.getrawmempool() == [] for n in self.nodes))

    def a_second_signer_seen_at_a_state_of_its_own(self, node, other):
        self.log.info("A copy whose signature of a state this wallet used is never seen shows itself with a later state, or at another address")
        for where in ("same address", "another address"):
            holder, copy, (signed_address, other_address), (signed_coins, other_coins) = self.twins("later_" + where.split()[0], 2, coins=2)
            self.disconnect_nodes(0, 1)
            # Both sign for the first coin of the address with state 0. The wallet's payment
            # confirms. The copy's loses, and this node is never sent it: whoever was has two
            # signatures of one state.
            here = self.spend(holder, signed_coins[0])
            lost = self.spend(copy, signed_coins[0], fee=Decimal("0.02"))
            assert_equal((state_of(shrincs_signature(node, here)), state_of(shrincs_signature(node, lost))), (0, 0))
            assert shrincs_signature(node, here) != shrincs_signature(node, lost)
            node.sendrawtransaction(here)
            self.generate(node, 1, sync_fun=self.no_op)
            # Then the copy pays again, and that payment arrives like any other
            if where == "same address":
                payment = self.spend(copy, signed_coins[1])
                assert_equal(state_of(shrincs_signature(node, payment)), 1)
            else:
                payment = self.spend(copy, other_coins[0])
                assert_equal(state_of(shrincs_signature(node, payment)), 0)
            # The copy is closed first: shown the wallet's block, it would move the coin it is about to pay with
            copy.unloadwallet()
            self.connect_nodes(0, 1)
            self.sync_blocks()
            other.sendrawtransaction(payment)
            self.sync_mempools()
            self.generate(node, 1, sync_fun=self.sync_blocks)

            # The wallet has seen no state used twice. It signed with the key of the first
            # address, and now knows of a copy that takes states as it does.
            self.wait_until(lambda: holder.pqgetwalletinfo()["stateful_allowed"] is False)
            info = holder.pqgetwalletinfo()
            assert "which this wallet did not use" in info["stateful_ended"]
            self.wait_until(lambda: self.reused(holder) == [signed_address])
            assert any(signed_address in warning for warning in holder.pqgetwalletinfo()["warnings"])
            # What is at that address is moved, and so is what arrives there later
            self.wait_until(lambda: holder.listunspent(0, 9999999, [signed_address]) == [])
            self.generate(node, 1, sync_fun=self.sync_blocks)
            late = self.fund(signed_address, 2)
            for coin in late:
                self.wait_until(lambda: holder.gettransaction(coin["txid"])["confirmations"] > 0)
            self.wait_until(lambda: holder.listunspent(0, 9999999, [signed_address]) == [])
            # The address the wallet never signed for keeps its coins: only the copy uses its states
            self.generate(node, 1, sync_fun=self.sync_blocks)
            assert_equal(len(holder.listunspent(1, 9999999, [other_address])), 2 if where == "same address" else 1)
            assert other_address not in self.reused(holder)
            holder.unloadwallet()
            self.wait_until(lambda: all(n.getrawmempool() == [] for n in self.nodes))

    def forward(self, seconds, nodes=None):
        """Let the clock of the first node, or of these nodes, run on."""
        if self.mocktime:
            self.bump_mocktime(seconds)
        else:
            self.clock = getattr(self, "clock", int(time.time())) + seconds
            for node in nodes or self.nodes[:1]:
                node.setmocktime(self.clock)

    def refused_checked(self, node):
        """Of the refused transactions whose scripts the node ran: how many, the signature checks
        that had not passed before, and the signatures made with a state that verified."""
        node.syncwithvalidationinterfacequeue()
        found = [tuple(int(n) for n in match) for match in SCRIPTS_RUN.findall(node.debug_log_path.read_text())]
        return len(found), sum(f[1] for f in found), sum(f[2] for f in found)

    def signatures_told(self, node):
        """How many of those signatures the node has told its wallets: one is told once between two blocks."""
        node.syncwithvalidationinterfacequeue()
        return sum(int(told) for told in SIGNATURES_TOLD.findall(node.debug_log_path.read_text()))

    def signatures_found(self, node):
        """How many signatures made with a state the node has verified in refused transactions."""
        return self.refused_checked(node)[2]

    def second_signer_seen(self, wallet, address):
        info = wallet.pqgetwalletinfo()
        return info["stateful_allowed"] is False and self.reused(wallet) == [address]

    def nothing_a_peer_sends_keeps_a_second_signer_from_the_wallet(self, node, other):
        self.log.info("Whatever a peer sends, a refused spend of the wallet's own output that carries a valid signature reaches the wallet")

        def shaped(prevout):
            """What is shaped like the spend of a post-quantum output, with a signature of zeroes."""
            tx = tx_from_hex(node.createrawtransaction([prevout], {self.dest: Decimal("1")}))
            tx.vin[0].set_witness([bytes(64), bytes([0x51]), bytes([0xd1])])
            tx.rehash()
            return tx

        def pair_with_a_twin(name):
            wallet, copy, (address,), (coins,) = self.twins(name, 1, coins=2)
            self.disconnect_nodes(0, 1)
            here = self.spend(wallet, coins[0])
            there = self.spend(copy, coins[0], fee=Decimal("0.02"))
            assert_equal((state_of(shrincs_signature(node, here)), state_of(shrincs_signature(node, there))), (0, 0))
            node.sendrawtransaction(here)
            copy.unloadwallet()
            twin = tx_from_hex(there)
            twin.rehash()
            return wallet, address, coins, twin

        wallet, address, coins, twin = pair_with_a_twin("flooded")
        before = self.signatures_found(node)
        attacker = node.add_p2p_connection(Asked())
        honest = node.add_p2p_connection(Asked())
        # The attacker sends what looks like spends of post-quantum outputs that are not there. Its
        # node keeps each as an orphan and asks for the parent, as it does for any transaction.
        orphans = [shaped({"txid": "%064x" % (0xabc000 + i), "vout": 0}) for i in range(14)]
        stored = node.debug_log_path.read_text().count("stored orphan tx")
        for tx in orphans:
            attacker.send_message(msg_tx(tx))
        attacker.sync_with_ping()
        # It announces the twin's transaction and is asked for it. An honest peer announces it
        # too: with the attacker's request under way, the honest peer is not asked.
        attacker.send_and_ping(msg_inv([CInv(MSG_TX, twin.sha256)]))

        def asked(peer, hashes):
            self.forward(3)
            peer.sync_with_ping()
            return all(h in peer.asked for h in hashes)
        self.wait_until(lambda: asked(attacker, [twin.sha256]))
        honest.send_and_ping(msg_inv([CInv(MSG_TX, twin.sha256)]))
        # Then the attacker delivers it, after all the rest. The wallet is shown it at once.
        attacker.send_and_ping(msg_tx(twin))
        self.wait_until(lambda: self.second_signer_seen(wallet, address), timeout=20)
        assert twin.sha256 not in honest.asked
        assert_equal(self.signatures_found(node) - before, 1)
        assert_equal(node.debug_log_path.read_text().count("stored orphan tx") - stored, len(orphans))
        self.wait_until(lambda: asked(attacker, [tx.vin[0].prevout.hash for tx in orphans]))
        assert attacker.is_connected

        funder = node.get_wallet_rpc(self.default_wallet_name)
        node.disconnect_p2ps()
        self.generate(node, 1, sync_fun=self.no_op)
        self.wait_until(lambda: wallet.listunspent(0, 9999999, [address]) == [])
        wallet.unloadwallet()
        self.connect_nodes(0, 1)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        self.wait_until(lambda: all(n.getrawmempool() == [] for n in self.nodes))

        self.log.info("With a long queue of notifications to wallets, the wallet is still shown it")
        addresses = [funder.getnewaddress() for _ in range(150)]
        funding = funder.sendmany("", {a: Decimal("0.1") for a in addresses})
        self.generate(node, 1, sync_fun=self.no_op)
        payments = []
        for output in funder.gettransaction(funding, True, True)["decoded"]["vout"]:
            if output["scriptPubKey"].get("address") in addresses:
                coin = {"txid": funding, "vout": output["n"]}
                raw = funder.createrawtransaction([coin], {self.dest: Decimal("0.0999")})
                payments.append(tx_from_hex(funder.signrawtransactionwithwallet(raw)["hex"]))
                # Its wallet is to pay for nothing else with this coin
                funder.lockunspent(False, [coin])
        assert_equal(len(payments), 150)
        wallet, address, coins, twin = pair_with_a_twin("queued")
        # A wallet that is busy for seconds holds up everything the node has to tell its wallets
        node.createwallet("busy")
        busy = get_rpc_proxy(node.url + "/wallet/busy", 0, timeout=600, coveragedir=node.coverage_dir)
        refill = threading.Thread(target=busy.keypoolrefill, args=(60000,))
        peer = node.add_p2p_connection(P2PInterface())
        refill.start()
        time.sleep(1.5)
        for tx in payments:
            peer.send_message(msg_tx(tx))
        peer.sync_with_ping(timeout=120)
        assert_equal(len(node.getrawmempool()), len(payments) + 1)
        peer.send_and_ping(msg_tx(twin))
        assert refill.is_alive()
        assert_equal(wallet.pqgetwalletinfo()["stateful_allowed"], True)
        refill.join()
        # Nobody sends it a second time
        self.wait_until(lambda: self.second_signer_seen(wallet, address), timeout=60)
        node.disconnect_p2ps()
        node.unloadwallet("busy")
        self.generate(node, 1, sync_fun=self.no_op)
        self.wait_until(lambda: wallet.listunspent(0, 9999999, [address]) == [])
        wallet.unloadwallet()
        self.connect_nodes(0, 1)
        self.generate(node, 1, sync_fun=self.sync_blocks)
        self.wait_until(lambda: all(n.getrawmempool() == [] for n in self.nodes))

    def a_valid_spend_is_looked_at_once(self, node):
        self.log.info("Around a valid spend anyone can make any number of transactions: the node verifies its signature once, and the wallet nothing")
        wallet = self.stateful_wallet(node, "varied")
        pq_address, legacy_address = wallet.pqgetnewaddress(), wallet.getnewaddress()
        (legacy_coin,), pq_coins = self.fund(legacy_address, 1), self.fund(pq_address, 4)
        signed = wallet.signrawtransactionwithwallet(wallet.createrawtransaction([legacy_coin, pq_coins[0]], {self.dest: Decimal("3.99")}))
        assert signed["complete"]
        node.sendrawtransaction(signed["hex"])

        def sent(transactions):
            """What the node did with these transactions: (whose scripts it ran, signature checks, signatures verified)."""
            before = self.refused_checked(node)
            for tx in transactions:
                peer.send_message(msg_tx(tx))
            peer.sync_with_ping(timeout=120)
            after = self.refused_checked(node)
            return tuple(a - b for a, b in zip(after, before))

        def variant(number):
            """The payment with something put in front of the script of its legacy input. What the
            post-quantum signature of the other input signs has nothing of that script in it, so
            each is another transaction with the same valid spend of the wallet's output."""
            tx = tx_from_hex(signed["hex"])
            tx.vin[0].scriptSig = bytes(CScript([number.to_bytes(2, "big")])) + tx.vin[0].scriptSig
            return tx

        # (what the wallet has on record of its keys and states, as it reports it)
        records = wallet.pqgetwalletinfo(True)
        self.log.info("A forged spend behind it is a script that fails: the node holds it against the peer, and no wallet hears of it")
        # What anyone has once the address has spent: its leaf and control block, and a
        # signature of its key for another message
        signature, leaf, control = tx_from_hex(signed["hex"]).vin[1].scriptWitness.stack[-3:]
        forged = []
        for number in range(3):
            tx = tx_from_hex(node.createrawtransaction([legacy_coin] + pq_coins, {self.dest: Decimal("1") + Decimal(number) / COIN}))
            tx.vin[0].scriptSig = tx_from_hex(signed["hex"]).vin[0].scriptSig
            tx.vin[1].set_witness(tx_from_hex(signed["hex"]).vin[1].scriptWitness.stack)
            for vin in tx.vin[2:]:
                vin.set_witness([signature, leaf, control])
            forged.append(tx)
        for tx in forged:
            before = self.refused_checked(node)
            misbehaving = node.debug_log_path.read_text().count("Misbehaving")
            sender = node.add_p2p_connection(P2PInterface())
            sender.send_message(msg_tx(tx))
            sender.wait_for_disconnect()
            info = wallet.pqgetwalletinfo()
            assert_equal((info["stateful_allowed"], self.reused(wallet)), (True, []))
            assert_equal(wallet.pqgetwalletinfo(True), records)
            # The first input that may carry such a signature is the one whose signature is
            # for another transaction: one check, and the rest is not looked at
            assert_equal(tuple(a - b for a, b in zip(self.refused_checked(node), before)), (1, 1, 0))
            assert_greater_than(node.debug_log_path.read_text().count("Misbehaving"), misbehaving)
            assert "mandatory-script-verify-flag-failed" in node.debug_log_path.read_text()
        peer = node.add_p2p_connection(P2PInterface())
        # Refused as conflicts with the payment in the mempool, and then as spends of what a
        # block has spent. The script of the post-quantum input is run for each, and its
        # signature verified for the first: after that it is known to have passed.
        told = self.signatures_told(node)
        assert_equal(sent(variant(number) for number in range(1000, 1040)), (40, 1, 40))
        # The wallets are told of it once, whatever they hold: what a wallet does follows the
        # signatures that were made, and not the transactions that anyone makes around one
        assert_equal(self.signatures_told(node) - told, 1)
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(sent(variant(number) for number in range(2000, 2040)), (40, 0, 40))
        # and once more after a block, for a wallet that could not use it when it came
        assert_equal(self.signatures_told(node) - told, 2)
        assert peer.is_connected
        # The wallet was told of its own signature twice, and wrote nothing down
        info = wallet.pqgetwalletinfo()
        assert_equal((info["stateful_allowed"], self.reused(wallet)), (True, []))
        assert_equal(wallet.pqgetwalletinfo(True), records)
        node.disconnect_p2ps()
        wallet.unloadwallet()
        self.generate(node, 1, sync_fun=self.sync_blocks)

    def no_peer_can_tell_which_node_holds_an_address(self, node, other):
        self.log.info("What a peer sees of a node does not depend on whether a wallet of the node holds the output a transaction names")
        wallet = self.stateful_wallet(node, "probed")
        address = wallet.pqgetnewaddress()
        in_block, in_mempool, unspent = self.fund(address, 3)
        mined = self.spend(wallet, in_block)
        node.sendrawtransaction(mined)
        self.generate(node, 1, sync_fun=self.sync_all)
        pending = self.spend(wallet, in_mempool)
        node.sendrawtransaction(pending)
        self.sync_mempools()
        signature, leaf, control = tx_from_hex(mined).vin[0].scriptWitness.stack[-3:]
        # Shaped like a spend of a post-quantum output, with a signature of zeroes; and what
        # anyone has once the address has spent: its leaf, its control block and a signature
        # of its key for another message
        zeroes = [bytes(64), bytes([0x51]), bytes([0xd1])]
        copied = [signature, leaf, control]

        def naming(coin, witness, amount):
            tx = tx_from_hex(node.createrawtransaction([coin], {self.dest: Decimal(amount)}))
            tx.vin[0].set_witness(witness)
            tx.rehash()
            return tx

        def respelled(tx_hex):
            """The same signature for the same message, in a witness with something put in front
            of it: another transaction, whose signature verifies and whose script then fails
            for what is left over."""
            tx = tx_from_hex(tx_hex)
            tx.vin[0].set_witness([b"\x05\x06"] + tx.vin[0].scriptWitness.stack)
            tx.rehash()
            return tx

        def seen_by_a_peer(n, tx):
            misbehaving = n.debug_log_path.read_text().count("Misbehaving")
            peer = n.add_p2p_connection(Recorder())
            peer.sync_with_ping()
            peer.seen.clear()
            started = time.time()
            peer.send_message(msg_tx(tx))
            try:
                peer.sync_with_ping(timeout=5)
                answered = time.time() - started
                # What the node asks a peer for, it asks for a little later
                self.forward(5, self.nodes)
                peer.sync_with_ping(timeout=5)
                peer.sync_with_ping(timeout=5)
            except (AssertionError, IOError):
                answered = None
            connected = peer.is_connected
            n.disconnect_p2ps()
            sent_to_peer = sorted(text for kind, text in peer.seen if kind in ("getdata", "notfound", "reject", "tx"))
            return {"connected": connected, "sent": sent_to_peer,
                    "held against it": n.debug_log_path.read_text().count("Misbehaving") - misbehaving}, answered

        cases = [
            ("a spent output, zeroes", lambda: naming(in_block, zeroes, "1.5")),
            ("a spent output, a signature for another message", lambda: naming(in_block, copied, "1.5")),
            ("a spent output, its own signature in a script that fails", lambda: respelled(mined)),
            ("an output that the mempool spends, zeroes", lambda: naming(in_mempool, zeroes, "1.5")),
            ("an output that the mempool spends, a signature for another message", lambda: naming(in_mempool, copied, "1.5")),
            ("an output that the mempool spends, its own signature in a script that fails", lambda: respelled(pending)),
            ("an unspent output without a fee, zeroes", lambda: naming(unspent, zeroes, "2")),
            ("an unspent output without a fee, a signature for another message", lambda: naming(unspent, copied, "2")),
            ("an unspent output with a fee, a signature for another message", lambda: naming(unspent, copied, "1.5")),
        ]
        checked = {n.index: self.refused_checked(n) for n in (node, other)}
        for label, make in cases:
            tx = make()
            on_owner, owner_time = seen_by_a_peer(node, tx)
            on_other, other_time = seen_by_a_peer(other, tx)
            self.log.info(f"  {label}: the owner's node {on_owner}, answered after {owner_time}; a node without the wallet {on_other}, answered after {other_time}")
            assert_equal(on_owner, on_other)
            # Nothing but what a node does with any such transaction: where it runs a script
            # and the script fails, that is held against whoever sent it, by either node. It
            # runs the scripts of what it could add, and of what it refuses because another
            # spend of an input is known, if an input may carry a signature made with a state.
            if "zeroes" in label:
                assert_equal((on_owner["connected"], on_owner["held against it"]), (True, 0))
            else:
                assert not on_owner["connected"] and on_owner["held against it"] > 0, (label, on_owner)
        # Both nodes ran the same scripts of the transactions they refused for another reason
        # (the last case is refused for its script as any transaction is), made the same
        # signature checks, and verified the same two signatures, the wallet's own in the two
        # scripts that fail after it
        done = {n.index: tuple(a - b for a, b in zip(self.refused_checked(n), checked[n.index])) for n in (node, other)}
        assert_equal(done[node.index], done[other.index])
        assert_equal(done[node.index], (5, 5, 2))
        info = wallet.pqgetwalletinfo()
        assert_equal((info["stateful_allowed"], self.reused(wallet)), (True, []))

        # A refused transaction's scripts are run only when every output it spends is at hand,
        # and for no more inputs than a transaction of standard size has when each carries a
        # signature
        def crowded(inputs):
            nobodys = [{"txid": "%064x" % (0xfeed0000 + k), "vout": 0} for k in range(inputs - 1)]
            tx = tx_from_hex(node.createrawtransaction([in_block] + nobodys, {self.dest: Decimal("1.5")}))
            tx.vin[0].set_witness(copied)
            tx.rehash()
            return tx
        peer = node.add_p2p_connection(P2PInterface())
        for inputs, looked in ((675, 1), (676, 0)):
            before = node.debug_log_path.read_text().count(NOT_AT_HAND), self.refused_checked(node)
            peer.send_and_ping(msg_tx(crowded(inputs)))
            assert_equal(node.debug_log_path.read_text().count(NOT_AT_HAND) - before[0], looked)
            assert_equal(self.refused_checked(node), before[1])
        assert peer.is_connected
        node.disconnect_p2ps()

        info = wallet.pqgetwalletinfo()
        assert_equal((info["stateful_allowed"], self.reused(wallet)), (True, []))
        wallet.unloadwallet()
        self.generate(node, 1, sync_fun=self.sync_all)

    def a_second_signer_that_spends_what_this_wallet_never_saw(self, node, other):
        self.log.info("A second signer whose payment also spends a coin this wallet never saw is found out by that payment when the node refuses it")

        def pair(name, far_coins, shared_coins=3):
            wallet, copy, (address,), (coins,) = self.twins(name, 1, coins=shared_coins)
            # The copy hands out more addresses than this wallet looks ahead for, and is paid at the last of them
            far_address = [copy.pqgetnewaddress() for _ in range(8)][-1]
            far = self.fund(far_address, far_coins)
            node.syncwithvalidationinterfacequeue()
            assert far[0]["txid"] not in [entry["txid"] for entry in wallet.listtransactions("*", 1000)]
            self.disconnect_nodes(0, 1)
            return wallet, copy, address, coins, far

        def found_out(wallet, copy, address, coins, deliver):
            """The wallet's own payment came first and took the first state of the address. The
            twin's reaches the node from a peer and is refused."""
            assert_equal((self.states_taken(wallet), wallet.pqgetwalletinfo()["stateful_allowed"]), (1, True))
            peer = node.add_p2p_connection(P2PInterface())
            deliver(peer)
            self.wait_until(lambda: self.second_signer_seen(wallet, address), timeout=20)
            # Before this wallet used a second state: nothing is signed with a state from here on
            assert_equal(state_of(shrincs_signature(node, self.spend(wallet, coins[1]))), None)
            node.disconnect_p2ps()
            self.generate(node, 1, sync_fun=self.no_op)
            self.wait_until(lambda: wallet.listunspent(0, 9999999, [address]) == [])
            wallet.unloadwallet()
            copy.unloadwallet()
            self.connect_nodes(0, 1)
            self.generate(node, 1, sync_fun=self.sync_blocks)
            self.wait_until(lambda: all(n.getrawmempool() == [] for n in self.nodes))

        # One coin of each, as an ordinary payment of the copy has them
        wallet, copy, address, coins, far = pair("far", 1)
        node.sendrawtransaction(self.spend(wallet, coins[0]))
        there = copy.signrawtransactionwithwallet(copy.createrawtransaction([coins[0], far[0]], {self.dest: Decimal("3.98")}))
        assert there["complete"], there
        assert_equal(state_of(shrincs_signature(node, there["hex"])), 0)
        found_out(wallet, copy, address, coins, lambda peer: peer.send_and_ping(msg_tx(tx_from_hex(there["hex"]))))

        # Nine such coins in front of the one both have
        wallet, copy, address, coins, far = pair("farfirst", 9)
        node.sendrawtransaction(self.spend(wallet, coins[0]))
        there = copy.signrawtransactionwithwallet(copy.createrawtransaction(far + [coins[0]], {self.dest: Decimal("19.9")}))
        assert there["complete"], there
        assert_equal(state_of(shrincs_signature(node, there["hex"], 9)), 0)
        found_out(wallet, copy, address, coins, lambda peer: peer.send_and_ping(msg_tx(tx_from_hex(there["hex"]))))

        # Three coins that both have: three scripts, and the first signature tells
        wallet, copy, address, coins, far = pair("three", 1)
        node.sendrawtransaction(self.spend(wallet, coins[0]))
        there = copy.signrawtransactionwithwallet(copy.createrawtransaction(coins, {self.dest: Decimal("5.98")}))
        assert there["complete"], there
        before = self.refused_checked(node)
        found_out(wallet, copy, address, coins, lambda peer: peer.send_and_ping(msg_tx(tx_from_hex(there["hex"]))))
        assert_equal(tuple(a - b for a, b in zip(self.refused_checked(node), before)), (1, 3, 3))

        # Six of them: what a transaction that pays no fee can make a node do is bounded, at
        # four signature checks. The rest is left unlooked at, nobody is punished, and the
        # four tell.
        wallet, copy, address, coins, far = pair("six", 1, shared_coins=6)
        node.sendrawtransaction(self.spend(wallet, coins[0]))
        there = copy.signrawtransactionwithwallet(copy.createrawtransaction(coins, {self.dest: Decimal("11.98")}))
        assert there["complete"], there
        before = self.refused_checked(node)
        unlooked = node.debug_log_path.read_text().count(LEFT_UNLOOKED_AT)

        def six(peer):
            peer.send_and_ping(msg_tx(tx_from_hex(there["hex"])))
            assert peer.is_connected
        found_out(wallet, copy, address, coins, six)
        assert_equal(tuple(a - b for a, b in zip(self.refused_checked(node), before)), (1, 4, 4))
        assert_equal(node.debug_log_path.read_text().count(LEFT_UNLOOKED_AT) - unlooked, 1)

        # The wallet's own payment is in a block by the time the copy's arrives: the node has
        # kept what the last blocks spent in such transactions, and runs the script against it
        wallet, copy, address, coins, far = pair("mined", 1)
        node.sendrawtransaction(self.spend(wallet, coins[0]))
        there = self.spend(copy, coins[0], fee=Decimal("0.02"))
        self.generate(node, 3, sync_fun=self.no_op)
        assert_equal(wallet.pqgetwalletinfo()["stateful_allowed"], True)
        found_out(wallet, copy, address, coins, lambda peer: peer.send_and_ping(msg_tx(tx_from_hex(there))))

        # After more blocks than that it does not have the output any more. A copy that has
        # seen those blocks does not sign for a coin they spent.
        wallet, copy, address, coins, far = pair("minedlong", 1)
        node.sendrawtransaction(self.spend(wallet, coins[0]))
        there = self.spend(copy, coins[0], fee=Decimal("0.02"))
        self.generate(node, 7, sync_fun=self.no_op)
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log([NOT_AT_HAND]):
            peer.send_and_ping(msg_tx(tx_from_hex(there)))
        node.syncwithvalidationinterfacequeue()
        assert_equal(wallet.pqgetwalletinfo()["stateful_allowed"], True)
        node.disconnect_p2ps()
        wallet.unloadwallet()
        copy.unloadwallet()
        self.connect_nodes(0, 1)
        self.generate(node, 1, sync_fun=self.sync_blocks)

        # A coin whose transaction this node has not seen yet: there is nothing to check the
        # signature against. The node has refused the payment for the wallet's own, which is in
        # its mempool, and does not take it a second time while its tip stays: the wallet
        # learns nothing until the payment reaches the node again after the next block.
        wallet, copy, address, coins, far = pair("farparent", 1)
        node.sendrawtransaction(self.spend(wallet, coins[0]))
        parent = copy.signrawtransactionwithwallet(copy.createrawtransaction([far[0]], {copy.pqgetnewaddress(): Decimal("1.99")}))["hex"]
        parent_txid = other.sendrawtransaction(parent)
        there = copy.signrawtransactionwithwallet(copy.createrawtransaction([coins[0], {"txid": parent_txid, "vout": 0}], {self.dest: Decimal("3.97")}))
        assert there["complete"], there

        def before_its_parent(peer):
            with node.assert_debug_log([NOT_AT_HAND]):
                peer.send_and_ping(msg_tx(tx_from_hex(there["hex"])))
                node.syncwithvalidationinterfacequeue()
            peer.send_and_ping(msg_tx(tx_from_hex(parent)))
            assert parent_txid in node.getrawmempool()
            peer.send_and_ping(msg_tx(tx_from_hex(there["hex"])))
            node.syncwithvalidationinterfacequeue()
            assert_equal((self.states_taken(wallet), wallet.pqgetwalletinfo()["stateful_allowed"]), (1, True))
            self.generate(node, 1, sync_fun=self.no_op)
            peer.send_and_ping(msg_tx(tx_from_hex(there["hex"])))
        found_out(wallet, copy, address, coins, before_its_parent)

    def another_descriptor_of_the_same_seed(self, node):
        self.log.info("Another descriptor of the same seed, imported without its words and made active, does not stand in for the one that has them")
        funder = node.get_wallet_rpc(self.default_wallet_name)
        for number in range(4):
            name = f"sameseed{number}"
            node.createwallet(name)
            same = node.get_wallet_rpc(name)
            (coin,) = self.fund(same.pqgetnewaddress(), 1)
            external = next(d for d in same.listdescriptors(True)["descriptors"] if d["active"] and not d.get("internal"))
            xprv = external["desc"].split("(")[1].split("/")[0]
            account = f"pkh({xprv}/44h/1h/1h/0/*)"
            imported = same.importdescriptors([{"desc": f"{account}#{node.getdescriptorinfo(account)['checksum']}", "timestamp": "now",
                                                "active": True, "internal": False, "range": [0, 5]}])
            assert imported[0]["success"], imported
            raw = same.createrawtransaction([coin], {funder.getnewaddress(): Decimal("1.9")})
            signs = [same.signrawtransactionwithwallet(raw)["complete"]]
            # Which of the two the wallet came upon first depended on where each was in memory
            for _ in range(5):
                node.unloadwallet(name)
                node.loadwallet(name)
                signs.append(same.signrawtransactionwithwallet(raw)["complete"])
            assert_equal(signs, [True] * 6)
            assert same.pqgetnewaddress()
            node.unloadwallet(name)

    def filters_synced(self, node):
        node.syncwithvalidationinterfacequeue()
        self.wait_until(lambda: node.getindexinfo()["basic block filter index"]["synced"])

    def address_info(self, wallet, address):
        return {a["address"]: a for a in wallet.pqgetwalletinfo(True)["addresses"]}[address]

    def a_scan_with_block_filters_finds_post_quantum_payments(self, node, other):
        self.log.info("A scan that uses block filters looks for the scripts of post-quantum addresses too")
        node.createwallet("filtered")
        address = node.get_wallet_rpc("filtered").pqgetnewaddress()
        node.unloadwallet("filtered")
        shutil.copytree(self.wallet_dir(node, "filtered"), self.wallet_dir(other, "filtered"))
        # The payment is in a block that the copy's node connects while the copy is not loaded
        self.fund(address, 1)
        self.generate(node, 3)
        self.filters_synced(other)
        with other.assert_debug_log(["fast variant using block filters"]):
            other.loadwallet("filtered")
        there = other.get_wallet_rpc("filtered")
        assert_equal(there.getbalance(), 2)
        assert_equal(len(there.listunspent(1, 9999999, [address])), 1)
        other.unloadwallet("filtered")

    def a_key_made_late_signs_stateless_until_the_chain_was_looked_through(self, node, other):
        self.log.info("A copy is paid at an address the wallet has not made yet and spends there with a state: when the wallet makes that address, it signs without one")
        wallet, copy, (address,), (coins,) = self.twins("farkey", 1)
        saved = str(node.datadir_path / "farkey.backup")
        wallet.backupwallet(saved)

        def looked_through(w):
            """What a wallet that has made keys since it was allowed to sign statefully does before it uses them."""
            scan_from = w.pqgetwalletinfo().get("stateful_scan_from")
            if scan_from is not None:
                w.rescanblockchain(scan_from)

        # The copy hands out more addresses than the wallet looks ahead for, and is paid at two of them
        handed_out = [copy.pqgetnewaddress() for _ in range(11)]
        far, farther = handed_out[7], handed_out[10]
        assert all(wallet.getaddressinfo(a)["ismine"] is False for a in (far, farther))
        looked_through(copy)
        far_coins, farther_coins = self.fund(far, 1), self.fund(farther, 1)
        for coin in far_coins + farther_coins:
            there = self.spend(copy, coin)
            assert_equal(state_of(shrincs_signature(other, there)), 0)
            other.sendrawtransaction(there)
        self.sync_mempools(self.nodes[:2])
        self.generate(node, 1)
        node.syncwithvalidationinterfacequeue()
        # The wallet went through those blocks without the scripts
        assert_equal((wallet.pqgetwalletinfo()["stateful_allowed"], self.reused(wallet)), (True, []))

        # It reaches the same addresses itself, and is paid there
        reached = [wallet.pqgetnewaddress() for _ in range(11)]
        assert_equal((reached[7], reached[10]), (far, farther))
        paid = self.fund(far, 1, 4) + self.fund(farther, 1, 4)
        for coin in paid:
            # Not with the state the copy used: with none
            assert_equal(state_of(shrincs_signature(node, self.spend(wallet, coin, 4))), None)
        info = wallet.pqgetwalletinfo(True)
        assert_equal(info["stateful_allowed"], True)
        assert_greater_than(info["stateful_scan_waiting"], 1)
        assert any("sign on the stateless path until the wallet has looked through the chain" in w for w in info["warnings"]), info["warnings"]
        for a in (far, farther):
            assert_equal((self.address_info(wallet, a).get("shrincs_waits_for_scan"), self.address_info(wallet, a)["shrincs_state"]), (True, 0))
        # What it made when it was allowed to sign statefully goes on signing with a state
        assert_equal(state_of(shrincs_signature(node, self.spend(wallet, coins[0]))), 0)
        assert not self.address_info(wallet, address).get("shrincs_waits_for_scan")
        # The scan it is told to make finds what the copy did at those addresses
        looked_through(wallet)
        info = wallet.pqgetwalletinfo()
        assert_equal(info["stateful_allowed"], False)
        assert "another wallet" in info["stateful_ended"], info
        assert "stateful_scan_waiting" not in info
        # It moves what is at the address it signed with a state for, to an address of its
        # own. (That is in a block before the backup is restored: a wallet that sees a payment
        # at an address it has ready takes every address up to that one as used.)
        self.wait_until(lambda: wallet.listunspent(0, 9999999, [address]) == [])
        self.generate(node, 1, sync_fun=self.sync_blocks)

        self.log.info("A backup that is restored reaches such an address too, and signs without a state everywhere")
        node.restorewallet("farkey_restored", saved)
        restored = node.get_wallet_rpc("farkey_restored")
        assert_equal(restored.pqgetwalletinfo()["stateful_allowed"], False)
        assert_equal([restored.pqgetnewaddress() for _ in range(11)][7], far)
        assert_equal(state_of(shrincs_signature(node, self.spend(restored, paid[0], 4))), None)
        for w in (wallet, restored, copy):
            w.unloadwallet()

        self.log.info("With no copy anywhere, the scan finds nothing and the keys sign with a state after it")
        alone = self.stateful_wallet(node, "madelate")
        early = alone.pqgetnewaddress()
        self.generate(node, 2)
        # A larger pool of ready addresses: all of them made now
        alone.pqkeypoolrefill("shrincs", 12)
        late = [alone.pqgetnewaddress() for _ in range(12)][-1]
        (early_coin,), late_coins = self.fund(early, 1), self.fund(late, 2)
        assert_equal(state_of(shrincs_signature(node, self.spend(alone, early_coin))), 0)
        assert_equal(state_of(shrincs_signature(node, self.spend(alone, late_coins[0]))), None)
        info = alone.pqgetwalletinfo()
        assert_greater_than(info["stateful_scan_waiting"], 10)
        # A scan that starts too late changes nothing
        alone.rescanblockchain(info["stateful_scan_from"] + 1)
        assert_equal(alone.pqgetwalletinfo()["stateful_scan_waiting"], info["stateful_scan_waiting"])
        assert_equal(state_of(shrincs_signature(node, self.spend(alone, late_coins[0]))), None)
        with node.assert_debug_log(["slow variant inspecting all blocks"]):
            alone.rescanblockchain(info["stateful_scan_from"])
        info = alone.pqgetwalletinfo()
        assert_equal(info["stateful_allowed"], True)
        assert "stateful_scan_waiting" not in info and "stateful_scan_from" not in info
        assert_equal(info["warnings"], [])
        assert_equal(state_of(shrincs_signature(node, self.spend(alone, late_coins[0]))), 0)
        assert_equal(state_of(shrincs_signature(node, self.spend(alone, late_coins[1]))), 1)
        # What it makes after that scan waits for the next one
        self.generate(node, 1)
        later = [alone.pqgetnewaddress() for _ in range(8)][-1]
        assert_equal(self.address_info(alone, later).get("shrincs_waits_for_scan"), True)
        alone.unloadwallet()

        self.log.info("On a node with an index of block filters the wallet looks through the chain itself when it is loaded")
        indexed = self.stateful_wallet(other, "indexed")
        self.generate(node, 2)
        made = [indexed.pqgetnewaddress() for _ in range(9)][-1]
        made_coins = self.fund(made, 1)
        assert_equal(self.address_info(indexed, made).get("shrincs_waits_for_scan"), True)
        assert_equal(state_of(shrincs_signature(other, self.spend(indexed, made_coins[0]))), None)
        indexed.unloadwallet()
        self.filters_synced(other)
        with other.assert_debug_log(["fast variant using block filters", "they sign with a state now"]):
            other.loadwallet("indexed")
        info = indexed.pqgetwalletinfo()
        assert "stateful_scan_waiting" not in info
        assert_equal(state_of(shrincs_signature(other, self.spend(indexed, made_coins[0]))), 0)
        indexed.unloadwallet()

        self.log.info("A wallet that is paid at four times as many addresses as it keeps ready: how many payments sign without a state")
        ready = 5  # (-pqkeypool, its default)
        for where, name in ((node, "manyplain"), (other, "manyindexed")):
            many = self.stateful_wallet(where, name)
            self.generate(node, 1)
            addresses = [many.pqgetnewaddress() for _ in range(4 * ready)]
            coins = [self.fund(address, 2)[0:2] for address in addresses]
            self.sync_all()

            def share(which):
                sizes = [len(shrincs_signature(where, self.spend(many, coin[which]))) for coin in coins]
                stateless = sum(1 for size in sizes if size > SHRINCS_LAST_STATEFUL_SIG)
                return stateless, sum(sizes)
            # The addresses that were ready when stateful signing was turned on sign with a
            # state; every one made after that waits for a scan
            stateless, size = share(0)
            assert_equal(stateless, 3 * ready)
            self.log.info(f"RESULT {name}: {len(coins)} addresses, {ready} ready: before a scan {stateless} of {len(coins)} payments sign without a state "
                          f"({size} bytes of signatures, {size // len(coins)} for a payment)")
            if where is other:
                # With an index of block filters, the wallet scans when it is loaded
                many.unloadwallet()
                self.filters_synced(other)
                other.loadwallet(name)
            else:
                many.rescanblockchain(many.pqgetwalletinfo()["stateful_scan_from"])
            stateless, size = share(1)
            assert_equal(stateless, 0)
            self.log.info(f"RESULT {name}: after {'a load with the index of block filters' if where is other else 'rescanblockchain'} "
                          f"{stateless} of {len(coins)} ({size} bytes of signatures, {size // len(coins)} for a payment)")
            many.unloadwallet()

        # and finds a copy that was there before it: here the copy is the one on the first node
        there, here, _, _ = self.twins("farindexed", 1)
        far = [there.pqgetnewaddress() for _ in range(9)][-1]
        looked_through(there)
        (far_coin,) = self.fund(far, 1)
        spent = self.spend(there, far_coin)
        assert_equal(state_of(shrincs_signature(node, spent)), 0)
        node.sendrawtransaction(spent)
        self.generate(node, 1)
        assert_equal([here.pqgetnewaddress() for _ in range(9)][-1], far)
        assert_equal(here.pqgetwalletinfo()["stateful_allowed"], True)
        here.unloadwallet()
        self.filters_synced(other)
        other.loadwallet("farindexed")
        info = here.pqgetwalletinfo()
        assert_equal(info["stateful_allowed"], False)
        assert "another wallet" in info["stateful_ended"], info
        here.unloadwallet()
        there.unloadwallet()

        self.log.info("A wallet that was locked while a copy was paid and spent beyond its ready addresses makes those addresses when it is unlocked, and signs without a state there")
        victim = self.stateful_wallet(node, "lockedfar")
        victim.encryptwallet("pass")
        node.unloadwallet("lockedfar")
        self.copy_to_other_datadir("lockedfar")
        node.loadwallet("lockedfar")
        other.loadwallet("lockedfar")
        twin = other.get_wallet_rpc("lockedfar")
        assert_equal((victim.pqgetwalletinfo()["stateful_allowed"], twin.pqgetwalletinfo()["stateful_allowed"]), (True, True))
        twin.walletpassphrase("pass", 600)
        far = [twin.pqgetnewaddress() for _ in range(9)][-1]
        looked_through(twin)
        (far_coin,) = self.fund(far, 1)
        spent = self.spend(twin, far_coin)
        assert_equal(state_of(shrincs_signature(other, spent)), 0)
        other.sendrawtransaction(spent)
        self.sync_mempools(self.nodes[:2])
        self.generate(node, 1)
        node.syncwithvalidationinterfacequeue()
        assert_equal(victim.pqgetwalletinfo()["stateful_allowed"], True)
        # Locked, it has the addresses that were ready and can make no more
        ready = [victim.pqgetnewaddress() for _ in range(5)]
        assert far not in ready
        assert_raises_rpc_error(-12, "must be unlocked", victim.pqgetnewaddress)
        victim.walletpassphrase("pass", 600)
        assert_equal([victim.pqgetnewaddress() for _ in range(4)][-1], far)
        (own_coin,) = self.fund(far, 1, 4)
        assert_equal(state_of(shrincs_signature(node, self.spend(victim, own_coin, 4))), None)
        assert_equal(self.address_info(victim, far).get("shrincs_waits_for_scan"), True)
        looked_through(victim)
        info = victim.pqgetwalletinfo()
        assert_equal(info["stateful_allowed"], False)
        assert "another wallet" in info["stateful_ended"], info
        victim.unloadwallet()
        twin.unloadwallet()

    def a_second_signer_seen_only_in_a_block(self, node, other):
        self.log.info("A copy's transaction that no peer ever relayed here is seen in the block that holds it")
        for case in ("the state this wallet used", "a state this wallet did not use"):
            wallet, copy, (address,), (coins,) = self.twins("mined_" + case.split()[0] + case.split()[-1], 1, coins=2)
            self.disconnect_nodes(0, 1)
            if case == "the state this wallet used":
                node.sendrawtransaction(self.spend(wallet, coins[0]))
            there = self.spend(copy, coins[0], fee=Decimal("0.02"))
            assert_equal(state_of(shrincs_signature(node, there)), 0)
            other.sendrawtransaction(there)
            copy.unloadwallet()
            self.generate(other, 2, sync_fun=self.no_op)
            assert_equal(wallet.pqgetwalletinfo()["stateful_allowed"], True)
            self.connect_nodes(0, 1)
            self.sync_blocks()
            self.wait_until(lambda: wallet.pqgetwalletinfo()["stateful_allowed"] is False)
            if case == "the state this wallet used":
                assert "another wallet signs with this seed" in wallet.pqgetwalletinfo()["stateful_ended"]
                # Two signatures of one state are out: what is left at the address is moved
                self.wait_until(lambda: self.reused(wallet) == [address])
                self.wait_until(lambda: wallet.listunspent(0, 9999999, [address]) == [])
            else:
                assert "which this wallet did not use" in wallet.pqgetwalletinfo()["stateful_ended"]
                # This wallet signed nothing with that key, and signs with no state from now on:
                # only the copy uses the key's states, and the coin at the address stays
                assert_equal(self.reused(wallet), [])
                assert_equal(len(wallet.listunspent(0, 9999999, [address])), 1)
                assert_equal(state_of(shrincs_signature(node, self.spend(wallet, coins[1]))), None)
            self.generate(node, 1, sync_fun=self.sync_blocks)
            wallet.unloadwallet()
            self.wait_until(lambda: all(n.getrawmempool() == [] for n in self.nodes))

    def stateless_until_peers_have_shown_the_tip(self, node, other):
        self.log.info("After a start a wallet signs stateless until three peers of the node's own choosing have shown the block at its tip")
        waiting = "shown the block at its tip or a later one"
        wallet = self.stateful_wallet(node, "started")
        address = wallet.pqgetnewaddress()
        coins = self.fund(address, 3)
        assert_equal(state_of(shrincs_signature(node, self.spend(wallet, coins[0]))), 0)
        taken = self.states_taken(wallet)
        tip = node.getbestblockhash()
        behind = node.getblockheader(node.getblockhash(node.getblockcount() - 2), False)
        # What a wallet file put back from a copy finds: a node that has just started, with the
        # chain as it was when the copy was made, and nobody to tell it that there is more
        # The node has told its user of the second signers above
        node.stderr.seek(0)
        assert "another wallet signs with this seed" in node.stderr.read().decode()
        node.stderr.seek(0)
        node.stderr.truncate()
        self.restart_node(0, extra_args=[arg for arg in PQ_ARGS if arg != PEERLESS])
        node.loadwallet("started")
        wallet = node.get_wallet_rpc("started")
        at_tip = msg_headers([from_hex(CBlockHeader(), node.getblockheader(tip, False))])

        def stateless(reason):
            info = wallet.pqgetwalletinfo()
            assert_equal(info["stateful_allowed"], True)
            assert reason in info["stateful_waiting"], info
            assert any(reason in warning for warning in info["warnings"]), info["warnings"]
            assert_equal(state_of(shrincs_signature(node, self.spend(wallet, coins[1]))), None)
            assert_equal(self.states_taken(wallet), taken)

        # No peer at all
        assert_equal(node.getpeerinfo(), [])
        stateless(waiting)
        # A peer that connected to this node says what it likes: it may be whoever keeps the node behind
        inbound = node.add_p2p_connection(P2PInterface())
        inbound.send_and_ping(at_tip)
        stateless(waiting)
        # A peer that the operator named, at the same tip: it may be another copy of this node
        self.connect_nodes(0, 1)
        self.wait_until(lambda: any(peer["synced_headers"] == node.getblockcount() for peer in node.getpeerinfo() if peer["connection_type"] == "manual"))
        stateless(waiting)
        # A peer that this node chose and that takes no transactions, at the tip
        blocks_only = node.add_outbound_p2p_connection(P2PInterface(), p2p_idx=0, connection_type="block-relay-only")
        blocks_only.send_and_ping(at_tip)
        stateless(waiting)
        # A peer that this node chose, and that says nothing
        first = node.add_outbound_p2p_connection(P2PInterface(), p2p_idx=1)
        first.sync_with_ping()
        stateless(waiting)
        # One that is behind
        first.send_and_ping(msg_headers([from_hex(CBlockHeader(), behind)]))
        stateless(waiting)
        # One that has the block at the tip is one: it may be a copy, or it may be the only peer that is not honest
        first.send_and_ping(at_tip)
        stateless(waiting)
        # The same peer again is still one
        first.send_and_ping(at_tip)
        second = node.add_outbound_p2p_connection(P2PInterface(), p2p_idx=2)
        second.send_and_ping(at_tip)
        stateless(waiting)
        stateless("fewer than three peers that it chose itself, in different parts of the network")
        # Three of them
        third = node.add_outbound_p2p_connection(P2PInterface(), p2p_idx=3)
        third.send_and_ping(at_tip)
        self.wait_until(lambda: "stateful_waiting" not in wallet.pqgetwalletinfo())
        assert_equal(wallet.pqgetwalletinfo()["warnings"], [])
        assert_equal(state_of(shrincs_signature(node, self.spend(wallet, coins[1]))), 1)
        # That holds for as long as the node runs
        node.disconnect_p2ps()
        self.disconnect_nodes(0, 1)
        assert_equal(state_of(shrincs_signature(node, self.spend(wallet, coins[2]))), 2)
        wallet.unloadwallet()
        self.restart_node(0, extra_args=PQ_ARGS)
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        self.sync_blocks()

    def a_refused_load_changes_nothing(self, node, pruned):
        self.log.info("A wallet that a node refuses to load is as it was, and so is its permit")
        kept = self.stateful_wallet(pruned, "kept")
        address = kept.pqgetnewaddress()
        coin = self.fund(address, 1)[0]
        self.sync_blocks()
        pruned.sendrawtransaction(self.spend(kept, coin))
        self.generate(node, 1)
        assert_equal({a["address"]: a for a in kept.pqgetwalletinfo(True)["addresses"]}[address]["shrincs_state"], 1)
        kept.unloadwallet()
        height = pruned.getblockcount()
        wallet_file = self.wallet_dir(pruned, "kept") / "wallet.dat"
        permits = {p.name: p.read_text() for p in (pruned.chain_path / "pqpermits").iterdir()}
        records = pq_records(wallet_file)
        assert_greater_than(len(records), 10)
        # The node prunes the blocks the wallet has not seen
        self.generate(node, 600)
        assert_greater_than(pruned.pruneblockchain(pruned.getblockcount() - 288), height)
        assert_raises_rpc_error(-4, "Prune: last wallet synchronisation goes beyond pruned data", pruned.loadwallet, "kept")
        assert_equal({p.name: p.read_text() for p in (pruned.chain_path / "pqpermits").iterdir()}, permits)
        assert_equal(pq_records(wallet_file), records)
        # On a node that can load it, it is the wallet it was
        shutil.copytree(self.wallet_dir(pruned, "kept"), self.wallet_dir(node, "kept"))
        (node.chain_path / "pqpermits").mkdir(exist_ok=True)
        for name, token in permits.items():
            (node.chain_path / "pqpermits" / name).write_text(token)
        node.loadwallet("kept")
        moved = node.get_wallet_rpc("kept")
        assert_equal(moved.pqgetwalletinfo()["stateful_allowed"], True)
        fresh = self.fund(address, 1)[0]
        assert_equal(state_of(shrincs_signature(node, self.spend(moved, fresh))), 1)
        moved.unloadwallet()

    def wallet_dir(self, node, name):
        return node.chain_path / name

    def coins_the_wallet_cannot_sign_for(self, node):
        self.log.info("Coins at keys of a derivation this version does not know are shown as not spendable, and no payment takes them")
        node.createwallet("unknown")
        wallet = node.get_wallet_rpc("unknown")
        address = wallet.pqgetnewaddress()
        (coin,) = self.fund(address, 1)
        legacy_address = wallet.getnewaddress()
        self.fund(legacy_address, 4, amount=1)
        wallet.unloadwallet()
        # What a later version would have written: the number of a derivation after this one's
        database = sqlite3.connect(self.wallet_dir(node, "unknown") / "wallet.dat")
        try:
            rows = [(bytes(key), bytes(value)) for key, value in database.execute("SELECT key, value FROM main") if bytes(key)[1:] == b"pqmeta"]
            assert_equal(len(rows), 1)
            key, value = rows[0]
            database.execute("UPDATE main SET value = ? WHERE key = ?", (value[:32] + bytes([9]) + value[33:], key))
            database.commit()
        finally:
            database.close()
        assert "derivation scheme (9) that this version does not know" in str(node.loadwallet("unknown"))
        info = wallet.pqgetwalletinfo()
        assert_equal((info["key_scheme"], info["key_scheme_makes_addresses"]), (9, False))
        assert "(9)" in info["cannot_sign"]
        assert_raises_rpc_error(-12, "derivation scheme (9)", wallet.pqgetnewaddress)
        raw = wallet.createrawtransaction([coin], {self.dest: Decimal("1.99")})
        assert_equal(wallet.signrawtransactionwithwallet(raw)["complete"], False)
        unspent = {u["address"]: u for u in wallet.listunspent()}
        assert_equal((unspent[address]["spendable"], unspent[legacy_address]["spendable"]), (False, True))
        assert "(9)" in unspent[address]["not_spendable_reason"] and "not_spendable_reason" not in unspent[legacy_address]
        # The balance counts the coin: it is the wallet's, and a version that knows the
        # derivation spends it
        assert_equal(wallet.getbalances()["mine"]["trusted"], 6)
        # No payment takes it: every one of these would fail if it did
        for i in range(6):
            wallet.sendtoaddress(self.dest, Decimal("0.5") + Decimal(i) / 100)
        self.generate(node, 1)
        assert coin in [{"txid": u["txid"], "vout": u["vout"]} for u in wallet.listunspent()]
        # And one that needs it is refused for what it is
        assert_raises_rpc_error(-6, "Insufficient funds", wallet.sendtoaddress, self.dest, Decimal("1.5"))
        # Named as an input by the user, it is in the transaction, which is not signed and not sent
        assert_equal(wallet.send(outputs={self.dest: 1}, options={"inputs": [coin], "add_inputs": False})["complete"], False)
        wallet.unloadwallet()

    def run_test(self):
        node, other, pruned = self.nodes
        while not node.getpqinfo()["active"]:
            self.generate(node, 1)
        self.generate(node, 110)
        self.dest = node.get_wallet_rpc(self.default_wallet_name).getnewaddress()

        self.log.info("Only a wallet that has just made its seed can be told to sign statefully, and only with the promise")
        node.createwallet("loaded")
        node.unloadwallet("loaded")
        node.loadwallet("loaded")
        assert_raises_rpc_error(-4, "only be turned on for a wallet in the session that created it",
                                node.get_wallet_rpc("loaded").pqsetstateful, True, PROMISE)
        node.unloadwallet("loaded")
        node.createwallet("orig")
        orig = node.get_wallet_rpc("orig")
        assert_equal(orig.pqgetwalletinfo()["stateful_allowed"], False)
        assert_raises_rpc_error(-4, "confirm with these words", orig.pqsetstateful, True)
        assert_raises_rpc_error(-4, "confirm with these words", orig.pqsetstateful, True, "yes")
        early_address = orig.pqgetnewaddress()
        assert_equal(orig.pqsetstateful(True, PROMISE), True)
        info = orig.pqgetwalletinfo(True)
        assert_equal(info["stateful_allowed"], True)
        assert_equal(info["warnings"], [])
        # The addresses it had stay stateless; the ones it makes from now on have their states
        assert all(a["shrincs_stateful_left"] == 0 for a in info["addresses"])
        orig.pqkeypoolrefill("shrincs", 12)
        address = next(a for a in (orig.pqgetnewaddress() for _ in range(8))
                       if {i["address"]: i for i in orig.pqgetwalletinfo(True)["addresses"]}[a]["shrincs_stateful_left"] == 256)
        coins = self.fund(address, 8) + self.fund(early_address, 1)

        self.log.info("Each signature of a key uses the next state and is 16 bytes larger; a restart changes nothing")
        assert_equal(len(shrincs_signature(node, self.spend(orig, coins.pop()))), SHRINCS_STATELESS_SIG)
        first = self.spend(orig, coins.pop(0))
        assert_equal(len(shrincs_signature(node, first)), SHRINCS_FIRST_SIG)
        assert_equal(state_of(shrincs_signature(node, first)), 0)
        node.sendrawtransaction(first)
        permits = list((node.chain_path / "pqpermits").iterdir())
        assert_equal(len(permits), 1)
        token = permits[0].read_text()
        self.restart_node(0, PQ_ARGS)
        self.connect_nodes(0, 1)
        node.loadwallet("orig")
        orig = node.get_wallet_rpc("orig")
        assert_equal(orig.pqgetwalletinfo()["stateful_allowed"], True)
        # Loading replaced the permit, as every signature does
        assert permits[0].read_text() != token
        second = self.spend(orig, coins.pop(0))
        assert_equal(len(shrincs_signature(node, second)), SHRINCS_FIRST_SIG + 16)
        node.sendrawtransaction(second)
        self.generate(node, 1)
        state = {a["address"]: a for a in orig.pqgetwalletinfo(True)["addresses"]}[address]
        assert_equal(state["shrincs_state"], 2)
        assert_equal(state["shrincs_stateful_left"], 254)

        self.log.info("Copies of the wallet file: a dump, a copy next to it, a copy on another node")
        node.unloadwallet("orig")
        dump_file = self.options.tmpdir + "/orig.dump"
        wallet_tool = [self.config["environment"]["BUILDDIR"] + "/src/dash-wallet" + self.config["environment"]["EXEEXT"],
                       f"-datadir={node.datadir_path}", f"-chain={self.chain}"]
        subprocess.run(wallet_tool + ["-wallet=orig", f"-dumpfile={dump_file}", "dump"], check=True, capture_output=True)
        subprocess.run(wallet_tool + ["-wallet=fromdump", f"-dumpfile={dump_file}", "createfromdump"], check=True, capture_output=True)
        shutil.copytree(self.wallet_dir(node, "orig"), self.wallet_dir(node, "filecopy"))
        shutil.copytree(self.wallet_dir(node, "orig"), self.wallet_dir(other, "elsewhere"))
        # Reading the wallet with the tool does not cost it its permission
        subprocess.run(wallet_tool + ["-wallet=orig", "info"], check=True, capture_output=True)
        for name in ("orig", "fromdump", "filecopy"):
            node.loadwallet(name)
        other.loadwallet("elsewhere")
        wallets = {"orig": orig, "fromdump": node.get_wallet_rpc("fromdump"), "filecopy": node.get_wallet_rpc("filecopy"),
                   "elsewhere": other.get_wallet_rpc("elsewhere")}
        infos = {name: wallet.pqgetwalletinfo(True) for name, wallet in wallets.items()}
        assert_equal({name: info["stateful_allowed"] for name, info in infos.items()},
                     {"orig": True, "fromdump": False, "filecopy": False, "elsewhere": False})
        assert "does not match" in infos["filecopy"]["stateful_ended"]
        assert "no permit" in infos["elsewhere"]["stateful_ended"]
        for name in ("fromdump", "filecopy", "elsewhere"):
            assert all(a.get("shrincs_stateful_left", 0) == 0 for a in infos[name]["addresses"]), name
            assert_raises_rpc_error(-4, "", wallets[name].pqsetstateful, True, PROMISE)
        # Every copy signs a transaction of its own from the same address
        used_states = []
        for name, wallet in wallets.items():
            signed = self.spend(wallet, coins.pop(0))
            signature = shrincs_signature(node, signed)
            self.log.info(f"  {name}: signature of {len(signature)} bytes, state {state_of(signature)}")
            if state_of(signature) is not None:
                used_states.append(state_of(signature))
            node.sendrawtransaction(signed)
        # One of them signed statefully, with a state that was never used before
        assert_equal(used_states, [2])
        self.sync_mempools()
        self.generate(node, 1)
        for name, wallet in wallets.items():
            info = wallet.pqgetwalletinfo(True)
            assert_equal(info["stateful_allowed"], name == "orig")
            assert_equal(info["warnings"], [])
            assert not any(a.get("shrincs_reused") for a in info["addresses"])
        for name in ("fromdump", "filecopy"):
            node.unloadwallet(name)
        other.unloadwallet("elsewhere")

        self.log.info("Of two copies of a file that has not signed since, the first to be loaded goes on")
        node.unloadwallet("orig")
        shutil.copytree(self.wallet_dir(node, "orig"), self.wallet_dir(node, "loadedfirst"))
        node.loadwallet("loadedfirst")
        node.loadwallet("orig")
        loaded_first = node.get_wallet_rpc("loadedfirst")
        assert_equal(loaded_first.pqgetwalletinfo()["stateful_allowed"], True)
        assert_equal(orig.pqgetwalletinfo()["stateful_allowed"], False)
        sig_first = shrincs_signature(node, self.spend(loaded_first, coins[0]))
        sig_orig = shrincs_signature(node, self.spend(orig, coins[0]))
        assert_equal(state_of(sig_first), 3)
        assert_equal(state_of(sig_orig), None)
        node.unloadwallet("orig")
        node.unloadwallet("loadedfirst")

        self.log.info("A wallet file put back from an older copy of itself signs stateless")
        roll = self.stateful_wallet(node, "roll")
        roll_address = roll.pqgetnewaddress()
        roll_coins = self.fund(roll_address, 2)
        node.unloadwallet("roll")
        shutil.copytree(self.wallet_dir(node, "roll"), node.datadir_path / "roll-older")
        node.loadwallet("roll")
        signed = self.spend(roll, roll_coins[0])
        assert_equal(state_of(shrincs_signature(node, signed)), 0)
        node.sendrawtransaction(signed)
        node.unloadwallet("roll")
        shutil.rmtree(self.wallet_dir(node, "roll"))
        shutil.copytree(node.datadir_path / "roll-older", self.wallet_dir(node, "roll"))
        node.loadwallet("roll")
        assert_equal(roll.pqgetwalletinfo()["stateful_allowed"], False)
        assert_equal(state_of(shrincs_signature(node, self.spend(roll, roll_coins[1]))), None)
        node.unloadwallet("roll")
        self.generate(node, 1)

        self.log.info("A copy made by backupwallet signs stateless wherever it is loaded, and the original goes on")
        saved = self.stateful_wallet(node, "saved")
        saved_address = saved.pqgetnewaddress()
        saved_coins = self.fund(saved_address, 2)
        backup_path = node.datadir_path / "saved-backup.dat"
        saved.backupwallet(str(backup_path))
        node.restorewallet("saved_copy", str(backup_path))
        saved_copy = node.get_wallet_rpc("saved_copy")
        assert_equal(saved_copy.pqgetwalletinfo()["stateful_allowed"], False)
        assert "backupwallet" in saved_copy.pqgetwalletinfo()["stateful_ended"]
        assert_equal(saved.pqgetwalletinfo()["stateful_allowed"], True)
        assert_equal(state_of(shrincs_signature(node, self.spend(saved_copy, saved_coins[0]))), None)
        assert_equal(state_of(shrincs_signature(node, self.spend(saved, saved_coins[1]))), 0)
        # The copy does not forget what it is
        saved_copy.unloadwallet()
        node.loadwallet("saved_copy")
        assert_equal(saved_copy.pqgetwalletinfo()["stateful_allowed"], False)
        saved_copy.unloadwallet()
        # Turning it off is for good
        assert_equal(saved.pqsetstateful(False), False)
        assert_raises_rpc_error(-4, "cannot start again", saved.pqsetstateful, True, PROMISE)
        assert_equal(state_of(shrincs_signature(node, self.spend(saved, saved_coins[1]))), None)
        saved.unloadwallet()

        self.log.info("The extended private keys of another wallet give none of its post-quantum keys, which come from its words")
        giver = self.stateful_wallet(node, "giver")
        giver_address = giver.pqgetnewaddress()
        giver_legacy = giver.getnewaddress()
        # What a copy of the giver's wallet file gives to whoever can compute a secp256k1 private key
        # from a public key: its master private key, and with it every key of its BIP 32 tree
        brought = [{"desc": d["desc"], "timestamp": "now", "active": True, "internal": d.get("internal", False)}
                   for d in giver.listdescriptors(True)["descriptors"] if d["active"]]
        giver_coins = self.fund(giver_address, 3)
        node.createwallet("keys_only", blank=True)
        keys_only = node.get_wallet_rpc("keys_only")
        taker = self.stateful_wallet(node, "taker")
        taker_address = taker.pqgetnewaddress()
        taker_coins = self.fund(taker_address, 1)
        taker_own = [{"desc": d["desc"], "timestamp": "now", "active": True, "internal": d.get("internal", False)}
                     for d in taker.listdescriptors(True)["descriptors"] if d["active"]]
        for wallet in (keys_only, taker):
            assert all(r["success"] for r in wallet.importdescriptors(brought))
            assert_equal(wallet.getaddressinfo(giver_legacy)["ismine"], True)
            assert_equal(wallet.getaddressinfo(giver_address)["ismine"], False)
            raw = wallet.createrawtransaction([giver_coins[1]], {self.dest: Decimal("1.99")})
            assert_equal(wallet.signrawtransactionwithwallet(raw)["complete"], False)
        # A wallet with those keys and no words makes no post-quantum address at all
        assert_raises_rpc_error(-12, "derive from the wallet's mnemonic", keys_only.pqgetnewaddress)
        assert_raises_rpc_error(-4, "", keys_only.pqsetstateful, True, PROMISE)
        # A wallet that was told about its own seed and now has other keys in front of it finds
        # its seed by the identifier that its post-quantum records name, in the descriptors
        # that are no longer active: it signs for its coins, and the addresses it hands out and
        # the ones it makes are its own and never the giver's
        assert_equal(state_of(shrincs_signature(node, self.spend(taker, taker_coins[0]))), 0)
        handed_out = [taker.pqgetnewaddress() for _ in range(8)]
        assert giver_address not in handed_out and not set(handed_out) & {giver.pqgetnewaddress() for _ in range(8)}
        info = taker.pqgetwalletinfo()
        assert_equal((info["key_scheme_makes_addresses"], info["stateful_allowed"], "cannot_sign" in info), (True, True, False))
        assert not any("seed" in warning for warning in info["warnings"]), info["warnings"]
        # (the last of them was made after the other keys came)
        (made_after,) = self.fund(handed_out[-1], 1)
        assert_equal(state_of(shrincs_signature(node, self.spend(taker, made_after))), None)
        assert_equal([(u["spendable"], "not_spendable_reason" in u) for u in taker.listunspent() if u["address"] == taker_address], [(True, False)])
        taker.unloadwallet()
        node.loadwallet("taker")
        assert_equal(state_of(shrincs_signature(node, self.spend(taker, taker_coins[0], fee=Decimal("0.02")))), 1)
        assert all(r["success"] for r in taker.importdescriptors(taker_own))
        assert_equal(taker.pqgetwalletinfo()["stateful_allowed"], True)
        assert_equal(state_of(shrincs_signature(node, self.spend(taker, taker_coins[0], fee=Decimal("0.03")))), 2)
        assert_equal(state_of(shrincs_signature(node, self.spend(giver, giver_coins[0]))), 0)
        giver.unloadwallet()
        taker.unloadwallet()
        keys_only.unloadwallet()

        self.another_descriptor_of_the_same_seed(node)
        self.coins_the_wallet_cannot_sign_for(node)

        self.log.info("Fees for many inputs from one address, also where its states run out")
        fees = self.stateful_wallet(node, "fees")
        for burn, inputs in ((0, 18), (247, 18), (255, 1)):
            fee_address = fees.pqgetnewaddress()
            fee_coins = self.fund(fee_address, inputs + 1, 1)
            self.burn_states(fees, fee_coins[0], burn, 1)
            # A transaction that is signed as soon as its fee is known pays for exactly the
            # signatures it gets: the last states cost what they cost, and what goes past the
            # last state costs a stateless signature
            sent = fees.send(outputs={self.dest: Decimal(inputs) / 2}, options={"inputs": fee_coins[1:], "add_inputs": False, "fee_rate": 1, "add_to_wallet": False})
            size = node.decoderawtransaction(sent["hex"])["vsize"]
            fee = self.fee_of(node, sent["hex"], inputs)
            self.log.info(f"  state {burn}, {inputs} inputs: {size} virtual bytes, fee {fee} duffs")
            assert_equal(node.testmempoolaccept([sent["hex"]])[0]["allowed"], True)
            assert_equal(fee, size)
            states = [state_of(shrincs_signature(node, sent["hex"], i)) for i in range(inputs)]
            assert_equal(sorted(s for s in states if s is not None), list(range(burn, min(burn + inputs, 256))))
            assert_equal(sum(1 for s in states if s is None), max(0, burn + inputs - 256))
        # A transaction that is funded now and signed later may be signed after others. Its fee
        # allows for eight states that others take in between, 128 bytes for each input.
        fee_address = fees.pqgetnewaddress()
        fee_coins = self.fund(fee_address, 5, 1)
        raw = fees.createrawtransaction(fee_coins[:3], {self.dest: 2})
        funded = fees.fundrawtransaction(raw, {"add_inputs": False, "fee_rate": 1})
        for coin in fee_coins[3:]:
            node.sendrawtransaction(self.spend(fees, coin, 1))
        signed = fees.signrawtransactionwithwallet(funded["hex"])
        assert signed["complete"]
        size = node.decoderawtransaction(signed["hex"])["vsize"]
        fee = self.fee_of(node, signed["hex"], 3)
        assert_equal(sorted(state_of(shrincs_signature(node, signed["hex"], i)) for i in range(3)), [2, 3, 4])
        assert_greater_than(fee + 1, size)
        assert_greater_than(size + 3 * 128 + 1, fee)
        assert_equal(node.testmempoolaccept([signed["hex"]])[0]["allowed"], True)
        self.generate(node, 1)
        fees.unloadwallet()

        self.one_state_for_each_signature_sent(node)
        self.stateless_while_behind_the_chain(node, other)
        self.twins_that_spend_the_same_coin(node, other)
        self.a_second_signer_seen_at_a_state_of_its_own(node, other)
        self.nothing_a_peer_sends_keeps_a_second_signer_from_the_wallet(node, other)
        self.a_valid_spend_is_looked_at_once(node)
        self.no_peer_can_tell_which_node_holds_an_address(node, other)
        self.a_second_signer_that_spends_what_this_wallet_never_saw(node, other)
        self.a_scan_with_block_filters_finds_post_quantum_payments(node, other)
        self.a_key_made_late_signs_stateless_until_the_chain_was_looked_through(node, other)
        self.a_second_signer_seen_only_in_a_block(node, other)
        self.stateless_until_peers_have_shown_the_tip(node, other)
        self.a_refused_load_changes_nothing(node, pruned)

        self.log.info("A copy of the whole data directory is what the wallet cannot see: both sign with state 0")
        twin = self.stateful_wallet(node, "twin")
        twin_address = twin.pqgetnewaddress()
        twin_coins = self.fund(twin_address, 5)
        second_address = twin.pqgetnewaddress()
        second_coins = self.fund(second_address, 2)
        elsewhere_address = twin.pqgetnewaddress()
        self.fund(elsewhere_address, 1)
        self.sync_blocks()
        node.unloadwallet("twin")
        self.copy_to_other_datadir("twin")
        node.loadwallet("twin")
        other.loadwallet("twin")
        other_twin = other.get_wallet_rpc("twin")
        assert_equal(twin.pqgetwalletinfo()["stateful_allowed"], True)
        assert_equal(other_twin.pqgetwalletinfo()["stateful_allowed"], True)
        self.disconnect_nodes(0, 1)
        from_here = self.spend(twin, twin_coins[0])
        from_there = self.spend(other_twin, twin_coins[1])
        assert_equal(state_of(shrincs_signature(node, from_here)), 0)
        assert_equal(state_of(shrincs_signature(node, from_there)), 0)
        node.sendrawtransaction(from_here)
        other.sendrawtransaction(from_there)
        # The same at a second address, whose two coins both go
        second_here = self.spend(twin, second_coins[0])
        second_there = self.spend(other_twin, second_coins[1])
        node.sendrawtransaction(second_here)
        other.sendrawtransaction(second_there)

        self.log.info("Each learns of the other from its signature, and moves the coins of that address")
        self.connect_nodes(0, 1)
        other.sendrawtransaction(from_here)
        node.sendrawtransaction(from_there)
        other.sendrawtransaction(second_here)
        node.sendrawtransaction(second_there)
        for wallet in (twin, other_twin):
            self.wait_until(lambda: wallet.pqgetwalletinfo()["stateful_allowed"] is False)
            info = wallet.pqgetwalletinfo(True)
            assert "another wallet signs with this seed" in info["stateful_ended"]
            reused = [a["address"] for a in info["addresses"] if a.get("shrincs_reused")]
            assert_equal(sorted(reused), sorted([twin_address, second_address]))
            assert_equal(len(info["warnings"]), 3)
            assert twin_address in info["warnings"][0]
            assert second_address in info["warnings"][1]
            # The three coins that were left at the address are on their way to a new one
            self.wait_until(lambda: wallet.listunspent(0, 9999999, [twin_address]) == [])
            assert_equal(wallet.pqsweepreused(), [])
        # The two wallets moved the same coins. Whichever transaction is mined, the coins are
        # at an address of this seed that no stateful signature was ever made for.
        self.generate(node, 1, sync_fun=self.sync_blocks)
        for wallet, wallet_node in ((twin, node), (other_twin, other)):
            assert_equal(wallet.listunspent(0, 9999999, [twin_address]), [])
            moved = [u for u in wallet.listunspent(1) if u["amount"] > 5]
            assert_equal(len(moved), 1)
            assert moved[0]["address"] not in (twin_address, second_address, elsewhere_address)
            sweep = wallet.gettransaction(moved[0]["txid"])["hex"]
            assert_equal(len(wallet_node.decoderawtransaction(sweep)["vin"]), 3)
            assert all(state_of(shrincs_signature(wallet_node, sweep, i)) is None for i in range(3))
            # Coins at the wallet's other addresses stay where they are, and are spent statelessly
            assert_equal(len(wallet.listunspent(1, 9999999, [elsewhere_address])), 1)
        # A payment that still arrives at the address is moved as well
        late = self.fund(twin_address, 1)[0]
        self.sync_blocks()
        for wallet in (twin, other_twin):
            self.wait_until(lambda: wallet.gettransaction(late["txid"])["confirmations"] > 0)
            self.wait_until(lambda: wallet.listunspent(0, 9999999, [twin_address]) == [])
            assert_equal(wallet.gettxout(late["txid"], late["vout"], True), None)
        # A coin too small to pay for its own move stays, and does not keep the wallet from
        # moving what arrives at another reused address afterwards
        self.generate(node, 1, sync_fun=self.sync_blocks)
        # (a stateless spend of it is 1,579 virtual bytes)
        dust = self.fund(twin_address, 1, Decimal("0.00001"))[0]
        self.sync_blocks()
        for wallet in (twin, other_twin):
            self.wait_until(lambda: wallet.gettransaction(dust["txid"])["confirmations"] > 0)
        late = self.fund(second_address, 1)[0]
        self.sync_blocks()
        for wallet in (twin, other_twin):
            self.wait_until(lambda: wallet.gettransaction(late["txid"])["confirmations"] > 0)
            self.wait_until(lambda: wallet.listunspent(0, 9999999, [second_address]) == [])
            assert_equal([u["txid"] for u in wallet.listunspent(0, 9999999, [twin_address])], [dust["txid"]])

        self.log.info("The user was told, where a daemon can tell: on its standard error")
        for n in (node, other):
            n.stderr.seek(0)
            told = n.stderr.read().decode()
            assert "sign on the stateless path from now on" in told
            assert f'Wallet "twin": Two different messages were signed with SHRINCS state 0 of {twin_address}' in told
            n.stderr.seek(0)
            n.stderr.truncate()


if __name__ == '__main__':
    PQStatefulWalletTest().main()
