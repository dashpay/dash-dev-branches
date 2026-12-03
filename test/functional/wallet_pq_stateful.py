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
signature, and move the coins of the key that signed twice.
"""

import shutil
import subprocess
from decimal import Decimal

from test_framework.messages import COIN
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

WINDOW = 10
PQ_ARGS = [f"-pqvbparams=pq:0:9999999999:0:{WINDOW}:8"]
PROMISE = "this is the only copy and it will never be restored from a copy"

SHRINCS_FIRST_SIG = 548
SHRINCS_LAST_STATEFUL_SIG = 4619
SHRINCS_STATELESS_SIG = 5777


def shrincs_signature(node, tx_hex, vin=0):
    """The SHRINCS signature of one input, without its hash type byte."""
    script_sig = node.decoderawtransaction(tx_hex)["vin"][vin]["scriptSig"]["hex"]
    elements = [op for op in CScript(bytes.fromhex(script_sig)) if isinstance(op, bytes)]
    return max(elements[:-2], key=len)[:-1]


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


class PQStatefulWalletTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 2
        self.extra_args = [PQ_ARGS, PQ_ARGS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def stateful_wallet(self, node, name):
        node.createwallet(name)
        wallet = node.get_wallet_rpc(name)
        assert_equal(wallet.pqsetstateful(True, PROMISE), True)
        return wallet

    def fund(self, address, count, amount=2):
        """Coins at the address, from the first node's default wallet. Returns their outpoints."""
        funder = self.nodes[0].get_wallet_rpc(self.default_wallet_name)
        outpoints = []
        for _ in range(count):
            txid = funder.sendtoaddress(address, amount)
            tx = funder.gettransaction(txid, True, True)["decoded"]
            outpoints.append({"txid": txid, "vout": next(o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == address)})
        self.generate(self.nodes[0], 1)
        return outpoints

    def spend(self, wallet, outpoint, amount=2):
        raw = wallet.createrawtransaction([outpoint], {self.dest: Decimal(amount) - Decimal("0.01")})
        signed = wallet.signrawtransactionwithwallet(raw)
        assert signed["complete"], signed
        return signed["hex"]

    def wallet_dir(self, node, name):
        return node.chain_path / name

    def run_test(self):
        node, other = self.nodes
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

        self.log.info("A seed that is brought in after the wallet was told is not the seed it was told for")
        giver = self.stateful_wallet(node, "giver")
        taker = self.stateful_wallet(node, "taker")
        brought = [{"desc": d["desc"], "timestamp": "now", "active": True, "internal": d.get("internal", False)}
                   for d in giver.listdescriptors(True)["descriptors"] if d["active"]]
        assert all(r["success"] for r in taker.importdescriptors(brought))
        shared_address = giver.pqgetnewaddress()
        assert_equal(taker.pqgetnewaddress(), shared_address)
        assert_equal(giver.pqgetwalletinfo()["stateful_allowed"], True)
        info = taker.pqgetwalletinfo(True)
        assert_equal(info["stateful_allowed"], False)
        assert "not the one stateful signing was turned on for" in info["stateful_ended"]
        assert all(a["shrincs_stateful_left"] == 0 for a in info["addresses"])
        shared_coins = self.fund(shared_address, 2)
        assert_equal(state_of(shrincs_signature(node, self.spend(giver, shared_coins[0]))), 0)
        assert_equal(state_of(shrincs_signature(node, self.spend(taker, shared_coins[1]))), None)
        assert_raises_rpc_error(-4, "cannot start again", taker.pqsetstateful, True, PROMISE)
        giver.unloadwallet()
        taker.unloadwallet()

        self.log.info("Fees for many inputs from one address, also where its states run out")
        fees = self.stateful_wallet(node, "fees")
        for burn, inputs in ((0, 18), (0, 20), (247, 12)):
            fee_address = fees.pqgetnewaddress()
            fee_coins = self.fund(fee_address, inputs + 1, 1)
            raw = fees.createrawtransaction([fee_coins[0]], {self.dest: Decimal("0.99")})
            for _ in range(burn):
                assert fees.signrawtransactionwithwallet(raw)["complete"]
            sent = fees.send(outputs={self.dest: inputs - 1}, options={"inputs": fee_coins[1:], "add_inputs": False, "fee_rate": 1, "add_to_wallet": False})
            decoded = node.decoderawtransaction(sent["hex"])
            fee = int((Decimal(inputs) - sum(Decimal(str(o["value"])) for o in decoded["vout"])) * COIN)
            self.log.info(f"  state {burn}, {inputs} inputs: {decoded['size']} bytes, fee {fee} duffs")
            assert_equal(node.testmempoolaccept([sent["hex"]])[0]["allowed"], True)
            assert_greater_than(fee + 1, decoded["size"])
            # Not much more either: the estimate allows 128 bytes per input for signatures made
            # in between, and takes an input for stateless where that allowance passes the last state
            assert_greater_than(decoded["size"] + (140 if burn + inputs + 8 <= 256 else 1300) * inputs, fee)
            states = [state_of(shrincs_signature(node, sent["hex"], i)) for i in range(inputs)]
            assert_equal(sorted(s for s in states if s is not None), list(range(burn, min(burn + inputs, 256))))
            assert_equal(sum(1 for s in states if s is None), max(0, burn + inputs - 256))
        fees.unloadwallet()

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
        shutil.copytree(self.wallet_dir(node, "twin"), self.wallet_dir(other, "twin"))
        (other.chain_path / "pqpermits").mkdir(exist_ok=True)
        for permit in (node.chain_path / "pqpermits").iterdir():
            shutil.copy(permit, other.chain_path / "pqpermits" / permit.name)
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
        dust = self.fund(twin_address, 1, Decimal("0.00003"))[0]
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
        for n in self.nodes:
            n.stderr.seek(0)
            told = n.stderr.read().decode()
            assert "sign on the stateless path from now on" in told
            assert f'Wallet "twin": Two different messages were signed with SHRINCS state 0 of {twin_address}' in told
            n.stderr.seek(0)
            n.stderr.truncate()


if __name__ == '__main__':
    PQStatefulWalletTest().main()
