#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Where a collateral may be paid is restricted with the consent of the key that controls the
coins, once: a masternode's first withdrawal address comes with a message signature of the
collateral's key that names the lattice owner key which decides from then on.

Somebody who holds only the masternode's ECDSA owner key (a hosting service, malware on the
wallet that keeps it) forges nothing and gets nothing he did not have: he can give the
masternode a lattice owner key of his, as he could change its payout address, and the holder of
the collateral spends the coins or replaces the registration as it always could."""

from base64 import b64decode
from types import SimpleNamespace

from test_framework.pqmn import (
    NoClockJumpInFlight,
    PqKey,
    PqMasternode,
    ROLE_OWNER,
    assert_rejected,
    block_with,
    consent_message,
    owner_update_raw,
    register_external,
    setup_wallets,
    spend_collaterals,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PQMN_HEIGHT = 130
NO_CONSENT = "bad-protx-pq-withdrawal-consent"


class PqmnConsentTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[f"-pqmnactivationheight={PQMN_HEIGHT}"]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def bury(self, txid):
        self.bury_tx(self.nodes[0], txid)

    def mine(self, raw_tx):
        """A transaction that pays no fee, in a block of its own"""
        assert_equal(self.nodes[0].submitblock(block_with(self.nodes[0], raw_tx)), None)

    def replacement(self, mn):
        """A registration on the collateral of `mn`, signed with its key"""
        bank = self.bank
        fee_address = bank.getnewaddress()
        self.bury(bank.sendtoaddress(fee_address, 1))
        return (bank, mn.collateral_txid, mn.collateral_vout, mn.collateral_wif, mn.service, bank.getnewaddress(),
                bank.bls("generate")["public"], bank.getnewaddress(), bank.getnewaddress(), fee_address)

    def run_test(self):
        node = self.nodes[0]
        self.bank, wallet = setup_wallets(self, node)
        bank = self.bank
        self.generate(node, PQMN_HEIGHT - node.getblockcount() + 1)
        assert node.getdeploymentinfo()["deployments"]["pqmn"]["active"]

        self.log.info("The holder of the ECDSA owner key alone: the wallet has that key and not the collateral's")
        hostage = PqMasternode(self, bank, wallet, 21001)
        replaced = PqMasternode(self, bank, wallet, 21002)
        taker_key = PqKey(node, ROLE_OWNER)
        taker_address = wallet.getnewaddress()
        self.log.info("... gets no withdrawal address of his into the bootstrap")
        assert_raises_rpc_error(-8, "needs the consent of its collateral's key", hostage.pq_register,
                                {"owner": taker_key.seed}, taker_address, consent="")
        own_signature = wallet.signmessage(hostage.owner_address, wallet.protx("pq_withdrawal_consent", hostage.pro_tx_hash,
                                                                              taker_key.key_id_hex)["signMessage"])
        assert_raises_rpc_error(-8, "collateralSig is not a signature of the key of", hostage.pq_register,
                                {"owner": taker_key.seed}, taker_address, consent=own_signature)
        self.log.info("... can give the masternode a lattice owner key of his, as he could change its payout address")
        for mn in (hostage, replaced):
            self.bury(mn.pq_register({"owner": taker_key.seed}))
            assert_equal(mn.state(node)["pq"]["ownerKeyId"], taker_key.key_id_hex)
            assert "no predefined withdrawal address" in " ".join(mn.warnings)
        self.log.info("... and with that key gets no address either: not without a consent, not with one he signs himself")
        assert_raises_rpc_error(-8, "needs the consent of its collateral's key", hostage.pq_set_withdrawal_address,
                                taker_key.seed, taker_address, consent="")
        for consent in ("", own_signature):
            assert_rejected(node, owner_update_raw(node, bank, hostage, taker_key, lock_address=taker_address, fee=100000,
                                                   consent=consent), NO_CONSENT)
        assert_equal(hostage.state(node)["pq"]["withdrawalAddressSet"], False)

        self.log.info("The holder of the collateral takes its coins back ...")
        holder_address = bank.getnewaddress()
        txid = node.sendrawtransaction(spend_collaterals(bank, [hostage], {holder_address: 1000}))
        self.bury(txid)
        assert not hostage.listed(node)
        assert_equal(node.gettxout(txid, 0)["scriptPubKey"]["address"], holder_address)
        self.log.info("... or replaces the registration with the collateral's key, as it always could")
        new_pro_tx_hash = register_external(*self.replacement(replaced))
        self.bury(new_pro_tx_hash)
        assert not replaced.listed(node)
        assert_equal(node.protx("info", new_pro_tx_hash)["collateralHash"], replaced.collateral_txid)
        assert "pq" not in node.protx("info", new_pro_tx_hash)["state"]

        self.log.info("A consent is the collateral key's, for this masternode, these coins and this owner key")
        mn = PqMasternode(self, bank, wallet, 21003)
        other = PqMasternode(self, bank, wallet, 21004)
        owner_key = PqKey(node, ROLE_OWNER)
        self.bury(mn.pq_register({"owner": owner_key.seed}))
        self.bury(other.pq_register({"owner": owner_key.seed}))
        a1, a2, a3 = (wallet.getnewaddress() for _ in range(3))

        def sign(wif, pro_tx_hash=mn.pro_tx_hash, txid=mn.collateral_txid, vout=mn.collateral_vout, key_id=owner_key.key_id_hex):
            return bank.signmessagewithprivkey(wif, consent_message(pro_tx_hash, txid, vout, key_id))

        consent = sign(mn.collateral_wif)
        assert_equal(consent, mn.consent(owner_key.key_id_hex))
        for name, bad in (
            ("none", ""),
            ("by the key of another collateral", sign(other.collateral_wif)),
            ("for another masternode", sign(mn.collateral_wif, pro_tx_hash=other.pro_tx_hash)),
            ("for other coins", sign(mn.collateral_wif, txid=other.collateral_txid, vout=other.collateral_vout)),
            ("for another output of the transaction", sign(mn.collateral_wif, vout=mn.collateral_vout ^ 1)),
            ("for another owner key", sign(mn.collateral_wif, key_id=taker_key.key_id_hex)),
            ("of another masternode, whole", other.consent(owner_key.key_id_hex)),
        ):
            self.log.info(f"   {name}")
            assert_rejected(node, owner_update_raw(node, bank, mn, owner_key, lock_address=a1, fee=100000, consent=bad), NO_CONSENT)
        self.mine(owner_update_raw(node, bank, mn, owner_key, lock_address=a1, consent=consent))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], a1)
        self.sync_blocks()
        assert_equal(self.nodes[1].protx("info", mn.pro_tx_hash)["state"], mn.state(node))

        self.log.info("From then on the collateral's key decides nothing: replacement and spends elsewhere are refused")
        assert_raises_rpc_error(None, "bad-protx-pq-owned", register_external, *self.replacement(mn))
        assert_rejected(node, spend_collaterals(bank, [mn], {holder_address: 1000}), "bad-collateral-withdrawal-address")

        self.log.info("... and the owner key it named changes the address alone; a consent that is not needed is not accepted")
        assert_rejected(node, owner_update_raw(node, bank, mn, owner_key, lock_address=a2, fee=100000, consent=consent), NO_CONSENT)
        self.mine(owner_update_raw(node, bank, mn, owner_key, lock_address=a2))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], a2)

        self.log.info("A block that removes the address and sets one again needs the consent for the second")
        clear = owner_update_raw(node, bank, mn, owner_key, clear_lock=True)
        set_without = owner_update_raw(node, bank, mn, owner_key, lock_address=a3, consent="")
        assert_equal(node.submitblock(block_with(node, clear, set_without)), NO_CONSENT)
        self.mine(clear)
        assert_equal(mn.state(node)["pq"]["withdrawalAddressSet"], False)
        self.log.info("... which the key the consent names can use again: the coins' key said that this key decides")
        assert_rejected(node, owner_update_raw(node, bank, mn, owner_key, lock_address=a3, fee=100000, consent=""), NO_CONSENT)
        self.mine(owner_update_raw(node, bank, mn, owner_key, lock_address=a3, consent=consent))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], a3)

        self.log.info("A new owner key keeps the address it finds, and sets a first one only with a consent that names it")
        new_owner_key = PqKey(node, ROLE_OWNER)
        self.bury(mn.pq_register({"owner": new_owner_key.seed}, "", owner_key.seed))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], a3)
        self.mine(owner_update_raw(node, bank, mn, new_owner_key, lock_address=a1))
        self.mine(owner_update_raw(node, bank, mn, new_owner_key, clear_lock=True))
        assert_rejected(node, owner_update_raw(node, bank, mn, new_owner_key, lock_address=a2, fee=100000, consent=consent), NO_CONSENT)
        self.mine(owner_update_raw(node, bank, mn, new_owner_key, lock_address=a2, consent=mn.consent(new_owner_key.key_id_hex)))
        assert_equal(mn.state(node)["pq"]["withdrawalAddress"], a2)
        self.log.info("... and one transaction that brings the next owner key and a first address names that next key")
        self.mine(owner_update_raw(node, bank, mn, new_owner_key, clear_lock=True))
        third_key = PqKey(node, ROLE_OWNER)
        entry = third_key.entry(node, 1, bytes.fromhex(mn.pro_tx_hash)[::-1])
        assert_rejected(node, owner_update_raw(node, bank, mn, new_owner_key, keys=[entry], lock_address=a1, fee=100000,
                                               consent=mn.consent(new_owner_key.key_id_hex)), NO_CONSENT)
        self.mine(owner_update_raw(node, bank, mn, new_owner_key, keys=[entry], lock_address=a1))
        pq = mn.state(node)["pq"]
        assert_equal((pq["ownerKeyId"], pq["withdrawalAddress"]), (third_key.key_id_hex, a1))

        self.log.info("The bootstrap with an address: the owner's ECDSA key and the collateral's consent, in one transaction")
        both = PqMasternode(self, bank, wallet, 21005)
        both_key = PqKey(node, ROLE_OWNER)
        assert_raises_rpc_error(-8, "collateralSig is not a signature of the key of", both.pq_register, {"owner": both_key.seed}, a2,
                                consent=both.consent(taker_key.key_id_hex))
        self.bury(both.pq_register({"owner": both_key.seed}, a2))
        assert_equal(both.state(node)["pq"]["withdrawalAddress"], a2)
        assert_equal(len(b64decode(both.consent(both_key.key_id_hex))), 65)

        self.log.info("A collateral that is not at the address of one key gets no withdrawal address")
        multisig = bank.createmultisig(1, [bank.getaddressinfo(bank.getnewaddress())["pubkey"]])["address"]
        fee_address = bank.getnewaddress()
        self.bury(bank.sendtoaddress(fee_address, 1001))
        p2sh_mn = bank.protx("register_fund", multisig, ["127.0.0.1:21006"], bank.getnewaddress(), bank.bls("generate")["public"],
                             bank.getnewaddress(), 0, bank.getnewaddress(), fee_address)
        self.bury(p2sh_mn)
        p2sh_key = PqKey(node, ROLE_OWNER)
        fee_address = bank.getnewaddress()
        self.bury(bank.sendtoaddress(fee_address, 1))
        self.bury(bank.protx("pq_register", p2sh_mn, {"owner": p2sh_key.seed}, "", "", fee_address)["txid"])
        assert_raises_rpc_error(-8, "not at the address of one key", bank.protx, "pq_set_withdrawal_address", p2sh_mn, p2sh_key.seed, a1)
        assert_raises_rpc_error(-8, "not at the address of one key", bank.protx, "pq_withdrawal_consent", p2sh_mn, p2sh_key.key_id_hex)
        p2sh = SimpleNamespace(pro_tx_hash=p2sh_mn, state=lambda n: n.protx("info", p2sh_mn)["state"])
        assert_rejected(node, owner_update_raw(node, bank, p2sh, p2sh_key, lock_address=a1, fee=100000, consent=consent),
                        "bad-protx-pq-withdrawal-collateral")

        self.sync_blocks()
        assert_equal(self.nodes[1].getbestblockhash(), node.getbestblockhash())


if __name__ == '__main__':
    PqmnConsentTest().main()
