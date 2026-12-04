#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What somebody who holds only the key of a masternode's collateral can do to a masternode
that has a lattice owner key: replace it, spend its collateral, eject it."""

from decimal import Decimal

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import COIN, CProRegTx, CTxOut, tx_from_hex
from test_framework.pqmn import (
    AUTH_PQ_OWNER,
    CProUpPqTx,
    LOCK_CLEAR,
    LOCK_SET,
    PqKey,
    PqMasternode,
    ROLE_OWNER,
    TX_TYPE_PROREG,
    TX_TYPE_PROUPPQ,
    hash_to_bytes,
    inputs_hash,
    make_special_tx,
    protx_message,
    register_external,
    setup_wallets,
    ser_proregtx_pq_section,
    sig_hash_proregtx,
)
from test_framework.address import address_to_scriptpubkey
from test_framework.script import CScript, hash160
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PQMN_HEIGHT = 130


class PqmnAttackerTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[f"-pqmnactivationheight={PQMN_HEIGHT}"]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def attacker_registration(self, mn):
        """A registration that names the collateral of `mn` and is signed with its key"""
        bank = self.bank
        fee_address = bank.getnewaddress()
        self.bury_tx(self.nodes[0], bank.sendtoaddress(fee_address, 1))
        return (mn.collateral_txid, mn.collateral_vout, mn.collateral_wif, mn.service, bank.getnewaddress(),
                bank.bls("generate")["public"], bank.getnewaddress(), bank.getnewaddress(), fee_address)

    def spend_collateral(self, mn, outputs, fee_input=True):
        """A transaction signed with the key of the collateral and, for what it adds, by the attacker's wallet"""
        node = self.bank
        inputs = [{"txid": mn.collateral_txid, "vout": mn.collateral_vout}]
        outputs = dict(outputs)
        if fee_input:
            coin = next(u for u in node.listunspent() if Decimal("1") < u["amount"] < Decimal("900"))
            inputs.append({"txid": coin["txid"], "vout": coin["vout"]})
            outputs[node.getrawchangeaddress()] = coin["amount"] - Decimal("0.001")
        raw = node.createrawtransaction(inputs, outputs)
        raw = node.signrawtransactionwithkey(raw, [mn.collateral_wif])["hex"]
        if fee_input:
            signed = node.signrawtransactionwithwallet(raw)
            assert signed["complete"]
            raw = signed["hex"]
        return raw

    def registration_on_collateral(self, mn, destination, sign_move=None):
        """A registration that spends the collateral of `mn` into its own collateral output at
        `destination`. sign_move(sig_hash) returns the move authorisation (key, signature)."""
        node = self.bank
        coin = next(u for u in node.listunspent() if Decimal("1") < u["amount"] < Decimal("900"))
        inputs = [{"txid": mn.collateral_txid, "vout": mn.collateral_vout}, {"txid": coin["txid"], "vout": coin["vout"]}]
        tx = tx_from_hex(node.createrawtransaction(inputs, {destination: 1000}))
        tx.vout.append(CTxOut(int(coin["amount"] * COIN) - 100000, address_to_scriptpubkey(node.getrawchangeaddress())))
        payload = CProRegTx(collateralIndex=0, port=int(mn.service.split(":")[1]) + 1000,
                            keyIDOwner=hash160(bytes.fromhex(node.getaddressinfo(node.getnewaddress())["pubkey"])),
                            pubKeyOperator=bytes.fromhex(node.bls("generate")["public"]),
                            keyIDVoting=hash160(bytes.fromhex(node.getaddressinfo(node.getnewaddress())["pubkey"])),
                            scriptPayout=address_to_scriptpubkey(node.getnewaddress()))
        payload.set_inputs_hash(tx)
        tx.nVersion = 3
        tx.nType = TX_TYPE_PROREG
        tx.vExtraPayload = payload.serialize()
        if sign_move is not None:
            tx.vExtraPayload += ser_proregtx_pq_section(None, *sign_move(sig_hash_proregtx(payload)))
        raw = node.signrawtransactionwithkey(tx.serialize().hex(), [mn.collateral_wif])["hex"]
        signed = node.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        return signed["hex"]

    def block_with(self, raw_tx):
        """A block on the tip with the transaction in it, as a miner who ignores the rules makes it"""
        node = self.nodes[0]
        bt = node.getblocktemplate()
        coinbase = create_coinbase(bt["height"])
        coinbase.vout = []
        mn_total = 0
        for payee in bt["masternode"]:
            coinbase.vout.append(CTxOut(payee["amount"], CScript(bytes.fromhex(payee["script"]))))
            mn_total += payee["amount"]
        miner_script = address_to_scriptpubkey(node.get_deterministic_priv_key().address)
        coinbase.vout.append(CTxOut(bt["coinbasevalue"] - mn_total, miner_script))
        coinbase.nVersion = 3
        coinbase.nType = 5
        coinbase.vExtraPayload = bytes.fromhex(bt["coinbase_payload"])
        coinbase.rehash()
        block = create_block(int(bt["previousblockhash"], 16), coinbase, ntime=bt["curtime"], version=bt["version"])
        for tx_obj in bt["transactions"]:
            tx = tx_from_hex(tx_obj["data"])
            if tx.nType == 6:
                block.vtx.append(tx)
        block.vtx.append(tx_from_hex(raw_tx))
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block.serialize().hex()

    def run_test(self):
        node = self.nodes[0]
        self.bank, wallet = setup_wallets(self, node)
        bank = self.bank
        self.generate(node, PQMN_HEIGHT - node.getblockcount() + 1)
        info = node.getdeploymentinfo()["deployments"]["pqmn"]
        assert_equal((info["type"], info["height"], info["active"]), ("buried", PQMN_HEIGHT, True))
        assert_equal((info["registration_height"], info["deadline_height"]), (-1, -1))

        self.log.info("Three masternodes: with the keys it always had, with a lattice owner key, and with a lock as well")
        plain = PqMasternode(self, bank, wallet, 21001)
        owned = PqMasternode(self, bank, wallet, 21002)
        locked = PqMasternode(self, bank, wallet, 21003)
        owned_key = PqKey(node, ROLE_OWNER)
        locked_key = PqKey(node, ROLE_OWNER)
        lock_address = wallet.getnewaddress()
        self.bury_tx(node, owned.pq_register({"owner": owned_key.seed}))
        self.bury_tx(node, locked.pq_register({"owner": locked_key.seed}, lock_address))
        assert "pq" not in plain.state(node)
        assert_equal(owned.state(node)["pq"]["ownerKeyId"], owned_key.key_id_hex)
        assert_equal(owned.state(node)["pq"]["collateralLocked"], False)
        assert_equal(locked.state(node)["pq"]["ownerKeyId"], locked_key.key_id_hex)
        assert_equal(locked.state(node)["pq"]["lockAddress"], lock_address)
        self.sync_all()
        assert_equal(self.nodes[1].protx("info", locked.pro_tx_hash)["state"], locked.state(node))

        self.log.info("Replace: a registration that names the collateral and is signed with its key")
        for mn in (owned, locked):
            assert_raises_rpc_error(None, "bad-protx-pq-owned", register_external, bank, *self.attacker_registration(mn))
            assert mn.listed(node)
        self.log.info("... which is how a masternode without a lattice owner key is taken over, as it always was")
        taken = register_external(bank, *self.attacker_registration(plain))
        self.bury_tx(node, taken)
        assert not plain.listed(node)
        assert_equal(node.protx("info", taken)["collateralHash"], plain.collateral_txid)

        self.log.info("Spend: the locked collateral goes to the address its owner committed, or nowhere")
        attacker_address = bank.getnewaddress()
        for outputs, fee_input in (
            ({attacker_address: Decimal("999.999")}, False),
            ({attacker_address: 1000}, True),
            ({lock_address: Decimal("999.999")}, False),
            ({lock_address: Decimal("999.9"), attacker_address: Decimal("0.1")}, True),
        ):
            raw = self.spend_collateral(locked, outputs, fee_input)
            assert_raises_rpc_error(-26, "bad-collateral-lock-dest", node.sendrawtransaction, raw)
            assert_equal(node.submitblock(self.block_with(raw)), "bad-collateral-lock-dest")
        assert locked.listed(node)

        self.log.info("Eject: a masternode of the attacker on the locked coins, at the committed address or not")
        attacker_key = PqKey(node, ROLE_OWNER)

        def by_attacker(sig_hash):
            message = protx_message(attacker_key.chain_id, ROLE_OWNER, TX_TYPE_PROREG, hash_to_bytes(locked.pro_tx_hash), sig_hash)
            return attacker_key.pubkey, attacker_key.sign(node, message)

        raw = self.registration_on_collateral(locked, lock_address)
        assert_raises_rpc_error(-26, "bad-protx-pq-move-auth", node.sendrawtransaction, raw)
        assert_equal(node.submitblock(self.block_with(raw)), "bad-protx-pq-move-auth")
        raw = self.registration_on_collateral(locked, lock_address, by_attacker)
        assert_raises_rpc_error(-26, "bad-protx-pq-auth", node.sendrawtransaction, raw)
        assert_equal(node.submitblock(self.block_with(raw)), "bad-protx-pq-auth")
        raw = self.registration_on_collateral(locked, attacker_address, by_attacker)
        assert_raises_rpc_error(-26, "bad-collateral-lock-dest", node.sendrawtransaction, raw)
        assert locked.listed(node)

        self.log.info("Keys and lock of the masternode are not the attacker's to change: with a lattice key of its own ...")
        for lock_op, script in ((LOCK_SET, address_to_scriptpubkey(attacker_address)), (LOCK_CLEAR, b"")):
            payload = CProUpPqTx(locked.pro_tx_hash, AUTH_PQ_OWNER, lock_op=lock_op, script_lock=script)

            def signed_payload(tx, payload=payload):
                payload.inputsHash = inputs_hash(tx)
                payload.sign_pq(node, attacker_key)
                return payload.serialize()

            raw = make_special_tx(bank, TX_TYPE_PROUPPQ, signed_payload)
            assert_raises_rpc_error(-26, "bad-protx-pq-auth", node.sendrawtransaction, raw)
            assert_equal(node.submitblock(self.block_with(raw)), "bad-protx-pq-auth")
        self.log.info("... or, having the owner's wallet with the ECDSA owner key as well, without the lattice key")
        assert_raises_rpc_error(-8, "its seed is needed to sign", locked.pq_register, {"owner": attacker_key.seed}, attacker_address)
        assert_raises_rpc_error(-8, "does not belong to the registered key id", locked.pq_lock, attacker_key.seed, attacker_address)
        assert_raises_rpc_error(-8, "does not belong to the registered key id", locked.pq_unlock, attacker_key.seed)
        assert_equal(locked.state(node)["pq"]["lockAddress"], lock_address)

        self.log.info("What is left to the attacker: the coins of a masternode without a lock, as it always was ...")
        self.bury_tx(node, node.sendrawtransaction(self.spend_collateral(owned, {attacker_address: 1000})))
        assert not owned.listed(node)

        self.log.info("... and to send a locked collateral whole to the address its owner chose, which ends the masternode")
        txid = node.sendrawtransaction(self.spend_collateral(locked, {lock_address: 1000}))
        self.bury_tx(node, txid)
        assert not locked.listed(node)
        assert_equal(node.gettxout(txid, 0)["scriptPubKey"]["address"], lock_address)
        assert_equal(node.gettxout(txid, 0)["value"], 1000)
        self.sync_all()
        assert_equal(self.nodes[1].getbestblockhash(), node.getbestblockhash())


if __name__ == '__main__':
    PqmnAttackerTest().main()
