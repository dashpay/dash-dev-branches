#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The heights of the pqmn deployment: before the activation height nothing of it is valid,
also after a reorganisation back across it; from the registration height a registration
carries the keys; at the deadline masternodes without them are banned until they have them."""

from test_framework.messages import COIN, CProRegTx, CTxOut, tx_from_hex
from test_framework.pqmn import (
    NoClockJumpInFlight,
    ANCHOR_REGISTRATION,
    PqKey,
    PqMasternode,
    ROLE_OPERATOR,
    ROLE_OWNER,
    ROLE_VOTING,
    TX_TYPE_PROREG,
    assert_rejected,
    owner_update_raw,
    registration_anchor,
    ser_proregtx_pq_section,
    setup_wallets,
    take_coin,
)
from test_framework.address import address_to_scriptpubkey
from test_framework.script import hash160
from test_framework.test_node import ErrorMatch
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ACTIVATION_HEIGHT = 140
REGISTRATION_HEIGHT = 155
# Regtest's longest-lived quorum type (rotation, 24 blocks a cycle) lives 144 blocks: from that
# many blocks before the deadline a masternode without keys is selected for no new quorum
QUORUM_LIFE = 144
SELECTION_HEIGHT = 170
DEADLINE_HEIGHT = SELECTION_HEIGHT + QUORUM_LIFE


class PqmnActivationTest(NoClockJumpInFlight, DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[
            f"-pqmnactivationheight={ACTIVATION_HEIGHT}",
            f"-pqmnregheight={REGISTRATION_HEIGHT}",
            f"-pqmndeadlineheight={DEADLINE_HEIGHT}",
        ]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def bury(self, txid):
        self.bury_tx(self.nodes[0], txid)

    def mine_to(self, height):
        node = self.nodes[0]
        assert node.getblockcount() <= height
        self.generate(node, height - node.getblockcount())

    def registration_with_keys(self, keys):
        """A registration with its own collateral and a section of lattice keys, made here"""
        node, bank = self.nodes[0], self.bank
        coins = [take_coin(bank) for _ in range(3)]
        tx = tx_from_hex(bank.createrawtransaction([{"txid": c["txid"], "vout": c["vout"]} for c in coins],
                                                   {bank.getnewaddress(): 1000}))
        tx.vout.append(CTxOut(int(sum(c["amount"] for c in coins) * COIN) - 1000 * COIN - 100000,
                              address_to_scriptpubkey(bank.getrawchangeaddress())))
        payload = CProRegTx(collateralIndex=0, port=22000 + len(keys),
                            keyIDOwner=hash160(bytes.fromhex(bank.getaddressinfo(bank.getnewaddress())["pubkey"])),
                            pubKeyOperator=bytes.fromhex(bank.bls("generate")["public"]),
                            keyIDVoting=hash160(bytes.fromhex(bank.getaddressinfo(bank.getnewaddress())["pubkey"])),
                            scriptPayout=address_to_scriptpubkey(bank.getnewaddress()))
        payload.set_inputs_hash(tx)
        anchor = registration_anchor(payload.keyIDOwner, payload.pubKeyOperator, payload.keyIDVoting)
        tx.nVersion = 3
        tx.nType = TX_TYPE_PROREG
        tx.vExtraPayload = payload.serialize()
        if keys:
            tx.vExtraPayload += ser_proregtx_pq_section([key.entry(node, ANCHOR_REGISTRATION, anchor) for key in keys])
        signed = bank.signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"]
        return signed["hex"]

    def run_test(self):
        node = self.nodes[0]
        self.bank, wallet = setup_wallets(self, node)
        bank = self.bank
        owner_key, voting_key, operator_key = (PqKey(node, role) for role in (ROLE_OWNER, ROLE_VOTING, ROLE_OPERATOR))

        self.log.info("Before the activation height: no ProUpPqTx, no registration with keys, in the mempool or in a block")
        info = node.getdeploymentinfo()["deployments"]["pqmn"]
        assert_equal((info["type"], info["height"], info["active"]), ("buried", ACTIVATION_HEIGHT, False))
        assert_equal((info["registration_height"], info["selection_height"], info["deadline_height"]),
                     (REGISTRATION_HEIGHT, SELECTION_HEIGHT, DEADLINE_HEIGHT))
        early = PqMasternode(self, bank, wallet, 21001)
        plain = PqMasternode(self, bank, wallet, 21002)
        assert node.getblockcount() < ACTIVATION_HEIGHT - 4
        early_address = bank.getnewaddress()
        assert_rejected(node, owner_update_raw(node, bank, early, owner_key, lock_address=early_address, fee=100000,
                                               consent=early.sign_consent(early_address)), "bad-txns-type")
        assert_rejected(node, self.registration_with_keys([voting_key]), "bad-protx-payload")
        assert_rejected(node, self.registration_with_keys([owner_key, voting_key, operator_key]), "bad-txns-payload-oversize")
        assert_raises_rpc_error(None, "bad-tx-type-check", early.pq_register, {"owner": owner_key.seed})

        self.log.info("The block at the activation height is the first that can have them")
        self.mine_to(ACTIVATION_HEIGHT - 2)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqmn"]["active"], False)
        assert_raises_rpc_error(None, "bad-tx-type-check", early.pq_register, {"owner": owner_key.seed})
        self.mine_to(ACTIVATION_HEIGHT - 1)
        assert_equal(node.getdeploymentinfo()["deployments"]["pqmn"]["active"], True)
        bootstrap = early.pq_register({"owner": owner_key.seed, "voting": voting_key.seed})
        raw_bootstrap = node.getrawtransaction(bootstrap)
        self.bury(bootstrap)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT)
        assert_equal(early.state(node)["pq"]["ownerKeyId"], owner_key.key_id_hex)

        self.log.info("A reorganisation back across the activation height takes them out of the mempool again")
        before_activation = node.getblockhash(ACTIVATION_HEIGHT - 1)
        node.invalidateblock(before_activation)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 2)
        assert bootstrap not in node.getrawmempool()
        assert "pq" not in early.state(node)
        assert_raises_rpc_error(-26, "bad-txns-payload-oversize", node.sendrawtransaction, raw_bootstrap)
        node.reconsiderblock(before_activation)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT)
        assert_equal(early.state(node)["pq"]["ownerKeyId"], owner_key.key_id_hex)
        self.sync_all()

        self.log.info("Until the registration height a registration needs no keys; from it, all three")
        late = PqMasternode(self, bank, wallet, 21003)
        assert "pq" not in late.state(node)
        self.mine_to(REGISTRATION_HEIGHT - 2)
        assert_equal(node.testmempoolaccept([self.registration_with_keys([])])[0]["allowed"], True)
        self.mine_to(REGISTRATION_HEIGHT - 1)
        assert_rejected(node, self.registration_with_keys([]), "bad-protx-pq-keys-required")
        assert_rejected(node, self.registration_with_keys([owner_key, voting_key]), "bad-protx-pq-keys-required")
        keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        keyless = PqMasternode.__new__(PqMasternode)
        assert_raises_rpc_error(None, "bad-protx-pq-keys-required", PqMasternode.__init__, keyless, self, bank, wallet, 21009)
        complete = PqMasternode(self, bank, wallet, 21004, {role: key.seed for role, key in keys.items()})
        assert node.getblockcount() < SELECTION_HEIGHT - 8

        self.log.info("From the selection height a masternode without every key is valid, and is not selected for new quorums: "
                      "the simplified list has it as not valid")
        self.bury(early.pq_register({"operator": operator_key.seed}, "", owner_key.seed))
        status = node.protx("pq_status")
        assert_equal((status["total"], status["valid"], status["fullSet"], status["validFullSet"], status["validFullSetRegular"]),
                     (4, 4, 2, 2, 2))

        def simplified(height):
            diff = node.protx("diff", 1, height)
            return {entry["proRegTxHash"]: entry["isValid"] for entry in diff["mnList"]}

        self.mine_to(SELECTION_HEIGHT - 1)
        for mn in (early, plain, late, complete):
            assert "quorumExcluded" not in mn.state(node).get("pq", {})
        assert all(simplified(SELECTION_HEIGHT - 1)[mn.pro_tx_hash] for mn in (early, plain, late, complete))
        self.mine_to(SELECTION_HEIGHT)
        for mn, excluded in ((early, False), (complete, False), (plain, True), (late, True)):
            assert_equal(mn.state(node)["PoSeBanHeight"], -1)
            assert_equal(mn.state(node).get("pq", {}).get("quorumExcluded", False), excluded)
            assert_equal(simplified(SELECTION_HEIGHT)[mn.pro_tx_hash], not excluded)
        assert_equal(node.masternode("count")["enabled"], 4)
        self.log.info("... until it has its keys, from the block that gives it the last one")
        late_keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        self.bury(late.pq_register({"owner": late_keys["owner"].seed, "voting": late_keys["voting"].seed}))
        assert_equal(late.state(node)["pq"]["quorumExcluded"], True)
        txid = late.pq_register({"operator": late_keys["operator"].seed}, "", late_keys["owner"].seed)
        self.bury(txid)
        assert "quorumExcluded" not in late.state(node)["pq"]
        assert_equal(simplified(node.getblockcount())[late.pro_tx_hash], True)
        self.log.info("... and again if it loses one: the owner appoints another operator")
        late.bls = wallet.bls("generate")
        self.bury(wallet.protx("update_registrar", late.pro_tx_hash, late.bls["public"], "", "", late.fee_address, True,
                               late_keys["owner"].seed))
        assert_equal(late.state(node)["pq"]["quorumExcluded"], True)

        self.log.info("At the deadline a masternode without every key is banned; with every key it is not")
        self.mine_to(DEADLINE_HEIGHT - 1)
        for mn in (early, plain, complete):
            assert_equal(mn.state(node)["PoSeBanHeight"], -1)
        self.mine_to(DEADLINE_HEIGHT)
        for mn in (early, complete):
            assert_equal(mn.state(node)["PoSeBanHeight"], -1)
        assert_equal(plain.state(node)["PoSeBanHeight"], DEADLINE_HEIGHT)
        # `late` was banned when its operator was replaced, as a masternode always is
        assert late.state(node)["PoSeBanHeight"] < DEADLINE_HEIGHT
        status = node.protx("pq_status")
        assert_equal((status["total"], status["valid"], status["fullSet"], status["validFullSet"]), (4, 2, 2, 2))

        self.log.info("An update of the service does not revive it while a key is missing")
        self.bury(wallet.protx("update_service", plain.pro_tx_hash, [plain.service], plain.bls["secret"], "", plain.fee_address))
        assert_equal(plain.state(node)["PoSeBanHeight"], DEADLINE_HEIGHT)
        plain_keys = {"owner": PqKey(node, ROLE_OWNER), "voting": PqKey(node, ROLE_VOTING), "operator": PqKey(node, ROLE_OPERATOR)}
        self.bury(plain.pq_register({"owner": plain_keys["owner"].seed, "voting": plain_keys["voting"].seed}))
        self.bury(wallet.protx("update_service", plain.pro_tx_hash, [plain.service], plain.bls["secret"], "", plain.fee_address))
        assert_equal(plain.state(node)["PoSeBanHeight"], DEADLINE_HEIGHT)
        self.log.info("... and does with all of them")
        self.bury(plain.pq_register({"operator": plain_keys["operator"].seed}, "", plain_keys["owner"].seed))
        assert_equal(plain.state(node)["PoSeBanHeight"], DEADLINE_HEIGHT)
        self.bury(wallet.protx("update_service", plain.pro_tx_hash, [plain.service], plain.bls["secret"], "", plain.fee_address,
                               True, plain_keys["operator"].seed))
        assert_equal(plain.state(node)["PoSeBanHeight"], -1)
        assert_equal(plain.state(node)["PoSeRevivedHeight"], node.getblockcount())
        assert late.state(node)["PoSeBanHeight"] < DEADLINE_HEIGHT

        self.log.info("A node that validates the chain anew bans and revives the same masternodes")

        def listing(n):
            return {entry["proTxHash"]: entry["state"] for entry in n.protx("list", "registered", True)}

        self.sync_all()
        expected = listing(node)
        assert_equal(listing(self.nodes[1]), expected)
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(listing(self.nodes[1]), expected)

        self.log.info("A data directory with the state of these rules is not opened without them, or with them from another height")
        self.stop_node(1)
        other = self.nodes[1]
        for args in ([], [f"-pqmnactivationheight={ACTIVATION_HEIGHT + 1}", f"-pqmnregheight={REGISTRATION_HEIGHT}",
                          f"-pqmndeadlineheight={DEADLINE_HEIGHT}"], ["-vbparams=pqmn:0:999999999999"]):
            other.assert_start_raises_init_error(
                extra_args=args, match=ErrorMatch.PARTIAL_REGEX,
                expected_msg=f"written with the pqmn deployment active \\(activation height {ACTIVATION_HEIGHT}\\)")
        self.start_node(1)
        assert_equal(listing(self.nodes[1]), expected)


if __name__ == '__main__':
    PqmnActivationTest().main()
