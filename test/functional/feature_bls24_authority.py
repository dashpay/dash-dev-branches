#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a key or a quorum of BLS12-381 can still do once the quorums on BLS24-509 sign: nothing
that decides who is in those quorums.

Every action here is authorised by a signature of BLS12-381 or of secp256k1 that is genuine: the
transactions are signed while their signer still has the say and are held back, the messages are
signed by the quorum that used to hold the role. A forger of those curves could make the same.

  - a masternode with an operator key on BLS24-509 is operated with it alone, before the switch
    and after: service updates and revocations signed with the key of BLS12-381 are refused, and
    that key cannot replace the key on BLS24-509;
  - from the switch a masternode without such a key has no operator that can act for it, and its
    key of BLS12-381 cannot register one;
  - from the switch the owner, whose key is of secp256k1, registers a first key and no more: it
    neither replaces a registered key nor takes the masternode from its operator;
  - a Platform ban signed by the quorum of BLS12-381 bans no one from the switch on, one of the
    quorum on BLS24-509 does;
  - a masternode is known to its peers by its key on BLS24-509.
"""

import os

from feature_bls24_roles import (
    ACTIVATION_HEIGHT,
    Bls24RolesTest,
    LLMQ_TEST_PLATFORM,
    LLMQ_TEST_PLATFORM_BLS24,
    TESTDUMMY_NEVER,
    V24_HEIGHT,
)
from test_framework.messages import (
    COIN,
    NODE_BLOOM,
    NODE_NETWORK,
    hash256,
    msg_generic,
    msg_platformban,
    ser_string,
    ser_uint256,
    tx_from_hex,
)
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync

SIG_SIZE_BLS12_381 = 96
SIG_SIZE_BLS24_509 = 64
PUBKEY_SIZE_BLS24_509 = 256


class Bls24AuthorityTest(Bls24RolesTest):
    def set_test_params(self):
        self.set_asset_locks_test_params([
            f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0",
            f"-testactivationheight=pqai2@{ACTIVATION_HEIGHT}",
            "-llmqinstantsenddip0024bls24=none",
            # Two of three masternodes register a key
            "-bls24minkeypercent=60",
            TESTDUMMY_NEVER,
        ])

    def fund(self, node_wallet, node, count):
        """Addresses with a coin each, for the fees of provider transactions. A transaction that is
        held back keeps its coin: nothing else may spend it."""
        addresses = [node_wallet.getnewaddress() for _ in range(count)]
        node_wallet.sendmany("", {address: 1 for address in addresses})
        self.sync_mempools()
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        return addresses

    def hold(self, node_wallet, raw):
        tx = tx_from_hex(raw)
        node_wallet.lockunspent(False, [{"txid": format(txin.prevout.hash, '064x'), "vout": txin.prevout.n} for txin in tx.vin])
        return tx

    def mine(self, node, changed=(), nodes=None):
        """The mempool, with the masternodes whose key on BLS24-509 it sets, replaces or clears"""
        return self.mine_bls24_key_changes(changed, miner=node, nodes=nodes)

    def refused(self, node, tx, reason):
        """In the mempool and in a block"""
        assert_raises_rpc_error(-26, reason, node.sendrawtransaction, tx.serialize().hex())
        self.refused_in_block(node, tx, reason)

    def state(self, node, mn):
        return node.protx("info", mn.proTxHash)["state"]

    def platform_ban(self, target, quorum_type, quorum_hash, requested_height):
        """A ban of the masternode signed by a Platform quorum, the way Platform has one signed"""
        msg = msg_platformban()
        msg.protx_hash = int(target.proTxHash, 16)
        msg.requested_height = requested_height
        msg.quorum_hash = int(quorum_hash, 16)
        signed = ser_string(b"PlatformPoSeBan") + ser_uint256(msg.protx_hash) + requested_height.to_bytes(4, "little")
        request_id = hash256(signed)[::-1].hex()
        msg_hash = format(msg.calc_sha256(), '064x')
        signers = [mn for mn in self.mninfo if mn.evo]
        for mn in signers:
            mn.get_node(self).quorum("sign", quorum_type, request_id, msg_hash, quorum_hash)

        def recovered():
            self.bump_mocktime(1)
            return signers[0].get_node(self).quorum("hasrecsig", quorum_type, request_id, msg_hash)
        self.wait_until(recovered, timeout=60)
        msg.sig = bytes.fromhex(signers[0].get_node(self).quorum("getrecsig", quorum_type, request_id, msg_hash)["sig"])
        # "quorum verify" reads a signature by the curve of the quorum type
        assert self.nodes[0].quorum("verify", quorum_type, request_id, msg_hash, msg.sig.hex(), quorum_hash)
        return msg

    def run_test(self):
        node_wallet = self.nodes[0]
        node = self.nodes[1]
        self.set_sporks()
        for _ in range(2):
            self.dynamically_add_masternode(evo=True)
        outsider = self.dynamically_add_masternode(evo=False)
        evo_a, evo_b = [mn for mn in self.mninfo if mn.evo]

        old_platform_quorum = self.mine_two_member_quorum("llmq_test_platform", LLMQ_TEST_PLATFORM)
        self.activate_by_name("v24")
        self.activate_by_name("pqai2", expected_activation_height=ACTIVATION_HEIGHT)

        self.log.info("Signed while the keys of BLS12-381 still have the say, and held back")
        fees = self.fund(node_wallet, node, 24)
        held = {}
        # By the operator key of BLS12-381 of a masternode that is about to register a key on BLS24-509
        held["revoke_a"] = self.hold(node_wallet, node_wallet.protx("revoke", evo_a.proTxHash, evo_a.keyOperator, 1, fees[0], False))
        held["key_a_by_bls12"] = self.hold(node_wallet, node_wallet.protx(
            # type17
            "update_bls24_key", evo_a.proTxHash, node_wallet.bls24("generate")["secret"], evo_a.keyOperator, fees[1], False))
        # By the operator key of BLS12-381 of a masternode that never registers one
        held["service_outsider"] = self.hold(node_wallet, node_wallet.protx(
            "update_service", outsider.proTxHash, [f"127.0.0.3:{outsider.nodePort}"], outsider.keyOperator, "", fees[2], False))
        held["revoke_outsider"] = self.hold(node_wallet, node_wallet.protx(
            "revoke", outsider.proTxHash, outsider.keyOperator, 1, fees[3], False))
        held["key_outsider_by_bls12"] = self.hold(node_wallet, node_wallet.protx(
            # type17
            "update_bls24_key", outsider.proTxHash, node_wallet.bls24("generate")["secret"], outsider.keyOperator, fees[4], False))
        for tx in held.values():
            assert_equal(len(node_wallet.testmempoolaccept([tx.serialize().hex()])), 1)
            assert node_wallet.testmempoolaccept([tx.serialize().hex()])[0]["allowed"]
        assert_equal(len(held["revoke_a"].vExtraPayload), 2 + 32 + 2 + 32 + SIG_SIZE_BLS12_381)

        self.log.info("The two evo masternodes register operator keys on BLS24-509")
        # A registration gives a masternode none: its payload has no such field
        for mn in (evo_a, evo_b, outsider):
            assert "pubKeyOperatorBls24" not in self.state(node, mn)
        self.bls24_keys = {}
        self.test_one_masternode_per_key(node_wallet, node, evo_a, evo_b, outsider, fees)
        for mn in (evo_a, evo_b):
            assert_equal(self.state(node, mn)["pubKeyOperatorBls24"], self.bls24_keys[mn.proTxHash]["public"])
        assert "pubKeyOperatorBls24" not in self.state(node, outsider)
        self.restart_with_keys()

        self.test_registered_before_switch(node_wallet, node, evo_a, evo_b, held, fees)
        self.mine_quorums_for_switch(node)
        new_platform_quorum = node.quorum("list")["llmq_test_platform_bls24"][0]
        self.switch_height = self.decide_bls24_switch(node)
        # The Platform quorum of BLS12-381 signs until the switch: a ban for a height after it
        early_ban = self.platform_ban(evo_b, LLMQ_TEST_PLATFORM, old_platform_quorum, self.switch_height + 2)
        waiting = self.send_what_the_switch_refuses(node_wallet, evo_a, evo_b, held, fees)
        self.test_platform_ban_before_switch(node, evo_a, evo_b, old_platform_quorum)
        self.test_mempool_at_the_switch(node, waiting)
        self.mine_to(node, self.switch_height)
        self.sync_blocks()
        # A ban that rests on BLS12-381 does not outlast it
        for n in self.nodes:
            assert not n.protx("info", evo_b.proTxHash)["metaInfo"]["is_platform_banned"]

        self.test_operator_keys_after_switch(node_wallet, node, evo_a, outsider, held, fees)
        self.test_owner_keys_after_switch(node_wallet, node, evo_a, outsider, fees)
        ban_sig = self.test_platform_ban_after_switch(node, evo_a, evo_b, early_ban, new_platform_quorum)
        self.test_mnauth(node, evo_b, early_ban.sig, ban_sig)
        self.test_operator_steps_down(node_wallet, node, evo_a, fees)

    def test_one_masternode_per_key(self, node_wallet, node, evo_a, evo_b, outsider, fees):
        self.log.info("Two masternodes ask for the same key: one of them in a mempool, one of them in the chain")
        key = node_wallet.bls24("generate")
        # type17
        for_a = node_wallet.protx("update_bls24_key", evo_a.proTxHash, key["secret"], evo_a.keyOperator, fees[5], False)
        # type17
        for_b = node_wallet.protx("update_bls24_key", evo_b.proTxHash, key["secret"], evo_b.keyOperator, fees[18], False)
        # A key enters the masternode list with a proof that its holder has the secret, made for the masternode
        # and the chain: the members' signature of a commitment is sound for that reason alone. The proof that
        # this key's holder made for one masternode registers the key for no other, in a mempool or in a block.
        key_offset, proof_offset = 2 + 32 + 1, 2 + 32 + 1 + PUBKEY_SIZE_BLS24_509
        payload_a, payload_b = tx_from_hex(for_a).vExtraPayload, tx_from_hex(for_b).vExtraPayload
        assert_equal(payload_a[key_offset:proof_offset].hex(), key["public"])
        assert_equal(payload_a[key_offset:proof_offset], payload_b[key_offset:proof_offset])
        proof_a, proof_b = (payload[proof_offset:proof_offset + SIG_SIZE_BLS24_509] for payload in (payload_a, payload_b))
        assert proof_a != proof_b
        with_other_proof = tx_from_hex(for_a)
        with_other_proof.vExtraPayload = payload_a[:proof_offset] + proof_b + payload_a[proof_offset + SIG_SIZE_BLS24_509:]
        self.refused(node, with_other_proof, "bad-protx-bls24-possession")
        # A node that has heard of neither takes whichever comes first, and not the other
        apart = outsider.get_node(self)
        connected = [n for n in self.nodes if n is not apart]
        self.isolate_node(outsider.nodeIdx)
        txid_b = apart.sendrawtransaction(for_b)
        assert_raises_rpc_error(-26, "protx-dup", apart.sendrawtransaction, for_a)
        txid_a = node_wallet.sendrawtransaction(for_a)
        self.sync_mempools(connected)
        for n in connected:
            assert_raises_rpc_error(-26, "protx-dup", n.sendrawtransaction, for_b)
        assert_equal(node.testmempoolaccept([for_b])[0]["reject-reason"], "protx-dup")

        # The chain gives the key to one. The other's transaction does not stay behind where it
        # waited, to keep its masternode from asking for another key
        self.bls24_keys[evo_a.proTxHash] = key
        block = self.mine(node, [evo_a], nodes=connected)
        assert txid_a in node.getblock(block)["tx"]
        assert_equal(apart.getrawmempool(), [txid_b])
        self.reconnect_isolated_node(outsider.nodeIdx, 0)
        self.sync_blocks()
        assert_equal(apart.getrawmempool(), [])
        assert_raises_rpc_error(-26, "bad-protx-dup-bls24-key", apart.sendrawtransaction, for_b)

        # A reorganisation takes the key out of the chain again: its transaction is back in the
        # mempool and the key is as taken as before
        self.isolate_node(outsider.nodeIdx)
        apart.invalidateblock(block)
        assert_equal(apart.getrawmempool(), [txid_a])
        assert "pubKeyOperatorBls24" not in self.state(apart, evo_a)
        assert_raises_rpc_error(-26, "protx-dup", apart.sendrawtransaction, for_b)
        apart.reconsiderblock(block)
        assert_equal(apart.getbestblockhash(), block)
        assert_equal(self.state(apart, evo_a)["pubKeyOperatorBls24"], key["public"])
        assert_equal(apart.getrawmempool(), [])
        self.reconnect_isolated_node(outsider.nodeIdx, 0)

        other = node_wallet.bls24("generate")
        self.bls24_keys[evo_b.proTxHash] = other
        # type17
        apart.sendrawtransaction(node_wallet.protx("update_bls24_key", evo_b.proTxHash, other["secret"], evo_b.keyOperator, fees[6], False))
        self.mine(node, [evo_b])

    def send_what_the_switch_refuses(self, node_wallet, evo_a, evo_b, held, fees):
        """Valid until the switch, and left out of the blocks until then. By the operator key of
        BLS12-381 of the masternode without a key on BLS24-509: a service update and a first key.
        By the owner: another key for a masternode that has one, and another operator for a
        masternode with a key."""
        waiting = [held["service_outsider"].serialize().hex(), held["key_outsider_by_bls12"].serialize().hex(),
                   # type17
                   node_wallet.protx("update_bls24_key", evo_a.proTxHash, node_wallet.bls24("generate")["secret"], "", fees[19], False),
                   node_wallet.protx("update_registrar", evo_b.proTxHash, node_wallet.bls("generate")["public"], "", "", fees[20], False)]
        txids = [node_wallet.sendrawtransaction(raw) for raw in waiting]
        self.sync_mempools()
        for n in self.nodes:
            for txid in txids:
                n.prioritisetransaction(txid, -COIN)
        return waiting

    def test_mempool_at_the_switch(self, node, waiting):
        self.log.info("What the switch refuses does not wait in the mempools past it")
        txids = sorted(tx_from_hex(raw).rehash() for raw in waiting)
        assert_equal(node.getblockcount(), self.switch_height - 2)
        for n in self.nodes:
            assert_equal(sorted(n.getrawmempool()), txids)
        # The block below the switch height: the next one is under the new rules
        below_switch = self.generate(node, 1, sync_fun=self.sync_blocks)[0]
        for n in self.nodes:
            assert_equal(n.getrawmempool(), [])
            for txid in txids:
                # No longer held back: from here they are refused for what they are
                n.prioritisetransaction(txid, COIN)

        # A reorganisation back below the switch puts the old rules in force, and what they admit
        # is admitted again; forward across the switch it goes as before
        self.isolate_node(1)
        node.invalidateblock(below_switch)
        assert_equal(node.getblockcount(), self.switch_height - 2)
        back = node.sendrawtransaction(waiting[0])
        assert_equal(node.getrawmempool(), [back])
        node.reconsiderblock(below_switch)
        assert_equal(node.getbestblockhash(), below_switch)
        assert_equal(node.getrawmempool(), [])
        self.reconnect_isolated_node(1, 0)

    def restart_with_keys(self):
        """Every masternode gets the secret of the key it registered, if it registered one"""
        args = self.extra_args[0]
        for mn in self.mninfo:
            key = self.bls24_keys.get(mn.proTxHash)
            bls24_arg = [f"-masternodebls24privkey={key['secret']}"] if key else []
            self.restart_node(mn.nodeIdx, [f"-masternodeblsprivkey={mn.keyOperator}"] + bls24_arg + args)
            force_finish_mnsync(mn.get_node(self))
        for i in range(1, len(self.nodes)):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        for mn in self.mninfo:
            self.wait_until(lambda: mn.get_node(self).masternode("status")["state"] == "READY")

    def test_registered_before_switch(self, node_wallet, node, evo_a, evo_b, held, fees):
        self.log.info("Before the switch already: a masternode with a key on BLS24-509 is operated with that key alone")
        assert "signing_height" not in node.getdeploymentinfo()["deployments"]["pqai2"]
        self.refused(node, held["revoke_a"], "bad-protx-bls24-key-required")
        self.refused(node, held["key_a_by_bls12"], "bad-protx-bls24-auth-key-set")
        # The wallet does not even sign such a transaction
        assert_raises_rpc_error(-8, "the masternode has an operator key on BLS24-509", node_wallet.protx, "revoke",
                                evo_a.proTxHash, evo_a.keyOperator, 1, fees[7])
        # A masternode cannot take the key of another
        # type17
        assert_raises_rpc_error(-1, "bad-protx-dup-bls24-key", node_wallet.protx, "update_bls24_key", evo_b.proTxHash,
                                self.bls24_keys[evo_a.proTxHash]["secret"], self.bls24_keys[evo_b.proTxHash]["secret"], fees[7])
        # Until the switch the owner still replaces a key: the operator is the owner's to appoint
        replacement = node_wallet.bls24("generate")
        node_wallet.protx("update_bls24_key", evo_b.proTxHash, replacement["secret"], "", fees[7])  # type17
        self.bls24_keys[evo_b.proTxHash] = replacement
        self.mine(node, [evo_b])
        assert_equal(self.state(node, evo_b)["pubKeyOperatorBls24"], replacement["public"])
        self.restart_with_keys()
        state = self.state(node, evo_a)
        assert_equal(state["PoSeBanHeight"], -1)
        assert_equal(state["pubKeyOperatorBls24"], self.bls24_keys[evo_a.proTxHash]["public"])

    def test_operator_keys_after_switch(self, node_wallet, node, evo_a, outsider, held, fees):
        self.log.info("From the switch: an operator key of BLS12-381 authorises nothing")
        assert_equal(node.getblockcount(), self.switch_height)
        self.refused(node, held["revoke_a"], "bad-protx-bls24-key-required")
        self.refused(node, held["key_a_by_bls12"], "bad-protx-bls24-auth-retired")
        # Not for a masternode without a key on BLS24-509 either: it has no operator that can act
        self.refused(node, held["service_outsider"], "bad-protx-bls24-key-required")
        self.refused(node, held["revoke_outsider"], "bad-protx-bls24-key-required")
        self.refused(node, held["key_outsider_by_bls12"], "bad-protx-bls24-auth-retired")
        for mn in (evo_a, outsider):
            assert_equal(self.state(node, mn)["PoSeBanHeight"], -1)
        assert_equal(self.state(node, evo_a)["pubKeyOperatorBls24"], self.bls24_keys[evo_a.proTxHash]["public"])

    def test_owner_keys_after_switch(self, node_wallet, node, evo_a, outsider, fees):
        self.log.info("From the switch: the owner registers a first key and neither replaces one nor takes the masternode from its operator")
        other = node_wallet.bls24("generate")
        # type17
        assert_raises_rpc_error(-1, "bad-protx-bls24-auth-key-set", node_wallet.protx, "update_bls24_key", evo_a.proTxHash,
                                other["secret"], "", fees[8])
        new_operator = node_wallet.bls("generate")
        assert_raises_rpc_error(-1, "bad-protx-bls24-operator-bound", node_wallet.protx, "update_registrar", evo_a.proTxHash,
                                new_operator["public"], "", "", fees[8])
        # What does not touch the operator is the owner's as before
        new_voting = node_wallet.getnewaddress()
        node_wallet.protx("update_registrar", evo_a.proTxHash, "", new_voting, "", fees[12])
        self.mine(node)
        state = self.state(node, evo_a)
        assert_equal(state["votingAddress"], new_voting)
        assert_equal(state["pubKeyOperatorBls24"], self.bls24_keys[evo_a.proTxHash]["public"])
        assert_equal(state["PoSeBanHeight"], -1)

        # The masternode that has none gets its first key from the owner, and with that an operator.
        # A change of its operator that waits somewhere the key is not known yet does not wait on
        # once the key is mined: it would keep the masternode from asking for anything else there.
        # It waits on the masternode's own node, which is in no quorum.
        apart = outsider.get_node(self)
        connected = [n for n in self.nodes if n is not apart]
        self.isolate_node(outsider.nodeIdx)
        change = apart.sendrawtransaction(node_wallet.protx("update_registrar", outsider.proTxHash, new_operator["public"],
                                                            "", "", fees[21], False))
        first = node_wallet.bls24("generate")
        node_wallet.protx("update_bls24_key", outsider.proTxHash, first["secret"], "", fees[9])  # type17
        self.mine(node, [outsider], nodes=connected)
        assert_equal(self.state(node, outsider)["pubKeyOperatorBls24"], first["public"])
        assert_equal(apart.getrawmempool(), [change])
        self.reconnect_isolated_node(outsider.nodeIdx, 0)
        self.sync_blocks()
        assert_equal(apart.getrawmempool(), [])
        service = node_wallet.protx("update_service", outsider.proTxHash, [f"127.0.0.3:{outsider.nodePort}"], first["secret"],
                                    "", fees[10], False)
        node_wallet.sendrawtransaction(service)
        self.mine(node)
        assert_equal(self.state(node, outsider)["addresses"]["core_p2p"][0], f"127.0.0.3:{outsider.nodePort}")
        # And from then on not a second one
        # type17
        assert_raises_rpc_error(-1, "bad-protx-bls24-auth-key-set", node_wallet.protx, "update_bls24_key", outsider.proTxHash,
                                other["secret"], "", fees[11])
        self.sync_blocks()

    def test_platform_ban_before_switch(self, node, evo_a, evo_b, old_platform_quorum):
        self.log.info("Until the switch the Platform quorum of BLS12-381 bans as it always did")
        # In the last blocks before the switch, when the DKGs of this cycle are over
        self.mine_to(node, self.switch_height - 2)
        self.sync_blocks()
        ban = self.platform_ban(evo_b, LLMQ_TEST_PLATFORM, old_platform_quorum, node.getblockcount())
        assert_equal(len(ban.sig), SIG_SIZE_BLS12_381)
        receiver = evo_a.get_node(self)
        peer = receiver.add_p2p_connection(P2PInterface())
        with receiver.assert_debug_log(["forward message to other nodes"]):
            peer.send_and_ping(ban)
        self.wait_until(lambda: all(n.protx("info", evo_b.proTxHash)["metaInfo"]["is_platform_banned"] for n in self.nodes))
        receiver.disconnect_p2ps()

    def test_platform_ban_after_switch(self, node, evo_a, evo_b, early_ban, new_platform_quorum):
        self.log.info("A Platform ban signed by the quorum of BLS12-381 bans no one from the switch on")
        self.mine_to(node, early_ban.requested_height)
        self.sync_blocks()
        receiver = evo_a.get_node(self)
        peer = receiver.add_p2p_connection(P2PInterface())
        assert_equal(len(early_ban.sig), SIG_SIZE_BLS12_381)
        with receiver.assert_debug_log(["PLATFORMBAN -- hash:"], unexpected_msgs=["forward message to other nodes"]):
            peer.send_and_ping(early_ban)
        assert not receiver.protx("info", evo_b.proTxHash)["metaInfo"]["is_platform_banned"]

        self.log.info("One signed by the Platform quorum on BLS24-509 does")
        ban = self.platform_ban(evo_b, LLMQ_TEST_PLATFORM_BLS24, new_platform_quorum, node.getblockcount())
        assert_equal(len(ban.sig), SIG_SIZE_BLS24_509)
        with receiver.assert_debug_log(["forward message to other nodes"]):
            peer.send_and_ping(ban)
        assert receiver.protx("info", evo_b.proTxHash)["metaInfo"]["is_platform_banned"]
        receiver.disconnect_p2ps()
        return ban.sig

    def test_mnauth(self, node, evo_b, signature_bls12, signature_bls24):
        self.log.info("A masternode is known to its peers by its key on BLS24-509")
        controller = self.nodes[0]
        self.wait_until(lambda: any(peer.get("verified_proregtx_hash") == evo_b.proTxHash for peer in controller.getpeerinfo()))
        # A peer that names the masternode and has a signature of the curve that is not the masternode's: one is
        # verified on a connection, at fifteen times what one of BLS12-381 costs. The next is not read.
        peer = controller.add_p2p_connection(P2PInterface(), services=NODE_NETWORK | NODE_BLOOM)
        force_finish_mnsync(controller)
        claim = msg_generic(b"mnauth", ser_uint256(int(evo_b.proTxHash, 16)) + signature_bls12 + signature_bls24)
        log_before = os.path.getsize(controller.debug_log_path)
        with controller.assert_debug_log(["duplicate mnauth"]):
            for _ in range(3):
                peer.send_and_ping(claim)
        controller.disconnect_p2ps()
        with open(controller.debug_log_path, encoding="utf8") as log:
            log.seek(log_before)
            assert_equal(log.read().count("mnauth signature verification failed"), 1)
        # Started without the secret of that key it has the key of BLS12-381 to show, which is
        # what a forger of that curve has: its peers take it for an ordinary node
        self.stop_node(evo_b.nodeIdx)
        with controller.assert_debug_log(["mnauth without a signature of the registered key on BLS24-509"]):
            self.start_node(evo_b.nodeIdx, [f"-masternodeblsprivkey={evo_b.keyOperator}"] + self.extra_args[0])
            force_finish_mnsync(evo_b.get_node(self))
            self.connect_nodes(evo_b.nodeIdx, 0)
        assert not any(peer.get("verified_proregtx_hash") == evo_b.proTxHash for peer in controller.getpeerinfo())
        self.stop_node(evo_b.nodeIdx)
        self.start_node(evo_b.nodeIdx, [f"-masternodeblsprivkey={evo_b.keyOperator}",
                                        f"-masternodebls24privkey={self.bls24_keys[evo_b.proTxHash]['secret']}"] + self.extra_args[0])
        force_finish_mnsync(evo_b.get_node(self))
        self.connect_nodes(evo_b.nodeIdx, 0)
        self.wait_until(lambda: any(peer.get("verified_proregtx_hash") == evo_b.proTxHash for peer in controller.getpeerinfo()))
        self.sync_blocks()

    def test_operator_steps_down(self, node_wallet, node, evo_a, fees):
        self.log.info("The operator hands over or steps down with its key on BLS24-509")
        handed_over = node_wallet.bls24("generate")
        # A transaction of the operator, signed with the key that is about to be replaced, waits in
        # the mempools, and the miner of the next block leaves it out
        port = evo_a.nodePort
        stale = node_wallet.sendrawtransaction(node_wallet.protx(
            "update_service_evo", evo_a.proTxHash, [f"127.0.0.4:{port}"], self.bls24_keys[evo_a.proTxHash]["secret"],
            "%040x" % (port + 1), [f"127.0.0.4:{port + 3000}"], [f"127.0.0.4:{port + 4000}"], "", fees[17], False))
        self.sync_mempools()
        node.prioritisetransaction(stale, -COIN)
        # type17
        node_wallet.protx("update_bls24_key", evo_a.proTxHash, handed_over["secret"], self.bls24_keys[evo_a.proTxHash]["secret"], fees[13])
        self.mine(node, [evo_a])
        assert_equal(self.state(node, evo_a)["pubKeyOperatorBls24"], handed_over["public"])
        # Its key is gone and its signature with it: every node still builds blocks, and none keeps it
        self.generate(node_wallet, 1, sync_fun=self.sync_blocks)
        for n in self.nodes:
            assert stale not in n.getrawmempool()
        assert_equal(self.state(node, evo_a)["addresses"]["core_p2p"][0], f"127.0.0.1:{port}")
        # The key it replaced is no key of the masternode any more
        assert_raises_rpc_error(-8, "the masternode has an operator key on BLS24-509", node_wallet.protx, "revoke",
                                evo_a.proTxHash, self.bls24_keys[evo_a.proTxHash]["secret"], 1, fees[14])
        raw = node_wallet.protx("revoke", evo_a.proTxHash, handed_over["secret"], 1, fees[14], False)
        assert_equal(len(tx_from_hex(raw).vExtraPayload), 2 + 32 + 2 + 32 + SIG_SIZE_BLS24_509)
        node_wallet.sendrawtransaction(raw)
        self.mine(node)
        state = self.state(node, evo_a)
        assert state["PoSeBanHeight"] != -1
        assert "pubKeyOperatorBls24" not in state
        # With no key left the owner appoints a new operator and gives it its first key
        new_operator = node_wallet.bls("generate")
        node_wallet.protx("update_registrar", evo_a.proTxHash, new_operator["public"], "", "", fees[15])
        self.mine(node)
        assert_equal(self.state(node, evo_a)["pubKeyOperator"], new_operator["public"])
        first = node_wallet.bls24("generate")
        node_wallet.protx("update_bls24_key", evo_a.proTxHash, first["secret"], "", fees[16])  # type17
        self.mine(node)
        assert_equal(self.state(node, evo_a)["pubKeyOperatorBls24"], first["public"])


if __name__ == '__main__':
    Bls24AuthorityTest().main()
