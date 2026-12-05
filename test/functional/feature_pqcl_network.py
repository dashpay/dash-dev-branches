#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ChainLock certificates (deployment "pqcl") against what a live network does to them.

One run per signature scheme (--scheme=mldsa65 or --scheme=xmss), activated at a
fixed height with -pqclactivationheight:

- a reorganisation across the activation height takes the registrations of the
  abandoned branch with it, and they can be mined again;
- peers that send unrequested, invalid or undecodable attestations and
  certificates are scored and dropped;
- keys are rotated with the operator key before the freeze and only with the
  key they replace after it; changing the operator key clears the keys before
  the freeze and keeps them after it, and after it no transaction of an
  operator, owner or collateral key stands in the way of a key's own;
- a signer with the journal of an earlier day signs registrations and
  authorisations as before: they have no one-time keys to use twice;
- XMSS keys that run out of leaves drop out of the quorum, and their management
  keys still authorise their successors;
- a node that syncs from the genesis block afterwards agrees on the masternode
  list and learns the ChainLock.
"""

from decimal import Decimal
from io import BytesIO

from test_framework.messages import (
    CBlock,
    CCbTx,
    CInv,
    COIN,
    COutPoint,
    CTxIn,
    CTxOut,
    MSG_PQCL_ATT,
    MSG_PQCL_CERT,
    hash256,
    msg_generic,
    msg_getmnlistd,
    msg_getqrinfo,
    msg_inv,
    msg_pqclatt,
    msg_pqclcert,
    msg_tx,
    ser_uint256,
    tx_from_hex,
)
from test_framework.authproxy import JSONRPCException
from test_framework.key import ORDER as SECP256K1_ORDER
from test_framework.p2p import P2PInterface
from test_framework.pqcl import PQCLTestFramework, ZERO_SIG
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
    force_finish_mnsync,
    initialize_datadir,
    MAX_NODES,
    rpc_port,
)

QUORUM_SIZE = 4
THRESHOLD = 3
CYCLE = 8
ACTIVATION = 330
# Heights of the chain parameters, not distances from the activation
ENFORCE_HEIGHT = ACTIVATION + 48
FREEZE_HEIGHT = ACTIVATION + 96
XMSS_HEIGHTS = 1024


def onion_port():
    """A port of this test's own that nothing of it listens on: its nodes have the first RPC
    ports of the range. (The framework's onion ports are among those the system hands to
    outgoing connections, and its last P2P ports are those of the peers a node connects to.)"""
    return rpc_port(MAX_NODES - 1)


class ObjectPeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.requested = set()
        #: every request, in order
        self.asked = []

    def on_getdata(self, message):
        for inv in message.inv:
            self.requested.add(inv.hash)
            self.asked.append(inv.hash)


class ListPeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.diff = None

    def on_mnlistdiff(self, message):
        self.diff = message


class OlderListPeer(ListPeer):
    """A peer of the last protocol version without attestation keys in a list entry."""

    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        self.on_connection_send_msg.nVersion = 70242


class PQCLNetworkTest(PQCLTestFramework):
    CYCLE = CYCLE

    def set_test_params(self):
        # node 0: controller and miner. node 1: a plain full node. 5 masternodes. A node 7 joins late.
        self.set_dash_test_params(7, 5)

    def setup_network(self):
        self.pqcl_args = [
            f"-pqclactivationheight={ACTIVATION}",
            f"-pqclparams={self.options.scheme}:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{ENFORCE_HEIGHT}:{FREEZE_HEIGHT}",
            "-debug=pqcl", "-debug=chainlocks",
        ]
        for args in self.extra_args:
            args.extend(self.pqcl_args)
        # Node 0 is also reached the way a Tor daemon on its machine would reach it
        self.extra_args[0].append(f"-bind=127.0.0.1:{onion_port()}=onion")
        super().setup_network()

    def mine_to(self, height, nodes=None):
        count = height - self.nodes[0].getblockcount()
        assert_greater_than(count + 1, 0)
        while count > 0:
            step = min(count, 40)
            self.mine(step, nodes)
            count -= step

    def attested_heights(self, mn):
        listed = {key["keyId"]: key for key in mn.get_node(self).pqcl("listkeys")}
        return sum(key["attestedHeights"] for key in listed.values())

    def offer(self, node, peer, message, inv_type, expected_log):
        """Announce an object, wait to be asked for it, deliver it."""
        object_id = message.inv_id()
        peer.requested.discard(object_id)
        with node.assert_debug_log(expected_log):
            self.announce(node, peer, inv_type, object_id)
            peer.send_message(message)
            if peer.is_connected:
                try:
                    peer.sync_with_ping()
                except (AssertionError, IOError):
                    pass

    def check_scores(self, node, rotation_hex, registration, authorization):
        """`rotation_hex` is a valid replacement by the key in the slot. A copy with a signature
        that fails gets its sender disconnected; a copy that names another tenure is refused
        before its signatures are looked at and costs its sender nothing."""
        payload = bytes(tx_from_hex(rotation_hex).vExtraPayload)
        pop_sig = bytes.fromhex(registration)[-self.management_sig_size:]
        auth_sig = bytes.fromhex(authorization)[-self.management_sig_size:]
        pop_at, auth_at = payload.index(pop_sig), payload.index(auth_sig)
        # authType | authExpiry | authKeyId | authSince | compact size | signature
        since_at = auth_at - 3 - 4
        key_id_at = since_at - 32
        assert_equal(payload[key_id_at - 5], 1)

        def changed(edit):
            edited = bytearray(payload)
            edit(edited)
            tx = tx_from_hex(rotation_hex)
            tx.vExtraPayload = bytes(edited)
            for vin in tx.vin:
                vin.scriptSig = b""
            signed = node.signrawtransactionwithwallet(tx.serialize().hex())
            assert signed["complete"]
            return signed["hex"]

        def flip(at):
            def edit(edited):
                edited[at] ^= 1
            return edit

        def both(*edits):
            def edit(edited):
                for one in edits:
                    one(edited)
            return edit
        sig_middle = self.management_sig_size // 2
        scored = {
            "bad-proupatt-pop": changed(flip(pop_at + sig_middle)),
            "bad-proupatt-auth": changed(flip(auth_at + sig_middle)),
        }
        # Another height, another key, and each of them with both signatures broken as well
        unscored = [changed(flip(since_at)), changed(flip(key_id_at + 7)),
                    changed(both(flip(since_at), flip(pop_at + sig_middle), flip(auth_at + sig_middle))),
                    changed(both(flip(key_id_at), flip(pop_at + 1), flip(auth_at + 1)))]
        for tx_hex in unscored:
            assert_equal(node.testmempoolaccept([tx_hex])[0]["reject-reason"], "bad-proupatt-auth-tenure")
        relayer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(["bad-proupatt-auth-tenure"], unexpected_msgs=["Misbehaving"]):
            for tx_hex in unscored:
                relayer.send_message(msg_tx(tx_from_hex(tx_hex)))
            relayer.sync_with_ping()
        assert relayer.is_connected
        for reason, tx_hex in scored.items():
            assert_equal(node.testmempoolaccept([tx_hex])[0]["reject-reason"], reason)
            sender = node.add_p2p_connection(P2PInterface())
            with node.assert_debug_log([reason]):
                sender.send_message(msg_tx(tx_from_hex(tx_hex)))
                sender.wait_for_disconnect()
        assert relayer.is_connected
        node.disconnect_p2ps()

    def reconnect_dropped(self, dropped, others):
        """A node drops a masternode whose operator key changed or that left the list when its
        scheduler gets to the block that says so, which may be after the test went on. Let each
        of `others` get there, cut what is left of its connections with the nodes `dropped`, and
        connect again: a connection made now is one that stays."""
        def named(peer, indices):
            return any(f"(testnode{index})" in peer["subver"] for index in indices)
        for other in others:
            node = self.nodes[other]
            node.syncwithvalidationinterfacequeue()
            for peer in node.getpeerinfo():
                if named(peer, dropped):
                    try:
                        node.disconnectnode(nodeid=peer["id"])
                    except JSONRPCException:
                        pass
            self.wait_until(lambda: not any(named(peer, dropped) for peer in node.getpeerinfo()))
        for index in dropped:
            node = self.nodes[index]
            self.wait_until(lambda: not any(named(peer, others) for peer in node.getpeerinfo()))
            # Its clock is the test's again before it meets a peer: a peer's clock is read
            # once, when the connection is made
            node.setmocktime(self.mocktime)
            for other in others:
                self.connect_running(index, other)

    def with_broken_signatures(self, node, tx_hex, registration, authorization):
        tx = tx_from_hex(tx_hex)
        payload = bytearray(tx.vExtraPayload)
        for signed in (registration, authorization):
            sig = bytes.fromhex(signed)[-self.management_sig_size:]
            payload[payload.index(sig) + self.management_sig_size // 2] ^= 1
        tx.vExtraPayload = bytes(payload)
        for vin in tx.vin:
            vin.scriptSig = b""
        signed = node.signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"]
        return signed["hex"]

    def on_other_inputs(self, node, tx_hex, registration, name_inputs=True):
        """The update's payload, signatures and all, on other coins of the wallet."""
        tx = tx_from_hex(tx_hex)
        spent = {(vin.prevout.hash, vin.prevout.n) for vin in tx.vin}
        coin = next(coin for coin in node.listunspent()
                    if (int(coin["txid"], 16), coin["vout"]) not in spent and coin["amount"] >= 1)
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]))]
        tx.vout = [CTxOut(int(coin["amount"] * COIN) - 100000, bytes.fromhex(coin["scriptPubKey"]))]
        if name_inputs:
            payload = bytearray(tx.vExtraPayload)
            # ... | inputsHash | compact size | proof of possession | ...
            hash_at = payload.index(bytes.fromhex(registration)[-self.management_sig_size:]) - 3 - 32
            payload[hash_at:hash_at + 32] = hash256(b"".join(vin.prevout.serialize() for vin in tx.vin))
            tx.vExtraPayload = bytes(payload)
        signed = node.signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"]
        return signed["hex"]

    def with_high_s(self, tx_hex):
        """The same transaction with the other of the two ECDSA signatures (r, s) and (r, n - s) on
        its first input: valid in a block, not relayed."""
        tx = tx_from_hex(tx_hex)
        script_sig = bytes(tx.vin[0].scriptSig)
        sig, rest = script_sig[1:1 + script_sig[0]], script_sig[1 + script_sig[0]:]
        # DER: 0x30 length 0x02 length r 0x02 length s, then the hash type
        s_at = 4 + sig[3] + 2
        s = int.from_bytes(sig[s_at:s_at + sig[s_at - 1]], "big")
        assert s <= SECP256K1_ORDER // 2
        high = (SECP256K1_ORDER - s).to_bytes(32, "big")
        if high[0] & 0x80:
            high = b"\x00" + high
        body = sig[2:4 + sig[3]] + bytes([2, len(high)]) + high
        der = bytes([0x30, len(body)]) + body + sig[-1:]
        tx.vin[0].scriptSig = bytes([len(der)]) + der + rest
        return tx.serialize().hex()

    def run_test(self):
        self.management_sig_size = 16224 if self.options.scheme == "xmss" else 3309
        node0 = self.nodes[0]
        plain = self.plain_node()
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, plain.index)

        self.fee_addr = node0.getnewaddress()
        # A confirmed coin for every provider transaction: one that spends the change of a
        # pending key change is refused by the mempool
        for _ in range(60):
            node0.sendtoaddress(self.fee_addr, 1)
        # Mined now, and not ten minutes later in a block some scenario wants ChainLocked
        self.mine_transactions()
        node0.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node0.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        # No DKG is paced by this test from here on, and one that runs unattended punishes
        # whoever is late: on a slow build that is a member, and a punished member fails the
        # check of the next mine_quorum() or, banned, leaves the attestation quorum.
        node0.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.wait_for_chainlocked_block_all_nodes(self.mine(1)[0])

        self.log.info("Before the activation height the deployment is known and inactive")
        assert_equal(node0.getdeploymentinfo()["deployments"]["pqcl"],
                     {"type": "buried", "active": False, "height": ACTIVATION})
        assert_greater_than(ACTIVATION - 8, node0.getblockcount())
        assert_equal(node0.pqcl("status")["stages"],
                     {"activationHeight": ACTIVATION, "enforcementHeight": ENFORCE_HEIGHT, "freezeHeight": FREEZE_HEIGHT})
        self.mine_to(ACTIVATION - 4)
        assert not node0.pqcl("status")["active"]

        self.log.info("A branch that crosses the activation height and registers keys is abandoned for a ChainLocked one")
        others = self.nodes[1:]
        self.isolate_node(0)
        self.bump_mocktime(1, nodes=[node0])
        self.generate(node0, 4, sync_fun=self.no_op)
        assert_equal(node0.getblockcount(), ACTIVATION)
        assert node0.pqcl("status")["active"]
        keys = {}
        registrations = []
        for mn in self.mninfo:
            keys[mn.proTxHash], registration = self.new_registration(mn)
            registrations.append(node0.protx("pqcl_register", mn.proTxHash, registration, mn.keyOperator, self.fee_addr))
        self.bump_mocktime(10 * 60 + 1, nodes=[node0])
        abandoned = self.generate(node0, 1, sync_fun=self.no_op)[0]
        assert_equal(self.mempool(node0), [])
        assert_equal(node0.pqcl("status")["registeredKeys"], len(self.mninfo))
        for mn in self.mninfo:
            assert_equal(self.registered_key(mn)["keyId"], keys[mn.proTxHash]["keyId"])

        self.bump_mocktime(1, nodes=others)
        locked = self.generate(plain, 2, sync_fun=lambda: self.sync_blocks(others))[-1]
        for node in others:
            self.wait_for_chainlocked_block(node, locked)
        assert not plain.pqcl("status")["active"]
        self.reconnect_isolated_node(0, plain.index)
        for mn in self.mninfo:
            self.connect_nodes(mn.nodeIdx, 0)
        # A node learns of a ChainLock it missed with the next one (see the devnet harness notes)
        self.bump_mocktime(1)
        tip = self.generate(plain, 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: node0.getbestblockhash() == tip, timeout=30)
        self.sync_blocks()
        assert_equal(node0.getblockcount(), ACTIVATION - 1)
        assert_equal(node0.getblock(abandoned)["confirmations"], -1)
        assert_equal(node0.pqcl("status")["registeredKeys"], 0)
        for mn in self.mninfo:
            assert self.registered_key(mn) is None
        self.log.info("Its registrations left the mempool on the way down; sent again, they are mined at the activation height")
        # The node stood below the activation height before it had the blocks of the locked branch
        assert not set(node0.getrawmempool()) & set(registrations)
        assert_equal(node0.getdeploymentinfo()["deployments"]["pqcl"]["active"], True)
        for txid in registrations:
            assert_equal(node0.sendrawtransaction(node0.gettransaction(txid)["hex"]), txid)
        self.sync_mempools()
        first_active = self.mine_transactions()
        assert_equal(node0.getblock(first_active)["height"], ACTIVATION)
        for node in (node0, plain):
            assert_equal(node.pqcl("status")["registeredKeys"], len(self.mninfo))
            for mn in self.mninfo:
                assert_equal(self.registered_key(mn, node)["keyId"], keys[mn.proTxHash]["keyId"])

        self.log.info("Certificates form; four of the five masternodes hold a seat in each cycle")
        self.mine(2 * CYCLE)
        attested = self.mine_until_attested()
        quorum = node0.pqcl("quorum")
        assert quorum["valid"]
        members = [m["proTxHash"] for m in quorum["members"]]
        assert_equal(len(set(members)), QUORUM_SIZE)
        assert set(members) < {mn.proTxHash for mn in self.mninfo}

        self.log.info("With two members offline no certificate forms: a peer's forgeries are all there is")
        stopped = [mn for mn in self.mninfo if mn.proTxHash in members][:2]
        for mn in stopped:
            self.stop_node(mn.nodeIdx)
        stopped_indices = {mn.nodeIdx for mn in stopped}
        online = [n for i, n in enumerate(self.nodes) if i not in stopped_indices]
        # A block in the cycle of the certificate that will be forged for it
        good = node0.pqcl("getcert")
        assert_equal(good["blockHash"], attested)
        if (good["height"] + 1) % CYCLE == 0:
            # The next block starts another cycle, with other members: take the certificate of an earlier block
            good = node0.pqcl("getcert", good["height"] - 1)
        unlocked = self.mine(1, online)[0]
        unlocked_height = node0.getblock(unlocked)["height"]
        assert_raises_rpc_error(-1, "No certificate found", node0.pqcl, "getcert", unlocked_height)

        def forged():
            cert = msg_pqclcert()
            cert.deserialize(BytesIO(bytes.fromhex(good["hex"])))
            cert.height = unlocked_height
            cert.blockHash = int(unlocked, 16)
            return cert

        peer = node0.add_p2p_connection(ObjectPeer())
        valid = msg_pqclcert()
        valid.deserialize(BytesIO(bytes.fromhex(good["hex"])))
        assert_equal(valid.serialize().hex(), good["hex"])
        with node0.assert_debug_log(["unrequested pqclcert"]):
            peer.send_message(valid)
            peer.sync_with_ping()
        # The signatures of another block
        self.offer(node0, peer, forged(), MSG_PQCL_CERT, ["invalid CChainLockCert", "bad-signature"])
        cert = forged()
        dropped = cert.signers.index(True)
        cert.signers[dropped] = False
        del cert.sigs[0]
        while sum(cert.signers) >= THRESHOLD:
            cert.signers[cert.signers.index(True)] = False
            del cert.sigs[0]
        self.offer(node0, peer, cert, MSG_PQCL_CERT, ["invalid CChainLockCert", "below-threshold"])
        # The size of the quorum and its scheme are the chain's: no block is needed to see these off
        cert = forged()
        cert.signers.append(False)
        self.offer(node0, peer, cert, MSG_PQCL_CERT, ["is not a certificate of this chain's quorum"])
        cert = forged()
        cert.scheme = 3 - cert.scheme
        self.offer(node0, peer, cert, MSG_PQCL_CERT, ["is not a certificate of this chain's quorum"])
        cert = forged()
        cert.sigs[0] = cert.sigs[0][:-1]
        self.offer(node0, peer, cert, MSG_PQCL_CERT, ["invalid CChainLockCert", "bad-signature"])
        peer.wait_for_disconnect()
        assert_raises_rpc_error(-1, "No certificate found", node0.pqcl, "getcert", unlocked_height)

        self.log.info("The same for attestations")
        peer = node0.add_p2p_connection(ObjectPeer())
        # A member that is offline: the node has no attestation of this block by it, so it asks for one
        assert stopped[0].proTxHash in [m["proTxHash"] for m in node0.pqcl("quorum", unlocked_height)["members"]]
        member = int(stopped[0].proTxHash, 16)
        scheme_id = good["schemeId"]
        sig_size = len(valid.sigs[0])
        attestation = msg_pqclatt(unlocked_height, int(unlocked, 16), member, scheme_id, b"\x05" * sig_size)
        with node0.assert_debug_log(["unrequested pqclatt"]):
            peer.send_message(attestation)
            peer.sync_with_ping()
        self.offer(node0, peer, attestation, MSG_PQCL_ATT, ["invalid CAttestation", "bad-signature"])
        # A real signature by a member, on another block
        self.offer(node0, peer, msg_pqclatt(unlocked_height, int(unlocked, 16), member, scheme_id, valid.sigs[0]),
                   MSG_PQCL_ATT, ["invalid CAttestation", "bad-signature"])
        self.offer(node0, peer, msg_pqclatt(unlocked_height, int(unlocked, 16), 0x1234, scheme_id, b"\x05" * sig_size),
                   MSG_PQCL_ATT, ["invalid CAttestation", "malformed"])
        self.offer(node0, peer, msg_pqclatt(unlocked_height, int(unlocked, 16), member, 3 - scheme_id, b"\x05" * sig_size),
                   MSG_PQCL_ATT, ["invalid CAttestation", "wrong-scheme"])
        self.offer(node0, peer, msg_pqclatt(unlocked_height + 1, int(unlocked, 16), member, scheme_id, b"\x05" * sig_size),
                   MSG_PQCL_ATT, ["invalid CAttestation", "height does not match the block"])
        peer.wait_for_disconnect()

        self.log.info("What does not decode, names an unknown block or is far ahead costs the node nothing")
        peer = node0.add_p2p_connection(ObjectPeer())
        for msgtype in (b"pqclatt", b"pqclcert"):
            peer.send_message(msg_generic(msgtype, b"\x01\x02\x03"))
        oversized = forged()
        oversized.signers = [True] * 401
        oversized.sigs = [b""] * 401
        peer.send_message(msg_generic(b"pqclcert", oversized.serialize()))
        peer.sync_with_ping()
        unknown = msg_pqclatt(unlocked_height + 1, 0xabcdef, member, scheme_id, b"\x05" * sig_size)
        self.announce(node0, peer, MSG_PQCL_ATT, unknown.inv_id())
        peer.send_message(unknown)
        peer.sync_with_ping()
        assert peer.is_connected
        assert_equal(node0.pqcl("status")["pending"], 1)

        self.log.info("A peer keeps two certificates waiting for blocks that may not exist, and not for long")

        def offer_waiting(cert):
            self.announce(node0, peer, MSG_PQCL_CERT, cert.inv_id())
            peer.send_message(cert)
            peer.sync_with_ping()
        for i in range(5):
            cert = forged()
            cert.blockHash = 0xabc000 + i
            offer_waiting(cert)
        assert_equal(node0.pqcl("status")["pending"], 3)
        # Far above every header this node has: not kept at all
        cert = forged()
        cert.blockHash = 0xabcfff
        cert.height = node0.getblockcount() + 100
        offer_waiting(cert)
        assert_equal(node0.pqcl("status")["pending"], 3)
        assert peer.is_connected
        node0.disconnect_p2ps()

        self.log.info("An attestation is asked of whoever announces it first, and beside a peer that chose this node of one this node chose")
        # The id of an attestation or a certificate follows from the block: a peer can announce
        # one before it exists, and need not have it. The node asks one announcer at a time, so
        # whoever it asks first would keep every other announcer waiting until the request has
        # run out. A peer it chose itself does not wait for one it did not choose.
        serial = iter(range(100000))

        def object_ids(count):
            return [msg_pqclatt(unlocked_height + 2, 0xfeed00 + next(serial), member, scheme_id).inv_id() for _ in range(count)]
        early = node0.add_p2p_connection(ObjectPeer(), dstport=onion_port())
        chosen = self.stand_by(node0, ObjectPeer())
        also_chosen = self.stand_by(node0, ObjectPeer(), p2p_idx=1)

        def passes(seconds):
            self.bump_mocktime(seconds, nodes=[node0])
            for connection in (early, chosen, also_chosen):
                connection.sync_with_ping()
        # A peer that chose this node is asked at once, as it is for a ChainLock signature
        wanted = object_ids(1)[0]
        early.send_message(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
        early.wait_until(lambda: wanted in early.requested)
        # It does not answer. The first peer of the node's own choosing that announces the same
        # is asked without waiting for that request to run out, and no second one
        passes(1)
        chosen.send_message(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
        chosen.wait_until(lambda: wanted in chosen.requested)
        also_chosen.send_and_ping(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
        passes(1)
        assert wanted not in also_chosen.requested
        # Nobody answers. When the first request has run out the next announcer is asked: not
        # the peer that was asked beside it, which has been asked
        passes(5)
        also_chosen.wait_until(lambda: wanted in also_chosen.requested)
        passes(6)
        assert_equal(chosen.asked.count(wanted), 1)
        # The other way round nobody is asked beside: a peer that chose this node waits for the
        # peer this node chose
        wanted = object_ids(1)[0]
        chosen.send_message(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
        chosen.wait_until(lambda: wanted in chosen.requested)
        early.send_and_ping(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
        passes(3)
        assert wanted not in early.requested
        passes(3)
        early.wait_until(lambda: wanted in early.requested)
        passes(6)

        self.log.info("Whatever peers that chose this node announce and never send, the node's own peer is asked beside")
        # That somebody was asked beside a request is noted with the request: there is no
        # table of such requests for ids that nobody sends to fill
        withholders = [node0.add_p2p_connection(ObjectPeer()) for _ in range(42)]
        for withholder in withholders:
            withholder.send_message(msg_inv([CInv(MSG_PQCL_ATT, object_id) for object_id in object_ids(100)]))
        for withholder in withholders:
            withholder.sync_with_ping()
        assert_greater_than(sum(len(withholder.requested) for withholder in withholders), 4096)
        silent = node0.add_p2p_connection(ObjectPeer())
        wanted = object_ids(1)[0]
        silent.send_message(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
        silent.wait_until(lambda: wanted in silent.requested)
        chosen.send_message(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
        chosen.wait_until(lambda: wanted in chosen.requested)
        for peer in withholders + [silent]:
            peer.peer_disconnect()
        for peer in withholders + [silent]:
            peer.wait_for_disconnect()

        self.log.info("A peer of the node's own choosing that takes the request beside and never answers is counted for it")
        # One peer is asked beside a request that is out. A chosen peer that announces before
        # the others of its kind and does not send keeps the next of them waiting for the
        # request that is out, as it would if it had announced first of all
        taker = self.stand_by(node0, ObjectPeer(), p2p_idx=2)
        patient = self.stand_by(node0, ObjectPeer(), p2p_idx=3)

        def run_out(*peers):
            # Every request that is out has run out, and the node has looked at each peer since
            self.bump_mocktime(6, nodes=[node0])
            for _ in range(2):
                for peer in peers:
                    peer.sync_with_ping()

        def asked_of_a_peer_that_chose_the_node():
            first = node0.add_p2p_connection(ObjectPeer())
            wanted = object_ids(1)[0]
            first.send_message(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
            first.wait_until(lambda: wanted in first.requested)
            return first, wanted
        first, wanted = asked_of_a_peer_that_chose_the_node()
        taker.send_message(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
        taker.wait_until(lambda: wanted in taker.requested)
        patient.send_and_ping(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
        self.bump_mocktime(4, nodes=[node0])
        patient.sync_with_ping()
        assert wanted not in patient.requested
        self.bump_mocktime(1, nodes=[node0])
        patient.wait_until(lambda: wanted in patient.requested)
        run_out(first, taker, patient)
        first.peer_disconnect()
        # That was once. Seven times more, and it is asked last, as a peer is that lets the
        # requests run out which the node made of it alone
        for _ in range(7):
            first, wanted = asked_of_a_peer_that_chose_the_node()
            taker.send_message(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
            taker.wait_until(lambda: wanted in taker.requested)
            run_out(first, taker)
            first.peer_disconnect()
        first, wanted = asked_of_a_peer_that_chose_the_node()
        taker.send_and_ping(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
        assert wanted not in taker.requested
        patient.send_message(msg_inv([CInv(MSG_PQCL_ATT, wanted)]))
        patient.wait_until(lambda: wanted in patient.requested)
        run_out(first, taker, patient)
        for peer in (first, taker, patient):
            peer.peer_disconnect()
        for peer in (first, taker, patient):
            peer.wait_for_disconnect()
        # A peer that sends what it is asked for beside is asked beside the ninth time as the first
        sender = self.stand_by(node0, ObjectPeer(), p2p_idx=2)
        for _ in range(9):
            unknown_block = msg_pqclatt(unlocked_height + 2, 0xcafe00 + next(serial), member, scheme_id, b"\x05" * sig_size)
            first = node0.add_p2p_connection(ObjectPeer())
            first.send_message(msg_inv([CInv(MSG_PQCL_ATT, unknown_block.inv_id())]))
            first.wait_until(lambda: unknown_block.inv_id() in first.requested)
            sender.send_message(msg_inv([CInv(MSG_PQCL_ATT, unknown_block.inv_id())]))
            sender.wait_until(lambda: unknown_block.inv_id() in sender.requested)
            sender.send_and_ping(unknown_block)
            run_out(first, sender)
            first.peer_disconnect()
        sender.peer_disconnect()
        sender.wait_for_disconnect()

        self.log.info("A peer that lets its requests run out again and again is asked last")
        # The attestations of a block are asked for together and run out together: once
        early.send_message(msg_inv([CInv(MSG_PQCL_ATT, object_id) for object_id in object_ids(12)]))
        early.wait_until(lambda: len(early.requested) >= 14)
        passes(6)
        # What it sends when it is asked for something else does not make up for them: it
        # chooses what it announces, and so what it is asked for
        unknown_block = msg_pqclatt(unlocked_height + 2, 0xbeef00, member, scheme_id, b"\x05" * sig_size)
        self.announce(node0, early, MSG_PQCL_ATT, unknown_block.inv_id())
        early.send_and_ping(unknown_block)
        # Three times so far: its two requests above ran out more than five seconds apart, and
        # these twelve together. Five times more:
        for object_id in object_ids(5):
            self.announce(node0, early, MSG_PQCL_ATT, object_id)
            passes(6)
        # Eight times within an hour. It is still asked, so that nothing is lost that it alone
        # has, but ten seconds after it announces and after everybody else
        last, lost = object_ids(2)
        early.send_and_ping(msg_inv([CInv(MSG_PQCL_ATT, last), CInv(MSG_PQCL_ATT, lost)]))
        passes(9)
        assert last not in early.requested and lost not in early.requested
        chosen.send_message(msg_inv([CInv(MSG_PQCL_ATT, last)]))
        chosen.wait_until(lambda: last in chosen.requested)
        passes(2)
        early.wait_until(lambda: lost in early.requested)
        assert last not in early.requested
        # It came in through the node's onion service, where nothing tells one peer from
        # another: connecting again does not start it afresh, and whoever comes that way is
        # asked last while one of them is. A peer that comes in another way is not.
        again = node0.add_p2p_connection(ObjectPeer(), dstport=onion_port())
        elsewhere = node0.add_p2p_connection(ObjectPeer())
        that_way, another_way = object_ids(2)
        again.send_and_ping(msg_inv([CInv(MSG_PQCL_ATT, that_way)]))
        elsewhere.send_message(msg_inv([CInv(MSG_PQCL_ATT, another_way)]))
        elsewhere.wait_until(lambda: another_way in elsewhere.requested)
        passes(9)
        again.sync_with_ping()
        assert that_way not in again.requested
        passes(2)
        again.wait_until(lambda: that_way in again.requested)
        # A peer that answers stays a peer to ask, whatever it is that it sends
        answering = node0.add_p2p_connection(ObjectPeer())
        for _ in range(10):
            unknown_block = msg_pqclatt(unlocked_height + 2, 0xbeef01 + next(serial), member, scheme_id, b"\x05" * sig_size)
            self.announce(node0, answering, MSG_PQCL_ATT, unknown_block.inv_id())
            answering.send_and_ping(unknown_block)
        assert answering.is_connected and early.is_connected
        # When the hour is over the peer is asked as it was at first
        passes(60 * 60)
        self.announce(node0, early, MSG_PQCL_ATT, object_ids(1)[0])
        node0.disconnect_p2ps()
        self.bump_mocktime(11 * 60, nodes=online)
        self.mine(1, online)
        assert_equal(node0.pqcl("status")["pending"], 0)

        self.log.info("Nor is a peer scored for a block of a branch whose masternode lists the node no longer has")
        # With a third key holder offline no cycle has a threshold of members online: no
        # certificate forms while this runs, and none is above the branch
        third = next(mn for mn in self.mninfo if mn not in stopped and self.registered_key(mn))
        self.stop_node(third.nodeIdx)
        online = [node for node in online if node.index != third.nodeIdx]
        # Nor does the LLMQ, which two masternodes may be enough for, sign a ChainLock meanwhile
        node0.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 1)
        self.wait_until(lambda: all(node.spork("show")["SPORK_19_CHAINLOCKS_ENABLED"] == 1 for node in online))
        # The plain node mines a branch of its own, long enough to hold the block a quorum is
        # computed from, and comes back to the network's chain
        plain.setnetworkactive(False)
        self.wait_until(lambda: plain.getconnectioncount() == 0)
        self.bump_mocktime(1, nodes=online)
        own_branch = self.generate(plain, 2 * CYCLE + 2, sync_fun=self.no_op)
        own_height = plain.getblockcount()
        connected = [node for node in online if node.index != plain.index]
        self.mine(2 * CYCLE + 3, connected)
        plain.setnetworkactive(True)
        for node in connected:
            self.connect_running(node.index, plain.index)
        self.sync_blocks(online)
        assert (own_height, "valid-fork") in [(tip["height"], tip["status"]) for tip in plain.getchaintips()]
        # Rebuilding the chain state keeps the block index, with the branch in it, and no list of it
        self.restart_node(plain.index, extra_args=self.extra_args[plain.index] + ["-reindex-chainstate"])
        force_finish_mnsync(plain)
        assert (own_height, "valid-fork") in [(tip["height"], tip["status"]) for tip in plain.getchaintips()]
        peer = plain.add_p2p_connection(ObjectPeer())
        on_branch = msg_pqclatt(own_height, int(own_branch[-1], 16), member, scheme_id, b"\x05" * sig_size)
        with plain.assert_debug_log([], unexpected_msgs=["Misbehaving", "invalid CAttestation"]):
            self.announce(plain, peer, MSG_PQCL_ATT, on_branch.inv_id())
            peer.send_message(on_branch)
            peer.sync_with_ping()
        cert = forged()
        cert.height, cert.blockHash = own_height, int(own_branch[-1], 16)
        with plain.assert_debug_log([], unexpected_msgs=["Misbehaving", "invalid CChainLockCert"]):
            self.announce(plain, peer, MSG_PQCL_CERT, cert.inv_id())
            peer.send_message(cert)
            peer.sync_with_ping()
        # The same of a block at that height on the chain the node is on is judged, and scored
        on_chain = plain.getblockhash(own_height)
        self.offer(plain, peer, msg_pqclatt(own_height, int(on_chain, 16), member, scheme_id, b"\x05" * sig_size),
                   MSG_PQCL_ATT, ["invalid CAttestation"])
        plain.disconnect_p2ps()
        for node in connected:
            self.connect_running(node.index, plain.index)
        self.sync_blocks(online)
        stopped.append(third)

        self.log.info("With the members back, certificates resume")
        for mn in stopped:
            self.start_masternode(mn)
            for other in (0, plain.index):
                self.connect_running(mn.nodeIdx, other)
        self.sync_blocks()
        node0.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        resumed = self.mine_until_attested()

        self.log.info("Enforcement: the certificate is the ChainLock")
        self.mine_to(ENFORCE_HEIGHT)
        assert node0.pqcl("status")["enforced"]
        locked = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(locked)
        best = node0.getbestchainlock()
        assert_equal(best["signature"], ZERO_SIG)
        assert_equal(best["proof_scheme"], self.options.scheme)
        assert resumed != locked

        self.log.info("Before the freeze the operator key replaces a masternode's key, the key itself does not")
        assert not node0.pqcl("status")["frozen"]
        rotating = self.mninfo[0]
        new_key, registration = self.new_registration(rotating)
        assert_raises_rpc_error(-8, "a key replaces itself only from the freeze on", self.rotate_key, rotating.proTxHash,
                                registration, rotating.get_node(self))
        node0.protx("pqcl_register", rotating.proTxHash, registration, rotating.keyOperator, self.fee_addr)
        self.log.info("One registration per slot waits in the mempool")
        _, second_registration = self.new_registration(rotating)
        assert_raises_rpc_error(-26, "protx-dup", node0.protx, "pqcl_register", rotating.proTxHash,
                                second_registration, rotating.keyOperator, self.fee_addr)
        # The masternode's slot of the other scheme is another slot. What the mempool holds
        # together a block applies together: an operator registers both schemes at once.
        other_scheme = "xmss" if self.options.scheme == "mldsa65" else "mldsa65"
        other_key = rotating.get_node(self).pqcl("keygen", other_scheme, 10)
        other_registration = rotating.get_node(self).pqcl("registration", rotating.proTxHash, other_key["keyId"])["registration"]
        this_slot = self.mempool(node0)
        assert_equal(len(this_slot), 1)
        other_slot = node0.protx("pqcl_register", rotating.proTxHash, other_registration, rotating.keyOperator,
                                 self.fee_addr)
        assert_equal(node0.pqcl("txstatus", other_slot)["status"], "pending")
        both_block = self.mine_transactions()
        assert set(this_slot + [other_slot]) <= set(node0.getblock(both_block)["tx"])
        assert_equal(self.registered_key(rotating)["keyId"], new_key["keyId"])
        slots = {key["scheme"]: key for key in node0.protx("info", rotating.proTxHash)["state"]["attestationKeys"]}
        assert_equal(slots[other_scheme]["keyId"], other_key["keyId"])
        assert_equal({key["registeredHeight"] for key in slots.values()}, {node0.getblockcount()})
        for txid in this_slot + [other_slot]:
            assert_equal(node0.pqcl("txstatus", txid, both_block)["status"], "applied")
        keys[rotating.proTxHash] = new_key
        # The key of the other scheme gives its slot up again: an exit needs no freeze. The node
        # holds the keys of two slots, and is handed the exit of one of them by whoever pays:
        # it says which key is to leave, and the other slot's exit gets no signature
        holder = rotating.get_node(self)
        leaving = node0.protx("pqcl_prepare_exit", rotating.proTxHash, other_scheme, self.fee_addr)
        for action in ("exit", f"exit:{new_key['keyId']}", "exit:", f"exit:{other_key['keyId'].upper()}"):
            assert_raises_rpc_error(-8, f'its action is "exit:{other_key["keyId"]}"', holder.pqcl, "authorize", leaving, action)
        exit_tx = node0.protx("pqcl_submit", leaving,
                              holder.pqcl("authorize", leaving, f"exit:{other_key['keyId']}")["authorization"])
        exit_block = self.mine_transactions()
        assert_equal([key["scheme"] for key in node0.protx("info", rotating.proTxHash)["state"]["attestationKeys"]],
                     [self.options.scheme])
        assert_equal(node0.pqcl("txstatus", exit_tx, exit_block)["status"], "applied")
        listed = {key["keyId"]: key for key in rotating.get_node(self).pqcl("listkeys")}
        assert_equal(listed[new_key["keyId"]]["proTxHash"], rotating.proTxHash)

        self.log.info("Before the freeze a new operator key clears the attestation keys")
        victim = self.mninfo[4]
        victim_operator = node0.bls("generate")
        victim.update_registrar(node0, True, pubKeyOperator=victim_operator["public"], votingAddr="", rewards_address="",
                                fundsAddr=self.fee_addr)
        # A registration by the old operator key waits next to it, as an update of the service
        # does in base. Whichever the block has first, the slot is empty after it: the new
        # operator's masternode has no key the old operator chose, and "pqcl txstatus" says so.
        _, outgoing = self.new_registration(victim)
        by_old_operator = node0.protx("pqcl_register", victim.proTxHash, outgoing, victim.keyOperator, self.fee_addr)
        # Its peers drop a masternode whose operator key is no longer its own: from here on it is a plain node
        change_block = self.mine_transactions(nodes=[n for n in self.nodes if n.index != victim.nodeIdx])
        assert_equal(node0.pqcl("txstatus", by_old_operator, change_block)["status"], "ignored")
        assert self.registered_key(victim) is None
        assert_equal(node0.pqcl("status")["registeredKeys"], len(self.mninfo) - 1)
        self.stop_node(victim.nodeIdx)
        cleared_key = keys[victim.proTxHash]
        # The operator puts back the journal as it was copied right after key generation: before
        # the registration was signed, let alone mined
        journal = self.key_dir(victim.get_node(self), cleared_key["keyId"]) / "journal.dat"
        journal.write_bytes(cleared_key["journalAfterKeygen"])
        self.start_node(victim.nodeIdx, extra_args=self.extra_args[victim.nodeIdx])
        force_finish_mnsync(victim.get_node(self))
        for other in (0, plain.index):
            # Not before the node has dropped what the block told it to drop
            self.nodes[other].syncwithvalidationinterfacequeue()
            self.connect_running(victim.nodeIdx, other)
        self.sync_blocks()
        self.log.info("A signer whose journal is older than its registration signs it again, and nothing is used twice")
        victim_node = victim.get_node(self)
        listed = {key["keyId"]: key for key in victim_node.pqcl("listkeys")}[cleared_key["keyId"]]
        assert not listed["journalLost"]
        assert_equal(listed["attestedHeights"], 0)
        again = victim_node.pqcl("registration", victim.proTxHash, cleared_key["keyId"])
        # The key and the height its first one-time key stands for are the key's own: they are
        # in the registration the chain had and in this one, and no journal decides them
        assert_equal(again["keyId"], cleared_key["keyId"])
        assert_equal(again["startHeight"], cleared_key["startHeight"])
        first_registration = bytes.fromhex(cleared_key["registration"])
        second_registration = bytes.fromhex(again["registration"])
        key_end = 32 + 1 + 4 + (1 if self.options.scheme == "xmss" else 3) + len(cleared_key["pubKey"]) // 2
        assert_equal(first_registration[:key_end], second_registration[:key_end])
        # What differs is a stateless signature: SLH-DSA by the management key of an XMSS key
        signature_size = 16224 if self.options.scheme == "xmss" else 3309
        assert_equal(len(second_registration), key_end + 3 + signature_size)
        assert first_registration != second_registration

        def acceptable(registration, operator_key):
            tx = node0.protx("pqcl_register", victim.proTxHash, registration, operator_key, self.fee_addr, False)
            result = node0.testmempoolaccept([tx])[0]
            return result["allowed"] or result["reject-reason"]
        # The slot is empty, so the key may have it again, under whatever journal it was signed
        assert_equal(acceptable(cleared_key["registration"], victim_operator["secret"]), True)
        assert_equal(acceptable(again["registration"], victim_operator["secret"]), True)
        if self.options.scheme == "xmss":
            # Not under another start height: the key itself says which it was made for
            shifted = bytearray(second_registration)
            shifted[33:37] = (cleared_key["startHeight"] + 1).to_bytes(4, "little")
            assert_raises_rpc_error(-1, "bad-proupatt-key-binding", node0.protx, "pqcl_register", victim.proTxHash,
                                    shifted.hex(), victim_operator["secret"], self.fee_addr, False)
        # A key that sits in a slot is not signed for another one
        holder = self.mninfo[1]
        assert_raises_rpc_error(-8, "This key is registered for masternode", holder.get_node(self).pqcl, "registration",
                                victim.proTxHash, keys[holder.proTxHash]["keyId"])
        self.log.info("One key for two masternodes: one of the two registrations waits, and a block with the other evicts it")
        for _ in range(2):
            node0.sendtoaddress(self.fee_addr, 1)
        self.mine_transactions()
        shared_key, for_rotating = self.new_registration(rotating)
        for_victim = rotating.get_node(self).pqcl("registration", victim.proTxHash, shared_key["keyId"])["registration"]
        # The plain node is cut off and will mine the registration its peers do not have
        plain.setnetworkactive(False)
        self.wait_until(lambda: plain.getconnectioncount() == 0)
        # Each is paid for by coins of its own, so that neither needs the other
        raced = node0.protx("pqcl_register", victim.proTxHash, for_victim, victim_operator["secret"], self.fee_addr, False)
        raced_inputs = [{"txid": format(vin.prevout.hash, "064x"), "vout": vin.prevout.n} for vin in tx_from_hex(raced).vin]
        node0.lockunspent(False, raced_inputs)
        pending = node0.protx("pqcl_register", rotating.proTxHash, for_rotating, rotating.keyOperator, self.fee_addr)
        node0.lockunspent(True, raced_inputs)
        assert_equal(node0.testmempoolaccept([raced])[0]["reject-reason"], "protx-dup")
        raced_txid = plain.sendrawtransaction(raced)
        self.bump_mocktime(10 * 60 + 1)
        raced_block = self.generate(plain, 1, sync_fun=self.no_op)[0]
        assert raced_txid in plain.getblock(raced_block)["tx"]
        plain.setnetworkactive(True)
        for i in range(len(self.nodes)):
            if i != plain.index:
                self.ensure_connected(i, plain.index)
        self.sync_blocks()
        for node in (node0, rotating.get_node(self)):
            self.wait_until(lambda: pending not in node.getrawmempool())
        assert_equal(self.registered_key(victim)["keyId"], shared_key["keyId"])
        assert_equal(self.registered_key(rotating)["keyId"], new_key["keyId"])
        assert_equal(node0.pqcl("txstatus", raced_txid, raced_block)["status"], "applied")
        # The key leaves the slot it got, and the masternode that was reassigned is without a key again
        self.exit_key(victim.proTxHash, rotating.get_node(self))
        self.mine_transactions()
        assert self.registered_key(victim) is None

        self.log.info("The quorum is now the four that are left, with the rotated key")
        self.mine(2 * CYCLE)
        quorum = node0.pqcl("quorum")
        assert_equal(sorted(m["proTxHash"] for m in quorum["members"]), sorted(mn.proTxHash for mn in self.mninfo[:4]))
        rotated_member = next(m for m in quorum["members"] if m["proTxHash"] == rotating.proTxHash)
        assert_equal(rotated_member["attestationKey"]["keyId"], new_key["keyId"])
        # With another member offline the rotated key is needed for every certificate
        helper = self.mninfo[3]
        self.stop_node(helper.nodeIdx)
        online = [n for i, n in enumerate(self.nodes) if i != helper.nodeIdx]
        self.mine_until_attested(nodes=online)
        assert_equal(node0.pqcl("getcert")["signerCount"], THRESHOLD)
        listed = {key["keyId"]: key for key in rotating.get_node(self).pqcl("listkeys")}
        assert_greater_than(listed[new_key["keyId"]]["attestedHeights"], 0)
        self.start_masternode(helper)
        for other in (0, plain.index):
            self.connect_running(helper.nodeIdx, other)
        self.sync_blocks()

        self.log.info("From the freeze on only the key in the slot authorises its successor")
        second = self.mninfo[1]
        # A registration by operator key that still waits when the freeze comes can never be
        # mined. It leaves the mempool with the freeze: it must not keep the slot from what the
        # key in it signs.
        _, late_registration = self.new_registration(second)
        late = node0.protx("pqcl_register", second.proTxHash, late_registration, second.keyOperator, self.fee_addr)
        self.mine_to(FREEZE_HEIGHT - 2)
        assert late in node0.getrawmempool()
        # The block below the freeze height is the last that leaves room for it
        self.mine_to(FREEZE_HEIGHT - 1)
        for node in (node0, plain):
            assert late not in node.getrawmempool()
        self.mine_to(FREEZE_HEIGHT)
        assert node0.pqcl("status")["frozen"]
        frozen_key, frozen_registration = self.new_registration(second)
        assert_raises_rpc_error(-1, "bad-proupatt-frozen", node0.protx, "pqcl_register", second.proTxHash,
                                frozen_registration, second.keyOperator, self.fee_addr)
        _, victim_registration = self.new_registration(victim)
        assert_raises_rpc_error(-1, "bad-proupatt-frozen", node0.protx, "pqcl_register", victim.proTxHash,
                                victim_registration, victim_operator["secret"], self.fee_addr)
        assert_raises_rpc_error(-8, "no key of this scheme to replace", node0.protx, "pqcl_prepare_rotate",
                                victim.proTxHash, victim_registration, self.fee_addr)
        prepared, authorization = self.prepare_rotation(second.proTxHash, frozen_registration, second.get_node(self))
        # The key signs for one transaction: this masternode, this successor, these inputs
        _, other_registration = self.new_registration(second)
        other_prepared = node0.protx("pqcl_prepare_rotate", second.proTxHash, other_registration, self.fee_addr)

        # The holder of the key says what it means to authorise, and is handed a transaction
        # by whoever pays. One that does something else gets no signature: from the freeze on,
        # a slot that went to another key or was emptied cannot be had back.
        holder = second.get_node(self)
        other_key_id = holder.decoderawtransaction(other_prepared)["proUpAttTx"]["attestationKey"]["keyId"]
        exit_prepared = node0.protx("pqcl_prepare_exit", second.proTxHash, self.options.scheme, self.fee_addr)
        meant = f"rotate:{frozen_key['keyId']}"
        leaves = f"exit:{self.registered_key(second)['keyId']}"
        for tx_hex, action, does in ((other_prepared, meant, f"rotate:{other_key_id}"), (other_prepared, leaves, f"rotate:{other_key_id}"),
                                     (exit_prepared, meant, leaves), (exit_prepared, "exit", leaves),
                                     (exit_prepared, f"exit:{frozen_key['keyId']}", leaves),
                                     (prepared, "rotate", meant), (prepared, "", meant), (prepared, meant.upper(), meant),
                                     (prepared, f"rotate:{victim.proTxHash}:{frozen_key['keyId']}", meant)):
            assert_raises_rpc_error(-8, f'the transaction is not what was to be authorised: its action is "{does}"',
                                    holder.pqcl, "authorize", tx_hex, action)
        # Nor does it sign for a successor that it does not hold itself, unless it is told to.
        # Anybody can make a proof of possession of a key of their own for this masternode.
        elsewhere = victim.get_node(self)
        foreign_key_id = elsewhere.pqcl("keygen", self.options.scheme, 10)["keyId"]
        foreign_registration = elsewhere.pqcl("registration", second.proTxHash, foreign_key_id)["registration"]
        foreign_prepared = node0.protx("pqcl_prepare_rotate", second.proTxHash, foreign_registration, self.fee_addr)
        # A key of somebody else's making says nothing of where the holder meant it to go: the
        # masternode is named with it.
        foreign = f"rotate:{second.proTxHash}:{foreign_key_id}"
        for force in ([], [False]):
            assert_raises_rpc_error(-8, "is not in this node's keystore", holder.pqcl, "authorize", foreign_prepared,
                                    foreign, *force)
        for action in (meant, f"rotate:{foreign_key_id}", f"rotate:{victim.proTxHash}:{foreign_key_id}"):
            assert_raises_rpc_error(-8, f'the transaction is not what was to be authorised: its action is "{foreign}"',
                                    holder.pqcl, "authorize", foreign_prepared, action, True)
        assert_equal(holder.pqcl("authorize", foreign_prepared, foreign, True)["newKeyId"], foreign_key_id)
        assert_equal(holder.pqcl("authorize", prepared, meant)["type"], "replacement")
        assert_equal(holder.pqcl("authorize", prepared, f"rotate:{second.proTxHash}:{frozen_key['keyId']}")["type"], "replacement")
        assert_equal(holder.pqcl("authorize", exit_prepared, leaves)["type"], "exit")
        # From the command line, where every argument is a string until the client has read it
        assert_equal(holder.cli.pqcl("authorize", exit_prepared, leaves, False)["type"], "exit")
        assert_equal(holder.cli.pqcl("authorize", foreign_prepared, foreign, True)["newKeyId"], foreign_key_id)

        # The wallet keeps the inputs of what it has prepared, until it has signed them
        def inputs(tx_hex):
            return {(tx_in.prevout.hash, tx_in.prevout.n) for tx_in in tx_from_hex(tx_hex).vin}

        def kept():
            return {(int(coin["txid"], 16), coin["vout"]) for coin in node0.listlockunspent()}
        assert inputs(prepared) | inputs(other_prepared) <= kept()
        assert_equal(inputs(prepared) & inputs(other_prepared), set())
        # And it signs them for the transaction it prepared and no other. The outputs are not
        # what the key signs for, and the key signs for whatever inputs it is shown.
        for change in ("pays somebody else", "pays less", "pays nobody", "spends more", "has another lock time"):
            changed = tx_from_hex(prepared)
            if change == "pays somebody else":
                changed.vout[0].scriptPubKey = bytes.fromhex("51")
            elif change == "pays less":
                changed.vout[0].nValue -= 1000
            elif change == "pays nobody":
                changed.vout = []
            elif change == "spends more":
                changed.vin.append(tx_from_hex(other_prepared).vin[0])
            else:
                changed.nLockTime += 1
            assert_raises_rpc_error(-8, "or not as it was prepared", node0.protx, "pqcl_submit", changed.serialize().hex(),
                                    authorization)
        assert inputs(prepared) <= kept()
        assert_raises_rpc_error(-1, "bad-proupatt-auth", node0.protx, "pqcl_submit", other_prepared, authorization)
        assert_raises_rpc_error(-8, "the authorisation has 5 bytes", node0.protx, "pqcl_submit", prepared, "00" * 5)
        assert_raises_rpc_error(-8, "not an attestation key update that an attestation key authorises",
                                second.get_node(self).pqcl, "authorize",
                                node0.getblock(node0.getbestblockhash(), 2)["tx"][0]["hex"], leaves)
        self.log.info("What a transaction with a signature that fails costs the peer that sends it")
        rotation_hex = node0.protx("pqcl_submit", prepared, authorization, False)
        assert_equal(inputs(prepared) & kept(), set())
        assert node0.testmempoolaccept([rotation_hex])[0]["allowed"]
        self.check_scores(node0, rotation_hex, frozen_registration, authorization)

        # The signatures of an update are the last thing a node verifies. A transaction that is
        # not relayed for its input script is refused for that, whatever its other signatures
        # are, and without their having been looked at: its sender is not scored for them.
        not_relayed = self.with_high_s(rotation_hex)
        broken_not_relayed = self.with_high_s(self.with_broken_signatures(node0, rotation_hex, frozen_registration, authorization))
        for tx_hex in (not_relayed, broken_not_relayed):
            assert node0.testmempoolaccept([tx_hex])[0]["reject-reason"].startswith("non-mandatory-script-verify-flag")
        sender = node0.add_p2p_connection(P2PInterface())
        with node0.assert_debug_log(["non-mandatory-script-verify-flag"], unexpected_msgs=["Misbehaving", "bad-proupatt"]):
            sender.send_message(msg_tx(tx_from_hex(broken_not_relayed)))
            sender.sync_with_ping()
        assert sender.is_connected
        node0.disconnect_p2ps()

        self.log.info("An authorisation is for the inputs it was made for: nobody else takes the update's place")
        # Whoever sees the update before a node does could otherwise send that node its payload
        # on inputs of their own: one update per slot waits in a mempool, so the node would
        # refuse the real one, and what happens to the copy is up to whoever pays for it.
        copy_hex = self.on_other_inputs(node0, rotation_hex, frozen_registration)
        stale_hash_copy = self.on_other_inputs(node0, rotation_hex, frozen_registration, name_inputs=False)
        assert tx_from_hex(copy_hex).vin[0].prevout.hash != tx_from_hex(rotation_hex).vin[0].prevout.hash
        # Before the update is anywhere: the copy is not valid, and the node says why
        assert_equal(node0.testmempoolaccept([copy_hex])[0]["reject-reason"], "bad-proupatt-auth")
        assert_equal(node0.testmempoolaccept([stale_hash_copy])[0]["reject-reason"], "bad-protx-inputs-hash")
        for node in (node0, plain):
            sender = node.add_p2p_connection(P2PInterface())
            with node.assert_debug_log(["bad-proupatt-auth"]):
                sender.send_message(msg_tx(tx_from_hex(copy_hex)))
                sender.wait_for_disconnect()
            assert_equal(self.mempool(node), [])
        rotation = node0.sendrawtransaction(rotation_hex)
        self.sync_mempools([node0, plain])
        # While it waits, the slot's place in the mempool is taken. That is found before a
        # signature is looked at, and costs the sender of a copy nothing.
        broken_copy = self.with_broken_signatures(node0, copy_hex, frozen_registration, authorization)
        for tx_hex in (copy_hex, broken_copy):
            assert_equal(node0.testmempoolaccept([tx_hex])[0]["reject-reason"], "protx-dup")
        sender = node0.add_p2p_connection(P2PInterface())
        with node0.assert_debug_log(["protx-dup"], unexpected_msgs=["Misbehaving", "bad-proupatt"]):
            sender.send_message(msg_tx(tx_from_hex(broken_copy)))
            sender.sync_with_ping()
        assert sender.is_connected
        node0.disconnect_p2ps()
        # The plain node is to give this block up again below. It is cut off before the block
        # exists and handed it, so that it holds no certificate for it: a node that does is
        # taken back to a block it gave up as soon as its ChainLock handler looks.
        plain.setnetworkactive(False)
        self.wait_until(lambda: plain.getconnectioncount() == 0)
        network = [node for node in self.nodes if node.index != plain.index]
        rotation_block = self.mine_transactions(nodes=network)
        plain.submitblock(node0.getblock(rotation_block, 0))
        assert_equal(plain.getbestblockhash(), rotation_block)
        assert_equal(self.registered_key(second)["keyId"], frozen_key["keyId"])
        keys[second.proTxHash] = frozen_key

        self.log.info("A reorganisation that takes a rotation back does not lose it to what its new key signed since")
        # The new key signs its exit, good for the next block only. That block is mined before
        # the exit is ten minutes old, so it is never mined.
        exit_tx = self.exit_key(second.proTxHash, second.get_node(self), expiry=node0.getblockcount() + 1)
        self.sync_mempools(network)
        plain.sendrawtransaction(node0.getrawtransaction(exit_tx))
        plain.invalidateblock(rotation_block)
        # The exit names a key that is not in the slot on this tip. It goes, and the rotation
        # that the block had comes back: one place per slot, and it is the rotation's.
        assert_equal(self.mempool(plain), [rotation])
        # The fork block was a tip on the node's way: with the block back, the exit is too
        plain.reconsiderblock(rotation_block)
        assert_equal(plain.getbestblockhash(), rotation_block)
        assert_equal(self.mempool(plain), [exit_tx])
        assert exit_tx in node0.getrawmempool()
        plain.setnetworkactive(True)
        for i in range(len(self.nodes)):
            if i != plain.index:
                self.ensure_connected(i, plain.index)
        self.mine(1)
        for node in self.nodes:
            self.wait_until(lambda: exit_tx not in node.getrawmempool())
        assert_equal(self.registered_key(second)["keyId"], frozen_key["keyId"])
        self.mine(2 * CYCLE)
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested())

        if self.options.scheme == "xmss":
            self.log.info("XMSS keys that run out of leaves leave the quorum")
            exhausted = self.mninfo[2:4]
            last_heights = [self.registered_key(mn)["startHeight"] + XMSS_HEIGHTS - 1 for mn in exhausted]
            first_without = (min(last_heights) // CYCLE) * CYCLE
            if min(last_heights) % CYCLE == CYCLE - 1:
                first_without += CYCLE
            self.mine_to(first_without - 1)
            assert node0.pqcl("status")["tipQuorum"]["valid"]
            last_locked = self.mine_until_attested() if node0.getblockcount() < first_without - 2 else None
            self.mine_to(max(last_heights) + CYCLE)
            status = node0.pqcl("status")
            assert not status["tipQuorum"]["valid"]
            assert_equal(status["registeredKeys"], len(self.mninfo) - 1)
            best_before = node0.getbestchainlock()["height"]
            assert_greater_than(first_without, best_before)
            unlocked = self.mine(1)[0]
            self.wait_for_chainlocked_block(node0, unlocked, expected=False, timeout=4)
            assert_equal(node0.getbestchainlock()["height"], best_before)
            assert last_locked is None or node0.getblock(last_locked)["chainlock"]
            listed = {key["keyId"]: key for key in exhausted[0].get_node(self).pqcl("listkeys")}
            assert_greater_than(node0.getblockcount(), listed[keys[exhausted[0].proTxHash]["keyId"]]["lastHeight"])

            self.log.info("Their management keys still authorise the successors, and certificates resume")
            # The other two keys are as old and are replaced with them
            for mn in self.mninfo[:4]:
                keys[mn.proTxHash], registration = self.new_registration(mn)
                self.rotate_key(mn.proTxHash, registration, mn.get_node(self))
            self.mine_transactions()
            for mn in self.mninfo[:4]:
                assert_equal(self.registered_key(mn)["keyId"], keys[mn.proTxHash]["keyId"])
            self.mine(2 * CYCLE)
            assert node0.pqcl("status")["tipQuorum"]["valid"]
            self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested())

        self.log.info("A node that syncs from the genesis block agrees and learns the ChainLock")
        initialize_datadir(self.options.tmpdir, len(self.nodes), self.chain)
        self.add_nodes(1, extra_args=[self.extra_args[plain.index]])
        fresh = self.nodes[-1]
        self.start_node(fresh.index)
        assert_equal(fresh.getblockcount(), 0)
        self.bump_mocktime(1)
        self.connect_running(fresh.index, plain.index)
        self.connect_running(fresh.index, 0)
        force_finish_mnsync(fresh)
        self.sync_blocks([node0, fresh], timeout=240)
        self.wait_until(lambda: fresh.getbestchainlock()["blockhash"] == node0.getbestchainlock()["blockhash"], timeout=60)
        # Not necessarily the same certificate: any threshold of the quorum's signatures makes one
        best = fresh.getbestchainlock()
        assert node0.verifychainlock(best["blockhash"], best["proof"])
        assert_equal(fresh.pqcl("status")["stages"], node0.pqcl("status")["stages"])
        for mn in self.mninfo:
            assert_equal(fresh.protx("info", mn.proTxHash)["state"], node0.protx("info", mn.proTxHash)["state"])
        locked = self.mine_until_attested()
        self.wait_for_chainlocked_block(fresh, locked)

        self.log.info("From the freeze on, nothing an operator, owner or collateral key signs changes who attests")
        holders = self.mninfo[:4]
        revoked, serviced, departed, reassigned = holders
        for mn in holders:
            assert node0.protx("info", mn.proTxHash)["state"]["attestationKeysFrozen"]
        assert "attestationKeysFrozen" not in node0.protx("info", victim.proTxHash)["state"]
        self.mine(2 * CYCLE)
        seats = sorted(mn.proTxHash for mn in holders)
        assert_equal(sorted(m["proTxHash"] for m in node0.pqcl("quorum")["members"]), seats)
        attested_before = {mn.proTxHash: self.attested_heights(mn) for mn in holders}

        # The operator key (BLS) revokes one masternode and moves another to a new address
        node0.protx("revoke", revoked.proTxHash, revoked.keyOperator, 0, self.fee_addr)
        serviced.update_service(node0, True, addrs_core_p2p=f"127.0.0.2:{serviced.nodePort}", fundsAddr=self.fee_addr)
        # The owner key (ECDSA) gives a third to another operator
        reassigned.update_registrar(node0, True, pubKeyOperator=node0.bls("generate")["public"], votingAddr="",
                                    rewards_address="", fundsAddr=self.fee_addr)
        # The collateral key (ECDSA) spends the collateral of a fourth
        info = node0.protx("info", departed.proTxHash)
        collateral = {"txid": info["collateralHash"], "vout": info["collateralIndex"]}
        spend = node0.createrawtransaction([collateral], {node0.getnewaddress(): departed.get_collateral_value() - Decimal("0.001")})
        node0.sendrawtransaction(node0.signrawtransactionwithwallet(spend)["hex"])
        # Their peers drop masternodes that are no longer what they were registered as, some of
        # them before the block that says so has reached them. The nodes go on as they are: what
        # attests is the key in the keystore.
        dropped = {mn.nodeIdx for mn in (revoked, reassigned, departed)}
        self.mine_transactions(nodes=[n for n in self.nodes if n.index not in dropped])
        self.reconnect_dropped(dropped, (0, plain.index))
        for other in (0, plain.index):
            self.ensure_connected(serviced.nodeIdx, other)
        self.sync_blocks()

        states = {mn.proTxHash: node0.protx("info", mn.proTxHash)["state"] for mn in (revoked, serviced, reassigned)}
        assert states[revoked.proTxHash]["PoSeBanHeight"] != -1
        assert states[reassigned.proTxHash]["PoSeBanHeight"] != -1
        assert_equal(states[serviced.proTxHash]["PoSeBanHeight"], -1)
        for mn in (revoked, serviced, reassigned):
            assert_equal(states[mn.proTxHash]["attestationKeys"][0]["keyId"], keys[mn.proTxHash]["keyId"])
        assert_raises_rpc_error(-8, "not found", node0.protx, "info", departed.proTxHash)
        assert_equal(node0.pqcl("status")["departedAttesters"], 1)
        assert_equal(node0.pqcl("status")["registeredKeys"], 4)
        # In the simplified list the one that left stays, as an entry that is not valid, with its key
        listed = {entry["proRegTxHash"]: entry for entry in node0.protx("diff", 1, node0.getblockcount())["mnList"]}
        assert not listed[departed.proTxHash]["isValid"]
        assert_equal(listed[departed.proTxHash]["attestationKeys"][0]["keyId"], keys[departed.proTxHash]["keyId"])
        # A light client is sent the same, and what it is sent adds up to the root in the coinbase.
        # (The framework reads list entries without extended addresses: once v24 is active, which
        # the longer XMSS run reaches, the service update above wrote one that it cannot read.)
        light = node0.add_p2p_connection(ListPeer())
        tip = int(node0.getbestblockhash(), 16)
        if all(entry["nVersion"] <= 2 for entry in listed.values()):
            light.send_message(msg_getmnlistd(0, tip))
            light.wait_until(lambda: light.diff is not None)
            sent = {format(entry.proRegTxHash, "064x"): entry for entry in light.diff.mnList}
            assert_equal(sorted(sent), sorted(listed))
            assert not sent[departed.proTxHash].isValid
            for pro_tx_hash, entry in sent.items():
                # The entry, and with it the list root, covers the height since which a key holds its slot
                assert_equal([(key[0], key[1], format(key[2], "064x"), key[3]) for key in entry.attKeys],
                             [(key["schemeId"], key["startHeight"], key["keyId"], key["registeredHeight"])
                              for key in listed[pro_tx_hash].get("attestationKeys", [])])
            assert_equal(sum(1 for entry in sent.values() if entry.attKeys), 4)
            cbtx = CCbTx()
            cbtx.deserialize(BytesIO(light.diff.cbTx.vExtraPayload))

            def root(entries):
                return CBlock.get_merkle_root([hash256(entry.serialize(with_version=False)) for entry in
                                               sorted(entries, key=lambda entry: ser_uint256(entry.proRegTxHash))])
            assert_equal(root(sent.values()), cbtx.merkleRootMNList)
            # A peer of an earlier protocol version is sent what it can read: every entry under
            # the version field it knows, and no key. That is not the list the coinbase commits
            # to, and the peer finds that out when it computes the root.
            older = node0.add_p2p_connection(OlderListPeer())
            older.send_message(msg_getmnlistd(0, tip))
            older.wait_until(lambda: older.diff is not None)
            assert_equal(older.diff.cbTx.serialize(), light.diff.cbTx.serialize())
            unkeyed = {format(entry.proRegTxHash, "064x"): entry for entry in older.diff.mnList}
            assert_equal(sorted(unkeyed), sorted(sent))
            for pro_tx_hash, entry in unkeyed.items():
                assert_equal(entry.attKeys, [])
                assert_equal(entry.nVersion, sent[pro_tx_hash].nVersion)
                keyed = sent[pro_tx_hash].serialize()
                # The same bytes but for the bit that announces keys and the keys behind the entry
                assert_equal(entry.serialize(), keyed if not sent[pro_tx_hash].attKeys else
                             bytes([keyed[0], keyed[1] & 0x7f]) + keyed[2:len(entry.serialize())])
            assert root(unkeyed.values()) != cbtx.merkleRootMNList
            older.peer_disconnect()
            older.wait_for_disconnect()
        # The rotation info is made of such lists and is served like them
        rotation = node0.quorum("rotationinfo", format(tip, "064x"))
        assert any(entry.get("attestationKeys") for entry in rotation["mnListDiffTip"]["mnList"])
        with node0.assert_debug_log([], unexpected_msgs=["Misbehaving"]):
            light.send_and_ping(msg_getqrinfo([int(node0.getblockhash(0), 16)], tip))
        self.wait_until(lambda: node0.getpeerinfo()[-1]["bytessent_per_msg"].get("qrinfo", 0) > 0)
        node0.disconnect_p2ps()

        self.mine(2 * CYCLE)
        quorum = node0.pqcl("quorum")
        assert quorum["valid"]
        assert_equal(sorted(m["proTxHash"] for m in quorum["members"]), seats)
        locked = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(locked)
        for _ in range(CYCLE):
            self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested())
        for mn in holders:
            assert_greater_than(self.attested_heights(mn), attested_before[mn.proTxHash])

        self.log.info("The holder that is no longer a masternode replaces its key with that key, and with nothing else")
        new_key, registration = self.new_registration(departed)
        assert_raises_rpc_error(-1, "bad-proupatt-frozen", node0.protx, "pqcl_register", departed.proTxHash,
                                registration, departed.keyOperator, self.fee_addr)
        self.rotate_key(departed.proTxHash, registration, departed.get_node(self), expiry=node0.getblockcount() + 20)
        self.mine_transactions()
        keys[departed.proTxHash] = new_key
        self.mine(2 * CYCLE)
        quorum = node0.pqcl("quorum")
        assert_equal(sorted(m["proTxHash"] for m in quorum["members"]), seats)
        assert_equal(next(m for m in quorum["members"] if m["proTxHash"] == departed.proTxHash)["attestationKey"]["keyId"],
                     new_key["keyId"])
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested())
        self.log.info("A transaction of the owner key ahead of a key's own in one block does not stop it")
        # The veto an operator, owner or collateral key had: both are mined, the other first
        vetoed_key, registration = self.new_registration(reassigned)
        node0.settxfee(Decimal("0.00001"))
        prepared, authorization = self.prepare_rotation(reassigned.proTxHash, registration, reassigned.get_node(self))
        rotation = node0.protx("pqcl_submit", prepared, authorization)
        node0.settxfee(Decimal("0.01"))
        veto = reassigned.update_registrar(node0, True, pubKeyOperator=node0.bls("generate")["public"], votingAddr="",
                                           rewards_address="", fundsAddr=self.fee_addr)
        node0.settxfee(0)
        order = node0.getblock(self.mine_transactions(), 1)["tx"]
        assert_greater_than(order.index(rotation), order.index(veto))
        assert_equal(self.registered_key(reassigned)["keyId"], vetoed_key["keyId"])
        keys[reassigned.proTxHash] = vetoed_key
        # A signature for the same replacement again is as good as the first and costs as little
        self.log.info("An authorisation is good until the height it names")
        expiring_key, registration = self.new_registration(departed)
        prepared, authorization = self.prepare_rotation(departed.proTxHash, registration, departed.get_node(self),
                                                        expiry=node0.getblockcount() + 2)
        self.mine(2)
        assert_raises_rpc_error(-1, "bad-proupatt-auth-expiry", node0.protx, "pqcl_submit", prepared, authorization)
        for expiry in (node0.getblockcount(), node0.getblockcount() + 5000):
            assert_raises_rpc_error(-8, "the expiry height must be above the tip", node0.protx, "pqcl_prepare_rotate",
                                    departed.proTxHash, registration, self.fee_addr, expiry)
        # An update that waits in the mempool until no block can take it is dropped there, and
        # does not keep the next one out
        waiting = self.rotate_key(departed.proTxHash, registration, departed.get_node(self), expiry=node0.getblockcount() + 2)
        self.mine(1)
        assert waiting in node0.getrawmempool()
        assert_raises_rpc_error(-26, "protx-dup", self.rotate_key, departed.proTxHash, registration, departed.get_node(self))
        self.mine(1)
        assert waiting not in node0.getrawmempool()
        self.rotate_key(departed.proTxHash, registration, departed.get_node(self))
        self.mine_transactions()
        keys[departed.proTxHash] = expiring_key

        self.log.info("What a key signed while it held its slot before does not apply when it holds it again")
        first_key = keys[reassigned.proTxHash]
        signer = reassigned.get_node(self)
        _, to_another = self.new_registration(reassigned)
        from_first_tenure = self.prepare_rotation(reassigned.proTxHash, to_another, signer, expiry=node0.getblockcount() + 400)
        # The wallet keeps its coins for it
        kept = [{"txid": format(vin.prevout.hash, "064x"), "vout": vin.prevout.n} for vin in tx_from_hex(from_first_tenure[0]).vin]
        assert all(coin in node0.listlockunspent() for coin in kept)
        for make_registration in (
                lambda: self.new_registration(reassigned)[1],
                lambda: signer.pqcl("registration", reassigned.proTxHash, first_key["keyId"])["registration"]):
            registration = make_registration()
            self.rotate_key(reassigned.proTxHash, registration, signer)
            self.mine_transactions()
        # The key is back in its slot, since another height
        back = self.registered_key(reassigned)
        assert_equal((back["keyId"], back["registeredHeight"]), (first_key["keyId"], node0.getblockcount()))
        assert_raises_rpc_error(-1, "bad-proupatt-auth-tenure", node0.protx, "pqcl_submit", *from_first_tenure)
        assert_raises_rpc_error(-8, "prepare it again", signer.pqcl, "authorize", from_first_tenure[0], "exit")
        node0.lockunspent(True, kept)
        again = self.rotate_key(reassigned.proTxHash, to_another, signer, submit=False)
        assert node0.testmempoolaccept([again])[0]["allowed"]

        self.log.info("A masternode registered after the freeze gets no seat")
        newcomer = self.dynamically_prepare_masternode(len(self.nodes) + 2)
        self.mninfo.remove(newcomer)
        newcomer_key = node0.pqcl("keygen", self.options.scheme, 10)
        registration = node0.pqcl("registration", newcomer.proTxHash, newcomer_key["keyId"])["registration"]
        assert_raises_rpc_error(-1, "bad-proupatt-frozen", node0.protx, "pqcl_register", newcomer.proTxHash,
                                registration, newcomer.keyOperator, self.fee_addr)
        self.mine(2 * CYCLE)
        assert_equal(sorted(m["proTxHash"] for m in node0.pqcl("quorum")["members"]), seats)

        self.log.info("A node that was not there and a node that restarts see the same quorum")
        self.sync_blocks([node0, fresh], timeout=120)
        self.restart_node(plain.index)
        for node in (fresh, plain):
            assert_equal(node.pqcl("quorum")["members"], node0.pqcl("quorum")["members"])
            assert_equal(node.pqcl("status")["departedAttesters"], 1)
        for i in range(len(self.nodes)):
            if i != plain.index:
                self.ensure_connected(i, plain.index)
        self.wait_for_chainlocked_block_all_nodes(self.mine_until_attested())

        self.log.info("A key leaves its slot when it says so itself, and the slot stays empty")
        self.exit_key(serviced.proTxHash, serviced.get_node(self))
        self.mine_transactions()
        state = node0.protx("info", serviced.proTxHash)["state"]
        assert "attestationKeys" not in state and state["attestationKeysFrozen"]
        assert_equal(node0.pqcl("status")["registeredKeys"], 3)
        _, registration = self.new_registration(serviced)
        assert_raises_rpc_error(-1, "bad-proupatt-frozen", node0.protx, "pqcl_register", serviced.proTxHash,
                                registration, serviced.keyOperator, self.fee_addr)
        assert_raises_rpc_error(-8, "no key of this scheme to replace", node0.protx, "pqcl_prepare_rotate",
                                serviced.proTxHash, registration, self.fee_addr)
        assert_raises_rpc_error(-8, "the masternode has no key of this scheme", node0.protx, "pqcl_prepare_exit",
                                serviced.proTxHash, self.options.scheme, self.fee_addr)
        # One seat short of a quorum: the network said so itself, nobody took it away
        self.mine(2 * CYCLE)
        assert not node0.pqcl("status")["tipQuorum"]["valid"]

        self.log.info("The holder that is no longer a masternode leaves the same way, and is gone from the list")
        self.exit_key(departed.proTxHash, departed.get_node(self))
        self.mine_transactions()
        status = node0.pqcl("status")
        assert_equal((status["registeredKeys"], status["departedAttesters"]), (2, 0))
        listed = [entry["proRegTxHash"] for entry in node0.protx("diff", 1, node0.getblockcount())["mnList"]]
        assert departed.proTxHash not in listed
        assert_equal(plain.pqcl("status")["departedAttesters"], 0)


if __name__ == '__main__':
    PQCLNetworkTest().main()
