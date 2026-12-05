#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""After the freeze of attestation key registration (deployment "pqcl"), who holds an
attester slot depends on nothing but the slot's attestation keys and their own transactions.

One run per signature scheme (--scheme=mldsa65 or --scheme=xmss). Each round builds a
block after the freeze height that mixes, in the order of random fees,

- changes signed by the attestation keys (a replacement, an exit), with
- every transaction an operator, owner, share-owner or collateral key can sign about
  the same masternodes: a new operator key, a new voting address, a revocation, a
  service update, a spend of the collateral, a registration on a collateral in use,
  and for shared masternodes a registrar update, a share update and a dissolution.
  Each of these kinds is mined ahead of a replacement of the same masternode's key at
  least once.

Before that, a slot whose key changed in the last blocks before the freeze height (the
contest window) is frozen empty, and a slot that changed a block earlier keeps its key.

The attester slots after a round's block must be the slots after a block with the first
group alone, which a node that never saw the second group mines. The masternode list is
then compared height by height between the node that connected the blocks, a node that
restarted and rebuilt it from what it stored, and a node that rebuilt its chain state.
"""

import json
import random
from decimal import Decimal

from test_framework.messages import COIN, tx_from_hex
from test_framework.pqcl import PQCLTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
    softfork_active,
)

QUORUM_SIZE = 4
THRESHOLD = 3
CYCLE = 8
V24_MIN_ACTIVATION_HEIGHT = 250
ACTIVATION = 340
FREEZE_HEIGHT = ACTIVATION + 40
CONTEST_WINDOW = 6
REGULAR = 10
SHARED = 4
ROUNDS = 10
SERVICE_PORT = 31000
# The list is stored whole every 576 blocks: the comparison runs across one such height
LAST_HEIGHT = 580


class Holder:
    """A masternode with an attester slot, and what this test knows about it."""

    def __init__(self, pro_tx_hash, operator, mn=None, shares=0):
        self.proTxHash = pro_tx_hash
        self.operator = operator
        self.mn = mn
        self.shares = shares
        # Still a masternode, and with an operator key in place
        self.listed = True
        self.revoked = False

    def actions(self):
        if not self.listed:
            return []
        # A revoked masternode has no operator key to sign with until its owners name one
        actions = ["operator_key"] + ([] if self.revoked else ["voting_key", "revoke", "service"])
        actions += ["share"] if self.shares else []
        # Those after which it is no masternode come up less often
        return 3 * actions + (["dissolve"] if self.shares else ["spend", "reuse"])


class PQCLFreezeTest(PQCLTestFramework):
    CYCLE = CYCLE

    def set_test_params(self):
        # node 0: wallet of every key, miner. node 1 follows. node 2 mines the blocks that hold
        # what the attestation keys signed and no more.
        self.set_dash_test_params(3, 0, extra_args=[[
            f"-vbparams=v24:{self.mocktime}:999999999999:{V24_MIN_ACTIVATION_HEIGHT}:10:8:6:5:0",
        ] for _ in range(3)])

    def setup_network(self):
        for args in self.extra_args:
            args.extend([
                f"-pqclactivationheight={ACTIVATION}",
                f"-pqclparams={self.options.scheme}:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:-1:{FREEZE_HEIGHT}:{CONTEST_WINDOW}",
                "-debug=pqcl",
            ])
        super().setup_network()

    def mine_to(self, height, nodes=None):
        while self.nodes[0].getblockcount() < height:
            self.mine(min(40, height - self.nodes[0].getblockcount()), nodes)

    def set_fee(self, place=None):
        """Fee rates over two orders of magnitude: miners order a block by them. `place` puts a
        transaction ahead of ("first") or behind ("last") every transaction with a random fee."""
        duffs_per_byte = {"first": 400, "last": 1}.get(place) or random.choice([2, 5, 10, 20, 50, 100, 200])
        self.nodes[0].settxfee(Decimal(duffs_per_byte) / 100000)

    def register_shared(self, n):
        node0 = self.nodes[0]
        operator = node0.bls("generate")
        shares = [{"amount": amount * COIN, "refundAddress": node0.getnewaddress(), "ownerAddress": node0.getnewaddress()}
                  for amount in (600, 400)]
        raw = node0.createrawtransaction([], {node0.getnewaddress(): 1000})
        funding = tx_from_hex(node0.fundrawtransaction(raw, {"feeRate": 0.0001})["hex"])
        funding.vout = [out for out in funding.vout if out.nValue != 1000 * COIN]
        prepared = node0.protx("shared_register_prepare", funding.serialize().hex(), shares,
                               f"127.0.2.{n + 1}:{SERVICE_PORT}", operator["public"], node0.getnewaddress(), 0, 30, 50 * COIN)
        sigs = node0.protx("shared_sign", prepared["tx"])["signatures"]
        signed = node0.signrawtransactionwithwallet(node0.protx("shared_combine", prepared["tx"], sigs))
        return Holder(node0.sendrawtransaction(signed["hex"]), operator, shares=len(shares))

    def new_key(self, holder):
        node0 = self.nodes[0]
        key = node0.pqcl("keygen", self.options.scheme, 10)
        return key["keyId"], node0.pqcl("registration", holder.proTxHash, key["keyId"])["registration"]

    def tenures(self, node, height):
        """Since when each key of a masternode holds its slot (of entries that are masternodes)."""
        return {entry["proTxHash"]: [(key["keyId"], key["registeredHeight"]) for key in entry["state"]["attestationKeys"]]
                for entry in node.protx("list", "registered", True, height) if entry["state"].get("attestationKeys")}

    def slots(self, node, height):
        """Attester slots by masternode: of masternodes and of holders that are masternodes no more."""
        return {entry["proRegTxHash"]: [key["keyId"] for key in entry["attestationKeys"]]
                for entry in node.protx("diff", 1, height)["mnList"] if entry.get("attestationKeys")}

    def block_txids(self, node, block_hash):
        """The block's transactions in their order, without the coinbase and quorum commitments."""
        return [tx["txid"] for tx in node.getblock(block_hash, 2)["tx"] if tx["type"] not in (5, 6)]

    def fingerprint(self, node, height):
        diff = node.protx("diff", 1, height)
        listed = node.protx("list", "registered", True, height)
        for entry in listed:
            for volatile in ("metaInfo", "wallet", "confirmations"):
                entry.pop(volatile, None)
        return json.dumps({
            "simplified": sorted(diff["mnList"], key=lambda entry: entry["proRegTxHash"]),
            "root": diff["merkleRootMNList"],
            "listed": sorted(listed, key=lambda entry: entry["proTxHash"]),
        }, sort_keys=True)

    def compare_lists(self, reference, node, first, last):
        differing = [height for height in range(first, last + 1) if self.fingerprint(node, height) != reference[height]]
        assert_equal(differing, [])

    def act(self, holder, action, place):
        """One transaction of an operator, owner, share-owner or collateral key about the masternode."""
        node0 = self.nodes[0]
        fee = self.fee_addr
        self.set_fee(place)
        # The two whose fee is an amount: about 200 and 400 bytes
        own_fee = 200000 if place == "first" else random.randint(2000, 60000)
        self.service_count += 1
        service = f"127.0.1.{self.service_count}:{SERVICE_PORT}"
        if action == "operator_key":
            operator = node0.bls("generate")
            if holder.shares:
                prepared = node0.protx("shared_update_registrar_prepare", holder.proTxHash, operator["public"], "", fee)
                sigs = node0.protx("shared_sign", prepared["tx"])["signatures"]
                txid = node0.protx("shared_combine", prepared["tx"], sigs, True)
            else:
                txid = holder.mn.update_registrar(node0, True, pubKeyOperator=operator["public"], fundsAddr=fee)
            return txid, lambda: (setattr(holder, "operator", operator), setattr(holder, "revoked", False))
        if action == "voting_key":
            if holder.shares:
                prepared = node0.protx("shared_update_registrar_prepare", holder.proTxHash, "", node0.getnewaddress(), fee)
                sigs = node0.protx("shared_sign", prepared["tx"])["signatures"]
                return node0.protx("shared_combine", prepared["tx"], sigs, True), None
            return holder.mn.update_registrar(node0, True, pubKeyOperator=holder.operator["public"],
                                              votingAddr=node0.getnewaddress(), fundsAddr=fee), None
        if action == "revoke":
            return (node0.protx("revoke", holder.proTxHash, holder.operator["secret"], 0, fee),
                    lambda: setattr(holder, "revoked", True))
        if action == "service":
            return node0.protx("update_service", holder.proTxHash, service, holder.operator["secret"], "", fee), None
        if action == "share":
            return node0.protx("shared_update_share", holder.proTxHash, 0, node0.getnewaddress(), fee), None
        if action == "dissolve":
            return (node0.protx("shared_dissolve", holder.proTxHash, 0, own_fee),
                    lambda: setattr(holder, "listed", False))
        mn = holder.mn
        if action == "spend":
            spend = node0.createrawtransaction([{"txid": mn.collateral_txid, "vout": mn.collateral_vout}],
                                               {node0.getnewaddress(): mn.get_collateral_value() - Decimal(own_fee) / COIN})
            return (node0.sendrawtransaction(node0.signrawtransactionwithwallet(spend)["hex"]),
                    lambda: setattr(holder, "listed", False))
        assert_equal(action, "reuse")
        txid = mn.register(node0, True, addrs_core_p2p=[service], ownerAddr=node0.getnewaddress(),
                           votingAddr=node0.getnewaddress(), pubKeyOperator=node0.bls("generate")["public"], fundsAddr=fee)
        return txid, lambda: setattr(holder, "listed", False)

    def one_round(self, holders):
        node0, follower, control = self.nodes
        parent = node0.getblockcount()
        height = parent + 1
        before = self.slots(node0, parent)
        seated = [holder for holder in holders if holder.proTxHash in before]
        own, other, kinds, expected, after_block, summary = {}, {}, {}, dict(before), [], []
        claimed = set()
        for holder in random.sample(seated, min(len(seated), random.randint(3, 6))):
            key_action = random.choice(5 * ["replace"] + ["exit"] + 2 * [None])
            actions = holder.actions()
            action = random.choice(actions) if actions and (key_action is None or random.random() < 0.8) else None
            # Every kind of transaction is to come ahead of a replacement of the key in a block
            # at least once: until it has, its fee puts it first and the replacement last
            # Each of these kinds once in a round, and each kind that ends a masternode once: three
            # shared masternodes that dissolve in one round leave nobody to update a share
            unmet = sorted((self.unmet - claimed) & set(actions))
            if unmet:
                key_action, action = "replace", random.choice(unmet)
            elif action in claimed and action in ("dissolve", "spend", "reuse"):
                action = None
            claimed.add(action)
            places = ("last", "first") if action in self.unmet and key_action == "replace" else (None, None)
            if key_action is None and action is None:
                key_action = "replace"
            if action:
                kinds[holder.proTxHash] = (action, key_action)

            def by_key():
                if key_action is None:
                    return
                self.set_fee(places[0])
                if key_action == "replace":
                    key_id, registration = self.new_key(holder)
                    own[holder.proTxHash] = self.rotate_key(holder.proTxHash, registration, node0)
                    expected[holder.proTxHash] = [key_id]
                elif key_action == "exit":
                    own[holder.proTxHash] = self.exit_key(holder.proTxHash, node0)
                    del expected[holder.proTxHash]

            def by_other_keys():
                if action is None:
                    return
                other[holder.proTxHash], then = self.act(holder, action, places[1])
                if then:
                    after_block.append(then)

            # The mempool takes the pair whichever comes first
            for step in random.sample([by_key, by_other_keys], 2):
                step()
            summary.append(f"{holder.proTxHash[:8]}{'s' if holder.shares else ''}: {key_action or '-'} + {action or '-'}")
        node0.settxfee(0)
        txids = list(own.values()) + list(other.values())
        assert_equal(sorted(self.mempool(node0)), sorted(txids))
        # No transaction waits for another one: the fee decides where it goes in the block
        assert_equal([txid for txid in txids if node0.getmempoolentry(txid)["depends"]], [])

        # What the attestation keys signed, in a block of a node that knows nothing else
        for txid in own.values():
            control.sendrawtransaction(node0.getrawtransaction(txid))
        self.bump_mocktime(10 * 60 + 1)
        alone_block = self.generate(control, 1, sync_fun=self.no_op)[0]
        assert_equal(sorted(self.block_txids(control, alone_block)), sorted(own.values()))
        alone = self.slots(control, height)
        alone_since = self.tenures(control, height)
        control.invalidateblock(alone_block)

        # And with everything else around it
        mixed = self.generate(node0, 1, sync_fun=lambda: self.sync_blocks([node0, follower]))[0]
        order = self.block_txids(node0, mixed)
        assert_equal(sorted(order), sorted(txids))
        assert_equal(control.submitblock(node0.getblock(mixed, 0)), None)
        overtaken = 0
        for pro_tx_hash in set(own) & set(other):
            if order.index(other[pro_tx_hash]) < order.index(own[pro_tx_hash]):
                overtaken += 1
                kind, key_action = kinds[pro_tx_hash]
                if key_action == "replace":
                    self.unmet.discard(kind)
        self.log.info(f"  block {height}: {'; '.join(summary)}; the other key came first for {overtaken} of "
                      f"{len(set(own) & set(other))} masternodes with both")

        assert_equal(alone, expected)
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), mixed)
            assert_equal(self.slots(node, height), alone)
            # And each key since the same height, where both blocks still list the masternode
            since = self.tenures(node, height)
            for pro_tx_hash in set(since) & set(alone_since):
                assert_equal(since[pro_tx_hash], alone_since[pro_tx_hash])
        for pro_tx_hash in own:
            if pro_tx_hash in alone_since and expected.get(pro_tx_hash) != before[pro_tx_hash]:
                assert_equal(alone_since[pro_tx_hash], [(expected[pro_tx_hash][0], height)])
        for then in after_block:
            then()
        return len(own), len(other), overtaken

    def run_test(self):
        node0 = self.nodes[0]
        self.service_count = 0
        while not softfork_active(node0, "v24"):
            self.mine(40)

        self.log.info(f"{REGULAR} masternodes and {SHARED} shared masternodes, an attestation key each")
        holders = []
        for i in range(REGULAR):
            mn = self.dynamically_prepare_masternode(len(self.nodes) + i)
            holders.append(Holder(mn.proTxHash, {"public": mn.pubKeyOperator, "secret": mn.keyOperator}, mn=mn))
        shared = [self.register_shared(n) for n in range(SHARED)]
        holders += shared
        self.fee_addr = node0.getnewaddress()
        # A confirmed input for every transaction of a round, so that none has to wait for another
        for _ in range(4):
            for _ in range(REGULAR + SHARED + 3 * ROUNDS):
                node0.sendtoaddress(self.fee_addr, 1)
            self.mine_transactions()
        assert_greater_than(ACTIVATION - 1, node0.getblockcount())
        self.mine_to(ACTIVATION)
        for holder in holders:
            _, registration = self.new_key(holder)
            node0.protx("pqcl_register", holder.proTxHash, registration, holder.operator["secret"], self.fee_addr)
        self.mine_transactions()
        assert_equal(node0.pqcl("status")["registeredKeys"], len(holders))

        self.log.info("A slot that changes in the contest window is frozen empty")
        assert_equal(node0.pqcl("status")["freezeContestWindow"], CONTEST_WINDOW)
        kept, voided = holders[0], [holders[1], shared[0]]
        new_keys = {}
        # Mined one block before the window, in its first block and in its last
        for holder, height in zip([kept] + voided, (FREEZE_HEIGHT - CONTEST_WINDOW - 1, FREEZE_HEIGHT - CONTEST_WINDOW,
                                                    FREEZE_HEIGHT - 1)):
            self.mine_to(height - 1)
            waiting = None
            if height == FREEZE_HEIGHT - 1:
                # The exit of a key that entered in the window is good for this block, which
                # empties the slot ahead of the freeze. A miner that leaves it out leaves it
                # for the freeze block, where it would be mined for nothing.
                in_window = voided[0]
                leaving = self.prepare_exit(in_window.proTxHash, node0)
                waiting = node0.protx("pqcl_submit", *leaving)
                node0.prioritisetransaction(waiting, -COIN)
                self.sync_mempools()
            new_keys[holder.proTxHash], registration = self.new_key(holder)
            node0.protx("pqcl_register", holder.proTxHash, registration, holder.operator["secret"], self.fee_addr)
            self.mine_transactions()
            assert_equal(node0.getblockcount(), height)
            if waiting is not None:
                # No mempool keeps it for the freeze block, and none takes it again
                for node in self.nodes:
                    assert waiting not in node.getrawmempool()
                assert_raises_rpc_error(-26, "proupatt-slot-voided-at-freeze", node0.protx, "pqcl_submit",
                                        *self.prepare_exit(in_window.proTxHash, node0))
            state = node0.protx("info", holder.proTxHash)["state"]
            assert_equal([(key["keyId"], key["registeredHeight"]) for key in state["attestationKeys"]],
                         [(new_keys[holder.proTxHash], height)])
        self.mine_to(FREEZE_HEIGHT)
        assert node0.pqcl("status")["frozen"]
        slots = self.slots(node0, FREEZE_HEIGHT)
        assert_equal(len(slots), len(holders) - len(voided))
        assert_equal(slots[kept.proTxHash], [new_keys[kept.proTxHash]])
        for holder in voided:
            state = node0.protx("info", holder.proTxHash)["state"]
            assert "attestationKeys" not in state and state["attestationKeysFrozen"]
            # Nothing brings it back: not the operator key, and the key that was in it has no say
            _, registration = self.new_key(holder)
            assert_raises_rpc_error(-1, "bad-proupatt-frozen", node0.protx, "pqcl_register", holder.proTxHash,
                                    registration, holder.operator["secret"], self.fee_addr)
            assert_raises_rpc_error(-8, "no key of this scheme to replace", node0.protx, "pqcl_prepare_rotate",
                                    holder.proTxHash, registration, self.fee_addr)

        self.log.info(f"{ROUNDS} blocks after the freeze: what the attestation keys sign, mixed with what other keys sign")
        # From here on node 2 has no peers: it is handed the blocks, and the transactions it is to mine
        control = self.nodes[2]
        self.restart_node(2)
        assert_equal(control.getconnectioncount(), 0)
        assert_equal(self.mempool(control), [])
        connected = self.nodes[:2]
        self.unmet = {"operator_key", "voting_key", "revoke", "service", "share", "dissolve", "spend", "reuse"}
        own = other = overtaken = 0
        for _ in range(ROUNDS):
            by_key, by_other_keys, other_first = self.one_round(holders)
            own, other, overtaken = own + by_key, other + by_other_keys, overtaken + other_first
            # Fee inputs with a confirmation for the next round
            assert_equal(control.submitblock(node0.getblock(self.mine(1, connected)[0], 0)), None)
        status = node0.pqcl("status")
        self.log.info(f"{own} transactions of attestation keys and {other} of other keys, {overtaken} times with the "
                      f"other key's first for one masternode; {status['registeredKeys']} slots are held, "
                      f"{status['departedAttesters']} of them by holders that are masternodes no more")
        assert_greater_than(own, ROUNDS)
        assert_greater_than(other, ROUNDS)
        # Every kind of transaction of another key was mined ahead of a replacement of the key
        assert_equal(self.unmet, set())

        self.log.info("The node that connected the blocks, one that restarts and one that rebuilds agree on every list")
        self.mine_to(LAST_HEIGHT, connected)
        for i in (0, 1):
            self.connect_nodes(2, i)
        self.sync_blocks()
        first, last = FREEZE_HEIGHT - 2, node0.getblockcount()
        reference = {height: self.fingerprint(node0, height) for height in range(first, last + 1)}
        self.compare_lists(reference, self.nodes[1], first, last)
        self.restart_node(1)
        self.compare_lists(reference, self.nodes[1], first, last)
        self.restart_node(2, extra_args=self.extra_args[2] + ["-reindex-chainstate"])
        self.compare_lists(reference, self.nodes[2], first, last)
        for i in (1, 2):
            self.connect_nodes(i, 0)
        self.mine(1)
        assert_equal(self.slots(self.nodes[1], last + 1), self.slots(node0, last + 1))


if __name__ == '__main__':
    PQCLFreezeTest().main()
