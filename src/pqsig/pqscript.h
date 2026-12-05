// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_PQSCRIPT_H
#define BITCOIN_PQSIG_PQSCRIPT_H

#include <pqsig/pqsig.h>
#include <pubkey.h>
#include <script/script.h>
#include <span.h>
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <vector>

class CTxIn;

/** Building and reading the script trees of post-quantum outputs. */
namespace pqsig {

using TypedPubKey = std::vector<unsigned char>;

TypedPubKey TypedShrincsPubKey(const shrincs::PubKey& pubkey);
TypedPubKey TypedSlhDsaPubKey(const SlhDsaPubKey& pubkey);
TypedPubKey TypedMlDsa44PubKey(const MlDsa44PubKey& pubkey);
/** A compressed secp256k1 key is already typed by its parity byte. */
TypedPubKey TypedEcdsaPubKey(const CPubKey& pubkey);

bool IsEcdsaKeyType(uint8_t key_type);
/** Whether a typed key has a known type and the size that type requires. */
bool IsValidTypedPubKey(Span<const unsigned char> typed_pubkey);

/** <key 1> OP_CHECKSIGVERIFY ... <key n> OP_CHECKSIG: every key must sign. */
CScript AllOfLeafScript(const std::vector<TypedPubKey>& keys);
/** The keys of a script AllOfLeafScript() can produce, in script order. */
std::optional<std::vector<TypedPubKey>> ParseAllOfLeafScript(const CScript& script);

/** What a witness needs, after the signatures, to spend a post-quantum output through one leaf. */
struct LeafSpend {
    CScript script;
    //! Control block: the leaf version byte and the Merkle path to the root.
    std::vector<unsigned char> control;
};

/** A script tree of leaves that all have PQ_LEAF_VERSION. */
struct ScriptTree {
    uint256 root;
    //! One entry per leaf, in the order the leaves were given.
    std::vector<LeafSpend> leaves;
};

/**
 * Build the tree over the given leaf scripts: adjacent nodes are paired level
 * by level, and an odd node moves up unpaired. One leaf is its own root.
 * Empty if there are no leaves or more than 2**PQ_CONTROL_MAX_NODE_COUNT can fit.
 */
std::optional<ScriptTree> BuildScriptTree(const std::vector<CScript>& leaf_scripts);

CScript ScriptForMerkleRoot(const uint256& root);

/**
 * Whether an input commits to a witness that ends the way a spend of a post-quantum output
 * does: its last item has the size and version of a control block. Says nothing about what
 * the input spends, and is false for an input whose witness was left out; a cheap test for
 * what is worth a closer look.
 */
bool HasPQSpendShape(const CTxIn& txin);

/**
 * Whether a witness has an item of the size of a SHRINCS signature made with a state, with
 * its hash type, under the leaf and the control block that end a spend, and the leaf does not
 * say that it cannot be one: a leaf that is keys alone, none of them a SHRINCS key, has no such
 * signature under it (a signature of another scheme can have that size). Says nothing else
 * about what the item is.
 */
bool MayCarryStatefulSignature(const CScriptWitness& witness);

} // namespace pqsig

#endif // BITCOIN_PQSIG_PQSCRIPT_H
