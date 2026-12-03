// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_RETIREMENT_H
#define BITCOIN_PQSIG_RETIREMENT_H

#include <pubkey.h>
#include <script/script.h>
#include <uint256.h>

#include <optional>
#include <set>
#include <string>

class CBlockIndex;
class VersionBitsCache;
namespace Consensus {
struct Params;
} // namespace Consensus

/**
 * The retirement of ECDSA-only spending.
 *
 * Once post-quantum outputs are active, either of two events starts it: a
 * block spends an output locked to the tripwire key, which proves that
 * secp256k1 ECDSA signatures can be forged, or miners activate the lockdown
 * deployment. A grace period later, an input whose script rests on ECDSA
 * signatures alone is invalid.
 */
namespace pqsig {

/** What the tripwire key is derived from, so that anyone can check nobody knows its private key. */
extern const std::string TRIPWIRE_TAG;

/**
 * The tripwire key: 0x02 followed by SHA256(TRIPWIRE_TAG || counter), for the
 * smallest 32-bit big-endian counter that gives the X coordinate of a
 * secp256k1 point.
 */
CPubKey DeriveTripwirePubKey();
const CPubKey& TripwirePubKey();

/** The tripwire key of a chain: TripwirePubKey(), unless the chain is a devnet or regtest that replaced it. */
CPubKey TripwirePubKeyFor(const Consensus::Params& params);

/** The two scripts whose spending is a tripwire proof: pay-to-pubkey and pay-to-pubkey-hash of the tripwire key. */
CScript TripwireP2PK(const CPubKey& key);
CScript TripwireP2PKH(const CPubKey& key);
bool IsTripwireScript(const CScript& script, const CPubKey& key);

struct RetirementState {
    //! Whether post-quantum outputs are active for the next block.
    bool pq_active{false};
    //! Height of the first block of this chain that holds a tripwire proof.
    std::optional<int> tripwire_height;
    //! Height from which the miner lockdown counts as active.
    std::optional<int> lockdown_height;
    //! Height of the first block in which an ECDSA-only spend is invalid.
    std::optional<int> retirement_height;
    //! Whether an ECDSA-only spend is invalid in the next block.
    bool ecdsa_retired{false};
    //! A retirement is scheduled, or the miner lockdown is locked in and will schedule one.
    bool retirement_foreseen{false};
};

/**
 * The state that applies to the block built on pindexPrev.
 *
 * tripwire_blocks are the blocks known to hold a tripwire proof. A block is
 * marked when it is connected, and a block is connected before any block
 * built on it, so every marked ancestor of pindexPrev is among them.
 */
RetirementState GetRetirementState(const CBlockIndex* pindexPrev, const Consensus::Params& params,
                                   VersionBitsCache& versionbitscache, const std::set<const CBlockIndex*>& tripwire_blocks);

/**
 * Identifies everything besides the chain that decides which blocks hold a tripwire proof: the
 * tripwire key and the parameters of the deployment of post-quantum outputs. Marks made under
 * one value say nothing under another.
 */
uint256 TripwireMarkParamsHash(const Consensus::Params& params);

/** The script verification flags a state adds. */
unsigned int ScriptFlagsFor(const RetirementState& state);

/** Every flag ScriptFlagsFor can return. */
unsigned int PQScriptFlagsMask();

/**
 * What the active chain's tip says about the next block, for code that has no chain at hand
 * and whose answer is not a consensus rule. Updated when the tip changes.
 */
bool AreOutputsActiveAtTip();
void SetOutputsActiveAtTip(bool active);

/**
 * Whether the next block is so close to the retirement of ECDSA-only spending, or past it, that
 * a transaction the retirement makes invalid gets no InstantSend lock any more. Follows the tip.
 */
bool IsInstantSendCutoffAtTip();
/** Record what the two questions above answer for the block that follows the one state is for. */
void SetStateAtTip(const RetirementState& state, int next_height, const Consensus::Params& params);

/**
 * Whether this node records which blocks hold a tripwire proof, which it always does. A test
 * switches it off to stand in for a version that does not have this code.
 */
bool TracksTripwire();
void SetTracksTripwire(bool tracks);

/** Whether blocks this node creates signal for the miner lockdown. Off unless the miner asks. */
bool GetLockdownSignal();
void SetLockdownSignal(bool signal);

} // namespace pqsig

#endif // BITCOIN_PQSIG_RETIREMENT_H
