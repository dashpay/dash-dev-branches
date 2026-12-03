// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_RETIREMENT_H
#define BITCOIN_PQSIG_RETIREMENT_H

#include <pubkey.h>
#include <script/script.h>
#include <sync.h>

#include <optional>
#include <string>

class CBlockIndex;
class ChainstateManager;
namespace Consensus {
struct Params;
} // namespace Consensus

extern RecursiveMutex cs_main;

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
};

/** The state that applies to the block built on pindexPrev. */
RetirementState GetRetirementState(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/** The script verification flags the state adds for the block built on pindexPrev. */
unsigned int GetPQScriptFlags(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/** Every flag GetPQScriptFlags can return. */
unsigned int PQScriptFlagsMask();

/** Whether blocks this node creates signal for the miner lockdown. Off unless the miner asks. */
bool GetLockdownSignal();
void SetLockdownSignal(bool signal);

} // namespace pqsig

#endif // BITCOIN_PQSIG_RETIREMENT_H
