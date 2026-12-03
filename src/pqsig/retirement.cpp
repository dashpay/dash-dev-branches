// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/retirement.h>

#include <addresstype.h>
#include <chain.h>
#include <consensus/params.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <deploymentstatus.h>
#include <script/interpreter.h>
#include <script/solver.h>
#include <validation.h>
#include <versionbits.h>

#include <algorithm>
#include <atomic>
#include <cassert>

namespace pqsig {

const std::string TRIPWIRE_TAG{"Dash PQ tripwire: secp256k1 point with unknown discrete logarithm"};

CPubKey DeriveTripwirePubKey()
{
    for (uint32_t counter = 0;; ++counter) {
        unsigned char data[CPubKey::COMPRESSED_SIZE];
        unsigned char ser_counter[4];
        WriteBE32(ser_counter, counter);
        data[0] = 0x02;
        CSHA256().Write(reinterpret_cast<const unsigned char*>(TRIPWIRE_TAG.data()), TRIPWIRE_TAG.size()).Write(ser_counter, 4).Finalize(data + 1);
        const CPubKey key{data};
        if (key.IsFullyValid()) return key;
    }
}

const CPubKey& TripwirePubKey()
{
    static const CPubKey key{DeriveTripwirePubKey()};
    return key;
}

CPubKey TripwirePubKeyFor(const Consensus::Params& params)
{
    if (!params.pqTestTripwirePubKey.empty()) return CPubKey{params.pqTestTripwirePubKey};
    return TripwirePubKey();
}

CScript TripwireP2PK(const CPubKey& key)
{
    return GetScriptForRawPubKey(key);
}

CScript TripwireP2PKH(const CPubKey& key)
{
    return GetScriptForDestination(PKHash(key));
}

bool IsTripwireScript(const CScript& script, const CPubKey& key)
{
    // The sizes of the two scripts, before building them to compare
    if (script.size() != CPubKey::COMPRESSED_SIZE + 2 && script.size() != 25) return false;
    return script == TripwireP2PK(key) || script == TripwireP2PKH(key);
}

RetirementState GetRetirementState(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    AssertLockHeld(::cs_main);
    RetirementState state;
    if (pindexPrev == nullptr) return state;
    const Consensus::Params& params{chainman.GetConsensus()};

    state.pq_active = DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_PQ);
    if (!state.pq_active) return state;
    const int pq_height{chainman.m_versionbitscache.StateSinceHeight(pindexPrev, params, Consensus::DEPLOYMENT_PQ)};

    // A block is marked when it is connected, and a block is connected before any block built on
    // it, so every marked ancestor of pindexPrev is in the set.
    for (const CBlockIndex* marked : chainman.m_blockman.m_pq_tripwire_blocks) {
        if (marked->nHeight > pindexPrev->nHeight || pindexPrev->GetAncestor(marked->nHeight) != marked) continue;
        if (!state.tripwire_height || marked->nHeight < *state.tripwire_height) state.tripwire_height = marked->nHeight;
    }

    if (DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_PQ_LOCKDOWN)) {
        const int since{chainman.m_versionbitscache.StateSinceHeight(pindexPrev, params, Consensus::DEPLOYMENT_PQ_LOCKDOWN)};
        state.lockdown_height = std::max(since, pq_height);
    }

    std::optional<int> start{state.tripwire_height};
    if (state.lockdown_height && (!start || *state.lockdown_height < *start)) start = state.lockdown_height;
    if (start) {
        assert(params.nPQRetirementGrace >= 1);
        state.retirement_height = *start + params.nPQRetirementGrace;
        state.ecdsa_retired = pindexPrev->nHeight + 1 >= *state.retirement_height;
    }
    return state;
}

unsigned int GetPQScriptFlags(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    const RetirementState state{GetRetirementState(pindexPrev, chainman)};
    unsigned int flags{SCRIPT_VERIFY_NONE};
    if (state.pq_active) flags |= SCRIPT_VERIFY_PQ;
    if (state.ecdsa_retired) flags |= SCRIPT_VERIFY_ECDSA_RETIRED;
    return flags;
}

unsigned int PQScriptFlagsMask()
{
    return SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_ECDSA_RETIRED;
}

static std::atomic<bool> g_lockdown_signal{false};

bool GetLockdownSignal() { return g_lockdown_signal; }
void SetLockdownSignal(bool signal) { g_lockdown_signal = signal; }

} // namespace pqsig
