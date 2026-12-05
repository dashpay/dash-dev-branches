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
#include <hash.h>
#include <script/interpreter.h>
#include <script/solver.h>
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

RetirementState GetRetirementState(const CBlockIndex* pindexPrev, const Consensus::Params& params,
                                   VersionBitsCache& versionbitscache, const std::set<const CBlockIndex*>& tripwire_blocks)
{
    RetirementState state;
    if (pindexPrev == nullptr) return state;

    state.pq_active = DeploymentActiveAfter(pindexPrev, params, Consensus::DEPLOYMENT_PQ, versionbitscache);
    if (!state.pq_active) return state;
    state.mldsa_active = pindexPrev->nHeight + 1 >= params.PQMlDsaHeight;
    const int pq_height{versionbitscache.StateSinceHeight(pindexPrev, params, Consensus::DEPLOYMENT_PQ)};

    for (const CBlockIndex* marked : tripwire_blocks) {
        // A proof counts only in a block for which post-quantum outputs are active
        if (marked->nHeight < pq_height) continue;
        if (marked->nHeight > pindexPrev->nHeight || pindexPrev->GetAncestor(marked->nHeight) != marked) continue;
        if (!state.tripwire_height || marked->nHeight < *state.tripwire_height) state.tripwire_height = marked->nHeight;
    }

    if (DeploymentActiveAfter(pindexPrev, params, Consensus::DEPLOYMENT_PQ_LOCKDOWN, versionbitscache)) {
        const int since{versionbitscache.StateSinceHeight(pindexPrev, params, Consensus::DEPLOYMENT_PQ_LOCKDOWN)};
        state.lockdown_height = std::max(since, pq_height);
    }
    state.retirement_foreseen = state.tripwire_height.has_value() || state.lockdown_height.has_value() ||
                                versionbitscache.State(pindexPrev, params, Consensus::DEPLOYMENT_PQ_LOCKDOWN) == ThresholdState::LOCKED_IN;

    std::optional<int> start{state.tripwire_height};
    if (state.lockdown_height && (!start || *state.lockdown_height < *start)) start = state.lockdown_height;
    if (start) {
        assert(params.nPQRetirementGrace >= 1);
        state.retirement_height = *start + params.nPQRetirementGrace;
        state.ecdsa_retired = pindexPrev->nHeight + 1 >= *state.retirement_height;
    }
    return state;
}

bool MasternodePayoutsAllowed(const RetirementState& state, int height, const Consensus::Params& params)
{
    return state.pq_active && (height >= params.PQMasternodePayoutHeight ||
                               (params.fPQMasternodePayoutsWithRetirement && state.retirement_foreseen));
}

uint256 TripwireMarkParamsHash(const Consensus::Params& params)
{
    HashWriter hasher{};
    hasher << std::string{"DashPQ/tripwire marks"} << PQ_RULES_REVISION << Span{TripwirePubKeyFor(params)};
    for (const Consensus::DeploymentPos pos : {Consensus::DEPLOYMENT_PQ, Consensus::DEPLOYMENT_PQ_LOCKDOWN}) {
        const Consensus::BIP9Deployment& deployment{params.vDeployments[pos]};
        hasher << deployment.bit << deployment.nStartTime << deployment.nTimeout << deployment.min_activation_height
               << deployment.nWindowSize << deployment.nThresholdStart << deployment.nThresholdMin
               << deployment.nFalloffCoeff << deployment.useEHF;
    }
    hasher << params.nPQRetirementGrace << params.PQMasternodePayoutHeight << params.fPQMasternodePayoutsWithRetirement;
    hasher << params.PQMlDsaHeight;
    return hasher.GetSHA256();
}

unsigned int ScriptFlagsFor(const RetirementState& state)
{
    unsigned int flags{SCRIPT_VERIFY_NONE};
    if (state.pq_active) flags |= SCRIPT_VERIFY_PQ;
    if (state.mldsa_active) flags |= SCRIPT_VERIFY_PQ_MLDSA;
    if (state.ecdsa_retired) flags |= SCRIPT_VERIFY_ECDSA_RETIRED;
    return flags;
}

unsigned int PQScriptFlagsMask()
{
    return SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_MLDSA | SCRIPT_VERIFY_ECDSA_RETIRED;
}

bool HeadersShowBlocksAhead(const CBlockIndex* tip, const CBlockIndex* best_header, int64_t now)
{
    if (!tip || !best_header) return false;
    // No node accepts a header dated more than two hours ahead, and one that follows the
    // median of the eleven before it gains a second in six: no more headers than this can be
    // dated ahead of the clock
    static constexpr int MAX_HEADERS_AHEAD_OF_CLOCK{50'000};
    const CBlockIndex* header{best_header};
    for (int walked{0}; header != nullptr && header->GetBlockTime() > now + HEADER_CLOCK_TOLERANCE; header = header->pprev) {
        if (++walked > MAX_HEADERS_AHEAD_OF_CLOCK) return true;
    }
    return header != nullptr && header->nChainWork > tip->nChainWork;
}

static std::atomic<bool> g_outputs_active_at_tip{false};

static std::atomic<bool> g_instantsend_cutoff_at_tip{false};
static std::atomic<bool> g_ecdsa_retired_at_tip{false};

bool AreOutputsActiveAtTip() { return g_outputs_active_at_tip; }
void SetOutputsActiveAtTip(bool active)
{
    g_outputs_active_at_tip = active;
    SetPQOutputsDescribed(active);
}
bool IsInstantSendCutoffAtTip() { return g_instantsend_cutoff_at_tip; }
bool IsEcdsaRetiredAtTip() { return g_ecdsa_retired_at_tip; }

void SetStateAtTip(const RetirementState& state)
{
    SetOutputsActiveAtTip(state.pq_active);
    g_instantsend_cutoff_at_tip = state.retirement_foreseen;
    g_ecdsa_retired_at_tip = state.ecdsa_retired;
}

static std::atomic<bool> g_tracks_tripwire{true};

bool TracksTripwire() { return g_tracks_tripwire; }
void SetTracksTripwire(bool tracks) { g_tracks_tripwire = tracks; }

static std::atomic<bool> g_lockdown_signal{false};

bool GetLockdownSignal() { return g_lockdown_signal; }
void SetLockdownSignal(bool signal) { g_lockdown_signal = signal; }

} // namespace pqsig
