// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/quorum.h>

#include <arith_uint256.h>
#include <chain.h>
#include <crypto/sha256.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/snapshot_types.h>
#include <hash.h>
#include <logging.h>

#include <algorithm>
#include <string_view>

namespace pqattest {

int Quorum::MemberIndex(const uint256& pro_tx_hash) const
{
    for (size_t i = 0; i < members.size(); ++i) {
        if (members[i].dmn->proTxHash == pro_tx_hash) return static_cast<int>(i);
    }
    return -1;
}

uint256 QuorumModifier(Consensus::LLMQType type, const uint256& work_block_hash)
{
    return (HashWriter{} << std::string_view{"DashPQCL/quorum"} << static_cast<uint8_t>(type) << work_block_hash).GetHash();
}

std::vector<QuorumMember> SelectMembers(const Consensus::PQQuorumParams& params, uint8_t scheme,
                                        const CDeterministicMNList& mn_list, const uint256& modifier, int cycle_height)
{
    struct Candidate {
        arith_uint256 score;
        QuorumMember member;
    };
    std::vector<Candidate> candidates;
    const int last_height{cycle_height + params.cycleLength - 1};
    const auto consider = [&](const CDeterministicMNCPtr& dmn) {
        const CDeterministicMNState& state{*dmn->pdmnState};
        // Until its keys are frozen a masternode attests as a masternode in good standing. From
        // then on its seat depends on nothing a BLS or ECDSA key can sign: not on a ban, which
        // an operator key and quorum commitments decide, and not on being a masternode at all.
        if (!state.attKeysFrozen && state.IsBanned()) return;
        // As in LLMQ selection: an unconfirmed registration could be ground to land in a quorum
        if (state.confirmedHash.IsNull()) return;
        if (params.evoOnly && dmn->nType != MnType::Evo) return;
        for (const auto& key : state.attKeys.Keys()) {
            if (key->SchemeByte() != scheme) continue;
            if (!key->CoversHeights(cycle_height, last_height)) return;
            // The LLMQ score: one SHA-256 over the precomputed hash and the modifier
            uint256 hash;
            CSHA256()
                .Write(state.confirmedHashWithProRegTxHash.begin(), state.confirmedHashWithProRegTxHash.size())
                .Write(modifier.begin(), modifier.size())
                .Finalize(hash.begin());
            candidates.push_back({UintToArith256(hash), {dmn, key}});
            return;
        }
    };
    mn_list.ForEachMNShared(/*onlyValid=*/false, consider);
    mn_list.ForEachDepartedAttester(consider);
    if (candidates.size() < static_cast<size_t>(params.size)) return {};

    std::ranges::sort(candidates, [](const Candidate& a, const Candidate& b) {
        if (a.score == b.score) return b.member.dmn->collateralOutpoint < a.member.dmn->collateralOutpoint;
        return b.score < a.score;
    });
    std::vector<QuorumMember> members;
    members.reserve(params.size);
    for (int i = 0; i < params.size; ++i)
        members.push_back(std::move(candidates[i].member));
    return members;
}

QuorumCPtr QuorumManager::GetQuorum(const Consensus::PQQuorumParams& params, uint8_t scheme, const CBlockIndex* pindex,
                                    int height) const
{
    if (pindex == nullptr || params.cycleLength <= 0 || params.size <= 0 || height < 0) return nullptr;
    const int cycle_height{CycleHeight(params, height)};
    const int work_height{cycle_height - WORK_DEPTH};
    if (work_height < 0 || work_height > pindex->nHeight) return nullptr;
    const CBlockIndex* const work_block{pindex->GetAncestor(work_height)};
    if (work_block == nullptr) return nullptr;

    const uint256 cache_key{(HashWriter{} << static_cast<uint8_t>(params.type) << scheme << params.size
                                          << params.cycleLength << work_block->GetBlockHash())
                                .GetHash()};
    {
        LOCK(m_mutex);
        QuorumCPtr cached;
        if (m_cache.get(cache_key, cached)) return cached;
    }

    auto quorum{std::make_shared<Quorum>()};
    quorum->params = params;
    quorum->scheme = scheme;
    quorum->cycleHeight = cycle_height;
    quorum->workBlock = work_block;
    quorum->modifier = QuorumModifier(params.type, work_block->GetBlockHash());
    // Asked for the list of a block it holds nothing for, the list manager answers with an
    // empty one: no quorum must be judged by that.
    if (!m_dmnman.HasListDataForBlock(work_block)) return nullptr;
    try {
        const CDeterministicMNList mn_list{m_dmnman.GetListForBlock(work_block)};
        quorum->members = SelectMembers(params, scheme, mn_list, quorum->modifier, cycle_height);
    } catch (const evo::LocalStateError& e) {
        // The list of the work block is not on this node (pruned, or a snapshot base): no answer.
        LogPrint(BCLog::PQCL, "pqattest::QuorumManager::%s -- no masternode list for work block %s: %s\n", __func__,
                 work_block->GetBlockHash().ToString(), e.what());
        return nullptr;
    }

    LOCK(m_mutex);
    m_cache.insert(cache_key, quorum);
    return quorum;
}

} // namespace pqattest
