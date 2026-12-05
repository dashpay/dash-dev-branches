// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_QUORUM_H
#define BITCOIN_PQATTEST_QUORUM_H

#include <evo/types.h>
#include <pqattest/attkey.h>
#include <pqattest/params.h>
#include <saltedhasher.h>
#include <sync.h>
#include <uint256.h>
#include <unordered_lru_cache.h>

#include <memory>
#include <vector>

class CBlockIndex;
class CDeterministicMNList;
class CDeterministicMNManager;

namespace pqattest {

/** The quorum of a cycle is drawn from the masternode list this many blocks
 *  before the cycle starts, as LLMQ member selection does (llmq::WORK_DIFF_DEPTH). */
inline constexpr int WORK_DEPTH{8};

struct QuorumMember {
    CDeterministicMNCPtr dmn;
    //! The member's key of the quorum's scheme as registered at the work block
    std::shared_ptr<const CAttestationKey> key;
};

/** The attestation quorum of one cycle on one chain. */
struct Quorum {
    Consensus::PQQuorumParams params;
    uint8_t scheme{0};
    //! First height the quorum attests
    int cycleHeight{-1};
    //! The block the members were selected from: the ancestor at cycleHeight - WORK_DEPTH
    const CBlockIndex* workBlock{nullptr};
    uint256 modifier;
    //! In selection order, which is the order of the signer bitmap. Empty when
    //! fewer than params.size masternodes were eligible: the cycle has no quorum.
    std::vector<QuorumMember> members;

    [[nodiscard]] bool IsValid() const { return !members.empty(); }
    [[nodiscard]] int LastHeight() const { return cycleHeight + params.cycleLength - 1; }
    //! Index of the member, or -1
    [[nodiscard]] int MemberIndex(const uint256& pro_tx_hash) const;
};
using QuorumCPtr = std::shared_ptr<const Quorum>;

[[nodiscard]] constexpr int CycleHeight(const Consensus::PQQuorumParams& params, int height)
{
    return height - height % params.cycleLength;
}

/** SHA256d("DashPQCL/quorum", type, work block hash): what orders the masternodes. */
[[nodiscard]] uint256 QuorumModifier(Consensus::LLMQType type, const uint256& work_block_hash);

/** Selects a quorum from a masternode list: the `size` highest-scoring
 *  confirmed masternodes that hold a key of `scheme` covering every height of
 *  the cycle and are either not banned or past the freeze, departed attesters
 *  included. Context-free, so that tests and light clients can call it. */
[[nodiscard]] std::vector<QuorumMember> SelectMembers(const Consensus::PQQuorumParams& params, uint8_t scheme,
                                                      const CDeterministicMNList& mn_list, const uint256& modifier,
                                                      int cycle_height);

/** Computes and caches quorums. */
class QuorumManager
{
    CDeterministicMNManager& m_dmnman;
    mutable Mutex m_mutex;
    //! Keyed by hash of (type, scheme, work block hash)
    mutable Uint256LruHashMap<QuorumCPtr, 64, 80> m_cache GUARDED_BY(m_mutex);

public:
    explicit QuorumManager(CDeterministicMNManager& dmnman) :
        m_dmnman{dmnman}
    {
    }

    /** The quorum that attests `height` on the chain `pindex` is on. `pindex`
     *  may be any block at or above the cycle's work block. Null if the work
     *  block does not exist or its masternode list is not available here. */
    [[nodiscard]] QuorumCPtr GetQuorum(const Consensus::PQQuorumParams& params, uint8_t scheme,
                                       const CBlockIndex* pindex, int height) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_QUORUM_H
