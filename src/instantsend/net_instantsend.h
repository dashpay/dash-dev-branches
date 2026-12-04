// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
#define BITCOIN_INSTANTSEND_NET_INSTANTSEND_H

#include <llmq/params.h>
#include <net_processing.h>
#include <util/threadinterrupt.h>
#include <validationinterface.h>

#include <atomic>
#include <map>
#include <memory>
#include <optional>
#include <thread>
#include <vector>

class ChainstateManager;

namespace Consensus {
struct LLMQParams;
} // namespace Consensus

namespace chainlock {
class Chainlocks;
} // namespace chainlock

class CMasternodeSync;
class CTxMemPool;

namespace instantsend {
struct InstantSendLock;
using InstantSendLockPtr = std::shared_ptr<InstantSendLock>;
struct PendingISLockEntry;
class InstantSendSigner;
} // namespace instantsend
namespace llmq {
class CSigningManager;
class CInstantSendManager;
class CQuorumManager;
} // namespace llmq

class NetInstantSend final : public NetHandler, public CValidationInterface
{
public:
    NetInstantSend(PeerManagerInternal* peer_manager, llmq::CInstantSendManager& is_manager,
                   instantsend::InstantSendSigner* signer, llmq::CSigningManager& sigman, llmq::CQuorumManager& qman,
                   const chainlock::Chainlocks& chainlocks, const ChainstateManager& chainman, CTxMemPool& mempool,
                   const CMasternodeSync& mn_sync) :
        NetHandler(peer_manager),
        m_is_manager{is_manager},
        m_signer{signer},
        m_sigman{sigman},
        m_qman(qman),
        m_chainlocks{chainlocks},
        m_chainman{chainman},
        m_mempool{mempool},
        m_mn_sync{mn_sync}
    {
        workInterrupt.reset();
    }
    void ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    void ProcessNotFound(NodeId from, const std::vector<CInv>& invs) override EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);

    void Start() override;
    void Stop() override;
    void Interrupt() override { workInterrupt(); };

    void WorkThreadMain() EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);

protected:
    // -- CValidationInterface
    void SynchronousUpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork,
                                    bool fInitialDownload) override;
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override;
    void TransactionAddedToMempool(const CTransactionRef&, int64_t, uint64_t mempool_sequence) override;
    void TransactionRemovedFromMempool(const CTransactionRef& ptx, MemPoolRemovalReason reason,
                                       uint64_t mempool_sequence) override;
    void BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    void BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected) override;
    void NotifyChainLock(const CBlockIndex* pindex, const std::shared_ptr<const chainlock::ChainLockSig>& clsig) override;

private:
    struct BatchVerificationData;

    bool ValidateIncomingISLock(const instantsend::InstantSendLock& islock, NodeId node_id);
    std::optional<int> ResolveCycleHeight(const uint256& cycle_hash);
    bool ValidateDeterministicCycleHeight(int cycle_height, const Consensus::LLMQParams& llmq_params, NodeId node_id);

    std::unique_ptr<BatchVerificationData> BuildVerificationBatch(const Consensus::LLMQParams& llmq_params,
                                                                  int signOffset, bool ban,
                                                                  const std::vector<instantsend::PendingISLockEntry>& pend);
    Uint256HashSet ApplyVerificationResults(const Consensus::LLMQParams& llmq_params, bool ban, BatchVerificationData& data,
                                            const std::vector<instantsend::PendingISLockEntry>& pend)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);

    void ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! The locks signed by one quorum type
    void ProcessPendingISLocks(Consensus::LLMQType llmqType, std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    void ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock);
    void RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock);
    //! Lists what waits in the mempool without a lock of BLS24-509 once the chain has decided the switch: for the
    //! signer to lock again, and for every node to ask its peers for the locks it has not got
    void ListWaitingForBls24(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! Starts the next of them, as many as fit the budget of signing sessions, and tries again those that ran out
    void RelockStep() EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! Asks a peer for the locks of BLS24-509 of the next of them
    void FetchStep() EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! Unverified locks of BLS24-509 on these transactions were dropped with the source that sent them. Those
    //! that this node has in its mempool are listed with what it asks its peers for, whatever the height.
    void ListAgain(const std::vector<uint256>& txids) EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! The peer sent the lock of this transaction, or said that it has none: the request it was sent is answered
    //! for this transaction
    void FetchAnswered(NodeId from, const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! Whether the node has the transaction in its mempool without a lock of BLS24-509
    [[nodiscard]] bool WaitsForBls24Lock(const uint256& txid) const;

    struct RelockInFlight {
        int64_t started{0};
        size_t sessions{0};
    };
    //! Signing sessions that the re-lock keeps open at a time, of the at least 100 that a member
    //! takes from a peer for a quorum type
    static constexpr size_t RELOCK_SESSION_BUDGET{24};
    //! A session that has not given a signature after this long has run out (CSigSharesManager::SESSION_NEW_SHARES_TIMEOUT)
    static constexpr int64_t RELOCK_RETRY_SECONDS{65};
    //! How soon the walk through the list starts again from its beginning, at the earliest
    static constexpr int64_t RELOCK_RESTART_SECONDS{5};
    mutable Mutex cs_relock;
    //! The transactions to lock again, in the order of their hashes, walked as a ring: m_relock_next is the next
    //! to look at, m_relock_cursor the last that was (to find the place again in a list that is made anew), and
    //! m_relock_period the period of RELOCK_RETRY_SECONDS whose starting place the walk was last set to
    std::vector<uint256> m_relock_queue GUARDED_BY(cs_relock);
    size_t m_relock_next GUARDED_BY(cs_relock){0};
    uint256 m_relock_cursor GUARDED_BY(cs_relock);
    int64_t m_relock_period GUARDED_BY(cs_relock){-1};
    int64_t m_relock_restarted GUARDED_BY(cs_relock){0};
    std::map<uint256, RelockInFlight> m_relock_in_flight GUARDED_BY(cs_relock);
    //! Those of the list that were signed for once already: signing again is asked for as such
    Uint256HashSet m_relock_tried GUARDED_BY(cs_relock);
    //! Transactions asked for in one request, and the time between two requests: a request of 36 bytes for a
    //! transaction, answered with the lock by a peer that has it. The locks that come back are unverified locks of
    //! that one peer, so a request asks for fewer than a peer may have waiting
    //! (CInstantSendManager::MAX_PENDING_BLS24_LOCKS_OF_SOURCE, 64), or the rest would be refused.
    static constexpr size_t FETCH_BATCH{48};
    static constexpr int64_t FETCH_INTERVAL_SECONDS{2};
    //! The one list of what is asked for: transactions of this node's mempool, in the order of their hashes.
    //! Nothing is asked for, kept or queued under a transaction that only a peer has named.
    std::vector<uint256> m_fetch_queue GUARDED_BY(cs_relock);
    //! ListAgain: transactions of the mempool whose unverified lock was dropped with its source, and how many
    //! answered requests have named each since. After this many the peers have no lock of it. A subset of the
    //! mempool: an entry goes when its transaction does, at the next list.
    static constexpr int LIST_AGAIN_ANSWERS{3};
    Uint256HashMap<int> m_list_again GUARDED_BY(cs_relock);
    //! What a peer was asked for and has not answered yet. It answers for a transaction with its lock or by
    //! naming it in a notfound, and is asked again when it has answered for each. One that has not after
    //! FETCH_ANSWER_SECONDS is not asked again for FETCH_SILENT_SECONDS, and what is left is asked of another
    //! peer first.
    struct FetchAsk {
        std::vector<uint256> txids; //!< sorted
        int64_t asked_at{0};
    };
    static constexpr int64_t FETCH_ANSWER_SECONDS{10};
    static constexpr int64_t FETCH_SILENT_SECONDS{600};
    std::map<NodeId, FetchAsk> m_fetch_asks GUARDED_BY(cs_relock);
    std::map<NodeId, int64_t> m_fetch_silent_until GUARDED_BY(cs_relock);
    std::vector<uint256> m_fetch_unanswered GUARDED_BY(cs_relock);
    NodeId m_fetch_last_peer GUARDED_BY(cs_relock){-1};
    size_t m_fetch_next GUARDED_BY(cs_relock){0};
    //! The last transaction of the list that was asked for: the list is in the order of the hashes
    uint256 m_fetch_cursor GUARDED_BY(cs_relock);
    int64_t m_fetch_asked GUARDED_BY(cs_relock){0};
    //! The list is made at each block, and again when it is this old
    static constexpr int64_t RELIST_SECONDS{60};
    std::atomic<int64_t> m_listed_waiting_at{0};

    Uint256HashSet ProcessPendingInstantSendLocks(const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
                                                  const std::vector<instantsend::PendingISLockEntry>& pend)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);

    void ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock);

    void TruncateRecoveredSigsForInputs(const instantsend::InstantSendLock& islock);

    void HandleFullyConfirmedBlock(const CBlockIndex* pindex);
    void ClearConflicting(const Uint256HashMap<CTransactionRef>& to_delete);

    llmq::CInstantSendManager& m_is_manager;
    instantsend::InstantSendSigner* m_signer; // non-null only for masternode
    llmq::CSigningManager& m_sigman;
    llmq::CQuorumManager& m_qman;
    const chainlock::Chainlocks& m_chainlocks;
    const ChainstateManager& m_chainman;
    CTxMemPool& m_mempool;
    const CMasternodeSync& m_mn_sync;

    std::thread workThread;
    CThreadInterrupt workInterrupt;
};

#endif // BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
