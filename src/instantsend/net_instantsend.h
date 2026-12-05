// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
#define BITCOIN_INSTANTSEND_NET_INSTANTSEND_H

#include <instantsend/instantsend.h>
#include <instantsend/relock_walk.h>
#include <llmq/params.h>
#include <net_processing.h>
#include <sync.h>
#include <util/threadinterrupt.h>
#include <validationinterface.h>

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

class CBlockIndex;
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
class CQuorum;
class CQuorumManager;
} // namespace llmq
namespace node {
class BlockManager;
} // namespace node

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

    void WorkThreadMain() EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex, !cs_relock);

    //! Whether a ChainLock binds the block below the switch, or one above it, on this node's chain: from then
    //! on a lock of BLS12-381 binds no block that is not final for the node, and none is taken
    [[nodiscard]] static bool ChainLockedBelowSwitch(const ChainstateManager& chainman,
                                                     const chainlock::Chainlocks& chainlocks, const CBlockIndex* tip,
                                                     int switch_height);

protected:
    // -- CValidationInterface
    void SynchronousUpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork,
                                    bool fInitialDownload) override;
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override;
    void TransactionAddedToMempool(const CTransactionRef&, int64_t, uint64_t mempool_sequence) override;
    void NoteRestsOnEcdsaAlone(const uint256& txid);
    /**
     * Whether an input of the transaction rests on ECDSA signatures alone, as far as this node
     * can tell: what its mempool recorded when it ran the scripts, or, for a transaction that
     * the node has only in a block, what the scripts show when they are run now.
     */
    std::optional<bool> RestsOnEcdsaAlone(const CTransaction& tx, bool in_mempool) const;
    /**
     * What the chain holds at an outpoint, for CInstantSendManager::IsVoidAtEcdsaRetirement.
     * With held_against, an output that the lock names and that a block without a ChainLock
     * spends for another transaction counts as it was before that block.
     */
    llmq::CInstantSendManager::LockedOutput ChainOutputAtTip(const COutPoint& outpoint, const instantsend::InstantSendLock* held_against = nullptr) const;
    //! The outputs that one transaction of a block spent, from the block's undo data; what was read last is kept
    class SpentInBlock
    {
    public:
        //! The output that `spender`, a transaction of the block, spent at `outpoint`
        std::optional<CTxOut> Get(const node::BlockManager& blockman, const CBlockIndex& index, const CTransaction& spender,
                                  const COutPoint& outpoint) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    private:
        Mutex m_mutex;
        const CBlockIndex* m_index GUARDED_BY(m_mutex){nullptr};
        uint256 m_spender GUARDED_BY(m_mutex);
        std::vector<std::pair<COutPoint, CTxOut>> m_outputs GUARDED_BY(m_mutex);
    };
    mutable SpentInBlock m_spent_in_block;

    /**
     * Whether the quorum that signed the lock was formed in a cycle that began when the
     * retirement of ECDSA was already set, by the chain as it is. The members of such a quorum
     * signed no lock for a transaction that the retirement makes invalid.
     */
    bool SignedSinceRetirementWasSet(const instantsend::InstantSendLock& islock) const;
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
    const CBlockIndex* ChainLockedFloor() const EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex);
    bool IsQuorumRetired(const Consensus::LLMQParams& llmq_params, const llmq::CQuorum& quorum,
                         const CBlockIndex* chainlocked) const;

    std::unique_ptr<BatchVerificationData> BuildVerificationBatch(const Consensus::LLMQParams& llmq_params,
                                                                  int signOffset, bool ban,
                                                                  const std::vector<instantsend::PendingISLockEntry>& pend)
        EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex);
    Uint256HashSet ApplyVerificationResults(const Consensus::LLMQParams& llmq_params, bool ban, BatchVerificationData& data,
                                            const std::vector<instantsend::PendingISLockEntry>& pend)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);

    void ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
        EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex, !cs_relock);
    //! The locks signed by one quorum type
    void ProcessPendingISLocks(Consensus::LLMQType llmqType, std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
        EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex, !cs_relock);
    void ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    void RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock);
    //! Lists what waits in the mempool without a lock of BLS24-509 once the chain has decided the switch: for the
    //! signer to lock again, and for every node to ask its peers for the locks it has not got
    void ListWaitingForBls24(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! Starts the next of them, as many as fit the budget of signing sessions, and tries again those that ran out
    void RelockStep() EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! Seconds of the clock that the lengths of time of the walk and of its lists are measured on
    [[nodiscard]] static int64_t RelockSeconds();
    //! Asks a peer for the locks of BLS24-509 of the next of them
    void FetchStep() EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! A quorum member asks its peers for the transactions that it has a lock of BLS12-381 for and does not
    //! have, which it could not sign for again
    void AskForLockedTxs() EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! Unverified locks of BLS24-509 on these transactions were dropped with the source that sent them. Those
    //! that this node has in its mempool are listed with what it asks its peers for, whatever the height.
    void ListAgain(const std::vector<uint256>& txids) EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! The peer sent the lock of this transaction, or said that it has none: the request it was sent is answered
    //! for this transaction
    void FetchAnswered(NodeId from, const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(!cs_relock);
    //! Whether the node has the transaction in its mempool without a lock of BLS24-509
    [[nodiscard]] bool WaitsForBls24Lock(const uint256& txid) const;
    //! Which outpoints are locked masternode collaterals at the tip; empty if none can be
    [[nodiscard]] std::function<bool(const COutPoint&)> LockedCollateralFilter() const;

    mutable Mutex cs_relock;
    //! The transactions that wait with a lock of BLS12-381, and which of them this member signs for now
    instantsend::RelockWalk m_relock GUARDED_BY(cs_relock);
    //! Transactions asked for in one request, and the time between two requests: a request of 36 bytes for a
    //! transaction, answered with the lock by a peer that has it. The locks that come back are unverified locks of
    //! that one peer, so a request asks for fewer than a peer may have waiting
    //! (CInstantSendManager::MAX_PENDING_BLS24_LOCKS_OF_SOURCE, 64), or the rest would be refused.
    static constexpr size_t FETCH_BATCH{48};
    //! Entries of the list that one step looks at for a request: the next step goes on from there
    static constexpr size_t FETCH_LOOK{1024};
    static constexpr int64_t FETCH_INTERVAL_SECONDS{2};
    //! The one list of what is asked for: transactions of this node's mempool, in the order of their hashes.
    //! Nothing is asked for, kept or queued under a transaction that only a peer has named.
    std::vector<uint256> m_fetch_queue GUARDED_BY(cs_relock);
    //! ListAgain: transactions of the mempool whose unverified lock was dropped with its source. Each until every
    //! peer has been asked for it once (FetchStep): then the peers have no lock of it. A subset of the mempool: an
    //! entry goes when its transaction does, at the next list.
    Uint256HashSet m_list_again GUARDED_BY(cs_relock);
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
    //! The peers that have answered for a listed transaction that still waits: with a notfound, or with a lock
    //! that was not taken. Each is asked for it once; the peers that connected to this node when every chosen peer
    //! that answers has; and all of them again when all of them have, or this many.
    static constexpr size_t MAX_FETCH_ANSWERED{32};
    std::map<uint256, std::vector<NodeId>> m_fetch_answered GUARDED_BY(cs_relock);
    //! The inbound peers that are still to be asked in this round through them, and whose turn it is: theirs or
    //! the chosen peers'
    std::vector<NodeId> m_fetch_inbound_round GUARDED_BY(cs_relock);
    bool m_fetch_inbound_turn GUARDED_BY(cs_relock){false};
    NodeId m_fetch_last_peer GUARDED_BY(cs_relock){-1};
    size_t m_fetch_next GUARDED_BY(cs_relock){0};
    //! The last transaction of the list that was asked for: the list is in the order of the hashes
    uint256 m_fetch_cursor GUARDED_BY(cs_relock);
    int64_t m_fetch_asked GUARDED_BY(cs_relock){0};
    //! The list is made at each block, and again when it is this old
    static constexpr int64_t RELIST_SECONDS{60};
    std::atomic<int64_t> m_listed_waiting_at{-RELIST_SECONDS};
    //! The locks that AskForLockedTxs reads from the database at a time, the transactions it asks for at a time,
    //! and how long it waits before the next time
    static constexpr size_t MISSING_READ{2048};
    static constexpr size_t MISSING_ASK{16};
    static constexpr int64_t MISSING_SECONDS{30};
    //! The block below the switch, once a ChainLock was found to bind it (SynchronousUpdatedBlockTip)
    std::atomic<const CBlockIndex*> m_chainlocked_below_switch{nullptr};
    //! The last lock that it read, when it last asked, and whose turn it is among the peers
    uint256 m_missing_cursor GUARDED_BY(cs_relock);
    int64_t m_missing_asked_at GUARDED_BY(cs_relock){-MISSING_SECONDS};
    size_t m_missing_turn GUARDED_BY(cs_relock){0};

    Uint256HashSet ProcessPendingInstantSendLocks(const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
                                                  const std::vector<instantsend::PendingISLockEntry>& pend)
        EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex, !cs_relock);

    void ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock, bool without_record = false);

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

    //! The highest block of the active chain known to be final by a ChainLock: it never moves back, and it is seeded
    //! from the tip's coinbase ChainLock, so it exists from start-up on.
    mutable Mutex m_cl_floor_mutex;
    mutable const CBlockIndex* m_cl_floor GUARDED_BY(m_cl_floor_mutex){nullptr};
    mutable bool m_cl_floor_seeded GUARDED_BY(m_cl_floor_mutex){false};

    std::thread workThread;
    CThreadInterrupt workInterrupt;
};

#endif // BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
