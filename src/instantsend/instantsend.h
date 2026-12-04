// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_INSTANTSEND_H
#define BITCOIN_INSTANTSEND_INSTANTSEND_H

#include <instantsend/db.h>
#include <instantsend/lock.h>

#include <net_types.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <sync.h>
#include <threadsafety.h>
#include <unordered_lru_cache.h>

#include <atomic>
#include <optional>
#include <utility>
#include <vector>

class CBlockIndex;
class DataStream;
class CSporkManager;
namespace Consensus {
struct LLMQParams;
} // namespace Consensus
namespace util {
struct DbWrapperParams;
} // namespace util
typedef std::shared_ptr<const CTransaction> CTransactionRef;

namespace instantsend {

struct PendingISLockFromPeer {
    NodeId node_id{0};
    InstantSendLockPtr islock;
    //! Verified and announced while it waited for its transaction, so peers may still request it
    bool verified{false};
};

struct PendingISLockEntry : PendingISLockFromPeer {
    uint256 islock_hash;
};

struct PendingState {
    bool m_pending_work{false};
    std::vector<PendingISLockEntry> m_pending_is;
};
} // namespace instantsend

namespace llmq {

class CInstantSendManager
{
private:
    instantsend::CInstantSendDb db;
    CSporkManager& spork_manager;

    // Hard ceiling on the number of peer-supplied InstantSend locks retained in each of
    // the pending queues -- pendingInstantSendLocks (received, not yet BLS-verified) and
    // pendingNoTxInstantSendLocks (verified, awaiting the locked transaction). The work
    // thread drains continuously, so normal operation keeps only a handful pending; this
    // never triggers legitimately, but it bounds memory if a peer floods locks faster than
    // they can be processed.
    static constexpr size_t MAX_PENDING_INSTANTSEND_LOCKS{1024};

    mutable Mutex cs_pendingLocks;
    // Incoming and not verified yet
    Uint256HashMap<instantsend::PendingISLockFromPeer> pendingInstantSendLocks GUARDED_BY(cs_pendingLocks);
    // Tried to verify but there is no tx yet
    Uint256HashMap<instantsend::PendingISLockFromPeer> pendingNoTxInstantSendLocks GUARDED_BY(cs_pendingLocks);
    //! A lock of BLS24-509 that arrived while this node's chain had not decided the switch: the
    //! node may be a block behind the signers. It is judged again when the tip changes.
    struct HeldLock {
        instantsend::PendingISLockFromPeer pending;
        int held_at_height{0};
    };
    //! At most this many held locks per peer, and this many of their inputs in all: the locks that
    //! are signed in the seconds a node trails the block that decides the switch
    static constexpr size_t MAX_HELD_LOCKS_PER_PEER{32};
    static constexpr size_t MAX_HELD_LOCK_INPUTS{2 * instantsend::InstantSendLock::MAX_INPUTS};
    //! A held lock is dropped when the tip has changed this many times without the switch decided
    static constexpr int HELD_LOCK_BLOCKS{4};
    Uint256HashMap<HeldLock> m_held_locks GUARDED_BY(cs_pendingLocks);
    size_t m_held_lock_inputs GUARDED_BY(cs_pendingLocks){0};
    // Regtest-only: when false, FetchPendingLocks() hands out nothing so tests can queue a deterministic batch
    bool m_fetch_pending_active GUARDED_BY(cs_pendingLocks){true};

    // TXs which are neither IS locked nor ChainLocked. We use this to determine for which TXs we need to retry IS
    // locking of child TXs
    struct NonLockedTxInfo {
        const CBlockIndex* pindexMined{nullptr};
        CTransactionRef tx;
        Uint256HashSet children;
    };

    mutable Mutex cs_nonLocked;
    Uint256HashMap<NonLockedTxInfo> nonLockedTxs GUARDED_BY(cs_nonLocked);
    std::unordered_map<COutPoint, uint256, SaltedOutpointHasher> nonLockedTxsByOutpoints GUARDED_BY(cs_nonLocked);

    mutable Mutex cs_pendingRetry;
    Uint256HashSet pendingRetryTxs GUARDED_BY(cs_pendingRetry);

    mutable Mutex cs_timingsTxSeen;
    Uint256HashMap<SteadyClock::time_point> timingsTxSeen GUARDED_BY(cs_timingsTxSeen);

    mutable Mutex cs_height_cache;
    static constexpr size_t MAX_BLOCK_HEIGHT_CACHE{16384};
    mutable unordered_lru_cache<uint256, int, StaticSaltedHasher, MAX_BLOCK_HEIGHT_CACHE> m_cached_block_heights
        GUARDED_BY(cs_height_cache);
    mutable int m_cached_tip_height GUARDED_BY(cs_height_cache){-1};

    //! The tip and the switch its chain has decided (llmq::GetInstantSendSwitchHeight), as of the
    //! last change of the tip: what a lock binds in the next block is judged by these
    std::atomic<int> m_view_tip_height{-1};
    std::atomic<int> m_view_switch_height{0};
    //! A ChainLock at or above the block below the switch is known: nothing below the switch can
    //! change any more, so that a lock of BLS12-381 has nothing left to bind
    std::atomic<bool> m_bls12_locks_final{false};

public:
    CInstantSendManager() = delete;
    CInstantSendManager(const CInstantSendManager&) = delete;
    CInstantSendManager& operator=(const CInstantSendManager&) = delete;
    explicit CInstantSendManager(CSporkManager& sporkman, const util::DbWrapperParams& db_params);
    ~CInstantSendManager();

    void AddNonLockedTx(const CTransactionRef& tx, const CBlockIndex* pindexMined)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingLocks, !cs_timingsTxSeen);
    void RemoveNonLockedTx(const uint256& txid, bool retryChildren, bool keepMined = false)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
    /** Queue every tracked unmined asset unlock for another locking attempt. Whether an unlock
     *  may be locked depends on the tip (its height window and the credit pool limit), so this
     *  runs on each connected block. */
    void RetryUnminedAssetUnlocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry);

    instantsend::InstantSendLockPtr AttachISLockToTx(const CTransactionRef& tx) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> RetrieveISConflicts(
        const uint256& islockHash, const instantsend::InstantSendLock& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingLocks);
    bool HasTxForLock(const uint256& islockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    /** Whether the transaction has a lock that binds the next block (instantsend::InstantSendLock::Binds),
     *  or with the two heights given, the block at block_height on a chain that decided switch_height. */
    bool IsLocked(const uint256& txHash) const;
    bool IsLocked(const uint256& txHash, int switch_height, int block_height) const;
    bool IsWaitingForTx(const uint256& txHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! The lock on another transaction that spends an input of this one, if it binds that block
    instantsend::InstantSendLockPtr GetConflictingLock(const CTransaction& tx) const;
    instantsend::InstantSendLockPtr GetConflictingLock(const CTransaction& tx, int switch_height, int block_height) const;
    std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> ConflictingISLockIfAny(const CTransaction& tx) const
       ;
    std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> ConflictingISLockIfAny(
        const CTransaction& tx, int switch_height, int block_height) const;
    //! Whether a lock of this version binds the block after the tip
    bool BindsNextBlock(uint8_t version) const;
    //! The tip changed: what the locks bind from here, and the held locks that can be judged now
    void UpdateView(const CBlockIndex* tip, int switch_height, bool bls12_locks_final)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void SetBls12LocksFinal() { m_bls12_locks_final = true; }
    [[nodiscard]] bool Bls12LocksFinal() const { return m_bls12_locks_final; }
    //! Keep a lock of BLS24-509 that came before this node's chain decided the switch. False if there is no room.
    bool HoldLock(NodeId from, const uint256& hash, instantsend::InstantSendLockPtr islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void RemoveConflictingISLocksByTx(const CTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);

    /* Helpers for communications between CInstantSendManager & NetInstantSend */
    // This helper returns up to 32 pending locks and remove them from queue of pending
    [[nodiscard]] instantsend::PendingState FetchPendingLocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void EnqueueInstantSendLock(NodeId from, const uint256& hash, std::shared_ptr<instantsend::InstantSendLock> islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void SetFetchPendingActive(bool active) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    [[nodiscard]] std::vector<CTransactionRef> PrepareTxToRetry()
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry);

    void RemoveBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex);
    void WriteBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex);
    void WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, std::optional<int> minedHeight)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    void AddPendingISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    bool PreVerifyIsLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from) const;

    bool AlreadyHave(const CInv& inv) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    bool GetInstantSendLockByHash(const uint256& hash, instantsend::InstantSendLock& ret) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    instantsend::InstantSendLockPtr GetInstantSendLockByTxid(const uint256& txid) const;

    void TransactionIsRemoved(const CTransactionRef& tx)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache, !cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
    void RemoveConflictingLock(const uint256& islockHash, const instantsend::InstantSendLock& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    void TryEmplacePendingLock(const uint256& hash, const NodeId id, const instantsend::InstantSendLockPtr& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    size_t GetInstantSendLockCount() const;

    struct Counts {
        size_t m_verified{0};
        size_t m_unverified{0};
        size_t m_awaiting_tx{0};
        size_t m_unprotected_tx{0};
    };
    Counts GetCounts() const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks, !cs_nonLocked);

    void CacheBlockHeight(const CBlockIndex* const block_index) const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    void CacheDisconnectBlock(const CBlockIndex* pindexDisconnected) EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    std::optional<int> GetCachedHeight(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    void CacheTipHeight(const CBlockIndex* const tip) const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    int GetTipHeight() const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);

    bool IsInstantSendEnabled() const;
    Uint256HashMap<instantsend::InstantSendLockPtr> RemoveConfirmedInstantSendLocks(const CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
};
} // namespace llmq

#endif // BITCOIN_INSTANTSEND_INSTANTSEND_H
