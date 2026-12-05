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

#include <deque>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

class CBlockIndex;
class CBlockUndo;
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
    //! The height of the tip when the lock began to wait for its transaction
    int parked_height{-1};
    //! With ECDSA retired: a block of the chain that spent, for another transaction, one of the first outputs the lock names
    const CBlockIndex* spent_in{nullptr};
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
    // The locks that SetAsideLocksThatWaitedSince took out of pendingNoTxInstantSendLocks, the
    // newest of them, by their hash and by the transaction they are for. They wait on for
    // their transaction as the ones in the queue do, and are not given to peers.
    //
    // What is kept of one is the same size for every lock, whatever its transaction: the
    // outputs it names are those its transaction spends, and the transaction gives them back
    // when it comes (AttachISLockToTx). So no lock costs more to keep than another, and none
    // is the first to go for its size.
    struct SetAside {
        uint8_t version;
        uint256 txid;
        uint256 cycle_hash;
        CBLSLazySignature sig;
        //! The first WAITING_INPUTS_LOOKED_AT of the outputs it names
        std::vector<COutPoint> first_inputs;
        //! A block of the chain that spent one of those for another transaction
        const CBlockIndex* spent_in{nullptr};
        //! It named nothing this node saw when it came (SetAsideUnseen)
        bool unseen{false};
    };
    Uint256HashMap<SetAside> m_set_aside GUARDED_BY(cs_pendingLocks);
    std::unordered_multimap<uint256, uint256, StaticSaltedHasher> m_set_aside_by_txid GUARDED_BY(cs_pendingLocks);
    //! The locks that waited in the queue, oldest first: the last MAX_SET_ASIDE are kept
    std::deque<uint256> m_set_aside_order GUARDED_BY(cs_pendingLocks);
    //! The locks that named nothing this node saw, oldest first: the last MAX_SET_ASIDE_UNSEEN
    //! are kept. They are a class of their own, so that whoever sends such locks, which
    //! anyone can, pushes out nothing but such locks.
    std::deque<uint256> m_set_aside_unseen_order GUARDED_BY(cs_pendingLocks);
    static constexpr size_t MAX_SET_ASIDE{4 * MAX_PENDING_INSTANTSEND_LOCKS};
    static constexpr size_t WAITING_INPUTS_LOOKED_AT{16};
    //! order_is_tidied_later: the caller forgets many, and takes them out of m_set_aside_order in one pass
    void ForgetSetAside(const uint256& hash, bool order_is_tidied_later = false) EXCLUSIVE_LOCKS_REQUIRED(cs_pendingLocks);
    // The locks that ForgetWaitingLocksSpentUnder forgot, the last MAX_SET_ASIDE of them: the
    // chain has decided against each, under a ChainLock. They count as known, so that one is
    // not taken again and kept waiting when a peer sends it again.
    Uint256HashSet m_decided_against GUARDED_BY(cs_pendingLocks);
    std::deque<uint256> m_decided_against_order GUARDED_BY(cs_pendingLocks);
    // Regtest-only: when false, FetchPendingLocks() hands out nothing so tests can queue a deterministic batch
    bool m_fetch_pending_active GUARDED_BY(cs_pendingLocks){true};

    // TXs which are neither IS locked nor ChainLocked. We use this to determine for which TXs we need to retry IS
    // locking of child TXs
    struct NonLockedTxInfo {
        const CBlockIndex* pindexMined{nullptr};
        CTransactionRef tx;
        Uint256HashSet children;
        //! What the mempool recorded of it while it was there, for a lock that comes when it is in a block
        std::optional<bool> rests_on_ecdsa_alone;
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
    /** The transaction other than `txid` that spends the outpoint in a block of the chain which has no ChainLock yet, and that block. */
    std::optional<std::pair<const CBlockIndex*, CTransactionRef>> UnlockedBlockTxSpending(const COutPoint& outpoint, const uint256& txid) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);

    /** Whether a transaction that this node tracks as unlocked, in its mempool or in a block without a ChainLock, spends the outpoint. */
    bool UnlockedTxSpends(const COutPoint& outpoint) const EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);
    /**
     * Whether this node holds, for one of these transactions that is not in a fully confirmed
     * block, a lock that names something the node sees: stored, or waiting for the transaction
     * in the queue or set aside from it. (Not one that was set aside as naming nothing the
     * node saw: a chain of such locks would vouch for itself.)
     */
    bool HoldsSeenLockForAny(const Uint256HashSet& txids) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! How many locks that named nothing this node saw are kept
    static constexpr size_t MAX_SET_ASIDE_UNSEEN{256};
    /**
     * A lock that came without its transaction and names nothing this node sees
     * (NetInstantSend::NamesNothingThisNodeSees) is set aside at once, in the short form of
     * every lock that is set aside and among the last MAX_SET_ASIDE_UNSEEN of its kind. It
     * counts as known and is joined to its transaction when that comes, as a lock that waited
     * out the queue is.
     *
     * When there are more, the oldest goes; but first names_nothing_seen is asked of what
     * it names (the outputs that are kept of it), outside the lock. A lock of which the node
     * has come to see something since, because the lock of the payment it spends from came
     * after it, is not pushed out: it is kept with the locks that waited out the queue, where
     * it would be had the two come in the other order.
     */
    void SetAsideUnseen(const uint256& hash, const instantsend::InstantSendLock& islock, const std::function<bool(Span<const COutPoint>)>& names_nothing_seen)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    bool IsLocked(const uint256& txHash) const;
    /** Whether a lock waits for this transaction. in_queue: only one of the queue, not one that was set aside. */
    bool IsWaitingForTx(const uint256& txHash, bool in_queue = false) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** Tells of a lock that names `outpoint` for another transaction whether it is to be disregarded. */
    using DisregardLock = std::function<bool(const COutPoint& outpoint, const instantsend::InstantSendLock& islock)>;
    instantsend::InstantSendLockPtr GetConflictingLock(const CTransaction& tx, const DisregardLock& disregard = {}) const;
    std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> ConflictingISLockIfAny(
        const CTransaction& tx, const DisregardLock& disregard = {}) const;
    /** What the chain holds at an outpoint that a lock names, as it is before the block in question. */
    enum class LockedOutput {
        NOT_IN_CHAIN, //!< no unspent output: of a transaction that is in no block, or spent
        POST_QUANTUM, //!< an unspent post-quantum output (OP_2 <32 bytes>)
        OTHER,        //!< an unspent output of any other kind
    };
    using ChainOutput = std::function<LockedOutput(const COutPoint&)>;
    static LockedOutput KindOfLockedOutput(const CScript& script_pub_key);
    /**
     * What the chain held at an outpoint before a block that is being connected. The view of
     * the block has what the block makes and has lost what it spends, so: an output of a
     * transaction of the block was in no block; what the block spends is taken from its undo
     * data, which is those coins; anything else is as the view has it (view_after). It decides
     * which blocks are valid once ECDSA is retired, and is part of the digest of the rules.
     */
    static ChainOutput ChainOutputBeforeBlock(const CBlock& block, const CBlockUndo& blockundo, ChainOutput view_after);
    /**
     * Whether this lock binds nothing on a chain on which ECDSA is retired. Two tests, the
     * first of which every node makes alike:
     *
     * 1. The chain. A lock that names an output in the chain that is not a post-quantum
     *    output is void by rule (also for the few spends of such an output that no ECDSA
     *    signature guards and that a block could still hold). Nothing a node has stored, and
     *    nothing it saw or missed, plays a part in this.
     * 2. The record. Of a post-quantum output the chain holds the root of its script tree
     *    and not which leaf a spend goes through, and one of its leaves may ask for an ECDSA
     *    signature alone. So a lock whose outputs in the chain are all post-quantum binds only
     *    if this node recorded, from the scripts of the transaction, that no input rests on
     *    ECDSA alone (see WriteNewISLock and NoteRestsOnEcdsaAlone).
     *
     * And an output that is not in the chain has to be of a transaction whose lock this node
     * has and which binds in the same way.
     *
     * The second test errs to one side only. A lock of a transaction that the retirement makes
     * invalid is void on every node that holds it, whatever that node saw and when: nothing
     * records that such a transaction is sound. So no node refuses, for such a lock, a block
     * that a node without the lock accepts. A lock of a transaction that stays valid is void
     * on a node that could not read the transaction when it stored the lock; that node then
     * decides as one that does not have the lock. The caller asks only where ECDSA is retired
     * for the block in question.
     */
    bool IsVoidAtEcdsaRetirement(const instantsend::InstantSendLock& islock, const ChainOutput& chain_output) const;
    /** The first of the two tests alone: what the chain shows without anything this node stored. */
    static bool ChainShowsVoidAtEcdsaRetirement(const instantsend::InstantSendLock& islock, const ChainOutput& chain_output);
    /**
     * The same question for a lock that waits for this transaction, before the scripts of the
     * transaction are run: what the chain shows of the outputs it names, and whether the lock
     * of each transaction it spends from outside the chain binds.
     */
    bool LockOfTxIsVoidAtEcdsaRetirement(const CTransaction& tx, const ChainOutput& chain_output) const;
    /**
     * With ECDSA retired: removes every lock that binds nothing by the above and whose
     * transaction is neither in a block of the chain nor in the mempool, with a record or
     * without: what is reported as a lock is one that binds. chain_is_as_judged says whether
     * the chain is still the one the caller was told of: a lock is removed only if it is.
     */
    size_t RemoveLocksVoidAtEcdsaRetirement(const std::function<bool(const uint256& txid)>& in_mempool, const ChainOutput& chain_output,
                                            const std::function<bool()>& chain_is_as_judged)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    /**
     * What the mempool recorded of this transaction: whether an input rests on ECDSA alone.
     * Nothing if it is not in the mempool; what was noted of it before then stands, for as long
     * as it waits for its lock.
     */
    void NoteRestsOnEcdsaAlone(const uint256& txid, std::optional<bool> rests_on_ecdsa_alone)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);
    /** What was noted of a transaction that has no lock yet, if anything: the mempool's fact outlives the mempool for it. */
    std::optional<bool> NotedRestsOnEcdsaAlone(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);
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
    /**
     * Stores a lock. rests_on_ecdsa_alone is what the scripts of its transaction showed, if
     * they were run: the record of IsVoidAtEcdsaRetirement is written with the lock, in one
     * write, so that no lock is ever stored without the record it is due.
     */
    void WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, std::optional<int> minedHeight,
                        std::optional<bool> rests_on_ecdsa_alone = std::nullopt);
    void AddPendingISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks, !cs_height_cache);
    /**
     * With ECDSA retired, a lock that came without its transaction cannot be asked what every
     * lock is asked then (IsVoidAtEcdsaRetirement): what its transaction rests on is not known.
     * One that is for a transaction no block can hold would wait for good, in a queue that
     * takes no new lock when it is full, and be given to every peer that asks for it. So the
     * locks that began to wait at height or before are taken out of the queue and set aside.
     *
     * What a node decides about a lock must not depend on when it learned of the lock or of
     * its transaction, so a lock that is set aside is still held. It counts as known, the
     * mempool is told that a lock waits for its transaction (IsWaitingForTx), and it is joined
     * to the transaction when that comes (AttachISLockToTx), exactly as one in the queue. What
     * differs is what peers get: it is not served to them, and it does not make the node
     * fetch again a transaction that it has refused since the last block
     * (IsWaitingForTx with in_queue). The newest MAX_SET_ASIDE are kept; one that is pushed
     * out, and every one at a restart, is forgotten, and the node is then as one that never
     * received it: it takes the lock when a peer announces it again.
     * A lock that came when the height of the tip was not known begins to wait at tip_height.
     */
    size_t SetAsideLocksThatWaitedSince(int height, int tip_height) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /**
     * With ECDSA retired: a block of the chain was connected. A lock that waits for its
     * transaction, in the queue or set aside, and names an output that the block spent for
     * another transaction, can never bind if the block stays. It is marked, and forgotten
     * when the block is under a ChainLock (ForgetWaitingLocksSpentUnder): the chain has
     * decided, for every node alike. Of the outputs a lock names the first
     * WAITING_INPUTS_LOOKED_AT are looked at.
     */
    void NoteSpentByBlock(const CBlock& block, const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** The same for a lock that came when such a block was in the chain already, without a ChainLock yet. */
    void NoteSpentBeforeItCame(const uint256& hash, const instantsend::InstantSendLock& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks, !cs_nonLocked);
    size_t ForgetWaitingLocksSpentUnder(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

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
