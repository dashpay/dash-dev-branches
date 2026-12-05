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
#include <deque>
#include <functional>
#include <map>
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
    //! Of BLS24-509, from a peer that proved no key of a valid masternode: few of one such peer are verified together
    bool limited{false};
    //! The valid masternode whose key the peer proved, if it proved one. What is counted for the source of a lock
    //! of BLS24-509, and held against it, is counted for the masternode on whatever connection it comes back.
    uint256 masternode{};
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
    //! Locks are verified in batches of up to 32, and a batch that fails is verified again by peer and against
    //! the quorums of the cycle before. On BLS24-509 a lock in a batch costs 54 M instructions against 12 M on
    //! BLS12-381, so a batch takes two unverified locks of a peer that proved no masternode key and leaves its
    //! others for the next: what 32 that fail cost on BLS12-381. A valid masternode has eight, one group of the
    //! batch verifier.
    static constexpr size_t MAX_BLS24_LOCKS_OF_OUTSIDER_IN_BATCH{2};
    static constexpr size_t MAX_BLS24_LOCKS_OF_MASTERNODE_IN_BATCH{8};
    //! Unverified locks of BLS24-509 that one source has in the queue: a sixteenth of it, so that no source fills
    //! it. A lock that finds no room is not taken, and is asked for again from another peer.
    static constexpr size_t MAX_PENDING_BLS24_LOCKS_OF_SOURCE{MAX_PENDING_INSTANTSEND_LOCKS / 16};
    //! How long nothing of BLS24-509 is taken from a source whose lock was refused on its own signature
    static constexpr int64_t BLS24_DISCREDIT_SECONDS{60};
    //! The source of a lock: the masternode, or the connection of a peer that proved none
    using Source = std::pair<uint256, NodeId>;
    static Source SourceOf(const instantsend::PendingISLockFromPeer& pending)
    {
        return pending.masternode.IsNull() ? Source{uint256{}, pending.node_id} : Source{pending.masternode, -1};
    }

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
    };
    Uint256HashMap<SetAside> m_set_aside GUARDED_BY(cs_pendingLocks);
    std::unordered_multimap<uint256, uint256, StaticSaltedHasher> m_set_aside_by_txid GUARDED_BY(cs_pendingLocks);
    std::deque<uint256> m_set_aside_order GUARDED_BY(cs_pendingLocks);
    static constexpr size_t MAX_SET_ASIDE{4 * MAX_PENDING_INSTANTSEND_LOCKS};
    static constexpr size_t WAITING_INPUTS_LOOKED_AT{16};
    //! order_is_tidied_later: the caller forgets many, and takes them out of m_set_aside_order in one pass
    void ForgetSetAside(const uint256& hash, bool order_is_tidied_later = false) EXCLUSIVE_LOCKS_REQUIRED(cs_pendingLocks);
    // The locks that ForgetWaitingLocksSpentUnder forgot, the last MAX_SET_ASIDE of them: the
    // chain has decided against each, under a ChainLock. They count as known, so that one is
    // not taken again and kept waiting when a peer sends it again.
    Uint256HashSet m_decided_against GUARDED_BY(cs_pendingLocks);
    std::deque<uint256> m_decided_against_order GUARDED_BY(cs_pendingLocks);
    //! A lock of BLS24-509 that arrived while this node's chain had not decided the switch: the
    //! node may be behind the signers. It is kept and judged when the tip changes: never dropped
    //! because of the tip it arrived at.
    struct HeldLock {
        instantsend::PendingISLockFromPeer pending;
        int64_t held_since{0};
    };
    //! What a node that trails the deciding block has to keep is what the signers lock meanwhile:
    //! the transactions that wait with a lock of BLS12-381, locked again, and the new ones. A peer
    //! may fill a quarter of the room.
    static constexpr size_t MAX_HELD_LOCKS{16384};
    static constexpr size_t MAX_HELD_LOCKS_PER_PEER{MAX_HELD_LOCKS / 4};
    static constexpr size_t MAX_HELD_LOCK_INPUTS{8 * instantsend::InstantSendLock::MAX_INPUTS};
    static constexpr size_t MAX_HELD_LOCK_INPUTS_PER_PEER{MAX_HELD_LOCK_INPUTS / 4};
    struct HeldFromPeer {
        size_t locks{0};
        size_t inputs{0};
    };
    Uint256HashMap<HeldLock> m_held_locks GUARDED_BY(cs_pendingLocks); //!< by the hash of the lock
    std::map<Source, int64_t> m_discredited_until GUARDED_BY(cs_pendingLocks);
    std::map<NodeId, HeldFromPeer> m_held_from_peer GUARDED_BY(cs_pendingLocks);
    size_t m_held_lock_inputs GUARDED_BY(cs_pendingLocks){0};
    //! Held locks are checked as room appears, and leave this much of the room to the locks that arrive meanwhile
    static constexpr size_t MAX_PENDING_FROM_HELD{MAX_PENDING_INSTANTSEND_LOCKS / 2};
    void EraseHeldLock(Uint256HashMap<HeldLock>::iterator it) EXCLUSIVE_LOCKS_REQUIRED(cs_pendingLocks);
    void ReleaseHeldLocks() EXCLUSIVE_LOCKS_REQUIRED(cs_pendingLocks);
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

    //! The tip and the switch its chain has decided (llmq::GetInstantSendSwitchHeight), as of the
    //! last change of the tip: what a lock binds in the next block is judged by these
    std::atomic<int> m_view_tip_height{-1};
    std::atomic<int> m_view_switch_height{0};
    //! The last checkpoint of the release on a network with quorums on BLS24-509, at or below which a lock of
    //! BLS12-381 binds nothing (instantsend::InstantSendLock::IsSupersededByCheckpoint); -1 for none
    const int m_checkpoint_height;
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
    //! The block a tracked transaction without a lock was mined in, as its block's notification
    //! recorded it; nullptr if it is not tracked or not known to be mined
    [[nodiscard]] const CBlockIndex* GetNonLockedTxMinedBlock(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);
    void RemoveNonLockedTx(const uint256& txid, bool retryChildren, bool keepMined = false)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
    /** Queue every tracked unmined asset unlock for another locking attempt. Whether an unlock
     *  may be locked depends on the tip (its height window and the credit pool limit), so this
     *  runs on each connected block. */
    void RetryUnminedAssetUnlocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry);

    instantsend::InstantSendLockPtr AttachISLockToTx(const CTransactionRef& tx) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> RetrieveISConflicts(
        const uint256& islockHash, const instantsend::InstantSendLock& islock,
        const std::function<bool(const COutPoint&)>& exempt = {})
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingLocks);
    bool HasTxForLock(const uint256& islockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** The transaction other than `txid` that spends the outpoint in a block of the chain which has no ChainLock yet, and that block. */
    std::optional<std::pair<const CBlockIndex*, CTransactionRef>> UnlockedBlockTxSpending(const COutPoint& outpoint, const uint256& txid) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);

    /** Whether the transaction is InstantSend-final: it has a lock that binds the next block and
     *  that will still bind when the quorums of BLS12-381 are relied on no more. Once the chain
     *  has decided the switch that is a lock of BLS24-509 alone, so that nobody is told "locked"
     *  on the strength of a lock that ends at a height known in advance. This is what a wallet,
     *  an RPC and a signer that builds on a parent ask. */
    bool IsLocked(const uint256& txHash) const;
    /** Whether the transaction has a lock that binds the block at block_height on a chain that
     *  decided switch_height (instantsend::InstantSendLock::Binds): what block validity, the
     *  miner and the ChainLock signer ask. */
    bool IsLocked(const uint256& txHash, int switch_height, int block_height) const;
    //! The same for the next block
    bool HasBindingLock(const uint256& txHash) const;
    /** Whether a lock waits for this transaction. in_queue: only one of the queue, not one that was set aside. */
    bool IsWaitingForTx(const uint256& txHash, bool in_queue = false) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** Tells of a lock that names `outpoint` for another transaction whether it is to be disregarded. */
    using DisregardLock = std::function<bool(const COutPoint& outpoint, const instantsend::InstantSendLock& islock)>;
    //! The lock on another transaction that spends an input of this one, if it binds that block
    /** Inputs for which a lock decides nothing (locked masternode collaterals). Another type than
     *  DisregardLock, so that neither can be given in the place of the other. */
    using ExemptInput = std::function<bool(const COutPoint& outpoint)>;
    //! The lock, if any, on a transaction that spends this outpoint and binds a block of that height:
    //! by the same rules as GetConflictingLock()
    instantsend::InstantSendLockPtr GetLockSpending(const COutPoint& outpoint, int switch_height, int block_height,
                                                    const DisregardLock& disregard = {}) const;
    instantsend::InstantSendLockPtr GetConflictingLock(const CTransaction& tx, const DisregardLock& disregard = {},
                                                       const ExemptInput& exempt = {}) const;
    instantsend::InstantSendLockPtr GetConflictingLock(const CTransaction& tx, int switch_height, int block_height,
                                                       const DisregardLock& disregard = {},
                                                       const ExemptInput& exempt = {}) const;
    std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> ConflictingISLockIfAny(
        const CTransaction& tx, const DisregardLock& disregard = {}, const ExemptInput& exempt = {}) const;
    std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> ConflictingISLockIfAny(
        const CTransaction& tx, int switch_height, int block_height, const DisregardLock& disregard = {},
        const ExemptInput& exempt = {}) const;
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
    //! Whether a lock of this version binds the block after the tip
    bool BindsNextBlock(uint8_t version) const;
    //! Whether a lock of this version makes its transaction InstantSend-final (IsLocked)
    bool IsFinalVersion(uint8_t version) const;
    //! The tip changed: what the locks bind from here, and the held locks that can be judged now.
    //! held_lock_lifetime is how long a held lock waits for that: the time of a decision interval.
    void UpdateView(const CBlockIndex* tip, int switch_height, bool bls12_locks_final, int64_t held_lock_lifetime)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void SetBls12LocksFinal() { m_bls12_locks_final = true; }
    [[nodiscard]] bool Bls12LocksFinal() const { return m_bls12_locks_final; }
    //! Keep a lock of BLS24-509 that came before this node's chain decided the switch. False if there is no room.
    bool HoldLock(NodeId from, const uint256& hash, instantsend::InstantSendLockPtr islock, bool limited,
                  const uint256& masternode) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void RemoveConflictingISLocksByTx(const CTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);

    /* Helpers for communications between CInstantSendManager & NetInstantSend */
    // This helper returns up to 32 pending locks and remove them from queue of pending
    [[nodiscard]] instantsend::PendingState FetchPendingLocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! `limited`, `masternode`: see PendingISLockFromPeer. False if the queue is full, or the source's share of
    //! it: the lock is not known then, and is taken from whoever announces it next.
    bool EnqueueInstantSendLock(NodeId from, const uint256& hash, std::shared_ptr<instantsend::InstantSendLock> islock,
                                bool limited = false, const uint256& masternode = {})
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! A lock of BLS24-509 of this source was verified against the quorum of its own cycle and refused: no honest
    //! peer relays such a lock. For BLS24_DISCREDIT_SECONDS nothing of the curve is taken from the source, and what
    //! it has waiting or held, unverified, is not verified for it. Returns the transactions of those locks: a
    //! source relays locks it did not make, and they are asked for again from other peers.
    [[nodiscard]] std::vector<uint256> DiscreditSource(const instantsend::PendingISLockFromPeer& of)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    [[nodiscard]] bool IsDiscredited(NodeId from, const uint256& masternode) const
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
     * `kept`: as PreVerifyIsLock found.
     */
    void WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, std::optional<int> minedHeight,
                        std::optional<bool> rests_on_ecdsa_alone = std::nullopt, bool kept = false);
    //! (a bool in the place of rests_on_ecdsa_alone would be taken for it)
    void WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, std::optional<int> minedHeight,
                        bool) = delete;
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

    //! `kept`: the lock is one of BLS12-381 and a lock of BLS24-509 has its transaction or an input of it: it is
    //! kept beside that one (instantsend::CInstantSendDb::WriteNewInstantSendLock) and binds where that one does not
    bool PreVerifyIsLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from, bool& kept) const;
    //! Whether a lock of this version binds the block at block_height on a chain that decided switch_height:
    //! instantsend::InstantSendLock::Binds, less the blocks that the release gives
    [[nodiscard]] bool Binds(uint8_t version, int switch_height, int block_height) const;
    //! Whether a lock of BLS12-381 that is kept beside the lock of BLS24-509 that took its place binds that block
    [[nodiscard]] bool KeptLocksBind(int switch_height, int block_height) const;
    //! The same for the block after the tip
    [[nodiscard]] bool KeptLocksBindNextBlock() const;
    //! Whether this node takes a lock of BLS12-381 that it is sent: until none of the blocks that such a lock
    //! binds can change. Nothing is asked of what this node alone knows (its tip, the headers it was given,
    //! whether it has synchronised): two nodes of one release on the same chain that are offered the same lock
    //! both take it, or both hold a ChainLock at or above the block below the switch.
    [[nodiscard]] bool TakesBls12Locks() const;

    bool AlreadyHave(const CInv& inv) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    bool GetInstantSendLockByHash(const uint256& hash, instantsend::InstantSendLock& ret) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    instantsend::InstantSendLockPtr GetInstantSendLockByTxid(const uint256& txid) const;
    //! The lock of BLS24-509 on the transaction, for a peer that asks for it by the transaction: a node whose
    //! chain has decided the switch asks so for what it has no such lock of (NetInstantSend::FetchStep)
    bool GetBls24LockOfTx(const uint256& txid, instantsend::InstantSendLock& ret) const;
    //! The lock of BLS12-381 that is kept beside the lock of BLS24-509 on the transaction, if there is one
    instantsend::InstantSendLockPtr GetKeptLockByTxid(const uint256& txid) const;
    //! The same for a lock that is sent to a peer, to send with it: none for a lock of BLS12-381, and none once
    //! a lock of that curve is taken no more
    instantsend::InstantSendLockPtr GetKeptLockBesideOf(const instantsend::InstantSendLock& islock) const;

    void TransactionIsRemoved(const CTransactionRef& tx)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache, !cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
    void RemoveConflictingLock(const uint256& islockHash, const instantsend::InstantSendLock& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    void TryEmplacePendingLock(const uint256& hash, const NodeId id, const instantsend::InstantSendLockPtr& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    size_t GetInstantSendLockCount() const;
    //! CInstantSendDb::GetBls12LocksAfter
    std::vector<instantsend::InstantSendLockPtr> GetBls12LocksAfter(const uint256& after, size_t max_read,
                                                                   uint256& last_read) const;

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
