// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/instantsend.h>

#include <bls24/enabled.h>
#include <chainparams.h>
#include <consensus/validation.h>
#include <node/blockstorage.h>
#include <policy/policy.h>
#include <spork.h>
#include <stats/client.h>
#include <undo.h>
#include <util/check.h>
#include <util/time.h>

#include <algorithm>
#include <cstdlib>

using node::fImporting;
using node::fReindex;

namespace llmq {
namespace {
int LastCheckpointForLocks()
{
    const auto& checkpoints{Params().Checkpoints().mapCheckpoints};
    return Params().GetConsensus().HasBls24Quorums() && !checkpoints.empty() ? checkpoints.rbegin()->first : -1;
}
} // anonymous namespace

CInstantSendManager::CInstantSendManager(CSporkManager& sporkman, const util::DbWrapperParams& db_params) :
    db{db_params},
    spork_manager{sporkman},
    m_checkpoint_height{LastCheckpointForLocks()}
{
}

CInstantSendManager::~CInstantSendManager() = default;

bool ShouldReportISLockTiming() { return g_stats_client->active() || LogAcceptDebug(BCLog::INSTANTSEND); }

bool CInstantSendManager::EnqueueInstantSendLock(NodeId from, const uint256& hash,
                                                 std::shared_ptr<instantsend::InstantSendLock> islock, bool limited,
                                                 const uint256& masternode)
{
    if (ShouldReportISLockTiming()) {
        auto time_diff = [&]() -> int64_t {
            LOCK(cs_timingsTxSeen);
            if (auto it = timingsTxSeen.find(islock->txid); it != timingsTxSeen.end()) {
                // This is the normal case where we received the TX before the islock
                auto diff = Ticks<std::chrono::milliseconds>(SteadyClock::now() - it->second);
                timingsTxSeen.erase(it);
                return diff;
            }
            // But if we received the islock and don't know when we got the tx, then say 0, to indicate we received the islock first.
            return 0;
        }();
        ::g_stats_client->timing("islock_ms", time_diff);
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock took %dms\n", __func__,
                 islock->txid.ToString(), time_diff);
    }

    LOCK(cs_pendingLocks);
    if (pendingInstantSendLocks.size() >= MAX_PENDING_INSTANTSEND_LOCKS) {
        // Drop instead of growing the queue without bound. A peer cannot pin
        // unbounded memory with unverified islocks; honest islocks are re-relayed.
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- pending islock queue full (%d), dropping islock=%s peer=%d\n",
                 __func__, pendingInstantSendLocks.size(), hash.ToString(), from);
        return false;
    }
    instantsend::PendingISLockFromPeer pending{.node_id = from,
                                               .islock = std::move(islock),
                                               .limited = limited,
                                               .masternode = masternode};
    if (pending.islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION && from != -1) {
        const Source source{SourceOf(pending)};
        const size_t of_source{static_cast<size_t>(std::ranges::count_if(pendingInstantSendLocks, [&](const auto& entry) {
            return !entry.second.verified && SourceOf(entry.second) == source;
        }))};
        if (of_source >= MAX_PENDING_BLS24_LOCKS_OF_SOURCE) {
            LogPrint(BCLog::INSTANTSEND,
                     "CInstantSendManager::%s -- %d locks of the peer wait already, not taking islock=%s peer=%d\n",
                     __func__, of_source, hash.ToString(), from);
            return false;
        }
    }
    pendingInstantSendLocks.emplace(hash, std::move(pending));
    return true;
}

std::vector<uint256> CInstantSendManager::DiscreditSource(const instantsend::PendingISLockFromPeer& of)
{
    const Source source{SourceOf(of)};
    std::vector<uint256> txids;
    LOCK(cs_pendingLocks);
    const int64_t now{GetTime<std::chrono::seconds>().count()};
    std::erase_if(m_discredited_until, [&](const auto& entry) { return entry.second <= now; });
    m_discredited_until[source] = now + BLS24_DISCREDIT_SECONDS;
    std::erase_if(pendingInstantSendLocks, [&](const auto& entry) {
        if (entry.second.verified || entry.second.islock->nVersion != instantsend::InstantSendLock::BLS24_VERSION ||
            SourceOf(entry.second) != source) {
            return false;
        }
        txids.push_back(entry.second.islock->txid);
        return true;
    });
    for (auto it = m_held_locks.begin(); it != m_held_locks.end();) {
        const auto current{it++};
        if (SourceOf(current->second.pending) != source) continue;
        txids.push_back(current->second.pending.islock->txid);
        EraseHeldLock(current);
    }
    return txids;
}

bool CInstantSendManager::IsDiscredited(NodeId from, const uint256& masternode) const
{
    LOCK(cs_pendingLocks);
    const auto it{m_discredited_until.find(masternode.IsNull() ? Source{uint256{}, from} : Source{masternode, -1})};
    return it != m_discredited_until.end() && GetTime<std::chrono::seconds>().count() < it->second;
}

void CInstantSendManager::SetFetchPendingActive(bool active)
{
    LOCK(cs_pendingLocks);
    m_fetch_pending_active = active;
}

instantsend::PendingState CInstantSendManager::FetchPendingLocks()
{
    instantsend::PendingState ret;

    LOCK(cs_pendingLocks);
    if (!m_fetch_pending_active) return ret;
    if (m_view_switch_height != 0 && !m_held_locks.empty()) ReleaseHeldLocks();
    // only process a max 32 locks at a time to avoid duplicate verification of recovered signatures which have been
    // verified by CSigningManager in parallel
    const size_t maxCount = 32;
    // The keys of the removed values are temporaily stored here to avoid invalidating an iterator
    std::vector<uint256> removed;
    removed.reserve(std::min(maxCount, pendingInstantSendLocks.size()));

    std::map<Source, size_t> of_source;
    for (auto& [islockHash, pending] : pendingInstantSendLocks) {
        // Check if we've reached max count
        if (ret.m_pending_is.size() >= maxCount) {
            ret.m_pending_work = true;
            break;
        }
        if (pending.islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION && !pending.verified &&
            pending.node_id != -1 &&
            ++of_source[SourceOf(pending)] >
                (pending.limited ? MAX_BLS24_LOCKS_OF_OUTSIDER_IN_BATCH : MAX_BLS24_LOCKS_OF_MASTERNODE_IN_BATCH)) {
            // With the next batch, when it is known whether this source's locks verify
            ret.m_pending_work = true;
            continue;
        }
        ret.m_pending_is.push_back(instantsend::PendingISLockEntry{std::move(pending), islockHash});
        removed.emplace_back(islockHash);
    }

    for (const auto& islockHash : removed) {
        pendingInstantSendLocks.erase(islockHash);
    }

    return ret;
}

bool CInstantSendManager::PreVerifyIsLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock,
                                          NodeId from, bool& kept) const
{
    kept = false;
    if (db.KnownInstantSendLock(hash)) {
        return false;
    }

    const bool bls24_lock{islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION};
    if (const auto sameTxIsLock = db.GetInstantSendLockByTxid(islock->txid)) {
        // can happen, nothing to do, unless the two are of different curves: the lock of BLS24-509 takes the
        // place of the one of BLS12-381 on the transaction, and that one is kept beside it, whichever came first
        if (bls24_lock == (sameTxIsLock->nVersion == instantsend::InstantSendLock::BLS24_VERSION)) {
            return false;
        }
        if (!bls24_lock) kept = true;
    }
    for (const auto& in : islock->inputs) {
        const auto sameOutpointIsLock = db.GetInstantSendLockByInput(in);
        if (sameOutpointIsLock != nullptr && sameOutpointIsLock->txid != islock->txid) {
            LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: conflicting outpoint in islock. input=%s, other islock=%s, peer=%d\n", __func__,
                      islock->txid.ToString(), hash.ToString(), in.ToStringShort(), ::SerializeHash(*sameOutpointIsLock).ToString(), from);
            // The lock of BLS24-509 stands on the index whichever came first, on every node alike
            if (!bls24_lock && sameOutpointIsLock->nVersion == instantsend::InstantSendLock::BLS24_VERSION) kept = true;
        }
    }
    if (!bls24_lock) {
        // One lock of BLS12-381 is kept for a transaction, and only beside a lock of BLS24-509 that is there:
        // one that went with its transaction is still in the caches the lookups above read, and a lock kept
        // beside nothing would never be removed.
        if (db.GetKeptLockByTxid(islock->txid) != nullptr) return false;
        if (kept && !db.HasBls24LockBeside(*islock)) return false;
    }
    return true;
}

void CInstantSendManager::WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock,
                                         std::optional<int> minedHeight, std::optional<bool> rests_on_ecdsa_alone,
                                         bool kept)
{
    // (no height is written for a kept lock: it goes when the lock it is kept beside goes)
    for (const auto& superseded :
         db.WriteNewInstantSendLock(hash, islock, minedHeight,
                                    /*holds_at_ecdsa_retirement=*/rests_on_ecdsa_alone && !*rests_on_ecdsa_alone, kept)) {
        LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: takes the place of the lock of BLS12-381 %s, which "
                  "is kept\n",
                  __func__, islock->txid.ToString(), hash.ToString(), superseded.ToString());
    }
}

void CInstantSendManager::AddPendingISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
{
    // put it in a separate pending map and try again later
    const int tip_height{GetTipHeight()};
    LOCK(cs_pendingLocks);
    if (pendingNoTxInstantSendLocks.size() >= MAX_PENDING_INSTANTSEND_LOCKS) {
        // Bound this queue too: a malicious quorum could otherwise mint valid islocks
        // for transactions that never arrive, growing it without limit.
        // Honest islocks are re-relayed, so dropping under flood is not fatal.
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- no-tx pending islock queue full (%d), dropping islock=%s peer=%d\n",
                 __func__, pendingNoTxInstantSendLocks.size(), hash.ToString(), from);
        return;
    }
    pendingNoTxInstantSendLocks.try_emplace(hash, instantsend::PendingISLockFromPeer{from, islock, /*verified=*/false, tip_height});
}

size_t CInstantSendManager::SetAsideLocksThatWaitedSince(int height, int tip_height)
{
    LOCK(cs_pendingLocks);
    size_t set_aside{0};
    for (auto it = pendingNoTxInstantSendLocks.begin(); it != pendingNoTxInstantSendLocks.end();) {
        // (GetTipHeight() says 0 while it has no tip)
        if (it->second.parked_height <= 0) it->second.parked_height = tip_height;
        if (it->second.parked_height > height) {
            ++it;
            continue;
        }
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s: waited for its transaction since block %d with ECDSA retired: set aside\n",
                 __func__, it->second.islock->txid.ToString(), it->first.ToString(), it->second.parked_height);
        const instantsend::InstantSendLock& islock{*it->second.islock};
        const auto first_inputs{Span{islock.inputs}.first(std::min(islock.inputs.size(), WAITING_INPUTS_LOOKED_AT))};
        if (m_set_aside.emplace(it->first, SetAside{islock.nVersion, islock.txid, islock.cycleHash, islock.sig,
                                                    {first_inputs.begin(), first_inputs.end()}, it->second.spent_in}).second) {
            m_set_aside_by_txid.emplace(islock.txid, it->first);
            m_set_aside_order.push_back(it->first);
        }
        it = pendingNoTxInstantSendLocks.erase(it);
        ++set_aside;
    }
    // When there are too many of them, the oldest go
    while (m_set_aside.size() > MAX_SET_ASIDE) {
        if (!Assume(!m_set_aside_order.empty())) break;
        const uint256 oldest{m_set_aside_order.front()};
        if (!Assume(m_set_aside.count(oldest) > 0)) {
            m_set_aside_order.pop_front();
            continue;
        }
        ForgetSetAside(oldest);
    }
    return set_aside;
}

void CInstantSendManager::NoteSpentByBlock(const CBlock& block, const CBlockIndex* pindex)
{
    LOCK(cs_pendingLocks);
    if (pendingNoTxInstantSendLocks.empty() && m_set_aside.empty()) return;
    std::unordered_map<COutPoint, uint256, SaltedOutpointHasher> spent;
    for (const auto& tx : block.vtx) {
        if (!instantsend::HasLockInputs(*tx)) continue;
        for (const COutPoint& outpoint : instantsend::GetLockInputs(*tx)) spent.emplace(outpoint, tx->GetHash());
    }
    const auto for_another{[&](const uint256& txid, Span<const COutPoint> inputs) {
        for (const COutPoint& outpoint : inputs.first(std::min(inputs.size(), WAITING_INPUTS_LOOKED_AT))) {
            if (const auto it{spent.find(outpoint)}; it != spent.end() && it->second != txid) return true;
        }
        return false;
    }};
    for (auto& [hash, pending] : pendingNoTxInstantSendLocks) {
        if (for_another(pending.islock->txid, pending.islock->inputs)) pending.spent_in = pindex;
    }
    for (auto& [hash, kept] : m_set_aside) {
        if (for_another(kept.txid, kept.first_inputs)) kept.spent_in = pindex;
    }
}

void CInstantSendManager::NoteSpentBeforeItCame(const uint256& hash, const instantsend::InstantSendLock& islock)
{
    const CBlockIndex* spent_in{nullptr};
    for (const COutPoint& outpoint : Span{islock.inputs}.first(std::min(islock.inputs.size(), WAITING_INPUTS_LOOKED_AT))) {
        if (const auto spender{UnlockedBlockTxSpending(outpoint, islock.txid)}) {
            spent_in = spender->first;
            break;
        }
    }
    if (spent_in == nullptr) return;
    LOCK(cs_pendingLocks);
    if (const auto it{pendingNoTxInstantSendLocks.find(hash)}; it != pendingNoTxInstantSendLocks.end()) it->second.spent_in = spent_in;
}

size_t CInstantSendManager::ForgetWaitingLocksSpentUnder(const CBlockIndex* pindex)
{
    LOCK(cs_pendingLocks);
    const auto under{[&](const CBlockIndex* spent_in) {
        return spent_in != nullptr && spent_in->nHeight <= pindex->nHeight && pindex->GetAncestor(spent_in->nHeight) == spent_in;
    }};
    std::vector<uint256> decided_against;
    for (auto it = pendingNoTxInstantSendLocks.begin(); it != pendingNoTxInstantSendLocks.end();) {
        if (!under(it->second.spent_in)) {
            ++it;
            continue;
        }
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s: a block under a ChainLock spent what it names for another transaction: forgotten\n",
                 __func__, it->second.islock->txid.ToString(), it->first.ToString());
        decided_against.push_back(it->first);
        it = pendingNoTxInstantSendLocks.erase(it);
    }
    std::vector<uint256> spent;
    for (const auto& [hash, kept] : m_set_aside) {
        if (under(kept.spent_in)) spent.push_back(hash);
    }
    decided_against.insert(decided_against.end(), spent.begin(), spent.end());
    for (const uint256& hash : spent) {
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s, which was set aside: a block under a ChainLock spent what it names for another transaction: forgotten\n",
                 __func__, m_set_aside.at(hash).txid.ToString(), hash.ToString());
        ForgetSetAside(hash, /*order_is_tidied_later=*/true);
    }
    if (!spent.empty()) std::erase_if(m_set_aside_order, [&](const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_pendingLocks) { return m_set_aside.count(hash) == 0; });
    for (const uint256& hash : decided_against) {
        if (!m_decided_against.insert(hash).second) continue;
        m_decided_against_order.push_back(hash);
        if (m_decided_against_order.size() > MAX_SET_ASIDE) {
            m_decided_against.erase(m_decided_against_order.front());
            m_decided_against_order.pop_front();
        }
    }
    return decided_against.size();
}

void CInstantSendManager::ForgetSetAside(const uint256& hash, bool order_is_tidied_later)
{
    const auto it{m_set_aside.find(hash)};
    if (it == m_set_aside.end()) return;
    const auto [first, last]{m_set_aside_by_txid.equal_range(it->second.txid)};
    for (auto by_txid{first}; by_txid != last; ++by_txid) {
        if (by_txid->second == hash) {
            m_set_aside_by_txid.erase(by_txid);
            break;
        }
    }
    m_set_aside.erase(it);
    if (!order_is_tidied_later) {
        if (const auto in_order{std::find(m_set_aside_order.begin(), m_set_aside_order.end(), hash)}; in_order != m_set_aside_order.end()) {
            m_set_aside_order.erase(in_order);
        }
    }
}

void CInstantSendManager::TransactionIsRemoved(const CTransactionRef& tx)
{
    if (!instantsend::HasLockInputs(*tx)) {
        return;
    }

    WITH_LOCK(cs_timingsTxSeen, timingsTxSeen.erase(tx->GetHash()));
    instantsend::InstantSendLockPtr islock = GetInstantSendLockByTxid(tx->GetHash());

    if (islock == nullptr) {
        RemoveNonLockedTx(tx->GetHash(), false, /*keepMined=*/!tx->IsPlatformTransfer());
        return;
    }

    if (!BindsNextBlock(islock->nVersion) && !m_bls12_locks_final) {
        // A lock that does not bind the next block lost nothing with the transaction, and it binds
        // again if the chain is reorganised to below the switch. Every node keeps it until then,
        // whatever this node's mempool did, so that all judge such a block alike.
        return;
    }

    LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- transaction %s was removed from mempool\n", __func__,
             tx->GetHash().ToString());
    RemoveConflictingLock(::SerializeHash(*islock), *islock);
}

void CInstantSendManager::WriteBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    db.WriteBlockInstantSendLocks(pblock, pindex);
}

void CInstantSendManager::RemoveBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    db.RemoveBlockInstantSendLocks(pblock, pindex);
}

instantsend::InstantSendLockPtr CInstantSendManager::AttachISLockToTx(const CTransactionRef& tx)
{
    LOCK(cs_pendingLocks);
    // A transaction can have a lock of each curve waiting for it. Both are taken then: the one of BLS12-381 is
    // kept beside the other, and a node that left it waiting would enforce less than its neighbours on a chain
    // that has not decided the switch. Without one of BLS24-509 among them the first that is found is taken, as
    // it always was.
    const bool both_curves{std::ranges::any_of(pendingNoTxInstantSendLocks, [&](const auto& entry) {
        return entry.second.islock->txid == tx->GetHash() &&
               entry.second.islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION;
    })};
    instantsend::InstantSendLockPtr ret;
    for (auto it = pendingNoTxInstantSendLocks.begin(); it != pendingNoTxInstantSendLocks.end();) {
        if (it->second.islock->txid != tx->GetHash()) {
            ++it;
            continue;
        }

        // we received an islock earlier, let's put it back into pending and verify/lock
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s\n", __func__,
                 tx->GetHash().ToString(), it->first.ToString());
        auto islock = it->second.islock;
        // A copy that a peer sent meanwhile may already be queued.
        pendingInstantSendLocks.try_emplace(it->first, it->second).first->second.verified = true;
        it = pendingNoTxInstantSendLocks.erase(it);
        // The transaction's lock is the one that makes it final
        if (ret == nullptr || (!IsFinalVersion(ret->nVersion) && IsFinalVersion(islock->nVersion))) ret = islock;
        if (!both_curves) break;
    }
    if (ret != nullptr) return ret;
    // One that waited longer than the queue lets a lock wait with ECDSA retired
    std::vector<uint256> set_aside_for_it;
    const auto [first, last]{m_set_aside_by_txid.equal_range(tx->GetHash())};
    for (auto by_txid{first}; by_txid != last; ++by_txid) set_aside_for_it.push_back(by_txid->second);
    for (const uint256& hash : set_aside_for_it) {
        const SetAside& kept{m_set_aside.at(hash)};
        // The lock as it came: it names what its transaction spends, in that order
        const auto islock{std::make_shared<instantsend::InstantSendLock>()};
        islock->nVersion = kept.version;
        islock->inputs = instantsend::GetLockInputs(*tx);
        islock->txid = kept.txid;
        islock->cycleHash = kept.cycle_hash;
        islock->sig = kept.sig;
        const bool as_it_came{::SerializeHash(*islock) == hash};
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s, which was set aside%s\n", __func__,
                 tx->GetHash().ToString(), hash.ToString(), as_it_came ? "" : ": it named other outputs than its transaction spends, and is for nothing");
        ForgetSetAside(hash);
        if (!as_it_came) continue;
        pendingInstantSendLocks.try_emplace(hash, instantsend::PendingISLockFromPeer{/*node_id=*/-1, islock}).first->second.verified = true;
        return islock;
    }
    return nullptr;
}

void CInstantSendManager::AddNonLockedTx(const CTransactionRef& tx, const CBlockIndex* pindexMined)
{
    {
        LOCK(cs_nonLocked);
        auto [it, did_insert] = nonLockedTxs.emplace(tx->GetHash(), NonLockedTxInfo());
        auto& nonLockedTxInfo = it->second;
        nonLockedTxInfo.pindexMined = pindexMined;

        if (did_insert) {
            nonLockedTxInfo.tx = tx;
            for (const auto& outpoint : instantsend::GetLockInputs(*tx)) {
                nonLockedTxs[outpoint.hash].children.emplace(tx->GetHash());
                nonLockedTxsByOutpoints.emplace(outpoint, tx->GetHash());
            }
        } else if (nonLockedTxInfo.tx == nullptr || nonLockedTxInfo.tx->GetInstanceHash() != tx->GetInstanceHash()) {
            // A re-signed instance of a version 2 asset unlock shares the txid and the lock
            // inputs of the tracked one. Retries must evaluate the fresh instance, or an expired
            // one would be re-checked forever once its replacement arrives while not yet lockable.
            nonLockedTxInfo.tx = tx;
        }
    }
    AttachISLockToTx(tx);
    if (ShouldReportISLockTiming()) {
        LOCK(cs_timingsTxSeen);
        // Only insert the time the first time we see the tx, as we sometimes try to resign
        timingsTxSeen.try_emplace(tx->GetHash(), SteadyClock::now());
    }

    LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, pindexMined=%s\n", __func__,
             tx->GetHash().ToString(), pindexMined ? pindexMined->GetBlockHash().ToString() : "");
}

const CBlockIndex* CInstantSendManager::GetNonLockedTxMinedBlock(const uint256& txid) const
{
    LOCK(cs_nonLocked);
    const auto it{nonLockedTxs.find(txid)};
    return it == nonLockedTxs.end() ? nullptr : it->second.pindexMined;
}

void CInstantSendManager::RemoveNonLockedTx(const uint256& txid, bool retryChildren, bool keepMined)
{
    LOCK(cs_nonLocked);

    auto it = nonLockedTxs.find(txid);
    if (it == nonLockedTxs.end()) {
        return;
    }
    const auto& info = it->second;
    if (keepMined && info.pindexMined) {
        return;
    }

    size_t retryChildrenCount = 0;
    if (retryChildren) {
        // TX got locked, so we can retry locking children
        LOCK(cs_pendingRetry);
        for (const auto& childTxid : info.children) {
            pendingRetryTxs.emplace(childTxid);
            retryChildrenCount++;
        }
    }
    // don't try to lock it anymore
    WITH_LOCK(cs_pendingRetry, pendingRetryTxs.erase(txid));

    if (info.tx) {
        for (const auto& outpoint : instantsend::GetLockInputs(*info.tx)) {
            if (auto jt = nonLockedTxs.find(outpoint.hash); jt != nonLockedTxs.end()) {
                jt->second.children.erase(txid);
                if (!jt->second.tx && jt->second.children.empty()) {
                    nonLockedTxs.erase(jt);
                }
            }
            if (auto kt = nonLockedTxsByOutpoints.find(outpoint);
                kt != nonLockedTxsByOutpoints.end() && kt->second == txid) {
                nonLockedTxsByOutpoints.erase(kt);
            }
        }
    }

    nonLockedTxs.erase(it);
    // A tx that is no longer tracked won't be locked, so its seen time would never be consumed
    WITH_LOCK(cs_timingsTxSeen, timingsTxSeen.erase(txid));

    LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, retryChildren=%d, retryChildrenCount=%d\n",
             __func__, txid.ToString(), retryChildren, retryChildrenCount);
}

void CInstantSendManager::RetryUnminedAssetUnlocks()
{
    LOCK2(cs_nonLocked, cs_pendingRetry);
    for (const auto& [txid, info] : nonLockedTxs) {
        if (info.tx && !info.pindexMined && info.tx->IsPlatformTransfer()) {
            pendingRetryTxs.emplace(txid);
        }
    }
}

std::vector<CTransactionRef> CInstantSendManager::PrepareTxToRetry()
{
    std::vector<CTransactionRef> txns{};

    LOCK2(cs_nonLocked, cs_pendingRetry);
    if (pendingRetryTxs.empty()) return txns;
    txns.reserve(pendingRetryTxs.size());
    for (auto it = pendingRetryTxs.begin(); it != pendingRetryTxs.end();) {
        const auto tx_it = nonLockedTxs.find(*it);
        const CTransactionRef tx = tx_it != nonLockedTxs.end() ? tx_it->second.tx : nullptr;
        if (tx) {
            txns.push_back(tx);
        }
        // Whether an asset unlock can be locked changes only with the tip, which re-queues it
        // (RetryUnminedAssetUnlocks), or with a re-signed instance, which is tried on arrival
        // (TransactionAddedToMempool). Handing it out once per trigger keeps the worker from
        // re-verifying its quorum signature and rebuilding the credit pool every iteration
        // while it stays unlockable.
        if (tx && tx->IsPlatformTransfer()) {
            it = pendingRetryTxs.erase(it);
        } else {
            ++it;
        }
    }
    return txns;
}

void CInstantSendManager::TryEmplacePendingLock(const uint256& hash, const NodeId id,
                                                const instantsend::InstantSendLockPtr& islock)
{
    if (db.KnownInstantSendLock(hash)) return;
    LOCK(cs_pendingLocks);
    if (!pendingInstantSendLocks.count(hash)) {
        pendingInstantSendLocks.emplace(hash, instantsend::PendingISLockFromPeer{id, islock});
    }
}

std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> CInstantSendManager::RetrieveISConflicts(
    const uint256& islockHash, const instantsend::InstantSendLock& islock,
    const std::function<bool(const COutPoint&)>& exempt)
{
    // Lets first collect all non-locked TXs which conflict with the given ISLOCK
    std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> conflicts;
    {
        LOCK(cs_nonLocked);
        for (const auto& in : islock.inputs) {
            if (exempt && exempt(in)) continue;
            auto it = nonLockedTxsByOutpoints.find(in);
            if (it != nonLockedTxsByOutpoints.end()) {
                auto& conflictTxid = it->second;
                if (conflictTxid == islock.txid) {
                    continue;
                }
                auto jt = nonLockedTxs.find(conflictTxid);
                if (jt == nonLockedTxs.end()) {
                    continue;
                }
                auto& info = jt->second;
                if (!info.pindexMined || !info.tx) {
                    continue;
                }
                LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: mined TX %s with input %s and mined in block %s conflicts with islock\n", __func__,
                          islock.txid.ToString(), islockHash.ToString(), conflictTxid.ToString(), in.ToStringShort(), info.pindexMined->GetBlockHash().ToString());
                conflicts[info.pindexMined].emplace(conflictTxid, info.tx);
            }
        }
    }

    return conflicts;
}

std::optional<std::pair<const CBlockIndex*, CTransactionRef>> CInstantSendManager::UnlockedBlockTxSpending(const COutPoint& outpoint, const uint256& txid) const
{
    LOCK(cs_nonLocked);
    const auto it{nonLockedTxsByOutpoints.find(outpoint)};
    if (it == nonLockedTxsByOutpoints.end() || it->second == txid) return std::nullopt;
    const auto jt{nonLockedTxs.find(it->second)};
    if (jt == nonLockedTxs.end() || jt->second.pindexMined == nullptr || jt->second.tx == nullptr) return std::nullopt;
    return std::pair{jt->second.pindexMined, jt->second.tx};
}

bool CInstantSendManager::HasTxForLock(const uint256& islockHash) const
{
    LOCK(cs_pendingLocks);
    return pendingNoTxInstantSendLocks.find(islockHash) == pendingNoTxInstantSendLocks.end();
}

void CInstantSendManager::RemoveConflictingLock(const uint256& islockHash, const instantsend::InstantSendLock& islock)
{
    LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: Removing ISLOCK and its chained children\n", __func__,
              islock.txid.ToString(), islockHash.ToString());
    const int tipHeight = GetTipHeight();

    auto removedIslocks = db.RemoveChainedInstantSendLocks(islockHash, islock, tipHeight);
    for (const auto& h : removedIslocks) {
        LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: removed (child) ISLOCK %s\n", __func__,
                  islock.txid.ToString(), islockHash.ToString(), h.ToString());
    }
}

bool CInstantSendManager::AlreadyHave(const CInv& inv) const
{
    if (!IsInstantSendEnabled()) {
        return true;
    }

    return WITH_LOCK(cs_pendingLocks, return pendingInstantSendLocks.count(inv.hash) != 0 ||
                                             pendingNoTxInstantSendLocks.count(inv.hash) != 0 ||
                                             m_set_aside.count(inv.hash) != 0 ||
                                             m_held_locks.count(inv.hash) != 0 ||
                                             m_decided_against.count(inv.hash) != 0) ||
           db.KnownInstantSendLock(inv.hash);
}

bool CInstantSendManager::GetInstantSendLockByHash(const uint256& hash, instantsend::InstantSendLock& ret) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    auto islock = db.GetInstantSendLockByHash(hash);
    if (!islock) {
        LOCK(cs_pendingLocks);
        // A lock that is queued for its first verification is not served: it may turn out to be invalid.
        auto it = pendingInstantSendLocks.find(hash);
        if (it != pendingInstantSendLocks.end() && it->second.verified) {
            islock = it->second.islock;
        } else {
            auto itNoTx = pendingNoTxInstantSendLocks.find(hash);
            if (itNoTx != pendingNoTxInstantSendLocks.end()) {
                islock = itNoTx->second.islock;
            } else {
                return false;
            }
        }
    }
    ret = *islock;
    return true;
}

instantsend::InstantSendLockPtr CInstantSendManager::GetInstantSendLockByTxid(const uint256& txid) const
{
    if (!IsInstantSendEnabled()) {
        return nullptr;
    }

    return db.GetInstantSendLockByTxid(txid);
}

bool CInstantSendManager::GetBls24LockOfTx(const uint256& txid, instantsend::InstantSendLock& ret) const
{
    if (!bls24::Enabled() || !IsInstantSendEnabled()) return false;
    const auto islock{db.GetInstantSendLockByTxid(txid)};
    if (islock == nullptr || islock->nVersion != instantsend::InstantSendLock::BLS24_VERSION) return false;
    ret = *islock;
    return true;
}

instantsend::InstantSendLockPtr CInstantSendManager::GetKeptLockByTxid(const uint256& txid) const
{
    if (!IsInstantSendEnabled()) return nullptr;
    return db.GetKeptLockByTxid(txid);
}

instantsend::InstantSendLockPtr CInstantSendManager::GetKeptLockBesideOf(const instantsend::InstantSendLock& islock) const
{
    if (!bls24::Enabled() || islock.nVersion != instantsend::InstantSendLock::BLS24_VERSION || !TakesBls12Locks()) {
        return nullptr;
    }
    return db.GetKeptLockByTxid(islock.txid);
}

bool CInstantSendManager::Binds(uint8_t version, int switch_height, int block_height) const
{
    return instantsend::InstantSendLock::Binds(version, switch_height, block_height) &&
           !instantsend::InstantSendLock::IsSupersededByCheckpoint(version, block_height, m_checkpoint_height);
}

bool CInstantSendManager::BindsNextBlock(uint8_t version) const
{
    return Binds(version, m_view_switch_height, m_view_tip_height + 1);
}

bool CInstantSendManager::TakesBls12Locks() const
{
    return !m_bls12_locks_final &&
           !instantsend::InstantSendLock::Bls12LocksBindNothing(m_view_switch_height, m_checkpoint_height);
}

bool CInstantSendManager::IsFinalVersion(uint8_t version) const
{
    return m_view_switch_height != 0 ? version == instantsend::InstantSendLock::BLS24_VERSION
                                     : version == instantsend::InstantSendLock::CURRENT_VERSION;
}

bool CInstantSendManager::IsLocked(const uint256& txHash) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    const uint256 islock_hash{db.GetInstantSendLockHashByTxid(txHash)};
    if (!db.KnownInstantSendLock(islock_hash)) {
        // A lock of BLS12-381 that is kept beside the lock of BLS24-509 of another transaction, on an input they
        // share, is the transaction's only lock: it answers here as it does for a block (IsLocked below)
        return KeptLocksBindNextBlock() && db.GetKeptLockByTxid(txHash) != nullptr;
    }
    if (!bls24::Enabled()) return true;
    // A lock that is known and no longer kept was removed with its transaction in a ChainLocked block
    const auto islock{db.GetInstantSendLockByHash(islock_hash)};
    if (islock == nullptr || IsFinalVersion(islock->nVersion)) return true;
    // On a chain that has not decided the switch the lock of BLS12-381 is the final one, also where
    // it was kept beside its successor
    return m_view_switch_height == 0 && db.GetKeptLockByTxid(txHash) != nullptr;
}

bool CInstantSendManager::HasBindingLock(const uint256& txHash) const
{
    return IsLocked(txHash, m_view_switch_height, m_view_tip_height + 1);
}

bool CInstantSendManager::IsLocked(const uint256& txHash, int switch_height, int block_height) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    const uint256 islock_hash{db.GetInstantSendLockHashByTxid(txHash)};
    if (db.KnownInstantSendLock(islock_hash)) {
        if (!bls24::Enabled()) return true;
        const auto islock{db.GetInstantSendLockByHash(islock_hash)};
        if (islock == nullptr || Binds(islock->nVersion, switch_height, block_height)) {
            return true;
        }
    }
    return KeptLocksBind(switch_height, block_height) && db.GetKeptLockByTxid(txHash) != nullptr;
}

bool CInstantSendManager::KeptLocksBind(int switch_height, int block_height) const
{
    // A lock of BLS12-381 that was kept beside the lock of BLS24-509 that took its place binds where that one
    // binds nothing: on a chain that has not decided the switch
    return bls24::Enabled() && switch_height == 0 &&
           Binds(instantsend::InstantSendLock::CURRENT_VERSION, switch_height, block_height);
}

bool CInstantSendManager::KeptLocksBindNextBlock() const
{
    return KeptLocksBind(m_view_switch_height, m_view_tip_height + 1);
}

void CInstantSendManager::EraseHeldLock(Uint256HashMap<HeldLock>::iterator it)
{
    AssertLockHeld(cs_pendingLocks);
    const size_t inputs{it->second.pending.islock->inputs.size()};
    if (const auto peer{m_held_from_peer.find(it->second.pending.node_id)}; peer != m_held_from_peer.end()) {
        peer->second.locks -= std::min<size_t>(peer->second.locks, 1);
        peer->second.inputs -= std::min(peer->second.inputs, inputs);
        if (peer->second.locks == 0) m_held_from_peer.erase(peer);
    }
    m_held_lock_inputs -= std::min(m_held_lock_inputs, inputs);
    m_held_locks.erase(it);
}

void CInstantSendManager::UpdateView(const CBlockIndex* tip, int switch_height, bool bls12_locks_final,
                                     int64_t held_lock_lifetime)
{
    m_view_tip_height = tip != nullptr ? tip->nHeight : -1;
    m_view_switch_height = switch_height;
    m_bls12_locks_final = bls12_locks_final;

    LOCK(cs_pendingLocks);
    if (m_held_locks.empty()) return;
    if (switch_height != 0) {
        ReleaseHeldLocks();
        return;
    }
    const int64_t now{GetTime<std::chrono::seconds>().count()};
    for (auto it = m_held_locks.begin(); it != m_held_locks.end();) {
        const auto current{it++};
        if (now - current->second.held_since > held_lock_lifetime) EraseHeldLock(current);
    }
}

void CInstantSendManager::ReleaseHeldLocks()
{
    AssertLockHeld(cs_pendingLocks);
    // The chain has decided: a held lock is checked like one that arrives now. Those that find no
    // room wait for the ones before them to be checked.
    while (!m_held_locks.empty() && pendingInstantSendLocks.size() < MAX_PENDING_FROM_HELD) {
        const auto first{m_held_locks.begin()};
        pendingInstantSendLocks.try_emplace(first->first, first->second.pending);
        EraseHeldLock(first);
    }
}

bool CInstantSendManager::HoldLock(NodeId from, const uint256& hash, instantsend::InstantSendLockPtr islock,
                                   bool limited, const uint256& masternode)
{
    LOCK(cs_pendingLocks);
    if (m_held_locks.count(hash) != 0) return true;
    // Every distinct lock is held, also a second on a transaction: the two differ in their cycle or their
    // signature, at most one of them is valid, and which one is known only when they are verified. What a
    // peer can have held is bounded below, so that one peer's worthless locks leave room for the others'.
    const size_t inputs{islock->inputs.size()};
    const HeldFromPeer from_peer{m_held_from_peer.count(from) != 0 ? m_held_from_peer.at(from) : HeldFromPeer{}};
    if (m_held_locks.size() >= MAX_HELD_LOCKS || m_held_lock_inputs + inputs > MAX_HELD_LOCK_INPUTS ||
        from_peer.locks >= MAX_HELD_LOCKS_PER_PEER || from_peer.inputs + inputs > MAX_HELD_LOCK_INPUTS_PER_PEER) {
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- no room to hold islock=%s, peer=%d\n", __func__,
                 hash.ToString(), from);
        return false;
    }
    m_held_from_peer[from] = {from_peer.locks + 1, from_peer.inputs + inputs};
    m_held_lock_inputs += inputs;
    m_held_locks.emplace(hash,
                         HeldLock{{.node_id = from, .islock = std::move(islock), .limited = limited, .masternode = masternode},
                                  GetTime<std::chrono::seconds>().count()});
    return true;
}

bool CInstantSendManager::IsWaitingForTx(const uint256& txHash, bool in_queue) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    LOCK(cs_pendingLocks);
    auto it = pendingNoTxInstantSendLocks.begin();
    while (it != pendingNoTxInstantSendLocks.end()) {
        if (it->second.islock->txid == txHash && BindsNextBlock(it->second.islock->nVersion)) {
            LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s\n", __func__, txHash.ToString(),
                     it->first.ToString());
            return true;
        }
        ++it;
    }
    // A lock that was set aside waits for its transaction as one in the queue does: whether
    // a lock waits for a transaction does not depend on how long it has waited
    return !in_queue && m_set_aside_by_txid.count(txHash) != 0;
}

instantsend::InstantSendLockPtr CInstantSendManager::GetConflictingLock(const CTransaction& tx, const DisregardLock& disregard,
                                                                        const ExemptInput& exempt) const
{
    return GetConflictingLock(tx, m_view_switch_height, m_view_tip_height + 1, disregard, exempt);
}

instantsend::InstantSendLockPtr CInstantSendManager::GetConflictingLock(const CTransaction& tx, int switch_height,
                                                                        int block_height, const DisregardLock& disregard,
                                                                        const ExemptInput& exempt) const
{
    if (!IsInstantSendEnabled()) {
        return nullptr;
    }

    for (const auto& outpoint : instantsend::GetLockInputs(tx)) {
        if (exempt && exempt(outpoint)) continue;
        auto otherIsLock = db.GetInstantSendLockByInput(outpoint);
        if (!otherIsLock) {
            continue;
        }

        if (otherIsLock->txid != tx.GetHash() && Binds(otherIsLock->nVersion, switch_height, block_height) &&
            !(disregard && disregard(outpoint, *otherIsLock))) {
            return otherIsLock;
        }
    }
    if (KeptLocksBind(switch_height, block_height)) {
        for (const auto& outpoint : instantsend::GetLockInputs(tx)) {
            if (exempt && exempt(outpoint)) continue;
            const auto kept{db.GetKeptLockByInput(outpoint)};
            if (kept != nullptr && kept->txid != tx.GetHash() && !(disregard && disregard(outpoint, *kept))) return kept;
        }
    }
    return nullptr;
}

instantsend::InstantSendLockPtr CInstantSendManager::GetLockSpending(const COutPoint& outpoint, int switch_height,
                                                                     int block_height, const DisregardLock& disregard) const
{
    if (!IsInstantSendEnabled()) return nullptr;
    if (const auto islock{db.GetInstantSendLockByInput(outpoint)};
        islock != nullptr && Binds(islock->nVersion, switch_height, block_height) && !(disregard && disregard(outpoint, *islock))) {
        return islock;
    }
    if (KeptLocksBind(switch_height, block_height)) {
        if (const auto kept{db.GetKeptLockByInput(outpoint)}; kept != nullptr && !(disregard && disregard(outpoint, *kept))) {
            return kept;
        }
    }
    return nullptr;
}

CInstantSendManager::LockedOutput CInstantSendManager::KindOfLockedOutput(const CScript& script_pub_key)
{
    return script_pub_key.IsPayToMerkleRoot() ? LockedOutput::POST_QUANTUM : LockedOutput::OTHER;
}

CInstantSendManager::ChainOutput CInstantSendManager::ChainOutputBeforeBlock(const CBlock& block, const CBlockUndo& blockundo, ChainOutput view_after)
{
    struct Before {
        std::map<COutPoint, LockedOutput> spent;
        std::set<uint256> made;
    };
    // Built when the first lock asks: most blocks conflict with no lock
    return [&block, &blockundo, view_after = std::move(view_after), before = std::shared_ptr<Before>{}](const COutPoint& outpoint) mutable {
        if (!before) {
            before = std::make_shared<Before>();
            for (size_t i = 0; i < block.vtx.size(); ++i) {
                const CTransaction& tx{*block.vtx[i]};
                before->made.insert(tx.GetHash());
                if (i == 0 || i > blockundo.vtxundo.size() || blockundo.vtxundo[i - 1].vprevout.size() != tx.vin.size()) continue;
                for (size_t j = 0; j < tx.vin.size(); ++j) {
                    before->spent.emplace(tx.vin[j].prevout, KindOfLockedOutput(blockundo.vtxundo[i - 1].vprevout[j].out.scriptPubKey));
                }
            }
        }
        if (before->made.count(outpoint.hash) > 0) return LockedOutput::NOT_IN_CHAIN;
        if (const auto it{before->spent.find(outpoint)}; it != before->spent.end()) return it->second;
        return view_after(outpoint);
    };
}

bool CInstantSendManager::ChainShowsVoidAtEcdsaRetirement(const instantsend::InstantSendLock& islock, const ChainOutput& chain_output)
{
    return std::any_of(islock.inputs.begin(), islock.inputs.end(), [&](const COutPoint& outpoint) {
        return chain_output(outpoint) == LockedOutput::OTHER;
    });
}

bool CInstantSendManager::IsVoidAtEcdsaRetirement(const instantsend::InstantSendLock& islock, const ChainOutput& chain_output) const
{
    // Each lock on the way down is judged once, and the question as a whole looks at a bounded
    // number of locks and of outputs. The bounds are beyond what a lock that binds can need:
    // one lock names at most InstantSendLock::MAX_INPUTS outputs, and a mempool holds a
    // transaction with at most DEFAULT_ANCESTOR_LIMIT unconfirmed ancestors, itself included.
    // Whoever goes past them has built what no mempool holds, and gets the safe answer: void.
    static constexpr size_t MAX_LOCKS{4 * DEFAULT_ANCESTOR_LIMIT};
    static constexpr size_t MAX_OUTPUTS{instantsend::InstantSendLock::MAX_INPUTS};
    Uint256HashMap<bool> judged;
    size_t outputs{0};
    const std::function<bool(const instantsend::InstantSendLock&)> is_void{[&](const instantsend::InstantSendLock& lock) {
        if (const auto it{judged.find(lock.txid)}; it != judged.end()) return it->second;
        if (judged.size() >= MAX_LOCKS) return true;
        // Void while it is being judged, so that a lock does not hold because of itself
        judged.emplace(lock.txid, true);
        for (const COutPoint& outpoint : lock.inputs) {
            if (++outputs > MAX_OUTPUTS) return true;
            switch (chain_output(outpoint)) {
            case LockedOutput::OTHER:
                // What every node sees alike. Such a lock binds nothing by rule, also where
                // a block could still hold the spend because no ECDSA signature guards it.
                return true;
            case LockedOutput::POST_QUANTUM:
                continue;
            case LockedOutput::NOT_IN_CHAIN:
                break;
            }
            // An output of a transaction that is not in the chain: this one can be in a block
            // only if that one can. A lock is given to a transaction only if what it spends is
            // locked or in the chain, so the parent's lock is here, unless the parent is gone.
            const auto parent{db.GetInstantSendLockByTxid(outpoint.hash)};
            if (parent == nullptr || is_void(*parent)) return true;
        }
        // What the chain cannot say: through which leaf the post-quantum outputs are spent
        if (!db.HoldsAtEcdsaRetirement(::SerializeHash(lock))) return true;
        judged[lock.txid] = false;
        return false;
    }};
    return is_void(islock);
}

bool CInstantSendManager::LockOfTxIsVoidAtEcdsaRetirement(const CTransaction& tx, const ChainOutput& chain_output) const
{
    for (const COutPoint& outpoint : instantsend::GetLockInputs(tx)) {
        switch (chain_output(outpoint)) {
        case LockedOutput::OTHER:
            return true;
        case LockedOutput::POST_QUANTUM:
            continue;
        case LockedOutput::NOT_IN_CHAIN:
            break;
        }
        const auto parent{db.GetInstantSendLockByTxid(outpoint.hash)};
        if (parent == nullptr || IsVoidAtEcdsaRetirement(*parent, chain_output)) return true;
    }
    return false;
}

void CInstantSendManager::NoteRestsOnEcdsaAlone(const uint256& txid, std::optional<bool> rests_on_ecdsa_alone)
{
    {
        LOCK(cs_nonLocked);
        if (const auto it{nonLockedTxs.find(txid)}; it != nonLockedTxs.end()) {
            if (rests_on_ecdsa_alone) {
                it->second.rests_on_ecdsa_alone = rests_on_ecdsa_alone;
            } else {
                rests_on_ecdsa_alone = it->second.rests_on_ecdsa_alone;
            }
        }
    }
    if (!rests_on_ecdsa_alone) return;
    if (const uint256 islock_hash{db.GetInstantSendLockHashByTxid(txid)}; !islock_hash.IsNull()) {
        db.WriteHoldsAtEcdsaRetirement(islock_hash, !*rests_on_ecdsa_alone);
    }
}

std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> CInstantSendManager::ConflictingISLockIfAny(
    const CTransaction& tx, const DisregardLock& disregard, const ExemptInput& exempt) const
{
    return ConflictingISLockIfAny(tx, m_view_switch_height, m_view_tip_height + 1, disregard, exempt);
}

std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> CInstantSendManager::ConflictingISLockIfAny(
    const CTransaction& tx, int switch_height, int block_height, const DisregardLock& disregard,
    const ExemptInput& exempt) const
{
    const auto islock = GetConflictingLock(tx, switch_height, block_height, disregard, exempt);
    if (!islock) return std::nullopt;
    return std::make_pair(::SerializeHash(*islock), islock->txid);
}

std::optional<bool> CInstantSendManager::NotedRestsOnEcdsaAlone(const uint256& txid) const
{
    LOCK(cs_nonLocked);
    const auto it{nonLockedTxs.find(txid)};
    return it != nonLockedTxs.end() ? it->second.rests_on_ecdsa_alone : std::nullopt;
}

size_t CInstantSendManager::RemoveLocksVoidAtEcdsaRetirement(const std::function<bool(const uint256& txid)>& in_mempool, const ChainOutput& chain_output,
                                                             const std::function<bool()>& chain_is_as_judged)
{
    size_t removed{0};
    for (const auto& islock : db.UnminedLocks()) {
        if (in_mempool(islock->txid) || !IsVoidAtEcdsaRetirement(*islock, chain_output)) continue;
        // A block that was connected meanwhile may hold the transaction, and this node has
        // not been told of it yet: what is unmined is asked again when it has been
        if (!chain_is_as_judged()) break;
        // It may have gone with a lock that was removed before it in this loop
        const uint256 hash{db.GetInstantSendLockHashByTxid(islock->txid)};
        if (hash.IsNull()) continue;
        RemoveConflictingLock(hash, *islock);
        ++removed;
    }
    return removed;
}

void CInstantSendManager::RemoveConflictingISLocksByTx(const CTransaction& tx)
{
    for (const auto& outpoint : instantsend::GetLockInputs(tx)) {
        const auto islock = db.GetInstantSendLockByInput(outpoint);
        if (islock && islock->txid != tx.GetHash()) {
            RemoveConflictingLock(::SerializeHash(*islock), *islock);
        }
        const auto kept = db.GetKeptLockByInput(outpoint);
        if (kept && kept->txid != tx.GetHash()) {
            RemoveConflictingLock(::SerializeHash(*kept), *kept);
        }
    }
}

size_t CInstantSendManager::GetInstantSendLockCount() const
{
    return db.GetInstantSendLockCount();
}

std::vector<instantsend::InstantSendLockPtr> CInstantSendManager::GetBls12LocksAfter(const uint256& after, size_t max_read,
                                                                                   uint256& last_read) const
{
    return db.GetBls12LocksAfter(after, max_read, last_read);
}

CInstantSendManager::Counts CInstantSendManager::GetCounts() const
{
    Counts ret;
    ret.m_verified = db.GetInstantSendLockCount();
    {
        LOCK(cs_pendingLocks);
        ret.m_unverified = pendingInstantSendLocks.size();
        ret.m_awaiting_tx = pendingNoTxInstantSendLocks.size() + m_set_aside.size();
    }
    {
        LOCK(cs_nonLocked);
        ret.m_unprotected_tx = nonLockedTxs.size();
    }
    return ret;
}

void CInstantSendManager::CacheBlockHeight(const CBlockIndex* const block_index) const
{
    LOCK(cs_height_cache);
    m_cached_block_heights.insert(block_index->GetBlockHash(), block_index->nHeight);
}

void CInstantSendManager::CacheDisconnectBlock(const CBlockIndex* pindexDisconnected)
{
    LOCK(cs_height_cache);
    m_cached_block_heights.erase(pindexDisconnected->GetBlockHash());
}

std::optional<int> CInstantSendManager::GetCachedHeight(const uint256& hash) const
{
    LOCK(cs_height_cache);

    int cached_height{0};
    if (m_cached_block_heights.get(hash, cached_height)) return cached_height;

    return std::nullopt;
}

void CInstantSendManager::CacheTipHeight(const CBlockIndex* const tip) const
{
    LOCK(cs_height_cache);
    if (tip) {
        m_cached_block_heights.insert(tip->GetBlockHash(), tip->nHeight);
        m_cached_tip_height = tip->nHeight;
    } else {
        m_cached_tip_height = -1;
    }
}

int CInstantSendManager::GetTipHeight() const
{
    // It returns the cached tip height which is updated through notification mechanism
    // If cached tip is not set by any reason, it's okay to return 0 because
    // chainstate is not fully loaded yet and tip is not set
    LOCK(cs_height_cache);
    if (m_cached_tip_height >= 0) {
        return m_cached_tip_height;
    }
    return 0;
}

bool CInstantSendManager::IsInstantSendEnabled() const
{
    return !fReindex && !fImporting && spork_manager.IsSporkActive(SPORK_2_INSTANTSEND_ENABLED);
}

Uint256HashMap<instantsend::InstantSendLockPtr> CInstantSendManager::RemoveConfirmedInstantSendLocks(const CBlockIndex* pindex)
{
    int nUntilHeight = pindex->nHeight;
    auto removeISLocks = db.RemoveConfirmedInstantSendLocks(nUntilHeight);

    db.RemoveArchivedInstantSendLocks(nUntilHeight - 100);

    // Find all previously unlocked TXs that got locked by this fully confirmed (ChainLock) block and remove them
    // from the nonLockedTxs map. Also collect all children of these TXs and mark them for retrying of IS locking.
    std::vector<uint256> toRemove;
    {
        LOCK(cs_nonLocked);
        for (const auto& p : nonLockedTxs) {
            const auto* pindexMined = p.second.pindexMined;

            if (pindexMined && pindex->GetAncestor(pindexMined->nHeight) == pindexMined) {
                toRemove.emplace_back(p.first);
            }
        }
    }
    for (const auto& txid : toRemove) {
        // This will also add children to pendingRetryTxs
        RemoveNonLockedTx(txid, true);
    }

    return removeISLocks;
}
} // namespace llmq
