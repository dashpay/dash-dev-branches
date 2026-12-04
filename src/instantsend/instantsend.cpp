// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/instantsend.h>

#include <bls24/enabled.h>
#include <chainparams.h>
#include <consensus/validation.h>
#include <node/blockstorage.h>
#include <spork.h>
#include <stats/client.h>
#include <util/time.h>

#include <algorithm>
#include <cstdlib>

using node::fImporting;
using node::fReindex;

namespace llmq {
CInstantSendManager::CInstantSendManager(CSporkManager& sporkman, const util::DbWrapperParams& db_params) :
    db{db_params},
    spork_manager{sporkman}
{
}

CInstantSendManager::~CInstantSendManager() = default;

bool ShouldReportISLockTiming() { return g_stats_client->active() || LogAcceptDebug(BCLog::INSTANTSEND); }

void CInstantSendManager::EnqueueInstantSendLock(NodeId from, const uint256& hash,
                                                 std::shared_ptr<instantsend::InstantSendLock> islock, bool limited)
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
        return;
    }
    pendingInstantSendLocks.emplace(hash, instantsend::PendingISLockFromPeer{.node_id = from,
                                                                             .islock = std::move(islock),
                                                                             .limited = limited});
}

void CInstantSendManager::DropLimitedLocksOf(NodeId from)
{
    LOCK(cs_pendingLocks);
    std::erase_if(pendingInstantSendLocks, [&](const auto& entry) {
        return entry.second.limited && !entry.second.verified && entry.second.node_id == from;
    });
    for (auto it = m_held_locks.begin(); it != m_held_locks.end();) {
        const auto current{it++};
        if (current->second.pending.limited && current->second.pending.node_id == from) EraseHeldLock(current);
    }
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

    std::map<NodeId, size_t> limited_of_peer;
    for (auto& [islockHash, pending] : pendingInstantSendLocks) {
        // Check if we've reached max count
        if (ret.m_pending_is.size() >= maxCount) {
            ret.m_pending_work = true;
            break;
        }
        if (pending.limited && ++limited_of_peer[pending.node_id] > MAX_BLS24_LOCKS_OF_OUTSIDER_IN_BATCH) {
            // With the next batch, when it is known whether this peer's locks verify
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

bool CInstantSendManager::PreVerifyIsLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from) const
{
    if (db.KnownInstantSendLock(hash)) {
        return false;
    }

    if (const auto sameTxIsLock = db.GetInstantSendLockByTxid(islock->txid)) {
        // can happen, nothing to do, unless this is the lock of BLS24-509 that takes the place of
        // the one of BLS12-381 on the transaction
        if (islock->nVersion != instantsend::InstantSendLock::BLS24_VERSION ||
            sameTxIsLock->nVersion == instantsend::InstantSendLock::BLS24_VERSION) {
            return false;
        }
    }
    for (const auto& in : islock->inputs) {
        const auto sameOutpointIsLock = db.GetInstantSendLockByInput(in);
        if (sameOutpointIsLock != nullptr) {
            LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: conflicting outpoint in islock. input=%s, other islock=%s, peer=%d\n", __func__,
                      islock->txid.ToString(), hash.ToString(), in.ToStringShort(), ::SerializeHash(*sameOutpointIsLock).ToString(), from);
        }
    }
    return true;
}

void CInstantSendManager::WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock,
                                         std::optional<int> minedHeight)
{
    if (islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION) {
        for (const auto& superseded : db.RemoveLocksSupersededBy(hash, *islock, GetTipHeight())) {
            LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: takes the place of the lock of BLS12-381 %s\n",
                      __func__, islock->txid.ToString(), hash.ToString(), superseded.ToString());
        }
    }
    db.WriteNewInstantSendLock(hash, islock);
    if (minedHeight.has_value()) {
        db.WriteInstantSendLockMined(hash, *minedHeight);
    }
}

void CInstantSendManager::AddPendingISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
{
    // put it in a separate pending map and try again later
    LOCK(cs_pendingLocks);
    if (pendingNoTxInstantSendLocks.size() >= MAX_PENDING_INSTANTSEND_LOCKS) {
        // Bound this queue too: a malicious quorum could otherwise mint valid islocks
        // for transactions that never arrive, growing it without limit.
        // Honest islocks are re-relayed, so dropping under flood is not fatal.
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- no-tx pending islock queue full (%d), dropping islock=%s peer=%d\n",
                 __func__, pendingNoTxInstantSendLocks.size(), hash.ToString(), from);
        return;
    }
    pendingNoTxInstantSendLocks.try_emplace(hash, instantsend::PendingISLockFromPeer{from, islock});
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
    for (auto it = pendingNoTxInstantSendLocks.begin(); it != pendingNoTxInstantSendLocks.end(); ++it) {
        if (it->second.islock->txid != tx->GetHash()) continue;

        // we received an islock earlier, let's put it back into pending and verify/lock
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s\n", __func__,
                 tx->GetHash().ToString(), it->first.ToString());
        auto islock = it->second.islock;
        // A copy that a peer sent meanwhile may already be queued.
        pendingInstantSendLocks.try_emplace(it->first, it->second).first->second.verified = true;
        pendingNoTxInstantSendLocks.erase(it);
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
    const uint256& islockHash, const instantsend::InstantSendLock& islock)
{
    // Lets first collect all non-locked TXs which conflict with the given ISLOCK
    std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> conflicts;
    {
        LOCK(cs_nonLocked);
        for (const auto& in : islock.inputs) {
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
                                             m_held_lock_hashes.count(inv.hash) != 0) ||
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

bool CInstantSendManager::BindsNextBlock(uint8_t version) const
{
    return instantsend::InstantSendLock::Binds(version, m_view_switch_height, m_view_tip_height + 1);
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
    if (!db.KnownInstantSendLock(islock_hash)) return false;
    if (!bls24::Enabled()) return true;
    // A lock that is known and no longer kept was removed with its transaction in a ChainLocked block
    const auto islock{db.GetInstantSendLockByHash(islock_hash)};
    return islock == nullptr || IsFinalVersion(islock->nVersion);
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
    if (!db.KnownInstantSendLock(islock_hash)) return false;
    if (!bls24::Enabled()) return true;
    const auto islock{db.GetInstantSendLockByHash(islock_hash)};
    return islock == nullptr || instantsend::InstantSendLock::Binds(islock->nVersion, switch_height, block_height);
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
    m_held_lock_hashes.erase(it->second.islock_hash);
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
        pendingInstantSendLocks.try_emplace(first->second.islock_hash, first->second.pending);
        EraseHeldLock(first);
    }
}

bool CInstantSendManager::HoldLock(NodeId from, const uint256& hash, instantsend::InstantSendLockPtr islock, bool limited)
{
    LOCK(cs_pendingLocks);
    if (m_held_lock_hashes.count(hash) != 0) return true;
    // One for a transaction: the first that came. A second differs from it in its cycle or its
    // signature, and at most one of the two is valid.
    if (m_held_locks.count(islock->txid) != 0) return false;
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
    m_held_lock_hashes.insert(hash);
    const uint256 txid{islock->txid};
    m_held_locks.emplace(txid, HeldLock{{.node_id = from, .islock = std::move(islock), .limited = limited},
                                        hash,
                                        GetTime<std::chrono::seconds>().count()});
    return true;
}

bool CInstantSendManager::IsWaitingForTx(const uint256& txHash) const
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
    return false;
}

instantsend::InstantSendLockPtr CInstantSendManager::GetConflictingLock(const CTransaction& tx) const
{
    return GetConflictingLock(tx, m_view_switch_height, m_view_tip_height + 1);
}

instantsend::InstantSendLockPtr CInstantSendManager::GetConflictingLock(const CTransaction& tx, int switch_height,
                                                                        int block_height) const
{
    if (!IsInstantSendEnabled()) {
        return nullptr;
    }

    for (const auto& outpoint : instantsend::GetLockInputs(tx)) {
        auto otherIsLock = db.GetInstantSendLockByInput(outpoint);
        if (!otherIsLock) {
            continue;
        }

        if (otherIsLock->txid != tx.GetHash() &&
            instantsend::InstantSendLock::Binds(otherIsLock->nVersion, switch_height, block_height)) {
            return otherIsLock;
        }
    }
    return nullptr;
}

std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> CInstantSendManager::ConflictingISLockIfAny(
    const CTransaction& tx) const
{
    return ConflictingISLockIfAny(tx, m_view_switch_height, m_view_tip_height + 1);
}

std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> CInstantSendManager::ConflictingISLockIfAny(
    const CTransaction& tx, int switch_height, int block_height) const
{
    const auto islock = GetConflictingLock(tx, switch_height, block_height);
    if (!islock) return std::nullopt;
    return std::make_pair(::SerializeHash(*islock), islock->txid);
}

void CInstantSendManager::RemoveConflictingISLocksByTx(const CTransaction& tx)
{
    for (const auto& outpoint : instantsend::GetLockInputs(tx)) {
        const auto islock = db.GetInstantSendLockByInput(outpoint);
        if (islock && islock->txid != tx.GetHash()) {
            RemoveConflictingLock(::SerializeHash(*islock), *islock);
        }
    }
}

size_t CInstantSendManager::GetInstantSendLockCount() const
{
    return db.GetInstantSendLockCount();
}

CInstantSendManager::Counts CInstantSendManager::GetCounts() const
{
    Counts ret;
    ret.m_verified = db.GetInstantSendLockCount();
    {
        LOCK(cs_pendingLocks);
        ret.m_unverified = pendingInstantSendLocks.size();
        ret.m_awaiting_tx = pendingNoTxInstantSendLocks.size();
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
