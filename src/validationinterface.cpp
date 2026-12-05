// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <validationinterface.h>

#include <attributes.h>
#include <chain.h>
#include <consensus/validation.h>
#include <crypto/siphash.h>
#include <logging.h>
#include <pqsig/pqsig.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <scheduler.h>
#include <span.h>

#include <array>
#include <deque>
#include <future>
#include <set>
#include <unordered_map>
#include <utility>
#include <vector>

std::string RemovalReasonToString(const MemPoolRemovalReason& r) noexcept;

/**
 * MainSignalsImpl manages a list of shared_ptr<CValidationInterface> callbacks.
 *
 * A std::unordered_map is used to track what callbacks are currently
 * registered, and a std::list is used to store the callbacks that are
 * currently registered as well as any callbacks that are just unregistered
 * and about to be deleted when they are done executing.
 */
class MainSignalsImpl
{
private:
    Mutex m_mutex;
    //! List entries consist of a callback pointer and reference count. The
    //! count is equal to the number of current executions of that entry, plus 1
    //! if it's registered. It cannot be 0 because that would imply it is
    //! unregistered and also not being executed (so shouldn't exist).
    struct ListEntry { std::shared_ptr<CValidationInterface> callbacks; int count = 1; };
    std::list<ListEntry> m_list GUARDED_BY(m_mutex);
    std::unordered_map<CValidationInterface*, std::list<ListEntry>::iterator> m_map GUARDED_BY(m_mutex);

public:
    // We are not allowed to assume the scheduler only runs in one thread,
    // but must ensure all callbacks happen in-order, so we end up creating
    // our own queue here :(
    SingleThreadedSchedulerClient m_schedulerClient;
    //! For PQStatefulSignaturesVerified alone. What a peer sends that the node refuses can be
    //! made in any number at no cost, and the connection of blocks waits for m_schedulerClient
    //! to be nearly empty (LimitValidationInterfaceQueue): it must not wait for these.
    SingleThreadedSchedulerClient m_pq_signatures_client;
    Mutex m_pq_signatures_mutex;
    //! The signatures (by pqsig::SignatureId) that were queued in m_pq_signatures_client since
    //! the last block was connected or an interface was registered: the last
    //! MAX_PQ_SIGNATURES_TOLD of them
    std::set<uint256> m_pq_signatures_told GUARDED_BY(m_pq_signatures_mutex);
    std::deque<uint256> m_pq_signatures_told_order GUARDED_BY(m_pq_signatures_mutex);
    static constexpr size_t MAX_PQ_SIGNATURES_TOLD{4096};
    //! How many signatures are in m_pq_signatures_client and have not reached the listeners.
    //! No more than MAX_PQ_SIGNATURES_QUEUED wait there, whatever is sent to the node.
    size_t m_pq_signatures_queued GUARDED_BY(m_pq_signatures_mutex){0};
    static constexpr size_t MAX_PQ_SIGNATURES_QUEUED{4096};
    bool m_pq_signatures_dropped_logged GUARDED_BY(m_pq_signatures_mutex){false};
    /**
     * The keys that the listeners have asked to hear of (CMainSignals::WatchPQStatefulKeys), as
     * a filter of a fixed size with a salt of this process: three bits for a key. A signature
     * under a key that nobody watches is not queued. Asking costs the same on every node and
     * for every key: two keyed hashes of the key and three bits read, with no early way out,
     * whether the filter holds a million keys or none. A key that was added stays; a few
     * keys that nobody added pass too, which costs their signatures a place in the queue
     * and tells nobody anything.
     */
    static constexpr size_t PQ_WATCHED_KEYS_BITS{size_t{1} << 23};
    std::vector<uint64_t> m_pq_watched_keys GUARDED_BY(m_pq_signatures_mutex) = std::vector<uint64_t>(PQ_WATCHED_KEYS_BITS / 64, 0);
    const uint64_t m_pq_watched_k0{GetRand<uint64_t>()};
    const uint64_t m_pq_watched_k1{GetRand<uint64_t>()};

    std::array<size_t, 3> WatchedKeyBits(Span<const unsigned char> pubkey) const
    {
        const uint64_t first{CSipHasher{m_pq_watched_k0, m_pq_watched_k1}.Write(pubkey).Finalize()};
        const uint64_t second{CSipHasher{m_pq_watched_k1, m_pq_watched_k0}.Write(pubkey).Finalize()};
        constexpr uint64_t mask{PQ_WATCHED_KEYS_BITS - 1};
        return {static_cast<size_t>(first & mask), static_cast<size_t>((first >> 32) & mask), static_cast<size_t>(second & mask)};
    }

    void WatchPQStatefulKey(Span<const unsigned char> pubkey) EXCLUSIVE_LOCKS_REQUIRED(m_pq_signatures_mutex)
    {
        for (const size_t bit : WatchedKeyBits(pubkey)) m_pq_watched_keys[bit / 64] |= uint64_t{1} << (bit % 64);
    }

    bool IsPQStatefulKeyWatched(Span<const unsigned char> pubkey) const EXCLUSIVE_LOCKS_REQUIRED(m_pq_signatures_mutex)
    {
        uint64_t all{1};
        for (const size_t bit : WatchedKeyBits(pubkey)) all &= m_pq_watched_keys[bit / 64] >> (bit % 64);
        return all != 0;
    }

    explicit MainSignalsImpl(CScheduler& scheduler LIFETIMEBOUND) : m_schedulerClient(scheduler), m_pq_signatures_client(scheduler) {}

    void TellPQSignaturesAgain() EXCLUSIVE_LOCKS_REQUIRED(!m_pq_signatures_mutex)
    {
        LOCK(m_pq_signatures_mutex);
        m_pq_signatures_told.clear();
        m_pq_signatures_told_order.clear();
        m_pq_signatures_dropped_logged = false;
    }

    void Register(std::shared_ptr<CValidationInterface> callbacks) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        auto inserted = m_map.emplace(callbacks.get(), m_list.end());
        if (inserted.second) inserted.first->second = m_list.emplace(m_list.end());
        inserted.first->second->callbacks = std::move(callbacks);
    }

    void Unregister(CValidationInterface* callbacks) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        auto it = m_map.find(callbacks);
        if (it != m_map.end()) {
            if (!--it->second->count) m_list.erase(it->second);
            m_map.erase(it);
        }
    }

    //! Clear unregisters every previously registered callback, erasing every
    //! map entry. After this call, the list may still contain callbacks that
    //! are currently executing, but it will be cleared when they are done
    //! executing.
    void Clear() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        for (const auto& entry : m_map) {
            if (!--entry.second->count) m_list.erase(entry.second);
        }
        m_map.clear();
    }

    template<typename F> void Iterate(F&& f) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        WAIT_LOCK(m_mutex, lock);
        for (auto it = m_list.begin(); it != m_list.end();) {
            ++it->count;
            {
                REVERSE_LOCK(lock);
                f(*it->callbacks);
            }
            it = --it->count ? std::next(it) : m_list.erase(it);
        }
    }
};

static CMainSignals g_signals;

void CMainSignals::RegisterBackgroundSignalScheduler(CScheduler& scheduler)
{
    assert(!m_internals);
    m_internals = std::make_unique<MainSignalsImpl>(scheduler);
}

void CMainSignals::UnregisterBackgroundSignalScheduler()
{
    m_internals.reset(nullptr);
}

void CMainSignals::FlushBackgroundCallbacks()
{
    if (m_internals) {
        m_internals->m_schedulerClient.EmptyQueue();
        m_internals->m_pq_signatures_client.EmptyQueue();
    }
}

size_t CMainSignals::CallbacksPending()
{
    if (!m_internals) return 0;
    return m_internals->m_schedulerClient.CallbacksPending();
}

CMainSignals& GetMainSignals()
{
    return g_signals;
}

void RegisterSharedValidationInterface(std::shared_ptr<CValidationInterface> callbacks)
{
    // Each connection captures the shared_ptr to ensure that each callback is
    // executed before the subscriber is destroyed. For more details see #18338.
    g_signals.m_internals->Register(std::move(callbacks));
    // (it was told nothing yet)
    g_signals.m_internals->TellPQSignaturesAgain();
}

void RegisterValidationInterface(CValidationInterface* callbacks)
{
    // Create a shared_ptr with a no-op deleter - CValidationInterface lifecycle
    // is managed by the caller.
    RegisterSharedValidationInterface({callbacks, [](CValidationInterface*){}});
}

void UnregisterSharedValidationInterface(std::shared_ptr<CValidationInterface> callbacks)
{
    UnregisterValidationInterface(callbacks.get());
}

void UnregisterValidationInterface(CValidationInterface* callbacks)
{
    if (g_signals.m_internals) {
        g_signals.m_internals->Unregister(callbacks);
    }
}

void UnregisterAllValidationInterfaces()
{
    if (!g_signals.m_internals) {
        return;
    }
    g_signals.m_internals->Clear();
}

void CallFunctionInValidationInterfaceQueue(std::function<void()> func)
{
    g_signals.m_internals->m_schedulerClient.AddToProcessQueue(std::move(func));
}

void SyncWithValidationInterfaceQueue()
{
    AssertLockNotHeld(cs_main);
    // Block until the validation queue drains
    std::promise<void> promise;
    CallFunctionInValidationInterfaceQueue([&promise] {
        promise.set_value();
    });
    promise.get_future().wait();
}

void SyncWithPQSignaturesQueue()
{
    AssertLockNotHeld(cs_main);
    std::promise<void> promise;
    g_signals.m_internals->m_pq_signatures_client.AddToProcessQueue([&promise] {
        promise.set_value();
    });
    promise.get_future().wait();
}

// Use a macro instead of a function for conditional logging to prevent
// evaluating arguments when logging is not enabled.
//
// NOTE: The lambda captures all local variables by value.
#define ENQUEUE_AND_LOG_EVENT(event, fmt, name, ...)           \
    do {                                                       \
        auto local_name = (name);                              \
        LOG_EVENT("Enqueuing " fmt, local_name, __VA_ARGS__);  \
        m_internals->m_schedulerClient.AddToProcessQueue([=] { \
            LOG_EVENT(fmt, local_name, __VA_ARGS__);           \
            event();                                           \
        });                                                    \
    } while (0)

#define LOG_EVENT(fmt, ...) \
    LogPrint(BCLog::VALIDATION, fmt "\n", __VA_ARGS__)

void CMainSignals::UpdatedBlockTip(const CBlockIndex *pindexNew, const CBlockIndex *pindexFork, bool fInitialDownload) {
    // Dependencies exist that require UpdatedBlockTip events to be delivered in the order in which
    // the chain actually updates. One way to ensure this is for the caller to invoke this signal
    // in the same critical section where the chain is updated

    auto event = [pindexNew, pindexFork, fInitialDownload, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.UpdatedBlockTip(pindexNew, pindexFork, fInitialDownload); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: new block hash=%s fork block hash=%s (in IBD=%s)", __func__,
                          pindexNew->GetBlockHash().ToString(),
                          pindexFork ? pindexFork->GetBlockHash().ToString() : "null",
                          fInitialDownload);
}

void CMainSignals::InitializeCurrentBlockTip(const CBlockIndex* tip, bool ibd) {
    m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.InitializeCurrentBlockTip(tip, ibd); });
}

void CMainSignals::SynchronousUpdatedBlockTip(const CBlockIndex *pindexNew, const CBlockIndex *pindexFork, bool fInitialDownload) {
    m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.SynchronousUpdatedBlockTip(pindexNew, pindexFork, fInitialDownload); });
}

void CMainSignals::TransactionAddedToMempool(const CTransactionRef& tx, int64_t nAcceptTime, uint64_t mempool_sequence) {
    auto event = [tx, nAcceptTime, mempool_sequence, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.TransactionAddedToMempool(tx, nAcceptTime, mempool_sequence); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: txid=%s", __func__,
                          tx->GetHash().ToString());
}

void CMainSignals::TransactionRemovedFromMempool(const CTransactionRef& tx, MemPoolRemovalReason reason, uint64_t mempool_sequence) {
    auto event = [tx, reason, mempool_sequence, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.TransactionRemovedFromMempool(tx, reason, mempool_sequence); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: txid=%s reason=%s", __func__,
                          tx->GetHash().ToString(),
                          RemovalReasonToString(reason));
}

void CMainSignals::WatchPQStatefulKeys(const std::vector<std::vector<unsigned char>>& pubkeys) {
    if (!m_internals) return;
    LOCK(m_internals->m_pq_signatures_mutex);
    for (const auto& pubkey : pubkeys) m_internals->WatchPQStatefulKey(pubkey);
    // What was sent while a key was not watched yet is told when it is sent again
    m_internals->m_pq_signatures_told.clear();
    m_internals->m_pq_signatures_told_order.clear();
}

void CMainSignals::PQStatefulSignaturesVerified(std::vector<pqsig::VerifiedStatefulSignature>&& verified) {
    // What waits in this queue must not depend on what a peer sends: anyone can have valid
    // signatures of his own keys in any number, and while a listener is busy (a wallet that
    // holds its lock) nothing leaves the queue. So only a signature under a key that a
    // listener watches is queued. Such a signature was made by a holder of that key, which a
    // peer is not; he can send again what the holder made, and one signature is told once to
    // those who are registered, until the next block: what is queued, and what a listener
    // does, follows the signatures that were made under watched keys and not how often one is
    // sent. A listener that could not use it when it came (a wallet that was still being
    // loaded) is told when it is sent again after a block. The queue has a bound of its own on
    // top, which only the holders of watched keys can reach.
    auto fresh{std::make_shared<std::vector<pqsig::VerifiedStatefulSignature>>()};
    size_t unwatched{0}, dropped{0};
    {
        LOCK(m_internals->m_pq_signatures_mutex);
        for (auto& signature : verified) {
            if (!m_internals->IsPQStatefulKeyWatched(signature.pubkey)) {
                ++unwatched;
                continue;
            }
            if (m_internals->m_pq_signatures_told.count(signature.id) > 0) continue;
            if (m_internals->m_pq_signatures_queued + fresh->size() >= MainSignalsImpl::MAX_PQ_SIGNATURES_QUEUED) {
                // Not marked as told: it is taken when it is sent again and there is room
                ++dropped;
                continue;
            }
            m_internals->m_pq_signatures_told.insert(signature.id);
            m_internals->m_pq_signatures_told_order.push_back(signature.id);
            if (m_internals->m_pq_signatures_told_order.size() > MainSignalsImpl::MAX_PQ_SIGNATURES_TOLD) {
                m_internals->m_pq_signatures_told.erase(m_internals->m_pq_signatures_told_order.front());
                m_internals->m_pq_signatures_told_order.pop_front();
            }
            fresh->push_back(std::move(signature));
        }
        m_internals->m_pq_signatures_queued += fresh->size();
        if (dropped > 0 && !std::exchange(m_internals->m_pq_signatures_dropped_logged, true)) {
            LogPrintf("%s: %u signatures under watched keys wait to be told; no more are queued until some have been\n", __func__, m_internals->m_pq_signatures_queued);
        }
    }
    LogPrint(BCLog::VALIDATION, "%s: %u of %u signatures are told, %u are under keys nobody watches, the others were told since the last block\n", __func__,
             fresh->size(), verified.size(), unwatched);
    if (fresh->empty()) return;
    m_internals->m_pq_signatures_client.AddToProcessQueue([fresh, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.PQStatefulSignaturesVerified(*fresh); });
        LOCK(m_internals->m_pq_signatures_mutex);
        m_internals->m_pq_signatures_queued -= fresh->size();
    });
}

void CMainSignals::BlockConnected(const std::shared_ptr<const CBlock> &pblock, const CBlockIndex *pindex) {
    m_internals->TellPQSignaturesAgain();
    auto event = [pblock, pindex, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.BlockConnected(pblock, pindex); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: block hash=%s block height=%d", __func__,
                          pblock->GetHash().ToString(),
                          pindex->nHeight);
}

void CMainSignals::BlockDisconnected(const std::shared_ptr<const CBlock> &pblock, const CBlockIndex* pindex) {
    auto event = [pblock, pindex, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.BlockDisconnected(pblock, pindex); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: block hash=%s block height=%d", __func__,
                          pblock->GetHash().ToString(),
                          pindex->nHeight);
}

void CMainSignals::ChainStateFlushed(const CBlockLocator &locator) {
    auto event = [locator, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.ChainStateFlushed(locator); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: block hash=%s", __func__,
                          locator.IsNull() ? "null" : locator.vHave.front().ToString());
}

void CMainSignals::BlockChecked(const CBlock& block, const BlockValidationState& state) {
    LOG_EVENT("%s: block hash=%s state=%s", __func__,
              block.GetHash().ToString(), state.ToString());
    m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.BlockChecked(block, state); });
}

void CMainSignals::NewPoWValidBlock(const CBlockIndex *pindex, const std::shared_ptr<const CBlock> &block) {
    LOG_EVENT("%s: block hash=%s", __func__, block->GetHash().ToString());
    m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.NewPoWValidBlock(pindex, block); });
}

void CMainSignals::AcceptedBlockHeader(const CBlockIndex *pindexNew) {
    LOG_EVENT("%s: accepted block header hash=%s", __func__, pindexNew->GetBlockHash().ToString());
    m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.AcceptedBlockHeader(pindexNew); });
}

void CMainSignals::NotifyHeaderTip(const CBlockIndex *pindexNew, bool fInitialDownload) {
    LOG_EVENT("%s: accepted block header hash=%s initial=%d", __func__, pindexNew->GetBlockHash().ToString(), fInitialDownload);
    m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.NotifyHeaderTip(pindexNew, fInitialDownload); });
}

void CMainSignals::NotifyTransactionLock(const CTransactionRef &tx, const std::shared_ptr<const instantsend::InstantSendLock>& islock) {
    auto event = [tx, islock, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.NotifyTransactionLock(tx, islock); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: transaction lock txid=%s", __func__,
                          tx->GetHash().ToString());
}

void CMainSignals::NotifyChainLock(const CBlockIndex* pindex, const std::shared_ptr<const chainlock::ChainLockSig>& clsig, const std::string& id) {
    auto event = [pindex, clsig, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.NotifyChainLock(pindex, clsig); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: notify chainlock at block=%s cl=%s", __func__,
            pindex->GetBlockHash().ToString(),
            id);
}

void CMainSignals::NotifyGovernanceVote(const std::shared_ptr<CDeterministicMNList>& tip_mn_list, const std::shared_ptr<const CGovernanceVote>& vote, const std::string& id) {
    auto event = [vote, tip_mn_list, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.NotifyGovernanceVote(tip_mn_list, vote); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: notify governance vote: %s", __func__, id);
}

void CMainSignals::NotifyGovernanceObject(const std::shared_ptr<const Governance::Object>& object, const std::string& id) {
    auto event = [object, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.NotifyGovernanceObject(object); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: notify governance object: %s", __func__, id);
}

void CMainSignals::NotifyInstantSendDoubleSpendAttempt(const CTransactionRef& currentTx, const CTransactionRef& previousTx, const uint256& previous_txid) {
    auto event = [currentTx, previousTx, previous_txid, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.NotifyInstantSendDoubleSpendAttempt(currentTx, previousTx, previous_txid); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: notify instant doublespendattempt currenttxid=%s previoustxid=%s", __func__,
            currentTx->GetHash().ToString(),
            previous_txid.ToString());
}

void CMainSignals::NotifyRecoveredSig(const std::shared_ptr<const llmq::CRecoveredSig>& sig, const std::string& id, bool proactive_relay) {
    auto event = [sig, proactive_relay, this] {
        m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.NotifyRecoveredSig(sig, proactive_relay); });
    };
    ENQUEUE_AND_LOG_EVENT(event, "%s: notify recoveredsig=%s", __func__,
            id);
}

void CMainSignals::NotifyMasternodeListChanged(bool undo, const CDeterministicMNList& oldMNList, const CDeterministicMNListDiff& diff) {
    LOG_EVENT("%s: notify mn list changed undo=%d", __func__, undo);
    m_internals->Iterate([&](CValidationInterface& callbacks) { callbacks.NotifyMasternodeListChanged(undo, oldMNList, diff); });
}
