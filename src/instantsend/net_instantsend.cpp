// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/net_instantsend.h>

#include <bls/bls_batchverifier.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <cxxtimer.hpp>
#include <evo/deterministicmns.h>
#include <evo/cbtx.h>
#include <evo/evochainstate.h>
#include <evo/snapshot_types.h>
#include <evo/specialtxman.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <instantsend/signing.h>
#include <pqsig/retirement.h>
#include <llmq/commitment.h>
#include <llmq/quorumsman.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <llmq/utils.h>
#include <masternode/sync.h>
#include <node/blockstorage.h>
#include <node/interface_ui.h>
#include <undo.h>
#include <util/thread.h>
#include <validation.h>

#include <algorithm>
#include <chrono>
#include <set>

// Forward declaration to break dependency over node/transaction.h
namespace node {
class BlockManager;
CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool,
                               const uint256& hash, uint256& hashBlock, const BlockManager& blockman);
} // namespace node

using node::GetTransaction;
namespace {
constexpr int BATCH_VERIFIER_SOURCE_THRESHOLD{8};
constexpr int INVALID_ISLOCK_MISBEHAVIOR_SCORE{100};
constexpr int UNKNOWN_CYCLE_HASH_MISBEHAVIOR_SCORE{1};
constexpr int OLD_ACTIVE_SET_FAILURE_MISBEHAVIOR_SCORE{20};
constexpr auto WORK_THREAD_SLEEP_INTERVAL{std::chrono::milliseconds{100}};
//! With ECDSA retired, how many blocks a lock waits for its transaction in the queue of such
//! locks, from which peers are served, before it is set aside and waits on there
//! (CInstantSendManager::SetAsideLocksThatWaitedSince). A transaction follows its lock within
//! seconds; this is an hour on mainnet.
constexpr int MAX_BLOCKS_A_LOCK_WAITS_AT_ECDSA_RETIREMENT{24};
} // namespace

static std::optional<int> GetBlockHeight(llmq::CInstantSendManager& is_manager, const Chainstate& chainstate,
                                         const uint256& hash)
{
    if (hash.IsNull()) {
        return std::nullopt;
    }
    auto ret = is_manager.GetCachedHeight(hash);
    if (ret) return ret;

    const CBlockIndex* pindex = WITH_LOCK(::cs_main, return chainstate.m_blockman.LookupBlockIndex(hash));
    if (pindex == nullptr) {
        return std::nullopt;
    }
    is_manager.CacheBlockHeight(pindex);
    return pindex->nHeight;
}

struct NetInstantSend::BatchVerificationData {
    CBLSBatchVerifier<NodeId, uint256> batchVerifier{false, true, BATCH_VERIFIER_SOURCE_THRESHOLD};
    Uint256HashMap<llmq::CRecoveredSig> recSigs;
    //! Locks whose own signature was checked, by the batch verifier or against a stored recovered signature.
    //! Any other lock of the batch is dropped.
    Uint256HashSet checked;
    //! Locks of BLS24-509 whose signature is no point of the group
    Uint256HashSet undecodable;
    size_t verifyCount{0};
    size_t alreadyVerified{0};
};

bool NetInstantSend::ValidateIncomingISLock(const instantsend::InstantSendLock& islock, NodeId node_id)
{
    if (!islock.TriviallyValid()) {
        m_peer_manager->PeerMisbehaving(node_id, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
        return false;
    }

    return true;
}

std::optional<int> NetInstantSend::ResolveCycleHeight(const uint256& cycle_hash)
{
    auto cycle_height = GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), cycle_hash);
    if (cycle_height) {
        return cycle_height;
    }

    const auto block_index = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(cycle_hash));
    if (block_index == nullptr) {
        return std::nullopt;
    }

    m_is_manager.CacheBlockHeight(block_index);
    return block_index->nHeight;
}

bool NetInstantSend::ValidateDeterministicCycleHeight(
    int cycle_height,
    const Consensus::LLMQParams& llmq_params,
    NodeId node_id)
{
    // Deterministic islocks MUST use rotation based llmq
    if (cycle_height % llmq_params.dkgInterval == 0) {
        return true;
    }

    m_peer_manager->PeerMisbehaving(node_id, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
    return false;
}

const CBlockIndex* NetInstantSend::ChainLockedFloor() const
{
    // At start-up the best ChainLock is not known yet, but the tip's coinbase certifies one.
    const CBlockIndex* seed_tip{nullptr};
    std::optional<std::pair<CBLSSignature, uint32_t>> seed_cl;
    if (WITH_LOCK(m_cl_floor_mutex, return !m_cl_floor_seeded)) {
        seed_tip = WITH_LOCK(::cs_main, return m_chainman.ActiveTip());
        if (seed_tip != nullptr) seed_cl = GetNonNullCoinbaseChainlock(m_chainman.m_blockman, seed_tip);
    }
    const auto clsig = m_chainlocks.GetBestChainLock();

    LOCK2(::cs_main, m_cl_floor_mutex);
    const CChain& chain = m_chainman.ActiveChain();
    // Only a reorganisation below a ChainLock (invalidateblock) takes the floor off the active chain.
    if (m_cl_floor != nullptr && !chain.Contains(m_cl_floor)) m_cl_floor = chain.FindFork(m_cl_floor);
    const auto raise = [&](const CBlockIndex* locked) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_cl_floor_mutex) {
        // Whatever a ChainLocked block shares with the active chain is final, even before that block is connected.
        const CBlockIndex* candidate{chain.FindFork(locked)};
        if (candidate != nullptr && (m_cl_floor == nullptr || candidate->nHeight > m_cl_floor->nHeight)) {
            m_cl_floor = candidate;
        }
    };
    if (!m_cl_floor_seeded && seed_tip != nullptr) {
        m_cl_floor_seeded = true;
        if (seed_cl) raise(seed_tip->GetAncestor(seed_tip->nHeight - static_cast<int>(seed_cl->second) - 1));
    }
    if (!clsig.IsNull()) raise(m_chainman.m_blockman.LookupBlockIndex(clsig.getBlockHash()));
    return m_cl_floor;
}

//! Whether keepOldConnections quorums newer than this one were mined at or below the ChainLocked block: no honest
//! member signs with it any more, and no block the node can still connect is at or below that block.
bool NetInstantSend::IsQuorumRetired(const Consensus::LLMQParams& llmq_params, const llmq::CQuorum& quorum,
                                     const CBlockIndex* chainlocked) const
{
    if (chainlocked == nullptr) return false;
    std::vector<llmq::CQuorumCPtr> newest;
    try {
        newest = m_qman.ScanQuorums(llmq_params.type, chainlocked, llmq_params.keepOldConnections);
    } catch (const evo::LocalStateError&) {
        // This is an extra filter: when the node cannot tell, it takes the lock as before.
        return false;
    }
    const int base_height{quorum.m_quorum_base_block_index->nHeight};
    return newest.size() == static_cast<size_t>(llmq_params.keepOldConnections) &&
           std::ranges::all_of(newest, [base_height](const auto& q) { return q->m_quorum_base_block_index->nHeight > base_height; });
}

std::unique_ptr<NetInstantSend::BatchVerificationData> NetInstantSend::BuildVerificationBatch(
    const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    auto data = std::make_unique<BatchVerificationData>();

    const CChain& active_chain = *WITH_LOCK(::cs_main, return &m_chainman.ActiveChain());
    // The banning pass only scores peers, so it must judge their locks as develop does.
    const CBlockIndex* chainlocked{ban ? nullptr : ChainLockedFloor()};

    for (const auto& pending : pend) {
        const auto& hash = pending.islock_hash;
        auto nodeId = pending.node_id;
        const auto& islock = pending.islock;

        CBLSSignature sig = islock->sig.Get();
        if (!sig.IsValid()) {
            data->batchVerifier.badSources.emplace(nodeId);
            if (llmq_params.bls24 && !ban && nodeId != -1) {
                // No quorum made a signature that is no point of the curve, and no honest peer relays one: it is
                // scored as a lock that is malformed in any other way. Here, where the lock's turn has come, and not
                // where it was received: decoding a point of this curve is not work for the thread that serves
                // peers. It says of its source what a signature that is refused says (ApplyVerificationResults):
                // the source's other locks are not decoded for it.
                m_peer_manager->PeerMisbehaving(nodeId, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
                data->undecodable.emplace(hash);
            }
            continue;
        }

        auto id = islock->GetRequestId();

        auto cycleHeightOpt = GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), islock->cycleHash);
        if (!cycleHeightOpt) {
            data->batchVerifier.badSources.emplace(nodeId);
            continue;
        }

        const auto dkgInterval = llmq_params.dkgInterval;
        const CBlockIndex* pindex_start{nullptr};
        {
            // The cutoff and the start block must come from one view of the chain: with a tip height that trails
            // the chain, a lock of the previous cycle would be checked against the quorums that replaced its own.
            LOCK(::cs_main);
            const int next_cycle_height = *cycleHeightOpt + dkgInterval;
            const int sign_height = next_cycle_height < active_chain.Height() ? next_cycle_height - 1 : -1;
            pindex_start = llmq::SelectQuorumForSigningStartBlock(active_chain, sign_height, signOffset);
            // A type the switch to BLS24-509 retired has quorums up to the block below the switch
            // and none from there: a lock it signed just before is checked against those
            if (const int switch_height{m_chainman.Bls24SwitchHeight(active_chain.Tip())};
                switch_height >= 2 && !llmq_params.bls24 && pindex_start != nullptr &&
                pindex_start->nHeight > switch_height - 2 && Params().GetConsensus().IsRetiredByBls24(llmq_params.type)) {
                pindex_start = active_chain[switch_height - 2];
            }
        }
        // For RegTest non-rotating quorum cycleHash has directly quorum hash
        llmq::CQuorumCPtr quorum;
        try {
            quorum = llmq_params.useRotation ? llmq::SelectQuorumForSigning(llmq_params, m_qman, id, pindex_start)
                                             : m_qman.GetQuorum(llmq_params.type, islock->cycleHash);
        } catch (const evo::LocalStateError& e) {
            // A snapshot chainstate lacks the quorums of a cycle far below its base: that says nothing about
            // the lock or the peer, so the lock is dropped without a score.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: cannot select a quorum: %s\n",
                     __func__, islock->txid.ToString(), hash.ToString(), e.what());
            continue;
        }

        if (!quorum) {
            // Different cycle hashes can select different quorums within the same batch.
            data->batchVerifier.badMessages.emplace(hash);
            continue;
        }
        // The banning pass selects from the previous active set, which never belongs to the lock's cycle.
        if (llmq_params.useRotation && !ban &&
            instantsend::GetCycleHash(*quorum->m_quorum_base_block_index, dkgInterval) != islock->cycleHash) {
            // Left unchecked, so it is dropped without a score or a retry: peers that predate this check accept
            // and relay such locks.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: noncanonical cycleHash, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            continue;
        }
        // A lock that was taken while it waited for its transaction keeps binding.
        if (!pending.verified && IsQuorumRetired(llmq_params, *quorum, chainlocked)) {
            // Not scored: peers that predate this check accept and relay such locks.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: quorum retired, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            continue;
        }
        llmq::CRecoveredSig recovered_sig;
        if (m_sigman.GetRecoveredSig(llmq_params.type, id, islock->txid, recovered_sig) &&
            recovered_sig.getQuorumHash() == quorum->qc->quorumHash && recovered_sig.sig.Get() == sig) {
            data->alreadyVerified++;
            data->checked.emplace(hash);
            continue;
        }

        uint256 signHash = llmq::SignHash{llmq_params.type, quorum->qc->quorumHash, id, islock->txid}.Get();
        data->batchVerifier.PushMessage(nodeId, hash, signHash, sig, quorum->qc->quorumPublicKey);
        data->verifyCount++;
        data->checked.emplace(hash);

        // We can reconstruct the CRecoveredSig objects from the islock and pass it to the signing manager, which
        // avoids unnecessary double-verification of the signature. We however only do this when verification here
        // turns out to be good (which is checked further down)
        const bool scoring_only{ban && llmq_params.useRotation};
        if (!scoring_only && !m_sigman.HasRecoveredSigForId(llmq_params.type, id)) {
            data->recSigs.try_emplace(hash, llmq::CRecoveredSig(llmq_params.type, quorum->qc->quorumHash, id, islock->txid,
                                                                islock->sig));
        }
    }

    return data;
}

Uint256HashSet NetInstantSend::ApplyVerificationResults(
    const Consensus::LLMQParams& llmq_params,
    bool ban,
    BatchVerificationData& data,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    Uint256HashSet badISLocks;
    std::set<NodeId> penalized;
    //! Refused on its own signature against the quorum of its own cycle
    std::vector<const instantsend::PendingISLockEntry*> refused;

    for (const auto& pending : pend) {
        const auto& hash = pending.islock_hash;
        auto nodeId = pending.node_id;
        const auto& islock = pending.islock;

        const bool source_bad = data.batchVerifier.badSources.count(nodeId);
        const bool message_bad = data.batchVerifier.badMessages.count(hash);

        // A lock whose own signature was checked keeps its result when another lock from the same peer fails
        if (message_bad || !data.checked.count(hash)) {
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: verification failed, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            if (data.undecodable.count(hash) != 0) {
                refused.push_back(&pending);
                continue;
            }
            if (!ban && llmq_params.bls24 && llmq_params.useRotation && message_bad && data.checked.count(hash) &&
                nodeId != -1) {
                // The quorum of the lock's own cycle was found and the signature is not that quorum's. The
                // quorums of the cycle before, which the second pass asks, are of another cycle: nothing is
                // left to learn there, and a verification on this curve is fifteen of the other.
                refused.push_back(&pending);
                if (penalized.emplace(nodeId).second) {
                    m_peer_manager->PeerMisbehaving(nodeId, OLD_ACTIVE_SET_FAILURE_MISBEHAVIOR_SCORE);
                }
                continue;
            }
            if (ban && source_bad && penalized.emplace(nodeId).second) {
                // Let's not be too harsh, as the peer might simply be unlucky and might have sent us
                // an old lock which does not validate anymore due to changed quorums
                m_peer_manager->PeerMisbehaving(nodeId, OLD_ACTIVE_SET_FAILURE_MISBEHAVIOR_SCORE);
            }
            if (message_bad) {
                badISLocks.emplace(hash);
            }
            continue;
        }
        if (ban && llmq_params.useRotation) {
            // A signature of the previous active set does not make the lock valid; it only spares the peer.
            continue;
        }

        ProcessInstantSendLock(nodeId, hash, islock);

        // Pass a reconstructed recovered sig to the signing manager to avoid double-verification of the sig.
        auto it = data.recSigs.find(hash);
        if (it != data.recSigs.end()) {
            auto recSig = std::make_shared<llmq::CRecoveredSig>(std::move(it->second));
            if (!m_sigman.HasRecoveredSigForId(llmq_params.type, recSig->getId())) {
                LogPrint(BCLog::INSTANTSEND,
                         "NetInstantSend::%s -- txid=%s, islock=%s: "
                         "passing reconstructed recSig to signing mgr, peer=%d\n",
                         __func__, islock->txid.ToString(), hash.ToString(), nodeId);
                m_sigman.PushReconstructedRecoveredSig(recSig);
            }
        }
    }

    for (const auto* pending : refused) {
        // No honest peer relays a lock that the quorum of its cycle did not sign: that says something about
        // the source, where a lock that this node has no quorum for says something about this node. What the
        // source has waiting is not verified for it. The source may have relayed locks it did not make: of those
        // on transactions that this node has, it asks its peers.
        ListAgain(m_is_manager.DiscreditSource(*pending));
    }

    return badISLocks;
}

namespace {
Uint256HashSet GetIdsFromLockable(const std::vector<COutPoint>& outpoints)
{
    Uint256HashSet ret{};
    ret.reserve(outpoints.size());
    for (const auto& outpoint : outpoints) {
        ret.emplace(instantsend::GenInputLockRequestId(outpoint));
    }
    return ret;
}
} // anonymous namespace

void NetInstantSend::ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv)
{
    if (msg_type != NetMsgType::ISDLOCK) {
        return;
    }

    if (!m_is_manager.IsInstantSendEnabled()) return;

    auto islock = std::make_shared<instantsend::InstantSendLock>();
    vRecv >> *islock;

    const NodeId from = pfrom.GetId();

    // Reject oversized locks before any O(n) work (hashing, dedup). A consensus-valid
    // transaction -- and therefore a valid islock -- can never exceed MAX_INPUTS inputs,
    // so this cannot drop a legitimate lock.
    if (islock->inputs.size() > instantsend::InstantSendLock::MAX_INPUTS) {
        m_peer_manager->PeerMisbehaving(from, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
        return;
    }

    uint256 hash = ::SerializeHash(*islock);

    WITH_LOCK(::cs_main, m_peer_manager->PeerEraseObjectRequest(from, CInv{MSG_ISDLOCK, hash}));
    FetchAnswered(from, islock->txid);

    // On a network with BLS24-509 the version of a lock names the curve of the quorum that signed
    // it. A version this network has no quorums for is dropped here, without a score, as a version
    // that is not known is: peers that predate this check accept and relay such locks.
    const auto& consensus{Params().GetConsensus()};
    const CBlockIndex* tip{bls24::Enabled() ? WITH_LOCK(::cs_main, return m_chainman.ActiveTip()) : nullptr};
    // Until the deployment is active a lock of version 2 is the unknown version it is without the deployment
    const bool bls24_lock{islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION && tip != nullptr &&
                          llmq::GetBls24State(m_chainman, tip).enabled};
    if (islock->nVersion != instantsend::InstantSendLock::CURRENT_VERSION && !bls24_lock) {
        if (bls24::Enabled() && islock->GetBLSScheme() == BLSScheme::Bls24 &&
            vRecv.size() < BLS_CURVE_SIG_SIZE - BLS24_SIG_SIZE) {
            // Read with the signature of BLS24-509 where a node without the curve reads one of
            // BLS12-381 and finds the message too short: it ends here as it ends there
            throw std::ios_base::failure("DataStream::read(): end of data");
        }
        return;
    }
    // Members and masternodes relay over connections that proved the key of a valid masternode; of any other
    // peer few locks of BLS24-509 are verified together (CInstantSendManager::MAX_BLS24_LOCKS_OF_OUTSIDER_IN_BATCH).
    // A masternode that is banned is such a peer: its key costs nothing to keep.
    uint256 masternode;
    if (bls24_lock && !pfrom.GetVerifiedProRegTxHash().IsNull() &&
        m_chainman.ActiveEvo().dmnman->GetListAtChainTip().GetValidMN(pfrom.GetVerifiedProRegTxHash()) != nullptr) {
        masternode = pfrom.GetVerifiedProRegTxHash();
    }
    const bool limited{bls24_lock && masternode.IsNull()};
    if (!bls24_lock && bls24::Enabled() && !m_is_manager.TakesBls12Locks()) {
        return;
    }
    const Consensus::LLMQType llmqType{bls24::Enabled() ? consensus.InstantSendType(bls24_lock)
                                                        : consensus.llmqTypeDIP0024InstantSend};
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    assert(llmq_params_opt);
    if (bls24::Enabled() && bls24_lock != llmq_params_opt->bls24) {
        return;
    }

    if (!ValidateIncomingISLock(*islock, from)) {
        return;
    }
    auto cycle_height = ResolveCycleHeight(islock->cycleHash);
    if (!cycle_height) {
        // Maybe we don't have the block yet or maybe some peer spams invalid values for cycleHash
        m_peer_manager->PeerMisbehaving(from, UNKNOWN_CYCLE_HASH_MISBEHAVIOR_SCORE);
        return;
    }

    if (!ValidateDeterministicCycleHeight(*cycle_height, *llmq_params_opt, from)) {
        return;
    }

    if (bls24_lock && m_is_manager.IsDiscredited(from, masternode)) {
        // A lock of this source was just refused on its own signature. Nothing of it is verified for a while,
        // and nothing is remembered of what it names. A lock that it relays is announced by the peers that
        // have it, and they are asked for it.
        return;
    }

    if (bls24_lock && llmq::GetInstantSendSwitchHeight(m_chainman, tip) == 0) {
        // The quorums on BLS24-509 sign from the block that decides the switch, and this node may be
        // a block behind them. What a lock binds is a rule of block heights, never of the tip at
        // which it arrived, so the lock is not dropped: it is kept and judged again when the tip
        // changes. A lock of BLS12-381 is taken at any tip, for the blocks it binds.
        //
        // Only for a transaction that this node has, with the inputs that the lock names: nothing is kept
        // under a transaction that only a peer has named. The lock of a transaction that comes later is one
        // that the node asks for when its chain decides, as it does for every lock that found no room here.
        if (!m_is_manager.AlreadyHave(CInv{MSG_ISDLOCK, hash})) {
            const CTransactionRef tx{m_mempool.get(islock->txid)};
            if (tx != nullptr && islock->inputs == instantsend::GetLockInputs(*tx) &&
                m_is_manager.HoldLock(from, hash, std::move(islock), limited, masternode)) {
                WITH_LOCK(::cs_main, m_peer_manager->PeerForgetObjectRequest(CInv{MSG_ISDLOCK, hash}));
            }
        }
        return;
    }

    if (!m_is_manager.AlreadyHave(CInv{MSG_ISDLOCK, hash})) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend -- ISDLOCK txid=%s, islock=%s: received islock, peer=%d\n",
                 islock->txid.ToString(), hash.ToString(), from);

        if (m_is_manager.EnqueueInstantSendLock(from, hash, std::move(islock), limited, masternode)) {
            // Enqueued locks count as AlreadyHave, no need to request them from anyone anymore.
            WITH_LOCK(::cs_main, m_peer_manager->PeerForgetObjectRequest(CInv{MSG_ISDLOCK, hash}));
        }
        // If the queue is full, or this source's share of it, the lock is not known: the peers that announce
        // it are still asked for it
    }
}

void NetInstantSend::ProcessNotFound(NodeId from, const std::vector<CInv>& invs)
{
    if (WITH_LOCK(cs_relock, return m_fetch_asks.count(from) == 0)) return;
    for (const CInv& inv : invs) {
        if (inv.type == MSG_ISDLOCK) FetchAnswered(from, inv.hash);
    }
}

bool NetInstantSend::WaitsForBls24Lock(const uint256& txid) const
{
    if (!m_mempool.exists(txid)) return false;
    const auto islock{m_is_manager.GetInstantSendLockByTxid(txid)};
    return islock == nullptr || islock->nVersion != instantsend::InstantSendLock::BLS24_VERSION;
}

void NetInstantSend::ListAgain(const std::vector<uint256>& txids)
{
    bool added{false};
    for (const uint256& txid : txids) {
        if (!WaitsForBls24Lock(txid)) continue;
        // One that is listed already keeps its count
        added |= WITH_LOCK(cs_relock, return m_list_again.insert(txid).second);
    }
    // The work thread makes the list anew at its next step
    if (added) m_listed_waiting_at = -RELIST_SECONDS;
}

void NetInstantSend::FetchAnswered(NodeId from, const uint256& txid)
{
    LOCK(cs_relock);
    const auto ask{m_fetch_asks.find(from)};
    if (ask == m_fetch_asks.end()) return;
    auto& txids{ask->second.txids};
    const auto named{std::lower_bound(txids.begin(), txids.end(), txid)};
    if (named == txids.end() || *named != txid) return;
    // Answered for this transaction and for no other of the request: the peer owes the rest until it has named
    // each, or the time for an answer is over
    txids.erase(named);
    // Whatever the answer was, it was this peer's for the transaction. If the lock came of it, the transaction
    // waits no longer; if not, another peer is asked, and this one not again before every other was.
    if (auto& answered{m_fetch_answered[txid]}; std::find(answered.begin(), answered.end(), from) == answered.end()) {
        answered.push_back(from);
    }
    if (txids.empty()) m_fetch_asks.erase(ask);
}

void NetInstantSend::Start()
{
    // can't start new thread if we have one running already
    if (workThread.joinable()) {
        assert(false);
    }

    workThread = std::thread(&util::TraceThread, "isman", [this] { WorkThreadMain(); });
}

void NetInstantSend::Stop()
{
    // make sure to call Interrupt() first
    if (!workInterrupt) {
        assert(false);
    }

    if (workThread.joinable()) {
        workThread.join();
    }
}

Uint256HashSet NetInstantSend::ProcessPendingInstantSendLocks(
    const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    auto batch = BuildVerificationBatch(llmq_params, signOffset, ban, pend);
    if (!batch) return {};

    cxxtimer::Timer verifyTimer(true);
    batch->batchVerifier.Verify();
    verifyTimer.stop();

    LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- verified locks. count=%d, alreadyVerified=%d, vt=%d, nodes=%d\n",
             __func__, batch->verifyCount, batch->alreadyVerified,
             verifyTimer.count(), batch->batchVerifier.GetUniqueSourceCount());

    return ApplyVerificationResults(llmq_params, ban, *batch, pend);
}

void NetInstantSend::ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
{
    // Around the switch to BLS24-509 locks of both versions can be pending. Each is checked against
    // the quorum type of its version.
    const auto& consensus{Params().GetConsensus()};
    if (consensus.llmqTypeDIP0024InstantSendBls24 != Consensus::LLMQType::LLMQ_NONE) {
        std::vector<instantsend::PendingISLockEntry> bls24_locks;
        std::erase_if(locks_to_process, [&](instantsend::PendingISLockEntry& pending) {
            if (pending.islock->nVersion != instantsend::InstantSendLock::BLS24_VERSION) return false;
            bls24_locks.emplace_back(std::move(pending));
            return true;
        });
        if (!bls24_locks.empty()) {
            ProcessPendingISLocks(consensus.llmqTypeDIP0024InstantSendBls24, std::move(bls24_locks));
        }
        if (locks_to_process.empty()) return;
    }
    ProcessPendingISLocks(consensus.llmqTypeDIP0024InstantSend, std::move(locks_to_process));
}

void NetInstantSend::ProcessPendingISLocks(Consensus::LLMQType llmqType,
                                           std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
{
    // TODO Investigate if leaving this is ok
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    assert(llmq_params_opt);
    const auto& llmq_params = llmq_params_opt.value();
    auto dkgInterval = llmq_params.dkgInterval;

    // First check against the current active set and don't ban
    auto bad_is_locks = ProcessPendingInstantSendLocks(llmq_params, /*signOffset=*/0, /*ban=*/false, locks_to_process);
    if (!bad_is_locks.empty()) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- doing verification on old active set\n", __func__);

        // filter out valid IS locks from "pend" - keep only bad ones
        std::vector<instantsend::PendingISLockEntry> still_pending;
        still_pending.reserve(bad_is_locks.size());
        for (auto& pending : locks_to_process) {
            if (bad_is_locks.contains(pending.islock_hash)) {
                still_pending.emplace_back(std::move(pending));
            }
        }
        // Now check against the previous active set, only to decide whether to ban: a lock that fails
        // here too has a forged signature, while one that passes is an altered copy of an older lock.
        // Without rotation there is no previous set: the same quorum is looked up again and may accept the lock
        ProcessPendingInstantSendLocks(llmq_params, dkgInterval, /*ban=*/true, still_pending);
    }
    uiInterface.NotifyInstantSendChanged();
}

void NetInstantSend::ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock)
{
    LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: processing islock, peer=%d\n", __func__,
             islock->txid.ToString(), hash.ToString(), from);

    if (m_signer) {
        m_signer->ClearLockFromQueue(islock);
    }
    bool kept{false};
    if (!m_is_manager.PreVerifyIsLock(hash, islock, from, kept)) return;

    uint256 hashBlock{};
    auto tx = GetTransaction(nullptr, &m_mempool, islock->txid, hashBlock, m_chainman.m_blockman);
    const bool found_transaction{tx != nullptr};
    if (found_transaction && islock->inputs != instantsend::GetLockInputs(*tx)) {
        // A lock must pin exactly the transaction's lock inputs. For an asset unlock that is
        // the withdrawal's synthetic outpoint; anything else would poison conflict tracking of
        // unrelated coins. (Ordinary transactions can only fail this with a lock whose txid
        // does not match its inputs, which the signing quorum never produces.) A lock for a
        // transaction we do not have yet is parked and comes back through here once the
        // transaction arrives; until then its inputs are trusted like any quorum-signed lock's.
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: lock inputs do not match the transaction, peer=%d\n",
                  __func__, islock->txid.ToString(), hash.ToString(), from);
        return;
    }
    // Every way in which a lock acts asks what a block is asked when ECDSA is retired for it
    // (CInstantSendManager::IsVoidAtEcdsaRetirement). A lock that an old quorum signed stays
    // valid as a signature for good, and anyone has a copy of it.
    const bool ecdsa_retired{pqsig::IsEcdsaRetiredAtTip()};
    const bool outputs_active{pqsig::AreOutputsActiveAtTip()};
    const bool in_mempool{found_transaction && hashBlock.IsNull()};
    const bool in_chain{found_transaction && !hashBlock.IsNull() && outputs_active && WITH_LOCK(::cs_main, {
        const CBlockIndex* const pindex{m_chainman.m_blockman.LookupBlockIndex(hashBlock)};
        return pindex != nullptr && m_chainman.ActiveChain().Contains(pindex);
    })};
    if ((ecdsa_retired || (!found_transaction && pqsig::IsInstantSendCutoffAtTip())) &&
        llmq::CInstantSendManager::ChainShowsVoidAtEcdsaRetirement(*islock, [&](const COutPoint& outpoint) { return ChainOutputAtTip(outpoint); })) {
        // What the chain alone shows to bind nothing from the retirement on, every node sees
        // alike. With ECDSA retired such a lock is not kept. And from the block that makes a
        // retirement foreseeable no lock is made for such a transaction any more, so one that
        // arrives without its transaction is an old one: it is neither parked nor passed on.
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: names an output that is not post-quantum and binds nothing %s: dropped, peer=%d\n",
                 __func__, islock->txid.ToString(), hash.ToString(), ecdsa_retired ? "with ECDSA retired" : "once ECDSA is retired", from);
        return;
    }
    // we ignore failure here as we must be able to propagate the lock even if we don't have the TX locally
    auto minedHeight = GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), hashBlock);
    // A block that is not in the chain does not make its transaction a mined one
    if (minedHeight && !in_chain && outputs_active) minedHeight.reset();
    if (found_transaction) {
        // Let's see if the TX that was locked by this islock is already mined in a ChainLocked block. If yes,
        // we can simply ignore the islock, as the ChainLock implies locking of all TXs in that chain
        if (minedHeight.has_value() && m_chainlocks.HasChainLock(*minedHeight, hashBlock)) {
            LogPrint(BCLog::INSTANTSEND,
                     "NetInstantSend::%s -- txlock=%s, islock=%s: dropping islock as it already got a "
                     "ChainLock in block %s, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), hashBlock.ToString(), from);
            return;
        }
        // The record of what the transaction rests on is written with the lock, in one write
        m_is_manager.WriteNewISLock(hash, islock, minedHeight, outputs_active ? RestsOnEcdsaAlone(*tx, in_mempool) : std::nullopt, kept);
        if (ecdsa_retired && !in_mempool && !in_chain &&
            m_is_manager.IsVoidAtEcdsaRetirement(*islock, [&](const COutPoint& outpoint) { return ChainOutputAtTip(outpoint, islock.get()); })) {
            // Its transaction is in no mempool and in no block of the chain, and by the rule
            // the lock binds nothing, or this node cannot vouch for it: not kept.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: binds nothing with ECDSA retired: dropped, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), from);
            m_is_manager.RemoveConflictingLock(hash, *islock);
            return;
        }
        if (islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION) {
            WITH_LOCK(cs_relock, m_relock.Locked(islock->txid));
        }
    } else {
        m_is_manager.AddPendingISLock(hash, islock, from);
        if (ecdsa_retired) m_is_manager.NoteSpentBeforeItCame(hash, *islock);
    }

    // A lock that does not bind the next block (one of BLS12-381 from the block below the switch)
    // is kept for the blocks it does bind and changes nothing else. One of BLS12-381 that binds
    // while the switch is decided keeps conflicts out, and its transaction is not yet final: it
    // waits for the lock of BLS24-509 (CInstantSendManager::IsLocked).
    // One of BLS12-381 that is kept beside the lock of BLS24-509 that has its transaction or an input of it binds
    // where that one does not: on a chain that has not decided.
    const bool binds_next_block{kept ? m_is_manager.KeptLocksBindNextBlock()
                                     : m_is_manager.BindsNextBlock(islock->nVersion)};
    const bool is_final{binds_next_block && m_is_manager.IsFinalVersion(islock->nVersion)};
    if (is_final) {
        // This will also add children TXs to pendingRetryTxs
        m_is_manager.RemoveNonLockedTx(islock->txid, true);
    }
    // We don't need the recovered sigs for the inputs anymore. This prevents unnecessary propagation of these sigs.
    // We only need the ISLOCK from now on to detect conflicts
    TruncateRecoveredSigsForInputs(*islock);
    // With ECDSA retired, a lock that waits for its transaction has no record of what the
    // transaction rests on. One that a quorum signed which was formed when the retirement was
    // already set needs none to be taken at its word, as every lock is before a retirement:
    // its signers made no lock for a transaction that the retirement makes invalid. Any other
    // lock acts on nothing until its transaction is here: it may be an old one that binds nothing.
    const bool at_its_word{!ecdsa_retired || found_transaction || SignedSinceRetirementWasSet(*islock)};
    if (at_its_word) ResolveBlockConflicts(hash, *islock, /*without_record=*/ecdsa_retired && !found_transaction);

    if (found_transaction && binds_next_block) {
        RemoveMempoolConflictsForLock(hash, *islock);
    }
    if (found_transaction && is_final) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- notify about lock %s for tx %s\n", __func__,
                 hash.ToString(), tx->GetHash().ToString());
        GetMainSignals().NotifyTransactionLock(tx, islock);
        // bump m_mempool counter to make sure newly locked txes are picked up by getblocktemplate
        m_mempool.AddTransactionsUpdated(1);
    }

    CInv inv(MSG_ISDLOCK, hash);
    if (found_transaction) {
        m_peer_manager->PeerRelayInvFiltered(inv, *tx);
    } else {
        m_peer_manager->PeerRelayInvFiltered(inv, islock->txid);
        m_peer_manager->PeerAskPeersForTransaction(islock->txid);
        // The transaction may be here already, refused for an input that a block had spent
        // and kept among the orphans, which is the order in which peers announce the two. No
        // peer is asked for it then, and nothing offers it to the mempool again, now that the
        // block is given up: this does.
        if (ecdsa_retired && at_its_word) m_peer_manager->PeerReconsiderOrphan(islock->txid);
    }
}

void NetInstantSend::WorkThreadMain()
{
    while (!workInterrupt) {
        bool fMoreWork = [&]() -> bool {
            if (!m_is_manager.IsInstantSendEnabled()) return false;

            auto [more_work, locks] = m_is_manager.FetchPendingLocks();
            if (!locks.empty()) {
                ProcessPendingISLocks(std::move(locks));
            }
            if (m_signer) {
                m_signer->ProcessPendingRetryLockTxs(m_is_manager.PrepareTxToRetry());
            }
            if (m_mn_sync.IsBlockchainSynced() && RelockSeconds() - m_listed_waiting_at >= RELIST_SECONDS) {
                // Not only at a block: a node that has just started, or whose mempool was filled since, does not
                // wait for the next one
                if (const CBlockIndex* tip{WITH_LOCK(::cs_main, return m_chainman.ActiveTip())})
                    ListWaitingForBls24(tip);
            }
            RelockStep();
            FetchStep();
            AskForLockedTxs();
            return more_work;
        }();

        if (!fMoreWork && !workInterrupt.sleep_for(WORK_THREAD_SLEEP_INTERVAL)) {
            return;
        }
    }
}

void NetInstantSend::NoteRestsOnEcdsaAlone(const uint256& txid)
{
    // What a transaction rests on is known from its scripts, which the node has run if the
    // transaction is in its mempool. It is recorded with the lock, which outlives the mempool.
    // Nothing is recorded before post-quantum outputs are active: until then every
    // transaction spends outputs of another kind, and the chain shows that to every node.
    if (!pqsig::AreOutputsActiveAtTip()) return;
    m_is_manager.NoteRestsOnEcdsaAlone(txid, WITH_LOCK(m_mempool.cs, return m_mempool.RestsOnEcdsaAlone(txid)));
}

std::optional<bool> NetInstantSend::RestsOnEcdsaAlone(const CTransaction& tx, bool in_mempool) const
{
    if (in_mempool) {
        if (const auto fact{WITH_LOCK(m_mempool.cs, return m_mempool.RestsOnEcdsaAlone(tx.GetHash()))}) return fact;
    }
    // What the mempool said of it while it was there, if this node had it there
    if (const auto fact{m_is_manager.NotedRestsOnEcdsaAlone(tx.GetHash())}) return fact;
    // A transaction that this node has only in a block: the same fact is in the transaction
    // itself, in what each of its inputs reveals, and the node reads it by running the scripts
    // against the outputs the transaction spends
    std::vector<CTxOut> spent_outputs;
    spent_outputs.reserve(tx.vin.size());
    for (const CTxIn& txin : tx.vin) {
        uint256 block_hash;
        const CTransactionRef spent{GetTransaction(nullptr, &m_mempool, txin.prevout.hash, block_hash, m_chainman.m_blockman)};
        if (spent == nullptr || txin.prevout.n >= spent->vout.size()) return std::nullopt;
        spent_outputs.push_back(spent->vout[txin.prevout.n]);
    }
    return ::RestsOnEcdsaAlone(m_chainman, tx, std::move(spent_outputs));
}

llmq::CInstantSendManager::LockedOutput NetInstantSend::ChainOutputAtTip(const COutPoint& outpoint, const instantsend::InstantSendLock* held_against) const
{
    {
        LOCK(::cs_main);
        CCoinsViewCache& coins{m_chainman.ActiveChainstate().CoinsTip()};
        const bool was_cached{coins.HaveCoinInCache(outpoint)};
        const Coin& coin{coins.AccessCoin(outpoint)};
        const auto kind{coin.IsSpent() ? llmq::CInstantSendManager::LockedOutput::NOT_IN_CHAIN : llmq::CInstantSendManager::KindOfLockedOutput(coin.out.scriptPubKey)};
        if (!was_cached) coins.Uncache(outpoint);
        if (kind != llmq::CInstantSendManager::LockedOutput::NOT_IN_CHAIN || held_against == nullptr) return kind;
    }
    // A block of the chain that is held against a lock spends what the lock names. The lock is
    // judged by the chain as it was before that block, as it is when the block is connected:
    // the output was there, and what kind it was is in the transaction that made it.
    if (std::find(held_against->inputs.begin(), held_against->inputs.end(), outpoint) == held_against->inputs.end()) {
        return llmq::CInstantSendManager::LockedOutput::NOT_IN_CHAIN;
    }
    const auto spender{m_is_manager.UnlockedBlockTxSpending(outpoint, held_against->txid)};
    if (!spender) return llmq::CInstantSendManager::LockedOutput::NOT_IN_CHAIN;
    // The block has it, in what it keeps to be undone with: a node needs no index of
    // transactions for this, and a node that prunes has the undo data of a block this young
    if (const auto spent{m_spent_in_block.Get(m_chainman.m_blockman, *spender->first, *spender->second, outpoint)}) {
        return llmq::CInstantSendManager::KindOfLockedOutput(spent->scriptPubKey);
    }
    uint256 block_hash;
    const CTransactionRef made{GetTransaction(nullptr, nullptr, outpoint.hash, block_hash, m_chainman.m_blockman)};
    // Without the transaction the node cannot say, and holds no block against the lock
    if (made == nullptr || block_hash.IsNull() || outpoint.n >= made->vout.size()) return llmq::CInstantSendManager::LockedOutput::OTHER;
    return llmq::CInstantSendManager::KindOfLockedOutput(made->vout[outpoint.n].scriptPubKey);
}

bool NetInstantSend::SignedSinceRetirementWasSet(const instantsend::InstantSendLock& islock) const
{
    // The lock names the first block of the cycle in which its quorum was formed, and a lock
    // that names another cycle than its quorum's is not taken (ProcessPendingInstantSendLocks).
    // That block is of this chain, at or after the block from which the retirement counts:
    // whoever signed for this quorum had that block, and with it the cutoff.
    LOCK(::cs_main);
    const CBlockIndex* const tip{m_chainman.ActiveChain().Tip()};
    const CBlockIndex* const cycle{m_chainman.m_blockman.LookupBlockIndex(islock.cycleHash)};
    if (tip == nullptr || cycle == nullptr || !m_chainman.ActiveChain().Contains(cycle)) return false;
    const auto retirement_height{GetPQRetirementState(tip, m_chainman).retirement_height};
    return retirement_height.has_value() && cycle->nHeight >= *retirement_height - Params().GetConsensus().nPQRetirementGrace;
}

std::optional<CTxOut> NetInstantSend::SpentInBlock::Get(const node::BlockManager& blockman, const CBlockIndex& index,
                                                        const CTransaction& spender, const COutPoint& outpoint)
{
    // A lock can name many outputs that one transaction of a block spent, and is asked about
    // each: the block and its undo data are read once for that transaction
    LOCK(m_mutex);
    if (m_index != &index || m_spender != spender.GetHash()) {
        m_index = &index;
        m_spender = spender.GetHash();
        m_outputs.clear();
        CBlock block;
        CBlockUndo undo;
        if (!blockman.ReadBlockFromDisk(block, index) || !blockman.UndoReadFromDisk(undo, index)) {
            // (not kept: it is read again when it is asked for again)
            m_index = nullptr;
        } else {
            for (size_t i = 1; i < block.vtx.size() && i <= undo.vtxundo.size(); ++i) {
                if (block.vtx[i]->GetHash() != spender.GetHash()) continue;
                const std::vector<Coin>& coins{undo.vtxundo[i - 1].vprevout};
                if (coins.size() != block.vtx[i]->vin.size()) break;
                for (size_t j = 0; j < coins.size(); ++j) m_outputs.emplace_back(block.vtx[i]->vin[j].prevout, coins[j].out);
                break;
            }
        }
    }
    for (const auto& [spent, output] : m_outputs) {
        if (spent == outpoint) return output;
    }
    return std::nullopt;
}

void NetInstantSend::TransactionAddedToMempool(const CTransactionRef& tx, int64_t, uint64_t mempool_sequence)
{
    if (!m_is_manager.IsInstantSendEnabled() || !instantsend::HasLockInputs(*tx)) {
        return;
    }
    // One that had its lock before it was in the mempool this time: after a restart, or when
    // the block it was in is no longer in the chain
    NoteRestsOnEcdsaAlone(tx->GetHash());
    if (!m_mn_sync.IsBlockchainSynced()) {
        return;
    }

    instantsend::InstantSendLockPtr islock = m_is_manager.AttachISLockToTx(tx);
    const bool binds_next_block{islock != nullptr && m_is_manager.BindsNextBlock(islock->nVersion)};
    if (!binds_next_block || !m_is_manager.IsFinalVersion(islock->nVersion)) {
        if (m_signer) {
            m_signer->ProcessTx(*tx, false, Params().GetConsensus());
        }
        // TX is not locked, so make sure it is tracked
        m_is_manager.AddNonLockedTx(tx, nullptr);
    }
    if (binds_next_block) {
        // The mempool has let what conflicted give way when it took the transaction
        // (MemPoolAccept::Finalize). The lock is stored, with its record, when it is processed.
        RemoveMempoolConflictsForLock(::SerializeHash(*islock), *islock);
    }
    // For a lock that is still to come, perhaps when a block has taken the transaction out of
    // the mempool
    NoteRestsOnEcdsaAlone(tx->GetHash());
}

void NetInstantSend::ClearConflicting(const Uint256HashMap<CTransactionRef>& to_delete)
{
    for (const auto& [_, tx] : to_delete) {
        m_is_manager.RemoveNonLockedTx(tx->GetHash(), false);
        if (m_signer) {
            m_signer->ClearInputsFromQueue(GetIdsFromLockable(instantsend::GetLockInputs(*tx)));
        }
    }
}

std::function<bool(const COutPoint&)> NetInstantSend::LockedCollateralFilter() const
{
    LOCK(::cs_main);
    const Chainstate& chainstate{m_chainman.ActiveChainstate()};
    return chainstate.m_special_tx.LockedCollateralFilter(chainstate.m_chain.Tip());
}

void NetInstantSend::RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock)
{
    Uint256HashMap<CTransactionRef> toDelete;
    // A lock holds nothing back on an input that is a locked masternode collateral
    const auto exempt{LockedCollateralFilter()};
    // ... and it holds back what would give a collateral it spends a withdrawal address
    const std::vector<uint256> spent_collaterals_of{WITH_LOCK(::cs_main, {
        const Chainstate& chainstate{m_chainman.ActiveChainstate()};
        return chainstate.m_special_tx.MasternodesOnCollaterals(islock.inputs, chainstate.m_chain.Tip());
    })};

    {
        LOCK(m_mempool.cs);
        m_mempool.removeWithdrawalAddressSetters(spent_collaterals_of);

        for (const auto& in : islock.inputs) {
            if (exempt && exempt(in)) continue;
            auto it = m_mempool.mapNextTx.find(in);
            if (it == m_mempool.mapNextTx.end()) {
                continue;
            }
            if (it->second->GetHash() != islock.txid) {
                toDelete.emplace(it->second->GetHash(), m_mempool.get(it->second->GetHash()));

                LogPrintf("%s -- txid=%s, mempool TX %s with input %s conflicts with islock=%s\n", __func__,
                          islock.txid.ToString(), it->second->GetHash().ToString(), in.ToStringShort(), hash.ToString());
            }
        }

        for (const auto& p : toDelete) {
            m_mempool.removeRecursive(*p.second, MemPoolRemovalReason::CONFLICT);
        }
        // Asset unlocks have no inputs, so mapNextTx cannot reveal another instance of the
        // locked withdrawal; the mempool tracks them by index instead.
        if (const auto locked_tx = m_mempool.get(islock.txid)) {
            m_mempool.removeAssetUnlockConflicts(*locked_tx);
        }
    }
    ClearConflicting(toDelete);
}

void NetInstantSend::SynchronousUpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork,
                                                bool fInitialDownload)
{
    m_is_manager.CacheTipHeight(pindexNew);
    const int switch_height{llmq::GetInstantSendSwitchHeight(m_chainman, pindexNew)};
    const auto& consensus{Params().GetConsensus()};
    // A ChainLock binds a block for good: once one binds the block below the switch, that holds while the block is
    // in the chain, and nothing is looked up, and no block read, at the tips that follow
    const CBlockIndex* const below_switch{switch_height > 0 ? pindexNew->GetAncestor(switch_height - 1) : nullptr};
    const bool chainlocked{below_switch != nullptr &&
                           (below_switch == m_chainlocked_below_switch.load() ||
                            ChainLockedBelowSwitch(m_chainman, m_chainlocks, pindexNew, switch_height))};
    m_chainlocked_below_switch = chainlocked ? below_switch : nullptr;
    m_is_manager.UpdateView(pindexNew, switch_height, chainlocked,
                            consensus.nBls24SwitchWindow * consensus.nPowTargetSpacing);
}

bool NetInstantSend::ChainLockedBelowSwitch(const ChainstateManager& chainman, const chainlock::Chainlocks& chainlocks,
                                            const CBlockIndex* tip, int switch_height)
{
    // The highest block of this node's chain that a ChainLock binds, and whether that is the block below the
    // switch or one above it. A ChainLock that peers have sent binds what its chain has in common with this
    // node's; while its block is not connected that is no more than the tip. The ChainLock that the tip's
    // coinbase carries binds a block of this chain, and a node has it after a restart, before any peer has sent
    // one. (The same floor as the one that says which quorums are retired.)
    if (switch_height == 0 || tip == nullptr || tip->nHeight < switch_height - 1) return false;
    LOCK(::cs_main);
    if (const auto clsig{chainlocks.GetBestChainLock()}; !clsig.IsNull()) {
        const CBlockIndex* const locked{chainman.m_blockman.LookupBlockIndex(clsig.getBlockHash())};
        const CBlockIndex* const shared{locked != nullptr ? chainman.ActiveChain().FindFork(locked) : nullptr};
        if (shared != nullptr && shared->nHeight >= switch_height - 1) return true;
    }
    if (const auto in_coinbase{GetNonNullCoinbaseChainlock(chainman.m_blockman, tip)}) {
        return tip->nHeight - static_cast<int>(in_coinbase->second) - 1 >= switch_height - 1;
    }
    return false;
}

void NetInstantSend::UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
{
    bool fDIP0008Active = pindexNew->pprev && pindexNew->pprev->nHeight >= Params().GetConsensus().DIP0008Height;

    if (m_chainlocks.IsEnabled() && fDIP0008Active) {
        // Nothing to do here. We should keep all islocks and let chainlocks handle them.
        return;
    }

    int nConfirmedHeight = pindexNew->nHeight - Params().GetConsensus().nInstantSendKeepLock;
    const CBlockIndex* pindex = pindexNew->GetAncestor(nConfirmedHeight);

    if (pindex) {
        HandleFullyConfirmedBlock(pindex);
    }
}

void NetInstantSend::TransactionRemovedFromMempool(const CTransactionRef& tx, MemPoolRemovalReason reason,
                                                   uint64_t mempool_sequence)
{
    m_is_manager.TransactionIsRemoved(tx);
}

void NetInstantSend::BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    if (!m_is_manager.IsInstantSendEnabled()) {
        return;
    }

    m_is_manager.CacheTipHeight(pindex);
    // What the chain has decided against a lock that waits for its transaction
    if (pqsig::IsEcdsaRetiredAtTip()) m_is_manager.NoteSpentByBlock(*pblock, pindex);

    if (m_mn_sync.IsBlockchainSynced()) {
        const bool has_chainlock = m_chainlocks.HasChainLock(pindex->nHeight, pindex->GetBlockHash());
        const int switch_height{llmq::GetInstantSendSwitchHeight(m_chainman, pindex->pprev)};
        for (const auto& tx : pblock->vtx) {
            if (!instantsend::HasLockInputs(*tx)) {
                continue;
            }
            // With ECDSA retired, a lock that names an input of a transaction in a block of the
            // chain binds nothing (CInstantSendManager::IsVoidAtEcdsaRetirement), or the block
            // would not be in the chain. It is of no further use.
            if (pqsig::IsEcdsaRetiredAtTip()) m_is_manager.RemoveConflictingISLocksByTx(*tx);

            if (!m_is_manager.IsLocked(tx->GetHash(), switch_height, pindex->nHeight) && !has_chainlock) {
                // A mined asset unlock is not locked retroactively: its lock exists to make
                // pending withdrawals spendable, and ChainLocks do not wait for it. It is still
                // tracked so a lock binding its withdrawal index to another txid is detected.
                if (m_signer && !tx->vin.empty()) {
                    m_signer->ProcessTx(*tx, true, Params().GetConsensus(), /*mined_in=*/pindex);
                }
                // TX is not locked, so make sure it is tracked
                m_is_manager.AddNonLockedTx(tx, pindex);
            } else {
                // TX is locked, so make sure we don't track it anymore
                m_is_manager.RemoveNonLockedTx(tx->GetHash(), true);
            }
        }
        // The new tip may have moved a pending withdrawal into its height window or freed
        // enough of the credit pool limit for every pending withdrawal to fit
        m_is_manager.RetryUnminedAssetUnlocks();
        ListWaitingForBls24(pindex);
    }
    m_is_manager.WriteBlockISLocks(pblock, pindex);
    // What binds nothing is not kept, with a record or without: a lock that is reported is one
    // that binds. Which locks are unmined this node knows for the blocks it was told of, so
    // they are judged when this block is the tip, and stay if the chain moves meanwhile.
    const auto is_tip{[&] { return WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip() == pindex); }};
    if (pqsig::IsEcdsaRetiredAtTip() && is_tip()) {
        m_is_manager.RemoveLocksVoidAtEcdsaRetirement([&](const uint256& txid) { return m_mempool.exists(txid); },
                                                      [&](const COutPoint& outpoint) { return ChainOutputAtTip(outpoint); }, is_tip);
        // A lock that waits for its transaction has no answer to that question. After these
        // blocks it leaves the queue that peers are served from, and waits on.
        m_is_manager.SetAsideLocksThatWaitedSince(pindex->nHeight - MAX_BLOCKS_A_LOCK_WAITS_AT_ECDSA_RETIREMENT, pindex->nHeight);
    }
}

void NetInstantSend::ListWaitingForBls24(const CBlockIndex* pindex)
{
    // One rule for what is listed: a transaction of this node's mempool that has inputs to lock and no lock of
    // BLS24-509, from the block that decides the switch until one window after the switch.
    //
    // Every node asks its peers for the locks of what it lists (FetchStep): a lock that it could not hold, that it
    // held and lost at a restart, that came before its transaction or never reached it, is one that its peers
    // have. At any height it also lists the transactions whose unverified lock it dropped with its source
    // (ListAgain).
    //
    // Until the switch the quorum members sign for what they list (RelockStep): for a transaction that waits
    // with a lock of BLS12-381 alone, so that the lock that still binds at the switch exists long before it, and
    // behind those for one that has no lock, whose signing began on the other curve and ended with it.
    //
    // The order in which the members sign comes from a block that all of them have, some blocks below the tip,
    // and not from the tip, which they have at different times (instantsend::RelockWalk).
    m_listed_waiting_at = RelockSeconds();
    std::vector<uint256> relock_locked, relock_unlocked, relock_contested;
    std::vector<uint256> fetch;
    const int basis_height{instantsend::RelockWalk::BasisHeight(pindex->nHeight)};
    const int switch_height{llmq::GetInstantSendSwitchHeight(m_chainman, pindex)};
    if (switch_height != 0 && pindex->nHeight + 1 < switch_height + Params().GetConsensus().nBls24SwitchWindow) {
        const bool signs{m_signer != nullptr && pindex->nHeight + 1 < switch_height};
        //! The transactions of the mempool, and whether another spend of one of their inputs was seen
        std::vector<std::pair<CTransactionRef, bool>> entries;
        {
            LOCK(m_mempool.cs);
            entries.reserve(m_mempool.mapTx.size());
            for (const CTxMemPoolEntry& entry : m_mempool.mapTx)
                entries.emplace_back(entry.GetSharedTx(), m_mempool.IsContested(entry.GetTx().GetHash()));
        }
        for (const auto& [tx, contested] : entries) {
            const uint256& txid{tx->GetHash()};
            const auto islock{m_is_manager.GetInstantSendLockByTxid(txid)};
            if (islock != nullptr && islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION) continue;
            if (islock == nullptr && !instantsend::HasLockInputs(*tx)) continue;
            fetch.push_back(txid);
            if (!signs) continue;
            if (islock != nullptr) {
                relock_locked.push_back(txid);
            } else if (contested) {
                relock_contested.push_back(txid);
            } else {
                relock_unlocked.push_back(txid);
            }
        }
    }
    LOCK(cs_relock);
    for (auto it = m_list_again.begin(); it != m_list_again.end();) {
        if (WaitsForBls24Lock(*it)) {
            fetch.push_back(*it);
            ++it;
        } else {
            it = m_list_again.erase(it);
        }
    }
    std::sort(fetch.begin(), fetch.end());
    fetch.erase(std::unique(fetch.begin(), fetch.end()), fetch.end());
    std::erase_if(m_fetch_answered,
                  [&](const auto& entry) { return !std::binary_search(fetch.begin(), fetch.end(), entry.first); });
    if (!relock_locked.empty() || !relock_unlocked.empty() || !relock_contested.empty()) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- to lock again: %d with a lock of BLS12-381, %d without a lock, %d of those contested\n",
                 __func__, relock_locked.size(), relock_unlocked.size() + relock_contested.size(), relock_contested.size());
    }
    m_relock.SetList(Assert(pindex->GetAncestor(basis_height))->GetBlockHash(), relock_locked, relock_unlocked,
                     relock_contested);
    m_fetch_queue = std::move(fetch);
    // On from where the last list was left: a list that is made anew every minute is longer than a minute's requests
    m_fetch_next = std::upper_bound(m_fetch_queue.begin(), m_fetch_queue.end(), m_fetch_cursor) - m_fetch_queue.begin();
}

void NetInstantSend::FetchStep()
{
    const int64_t now{GetTime<std::chrono::seconds>().count()};
    {
        LOCK(cs_relock);
        // A peer that has not answered is left alone for a while, and what it was asked for is asked for first
        for (auto it = m_fetch_asks.begin(); it != m_fetch_asks.end();) {
            if (now - it->second.asked_at < FETCH_ANSWER_SECONDS) {
                ++it;
                continue;
            }
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- no answer of peer=%d to a request for locks\n",
                     __func__, it->first);
            m_fetch_silent_until[it->first] = now + FETCH_SILENT_SECONDS;
            m_fetch_unanswered.insert(m_fetch_unanswered.end(), it->second.txids.begin(), it->second.txids.end());
            it = m_fetch_asks.erase(it);
        }
        std::erase_if(m_fetch_silent_until, [&](const auto& entry) { return entry.second <= now; });
        if (m_fetch_queue.empty() && m_fetch_unanswered.empty()) return;
        if (now - m_fetch_asked < FETCH_INTERVAL_SECONDS) return;
    }
    const auto sources{m_peer_manager->PeerLockSources()};

    NodeId peer{-1};
    std::vector<uint256> txids;
    {
        LOCK(cs_relock);
        // Whom a transaction is asked of. The peers this node chose to connect to, one after the other. Those
        // that connected to it, for a transaction that every chosen peer that answers has answered for without
        // its lock coming of it: a peer that says it has no lock has had its turn and has settled nothing. Who
        // is on an inbound connection, and how many of them, is for anyone to decide: they are not asked ahead
        // of the chosen, they share the requests with them one for one, and each is asked once in a round
        // through those that were connected when the round began. A node that has no chosen peer asks the others
        // as it would those.
        std::vector<NodeId> chosen, chosen_free, inbound_free;
        size_t answering{0};
        for (const auto& source : sources) {
            if (m_fetch_silent_until.count(source.id) != 0) continue;
            ++answering;
            const bool is_free{m_fetch_asks.count(source.id) == 0};
            if (source.chosen) {
                chosen.push_back(source.id);
                if (is_free) chosen_free.push_back(source.id);
            } else if (is_free) {
                inbound_free.push_back(source.id);
            }
        }
        std::sort(chosen_free.begin(), chosen_free.end());
        std::sort(inbound_free.begin(), inbound_free.end());
        const auto among = [](const std::vector<NodeId>& ids, NodeId id) {
            return std::find(ids.begin(), ids.end(), id) != ids.end();
        };

        const auto ask_in_turn = [&](const std::vector<NodeId>& free) EXCLUSIVE_LOCKS_REQUIRED(cs_relock) {
            if (free.empty()) return;
            const size_t first{
                static_cast<size_t>(std::upper_bound(free.begin(), free.end(), m_fetch_last_peer) - free.begin())};
            // Every peer in turn is offered the same stretch of the list: one that has answered for all of it
            // passes its turn to the next, and does not keep it
            const size_t from{m_fetch_next};
            const uint256 cursor{m_fetch_cursor};
            for (size_t turn{0}; turn < free.size(); ++turn) {
                const NodeId id{free[(first + turn) % free.size()]};
                const auto asks = [&](const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(cs_relock) {
                    const auto it{m_fetch_answered.find(txid)};
                    if (it == m_fetch_answered.end() || !among(it->second, id)) return WaitsForBls24Lock(txid);
                    // It has answered for this one. Again when every peer has, as the lock may have been made since
                    if (it->second.size() < std::min(answering, MAX_FETCH_ANSWERED)) return false;
                    if (it->second.size() < MAX_FETCH_ANSWERED &&
                        std::any_of(sources.begin(), sources.end(),
                                    [&](const auto& source) EXCLUSIVE_LOCKS_REQUIRED(cs_relock) {
                                        return m_fetch_silent_until.count(source.id) == 0 && !among(it->second, source.id);
                                    })) {
                        return false;
                    }
                    if (!WaitsForBls24Lock(txid)) return false;
                    // One that is listed only because its lock was dropped with its source has been asked of everyone
                    m_list_again.erase(txid);
                    m_fetch_answered.erase(it);
                    return true;
                };
                // What a peer left unanswered first, then through the list from where the last request ended: a
                // stretch of it in a step, so that a long list of which the peers have answered for most is not
                // gone through whole every two seconds
                for (auto it = m_fetch_unanswered.rbegin();
                     it != m_fetch_unanswered.rend() && txids.size() < FETCH_BATCH; ++it) {
                    if (asks(*it)) txids.push_back(*it);
                }
                m_fetch_next = from;
                m_fetch_cursor = cursor;
                const size_t look{std::min(m_fetch_queue.size(), FETCH_LOOK)};
                for (size_t looked{0}; looked < look && txids.size() < FETCH_BATCH; ++looked) {
                    if (m_fetch_next >= m_fetch_queue.size()) m_fetch_next = 0;
                    const uint256& txid{m_fetch_queue[m_fetch_next++]};
                    m_fetch_cursor = txid;
                    if (asks(txid)) txids.push_back(txid);
                }
                if (txids.empty()) continue;
                peer = id;
                m_fetch_last_peer = id;
                return;
            }
            // Nobody is to be asked for anything of this stretch: the next step looks at the next
        };
        const auto ask_inbound_of_what_is_left = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_relock) {
            if (chosen.empty() || inbound_free.empty()) return;
            std::vector<const std::pair<const uint256, std::vector<NodeId>>*> left;
            for (const auto& entry : m_fetch_answered) {
                if (std::all_of(chosen.begin(), chosen.end(), [&](NodeId id) { return among(entry.second, id); })) {
                    left.push_back(&entry);
                }
            }
            if (left.empty()) return;
            for (int round{0}; round < 2; ++round) {
                while (!m_fetch_inbound_round.empty()) {
                    const NodeId id{m_fetch_inbound_round.back()};
                    m_fetch_inbound_round.pop_back();
                    if (!std::binary_search(inbound_free.begin(), inbound_free.end(), id)) continue;
                    for (const auto* entry : left) {
                        if (txids.size() >= FETCH_BATCH) break;
                        if (!among(entry->second, id) && WaitsForBls24Lock(entry->first)) txids.push_back(entry->first);
                    }
                    if (txids.empty()) continue;
                    peer = id;
                    return;
                }
                // The next round, through the peers that are connected now
                if (round == 0) m_fetch_inbound_round.assign(inbound_free.rbegin(), inbound_free.rend());
            }
        };

        if (chosen.empty()) {
            ask_in_turn(inbound_free);
        } else if (m_fetch_inbound_turn) {
            ask_inbound_of_what_is_left();
            if (peer == -1) ask_in_turn(chosen_free);
        } else {
            ask_in_turn(chosen_free);
            if (peer == -1) ask_inbound_of_what_is_left();
        }
        m_fetch_asked = now;
        if (peer == -1) {
            // Nobody to ask now, or nothing that somebody has not answered for
            if (std::none_of(m_fetch_queue.begin(), m_fetch_queue.end(),
                             [&](const uint256& txid) { return WaitsForBls24Lock(txid); })) {
                m_fetch_queue.clear();
            }
            std::erase_if(m_fetch_unanswered, [&](const uint256& txid) { return !WaitsForBls24Lock(txid); });
            return;
        }
        std::sort(txids.begin(), txids.end());
        txids.erase(std::unique(txids.begin(), txids.end()), txids.end());
        std::erase_if(m_fetch_unanswered, [&](const uint256& txid) {
            return !WaitsForBls24Lock(txid) || std::binary_search(txids.begin(), txids.end(), txid);
        });
        m_fetch_inbound_turn = among(chosen, peer);
        m_fetch_asks[peer] = {.txids = txids, .asked_at = now};
    }
    LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- asking peer=%d for the locks of BLS24-509 of %d transactions\n",
             __func__, peer, txids.size());
    if (!m_peer_manager->PeerAskForLocksOfTxs(peer, txids)) {
        // It left since it was listed
        LOCK(cs_relock);
        m_fetch_asks.erase(peer);
        m_fetch_unanswered.insert(m_fetch_unanswered.end(), txids.begin(), txids.end());
    }
}

void NetInstantSend::AskForLockedTxs()
{
    // A member signs again for what is in its mempool. A transaction that was shown as final and that too many of
    // the members do not have (a mempool that was not kept over a restart, a lock that came without its
    // transaction) would never be locked again, whatever the order of the others. So from the block that decides
    // the switch until the switch a masternode goes through the locks of BLS12-381 that it has, a part at a time,
    // and asks a peer for the transaction of each that is neither in its mempool nor in its chain: MISSING_ASK
    // transactions every MISSING_SECONDS at most, each request one of the node's requests for transactions.
    // Every masternode, and not only the members of the quorums that sign now: the quorums change inside the
    // window, and a masternode that is no member at the deciding block may be one of the next cycle's.
    if (m_signer == nullptr || !m_mn_sync.IsBlockchainSynced()) return;
    const int64_t now{RelockSeconds()};
    uint256 cursor;
    {
        LOCK(cs_relock);
        if (now - m_missing_asked_at < MISSING_SECONDS) return;
        m_missing_asked_at = now;
        cursor = m_missing_cursor;
    }
    const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_chainman.ActiveTip())};
    if (tip == nullptr) return;
    const int switch_height{llmq::GetInstantSendSwitchHeight(m_chainman, tip)};
    if (switch_height == 0 || tip->nHeight + 1 >= switch_height) return;

    uint256 last_read;
    const auto locks{m_is_manager.GetBls12LocksAfter(cursor, MISSING_READ, last_read)};
    std::vector<uint256> missing;
    {
        LOCK2(::cs_main, m_mempool.cs);
        const CCoinsViewMemPool coins{&m_chainman.ActiveChainstate().CoinsTip(), m_mempool};
        for (size_t i{0}; i < locks.size(); i++) {
            const auto& islock{locks[i]};
            if (missing.size() == MISSING_ASK) {
                // On from the last that was looked at, the next time
                last_read = ::SerializeHash(*locks[i - 1]);
                break;
            }
            if (islock->inputs.empty() || m_mempool.exists(islock->txid)) continue;
            // Its first input is there to be spent: by a block, or by a transaction of the mempool that this one
            // then follows. Where it is not, the transaction is mined, or a block has spent the input otherwise.
            Coin coin;
            if (!coins.GetCoin(islock->inputs.front(), coin)) continue;
            missing.push_back(islock->txid);
        }
    }
    std::vector<NodeId> peers;
    if (!missing.empty()) {
        const auto sources{m_peer_manager->PeerLockSources()};
        for (const bool chosen : {true, false}) {
            for (const auto& source : sources) {
                if (source.chosen == chosen) peers.push_back(source.id);
            }
            // The peers that this node chose, where it has any
            if (!peers.empty()) break;
        }
    }
    size_t turn;
    {
        LOCK(cs_relock);
        m_missing_cursor = last_read;
        if (peers.empty()) return;
        turn = m_missing_turn;
        m_missing_turn += missing.size();
    }
    for (const uint256& txid : missing) {
        const NodeId peer{peers[turn++ % peers.size()]};
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- asking peer=%d for %s, which has a lock of BLS12-381 and is not here\n",
                 __func__, peer, txid.ToString());
        m_peer_manager->PeerAskPeerForTransaction(peer, txid);
    }
}

int64_t NetInstantSend::RelockSeconds()
{
    // Lengths of time alone are taken from it: of a clock that does not go back when the time of day is set. A
    // test's mocked time, where there is one, so that a test can let that time pass.
    if (const auto mocked{GetMockTime()}; mocked.count() != 0) return mocked.count();
    return std::chrono::duration_cast<std::chrono::seconds>(SteadyClock::now().time_since_epoch()).count();
}

void NetInstantSend::RelockStep()
{
    if (m_signer == nullptr) return;
    LOCK(cs_relock);
    if (m_relock.Idle()) return;

    m_relock.Step(
        RelockSeconds(), [&](const uint256& txid) { return WaitsForBls24Lock(txid); },
        [&](const uint256& txid, uint256& parent) -> size_t {
            const CTransactionRef tx{m_mempool.get(txid)};
            if (tx == nullptr) return 0;
            if (!m_signer->Relock(*tx)) {
                // Not while a parent in the mempool has no lock that is final: when that lock comes
                for (const CTxIn& in : tx->vin) {
                    if (WaitsForBls24Lock(in.prevout.hash)) {
                        parent = in.prevout.hash;
                        break;
                    }
                }
                return 0;
            }
            // An input lock for each input and the lock itself
            return instantsend::GetLockInputs(*tx).size() + 1;
        });
}

void NetInstantSend::BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected)
{
    m_is_manager.CacheDisconnectBlock(pindexDisconnected);
    m_is_manager.CacheTipHeight(pindexDisconnected->pprev);
    m_is_manager.RemoveBlockISLocks(pblock, pindexDisconnected);
}

void NetInstantSend::NotifyChainLock(const CBlockIndex* pindex, const std::shared_ptr<const chainlock::ChainLockSig>& clsig)
{
    if (const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_chainman.ActiveTip())};
        ChainLockedBelowSwitch(m_chainman, m_chainlocks, tip, llmq::GetInstantSendSwitchHeight(m_chainman, tip))) {
        m_is_manager.SetBls12LocksFinal();
    }
    HandleFullyConfirmedBlock(pindex);
}

void NetInstantSend::ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock, bool without_record)
{
    auto conflicts = m_is_manager.RetrieveISConflicts(islockHash, islock, LockedCollateralFilter());

    // A block that gave a collateral this lock spends a withdrawal address conflicts with the
    // lock as a block with a second spend does. (Once the locked transaction is in the chain
    // the collateral is spent and its masternode is gone, with the address.) The search goes back to the last block a
    // ChainLock covers, or as far as a lock is kept: an address that is older stands, and the
    // lock gives way to it as to any ChainLocked conflict.
    bool address_stands{false};
    {
        LOCK(::cs_main);
        const Chainstate& chainstate{m_chainman.ActiveChainstate()};
        const CBlockIndex* tip{chainstate.m_chain.Tip()};
        if (tip != nullptr) {
            int floor_height{std::max(0, tip->nHeight - Params().GetConsensus().nInstantSendKeepLock)};
            for (const CBlockIndex* index{tip}; index != nullptr && index->nHeight > floor_height; index = index->pprev) {
                if (m_chainlocks.HasChainLock(index->nHeight, index->GetBlockHash())) {
                    floor_height = index->nHeight;
                    break;
                }
            }
            for (const COutPoint& outpoint : islock.inputs) {
                bool set_below_floor{false};
                const CBlockIndex* set_block{
                    chainstate.m_special_tx.FindWithdrawalAddressSetBlock(outpoint, tip, floor_height, set_below_floor)};
                address_stands |= set_below_floor;
                if (set_block != nullptr) {
                    LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: block %s gave collateral %s a withdrawal "
                              "address\n",
                              __func__, islock.txid.ToString(), islockHash.ToString(),
                              set_block->GetBlockHash().ToString(), outpoint.ToStringShort());
                    conflicts.try_emplace(set_block);
                }
            }
        }
    }
    if (address_stands) {
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: spends a collateral whose withdrawal address a ChainLock "
                  "covers\n",
                  __func__, islock.txid.ToString(), islockHash.ToString());
        m_is_manager.RemoveConflictingLock(islockHash, islock);
        return;
    }
    // Only the blocks that the lock binds: a rule of each block's height, as in ConnectBlock
    std::erase_if(conflicts, [&](const auto& conflict) {
        const CBlockIndex* pindex{conflict.first};
        return !m_is_manager.Binds(islock.nVersion, llmq::GetInstantSendSwitchHeight(m_chainman, pindex->pprev),
                                   pindex->nHeight);
    });
    if (conflicts.empty()) return;
    // With ECDSA retired a block is held against a lock only if the lock binds by the rule
    // that the block was judged by when it was connected. A node that holds no block against
    // a lock decides as one that does not have the lock.
    // (without_record: a lock that waits for its transaction, and is taken at its word for
    // the quorum that signed it. What the chain shows is asked of it like of any other.)
    if (pqsig::IsEcdsaRetiredAtTip()) {
        const auto before_the_block{[&](const COutPoint& outpoint) { return ChainOutputAtTip(outpoint, &islock); }};
        const bool binds_nothing{without_record ? llmq::CInstantSendManager::ChainShowsVoidAtEcdsaRetirement(islock, before_the_block)
                                                : m_is_manager.IsVoidAtEcdsaRetirement(islock, before_the_block)};
        if (binds_nothing) {
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: binds nothing with ECDSA retired, no block is held against it\n",
                     __func__, islock.txid.ToString(), islockHash.ToString());
            return;
        }
    }

    // Lets see if any of the conflicts was already mined into a ChainLocked block
    bool hasChainLockedConflict = false;
    for (const auto& p : conflicts) {
        const auto* pindex = p.first;
        if (m_chainlocks.HasChainLock(pindex->nHeight, pindex->GetBlockHash())) {
            hasChainLockedConflict = true;
            break;
        }
    }

    // If a conflict was mined into a ChainLocked block, then we have no other choice and must prune the ISLOCK and all
    // chained ISLOCKs that build on top of this one. The probability of this is practically zero and can only happen
    // when large parts of the masternode network are controlled by an attacker. In this case we must still find
    // consensus and its better to sacrifice individual ISLOCKs then to sacrifice whole ChainLocks.
    if (hasChainLockedConflict) {
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: at least one conflicted TX already got a ChainLock\n",
                  __func__, islock.txid.ToString(), islockHash.ToString());
        m_is_manager.RemoveConflictingLock(islockHash, islock);
        return;
    }

    bool hasTxForLock = m_is_manager.HasTxForLock(islockHash);

    bool activateBestChain = false;
    for (const auto& p : conflicts) {
        const auto* pindex = p.first;
        ClearConflicting(p.second);

        LogPrintf("NetInstantSend::%s -- invalidating block %s\n", __func__, pindex->GetBlockHash().ToString());

        BlockValidationState state;
        // need non-const pointer
        auto pindex2 = WITH_LOCK(::cs_main, return m_chainman.ActiveChainstate().m_blockman.LookupBlockIndex(pindex->GetBlockHash()));
        if (!m_chainman.ActiveChainstate().InvalidateBlock(state, pindex2)) {
            LogPrintf("NetInstantSend::%s -- InvalidateBlock failed: %s\n", __func__, state.ToString());
            // This should not have happened and we are in a state were it's not safe to continue anymore
            assert(false);
        }
        if (hasTxForLock) {
            activateBestChain = true;
        } else {
            LogPrintf("NetInstantSend::%s -- resetting block %s\n", __func__, pindex2->GetBlockHash().ToString());
            LOCK(::cs_main);
            m_chainman.ActiveChainstate().ResetBlockFailureFlags(pindex2);
        }
    }

    if (activateBestChain) {
        BlockValidationState state;
        if (!m_chainman.ActiveChainstate().ActivateBestChain(state)) {
            LogPrintf("NetInstantSend::%s -- ActivateBestChain failed: %s\n", __func__, state.ToString());
            // This should not have happened and we are in a state were it's not safe to continue anymore
            assert(false);
        }
    }
}

void NetInstantSend::TruncateRecoveredSigsForInputs(const instantsend::InstantSendLock& islock)
{
    auto ids = GetIdsFromLockable(islock.inputs);
    if (m_signer) {
        m_signer->ClearInputsFromQueue(ids);
    }
    const auto& consensus{Params().GetConsensus()};
    for (const auto& id : ids) {
        // The votes on the inputs of a lock are of the quorum type that signed the lock
        m_sigman.TruncateRecoveredSig(consensus.InstantSendType(islock.nVersion == instantsend::InstantSendLock::BLS24_VERSION), id);
    }
}

void NetInstantSend::HandleFullyConfirmedBlock(const CBlockIndex* pindex)
{
    if (!m_is_manager.IsInstantSendEnabled()) {
        return;
    }

    if (pqsig::IsEcdsaRetiredAtTip()) m_is_manager.ForgetWaitingLocksSpentUnder(pindex);

    auto removeISLocks = m_is_manager.RemoveConfirmedInstantSendLocks(pindex);
    for (const auto& [islockHash, islock] : removeISLocks) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: removed islock as it got fully confirmed\n",
                 __func__, islock->txid.ToString(), islockHash.ToString());

        // And we don't need the recovered sig for the ISLOCK anymore, as the block in which it got mined is considered
        // fully confirmed now
        m_sigman.TruncateRecoveredSig(Params().GetConsensus().InstantSendType(
                                          islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION),
                                      islock->GetRequestId());

        // No need to keep recovered sigs for fully confirmed IS locks, as there is no chance for conflicts
        // from now on. All inputs are spent now and can't be spend in any other TX.
        TruncateRecoveredSigsForInputs(*islock);
    }
}
