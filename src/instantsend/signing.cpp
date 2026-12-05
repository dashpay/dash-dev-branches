// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/signing.h>

#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <evo/assetlocktx.h>
#include <evo/creditpool.h>
#include <evo/snapshot_types.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <index/txindex.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <llmq/quorumsman.h>
#include <llmq/signing_shares.h>
#include <llmq/utils.h>
#include <logging.h>
#include <masternode/sync.h>
#include <pqsig/retirement.h>
#include <pqmn/deployment.h>
#include <spork.h>
#include <txmempool.h>
#include <util/check.h>
#include <util/helpers.h>
#include <validation.h>

#include <ranges>

// Forward declaration to break dependency over node/transaction.h
namespace node {
class BlockManager;
CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool,
                               const uint256& hash, uint256& hashBlock, const BlockManager& blockman);
} // namespace node

using node::GetTransaction;

namespace instantsend {
InstantSendSigner::InstantSendSigner(const ChainstateManager& chainman, const chainlock::Chainlocks& chainlocks,
                                     llmq::CInstantSendManager& isman, llmq::CSigningManager& sigman,
                                     llmq::CSigSharesManager& shareman, llmq::CQuorumManager& qman,
                                     CSporkManager& sporkman, CTxMemPool& mempool, const CMasternodeSync& mn_sync) :
    m_chainman{chainman},
    m_chainlocks{chainlocks},
    m_isman{isman},
    m_sigman{sigman},
    m_shareman{shareman},
    m_qman{qman},
    m_sporkman{sporkman},
    m_mempool{mempool},
    m_mn_sync{mn_sync}
{
}

InstantSendSigner::~InstantSendSigner() = default;

void InstantSendSigner::RegisterRecoveryInterface()
{
    m_sigman.RegisterRecoveredSigsListener(this);
}

void InstantSendSigner::UnregisterRecoveryInterface()
{
    m_sigman.UnregisterRecoveredSigsListener(this);
}

void InstantSendSigner::ClearInputsFromQueue(const Uint256HashSet& ids)
{
    LOCK(cs_input_requests);
    for (const auto& id : ids) {
        inputRequestIds.erase(id);
    }
}

void InstantSendSigner::ClearLockFromQueue(const InstantSendLockPtr& islock)
{
    LOCK(cs_creating);
    creatingInstantSendLocks.erase(islock->GetRequestId());
    txToCreatingInstantSendLocks.erase(islock->txid);
}

llmq::RecoveredSigResult InstantSendSigner::HandleNewRecoveredSig(const llmq::CRecoveredSig& recoveredSig)
{
    if (!m_isman.IsInstantSendEnabled()) {
        return std::monostate{};
    }

    if (Params().GetConsensus().llmqTypeDIP0024InstantSend == Consensus::LLMQType::LLMQ_NONE) {
        return std::monostate{};
    }

    uint256 txid;
    if (LOCK(cs_input_requests); inputRequestIds.count(recoveredSig.getId())) {
        txid = recoveredSig.getMsgHash();
    }
    if (!txid.IsNull()) {
        HandleNewInputLockRecoveredSig(recoveredSig, txid);
    } else if (/*isInstantSendLock=*/WITH_LOCK(cs_creating, return creatingInstantSendLocks.count(recoveredSig.getId()))) {
        HandleNewInstantSendLockRecoveredSig(recoveredSig);
    }
    return std::monostate{};
}

bool InstantSendSigner::IsInstantSendMempoolSigningEnabled() const
{
    return !m_chainman.m_blockman.LoadingBlocks() && m_sporkman.GetSporkValue(SPORK_2_INSTANTSEND_ENABLED) == 0;
}

void InstantSendSigner::HandleNewInputLockRecoveredSig(const llmq::CRecoveredSig& recoveredSig, const uint256& txid)
{
    if (g_txindex) {
        g_txindex->BlockUntilSyncedToCurrentChain();
    }

    uint256 _hashBlock{};
    const auto tx = GetTransaction(nullptr, &m_mempool, txid, _hashBlock, m_chainman.m_blockman);
    if (!tx) {
        return;
    }

    if (LogAcceptDebug(BCLog::INSTANTSEND)) {
        for (const auto& outpoint : GetLockInputs(*tx)) {
            if (GenInputLockRequestId(outpoint) == recoveredSig.getId()) {
                LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: got recovered sig for input %s\n", __func__,
                         txid.ToString(), outpoint.ToStringShort());
                break;
            }
        }
    }

    TrySignInstantSendLock(*tx);
}

void InstantSendSigner::ProcessPendingRetryLockTxs(const std::vector<CTransactionRef>& retryTxs)
{
    if (!m_isman.IsInstantSendEnabled()) {
        return;
    }

    int retryCount = 0;
    for (const auto& tx : retryTxs) {
        {
            if (LOCK(cs_creating); txToCreatingInstantSendLocks.count(tx->GetHash())) {
                // we're already in the middle of locking this one
                continue;
            }
            if (m_isman.IsLocked(tx->GetHash())) {
                continue;
            }
            if (m_isman.GetConflictingLock(*tx) != nullptr) {
                // should not really happen as we have already filtered these out
                continue;
            }
        }

        // CheckCanLock is already called by ProcessTx, so we should avoid calling it twice. But we also shouldn't spam
        // the logs when retrying TXs that are not ready yet.
        if (LogAcceptDebug(BCLog::INSTANTSEND)) {
            if (!CheckCanLock(*tx, false, Params().GetConsensus())) {
                continue;
            }
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: retrying to lock\n", __func__, tx->GetHash().ToString());
        }

        ProcessTx(*tx, false, Params().GetConsensus());
        retryCount++;
    }

    if (retryCount != 0) {
        LogPrint(BCLog::INSTANTSEND, "%s -- retried %d TXs.\n", __func__, retryCount);
    }
}

bool InstantSendSigner::IsLostToEcdsaRetirement(const CTransaction& tx) const
{
    return pqsig::IsInstantSendCutoffAtTip() && WITH_LOCK(m_mempool.cs, return m_mempool.LockIsVoidAtEcdsaRetirement(tx.GetHash()));
}

bool InstantSendSigner::CheckCanLock(const CTransaction& tx, bool printDebug, const Consensus::Params& params,
                                     const CBlockIndex* mined_in) const
{
    // A lock tells the recipient that the payment is final. Once a retirement of ECDSA is
    // foreseen that is not true of a transaction the retirement makes invalid, nor of one that
    // spends from such a transaction in the mempool: if no block takes them before then, none
    // ever can, and whoever paid has every block until then to see to that. What was recorded
    // of each when the mempool accepted it says whether it is one; a transaction that is
    // already in a block is not asked.
    if (IsLostToEcdsaRetirement(tx)) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: not locked, a retirement of ECDSA-only spending is foreseen\n", __func__,
                     tx.GetHash().ToString());
        }
        return false;
    }
    if (tx.IsPlatformTransfer()) {
        return CheckCanLockAssetUnlock(tx, printDebug);
    }
    if (IsProviderTx(tx)) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: provider txs are not locked\n", __func__,
                     tx.GetHash().ToString());
        }
        return false;
    }
    if (tx.vin.empty()) {
        // can't lock TXs without inputs (e.g. quorum commitments)
        return false;
    }
    if (params.PqmnCanActivate()) {
        // No lock for a spend of a masternode collateral that has a withdrawal address: where it
        // goes is the address's to say. The spend's own block takes the masternode out of the
        // list, so a transaction that is in a block is judged by the list before that block; a
        // node behind that block still has the address and would hold the lock against it.
        if (mined_in == nullptr) mined_in = m_isman.GetNonLockedTxMinedBlock(tx.GetHash());
        LOCK(::cs_main);
        Chainstate& chainstate{m_chainman.ActiveChainstate()};
        const CBlockIndex* const tip{chainstate.m_chain.Tip()};
        if (tip != nullptr && IsPqmnActiveAfter(tip, m_chainman)) {
            const auto spends_addressed_collateral = [&](const CBlockIndex* index) {
                const auto locked{chainstate.m_special_tx.LockedCollateralFilter(index)};
                return locked && std::ranges::any_of(tx.vin, [&](const auto& in) { return locked(in.prevout); });
            };
            const CCoinsViewCache& coins{chainstate.CoinsTip()};
            const char* refusal{nullptr};
            if (spends_addressed_collateral(tip)) {
                refusal = "spends a masternode collateral that has a predefined withdrawal address";
            } else if (mined_in != nullptr && chainstate.m_chain.Contains(mined_in)) {
                if (mined_in->pprev != nullptr && spends_addressed_collateral(mined_in->pprev)) {
                    refusal = "spent a masternode collateral that had a predefined withdrawal address";
                }
            } else if (std::ranges::any_of(tx.vin, [&](const auto& in) {
                           return !m_mempool.exists(in.prevout.hash) && !coins.HaveCoin(in.prevout);
                       })) {
                // The chain has spent an input, in a block that nobody has named yet: the block's
                // own notification asks again and says which
                refusal = "an input is spent in a block that is not known here yet";
            }
            if (refusal != nullptr) {
                if (printDebug) {
                    LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: %s\n", __func__, tx.GetHash().ToString(), refusal);
                }
                return false;
            }
        }
    }

    return std::ranges::all_of(tx.vin, [&](const auto& in) {
        return CheckCanLock(in.prevout, printDebug, tx.GetHash(), params);
    });
}

bool InstantSendSigner::CheckCanLockAssetUnlock(const CTransaction& tx, bool printDebug) const
{
    const auto log_refusal = [&](std::string_view reason) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "CheckCanLockAssetUnlock -- txid=%s: asset unlock not lockable: %s\n",
                     tx.GetHash().ToString(), reason);
        }
        return false;
    };
    // Version 1 instances change txid when Platform re-signs them, so a lock on one would not
    // survive a re-sign; only stable-txid instances are locked
    if (!IsAssetUnlockWithStableTxid(tx)) return log_refusal("version 1");
    const auto opt_payload = GetTxPayload<CAssetUnlockPayload>(tx);
    if (!opt_payload) return log_refusal("bad payload");

    LOCK2(::cs_main, m_mempool.cs);
    if (!m_mempool.exists(tx.GetHash())) return log_refusal("not in mempool");
    // A withdrawal signed as version 1 before v24 activation may be re-signed as version 2 after
    // it; both instances then claim the index under different txids. Locking the version 2
    // instance while the version 1 one is minable risks the lock losing to a ChainLock.
    if (m_mempool.GetAssetUnlockTxidsByIndex(opt_payload->getIndex()).size() != 1) {
        return log_refusal("another instance of this withdrawal index is in the mempool");
    }

    Chainstate& chainstate = m_chainman.ActiveChainstate();
    const CBlockIndex* tip = chainstate.m_chain.Tip();
    // Minable in the next block: inside its height window and signed by a recent quorum
    try {
        TxValidationState state;
        if (!chainstate.m_special_tx.CheckSpecialTx(tx, tip, GetSpecialTxRules(tip, m_chainman),
                                                    chainstate.CoinsTip(), /*check_sigs=*/true, state)) {
            return log_refusal(state.ToString());
        }
    } catch (const evo::LocalStateError& e) {
        return log_refusal(e.what());
    }
    // Fits the withdrawal limit alongside every other pending withdrawal: the limit is enforced
    // only when a block is connected, so an over-limit unlock is otherwise indistinguishable from
    // a minable one in the mempool. Platform pools withdrawals under the same daily limit, so
    // the pending total exceeding it means something is wrong and nothing is locked until the
    // window clears rather than guessing which withdrawals miners will pick.
    // The pool is reconstructed from disk on a cold cache; a local failure there (block read,
    // inconsistent pool, EvoDB) refuses this lock rather than escaping into the worker thread.
    CAmount limit{0};
    try {
        limit = chainstate.m_special_tx.m_cpoolman->GetCreditPool(tip).currentLimit;
    } catch (const std::exception& e) {
        LogPrintf("%s -- txid=%s: GetCreditPool failed: %s\n", __func__, tx.GetHash().ToString(), e.what());
        return false;
    } catch (const evo::LocalStateError& e) {
        LogPrintf("%s -- txid=%s: GetCreditPool failed: %s\n", __func__, tx.GetHash().ToString(), e.what());
        return false;
    }
    if (const CAmount pending{m_mempool.GetPendingAssetUnlockAmount()}; pending > limit) {
        return log_refusal(strprintf("pending withdrawals %d exceed the credit pool limit %d", pending, limit));
    }
    return true;
}

bool InstantSendSigner::CheckCanLock(const COutPoint& outpoint, bool printDebug, const uint256& txHash,
                                     const Consensus::Params& params) const
{
    int nInstantSendConfirmationsRequired = params.nInstantSendConfirmationsRequired;

    if (m_isman.IsLocked(outpoint.hash)) {
        // if prevout was ix locked, allow locking of descendants (no matter if prevout is in mempool or already mined)
        return true;
    }

    auto mempoolTx = m_mempool.get(outpoint.hash);
    if (mempoolTx) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: parent mempool TX %s is not locked\n", __func__,
                     txHash.ToString(), outpoint.hash.ToString());
        }
        return false;
    }

    uint256 hashBlock{};
    const auto tx = GetTransaction(nullptr, &m_mempool, outpoint.hash, hashBlock, m_chainman.m_blockman);
    // this relies on enabled txindex and won't work if we ever try to remove the requirement for txindex for masternodes
    if (!tx || hashBlock.IsNull()) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: failed to find parent TX %s in mined block\n", __func__, txHash.ToString(),
                     outpoint.hash.ToString());
        }
        return false;
    }

    int blockHeight{0};
    if (auto ret = m_isman.GetCachedHeight(hashBlock)) {
        blockHeight = *ret;
    } else {
        const CBlockIndex* pindex = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(hashBlock));
        if (pindex == nullptr) {
            if (printDebug) {
                LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: failed to determine mined height for parent TX %s\n",
                         __func__, txHash.ToString(), outpoint.hash.ToString());
            }
            return false;
        }
        m_isman.CacheBlockHeight(pindex);
        blockHeight = pindex->nHeight;
    }

    const int tipHeight = m_isman.GetTipHeight();

    if (tipHeight < blockHeight) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: cached tip height %d is below block height %d for parent TX %s\n",
                     __func__, txHash.ToString(), tipHeight, blockHeight, outpoint.hash.ToString());
        }
        return false;
    }

    const int nTxAge = tipHeight - blockHeight + 1;

    if (nTxAge < nInstantSendConfirmationsRequired && !m_chainlocks.HasChainLock(blockHeight, hashBlock)) {
        if (printDebug) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: outpoint %s too new and not ChainLocked. nTxAge=%d, nInstantSendConfirmationsRequired=%d\n", __func__,
                     txHash.ToString(), outpoint.ToStringShort(), nTxAge, nInstantSendConfirmationsRequired);
        }
        return false;
    }

    return true;
}

void InstantSendSigner::HandleNewInstantSendLockRecoveredSig(const llmq::CRecoveredSig& recoveredSig)
{
    InstantSendLockPtr islock;

    {
        LOCK(cs_creating);
        auto it = creatingInstantSendLocks.find(recoveredSig.getId());
        if (it == creatingInstantSendLocks.end()) {
            return;
        }

        islock = std::make_shared<InstantSendLock>(std::move(it->second));
        creatingInstantSendLocks.erase(it);
        txToCreatingInstantSendLocks.erase(islock->txid);
    }

    if (islock->txid != recoveredSig.getMsgHash()) {
        LogPrintf("%s -- txid=%s: islock conflicts with %s, dropping own version\n", __func__, islock->txid.ToString(),
                  recoveredSig.getMsgHash().ToString());
        return;
    }

    const auto& llmq_params = Params().GetLLMQ(recoveredSig.getLlmqType());
    const uint256& quorum_hash = recoveredSig.getQuorumHash();
    const CBlockIndex* quorum_base = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(quorum_hash));
    if (!Assume(llmq_params && quorum_base)) {
        return;
    }
    // Near a rotation the quorum that signed can be of another cycle than the one selected at this node's tip.
    islock->cycleHash = GetCycleHash(*quorum_base, llmq_params->dkgInterval);
    islock->sig = recoveredSig.sig;
    m_isman.TryEmplacePendingLock(/*hash=*/::SerializeHash(*islock), /*id=*/-1, islock);
}

void InstantSendSigner::ProcessTx(const CTransaction& tx, bool fRetroactive, const Consensus::Params& params,
                                  const CBlockIndex* mined_in, bool resign_lock)
{
    if (!m_isman.IsInstantSendEnabled() || !m_mn_sync.IsBlockchainSynced()) {
        return;
    }

    if (params.llmqTypeDIP0024InstantSend == Consensus::LLMQType::LLMQ_NONE) {
        return;
    }

    if (!CheckCanLock(tx, true, params, mined_in)) {
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: CheckCanLock returned false\n", __func__, tx.GetHash().ToString());
        return;
    }

    auto conflictingLock = m_isman.GetConflictingLock(tx);
    if (conflictingLock != nullptr) {
        auto conflictingLockHash = ::SerializeHash(*conflictingLock);
        LogPrintf("%s -- txid=%s: conflicts with islock %s, txid=%s\n", __func__, tx.GetHash().ToString(),
                  conflictingLockHash.ToString(), conflictingLock->txid.ToString());
        return;
    }

    // Only sign for inlocks or islocks if mempool IS signing is enabled.
    // However, if we are processing a tx because it was included in a block we should
    // sign even if mempool IS signing is disabled. This allows a ChainLock to happen on this
    // block after we retroactively locked all transactions.
    if (!IsInstantSendMempoolSigningEnabled() && !fRetroactive) return;

    const Consensus::LLMQType llmqType{
        llmq::GetInstantSendType(m_chainman, WITH_LOCK(::cs_main, return m_chainman.ActiveTip()))};
    if (!TrySignInputLocks(tx, fRetroactive, llmqType, params)) {
        return;
    }

    // We might have received all input locks before we got the corresponding TX. In this case, we have to sign the
    // islock now instead of waiting for the input locks.
    TrySignInstantSendLock(tx, resign_lock);
}

bool InstantSendSigner::Relock(const CTransaction& tx)
{
    if (!IsInstantSendMempoolSigningEnabled()) return false;
    // Not while a parent in the mempool has no lock that is final: signing would be refused, and nothing started
    if (!CheckCanLock(tx, /*printDebug=*/false, Params().GetConsensus())) return false;
    // Signing again is allowed at both stages: this member may have signed before, in a session that ran out or
    // before a restart, and a vote that is there is no reason to stay silent
    ProcessTx(tx, /*fRetroactive=*/true, Params().GetConsensus(), /*mined_in=*/nullptr, /*resign_lock=*/true);
    return true;
}

bool InstantSendSigner::TrySignInputLocks(const CTransaction& tx, bool fRetroactive, Consensus::LLMQType llmqType,
                                          const Consensus::Params& params)
{
    const std::vector<COutPoint> inputs{GetLockInputs(tx)};
    std::vector<uint256> ids;
    ids.reserve(inputs.size());

    size_t alreadyVotedCount = 0;
    for (const auto& outpoint : inputs) {
        auto id = GenInputLockRequestId(outpoint);
        ids.emplace_back(id);

        uint256 otherTxHash;
        if (m_sigman.GetVoteForId(llmqType, id, otherTxHash)) {
            if (otherTxHash != tx.GetHash()) {
                LogPrintf("%s -- txid=%s: input %s is conflicting with previous vote for tx %s\n", __func__,
                          tx.GetHash().ToString(), outpoint.ToStringShort(), otherTxHash.ToString());
                return false;
            }
            alreadyVotedCount++;
        }

        // don't even try the actual signing if any input is conflicting
        if (m_sigman.IsConflicting(llmqType, id, tx.GetHash())) {
            LogPrintf("%s -- txid=%s: m_sigman.IsConflicting returned true. id=%s\n", __func__, tx.GetHash().ToString(),
                      id.ToString());
            return false;
        }

        // The votes and recovered signatures of the quorum type that signed before the switch to
        // BLS24-509 still bind: an input voted or locked there for another transaction is not
        // voted for again by the type that signs now.
        if (const Consensus::LLMQType before{params.llmqTypeDIP0024InstantSend}; before != llmqType) {
            if ((m_sigman.GetVoteForId(before, id, otherTxHash) && otherTxHash != tx.GetHash()) ||
                m_sigman.IsConflicting(before, id, tx.GetHash())) {
                LogPrintf("%s -- txid=%s: input %s is conflicting with a vote or lock of the quorum type that signed before\n",
                          __func__, tx.GetHash().ToString(), outpoint.ToStringShort());
                return false;
            }
        }
    }
    if (!fRetroactive && alreadyVotedCount == ids.size()) {
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: already voted on all inputs, bailing out\n", __func__,
                 tx.GetHash().ToString());
        return true;
    }

    LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: trying to vote on %d inputs\n", __func__, tx.GetHash().ToString(),
             inputs.size());

    for (const auto i : util::irange(inputs.size())) {
        const auto& outpoint = inputs[i];
        auto& id = ids[i];
        WITH_LOCK(cs_input_requests, inputRequestIds.emplace(id));
        LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: trying to vote on input %s with id %s. fRetroactive=%d\n",
                 __func__, tx.GetHash().ToString(), outpoint.ToStringShort(), id.ToString(), fRetroactive);
        if (m_shareman.AsyncSignIfMember(llmqType, id, tx.GetHash(), {}, fRetroactive)) {
            LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: voted on input %s with id %s\n", __func__,
                     tx.GetHash().ToString(), outpoint.ToStringShort(), id.ToString());
        }
    }

    return true;
}

void InstantSendSigner::TrySignInstantSendLock(const CTransaction& tx, bool resign)
{
    if (IsProviderTx(tx)) return;
    // The signatures for the inputs may have been asked for before the block that made a
    // retirement foreseeable. The lock is not signed after it.
    if (IsLostToEcdsaRetirement(tx)) return;

    const Consensus::LLMQType llmqType{
        llmq::GetInstantSendType(m_chainman, WITH_LOCK(::cs_main, return m_chainman.ActiveTip()))};

    InstantSendLock islock;
    islock.nVersion = InstantSendLock::VersionFor(llmqType);
    islock.txid = tx.GetHash();
    islock.inputs = GetLockInputs(tx);

    for (const auto& outpoint : islock.inputs) {
        auto id = GenInputLockRequestId(outpoint);
        if (!m_sigman.HasRecoveredSig(llmqType, id, tx.GetHash())) {
            return;
        }
    }

    LogPrint(BCLog::INSTANTSEND, "%s -- txid=%s: got all recovered sigs, creating InstantSendLock\n", __func__,
             tx.GetHash().ToString());

    auto id = islock.GetRequestId();

    if (m_sigman.HasRecoveredSigForId(llmqType, id)) {
        return;
    }

    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    assert(llmq_params_opt);
    const CChain& active_chain = *WITH_LOCK(::cs_main, return &m_chainman.ActiveChain());
    const auto quorum = llmq::SelectQuorumForSigning(llmq_params_opt.value(), active_chain, m_qman, id);

    if (!quorum) {
        LogPrint(BCLog::INSTANTSEND, "%s -- failed to select quorum. islock id=%s, txid=%s\n", __func__, id.ToString(),
                 tx.GetHash().ToString());
        return;
    }

    {
        LOCK(cs_creating);
        auto e = creatingInstantSendLocks.emplace(id, std::move(islock));
        if (e.second) {
            txToCreatingInstantSendLocks.emplace(tx.GetHash(), &e.first->second);
        } else if (!resign) {
            return;
        }
    }

    m_shareman.AsyncSignIfMember(llmqType, id, tx.GetHash(), quorum->m_quorum_base_block_index->GetBlockHash(),
                                 /*allowReSign=*/resign);
}
} // namespace instantsend
