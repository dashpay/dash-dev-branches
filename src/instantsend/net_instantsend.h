// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
#define BITCOIN_INSTANTSEND_NET_INSTANTSEND_H

#include <instantsend/instantsend.h>
#include <net_processing.h>
#include <util/threadinterrupt.h>
#include <validationinterface.h>

#include <memory>
#include <optional>
#include <thread>
#include <utility>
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
    void ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv) override;

    void Start() override;
    void Stop() override;
    void Interrupt() override { workInterrupt(); };

    void WorkThreadMain();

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
    /**
     * Whether a lock that came without its transaction names nothing this node sees: every
     * output it names is gone from the chain, no transaction that could make one is in the
     * mempool or has a lock here that itself names something the node sees, and no
     * transaction that the node tracks as unlocked, in the mempool or in a block without a
     * ChainLock, spends one. Then the outputs are spent under a ChainLock, by the lock's own
     * transaction, long mined, or by another; or they are not made yet. A node tells this
     * without an index of transactions.
     */
    bool NamesNothingThisNodeSees(const instantsend::InstantSendLock& islock) const;
    //! Whether ECDSA is retired for this block: the rule the block was judged by when it was connected
    bool IsEcdsaRetiredFor(const CBlockIndex& block) const;
    /**
     * Whether a block of the chain from before the retirement, without a ChainLock, holds
     * another spend of an output that the lock names. Such a block was judged by the rule of
     * before the retirement, and is held against the lock by that rule whenever the lock comes.
     */
    bool SpentInBlockBeforeRetirement(const instantsend::InstantSendLock& islock) const;
    void TransactionRemovedFromMempool(const CTransactionRef& ptx, MemPoolRemovalReason reason,
                                       uint64_t mempool_sequence) override;
    void BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex) override;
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
    Uint256HashSet ApplyVerificationResults(
        const Consensus::LLMQParams& llmq_params, bool ban,
        BatchVerificationData& data,
        const std::vector<instantsend::PendingISLockEntry>& pend);

    void ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process);
    void ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock);
    void RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock);

    Uint256HashSet ProcessPendingInstantSendLocks(
        const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
        const std::vector<instantsend::PendingISLockEntry>& pend);

    void ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock, bool without_record, bool holds_no_block_after);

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
