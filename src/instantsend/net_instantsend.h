// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
#define BITCOIN_INSTANTSEND_NET_INSTANTSEND_H

#include <net_processing.h>
#include <sync.h>
#include <util/threadinterrupt.h>
#include <validationinterface.h>

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <thread>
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

    void WorkThreadMain() EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);

protected:
    // -- CValidationInterface
    void SynchronousUpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork,
                                    bool fInitialDownload) override;
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);
    void TransactionAddedToMempool(const CTransactionRef&, int64_t, uint64_t mempool_sequence) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);
    void TransactionRemovedFromMempool(const CTransactionRef& ptx, MemPoolRemovalReason reason,
                                       uint64_t mempool_sequence) override;
    void BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);
    void BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected) override;
    void NotifyChainLock(const CBlockIndex* pindex, const std::shared_ptr<const chainlock::ChainLockSig>& clsig) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);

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
        const std::vector<instantsend::PendingISLockEntry>& pend) EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);

    void ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
        EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);
    void ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);
    void RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock);
    /** Forgets each stored lock that keeps `tx` from being locked and binds nothing under the best
     *  ChainLock (see instantsend::LockStanding) */
    void ForgetLocksThatBindNothingUnderChainLock(const CTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);

    Uint256HashSet ProcessPendingInstantSendLocks(
        const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
        const std::vector<instantsend::PendingISLockEntry>& pend) EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);

    void ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock);

    void TruncateRecoveredSigsForInputs(const instantsend::InstantSendLock& islock);
    //! (one at a time: a vote it erases is checked to be for the forgotten transaction first)
    void ReleaseInputs(const std::vector<instantsend::InstantSendLockPtr>& forgotten) EXCLUSIVE_LOCKS_REQUIRED(m_held_mutex);
    //! Whether the transaction is in a block of the active chain (with -txindex, as masternodes have)
    [[nodiscard]] bool IsMinedInActiveChain(const uint256& txid) const;
    /** At a ChainLock, or with ChainLocks off at the block nInstantSendKeepLock deep: forgets the
     *  locks a block spent past that bind nothing under it, and tries again what such locks held
     *  back */
    void ReleaseLocksAtFinalBlock() EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);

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
    /** The decision to hold a lock that arrives and the ChainLock's queuing of the held locks run
     *  one at a time: no lock is held after the ChainLock that would have released it. So do the
     *  releases of what was signed for forgotten locks. */
    Mutex m_held_mutex;
    //! Locks held back while a stored lock that binds nothing at the tip names one of their inputs
    std::map<uint256, std::pair<NodeId, instantsend::InstantSendLockPtr>> m_held_for_chainlock GUARDED_BY(m_held_mutex);
    //! Locks a connected block spent an input of otherwise, as it may where they bind nothing
    std::map<uint256, instantsend::InstantSendLockPtr> m_spent_past GUARDED_BY(m_held_mutex);

    std::thread workThread;
    CThreadInterrupt workInterrupt;
};

#endif // BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
