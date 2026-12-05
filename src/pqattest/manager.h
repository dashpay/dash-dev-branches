// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_MANAGER_H
#define BITCOIN_PQATTEST_MANAGER_H

#include <msg_result.h>
#include <net_types.h>
#include <pqattest/certificate.h>
#include <pqattest/deployment.h>
#include <pqattest/quorum.h>
#include <sync.h>
#include <uint256.h>
#include <util/fs.h>

#include <atomic>
#include <chrono>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

class CBlockIndex;
class CDBWrapper;
class CDeterministicMNManager;
class CInv;
class ChainstateManager;
class UniValue;
namespace chainlock {
class ChainlockHandler;
class Chainlocks;
} // namespace chainlock

namespace pqattest {

class KeyStore;

using CertCPtr = std::shared_ptr<const CChainLockCert>;

//! Default of -pqclkeepcerts: one day of blocks
inline constexpr int DEFAULT_KEEP_CERTIFICATES{576};

/** Misbehaviour score for an attestation or certificate that is provably
 *  invalid on the chain it names: five of them discourage the peer. */
inline constexpr int INVALID_OBJECT_MISBEHAVIOR_SCORE{20};

/** Collects attestations, assembles and verifies ChainLock certificates,
 *  stores them, and hands the lock to fork choice once certificates are
 *  enforced. Runs on every node; only masternodes with keys attest (Signer). */
class Manager
{
public:
    struct Options {
        fs::path db_path;
        bool memory_only{false};
        bool wipe{false};
        //! Certificates kept on disk below the best one; 0 keeps all
        int keep_certificates{DEFAULT_KEEP_CERTIFICATES};
    };

    Manager(ChainstateManager& chainman, CDeterministicMNManager& dmnman, chainlock::Chainlocks& chainlocks,
            const Options& options);
    ~Manager();

    /** The handler is created after this object; without one, certificates are
     *  verified and stored but never enforced. */
    void SetChainlockHandler(chainlock::ChainlockHandler* handler) { m_clhandler = handler; }
    /** This node's keys, which are told of every valid attestation a peer sends under one of them. */
    void SetKeyStore(KeyStore* keystore) { m_keystore = keystore; }

    /** Loads the stored best certificate and, if certificates are enforced at
     *  its height, restores the ChainLock. Call once the chain is loaded. */
    void Start() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Whether this node is still downloading the chain. */
    [[nodiscard]] bool IsSyncing() const;
    /** Stage heights on the active chain. */
    [[nodiscard]] Stages GetStages() const;
    /** The ChainLock quorum that attests the block `pindex`, null if it cannot be computed here. */
    [[nodiscard]] QuorumCPtr GetQuorumForBlock(const CBlockIndex* pindex) const;
    /** A quorum of any attestation quorum type for `height` on the chain of `pindex`. */
    [[nodiscard]] QuorumCPtr GetQuorum(const Consensus::PQQuorumParams& params, const CBlockIndex* pindex, int height) const;

    /** An attestation from a peer, or from this node's signer with from == -1. `outbound` says
     *  that this node chose the peer: what such a peer makes this node wait for is not pushed
     *  out by peers that chose this node. */
    [[nodiscard]] MessageProcessingResult ProcessAttestation(NodeId from, const CAttestation& attestation,
                                                             bool outbound = false) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** A certificate from a peer, or from RPC with from == -1. `error` receives
     *  why a certificate was not accepted, for RPC. */
    [[nodiscard]] MessageProcessingResult ProcessCertificate(NodeId from, const CChainLockCert& cert,
                                                             std::string* error = nullptr, bool outbound = false)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Verifies a certificate without storing it. */
    [[nodiscard]] bool VerifyCertificate(const CChainLockCert& cert, std::string& error) const;

    /** The registered keys with these ids at the tip, for a client that has their ids from a
     *  simplified masternode list. */
    [[nodiscard]] std::vector<CAttestationKey> GetKeys(const std::vector<uint256>& key_ids) const;
    [[nodiscard]] bool AlreadyHave(const CInv& inv) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] std::optional<CAttestation> GetAttestation(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** A recent certificate by the id it is announced under (CertificateInvId). */
    [[nodiscard]] CertCPtr GetCertificateById(const uint256& id) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** A recent certificate by the hash of its serialization. */
    [[nodiscard]] CertCPtr GetCertificate(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] CertCPtr GetBestCertificate() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] CertCPtr GetCertificateForHeight(int height) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** The certificate that locks exactly this block, from memory or disk. */
    [[nodiscard]] CertCPtr GetCertificateForBlock(int height, const uint256& block_hash) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** New tip: forgets what is no longer needed and processes the attestations and
     *  certificates that named a block before it was known. Returns their results
     *  with the peer each came from. */
    [[nodiscard]] std::vector<std::pair<NodeId, MessageProcessingResult>> UpdatedBlockTip(const CBlockIndex* tip)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Whether an attestation or certificate is waiting for this block to become known. */
    [[nodiscard]] bool HasPending(const uint256& block_hash) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Processes the attestations and certificates whose block has become known since they arrived. */
    [[nodiscard]] std::vector<std::pair<NodeId, MessageProcessingResult>> RetryPending()
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    [[nodiscard]] UniValue GetInfo() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    struct AttestationSet {
        QuorumCPtr quorum;
        //! Signature of each member that attested, by member index
        std::map<int, std::vector<uint8_t>> sigs;
        bool certified{false};
    };
    struct BlockKey {
        int height;
        uint256 hash;
        friend bool operator<(const BlockKey& a, const BlockKey& b)
        {
            return a.height != b.height ? a.height < b.height : a.hash < b.hash;
        }
    };
    struct Pending {
        NodeId from;
        std::optional<CAttestation> attestation;
        CertCPtr cert;
        uint256 block_hash;
        std::chrono::seconds added;
        //! From a peer this node connected to, or from this node itself
        bool outbound{false};
    };

    enum class Outcome {
        ACCEPTED,
        IGNORED,
        PENDING,
        INVALID
    };
    Outcome AcceptCertificate(const CertCPtr& cert, bool verified, std::string* error) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void EnforceIfDue(const CChainLockCert& cert, const CBlockIndex* pindex) const;
    /** Counts the lock that the best certificate replaced as displaced if it is not on the best
     *  certificate's chain. Waits while the best certificate's block is not known. */
    void CheckReplacedLock(const CBlockIndex* best_index) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void AddPending(Pending&& pending) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void DropAgedPending(std::chrono::seconds now) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void WriteCertificate(const CChainLockCert& cert) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void Prune(int tip_height) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    /** The certificate database, or null if there is none and `create` is false. */
    CDBWrapper* OpenDb(bool create) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    [[nodiscard]] const CBlockIndex* LookupBlock(const uint256& hash) const;
    /** Whether the block that selects the quorum of `pindex` has been connected here, so
     *  that its masternode list exists unless this node does not keep it. */
    [[nodiscard]] bool WorkBlockConnected(const CBlockIndex* pindex) const;
    [[nodiscard]] bool WorkBlockConnected(const Consensus::PQQuorumParams& params, const CBlockIndex* pindex,
                                          int height) const;

    ChainstateManager& m_chainman;
    CDeterministicMNManager& m_dmnman;
    chainlock::Chainlocks& m_chainlocks;
    chainlock::ChainlockHandler* m_clhandler{nullptr};
    KeyStore* m_keystore{nullptr};
    const int m_keep_certificates;
    const Options m_options;
    QuorumManager m_quorums;
    const uint256 m_chain_id;

    mutable Mutex m_mutex;
    //! Opened when first needed, see OpenDb()
    mutable std::unique_ptr<CDBWrapper> m_db GUARDED_BY(m_mutex);
    CertCPtr m_best_cert GUARDED_BY(m_mutex);
    //! Recent certificates by inventory id, for getdata
    std::map<uint256, CertCPtr> m_certs GUARDED_BY(m_mutex);
    std::map<BlockKey, AttestationSet> m_sets GUARDED_BY(m_mutex);
    //! Recent attestations by inventory id, for getdata and for AlreadyHave
    std::map<uint256, CAttestation> m_attestations GUARDED_BY(m_mutex);
    //! Which block each member attested at each height: a second block is equivocation
    std::map<std::pair<int, uint256>, uint256> m_member_votes GUARDED_BY(m_mutex);
    //! Inventory ids of objects that are stale, so they are not requested again. An object that
    //! was invalid is not here: its id also names the valid object another peer may have.
    std::map<uint256, int> m_seen GUARDED_BY(m_mutex);
    //! Objects that name a block this node does not know yet
    std::deque<Pending> m_pending GUARDED_BY(m_mutex);
    //! For the last cycles, by cycle height: which members of the quorum this node saw attest
    std::map<int, std::vector<bool>> m_participation GUARDED_BY(m_mutex);
    uint64_t m_equivocations GUARDED_BY(m_mutex){0};
    //! Times a certificate replaced the best one without being on its chain
    uint64_t m_displaced_locks GUARDED_BY(m_mutex){0};
    //! The best certificate before the current one, until it is known whether it was displaced
    CertCPtr m_replaced_lock GUARDED_BY(m_mutex);
    std::atomic<int> m_tip_height{-1};
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_MANAGER_H
