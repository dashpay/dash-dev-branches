// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/manager.h>

#include <bls/bls.h>
#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainlock/handler.h>
#include <chainparams.h>
#include <dbwrapper.h>
#include <evo/deterministicmns.h>
#include <hash.h>
#include <kernel/notifications_interface.h>
#include <logging.h>
#include <node/blockstorage.h>
#include <pqattest/keystore.h>
#include <protocol.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>

#include <univalue.h>

#include <algorithm>

namespace pqattest {
namespace {

constexpr uint8_t DB_CERT{'c'};
constexpr uint8_t DB_BEST{'b'};
constexpr uint8_t DB_PRUNED_BELOW{'p'};
constexpr uint8_t DB_RULES{'r'};

//! Cycles for which Manager::GetInfo() says how many members were seen attesting
constexpr size_t PARTICIPATION_CYCLES{8};

/** What decides whether a certificate is valid, apart from the chain: a stored certificate
 *  was verified under these and is the lock only under these. A devnet or regtest node can be
 *  started again with others. */
uint256 CertificateRules(const uint256& chain_id, const Consensus::PQCLParams& params)
{
    return (HashWriter{} << std::string_view{"DashPQCL/certdb/v1"} << chain_id << params.scheme
                         << static_cast<uint8_t>(params.chainlocks.type) << params.chainlocks.size
                         << params.chainlocks.threshold << params.chainlocks.cycleLength << params.chainlocks.evoOnly)
        .GetHash();
}

//! An attestation this far above the tip names a block we cannot have: dropped unprocessed
constexpr int MAX_HEIGHT_AHEAD{3};
//! Attestations and their sets are kept this many blocks below the tip or the best certificate
constexpr int KEEP_ATTESTATION_DEPTH{4};
//! Certificates waiting for their block or its work block, across all peers. A certificate is as
//! large as the chain's quorum makes it, so this bounds memory at 16 of them.
constexpr size_t MAX_PENDING_CERTS{16};
//! Of which one peer may hold this many
constexpr size_t MAX_PENDING_CERTS_PER_PEER{2};
//! An object that waited this long for its block is forgotten: the header of a block that exists
//! arrives in seconds, and the best certificate is announced again with every connection
constexpr std::chrono::minutes MAX_PENDING_AGE{10};
//! Certificates kept in memory for getdata
constexpr int KEEP_CERTS_IN_MEMORY{8};

} // namespace

Manager::Manager(ChainstateManager& chainman, CDeterministicMNManager& dmnman, chainlock::Chainlocks& chainlocks,
                 const Options& options) :
    m_chainman{chainman},
    m_dmnman{dmnman},
    m_chainlocks{chainlocks},
    m_keep_certificates{options.keep_certificates},
    m_options{options},
    m_quorums{dmnman},
    m_chain_id{ChainId(chainman.GetConsensus())}
{
    if (options.wipe && !options.memory_only) {
        std::error_code ec;
        fs::remove_all(options.db_path, ec);
    }
}

CDBWrapper* Manager::OpenDb(bool create) const
{
    if (m_db) return m_db.get();
    // A node that has never stored a certificate has no database: with the deployment
    // inactive nothing is created in the data directory.
    if (!create && !m_options.memory_only && !fs::exists(m_options.db_path)) return nullptr;
    try {
        m_db = std::make_unique<CDBWrapper>(
            DBParams{.path = m_options.db_path, .cache_bytes = size_t{1} << 20, .memory_only = m_options.memory_only});
    } catch (const std::exception& e) {
        LogPrintf("pqattest::Manager::%s -- ERROR: cannot open %s: %s\n", __func__, fs::PathToString(m_options.db_path),
                  e.what());
        return nullptr;
    }
    return m_db.get();
}

Manager::~Manager() = default;

const CBlockIndex* Manager::LookupBlock(const uint256& hash) const
{
    return WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(hash));
}

Stages Manager::GetStages() const
{
    const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip())};
    return pqattest::GetStages(tip, m_chainman);
}

bool Manager::WorkBlockConnected(const Consensus::PQQuorumParams& params, const CBlockIndex* pindex, int height) const
{
    const int work_height{CycleHeight(params, height) - WORK_DEPTH};
    if (work_height < 0 || work_height > pindex->nHeight) return false;
    const CBlockIndex* const work_block{pindex->GetAncestor(work_height)};
    return work_block != nullptr && WITH_LOCK(::cs_main, return work_block->IsValid(BLOCK_VALID_SCRIPTS));
}

bool Manager::WorkBlockConnected(const CBlockIndex* pindex) const
{
    return WorkBlockConnected(m_chainman.GetConsensus().pqcl.chainlocks, pindex, pindex->nHeight);
}

bool Manager::IsSyncing() const { return m_chainman.IsInitialBlockDownload(); }

QuorumCPtr Manager::GetQuorum(const Consensus::PQQuorumParams& params, const CBlockIndex* pindex, int height) const
{
    // The masternode list of a block that was never connected here does not exist, and asking
    // for it would not say so: a header-only branch must not be judged by an empty list.
    if (pindex == nullptr || !WorkBlockConnected(params, pindex, height)) return nullptr;
    return m_quorums.GetQuorum(params, m_chainman.GetConsensus().pqcl.scheme, pindex, height);
}

QuorumCPtr Manager::GetQuorumForBlock(const CBlockIndex* pindex) const
{
    if (pindex == nullptr) return nullptr;
    return GetQuorum(m_chainman.GetConsensus().pqcl.chainlocks, pindex, pindex->nHeight);
}

void Manager::Start()
{
    const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip())};
    m_tip_height = tip ? tip->nHeight : -1;
    const Stages stages{pqattest::GetStages(tip, m_chainman)};
    m_chainlocks.SetCertificatesEnforced(tip != nullptr && stages.Enforced(tip->nHeight));

    CertCPtr best;
    {
        LOCK(m_mutex);
        int32_t best_height{-1};
        CChainLockCert cert;
        CDBWrapper* const db{OpenDb(/*create=*/false)};
        if (db == nullptr) return;
        // Certificates are loaded as verified. They were, under the rules this database was
        // written under: under other rules they are not this chain's, and none is taken over.
        uint256 rules;
        if (!db->Read(DB_RULES, rules) || rules != CertificateRules(m_chain_id, m_chainman.GetConsensus().pqcl)) {
            LogPrintf("pqattest::Manager::%s -- the stored certificates were verified under other parameters of the "
                      "deployment, or by a build that kept no record of them, and are discarded\n",
                      __func__);
            m_db.reset();
            if (!m_options.memory_only) {
                std::error_code ec;
                fs::remove_all(m_options.db_path, ec);
            }
            return;
        }
        if (!db->Read(DB_BEST, best_height) || !db->Read(std::make_pair(DB_CERT, best_height), cert)) return;
        best = std::make_shared<const CChainLockCert>(std::move(cert));
    }
    // What is on disk was verified when it was stored. Its block may be one this node was still
    // waiting for when it stopped: it is the lock all the same, and without it the node would
    // come back holding no lock at all and take a lower certificate for the best.
    const CBlockIndex* const pindex{LookupBlock(best->blockHash)};
    if (pindex != nullptr && pindex->nHeight != best->nHeight) return;
    {
        LOCK(m_mutex);
        m_best_cert = best;
        m_certs.emplace(best->GetInvId(), best);
    }
    LogPrintf("pqattest::Manager::%s -- loaded best certificate %s\n", __func__, best->ToString());
    EnforceIfDue(*best, pindex);
}

void Manager::EnforceIfDue(const CChainLockCert& cert, const CBlockIndex* pindex) const
{
    if (m_clhandler == nullptr || !GetStages().Enforced(cert.nHeight)) return;
    m_clhandler->ProcessCertificateLock(chainlock::ChainLockSig{cert.nHeight, cert.blockHash, CBLSSignature{}},
                                        cert.GetHash(), pindex);
}

void Manager::CheckReplacedLock(const CBlockIndex* best_index)
{
    if (!m_replaced_lock || best_index == nullptr) return;
    const CBlockIndex* const below{best_index->GetAncestor(m_replaced_lock->nHeight)};
    if (below == nullptr || below->GetBlockHash() != m_replaced_lock->blockHash) {
        ++m_displaced_locks;
        LogPrintf("pqattest::Manager::%s -- CONFLICTING CERTIFICATES: %s is locked and %s is not its ancestor\n",
                  __func__, m_best_cert->ToString(), m_replaced_lock->ToString());
        // A block that was reported as ChainLocked no longer is. Whoever acted on that has to
        // hear of it where warnings are read: the RPCs that carry them, the GUI, and the command
        // of -alertnotify (which the node runs for the first warning of a run).
        m_chainman.GetNotifications().warning(Untranslated(
            strprintf("A ChainLock was displaced: block %s at height %d was locked by a certificate and "
                      "is not on the chain of the certificate at height %d. Transactions in it may have "
                      "been reorganised out.",
                      m_replaced_lock->blockHash.ToString(), m_replaced_lock->nHeight, m_best_cert->nHeight)));
    }
    m_replaced_lock = nullptr;
}

void Manager::AddPending(Pending&& pending)
{
    // A peer can make this node wait for blocks that do not exist. The room it can take is a
    // share of a total that follows from the chain's quorum size, it displaces its own waiting
    // objects first, and certificates and attestations do not compete for room.
    const bool is_cert{pending.cert != nullptr};
    const size_t quorum_size{static_cast<size_t>(m_chainman.GetConsensus().pqcl.chainlocks.size)};
    const size_t max_total{is_cert ? MAX_PENDING_CERTS : std::max<size_t>(2 * quorum_size, 16)};
    const size_t max_per_peer{is_cert ? MAX_PENDING_CERTS_PER_PEER : std::max<size_t>(quorum_size / 4, 4)};
    const auto same_kind = [&](const Pending& other) { return (other.cert != nullptr) == is_cert; };
    const auto from_peer = [&](const Pending& other) { return same_kind(other) && other.from == pending.from; };

    pending.added = GetTime<std::chrono::seconds>();
    DropAgedPending(pending.added);
    if (pending.from != -1 && static_cast<size_t>(std::ranges::count_if(m_pending, from_peer)) >= max_per_peer) {
        m_pending.erase(std::ranges::find_if(m_pending, from_peer));
    }
    if (static_cast<size_t>(std::ranges::count_if(m_pending, same_kind)) >= max_total) {
        // The oldest from a peer that chose this node goes first. What the peers this node chose
        // make it wait for is displaced only by more of the same: a number of fresh inbound
        // connections does not flush it.
        auto victim{
            std::ranges::find_if(m_pending, [&](const Pending& other) { return same_kind(other) && !other.outbound; })};
        if (victim == m_pending.end()) {
            if (!pending.outbound) return;
            victim = std::ranges::find_if(m_pending, same_kind);
        }
        m_pending.erase(victim);
    }
    m_pending.push_back(std::move(pending));
}

void Manager::DropAgedPending(std::chrono::seconds now)
{
    std::erase_if(m_pending, [&](const Pending& pending) { return now - pending.added > MAX_PENDING_AGE; });
}

void Manager::WriteCertificate(const CChainLockCert& cert)
{
    // A certificate that cannot be stored still locks its block for as long as this process
    // runs. The disk is the environment's to fail: say so and go on.
    try {
        CDBWrapper* const db{OpenDb(/*create=*/true)};
        if (db == nullptr) return;
        CDBBatch batch{*db};
        batch.Write(std::make_pair(DB_CERT, cert.nHeight), cert);
        batch.Write(DB_BEST, cert.nHeight);
        batch.Write(DB_RULES, CertificateRules(m_chain_id, m_chainman.GetConsensus().pqcl));
        if (m_keep_certificates > 0) {
            // Nothing is stored below the first certificate this database gets.
            int32_t pruned_below{cert.nHeight};
            db->Read(DB_PRUNED_BELOW, pruned_below);
            const int32_t keep_from{cert.nHeight - m_keep_certificates};
            // Bounded per call, so that a long gap is worked off over several certificates.
            for (int i = 0; i < 64 && pruned_below < keep_from; ++i, ++pruned_below) {
                batch.Erase(std::make_pair(DB_CERT, pruned_below));
            }
            batch.Write(DB_PRUNED_BELOW, pruned_below);
        }
        // Synced: after a restart the lock must still be there to be enforced.
        db->WriteBatch(batch, /*fSync=*/true);
    } catch (const std::exception& e) {
        LogPrintf("pqattest::Manager::%s -- ERROR: certificate for height %d not stored: %s\n", __func__, cert.nHeight,
                  e.what());
    }
}

void Manager::Prune(int tip_height)
{
    // By the tip alone: while no certificate forms, what was collected for blocks left behind
    // must still go.
    const int best_height{m_best_cert ? m_best_cert->nHeight : -1};
    const int keep_from{tip_height - KEEP_ATTESTATION_DEPTH};
    std::erase_if(m_sets, [&](const auto& entry) { return entry.first.height < keep_from; });
    std::erase_if(m_attestations, [&](const auto& entry) { return entry.second.nHeight < keep_from; });
    std::erase_if(m_member_votes, [&](const auto& entry) { return entry.first.first < keep_from; });
    std::erase_if(m_seen, [&](const auto& entry) { return entry.second < keep_from; });
    std::erase_if(m_certs, [&](const auto& entry) { return entry.second->nHeight < best_height - KEEP_CERTS_IN_MEMORY; });
    // A waiting certificate may name a block far below this node's tip, on the branch this
    // node should be on: it goes when a certificate above it has been accepted, or with age.
    std::erase_if(m_pending, [&](const Pending& pending) {
        return pending.attestation ? pending.attestation->nHeight < keep_from : pending.cert->nHeight <= best_height;
    });
    DropAgedPending(GetTime<std::chrono::seconds>());
}

MessageProcessingResult Manager::ProcessAttestation(NodeId from, const CAttestation& attestation, bool outbound)
{
    const uint256 hash{attestation.GetInvId()};
    MessageProcessingResult ret;
    if (from != -1) ret.m_to_erase = CInv{MSG_PQCL_ATT, hash};

    if (!GetStages().Active(attestation.nHeight)) return ret;
    {
        LOCK(m_mutex);
        if (m_attestations.count(hash) != 0 || m_seen.count(hash) != 0) return ret;
        if (m_best_cert && attestation.nHeight <= m_best_cert->nHeight) {
            m_seen.emplace(hash, attestation.nHeight);
            return ret;
        }
    }
    // Neither far ahead nor of a block left behind: no certificate for it would be of use.
    if (attestation.nHeight > m_tip_height + MAX_HEIGHT_AHEAD ||
        attestation.nHeight < m_tip_height - KEEP_ATTESTATION_DEPTH) {
        return ret;
    }

    const auto invalid = [&](const std::string& why) {
        LogPrint(BCLog::PQCL, "pqattest::Manager::ProcessAttestation -- invalid %s: %s, peer=%d\n",
                 attestation.ToString(), why, from);
        if (from != -1) ret.m_error = MisbehavingError{INVALID_OBJECT_MISBEHAVIOR_SCORE, "invalid pqclatt"};
        return ret;
    };

    const CBlockIndex* const pindex{LookupBlock(attestation.blockHash)};
    if (pindex == nullptr) {
        LOCK(m_mutex);
        AddPending({from, attestation, nullptr, attestation.blockHash, {}, outbound || from == -1});
        return ret;
    }
    if (pindex->nHeight != attestation.nHeight) return invalid("height does not match the block");
    const QuorumCPtr quorum{GetQuorumForBlock(pindex)};
    // Without the masternode list of the work block there is nothing to judge the signature by.
    if (!quorum) return ret;
    if (!quorum->IsValid()) return invalid("no quorum in this cycle");
    int member{-1};
    if (const CertError error{VerifyAttestationMessage(attestation, *quorum, m_chain_id, member)}; error != CertError::OK) {
        return invalid(CertErrorString(error));
    }
    // A valid attestation by a key of this node that this node did not make: a second signer
    if (from != -1 && m_keystore != nullptr) {
        m_keystore->ObserveAttestation(quorum->members[member].key->GetId(), attestation.nHeight, attestation.blockHash);
    }

    CertCPtr assembled;
    {
        LOCK(m_mutex);
        if (m_attestations.count(hash) != 0) return ret;
        const auto [vote, first_vote]{
            m_member_votes.emplace(std::make_pair(attestation.nHeight, attestation.proTxHash), attestation.blockHash)};
        if (!first_vote && vote->second != attestation.blockHash) {
            ++m_equivocations;
            LogPrintf("pqattest::Manager::%s -- EQUIVOCATION: masternode %s attested %s and %s at height %d\n",
                      __func__, attestation.proTxHash.ToString(), vote->second.ToString(),
                      attestation.blockHash.ToString(), attestation.nHeight);
        }
        AttestationSet& set{m_sets[BlockKey{attestation.nHeight, attestation.blockHash}]};
        if (!set.quorum) set.quorum = quorum;
        // Who of a cycle's quorum was seen attesting at all. Attestations of a block are not
        // taken any more once it has its certificate, so a member is missed in one block and
        // not in a cycle of them unless it does not attest.
        auto& seen_members{m_participation[quorum->cycleHeight]};
        if (seen_members.empty()) seen_members.assign(quorum->members.size(), false);
        if (static_cast<size_t>(member) < seen_members.size()) seen_members[member] = true;
        while (m_participation.size() > PARTICIPATION_CYCLES)
            m_participation.erase(m_participation.begin());
        if (!set.sigs.emplace(member, attestation.vchSig).second) return ret;
        m_attestations.emplace(hash, attestation);
        if (!set.certified && set.sigs.size() >= static_cast<size_t>(quorum->params.threshold) &&
            (!m_best_cert || attestation.nHeight > m_best_cert->nHeight)) {
            auto cert{std::make_shared<CChainLockCert>()};
            cert->scheme = quorum->scheme;
            cert->nHeight = attestation.nHeight;
            cert->blockHash = attestation.blockHash;
            cert->signers.assign(quorum->members.size(), false);
            for (const auto& [index, sig] : set.sigs) {
                cert->signers[index] = true;
                cert->sigs.push_back(sig);
            }
            set.certified = true;
            assembled = std::move(cert);
        }
    }
    LogPrint(BCLog::PQCL, "pqattest::Manager::%s -- accepted %s, member=%d, peer=%d\n", __func__,
             attestation.ToString(), member, from);
    ret.m_inventory.emplace_back(MSG_PQCL_ATT, hash);
    if (assembled) {
        // Every signature in it was verified on the way in.
        if (AcceptCertificate(assembled, /*verified=*/true, nullptr) == Outcome::ACCEPTED) {
            ret.m_inventory.emplace_back(MSG_PQCL_CERT, assembled->GetInvId());
        }
    }
    return ret;
}

Manager::Outcome Manager::AcceptCertificate(const CertCPtr& cert, bool verified, std::string* error)
{
    const uint256 cert_id{cert->GetInvId()};
    const auto result = [&](Outcome outcome, const std::string& why) {
        if (error != nullptr) *error = why;
        return outcome;
    };
    if (!GetStages().Active(cert->nHeight)) return result(Outcome::IGNORED, "pqcl is not active at this height");
    {
        LOCK(m_mutex);
        if (m_certs.count(cert_id) != 0) return result(Outcome::IGNORED, "already have a certificate for this block");
        if (m_best_cert && cert->nHeight <= m_best_cert->nHeight) {
            m_seen.emplace(cert_id, cert->nHeight);
            return result(Outcome::IGNORED, "not above the best certificate");
        }
    }
    const CBlockIndex* const pindex{LookupBlock(cert->blockHash)};
    if (pindex == nullptr) {
        // A block this node does not have. If it is on a branch that conflicts with this node's
        // lock, its header will never be accepted here, and a node that waited for it would
        // stay apart from the nodes that hold this certificate for good. The quorum of a height
        // does not depend on the block at that height, only on the work block: where this
        // node's chain has that, the certificate is judged by the quorum of this chain. A
        // branch that left below the work block has another quorum, and its certificate waits.
        const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip())};
        const QuorumCPtr quorum{verified || tip == nullptr
                                    ? nullptr
                                    : GetQuorum(m_chainman.GetConsensus().pqcl.chainlocks, tip, cert->nHeight)};
        if (!quorum || !quorum->IsValid() || pqattest::VerifyCertificate(*cert, *quorum, m_chain_id) != CertError::OK) {
            return result(Outcome::PENDING, "block not known yet");
        }
    } else if (pindex->nHeight != cert->nHeight) {
        return result(Outcome::INVALID, "height does not match the block");
    } else if (!verified) {
        const QuorumCPtr quorum{GetQuorumForBlock(pindex)};
        if (!quorum) {
            // A branch this node has not connected up to the work block yet, or a list it does not keep,
            // or a height before any work block
            const bool can_wait{!WorkBlockConnected(pindex) &&
                                CycleHeight(m_chainman.GetConsensus().pqcl.chainlocks, pindex->nHeight) >= WORK_DEPTH};
            return result(can_wait ? Outcome::PENDING : Outcome::IGNORED,
                          "masternode list of the work block is not available");
        }
        if (const CertError cert_error{pqattest::VerifyCertificate(*cert, *quorum, m_chain_id)};
            cert_error != CertError::OK) {
            return result(Outcome::INVALID, CertErrorString(cert_error));
        }
    }
    {
        LOCK(m_mutex);
        if (m_best_cert && cert->nHeight <= m_best_cert->nHeight) {
            return result(Outcome::IGNORED, "not above the best certificate");
        }
        // The higher certificate wins on every node, so that all end on one chain. If it is not
        // on the chain of the one it replaces, a locked block is given up: that takes members
        // who attested both chains, and is recorded once the new block's ancestors are known.
        // The ChainLock handler lets the headers of such a branch in and reconsiders them.
        if (m_best_cert && !m_replaced_lock) m_replaced_lock = m_best_cert;
        m_best_cert = cert;
        CheckReplacedLock(pindex);
        m_certs.emplace(cert_id, cert);
        WriteCertificate(*cert);
    }
    LogPrint(BCLog::PQCL, "pqattest::Manager::%s -- new best certificate %s, hash=%s\n", __func__, cert->ToString(),
             cert->GetHash().ToString());
    EnforceIfDue(*cert, pindex);
    return result(Outcome::ACCEPTED, "");
}

MessageProcessingResult Manager::ProcessCertificate(NodeId from, const CChainLockCert& cert, std::string* error,
                                                    bool outbound)
{
    const uint256 hash{cert.GetInvId()};
    MessageProcessingResult ret;
    if (from != -1) ret.m_to_erase = CInv{MSG_PQCL_CERT, hash};
    if (WITH_LOCK(m_mutex, return m_seen.count(hash) != 0)) {
        if (error != nullptr) *error = "already seen";
        return ret;
    }
    const Consensus::PQCLParams& params{m_chainman.GetConsensus().pqcl};
    if (GetStages().Active(cert.nHeight) &&
        (cert.scheme != params.scheme || cert.signers.size() != static_cast<size_t>(params.chainlocks.size))) {
        // What a certificate of this chain looks like does not depend on its block: one of another
        // shape is not kept waiting for one.
        LogPrint(BCLog::PQCL, "pqattest::Manager::%s -- %s is not a certificate of this chain's quorum, peer=%d\n",
                 __func__, cert.ToString(), from);
        if (from != -1) ret.m_error = MisbehavingError{INVALID_OBJECT_MISBEHAVIOR_SCORE, "invalid pqclcert"};
        if (error != nullptr) *error = "not a certificate of this chain's quorum";
        return ret;
    }
    const int best_header{WITH_LOCK(::cs_main, return m_chainman.m_best_header ? m_chainman.m_best_header->nHeight : 0)};
    if (cert.nHeight > std::max(best_header, m_tip_height.load()) + MAX_HEIGHT_AHEAD) {
        if (error != nullptr) *error = "far above every block this node knows of";
        return ret;
    }
    const auto shared{std::make_shared<const CChainLockCert>(cert)};
    std::string why;
    switch (AcceptCertificate(shared, /*verified=*/false, &why)) {
    case Outcome::ACCEPTED:
        ret.m_inventory.emplace_back(MSG_PQCL_CERT, hash);
        break;
    case Outcome::PENDING: {
        LOCK(m_mutex);
        AddPending({from, std::nullopt, shared, cert.blockHash, {}, outbound || from == -1});
        break;
    }
    case Outcome::INVALID:
        LogPrint(BCLog::PQCL, "pqattest::Manager::%s -- invalid %s: %s, peer=%d\n", __func__, cert.ToString(), why, from);
        if (from != -1) ret.m_error = MisbehavingError{INVALID_OBJECT_MISBEHAVIOR_SCORE, "invalid pqclcert"};
        break;
    case Outcome::IGNORED:
        break;
    }
    if (error != nullptr) *error = why;
    return ret;
}

bool Manager::VerifyCertificate(const CChainLockCert& cert, std::string& error) const
{
    if (!GetStages().Active(cert.nHeight)) {
        error = "pqcl is not active at this height";
        return false;
    }
    const CBlockIndex* const pindex{LookupBlock(cert.blockHash)};
    if (pindex == nullptr) {
        error = "block not known";
        return false;
    }
    if (pindex->nHeight != cert.nHeight) {
        error = "height does not match the block";
        return false;
    }
    const QuorumCPtr quorum{GetQuorumForBlock(pindex)};
    if (!quorum) {
        error = "masternode list of the work block is not available";
        return false;
    }
    const CertError cert_error{pqattest::VerifyCertificate(cert, *quorum, m_chain_id)};
    error = cert_error == CertError::OK ? "" : CertErrorString(cert_error);
    return cert_error == CertError::OK;
}

std::vector<CAttestationKey> Manager::GetKeys(const std::vector<uint256>& key_ids) const
{
    std::vector<CAttestationKey> keys;
    if (!GetStages().Active(m_tip_height)) return keys;
    const std::set<uint256> wanted(key_ids.begin(), key_ids.end());
    const auto visit = [&](const CDeterministicMN& dmn) {
        for (const auto& key : dmn.pdmnState->attKeys.Keys()) {
            if (wanted.count(key->GetId()) != 0) keys.push_back(*key);
        }
    };
    m_dmnman.GetListAtChainTip().ForEachListedMN(visit);
    return keys;
}

bool Manager::AlreadyHave(const CInv& inv) const
{
    LOCK(m_mutex);
    if (m_seen.count(inv.hash) != 0) return true;
    if (inv.type == MSG_PQCL_ATT) return m_attestations.count(inv.hash) != 0;
    if (inv.type == MSG_PQCL_CERT) return m_certs.count(inv.hash) != 0;
    return false;
}

std::optional<CAttestation> Manager::GetAttestation(const uint256& hash) const
{
    LOCK(m_mutex);
    const auto it{m_attestations.find(hash)};
    return it == m_attestations.end() ? std::nullopt : std::make_optional(it->second);
}

CertCPtr Manager::GetCertificateById(const uint256& id) const
{
    LOCK(m_mutex);
    const auto it{m_certs.find(id)};
    return it == m_certs.end() ? nullptr : it->second;
}

CertCPtr Manager::GetCertificate(const uint256& hash) const
{
    LOCK(m_mutex);
    for (const auto& [_, cert] : m_certs) {
        if (cert->GetHash() == hash) return cert;
    }
    return nullptr;
}

CertCPtr Manager::GetBestCertificate() const
{
    LOCK(m_mutex);
    return m_best_cert;
}

CertCPtr Manager::GetCertificateForHeight(int height) const
{
    LOCK(m_mutex);
    if (m_best_cert && m_best_cert->nHeight == height) return m_best_cert;
    CChainLockCert cert;
    CDBWrapper* const db{OpenDb(/*create=*/false)};
    if (db == nullptr || !db->Read(std::make_pair(DB_CERT, int32_t{height}), cert)) return nullptr;
    return std::make_shared<const CChainLockCert>(std::move(cert));
}

CertCPtr Manager::GetCertificateForBlock(int height, const uint256& block_hash) const
{
    const CertCPtr cert{GetCertificateForHeight(height)};
    return cert && cert->blockHash == block_hash ? cert : nullptr;
}

std::vector<std::pair<NodeId, MessageProcessingResult>> Manager::UpdatedBlockTip(const CBlockIndex* tip)
{
    std::vector<std::pair<NodeId, MessageProcessingResult>> results;
    if (tip == nullptr) return results;
    m_tip_height = tip->nHeight;
    const bool enforced{pqattest::GetStages(tip, m_chainman).Enforced(tip->nHeight)};
    m_chainlocks.SetCertificatesEnforced(enforced);
    const CertCPtr best { WITH_LOCK(m_mutex, Prune(tip->nHeight); return m_best_cert) };
    if (best) {
        const CBlockIndex* const best_index{LookupBlock(best->blockHash)};
        LOCK(m_mutex);
        if (m_best_cert == best) CheckReplacedLock(best_index);
    }
    // A certificate at or above the enforcement height is handed over as the lock when it is
    // accepted, and the handler keeps it whatever the spork does. This hands it over where it
    // was not: it was accepted or loaded at a tip that did not tell the stages.
    if (best && m_chainlocks.GetBestChainLockHeight() < best->nHeight) {
        if (const CBlockIndex* const pindex{LookupBlock(best->blockHash)}) EnforceIfDue(*best, pindex);
    }
    return RetryPending();
}

bool Manager::HasPending(const uint256& block_hash) const
{
    LOCK(m_mutex);
    return std::ranges::any_of(m_pending, [&](const Pending& pending) { return pending.block_hash == block_hash; });
}

std::vector<std::pair<NodeId, MessageProcessingResult>> Manager::RetryPending()
{
    std::vector<std::pair<NodeId, MessageProcessingResult>> results;
    std::deque<Pending> pending_objects;
    WITH_LOCK(m_mutex, pending_objects.swap(m_pending));
    if (pending_objects.empty()) return results;
    std::deque<Pending> ready;
    std::deque<Pending> waiting;
    for (auto& pending : pending_objects) {
        const CBlockIndex* const pindex{LookupBlock(pending.block_hash)};
        (pindex != nullptr && WorkBlockConnected(pindex) ? ready : waiting).push_back(std::move(pending));
    }
    if (!waiting.empty()) {
        LOCK(m_mutex);
        // What arrived in between is newer than what was taken out, and was admitted next to
        // nothing: it is admitted again, next to what still waits
        std::deque<Pending> arrived;
        arrived.swap(m_pending);
        m_pending = std::move(waiting);
        for (auto& pending : arrived)
            AddPending(std::move(pending));
    }
    for (const auto& pending : ready) {
        results.emplace_back(pending.from,
                             pending.attestation
                                 ? ProcessAttestation(pending.from, *pending.attestation, pending.outbound)
                                 : ProcessCertificate(pending.from, *pending.cert, nullptr, pending.outbound));
    }
    return results;
}

UniValue Manager::GetInfo() const
{
    LOCK(m_mutex);
    UniValue obj{UniValue::VOBJ};
    if (m_best_cert) {
        obj.pushKV("bestCertificate", m_best_cert->ToJson());
    }
    obj.pushKV("attestationSets", static_cast<uint64_t>(m_sets.size()));
    obj.pushKV("attestations", static_cast<uint64_t>(m_attestations.size()));
    obj.pushKV("pending", static_cast<uint64_t>(m_pending.size()));
    obj.pushKV("equivocations", m_equivocations);
    obj.pushKV("displacedLocks", m_displaced_locks);
    UniValue participation{UniValue::VARR};
    for (const auto& [cycle_height, seen_members] : m_participation) {
        UniValue cycle{UniValue::VOBJ};
        cycle.pushKV("cycleHeight", cycle_height);
        cycle.pushKV("members", static_cast<uint64_t>(seen_members.size()));
        cycle.pushKV("attested", static_cast<uint64_t>(std::ranges::count(seen_members, true)));
        participation.push_back(cycle);
    }
    obj.pushKV("participation", participation);
    return obj;
}

} // namespace pqattest
