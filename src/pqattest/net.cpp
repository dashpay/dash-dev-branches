// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/net.h>

#include <logging.h>
#include <net.h>
#include <netmessagemaker.h>
#include <pqattest/manager.h>
#include <protocol.h>
#include <scheduler.h>
#include <streams.h>
#include <validation.h>

namespace pqattest {

void NetPQCL::Start() { RegisterValidationInterface(this); }

void NetPQCL::Stop() { UnregisterValidationInterface(this); }

void NetPQCL::PostProcess(NodeId from, MessageProcessingResult&& result)
{
    if (result.m_error && from != -1) {
        m_peer_manager->PeerMisbehaving(from, result.m_error->score, result.m_error->message);
    }
    if (result.m_to_erase && from != -1) {
        WITH_LOCK(::cs_main, m_peer_manager->PeerEraseObjectRequest(from, *result.m_to_erase));
    }
    for (const CInv& inv : result.m_inventory) {
        // Accepted: nobody needs to be asked for it anymore, and everybody may want it.
        WITH_LOCK(::cs_main, m_peer_manager->PeerForgetObjectRequest(inv));
        m_peer_manager->PeerRelayInv(inv);
    }
}

void NetPQCL::ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv)
{
    const bool is_attestation{msg_type == NetMsgType::PQCLATT};
    const bool is_key_request{msg_type == NetMsgType::GETATTKEYS};
    if (!is_attestation && !is_key_request && msg_type != NetMsgType::PQCLCERT) return;
    // Until the deployment is active these are message types this node does not know: not read,
    // not answered and not held against the sender, as before they existed.
    if (m_manager.GetStages().activation == Stages::NEVER) return;

    if (is_key_request) {
        std::vector<uint256> key_ids;
        vRecv >> key_ids;
        if (!vRecv.empty()) throw std::ios_base::failure("trailing data after " + msg_type);
        if (key_ids.size() > MAX_KEYS_PER_REQUEST) {
            m_peer_manager->PeerMisbehaving(pfrom.GetId(), UNREQUESTED_OBJECT_MISBEHAVIOR_SCORE, "oversized getattkeys");
            return;
        }
        m_connman.PushMessage(&pfrom, NetMsg::Make(NetMsgType::ATTKEYS, m_manager.GetKeys(key_ids)));
        return;
    }

    // Both deserializers bound every length they read; a message that does not parse is
    // handled by the caller like any other malformed message.
    CAttestation attestation;
    CChainLockCert cert;
    uint256 hash;
    if (is_attestation) {
        vRecv >> attestation;
        hash = attestation.GetInvId();
    } else {
        vRecv >> cert;
        hash = cert.GetInvId();
    }
    if (!vRecv.empty()) throw std::ios_base::failure("trailing data after " + msg_type);
    const CInv inv{is_attestation ? MSG_PQCL_ATT : MSG_PQCL_CERT, hash};
    if (WITH_LOCK(::cs_main, return m_peer_manager->PeerConsumeGetDataResponse(pfrom.GetId(), inv)) ==
        GetDataResponse::UNREQUESTED) {
        // Dropped, not scored. An answer that comes after the request was given up is as
        // unrequested as a push, and with a quorum's worth of attestations per block a peer
        // that is merely slow would collect enough of them to be turned away: a network under
        // load would take itself apart.
        LogPrint(BCLog::PQCL, "pqattest::NetPQCL::%s -- unrequested %s %s, peer=%d\n", __func__, msg_type,
                 hash.ToString(), pfrom.GetId());
        return;
    }
    const bool outbound{!pfrom.IsInboundConn()};
    PostProcess(pfrom.GetId(), is_attestation ? m_manager.ProcessAttestation(pfrom.GetId(), attestation, outbound)
                                              : m_manager.ProcessCertificate(pfrom.GetId(), cert, nullptr, outbound));
}

bool NetPQCL::AlreadyHave(const CInv& inv)
{
    if (inv.type != MSG_PQCL_ATT && inv.type != MSG_PQCL_CERT) return false;
    // Before activation nothing is requested: whatever a peer announces is treated as known.
    // The same while catching up: the objects announced then are about blocks far ahead, and
    // the best certificate is announced again in answer to the mempool request that ends the sync.
    if (m_manager.IsSyncing() || m_manager.GetStages().activation == Stages::NEVER) return true;
    return m_manager.AlreadyHave(inv);
}

bool NetPQCL::ProcessGetData(CNode& pfrom, const CInv& inv)
{
    if (inv.type == MSG_PQCL_ATT) {
        const auto attestation{m_manager.GetAttestation(inv.hash)};
        if (!attestation) return false;
        m_connman.PushMessage(&pfrom, NetMsg::Make(NetMsgType::PQCLATT, *attestation));
        return true;
    }
    if (inv.type == MSG_PQCL_CERT) {
        const auto cert{m_manager.GetCertificateById(inv.hash)};
        if (!cert) return false;
        m_connman.PushMessage(&pfrom, NetMsg::Make(NetMsgType::PQCLCERT, *cert));
        return true;
    }
    return false;
}

std::vector<CInv> NetPQCL::BestObjects()
{
    const auto best{m_manager.GetBestCertificate()};
    if (!best) return {};
    return {CInv{MSG_PQCL_CERT, best->GetInvId()}};
}

void NetPQCL::AcceptedBlockHeader(const CBlockIndex* pindexNew)
{
    // A certificate can arrive before the header of a block on a branch this node is not on.
    // This runs under cs_main: the signatures are checked on the scheduler thread instead.
    if (m_scheduler == nullptr || !m_manager.HasPending(pindexNew->GetBlockHash())) return;
    m_scheduler->scheduleFromNow(
        [this] {
            for (auto& [from, result] : m_manager.RetryPending()) {
                PostProcess(from, std::move(result));
            }
        },
        std::chrono::seconds{0});
}

void NetPQCL::UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
{
    for (auto& [from, result] : m_manager.UpdatedBlockTip(pindexNew)) {
        PostProcess(from, std::move(result));
    }
}

} // namespace pqattest
