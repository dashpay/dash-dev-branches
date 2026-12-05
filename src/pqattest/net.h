// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_NET_H
#define BITCOIN_PQATTEST_NET_H

#include <net_processing.h>
#include <validationinterface.h>

class CConnman;

namespace pqattest {
class Manager;

/** P2P side of ChainLock certificates: the `pqclatt` and `pqclcert` messages
 *  and their inventory types. Both objects only ever travel as inv, getdata,
 *  object, so one that was not requested is dropped before any work is done. */
class NetPQCL final : public NetHandler, public CValidationInterface
{
    Manager& m_manager;
    CConnman& m_connman;
    CScheduler* m_scheduler{nullptr};

public:
    NetPQCL(PeerManagerInternal* peer_manager, Manager& manager, CConnman& connman) :
        NetHandler{peer_manager},
        m_manager{manager},
        m_connman{connman}
    {
    }

    void Start() override;
    void Stop() override;
    void Schedule(CScheduler& scheduler) override { m_scheduler = &scheduler; }

    //! Key ids one getattkeys may name: the members of the largest quorum a certificate can have
    static constexpr size_t MAX_KEYS_PER_REQUEST{400};

    void ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv) override;
    bool AlreadyHave(const CInv& inv) override;
    bool ProcessGetData(CNode& pfrom, const CInv& inv) override;
    std::vector<CInv> BestObjects() override;

    /** Relays and scores the outcome of an object from `from` (-1: this node). */
    void PostProcess(NodeId from, MessageProcessingResult&& result);

protected:
    // CValidationInterface
    void AcceptedBlockHeader(const CBlockIndex* pindexNew) override;
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override;
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_NET_H
