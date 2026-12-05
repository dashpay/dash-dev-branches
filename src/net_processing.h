// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_PROCESSING_H
#define BITCOIN_NET_PROCESSING_H

#include <net.h>
#include <validationinterface.h>

#include <msg_result.h>

#include <atomic>
#include <chrono>

class AddrMan;
class CActiveMasternodeManager;
class CCoinJoinQueue;
class CDeterministicMNManager;
class CDSTXManager;
class ChainstateManager;
class CInv;
class CJWalletManager;
class CMasternodeMetaMan;
class CMasternodeSync;
class CSporkManager;
class CTransaction;
class CTxMemPool;
struct LLMQContext;
namespace chainlock {
class Chainlocks;
class ChainlockHandler;
} // namespace chainlock
namespace llmq {
class CInstantSendManager;
} // namespace llmq

/** Whether transaction reconciliation protocol should be enabled by default. */
static constexpr bool DEFAULT_TXRECONCILIATION_ENABLE{false};
/** Default for -maxorphantxsize, maximum size in megabytes the orphan map can grow before entries are removed */
static const uint32_t DEFAULT_MAX_ORPHAN_TRANSACTIONS_SIZE{10}; // this allows around 100 TXs of max size (and many more of normal size)
/** Default number of non-mempool transactions to keep around for block reconstruction. Includes
    orphan and rejected transactions. */
static const uint32_t DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN{100};
static const bool DEFAULT_PEERBLOOMFILTERS = true;
static const bool DEFAULT_PEERBLOCKFILTERS = false;
/** Threshold for marking a node to be discouraged, e.g. disconnected and added to the discouragement filter. */
static const int DISCOURAGEMENT_THRESHOLD{100};
/** Maximum number of outstanding CMPCTBLOCK requests for the same block. */
static const unsigned int MAX_CMPCTBLOCKS_INFLIGHT_PER_BLOCK = 3;

/** Outcome of authorising an incoming object against what we asked a peer for.
 *
 * Used by object types that only ever travel inv -> getdata -> object, to tell an unsolicited push
 * apart from an honest answer to a GETDATA of ours that no longer has a tracker entry. The latter
 * is routine: a request expires after GetObjectInterval() and is re-pointed at another peer, and
 * accepting the object from any source erases every announcement for it (see ForgetTxHash). */
enum class GetDataResponse {
    //! We had an in-flight GETDATA for this object; it has now been consumed.
    REQUESTED,
    //! No in-flight request, but we did send this peer a GETDATA for this object recently, so the
    //! answer is merely late or was superseded. Process it, but do not treat it as unsolicited.
    LATE,
    //! We have no record of asking this peer for this object. Usually that is because we never did,
    //! which is what makes it worth scoring -- but a record we did keep is also gone once it ages
    //! out or is evicted, so an answer late enough is treated the same as one never asked for.
    UNREQUESTED,
};

struct CNodeStateStats {
    int m_misbehavior_score = 0;
    int nSyncHeight = -1;
    int nCommonHeight = -1;
    int m_starting_height = -1;
    std::chrono::microseconds m_ping_wait;
    std::vector<int> vHeightInFlight;
    bool m_relay_txs;
    uint64_t m_addr_processed = 0;
    uint64_t m_addr_rate_limited = 0;
    bool m_addr_relay_enabled{false};
    ServiceFlags their_services;
    std::chrono::seconds time_offset{0};
};

struct PeerManagerInfo {
    std::chrono::seconds median_outbound_time_offset{0s};
    bool ignores_incoming_txs{false};
};

class PeerManagerInternal
{
public:
    virtual void PeerMisbehaving(const NodeId pnode, const int howmuch, const std::string& message = "") = 0;
    /** Whether the peer crossed the discouragement threshold and SendMessages() has not acted on it
     *  yet. Does not consult BanMan; returns false for peers that are not (or no longer) known. */
    virtual bool PeerShouldBeDiscouraged(const NodeId node_id) = 0;
    /** Complete this peer's pending announcement of the inv, so it is not requested from them
     *  again. Announcements of the same inv by other peers are unaffected: an invalid or unusable
     *  object must not stop us from fetching it from honest peers.
     *  Requires ::cs_main (see the PeerManagerImpl override). */
    virtual void PeerEraseObjectRequest(const NodeId nodeid, const CInv& inv) = 0;
    /** Consume this peer's pending request for the inv and return whether such a request existed
     *  (the peer announced the inv, or we requested it from the peer). Consuming completes the
     *  announcement, so a second call without a re-announcement in between returns false.
     *  Requires ::cs_main (see the PeerManagerImpl override). */
    virtual bool PeerConsumeObjectRequest(NodeId nodeid, const CInv& inv) = 0;
    /** An object of this peer failed a verification on BLS24-509, which costs fifteen times what
     *  one on BLS12-381 costs: for BLS24_DISCREDIT_TIME nothing more of the peer is verified on
     *  that curve. Its score is what the object's handler gives, as before. Not for the life of
     *  the connection: an honest peer's object fails at a node that is behind, or that sees
     *  other quorums for a block, and that node must take the peer's next one. */
    virtual void PeerDiscreditBls24(NodeId nodeid) = 0;
    virtual bool PeerDiscreditedBls24(NodeId nodeid) = 0;
    /** Consume this peer's in-flight GETDATA for the inv and report how the object was authorised.
     *  Stricter than PeerConsumeObjectRequest: a bare announcement does not qualify, only a request
     *  we actually sent. Use for object types that are only ever sent in reply to a GETDATA, so a
     *  peer cannot authorise its own payload by announcing it first. Only UNREQUESTED leaves us with
     *  nothing to show we asked; see GetDataResponse for why LATE is a normal outcome for an honest
     *  peer, and for what else can produce UNREQUESTED besides never having asked.
     *  Requires ::cs_main (see the PeerManagerImpl override). */
    virtual GetDataResponse PeerConsumeGetDataResponse(NodeId nodeid, const CInv& inv) = 0;
    /** Delete all peers' announcements of the inv. Call once the object is accepted (AlreadyHave
     *  turns true), so it is not requested from anyone anymore.
     *  Requires ::cs_main (see the PeerManagerImpl override). */
    virtual void PeerForgetObjectRequest(const CInv& inv) = 0;
    virtual void PeerPushInventory(NodeId nodeid, const CInv& inv) = 0;
    virtual void PeerRelayInv(const CInv& inv) = 0;
    virtual void PeerRelayInvFiltered(const CInv& inv, const CTransaction& relatedTx) = 0;
    virtual void PeerRelayInvFiltered(const CInv& inv, const uint256& relatedTxHash) = 0;
    virtual void PeerRelayTransaction(const uint256& txid) = 0;
    virtual void PeerRelayDSQ(const CCoinJoinQueue& queue) = 0;
    virtual void PeerRelayRecoveredSig(const llmq::CRecoveredSig& sig, bool proactive_relay) = 0;
    virtual void PeerAskPeersForTransaction(const uint256& txid) = 0;
    /** The peers that can be asked for InstantSend locks by their transactions: those that relay transactions
     *  with this node. `chosen` is a connection this node made to an address it picked or was told (full relay
     *  or manual): who is at the other end of an inbound connection is the choice of whoever opened it. */
    struct LockSource {
        NodeId id;
        bool chosen;
    };
    virtual std::vector<LockSource> PeerLockSources() = 0;
    /** Ask a peer for the InstantSend locks of BLS24-509 of these transactions: a getdata of MSG_ISDLOCK that
     *  names the transaction where it otherwise names the lock. A peer that has such a lock answers with it;
     *  one that has none, or that does not know the request, answers notfound. False if the peer has left. */
    virtual bool PeerAskForLocksOfTxs(NodeId peer, const std::vector<uint256>& txids) = 0;
    /** Ask this peer for a transaction, as if it had announced it: the request is one of the node's requests for
     *  transactions, with their turn and with the limits of what one peer announces (as many kept for a peer, and
     *  the delay of a peer with many requests under way). False if the peer has left. */
    virtual bool PeerAskPeerForTransaction(NodeId peer, const uint256& txid) = 0;
    /** Offers a transaction that waits among the orphans to the mempool again, when the peer
     *  that gave it is next served. */
    virtual void PeerReconsiderOrphan(const uint256& txid) = 0;
    virtual size_t PeerGetRequestedObjectCount(NodeId nodeid) const = 0;
    virtual void PeerPostProcessMessage(MessageProcessingResult&& ret) = 0;
};

class NetHandler
{
public:
    NetHandler(PeerManagerInternal* peer_manager) : m_peer_manager{Assert(peer_manager)} {}
    virtual ~NetHandler() {
        Interrupt();
        Stop();
    }

    virtual void Start() {}
    virtual void Stop() {}
    virtual void Interrupt() {}
    virtual void Schedule(CScheduler& scheduler) {}

    virtual void ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv) {}

    // It returns true, if NetHandler has a responsibility about having this type of inventory and has corresponding data.
    virtual bool AlreadyHave(const CInv& inv) { return false; }

    // Whether announcements of this inv should be held until the handler can process the object. Held
    // announcements are requested from their announcers once this returns false; dropping them instead would
    // lose the object on that connection, because the peer doesn't announce an inv twice. The answer must
    // depend only on the handler's state, so that it's the same for every inv the handler defers.
    virtual bool DeferAnnouncement(const CInv& inv) { return false; }

    // It should return true, if there's data has been pushed
    virtual bool ProcessGetData(CNode& pfrom, const CInv& inv) { return false; }

    // The objects a peer that has just synced should be told about, as the best ChainLock is
    virtual std::vector<CInv> BestObjects() { return {}; }
    // A peer said that it has none of these
    virtual void ProcessNotFound(NodeId from, const std::vector<CInv>& invs) {}
protected:
    PeerManagerInternal* m_peer_manager;
};


class PeerManager : public CValidationInterface, public NetEventsInterface, public PeerManagerInternal
{
public:
    struct Options {
        //! Whether this node is running in -blocksonly mode
        bool ignore_incoming_txs{DEFAULT_BLOCKSONLY};
        //! Whether transaction reconciliation protocol is enabled
        bool reconcile_txs{DEFAULT_TXRECONCILIATION_ENABLE};
        //! Maximum total size of all orphan transactions kept in memory, in bytes
        uint32_t max_orphan_txs_size{DEFAULT_MAX_ORPHAN_TRANSACTIONS_SIZE * 1000000};
        //! Number of non-mempool transactions to keep around for block reconstruction. Includes
        //! orphan and rejected transactions.
        uint32_t max_extra_txs{DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN};
        //! Whether all P2P messages are captured to disk
        bool capture_messages{false};
        //! Whether or not the internal RNG behaves deterministically (this is
        //! a test-only option).
        bool deterministic_rng{false};
    };

    /**
     * @param nodeman Non-null iff masternode mode is on; null otherwise. Used both
     *                as the masternode-mode indicator and for direct access.
     */
    static std::unique_ptr<PeerManager> make(CConnman& connman, AddrMan& addrman,
                                             BanMan* banman, CDSTXManager& dstxman, ChainstateManager& chainman,
                                             CTxMemPool& pool, CMasternodeMetaMan& mn_metaman, CMasternodeSync& mn_sync,
                                             CSporkManager& sporkman,
                                             const chainlock::Chainlocks& chainlocks,
                                             chainlock::ChainlockHandler& clhandler,
                                             CActiveMasternodeManager* nodeman,
                                             CJWalletManager* cj_walletman,
                                             llmq::CInstantSendManager& isman,
                                             LLMQContext& llmq_ctx, Options opts);
    virtual ~PeerManager() { }

    /**
     * Attempt to manually fetch block from a given peer. We must already have the header.
     *
     * @param[in]  peer_id      The peer id
     * @param[in]  block_index  The blockindex
     * @returns std::nullopt if a request was successfully made, otherwise an error message
     */
    virtual std::optional<std::string> FetchBlock(NodeId peer_id, const CBlockIndex& block_index) = 0;

    /** Begin running background tasks, should only be called once */
    virtual void StartScheduledTasks(CScheduler& scheduler) = 0;

    /** Get statistics from node state */
    virtual bool GetNodeStateStats(NodeId nodeid, CNodeStateStats& stats) const = 0;

    /** What the peers this node chose say about where the network is and what time it is
     *  (DEPLOYMENT_PQCL: the signer's restart floor). Only outbound peers count, not feelers or
     *  probes, and of those only the ones that have sent anything in the last
     *  OUTBOUND_WITNESS_LIVE: a connection that has gone quiet says nothing about now. */
    struct OutboundWitness {
        //! Outbound peers heard from lately
        int live{0};
        //! Of those, how many have announced, as their best block, `tip` or one of the `depth`
        //! blocks below it on its chain. A peer whose best block lies above `tip` or on another
        //! branch does not count, nor one that has announced nothing.
        int at_tip{0};
        //! The median of what the live peers' clocks show now less what this node's clock
        //! shows (the lower of the two middle ones). Positive: this node's clock is behind.
        //! A peer's clock is read once, in its version message; it is taken to have run on at
        //! the pace of this node's steady clock, so a later setting of this node's clock shows
        //! in the difference. A slewing does not: the steady clock is slewed with it. That
        //! shows in the readings of the peers this node connects to afterwards.
        std::optional<std::chrono::seconds> clock_offset;
        //! The upper of the two middle ones: more than half of the live peers say at most this
        std::optional<std::chrono::seconds> clock_offset_upper;
        //! How many of the live peers say what this node's clock is now, and the same median
        //! over those alone. With a clock that runs, all of them. Under a mock time, in which
        //! a peer's clock is read at the handshake and never again, those that sent their
        //! version message after `since`.
        int fresh{0};
        std::optional<std::chrono::seconds> fresh_clock_offset;
        //! The upper of the two middle ones over the same peers: more than half of them say
        //! at most this
        std::optional<std::chrono::seconds> fresh_clock_offset_upper;
        //! How many of the live peers have answered a ping that this node sent after
        //! `answered_after`, and the two middle readings of their clocks, as above. A peer that
        //! was heard from lately need not be there: a process resumed from a snapshot has its
        //! earlier self's connections, and what had arrived on them. An answer to something
        //! that was sent after a moment comes from a peer that is there after it.
        int answered{0};
        std::optional<std::chrono::seconds> answered_clock_offset;
        std::optional<std::chrono::seconds> answered_clock_offset_upper;
    };
    struct OutboundWitnessQuery {
        const CBlockIndex* tip{nullptr};
        int depth{0};
        SteadyClock::time_point since{};
        SteadyClock::time_point answered_after{SteadyClock::time_point::max()};
        //! This node's two clocks as the asker read them, which the peers' clocks are compared
        //! with. Without them they are read when the question is answered.
        std::optional<std::pair<std::chrono::seconds, SteadyClock::time_point>> clocks{};
    };
    static constexpr std::chrono::seconds OUTBOUND_WITNESS_LIVE{15};
    /** Whether an outbound peer counts as heard from lately (OutboundWitness::live), all by the
     *  clock that cannot be set: it has sent its version message, its last message is no older
     *  than OUTBOUND_WITNESS_LIVE at the moment that is asked about, and nothing recorded of it
     *  lies after `now`. What lies after now was recorded before that clock went back: by an
     *  earlier self of this process, whose connections these are (a checkpoint restored on a
     *  host whose clock counts from elsewhere). Such a connection is no witness of anything. */
    static constexpr bool IsLiveWitness(SteadyClock::time_point asked, SteadyClock::time_point now,
                                        SteadyClock::time_point version, SteadyClock::time_point last_message,
                                        SteadyClock::time_point answered_ping_sent)
    {
        if (version == SteadyClock::time_point{}) return false;
        if (version > now || last_message > now || answered_ping_sent > now) return false;
        return asked - last_message <= OUTBOUND_WITNESS_LIVE;
    }
    /** A peer's clock less this node's as it is now: what the version handshake found, and
     *  what this node's clock has lost since on a clock that cannot be set. A clock that was
     *  set forward since the handshake is behind by that much less, one that was set back by
     *  that much more. A clock that was slewed since reads as it did: the other clock was
     *  slewed with it. (The peer's clock is taken to have run true.) */
    static constexpr std::chrono::seconds ClockOffsetNow(std::chrono::seconds at_handshake,
                                                         std::chrono::seconds steady_elapsed,
                                                         std::chrono::seconds clock_elapsed)
    {
        return at_handshake + steady_elapsed - clock_elapsed;
    }
    virtual OutboundWitness GetOutboundWitness(const OutboundWitnessQuery& query) = 0;
    /** Asks every outbound peer that has no ping outstanding for a sign of life. */
    virtual void PingOutboundPeers() = 0;

    /** Get peer manager info. */
    virtual PeerManagerInfo GetInfo() const = 0;

    /** Send ping message to all peers */
    virtual void SendPings() = 0;

    /** Broadcast inventory message to a specific peer. */
    virtual void PushInventory(NodeId nodeid, const CInv& inv) = 0;

    /** Relay DSQ based on peer preference */
    virtual void RelayDSQ(const CCoinJoinQueue& queue) = 0;

    /** Relay inventories to all peers */
    virtual void RelayInv(const CInv& inv) = 0;
    virtual void RelayInv(const CInv& inv, const int minProtoVersion) = 0;

    /** Relay transaction to all peers. */
    virtual void RelayTransaction(const uint256& txid) = 0;

    /** Relay recovered sigs to all interested peers */
    virtual void RelayRecoveredSig(const llmq::CRecoveredSig& sig, bool proactive_relay) = 0;

    /** Set the height of the best block and its time (seconds since epoch). */
    virtual void SetBestBlock(int height, std::chrono::seconds time) = 0;

    /* Public for unit testing. */
    virtual void UnitTestMisbehaving(NodeId peer_id, int howmuch) = 0;

    /**
     * Evict extra outbound peers. If we think our tip may be stale, connect to an extra outbound.
     * Public for unit testing.
     */
    virtual void CheckForStaleTipAndEvictPeers() = 0;

    /** Process a single message from a peer. Public for fuzz testing */
    virtual void ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv,
                                const std::chrono::microseconds time_received, const std::atomic<bool>& interruptMsgProc) EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex) = 0;

    /** Finish message processing. Used for some specific messages */
    virtual void PostProcessMessage(MessageProcessingResult&& ret, NodeId node = -1) = 0;

    /** This function is used for testing the stale tip eviction logic, see denialofservice_tests.cpp */
    virtual void UpdateLastBlockAnnounceTime(NodeId node, int64_t time_in_seconds) = 0;

    /**
     * Gets the set of service flags which are "desirable" for a given peer.
     *
     * These are the flags which are required for a peer to support for them
     * to be "interesting" to us, ie for us to wish to use one of our few
     * outbound connection slots for or for us to wish to prioritize keeping
     * their connection around.
     *
     * Relevant service flags may be peer- and state-specific in that the
     * version of the peer may determine which flags are required (eg in the
     * case of NODE_NETWORK_LIMITED where we seek out NODE_NETWORK peers
     * unless they set NODE_NETWORK_LIMITED and we are out of IBD, in which
     * case NODE_NETWORK_LIMITED suffices).
     *
     * Thus, generally, avoid calling with 'services' == NODE_NONE, unless
     * state-specific flags must absolutely be avoided. When called with
     * 'services' == NODE_NONE, the returned desirable service flags are
     * guaranteed to not change dependent on state - ie they are suitable for
     * use when describing peers which we know to be desirable, but for which
     * we do not have a confirmed set of service flags.
    */
    virtual ServiceFlags GetDesirableServiceFlags(ServiceFlags services) const = 0;

    virtual size_t GetRequestedObjectCount(NodeId nodeid) const = 0;

    virtual void AddExtraHandler(std::unique_ptr<NetHandler>&& handler) = 0;
    virtual void RemoveHandlers() = 0;
    virtual void StartHandlers() = 0;
    virtual void StopHandlers() = 0;
    virtual void InterruptHandlers() = 0;
    virtual void ScheduleHandlers(CScheduler& scheduler) = 0;
};

#endif // BITCOIN_NET_PROCESSING_H
