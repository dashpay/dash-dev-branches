// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_SIGNER_H
#define BITCOIN_PQATTEST_SIGNER_H

#include <sync.h>
#include <uint256.h>
#include <util/time.h>

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>

class CActiveMasternodeManager;
class CBlockIndex;
class ChainstateManager;
struct MessageProcessingResult;

namespace pqattest {
class KeyStore;
class Manager;

//! Outbound peers that must have announced this node's tip before a key gets its restart floor
inline constexpr int DEFAULT_FLOOR_PEERS{2};
//! How often Signer::Heartbeat() is called when no block is
inline constexpr std::chrono::seconds HEARTBEAT_INTERVAL{5};
/** What the signer asks of the peers this node chose. */
struct WitnessQuery {
    //! PeerWitness::at_tip is counted for this block and the `depth` blocks below it
    const CBlockIndex* tip{nullptr};
    int depth{0};
    //! PeerWitness::fresh: under a mock time, the peers connected to after this
    SteadyClock::time_point since{};
    //! PeerWitness::answered: the peers that have answered a ping sent after this
    SteadyClock::time_point answered_after{SteadyClock::time_point::max()};
    //! The readings of this node's two clocks that the peers' clocks are compared with: the
    //! asker's, so that a setting of the clock between its look and the answer does not come
    //! between them. Without them the clocks are read when the question is answered.
    struct Clocks {
        std::chrono::seconds wall;
        SteadyClock::time_point steady;
    };
    std::optional<Clocks> clocks{};
};

/** What the signer is told by the peers this node chose: PeerManager::OutboundWitness. */
struct PeerWitness {
    //! Outbound peers heard from in the last seconds
    int live{0};
    //! Of those, how many have announced the asked-for tip or one of the blocks just below it
    int at_tip{0};
    //! Median of their clocks less this node's clock, in seconds; positive: this node is behind
    std::optional<std::chrono::seconds> clock_offset;
    //! How many of them say what this node's clock is now, and the same median over those
    //! alone (PeerManager::OutboundWitness::fresh)
    int fresh{0};
    std::optional<std::chrono::seconds> fresh_clock_offset;
    std::optional<std::chrono::seconds> fresh_clock_offset_upper;
    //! The upper of the two middle readings over all of them
    std::optional<std::chrono::seconds> clock_offset_upper;
    //! How many of them have answered a ping that was sent after a moment the query names, and
    //! the two middle readings of their clocks less this node's
    int answered{0};
    std::optional<std::chrono::seconds> answered_clock_offset;
    std::optional<std::chrono::seconds> answered_clock_offset_upper;
};

/** One look of Signer::Heartbeat() at this node's clock and at what its peers say of it. */
struct ClockLook {
    //! By this node's clock: the time since the look before this one
    std::chrono::seconds gap{0};
    //! What this node's clock was set by since the look before this one: `gap` less the time
    //! between the two by the clock that cannot be set. Nothing under a mock time.
    std::chrono::milliseconds set{0};
    //! When this look is, by the clock that cannot be set, and how far that clock went since
    //! the look before this one. Less than nothing if it went back: no clock of one running
    //! process does, so the look before was that of an earlier self (a checkpoint restored on
    //! a host whose clock counts from elsewhere).
    SteadyClock::time_point at{};
    std::chrono::milliseconds ran{0};
    //! Whether the peers can be asked what a setting of the clock was: outbound peers are
    //! asked, and the clock runs (under a mock time it is where a test puts it)
    bool sees{false};
    //! Whether enough outbound peers answer, or none are asked
    bool witnessed{false};
    //! For a setting of the clock that nobody has said anything about yet
    //! (ClockState::unseen): by how much enough outbound peers that have answered a ping sent
    //! after it find this node's clock behind theirs, the lower and the upper of the two
    //! middle readings
    std::optional<std::chrono::seconds> answered;
    std::optional<std::chrono::seconds> answered_upper;
    //! By this node's clock: the time since the last look that was witnessed, if this one is
    std::chrono::seconds unwitnessed{0};
    //! By how much enough outbound peers find this node's clock behind theirs, if enough say:
    //! the lower of the two middle readings, and the upper
    std::optional<std::chrono::seconds> behind;
    std::optional<std::chrono::seconds> behind_upper;
};

enum class ClockVerdict {
    KEEP,        //!< nothing says that this process is not the one its journals belong to
    HOLD,        //!< nobody outside says anything: floors stay, and no new height is attested
    PENDING,     //!< the clock was set, and nobody has said yet where that left it: as HOLD
    GAP,         //!< the process did not run for more than a cycle of blocks
    UNWITNESSED, //!< the process ran for more than a cycle with nobody to say that it did
    BEHIND,      //!< the peers find the clock further behind than it is known to be
};

/** What the signer knows of this node's clock from one look to the next. */
struct ClockState {
    //! How far behind its peers this node's clock is known to be: what floors were last given
    //! up for, less what the clock was set forward by since and what the peers have found it
    //! to have caught up. Less than nothing for a clock that runs ahead.
    std::chrono::milliseconds allowed{0};
    //! The clock was set by more than the tolerance, and no peer that was there afterwards
    //! has said yet where that left it
    struct Unseen {
        SteadyClock::time_point since;    //!< the last look that found the clock set
        std::chrono::milliseconds set{0}; //!< what the clock was set by, in all
    };
    std::optional<Unseen> unseen;
};

/** What a clock was set by from one look at it to the next: its advance less that of the clock
 *  that cannot be set. Both advances are counted from the first look, so that what a look
 *  loses in rounding is not lost for good: the settings of all looks add up to what the clock
 *  was set by in all, to the millisecond, however many looks there are. (Counted from look to
 *  look, half a millisecond a look is a quarter of an hour in a hundred days.) */
class ClockSettings
{
    struct Reading {
        std::chrono::microseconds wall;
        SteadyClock::time_point steady;
    };
    std::optional<Reading> m_first;
    std::chrono::milliseconds m_set{0};

public:
    //! The next look is a first one
    void Reset() { m_first.reset(); }
    [[nodiscard]] std::chrono::milliseconds Look(std::chrono::microseconds wall, SteadyClock::time_point steady)
    {
        if (!m_first) {
            m_first = Reading{wall, steady};
            m_set = std::chrono::milliseconds{0};
        }
        const auto set{std::chrono::duration_cast<std::chrono::milliseconds>(
            (wall - m_first->wall) - std::chrono::duration_cast<std::chrono::microseconds>(steady - m_first->steady))};
        return set - std::exchange(m_set, set);
    }
};

/** Whether keys keep their restart floors after this look.
 *
 *  A process cannot tell from its own clocks whether it ran on or was resumed from a
 *  snapshot, and its clock is whatever its time source says. What tells is the peers'
 *  clocks. `allowed` moves with every setting of this node's clock, by as much: what its
 *  peers are expected to read after it. A snapshot that is resumed is behind by its age on
 *  top of that, whether its clock stands or was set right (it is then ahead of an allowance
 *  that went back by its age). A clock that is as wrong as before says nothing new: a node
 *  whose clock is wrong and stays wrong gives its floors up once. It takes more than half of
 *  the peers that say: floors are given up for the lower middle reading, and the allowance
 *  shrinks to the upper one.
 *
 *  A setting by more than `tolerance` leaves the peers that are there unable to say for a
 *  while: a snapshot has its earlier self's connections, with what was received on them, and
 *  their readings moved with the setting like everybody's. Until peers that are there
 *  afterwards have said where the clock is, nothing new is attested (PENDING). They are the
 *  ones that answer a ping sent after the look that found the setting, whenever they were
 *  connected to: floors stay if more than half of them find the clock where the setting must
 *  have left it, and go if more than half find it behind that.
 *
 *  A process that did not run for more than a cycle by the clock that cannot be set, or whose
 *  clock of that kind went back, gives its floors up whatever its peers say. Their clocks
 *  read the same for a process that was held up and for one resumed on a machine that keeps
 *  both clocks right, and its connections cannot say either: with a cycle of an hour, a peer
 *  has closed a connection that was silent for twenty minutes long before. Where nobody can
 *  be asked what a setting was, more than a cycle by the clock that can be set is taken for
 *  the same.
 *
 *  What the clock is slewed by does not show in `ClockLook::set` (both clocks are slewed)
 *  and is found by the peers a node connects to afterwards. */
[[nodiscard]] ClockVerdict JudgeClock(const ClockLook& look, std::chrono::seconds cycle_time,
                                      std::chrono::seconds tolerance, ClockState& state);

/** The signer's side of ChainLock certificates: attests the blocks the
 *  ChainLock signer found safe, for every seat of the block's attestation
 *  quorum whose registered key is in this node's keystore.
 *
 *  It also decides when a key may attest at all. A key's journal says what
 *  this process attested with it. What the key attested that the journal
 *  does not say (a journal restored from a copy, a process resumed from a
 *  snapshot) lies at or below the height the network had reached, so the key
 *  attests nothing new below a floor above that height, and gets its floor
 *  only when this node can say what that height is: its tip is recent, and
 *  peers it chose itself say the same tip.
 *
 *  Nothing inside the process says whether it is the process its journal
 *  belongs to: a machine resumed from a snapshot has the snapshot's memory,
 *  disk and clocks, all of them consistent with each other. What tells is
 *  outside: the peers this node chose. So a key keeps its floor only while
 *  enough of those peers are heard from, without a gap that this node's own
 *  clock would have to vouch for, and while the clocks of the peers it newly
 *  connects to do not say that its clock is behind. Without them it attests
 *  no height it has no record of. */
class Signer
{
public:
    //! What the outbound peers say
    using Witness = std::function<PeerWitness(const WitnessQuery&)>;

private:
    const ChainstateManager& m_chainman;
    const CActiveMasternodeManager& m_nodeman;
    Manager& m_manager;
    KeyStore& m_keystore;
    const int m_floor_peers;
    //! Relays what the manager accepted (set once the peer manager exists)
    std::function<void(MessageProcessingResult&&)> m_relay;
    Witness m_witness;
    //! Asks the outbound peers for a sign of life
    std::function<void()> m_ping_peers;

    //! Has the caller of Attest() look at its tip again
    std::function<void()> m_retry;

    Mutex m_mutex;
    //! The tip that was not attested because the signer waited for its peers, if any
    const CBlockIndex* m_waiting_tip GUARDED_BY(m_mutex){nullptr};
    int m_last_height GUARDED_BY(m_mutex){-1};
    uint256 m_last_hash GUARDED_BY(m_mutex);
    std::string m_last_status GUARDED_BY(m_mutex){"idle"};
    int m_status_height GUARDED_BY(m_mutex){-1};
    //! The clocks at the last Heartbeat(), and what the first was set by from one to the next
    std::optional<std::chrono::milliseconds> m_last_look GUARDED_BY(m_mutex);
    std::optional<SteadyClock::time_point> m_last_look_steady GUARDED_BY(m_mutex);
    ClockSettings m_settings GUARDED_BY(m_mutex);
    //! The clock at the last Heartbeat() that found enough live outbound peers, moved along
    //! with every setting of the clock since
    std::optional<std::chrono::milliseconds> m_last_witnessed GUARDED_BY(m_mutex);
    //! Floors were last given up for what the peers' clocks said at this time: under a mock
    //! time the peers connected to before it have had their say
    SteadyClock::time_point m_offset_judged GUARDED_BY(m_mutex){};
    //! See JudgeClock()
    ClockState m_clock GUARDED_BY(m_mutex);
    //! Counts Heartbeat()s: one that finds another to have looked while it asked the peers
    //! leaves it at that
    uint64_t m_looks GUARDED_BY(m_mutex){0};
    //! Why no key attests a new height at the moment, if the lack of a witness is the reason
    std::string m_witness_hold GUARDED_BY(m_mutex);
    PeerWitness m_last_witness GUARDED_BY(m_mutex);

    //! The first height a key attests that this process has not used before, once this node
    //! can say where the network is and nothing holds its keys (`hold`, see m_witness_hold);
    //! otherwise `why_not` says what it waits for
    [[nodiscard]] std::optional<int> RestartFloor(const CBlockIndex& tip, const std::string& hold,
                                                  std::string& why_not) const;
    //! How far this node's clock may be behind its peers' before its keys give up their floors
    [[nodiscard]] std::chrono::seconds ClockTolerance() const;

public:
    Signer(const ChainstateManager& chainman, const CActiveMasternodeManager& nodeman, Manager& manager,
           KeyStore& keystore, int floor_peers) :
        m_chainman{chainman},
        m_nodeman{nodeman},
        m_manager{manager},
        m_keystore{keystore},
        m_floor_peers{floor_peers}
    {
    }

    void SetRelay(std::function<void(MessageProcessingResult&&)> relay) { m_relay = std::move(relay); }
    void SetWitness(Witness witness, std::function<void()> ping_peers)
    {
        m_witness = std::move(witness);
        m_ping_peers = std::move(ping_peers);
    }
    void SetRetry(std::function<void()> retry) { m_retry = std::move(retry); }

    /** Called every few seconds, and with every block. Every key loses its floor and waits for
     *  a new one, as after a restart, if what its process remembers may not be what the key
     *  did:
     *  - the process did not run for more than a cycle of blocks between two calls, or the
     *    clock that cannot be set went back between them;
     *  - it ran for more than a cycle of blocks between two calls that found -pqclfloorpeers
     *    live outbound peers: for the time in between, in which the clock may have been slewed
     *    any distance, the process has its own word alone;
     *  - the clocks of at least that many outbound peers are ahead of this node's by more than
     *    ClockTolerance() beyond what they are known to be, which moves with every setting of
     *    this node's clock: this may be a process resumed from a snapshot, whose clock is the
     *    snapshot's or was set right.
     *  With fewer live outbound peers than -pqclfloorpeers there is no witness: floors stay
     *  for now, and no new height is attested until there is one (Attest). The same after
     *  the clock was set, until peers that are there afterwards have said where that left it
     *  (JudgeClock).
     *  While the deployment is not in force nothing is attested and no peer is asked.
     *  Returns whether floors were given up. */
    bool Heartbeat() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Attests `tip`. The caller has established that the block is safe to
     *  lock. Does nothing if no key of this node is in the quorum or the block
     *  is attested already. A tip that is not attested because the signer waits
     *  for its peers (Heartbeat) is remembered, the last such one (Waiting). One
     *  call at a time: the caller's to see to. */
    void Attest(const CBlockIndex& tip) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Whether `tip` is the tip that Attest() left unattested because the signer
     *  waited for its peers, and it no longer does. The caller of Attest() then
     *  passes the tip again if it would pass it now: what made the block safe to
     *  lock when it came need not hold any more (a lock on another block of that
     *  height may have arrived since). */
    [[nodiscard]] bool Waiting(const CBlockIndex& tip) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** The caller of Attest() does not pass a tip again that waited (Waiting), and
     *  will not: a lock at or above its height is held. The tip no longer waits,
     *  and the status says why it is not signed. */
    void Declined(const CBlockIndex& tip) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Called every few seconds: Heartbeat(), and when that finds the signer no
     *  longer waiting for its peers while a tip is (Waiting) that is still this
     *  node's tip, the caller of Attest() is asked to look at its tip again
     *  (SetRetry). */
    void Tick() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Why the last attestation attempt ended as it did, for RPC. */
    [[nodiscard]] std::string LastStatus() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Height of the tip LastStatus() is about, -1 before the first
    [[nodiscard]] int StatusHeight() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! What the outbound peers said at the last Heartbeat()
    [[nodiscard]] PeerWitness LastWitness() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Why no key attests a new height at the moment, if peers that do not answer are the
    //! reason; empty otherwise
    [[nodiscard]] std::string WitnessHold() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_SIGNER_H
