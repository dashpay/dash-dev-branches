// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/signer.h>

#include <active/masternode.h>
#include <chain.h>
#include <evo/deterministicmns.h>
#include <logging.h>
#include <msg_result.h>
#include <node/blockstorage.h>
#include <pqattest/deployment.h>
#include <pqattest/keystore.h>
#include <pqattest/manager.h>
#include <tinyformat.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <optional>

namespace pqattest {

std::chrono::seconds Signer::ClockTolerance() const
{
    // Two block intervals: five minutes where a block takes two and a half. A process whose
    // clock is behind by less, or was set by less, attested at most two heights that it does
    // not remember.
    return std::chrono::seconds{2 * m_chainman.GetConsensus().nPowTargetSpacing};
}

std::optional<int> Signer::RestartFloor(const CBlockIndex& tip, const std::string& hold, std::string& why_not) const
{
    // Anything a key signed before this process started may be missing from its journal (a
    // restored backup). Whatever it was, it was the tip of this node's chain when it was signed:
    // a block this node had connected. The floor has to lie above every such block.
    //
    // Those that are in the block index are known exactly: every block that was ever connected
    // here, on whatever branch, and a branch with less work can be the longer one. Those that
    // are not, because the block index was restored with the journal, were connected while this
    // node followed the network, so they lie at most a little above the height the network has
    // reached now. That is the tip once this node has caught up, and a tip is taken for that
    // only if its block is recent. A block index that is hours behind says nothing about what
    // the key signed since, and a node that has just been started on one may believe itself
    // synchronised before its peers have told it otherwise.
    const Consensus::Params& params{m_chainman.GetConsensus()};
    const int cycle{params.pqcl.chainlocks.cycleLength};
    const int depth{std::max(2, cycle / 2)};
    const PeerWitness witness{m_floor_peers > 0 && m_witness ? m_witness(WitnessQuery{.tip = &tip, .depth = depth})
                                                             : PeerWitness{}};
    // The window is a quarter of a cycle because the floor is one cycle above the tip: a tip
    // that may be this old leaves three quarters of the cycle for what the network did since.
    const int64_t fresh_for{std::max<int64_t>(2, cycle / 4) * params.nPowTargetSpacing};
    // What time it is, the peers this node chose say, if enough of them do: this node's own
    // clock is what its time source makes it, and a clock that is kept fast would find every
    // tip old for good. (The peers are trusted with more below: with where the network is.)
    // Not under a mock time, in which a peer's clock is read once and stays what it was then.
    // It takes more than half of them to say that this node's clock is ahead: the upper of the
    // two middle readings.
    const bool peers_clock{m_floor_peers > 0 && witness.live >= m_floor_peers && witness.clock_offset_upper &&
                           GetMockTime() == std::chrono::seconds{0}};
    const int64_t now{GetTime() + (peers_clock ? witness.clock_offset_upper->count() : 0)};
    if (tip.GetBlockTime() < now - fresh_for) {
        why_not = "waiting for a recent block before attesting after a restart";
        // With too few peers to say, a clock that runs fast makes every tip look old. Say so:
        // nothing else will.
        if (!peers_clock && witness.clock_offset && *witness.clock_offset < -std::chrono::seconds{60}) {
            why_not += strprintf(" (this node's clock is %d seconds ahead of its outbound peers' clocks: a block "
                                 "looks older to it than it is)",
                                 -witness.clock_offset->count());
        }
        return std::nullopt;
    }

    // A recent tip is what this node has, not what the network has: the block's time is its
    // miner's word, and a node that was put back on old data hears of the chain from whoever
    // it talks to first. So peers must say the same, and peers this node chose: at least
    // m_floor_peers of its outbound peers that are heard from have announced, as their best
    // block, this tip or one of the few blocks below it. (Not the tip alone: a peer that was
    // sent a block by this node does not announce it back.) A peer whose best block lies above
    // the tip says that this node is behind, and one on another branch says nothing for this
    // one.
    //
    // The floor then lies above what those peers have, by a cycle. If they are honest, that
    // is above everything the network had, and so above everything this key attested.
    if (m_floor_peers > 0 && witness.at_tip < m_floor_peers) {
        why_not = strprintf("waiting for %d outbound peers to announce this node's tip before attesting after a "
                            "restart (%d have; -pqclfloorpeers)",
                            m_floor_peers, witness.at_tip);
        return std::nullopt;
    }

    // No floor is set while the keys are held, and what follows is not for every look at a
    // tip: it goes through the whole block index, under cs_main
    if (!hold.empty()) {
        why_not = hold;
        return std::nullopt;
    }

    // Headers of blocks this node never connected are blocks it never attested. They count
    // only as a sign that the network is ahead of the tip, and only as far as a cycle: what a
    // peer chooses to send must not decide for how long a restarted member is silent.
    LOCK(::cs_main);
    int connected{tip.nHeight};
    int header{tip.nHeight};
    for (const auto& [_, index] : m_chainman.m_blockman.m_block_index) {
        header = std::max(header, index.nHeight);
        // Whether it is on the active chain or was declared invalid since does not matter
        if ((index.nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_SCRIPTS) connected = std::max(connected, index.nHeight);
    }
    return 1 + cycle + std::max(connected, std::min(header, tip.nHeight + cycle));
}

ClockVerdict JudgeClock(const ClockLook& look, std::chrono::seconds cycle_time, std::chrono::seconds tolerance,
                        ClockState& state)
{
    // What the peers are expected to read moves with every setting of the clock
    state.allowed -= look.set;
    if (!look.sees) state.unseen.reset();
    ClockVerdict verdict{ClockVerdict::KEEP};
    const bool set{look.sees && (look.set > tolerance || look.set < -tolerance)};
    if (look.ran > cycle_time || look.ran < std::chrono::milliseconds{0} || (!look.sees && look.gap > cycle_time)) {
        // A process that did not run, or that is not the one that looked before. Where nobody
        // can say what a setting of the clock was, a clock that was set forward by as much is
        // taken for the same.
        state.unseen.reset();
        verdict = ClockVerdict::GAP;
    } else if (set || state.unseen) {
        if (set) {
            // Whoever is to say where this left the clock has to be there after it
            if (!state.unseen) state.unseen = ClockState::Unseen{};
            state.unseen->since = look.at;
        }
        state.unseen->set += look.set;
        if (set || !look.answered) return ClockVerdict::PENDING;
        if (*look.answered > state.allowed + tolerance) {
            // Behind where the setting must have left it: a snapshot whose clock was set
            state.unseen.reset();
            state.allowed = *look.answered;
            return ClockVerdict::BEHIND;
        }
        if (look.answered_upper.value_or(*look.answered) > state.allowed + tolerance) return ClockVerdict::PENDING;
        state.unseen.reset();
    }
    if (verdict == ClockVerdict::KEEP) {
        if (!look.witnessed) return ClockVerdict::HOLD;
        if (look.unwitnessed > cycle_time) {
            verdict = ClockVerdict::UNWITNESSED;
        } else if (look.behind && *look.behind > state.allowed + tolerance) {
            verdict = ClockVerdict::BEHIND;
        }
    }
    if (look.behind) {
        // Floors that are given up are given up for all the peers say now. Otherwise the
        // allowance only shrinks by what they say: a clock that is put right is expected to
        // stay right. It shrinks below nothing for a clock that runs ahead, or a snapshot
        // would have to be older by as much as the clock is fast before it showed.
        const std::chrono::milliseconds upper{look.behind_upper.value_or(*look.behind)};
        state.allowed = verdict == ClockVerdict::KEEP ? std::min(state.allowed, upper) : *look.behind;
    }
    return verdict;
}

bool Signer::Heartbeat()
{
    const Consensus::Params& params{m_chainman.GetConsensus()};
    const std::chrono::seconds cycle_time{int64_t{params.pqcl.chainlocks.cycleLength} * params.nPowTargetSpacing};
    const auto keys{m_keystore.All()};
    // A node on which the deployment is not in force attests nothing, and asks no peer
    const auto in_force = [&] {
        if (!CanActivate(params)) return false;
        const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip())};
        return tip != nullptr && GetStages(tip, m_chainman).Active(tip->nHeight + 1);
    };
    // Asked before the lock is taken: the answer comes from the peer manager's own locks
    const bool ask_peers{!keys.empty() && m_floor_peers > 0 && m_witness && in_force()};
    WitnessQuery query;
    uint64_t looks;
    {
        LOCK(m_mutex);
        looks = m_looks;
        query.since = m_offset_judged;
        if (m_clock.unseen) query.answered_after = m_clock.unseen->since;
    }
    // The two clocks are read before the peers are pinged and asked: a ping that follows this
    // look was sent after it, and the peers' clocks are compared with these readings
    const auto wall{GetTime<std::chrono::microseconds>()};
    const auto steady{SteadyClock::now()};
    query.clocks = WitnessQuery::Clocks{std::chrono::duration_cast<std::chrono::seconds>(wall), steady};
    if (ask_peers && m_ping_peers) m_ping_peers();
    const PeerWitness witness{ask_peers ? m_witness(query) : PeerWitness{}};
    // The floors are given up before another thread can take this look for its own and find
    // nothing: under the lock that guards the look
    LOCK(m_mutex);
    // Another thread has looked while this one asked: what it found stands
    if (m_looks != looks) return false;
    ++m_looks;
    const auto now{std::chrono::duration_cast<std::chrono::milliseconds>(wall)};
    // With a mock time the node's clock does not run: it is where the test puts it, and its
    // peers' clocks are taken to be put there with it
    const bool mock{GetMockTime() != std::chrono::seconds{0}};
    ClockLook look;
    look.at = steady;
    if (m_last_look) look.gap = std::chrono::duration_cast<std::chrono::seconds>(now - *m_last_look);
    if (m_last_look_steady) look.ran = std::chrono::duration_cast<std::chrono::milliseconds>(steady - *m_last_look_steady);
    m_last_look_steady = steady;
    if (mock) {
        m_settings.Reset();
    } else {
        look.set = m_settings.Look(wall, steady);
    }
    m_last_look = now;
    m_witness_hold.clear();
    m_last_witness = witness;
    if (keys.empty()) return false;
    look.sees = ask_peers && !mock;
    if (ask_peers && witness.answered >= m_floor_peers) {
        look.answered = witness.answered_clock_offset;
        look.answered_upper = witness.answered_clock_offset_upper;
    }
    look.witnessed = !ask_peers || witness.live >= m_floor_peers;
    // The time this process ran with nobody to say so is counted without what its clock was
    // set by: that is judged by itself
    if (m_last_witnessed) *m_last_witnessed += look.set;
    if (look.witnessed) {
        if (m_last_witnessed) look.unwitnessed = std::chrono::duration_cast<std::chrono::seconds>(now - *m_last_witnessed);
        m_last_witnessed = now;
    }
    if (ask_peers && witness.fresh >= m_floor_peers) {
        look.behind = witness.fresh_clock_offset;
        look.behind_upper = witness.fresh_clock_offset_upper;
    }

    // A journal says what this process attested. If this process is a snapshot of an earlier
    // one that ran on, the journal it has in memory and on disk is the snapshot's, and so is
    // every floor. Nothing in the process shows that: its clocks, the one that can be set and
    // the one that cannot, are the snapshot's too. What tells is outside the machine: the
    // peers this node chose are not the snapshot's, and the connections it had are dead.
    std::string why;
    const std::chrono::milliseconds allowed{m_clock.allowed - look.set};
    switch (JudgeClock(look, cycle_time, ClockTolerance(), m_clock)) {
    case ClockVerdict::KEEP:
        return false;
    case ClockVerdict::HOLD:
        // No witness. That is no reason to forget a floor yet, and none to trust it: see Attest
        m_witness_hold = strprintf("waiting for %d outbound peers that answer before attesting a new height (%d do; "
                                   "-pqclfloorpeers)",
                                   m_floor_peers, witness.live);
        return false;
    case ClockVerdict::PENDING:
        // A clock that was set in a process that ran on, or in one that was resumed
        m_witness_hold = strprintf("the clock was set by %d seconds: waiting for %d outbound peers to answer and "
                                   "to agree on where that left it (%d have answered) before attesting a new "
                                   "height (-pqclfloorpeers)",
                                   std::chrono::duration_cast<std::chrono::seconds>(Assert(m_clock.unseen)->set).count(),
                                   m_floor_peers, witness.answered);
        return false;
    case ClockVerdict::GAP:
        why = strprintf("the clock moved forward %d seconds between two looks %d seconds apart at most: this node "
                        "was not running, or its clock was set",
                        look.gap.count(), HEARTBEAT_INTERVAL.count());
        if (look.sees) why = strprintf("%d seconds passed between two looks %d seconds apart at most, without "
                                       "what the clock was set by: this node was not running, and may have been "
                                       "resumed from a snapshot",
                                       std::chrono::duration_cast<std::chrono::seconds>(look.ran).count(),
                                       HEARTBEAT_INTERVAL.count());
        if (look.ran < std::chrono::milliseconds{0}) why = "the clock that cannot be set went back between two looks: "
                                                          "this is not the process that looked before, and may "
                                                          "have been restored from a checkpoint";
        break;
    case ClockVerdict::UNWITNESSED:
        why = strprintf("the clock moved forward %d seconds while fewer than %d outbound peers answered: for that "
                        "time nothing but this node's own clock says that it was running",
                        look.unwitnessed.count(), m_floor_peers);
        break;
    case ClockVerdict::BEHIND:
        // What the allowance is now is what the floors were given up for
        why = strprintf("this node's clock is %d seconds behind the clocks of the outbound peers it has connected "
                        "to, %d seconds further than it was known to be: it may have been resumed from a "
                        "snapshot that old, or its peers' clocks were set forward with its own",
                        std::chrono::duration_cast<std::chrono::seconds>(m_clock.allowed).count(),
                        std::chrono::duration_cast<std::chrono::seconds>(m_clock.allowed - allowed).count());
        // Under a mock time a peer's clock is read once, at the handshake: the peers that
        // were connected to before this have had their say
        m_offset_judged = SteadyClock::now();
        break;
    }
    bool had_floor{false};
    for (const auto& key : keys) {
        had_floor |= key->Floor().has_value();
        key->ForgetFloor();
    }
    if (had_floor) {
        LogPrintf("pqattest::Signer::%s -- %s. No key attests a new height until it has a new floor.\n", __func__, why);
    }
    return had_floor;
}

bool Signer::Waiting(const CBlockIndex& tip)
{
    LOCK(m_mutex);
    return m_waiting_tip == &tip && m_witness_hold.empty();
}

void Signer::Declined(const CBlockIndex& tip)
{
    LOCK(m_mutex);
    if (m_waiting_tip != &tip) return;
    m_waiting_tip = nullptr;
    m_last_status = "not signed: a lock at or above this height is held";
    m_status_height = tip.nHeight;
    LogPrint(BCLog::PQCL, "pqattest::Signer::%s -- height %d: %s\n", __func__, tip.nHeight, m_last_status);
}

void Signer::Tick()
{
    Heartbeat();
    const CBlockIndex* const waiting{WITH_LOCK(m_mutex, return m_witness_hold.empty() ? m_waiting_tip : nullptr)};
    if (waiting == nullptr) return;
    if (WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip()) != waiting) {
        // The chain has moved on: the block that waited is not attested any more
        LOCK(m_mutex);
        if (m_waiting_tip == waiting) m_waiting_tip = nullptr;
        return;
    }
    if (m_retry) m_retry();
}

void Signer::Attest(const CBlockIndex& tip)
{
    Heartbeat();
    bool waits{false};
    const auto status = [&](const std::string& what) {
        LOCK(m_mutex);
        if (m_last_status != what)
            LogPrint(BCLog::PQCL, "pqattest::Signer::Attest -- height %d: %s\n", tip.nHeight, what);
        m_last_status = what;
        m_status_height = tip.nHeight;
        if (waits) {
            m_waiting_tip = &tip;
        } else if (m_waiting_tip == &tip) {
            m_waiting_tip = nullptr;
        }
    };
    {
        LOCK(m_mutex);
        if (m_last_height == tip.nHeight && m_last_hash == tip.GetBlockHash()) {
            if (m_waiting_tip == &tip) m_waiting_tip = nullptr;
            return;
        }
    }
    const QuorumCPtr quorum{m_manager.GetQuorumForBlock(&tip)};
    if (!quorum) return status("quorum cannot be computed");
    if (!quorum->IsValid()) return status("no quorum in this cycle: too few eligible masternodes");

    // The seat belongs to whoever holds the registered key. What the masternode list says about
    // this node as a masternode (banned, revoked, another operator key, gone) is decided by keys
    // the attestation key does not answer to, so it is not asked.
    bool member{false};
    bool attested{false};
    std::string outcome;
    // What Heartbeat() found a moment ago: without a witness outside this process a height is
    // attested only if the journal has it already
    const std::string witness_hold{WITH_LOCK(m_mutex, return m_witness_hold)};
    for (const QuorumMember& seat : quorum->members) {
        const CAttestationKey& registered{*seat.key};
        const auto key{m_keystore.Get(registered.GetId())};
        if (!key) continue;
        member = true;
        if (!key->Floor()) {
            std::string why_not;
            const std::optional<int> floor{RestartFloor(tip, witness_hold, why_not)};
            if (!floor) {
                if (!attested) outcome = "not signed: " + why_not;
                continue;
            }
            key->SetFloor(*floor);
            LogPrintf("pqattest::Signer::%s -- key %s: attesting new heights from %d on\n", __func__,
                      registered.GetId().ToString(), *floor);
        }

        if (!witness_hold.empty() && !key->AttestedMessage(tip.nHeight)) {
            if (!attested) outcome = "not signed: " + witness_hold;
            waits = true;
            continue;
        }

        CAttestation attestation;
        attestation.nHeight = tip.nHeight;
        attestation.blockHash = tip.GetBlockHash();
        attestation.proTxHash = seat.dmn->proTxHash;
        attestation.scheme = registered.SchemeByte();
        const SignError error{
            m_keystore.SignAttestation(*key, registered, tip.nHeight, tip.GetBlockHash(), attestation.vchSig)};
        if (error != SignError::OK) {
            if (!attested) outcome = strprintf("not signed: %s", SignErrorString(error));
            continue;
        }
        attested = true;
        outcome = "attested";
        MessageProcessingResult result{m_manager.ProcessAttestation(/*from=*/-1, attestation)};
        if (m_relay) m_relay(std::move(result));
    }
    if (!member) {
        const uint256 pro_tx_hash{m_nodeman.GetProTxHash()};
        const int seat{pro_tx_hash.IsNull() ? -1 : quorum->MemberIndex(pro_tx_hash)};
        return status(seat < 0 ? "no key of this node is in this cycle's quorum"
                               : strprintf("member of the quorum, but key %s is not in this node's keystore",
                                           quorum->members[seat].key->GetId().ToString()));
    }
    if (attested && !waits) {
        LOCK(m_mutex);
        m_last_height = tip.nHeight;
        m_last_hash = tip.GetBlockHash();
    }
    status(outcome);
}

PeerWitness Signer::LastWitness()
{
    LOCK(m_mutex);
    return m_last_witness;
}

std::string Signer::WitnessHold()
{
    LOCK(m_mutex);
    return m_witness_hold;
}

int Signer::StatusHeight()
{
    LOCK(m_mutex);
    return m_status_height;
}

std::string Signer::LastStatus()
{
    LOCK(m_mutex);
    return m_last_status;
}

} // namespace pqattest
