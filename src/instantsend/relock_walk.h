// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_RELOCK_WALK_H
#define BITCOIN_INSTANTSEND_RELOCK_WALK_H

#include <hash.h>
#include <uint256.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <set>
#include <tuple>
#include <utility>
#include <vector>

namespace instantsend {
/** Which of the transactions that wait without a lock of BLS24-509 a quorum member signs for, and when
 *  (NetInstantSend::RelockStep).
 *
 *  A transaction is locked when a threshold of the members sign for it within the life of a signing session,
 *  and a member keeps a few sessions open at a time. So the members have to be at the same transactions, with
 *  nothing between them that says so. What a member signs for next is a function of what all members have: the
 *  chain, the transactions that wait and the locks that have come. No member's time of day is in it.
 *  - The order of the list is that of the hashes of the tip's hash with each transaction's: the same on every
 *    member at that tip, new with every block, and not known before the block is.
 *  - A member signs for the first transactions of that order that still wait, as many as fit its sessions. A
 *    transaction leaves when its lock comes, which every member sees, and the next of the order takes its
 *    place. A member that joins late, or was restarted, is at once where the others are: at the first that wait.
 *  - A transaction holds its place for HOLD_SECONDS, a third of the life of its sessions. A member that has
 *    transactions which too few of the others have (their mempools differ) is then behind the others by less
 *    than a session lives, and its shares still meet theirs. Were a place held for as long as the sessions
 *    live, such a member would come to each transaction when the others had given it up.
 *  - A new tip starts everything anew. What was signed for under the tip before stays open where it is and
 *    takes none of the places of the new order, so that members that have the block seconds apart are not kept
 *    from the new order by what they began under the old one. It is counted against a wider bound (MAX_OPEN)
 *    until it is locked or has run out: blocks that come in a burst do not open sessions without end.
 *  - A transaction that has not been locked RETRY_SECONDS after this member signed for it gives up its place
 *    until the next tip, or until the member has been through its whole list and has nothing open: then it
 *    begins the list again. That is a length of time on the member's own clock, from a moment that an arrival
 *    set, and the only use of a clock in here: a clock that is hours off changes nothing. Members that began
 *    together are through together, to the seconds a lock takes to reach them.
 *  - From then on such a transaction stands behind every transaction that this member has not signed for yet,
 *    under every tip. What too few members have comes back to those that have it once in a time through the
 *    list and not at the head of the order of every block, where it would be more of what is left with every
 *    transaction that is locked.
 *  - The transactions with a lock of BLS12-381, which were shown as final, come before those with no lock.
 */
class RelockWalk
{
public:
    //! Signing sessions that are kept open at a time, of the at least 100 that a member takes from a peer for a
    //! quorum type (GetMaxSessionsForPeer in llmq/signing_shares.cpp)
    static constexpr size_t SESSION_BUDGET{24};
    //! With those whose place was given to the next and those that were opened under earlier tips, all of which
    //! can still be open
    static constexpr size_t MAX_OPEN{3 * SESSION_BUDGET};
    //! How long a transaction that has no lock yet holds its place
    static constexpr int64_t HOLD_SECONDS{20};
    //! A session that has not given a signature after this long has run out
    //! (CSigSharesManager::SESSION_NEW_SHARES_TIMEOUT)
    static constexpr int64_t RETRY_SECONDS{65};

    //! The place of a transaction in the list at a tip
    [[nodiscard]] static uint256 Place(const uint256& tip, const uint256& txid)
    {
        return ::SerializeHash(std::make_pair(tip, txid));
    }

    //! The list anew at this tip: the transactions that wait with a lock of BLS12-381, and those with no lock
    void SetList(const uint256& tip, const std::vector<uint256>& locked, const std::vector<uint256>& unlocked)
    {
        if (tip != m_tip) {
            m_tip = tip;
            m_carried.merge(m_in_flight);
            m_in_flight.clear();
            m_given_up.clear();
        }
        m_blocked.clear();
        m_ready.clear();
        m_queue.clear();
        m_queue.reserve(locked.size() + unlocked.size());
        std::set<uint256> tried;
        for (const auto* part : {&locked, &unlocked}) {
            //! Whether it was given up before, its place, the transaction
            std::vector<std::tuple<bool, uint256, uint256>> placed;
            placed.reserve(part->size());
            for (const uint256& txid : *part) {
                const bool was_tried{m_tried.count(txid) != 0};
                if (was_tried) tried.insert(txid);
                placed.emplace_back(was_tried, Place(tip, txid), txid);
            }
            std::sort(placed.begin(), placed.end());
            for (const auto& entry : placed)
                m_queue.push_back(std::get<2>(entry));
        }
        // Only what is listed is remembered
        m_tried = std::move(tried);
        m_next = 0;
        if (m_queue.empty()) {
            m_in_flight.clear();
            m_carried.clear();
        }
    }

    //! The lock of BLS24-509 of this transaction has come
    void Locked(const uint256& txid)
    {
        m_in_flight.erase(txid);
        m_carried.erase(txid);
        m_tried.erase(txid);
        Wake(txid);
    }

    [[nodiscard]] bool Idle() const { return m_queue.empty() && m_in_flight.empty() && m_carried.empty(); }
    [[nodiscard]] bool InFlight(const uint256& txid) const { return m_in_flight.count(txid) != 0; }
    //! Sessions that this member opened for the tip it is at and that can still be open, and with those of
    //! earlier tips
    [[nodiscard]] size_t OpenSessions() const { return Sessions(m_in_flight); }
    [[nodiscard]] size_t OpenSessionsOfAllTips() const { return Sessions(m_in_flight) + Sessions(m_carried); }

    /** One step. `now` is used for the time since this member signed for a transaction and for nothing else.
     *  waits(txid): whether the transaction is still there without its lock of BLS24-509.
     *  start(txid, parent): signs for it and says how many sessions that opens; 0 if it cannot be signed for
     *  now, which takes none of the budget. If that is for a parent of it that waits for its own lock, the
     *  parent is named, and the transaction is signed for when that lock has come; otherwise at the next list. */
    template <typename Waits, typename Start>
    void Step(int64_t now, Waits&& waits, Start&& start)
    {
        for (auto it = m_carried.begin(); it != m_carried.end();) {
            const bool locked{!waits(it->first)};
            if (locked) Wake(it->first);
            it = locked || now - it->second.started >= RETRY_SECONDS ? m_carried.erase(it) : std::next(it);
        }
        //! The sessions of the transactions that hold a place, and of all that can still be open
        size_t sessions{0}, open{Sessions(m_carried)};
        for (auto it = m_in_flight.begin(); it != m_in_flight.end();) {
            if (!waits(it->first)) {
                Wake(it->first);
                it = m_in_flight.erase(it);
                continue;
            }
            if (now - it->second.started >= RETRY_SECONDS) {
                m_given_up.insert(it->first);
                m_tried.insert(it->first);
                it = m_in_flight.erase(it);
                continue;
            }
            if (now - it->second.started < HOLD_SECONDS) sessions += it->second.sessions;
            open += it->second.sessions;
            ++it;
        }
        const auto sign_for = [&](const uint256& txid) {
            if (m_in_flight.count(txid) != 0 || m_given_up.count(txid) != 0 || !waits(txid)) return;
            uint256 parent;
            const size_t tx_sessions{start(txid, parent)};
            if (tx_sessions == 0) {
                if (!parent.IsNull()) m_blocked.emplace(parent, txid);
                return;
            }
            // The sessions of one that was signed for under the tip before are the same sessions
            if (const auto carried{m_carried.find(txid)}; carried != m_carried.end()) {
                open -= carried->second.sessions;
                m_carried.erase(carried);
            }
            m_in_flight.emplace(txid, Entry{now, tx_sessions});
            sessions += tx_sessions;
            open += tx_sessions;
        };
        const auto room = [&] { return sessions < SESSION_BUDGET && open < MAX_OPEN; };
        // What a lock that came has made room for comes first, in the order in which the locks came
        size_t taken{0};
        while (taken < m_ready.size() && room())
            sign_for(m_ready[taken++]);
        m_ready.erase(m_ready.begin(), m_ready.begin() + taken);
        while (m_next < m_queue.size() && room())
            sign_for(m_queue[m_next++]);
        if (m_next >= m_queue.size() && m_in_flight.empty() && m_ready.empty() && !m_given_up.empty()) {
            // Through the list, and nothing open: what was given up has its next turn, without waiting for a block
            m_given_up.clear();
            m_blocked.clear();
            m_next = 0;
        }
    }

private:
    struct Entry {
        int64_t started{0};
        size_t sessions{0};
    };
    [[nodiscard]] static size_t Sessions(const std::map<uint256, Entry>& entries)
    {
        size_t sessions{0};
        for (const auto& [_, entry] : entries)
            sessions += entry.sessions;
        return sessions;
    }

    //! The transactions that waited for this one's lock can be signed for
    void Wake(const uint256& parent)
    {
        const auto [first, last]{m_blocked.equal_range(parent)};
        for (auto it = first; it != last; ++it)
            m_ready.push_back(it->second);
        m_blocked.erase(first, last);
    }

    //! The tip whose hash gives the order, and the list in that order
    uint256 m_tip;
    std::vector<uint256> m_queue;
    //! The first of the list that was not looked at since it was made
    size_t m_next{0};
    std::map<uint256, Entry> m_in_flight;
    //! Signed for at an earlier tip, and neither locked nor run out since
    std::map<uint256, Entry> m_carried;
    //! Signed for and not locked in time: not again before the next tip, or the next time through the list
    std::set<uint256> m_given_up;
    //! Given up at any time since it was listed: behind what was not, in every list
    std::set<uint256> m_tried;
    //! By the parent whose lock they wait for, and those whose parent has it since
    std::multimap<uint256, uint256> m_blocked;
    std::vector<uint256> m_ready;
};
} // namespace instantsend

#endif // BITCOIN_INSTANTSEND_RELOCK_WALK_H
