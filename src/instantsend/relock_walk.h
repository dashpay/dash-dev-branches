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
#include <map>
#include <utility>
#include <vector>

namespace instantsend {
/** Which of the transactions that wait with a lock of BLS12-381 a quorum member signs for again on BLS24-509,
 *  and when (NetInstantSend::RelockStep).
 *
 *  A transaction is locked when a threshold of the members sign for it within the life of a signing session,
 *  and a member keeps a few sessions open at a time. So the members have to be at the same transactions, with
 *  nothing between them that says so. What makes them is in here and nowhere else:
 *  - the list is in the order of the hashes, the same on every member that has the same transactions;
 *  - it is walked as a ring, on from the last transaction that was looked at, also in a list that is made anew;
 *  - a transaction whose sessions ran out gives up its place and is signed for again when the walk comes to it.
 *    Were it to keep its place, two members that had started different transactions, each with its budget
 *    full, would sign for their own again and again and wait for each other for as long as the overlap lasts;
 *  - at the start of each period of RETRY_SECONDS of the clock every member sets its place to the same point of
 *    the list, which the period names. Members whose lists differed for a moment, or that were not all there
 *    when the walk began, are then together again, and not one budget behind each other all the way around.
 */
class RelockWalk
{
public:
    //! Signing sessions that are kept open at a time, of the at least 100 that a member takes from a peer for a
    //! quorum type (GetMaxSessionsForPeer in llmq/signing_shares.cpp)
    static constexpr size_t SESSION_BUDGET{24};
    //! A session that has not given a signature after this long has run out
    //! (CSigSharesManager::SESSION_NEW_SHARES_TIMEOUT)
    static constexpr int64_t RETRY_SECONDS{65};
    //! How soon the walk starts again from the beginning of the list, at the earliest
    static constexpr int64_t RESTART_SECONDS{5};

    //! A list that is made anew, in the order of the hashes
    void SetList(std::vector<uint256> sorted_txids)
    {
        m_queue = std::move(sorted_txids);
        m_next = std::upper_bound(m_queue.begin(), m_queue.end(), m_cursor) - m_queue.begin();
        if (m_queue.empty()) m_in_flight.clear();
    }

    [[nodiscard]] bool Idle() const { return m_queue.empty() && m_in_flight.empty(); }
    [[nodiscard]] bool InFlight(const uint256& txid) const { return m_in_flight.count(txid) != 0; }
    [[nodiscard]] size_t OpenSessions() const
    {
        size_t sessions{0};
        for (const auto& [_, entry] : m_in_flight)
            sessions += entry.sessions;
        return sessions;
    }

    /** One step at this time of the clock.
     *  waits(txid): whether the transaction is still there without its lock of BLS24-509.
     *  start(txid): signs for it and says how many sessions that opens; 0 if it cannot be signed for now (a
     *  parent of it waits for its own lock), which takes none of the budget, and its turn comes again when the
     *  walk is around. */
    template <typename Waits, typename Start>
    void Step(int64_t now, Waits&& waits, Start&& start)
    {
        size_t sessions{0};
        for (auto it = m_in_flight.begin(); it != m_in_flight.end();) {
            if (now - it->second.started >= RETRY_SECONDS || !waits(it->first)) {
                it = m_in_flight.erase(it);
                continue;
            }
            sessions += it->second.sessions;
            ++it;
        }
        if (const int64_t period{now / RETRY_SECONDS}; period != m_period) {
            m_period = period;
            m_cursor = ::SerializeHash(period);
            m_next = std::upper_bound(m_queue.begin(), m_queue.end(), m_cursor) - m_queue.begin();
        }
        for (size_t looked{0}; looked < m_queue.size() && sessions < SESSION_BUDGET; ++looked) {
            if (m_next >= m_queue.size()) {
                if (now - m_restarted < RESTART_SECONDS) break;
                m_next = 0;
                m_restarted = now;
            }
            const uint256& txid{m_queue[m_next++]};
            m_cursor = txid;
            if (m_in_flight.count(txid) != 0 || !waits(txid)) continue;
            const size_t tx_sessions{start(txid)};
            if (tx_sessions == 0) continue;
            m_in_flight.emplace(txid, Entry{now, tx_sessions});
            sessions += tx_sessions;
        }
    }

private:
    struct Entry {
        int64_t started{0};
        size_t sessions{0};
    };
    std::vector<uint256> m_queue;
    //! The next of the list to look at, and the last that was: to find the place again in a new list
    size_t m_next{0};
    uint256 m_cursor;
    //! The period whose starting place the walk was last set to
    int64_t m_period{-1};
    int64_t m_restarted{0};
    std::map<uint256, Entry> m_in_flight;
};
} // namespace instantsend

#endif // BITCOIN_INSTANTSEND_RELOCK_WALK_H
