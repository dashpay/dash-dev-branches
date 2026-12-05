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
#include <optional>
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
 *  nothing between them that says so. What a member signs for is a function of what all members have: a block
 *  that all of them have, the transactions that wait, and the locks that have come. No member's time of day is
 *  in it, and neither is the block that a member has last.
 *  - The order of the list is that of the hashes of the basis' hash with each transaction's. The basis is the
 *    block at BasisHeight of the member's tip: BASIS_BLOCKS or more below it, and the same block for
 *    BASIS_BLOCKS blocks. Members that are blocks apart have the same basis, but for the time by which they
 *    differ at one block in BASIS_BLOCKS.
 *  - A member signs for the first transactions of that order that still wait and that it has not passed over,
 *    as many as fit SESSION_BUDGET. A transaction leaves when its lock comes, which every member sees, and the
 *    next of the order takes its place. Members with the same basis are at the same transactions, whenever
 *    each of them began.
 *  - A member passes a transaction over on one kind of evidence, which all members have: PASS_LOCKS locks have
 *    come, since the member signed for it, of transactions that stand behind it in the order and that the
 *    member signed for under this basis as well. Then enough of the others have been past it in this order. (A
 *    lock of a transaction that the member did not sign for so says nothing of that: it was begun under the
 *    basis before, or the members signed for it when it came.) A member that needs the place passes over the
 *    one with the most such locks. The members that have a transaction which too few of the others have pass
 *    it over together.
 *  - Nothing else makes a member give up a transaction that the others have not been past: no length of time,
 *    and no block. A member that is at transactions before the others (it had the block that changed the basis
 *    first; its list is shorter) keeps them, and signs for each again every RETRY_SECONDS, which is when the
 *    sessions of its last signing have run out, so that its share counts when the others come. The lengths of
 *    time in here are counted from the moment the member signed, on a clock that only runs forward.
 *  - A transaction that has had its place for RETRY_SECONDS no longer counts against SESSION_BUDGET: the member
 *    goes on to the next ones while it keeps the old ones open, up to MAX_OPEN sessions in all, and there it
 *    stops until a lock comes. The sessions of what was passed over count until they have run out.
 *  - Under the next basis the order is another one and nothing is passed over: members that were apart are
 *    together again. A member that has been through its whole list begins it again.
 *  - What a member has passed over once stands behind what it has not, under every basis. A transaction that
 *    too few members have comes back to those that have it once in a time through their list, and not among
 *    the first of every order, where its sessions would be a larger share of the member's with every
 *    transaction that is locked. The members that have such a transaction passed it over at the same lock, so
 *    this is the same on them; a member that was restarted has it to learn once more.
 *  - Such a transaction, and no other, gives its place up without a lock: when it has had the place for
 *    STALE_SECONDS, its sessions have run out and another waits for a place. Without that, a member whose first
 *    places are all taken by what nobody else signs for sees no lock and stands still until the next basis, and
 *    the few transactions in its list that the others do sign for wait behind them.
 *  - A member under whose basis no transaction that it signed for was locked at all has been at transactions
 *    that the others did not sign for: when the basis changes, what has had a place for STALE_SECONDS stands
 *    behind from then on as well. So a member is at the same transactions for one basis at most, whatever its
 *    list is made of: with every basis it either has a lock or leaves behind what it held. One lock is enough
 *    to leave everything where it is, since the others may only be slow, and a member that gave up what slower
 *    members are on their way to would be past them when they come. The lock has to be of a transaction that
 *    waited when the basis began: one that came since and was locked says nothing of the list.
 *  - The transactions with a lock of BLS12-381, which were shown as final, come before those with no lock. Of
 *    those with no lock, the ones of which the network has shown another spend of an input come last. Two
 *    transactions that spend the same input, each sent to a part of the members, are what a payer can make at
 *    will that members sign for and never lock, and can make for the first places of an order once its basis
 *    is known. Every node that has one of the two is offered the other by those that have it, so the members
 *    know both for what they are whenever each of them got its own. (When a member got a transaction is not in
 *    here: the height at which it entered the member's mempool was, and members whose mempools took the same
 *    transactions at different heights were at different transactions for it.) A member that signed for such
 *    a transaction before it saw the other gives the place to one that has none as soon as one needs it.
 */
class RelockWalk
{
public:
    //! Signing sessions of the transactions that a member has begun to sign for within RETRY_SECONDS, of the at
    //! least 100 that a member takes from a peer for a quorum type (GetMaxSessionsForPeer in
    //! llmq/signing_shares.cpp)
    static constexpr size_t SESSION_BUDGET{24};
    //! With those of the transactions that it keeps open for longer, and of those that it has passed over and
    //! whose sessions have not run out. A member begins no transaction while this many sessions are open or
    //! SESSION_BUDGET are recent, so what is open at most is one session fewer and those of one transaction
    //! more: a transaction of many inputs has its turn like any other.
    static constexpr size_t MAX_OPEN{3 * SESSION_BUDGET};
    //! A session that has not given a signature after this long has run out
    //! (CSigSharesManager::SESSION_NEW_SHARES_TIMEOUT)
    static constexpr int64_t RETRY_SECONDS{65};
    //! Locks of transactions behind it in the order after which a transaction is passed over. More than one: two
    //! groups of members that are at different bases, for the time by which their blocks differ, sign for some
    //! of the same transactions by chance, and such a lock says nothing about what stands before it.
    static constexpr int PASS_LOCKS{3};
    //! A transaction that the others have been past before keeps a place for this long when another waits for it:
    //! three lives of a session
    static constexpr int64_t STALE_SECONDS{3 * RETRY_SECONDS};
    //! The basis is the same block for this many blocks, and that many or more below the tip
    static constexpr int BASIS_BLOCKS{8};

    //! The height of the block that gives the order to a member whose tip is at this height
    [[nodiscard]] static int BasisHeight(int tip_height)
    {
        return tip_height < BASIS_BLOCKS ? 0 : (tip_height - BASIS_BLOCKS) / BASIS_BLOCKS * BASIS_BLOCKS;
    }
    //! The place of a transaction in the list under a basis
    [[nodiscard]] static uint256 Place(const uint256& basis, const uint256& txid)
    {
        return ::SerializeHash(std::make_pair(basis, txid));
    }

    /** The list anew: the transactions that wait with a lock of BLS12-381, those with no lock, and those with no
     *  lock of which the network has shown another spend of one of their inputs. */
    void SetList(const uint256& basis, const std::vector<uint256>& locked, const std::vector<uint256>& unlocked,
                 const std::vector<uint256>& contested)
    {
        const bool new_basis{basis != m_basis};
        if (new_basis) {
            // Nothing that the member signed for under the basis that ends was locked: what it has had a place
            // for since STALE_SECONDS before its last step, the others did not sign for
            if (!m_lock_of_this_basis) {
                for (const auto& [txid, entry] : m_placed) {
                    if (m_stepped_at - entry.first_signed_at >= STALE_SECONDS) m_left_behind.insert(txid);
                }
            }
            m_lock_of_this_basis = false;
            // Another order: nothing of it is passed over yet, and what has a place in it is found anew
            m_basis = basis;
            m_passed.clear();
            m_open.merge(m_placed);
            m_placed.clear();
            for (auto& [_, entry] : m_open)
                entry.this_basis = false;
        }
        m_blocked.clear();
        m_ready.clear();
        m_queue.clear();
        m_rank.clear();
        m_counted.clear();
        m_queue.reserve(locked.size() + unlocked.size() + contested.size());
        m_contested = {contested.begin(), contested.end()};
        std::set<uint256> left_behind;
        for (const auto* part : {&locked, &unlocked, &contested}) {
            //! Whether the others have left it behind before, its place, the transaction
            std::vector<std::tuple<bool, uint256, uint256>> placed;
            placed.reserve(part->size());
            for (const uint256& txid : *part) {
                const bool behind{m_left_behind.count(txid) != 0};
                if (behind) left_behind.insert(txid);
                placed.emplace_back(behind, Place(basis, txid), txid);
            }
            std::sort(placed.begin(), placed.end());
            for (const auto& entry : placed)
                m_queue.push_back(std::get<2>(entry));
        }
        m_rank.reserve(m_queue.size());
        for (size_t rank{0}; rank < m_queue.size(); rank++)
            m_rank.emplace_back(m_queue[rank], rank);
        std::sort(m_rank.begin(), m_rank.end());
        if (new_basis) {
            // What waited when the basis began: a lock of one of these says that the others are at this list
            m_at_basis = m_queue;
            std::sort(m_at_basis.begin(), m_at_basis.end());
        }
        // Only what is listed is remembered, and has a place
        m_left_behind = std::move(left_behind);
        std::erase_if(m_passed, [&](const uint256& txid) { return !Rank(txid); });
        for (auto it = m_placed.begin(); it != m_placed.end();) {
            if (Rank(it->first)) {
                ++it;
                continue;
            }
            m_open.insert(*it);
            it = m_placed.erase(it);
        }
        m_next = 0;
        m_listed = true;
        if (m_queue.empty()) m_open.clear();
    }

    //! The lock of BLS24-509 of this transaction has come
    void Locked(const uint256& txid)
    {
        // Whether the member signed for it under this basis: then it is a lock that the order of this basis
        // gave. One that the member did not sign for so (it was signed for under the basis before, or by the
        // members as a transaction that had just come) says nothing about where the others are in this order.
        bool of_this_order{false};
        for (auto* entries : {&m_placed, &m_open}) {
            if (const auto it{entries->find(txid)}; it != entries->end()) {
                of_this_order |= it->second.this_basis;
                entries->erase(it);
            }
        }
        m_passed.erase(txid);
        m_left_behind.erase(txid);
        Wake(txid);
        m_lock_of_this_basis |= of_this_order && std::binary_search(m_at_basis.begin(), m_at_basis.end(), txid);
        const auto rank{Rank(txid)};
        if (!of_this_order || !rank || !m_counted.insert(txid).second) return;
        // The members have locked one that stands behind these
        for (auto& [placed, entry] : m_placed) {
            if (const auto place{Rank(placed)}; place && *place < *rank) ++entry.locks_behind;
        }
    }

    [[nodiscard]] bool Idle() const { return m_queue.empty() && m_placed.empty() && m_open.empty(); }
    [[nodiscard]] bool HasPlace(const uint256& txid) const { return m_placed.count(txid) != 0; }
    [[nodiscard]] bool PassedOver(const uint256& txid) const { return m_passed.count(txid) != 0; }
    //! Sessions of the transactions that the member keeps signing for, and with those that can still be open of
    //! transactions that it has passed over
    [[nodiscard]] size_t PlacedSessions() const { return Sessions(m_placed); }
    [[nodiscard]] size_t OpenSessions() const { return Sessions(m_placed) + Sessions(m_open); }

    /** One step. `now` is used for the time since this member signed for a transaction and for nothing else:
     *  seconds of a clock that does not go back.
     *  waits(txid): whether the transaction is still there without its lock of BLS24-509.
     *  start(txid, parent): signs for it and says how many sessions that opens; 0 if it cannot be signed for
     *  now, which takes no place. If that is for a parent of it that waits for its own lock, the parent is
     *  named, and the transaction is signed for when that lock has come; otherwise at the next list. */
    template <typename Waits, typename Start>
    void Step(int64_t now, Waits&& waits, Start&& start)
    {
        m_stepped_at = now;
        for (auto it = m_open.begin(); it != m_open.end();) {
            const bool locked{!waits(it->first)};
            if (locked) Wake(it->first);
            it = locked || now - it->second.signed_at >= RETRY_SECONDS ? m_open.erase(it) : std::next(it);
        }
        //! The sessions that count against SESSION_BUDGET, and all that can be open
        size_t recent{0}, open{Sessions(m_open)};
        //! Whether a transaction is without a place that could have one
        const bool another_waits{m_next < m_queue.size() || !m_ready.empty() || !m_passed.empty()};
        for (auto it = m_placed.begin(); it != m_placed.end();) {
            Entry& entry{it->second};
            if (!waits(it->first)) {
                Wake(it->first);
                it = m_placed.erase(it);
                continue;
            }
            if (now - entry.signed_at >= RETRY_SECONDS) {
                if (another_waits && now - entry.first_signed_at >= STALE_SECONDS &&
                    m_left_behind.count(it->first) != 0) {
                    // The others were past it once and it has had its place for long: the place goes to one that
                    // waits, and it has its next turn when the member is through its list
                    m_passed.insert(it->first);
                    it = m_placed.erase(it);
                    continue;
                }
                // Its sessions have run out and it has its place: once more, for the members that come to it now
                uint256 parent;
                const size_t sessions{start(it->first, parent)};
                if (sessions == 0) {
                    it = m_placed.erase(it);
                    continue;
                }
                entry.signed_at = now;
                entry.sessions = sessions;
            }
            if (entry.Recent(now)) recent += entry.sessions;
            open += entry.sessions;
            ++it;
        }
        const auto room = [&] { return recent < SESSION_BUDGET && open < MAX_OPEN; };
        const auto sign_for = [&](const uint256& txid) {
            if (m_placed.count(txid) != 0 || m_passed.count(txid) != 0 || !waits(txid)) return;
            uint256 parent;
            const size_t sessions{start(txid, parent)};
            if (sessions == 0) {
                if (!parent.IsNull()) m_blocked.emplace(parent, txid);
                return;
            }
            // The sessions of one that was signed for before are the same sessions
            if (const auto before{m_open.find(txid)}; before != m_open.end()) {
                open -= before->second.sessions;
                m_open.erase(before);
            }
            m_placed.emplace(txid, Entry{now, now, sessions, 0, true, true});
            recent += sessions;
            open += sessions;
        };
        if (m_listed) {
            // The first of the list as it is now are what the budget is for. A transaction that the member signed
            // for and that stands behind them (it was listed before they were) keeps its sessions open and counts
            // against the budget no more.
            m_listed = false;
            size_t first{0};
            std::set<uint256> among_the_first;
            for (; m_next < m_queue.size() && first < SESSION_BUDGET && open < MAX_OPEN; ++m_next) {
                const uint256& txid{m_queue[m_next]};
                if (m_passed.count(txid) != 0 || !waits(txid)) continue;
                if (m_placed.count(txid) == 0) sign_for(txid);
                if (const auto it{m_placed.find(txid)}; it != m_placed.end()) {
                    first += it->second.sessions;
                    among_the_first.insert(txid);
                }
            }
            recent = 0;
            for (auto& [txid, entry] : m_placed) {
                if (among_the_first.count(txid) == 0 && first >= SESSION_BUDGET) entry.counts = false;
                if (entry.Recent(now)) recent += entry.sessions;
            }
        }
        const auto pass_one_over = [&](const uint256& for_txid) {
            // The one that the others have most evidently been past
            auto most{m_placed.end()};
            for (auto it = m_placed.begin(); it != m_placed.end(); ++it) {
                if (it->second.locks_behind >= PASS_LOCKS &&
                    (most == m_placed.end() || it->second.locks_behind > most->second.locks_behind)) {
                    most = it;
                }
            }
            if (most == m_placed.end() && m_contested.count(for_txid) == 0) {
                // Or one that the member signed for before it saw another spend of its input, for one that has
                // none
                most = std::find_if(m_placed.begin(), m_placed.end(),
                                    [&](const auto& placed) { return m_contested.count(placed.first) != 0; });
            }
            if (most == m_placed.end()) return false;
            if (most->second.Recent(now)) recent -= most->second.sessions;
            m_passed.insert(most->first);
            m_left_behind.insert(most->first);
            m_open.insert(*most);
            m_placed.erase(most);
            return true;
        };
        // What a lock that came has made room for comes first, in the order in which the locks came
        size_t taken{0};
        while (taken < m_ready.size()) {
            if (room()) {
                sign_for(m_ready[taken++]);
            } else if (!pass_one_over(m_ready[taken])) {
                break;
            }
        }
        m_ready.erase(m_ready.begin(), m_ready.begin() + taken);
        while (m_next < m_queue.size()) {
            const uint256& txid{m_queue[m_next]};
            if (m_placed.count(txid) != 0 || m_passed.count(txid) != 0 || !waits(txid)) {
                ++m_next;
            } else if (room()) {
                sign_for(txid);
                ++m_next;
            } else if (!pass_one_over(txid)) {
                break;
            }
        }
        if (m_next >= m_queue.size() && m_ready.empty() && !m_passed.empty() && room()) {
            // Through the list: what was passed over has its next turn
            m_passed.clear();
            m_blocked.clear();
            m_next = 0;
        }
    }

private:
    struct Entry {
        //! When this member first signed for it, and when last
        int64_t first_signed_at{0};
        int64_t signed_at{0};
        size_t sessions{0};
        //! Locks that came since for transactions behind it in the order
        int locks_behind{0};
        //! It counts against SESSION_BUDGET while it is recent
        bool counts{true};
        //! The member signed for it under the basis it has now
        bool this_basis{true};
        [[nodiscard]] bool Recent(int64_t now) const { return counts && now - first_signed_at < RETRY_SECONDS; }
    };
    [[nodiscard]] static size_t Sessions(const std::map<uint256, Entry>& entries)
    {
        size_t sessions{0};
        for (const auto& [_, entry] : entries)
            sessions += entry.sessions;
        return sessions;
    }

    //! The rank of a transaction in the list, if it is listed
    [[nodiscard]] std::optional<size_t> Rank(const uint256& txid) const
    {
        const auto it{std::lower_bound(m_rank.begin(), m_rank.end(), std::make_pair(txid, size_t{0}))};
        if (it == m_rank.end() || it->first != txid) return std::nullopt;
        return it->second;
    }

    //! The transactions that waited for this one's lock can be signed for
    void Wake(const uint256& parent)
    {
        const auto [first, last]{m_blocked.equal_range(parent)};
        for (auto it = first; it != last; ++it)
            m_ready.push_back(it->second);
        m_blocked.erase(first, last);
    }

    //! The block whose hash gives the order, the list in that order and each one's rank in it
    uint256 m_basis;
    std::vector<uint256> m_queue;
    std::vector<std::pair<uint256, size_t>> m_rank;
    //! Those whose lock has come since the list was made
    std::set<uint256> m_counted;
    //! The first of the list that was not looked at since it was made
    size_t m_next{0};
    //! A list was made since the last step
    bool m_listed{false};
    //! The time of the last step
    int64_t m_stepped_at{0};
    //! A transaction that the member signed for under the basis it has now, and that waited when the basis began,
    //! was locked
    bool m_lock_of_this_basis{false};
    //! What was listed when the basis began, sorted
    std::vector<uint256> m_at_basis;
    //! The listed transactions of which another spend of an input was seen
    std::set<uint256> m_contested;
    //! The transactions that the member signs for
    std::map<uint256, Entry> m_placed;
    //! Signed for, then passed over or of another basis, and neither locked nor run out since
    std::map<uint256, Entry> m_open;
    //! Passed over: not again before the member is through its list, or the next basis
    std::set<uint256> m_passed;
    //! Passed over at any time since it was listed: behind what was not, under every basis
    std::set<uint256> m_left_behind;
    //! By the parent whose lock they wait for, and those whose parent has it since
    std::multimap<uint256, uint256> m_blocked;
    std::vector<uint256> m_ready;
};
} // namespace instantsend

#endif // BITCOIN_INSTANTSEND_RELOCK_WALK_H
