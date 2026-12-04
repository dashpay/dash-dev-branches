// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/spendwatch.h>

namespace pqsig {

uint64_t SpendWatch::Open()
{
    LOCK(m_mutex);
    m_watchers[++m_last_watcher];
    ++m_watchers_open;
    // A wallet that starts watching was shown nothing yet
    m_shown.clear();
    m_shown_in_order.clear();
    return m_last_watcher;
}

void SpendWatch::Close(uint64_t watcher)
{
    LOCK(m_mutex);
    if (m_watchers.erase(watcher) > 0) --m_watchers_open;
}

void SpendWatch::Add(uint64_t watcher, const std::vector<CScript>& scripts, const std::vector<std::pair<COutPoint, CTxOut>>& outputs)
{
    LOCK(m_mutex);
    const auto it{m_watchers.find(watcher)};
    if (it == m_watchers.end()) return;
    it->second.scripts.insert(scripts.begin(), scripts.end());
    for (const auto& [outpoint, txout] : outputs) it->second.outputs.try_emplace(outpoint, txout);
}

bool SpendWatch::IsWatched(const CScript& script) const
{
    LOCK(m_mutex);
    for (const auto& [id, watcher] : m_watchers) {
        if (watcher.scripts.count(script) > 0) return true;
    }
    return false;
}

std::optional<CTxOut> SpendWatch::Output(const COutPoint& outpoint) const
{
    LOCK(m_mutex);
    for (const auto& [id, watcher] : m_watchers) {
        if (const auto it{watcher.outputs.find(outpoint)}; it != watcher.outputs.end()) return it->second;
    }
    return std::nullopt;
}

bool SpendWatch::WasShown(const uint256& spend) const
{
    LOCK(m_mutex);
    return m_shown.count(spend) > 0;
}

void SpendWatch::NoteShown(const uint256& spend)
{
    static constexpr size_t MAX_SHOWN{10000};
    LOCK(m_mutex);
    if (!m_shown.insert(spend).second) return;
    m_shown_in_order.push_back(spend);
    if (m_shown_in_order.size() > MAX_SHOWN) {
        m_shown.erase(m_shown_in_order.front());
        m_shown_in_order.pop_front();
    }
}

} // namespace pqsig
