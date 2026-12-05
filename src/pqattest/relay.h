// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_RELAY_H
#define BITCOIN_PQATTEST_RELAY_H

#include <net_types.h>
#include <netaddress.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <utility>
#include <vector>

namespace pqattest {

/** Which peers let requests for attestations and certificates run out, and how often.
 *
 *  The ids of these objects follow from the block alone, so a peer can announce them before
 *  they exist and not answer. A peer that does so on `limit` occasions within `window` is
 *  asked last until the window is over. It is counted as whoever it costs something to be
 *  (KeyFor), so that connecting again does not start it afresh, and so that its connections
 *  count together.
 *
 *  Requests that run out within one request interval of each other are one occasion: the
 *  attestations of a block are asked of a peer together, and after a stall of this node the
 *  requests to every peer run out together. */
class ExpiredRequests
{
public:
    //! Whom a connection is counted as, and the connection's id where it is counted alone
    using Key = std::pair<std::vector<unsigned char>, NodeId>;

private:
    struct Count {
        int occasions{0};
        std::chrono::microseconds since{0};
        std::chrono::microseconds last{0};
    };
    const int m_limit;
    const std::chrono::microseconds m_window;
    const size_t m_max_addresses;
    std::map<Key, Count> m_counts;

    [[nodiscard]] bool Over(const Count& count, std::chrono::microseconds now) const
    {
        return now - count.since > m_window;
    }

public:
    ExpiredRequests(int limit, std::chrono::microseconds window, size_t max_addresses = 4096) :
        m_limit{limit},
        m_window{window},
        m_max_addresses{max_addresses}
    {
    }

    /** Whom a connection is counted as.
     *  - One that comes in over a network in which an address costs nothing (Tor, which arrives
     *    from this machine's Tor daemon; I2P; CJDNS): the network. Nothing tells who lets
     *    requests run out there from anybody else there, so while one of them does, all who
     *    come that way are asked last.
     *  - One whose address says nothing (not routable: a local network, a proxy in front of
     *    this node, a test): the connection. Connecting again starts it afresh; nothing
     *    better is known of it.
     *  - A peer this node chose: its address. This node made the connection.
     *  - Any other: its IPv4 address (also where IPv6 carries one), or the /48 of its IPv6
     *    address. */
    [[nodiscard]] static Key KeyFor(const CNetAddr& addr, Network through, bool inbound, NodeId id)
    {
        Key key{{static_cast<unsigned char>(through)}, NodeId{-1}};
        const auto who = [&](unsigned char kind, const std::vector<unsigned char>& bytes, size_t count) {
            key.first.push_back(kind);
            key.first.insert(key.first.end(), bytes.begin(), bytes.begin() + std::min(count, bytes.size()));
        };
        if (inbound && (through == NET_ONION || through == NET_I2P || through == NET_CJDNS)) {
            who('n', {}, 0);
        } else if (!addr.IsRoutable()) {
            key.second = id;
        } else if (!inbound) {
            const auto bytes{addr.GetAddrBytes()};
            who('a', bytes, bytes.size());
        } else if (addr.HasLinkedIPv4()) {
            const uint32_t ipv4{addr.GetLinkedIPv4()};
            who('4', {uint8_t(ipv4 >> 24), uint8_t(ipv4 >> 16), uint8_t(ipv4 >> 8), uint8_t(ipv4)}, 4);
        } else {
            who('6', addr.GetAddrBytes(), 6);
        }
        return key;
    }

    /** A request to this peer ran out. Returns whether that made it a peer that is asked last. */
    bool Expired(const Key& key, std::chrono::microseconds now, std::chrono::microseconds interval)
    {
        if (m_counts.size() >= m_max_addresses && !m_counts.count(key)) {
            std::erase_if(m_counts, [&](const auto& entry) { return Over(entry.second, now); });
            // Whoever has this many addresses to let requests run out from is not held up by a table
            if (m_counts.size() >= m_max_addresses) m_counts.erase(m_counts.begin());
        }
        Count& count{m_counts[key]};
        if (count.occasions == 0 || Over(count, now)) {
            count.occasions = 0;
            count.since = now;
        } else if (now - count.last < interval) {
            return false;
        }
        count.last = now;
        return ++count.occasions == m_limit;
    }

    [[nodiscard]] bool AskedLast(const Key& key, std::chrono::microseconds now) const
    {
        const auto it{m_counts.find(key)};
        return it != m_counts.end() && it->second.occasions >= m_limit && !Over(it->second, now);
    }

    /** A connection is gone. What was counted for it alone goes with it. */
    void Disconnected(const Key& key)
    {
        if (key.second != NodeId{-1}) m_counts.erase(key);
    }

    [[nodiscard]] size_t Size() const { return m_counts.size(); }
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_RELAY_H
