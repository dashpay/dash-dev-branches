// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/bls24_seam.h>

#include <crypto/sha256.h>

#include <algorithm>
#include <atomic>

namespace pqmn {
namespace {
std::atomic<bool> g_stand_in{false};
} // namespace

bool VerifyBls24OperatorKey(Span<const uint8_t> pubkey, Span<const uint8_t> pop, const uint256& m_pop)
{
    if (!g_stand_in) return false;
    return pubkey.size() == BLS24_PUBKEY_SIZE && std::ranges::any_of(pubkey, [](uint8_t byte) { return byte != 0; }) &&
           std::ranges::equal(pop, Bls24StandInPop(pubkey, m_pop));
}

void SetBls24StandInForTesting(bool enabled) { g_stand_in = enabled; }

std::vector<uint8_t> Bls24StandInPop(Span<const uint8_t> pubkey, const uint256& m_pop)
{
    std::vector<uint8_t> out(BLS24_SIG_SIZE);
    for (const uint8_t half : {0, 1}) {
        const uint8_t prefix[2]{1, half};
        CSHA256().Write(prefix, 2).Write(pubkey.data(), pubkey.size()).Write(m_pop.begin(), m_pop.size()).Finalize(
            out.data() + half * CSHA256::OUTPUT_SIZE);
    }
    return out;
}

} // namespace pqmn
