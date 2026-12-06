// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_BLS24_SEAM_H
#define BITCOIN_PQMN_BLS24_SEAM_H

#include <span.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <vector>

/** The operator's key on BLS24-509 (role 4 of a key entry), as far as this code needs the
 *  curve: one question. This build has no such curve and answers "no", so an entry with such
 *  a key is refused. The branch that has the curve gives VerifyBls24OperatorKey its body. */
namespace pqmn {

inline constexpr size_t BLS24_PUBKEY_SIZE{256};
inline constexpr size_t BLS24_SIG_SIZE{64};

/** Whether `pubkey` encodes a point of G2 in the subgroup that is not infinity, and `pop` is
 *  its proof of possession over the 32 bytes of `m_pop`, under the curve's proof-of-possession
 *  tag. */
[[nodiscard]] bool VerifyBls24OperatorKey(Span<const uint8_t> pubkey, Span<const uint8_t> pop, const uint256& m_pop);

/** For tests only (regtest, -pqmnbls24standin): a stand-in for the curve. A key is any 256
 *  bytes that are not all zero, and its proof a hash anyone can compute. */
void SetBls24StandInForTesting(bool enabled);
[[nodiscard]] std::vector<uint8_t> Bls24StandInPop(Span<const uint8_t> pubkey, const uint256& m_pop);

} // namespace pqmn

#endif // BITCOIN_PQMN_BLS24_SEAM_H
