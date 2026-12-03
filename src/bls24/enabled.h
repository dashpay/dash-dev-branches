// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_BLS24_ENABLED_H
#define BITCOIN_BLS24_ENABLED_H

namespace bls24 {
/**
 * Whether the network this process is on has the curve in its rules, at any height. While it has
 * not, which is the default, no point is decoded: Decode() fails without reading the bytes, so
 * that no code of the curve runs on bytes from a peer, a block or a file. The parsers that tell a
 * payload of the curve by its version or its size ask the same question and read such a payload
 * as they did before the curve existed.
 *
 * The answer is that of the chain parameters: whether they have quorum types on the curve
 * (Consensus::Params::HasBls24Quorums). It is set where parameters become those of the process,
 * in SelectParams() and by a ChainstateManager for the parameters it is given.
 */
[[nodiscard]] bool Enabled();
void SetEnabled(bool enabled);
} // namespace bls24

#endif // BITCOIN_BLS24_ENABLED_H
