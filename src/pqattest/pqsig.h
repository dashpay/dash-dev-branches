// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_PQSIG_H
#define BITCOIN_PQATTEST_PQSIG_H

#include <span.h>
#include <support/allocators/secure.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>
#include <vector>

/** Post-quantum signature schemes used for masternode attestations.
 *
 *  This file is the only interface to the three vendored libraries
 *  (mldsa-native, xmss-reference and slhdsa-c). It knows nothing about
 *  masternodes, heights or messages: it signs and verifies byte strings. */
namespace pqattest {

enum class Scheme : uint8_t {
    MLDSA65 = 1, //!< ML-DSA-65, FIPS 204, pure mode with a context string
    //! XMSS-SHA2_h_256, RFC 8391, single tree, h in {10, 16, 20}, for attestations, with an
    //! SLH-DSA-SHA2-192s key (FIPS 205) for every other signature of the same holder
    XMSS = 2,
};

[[nodiscard]] bool IsValidScheme(uint8_t value);
[[nodiscard]] std::string_view SchemeName(Scheme scheme);
[[nodiscard]] std::optional<Scheme> SchemeFromName(std::string_view name);

namespace mldsa65 {
inline constexpr size_t PUBKEY_SIZE{1952};
inline constexpr size_t SECKEY_SIZE{4032};
inline constexpr size_t SIG_SIZE{3309};
inline constexpr size_t SEED_SIZE{32};
inline constexpr size_t RND_SIZE{32};
inline constexpr size_t MAX_CONTEXT_SIZE{255};

/** ML-DSA.KeyGen_internal: expands a 32-byte seed into a key pair. */
[[nodiscard]] bool KeyGen(Span<const uint8_t> seed, std::vector<uint8_t>& pubkey, SecureVector& seckey);

/** ML-DSA.Sign with an explicit 32-byte rnd. All-zero rnd is the deterministic
 *  variant of FIPS 204; fresh random bytes give the hedged variant. */
[[nodiscard]] bool Sign(Span<const uint8_t> seckey, Span<const uint8_t> msg, Span<const uint8_t> context,
                        Span<const uint8_t> rnd, std::vector<uint8_t>& sig);

/** ML-DSA.Verify. Wrong sizes are a verification failure, never an error. */
[[nodiscard]] bool Verify(Span<const uint8_t> pubkey, Span<const uint8_t> msg, Span<const uint8_t> context,
                          Span<const uint8_t> sig);
} // namespace mldsa65

namespace xmss {
inline constexpr size_t HASH_SIZE{32};
inline constexpr size_t OID_SIZE{4};
//! RFC 8391 public key with its OID: OID || root || SEED
inline constexpr size_t PUBKEY_SIZE{OID_SIZE + 2 * HASH_SIZE};
//! SK_SEED || SK_PRF || SEED
inline constexpr size_t SEED_SIZE{3 * HASH_SIZE};
inline constexpr size_t INDEX_SIZE{4};
inline constexpr size_t WOTS_LEN{67};

[[nodiscard]] constexpr bool IsSupportedHeight(int height) { return height == 10 || height == 16 || height == 20; }
//! RFC 8391 OID of XMSS-SHA2_h_256 (1, 2, 3 for h = 10, 16, 20)
[[nodiscard]] std::optional<uint32_t> OidForHeight(int height);
[[nodiscard]] std::optional<int> HeightFromOid(uint32_t oid);
//! Tree height of a well-formed public key, nullopt for anything else
[[nodiscard]] std::optional<int> HeightFromPubKey(Span<const uint8_t> pubkey);
[[nodiscard]] constexpr size_t SigSize(int height)
{
    return INDEX_SIZE + HASH_SIZE + WOTS_LEN * HASH_SIZE + static_cast<size_t>(height) * HASH_SIZE;
}
[[nodiscard]] constexpr uint32_t LeafCount(int height) { return uint32_t{1} << height; }

/** The leaf index a signature claims, or nullopt when it is too short to hold one. */
[[nodiscard]] std::optional<uint32_t> LeafIndex(Span<const uint8_t> sig);

/** RFC 8391 XMSS_verify. The signature must have exactly the length of the
 *  key's parameter set and a leaf index below 2^h. Callers that bind leaves to
 *  a position check LeafIndex() themselves. */
[[nodiscard]] bool Verify(Span<const uint8_t> pubkey, Span<const uint8_t> msg, Span<const uint8_t> sig);

/** Number of 32-byte nodes of a complete tree: 2^(h+1) - 1. */
[[nodiscard]] constexpr uint64_t NodeCount(int height) { return (uint64_t{2} << height) - 1; }
/** Position of node `index` of `level` (0 = leaves) in the flat node array. */
[[nodiscard]] constexpr uint64_t NodeOffset(int height, int level, uint32_t index)
{
    // Levels 0..level-1 hold 2^h + 2^(h-1) + ... + 2^(h-level+1) nodes.
    const uint64_t before{(uint64_t{2} << height) - (uint64_t{2} << (height - level))};
    return before + index;
}

/** Computes every node of the tree for a seed, leaves first, as one flat array
 *  of NodeCount(height) * 32 bytes. Leaf generation is spread over `threads`
 *  threads. Returns false, with `nodes` empty and the reason in `error`, if
 *  `interrupt` asked to stop, the input is malformed, a thread could not be
 *  started or a thread failed. It does not throw, and it has joined every
 *  thread it started when it returns. */
[[nodiscard]] bool BuildTree(int height, Span<const uint8_t> seed, int threads, std::vector<uint8_t>& nodes,
                             const std::function<bool()>& interrupt = {}, std::string* error = nullptr);

/** Test seam, empty outside tests. BuildTree calls it with a worker's number before it starts
 *  that worker's thread (in_worker = false) and where the worker begins its work (in_worker =
 *  true). What it throws there is what a thread that cannot be started, or a worker that runs
 *  out of memory, throws. Set and cleared only while no tree is being computed. */
inline std::function<void(uint32_t worker, bool in_worker)> g_build_tree_fault;

/** OID || root || SEED for a seed and the root of its tree. */
[[nodiscard]] std::vector<uint8_t> MakePubKey(int height, Span<const uint8_t> seed, Span<const uint8_t> root);

/** Reads node `index` of `level` into `out` (32 bytes). */
/** Whether every inner node of a stored tree is the hash of its two children. With the root
 *  equal to the public key's, every node is then the one BuildTree computed: 2^h - 1 hashes
 *  instead of the 2^h one-time keys a rebuild costs. */
[[nodiscard]] bool CheckTree(int height, Span<const uint8_t> pub_seed, Span<const uint8_t> nodes);

using NodeReader = std::function<bool(int level, uint32_t index, Span<uint8_t> out)>;

/** RFC 8391 XMSS_sign for a chosen leaf, with the authentication path read
 *  from precomputed nodes instead of being recomputed. The randomizer is
 *  PRF(SK_PRF, leaf), so signing one message twice with one leaf gives the
 *  same signature. The caller owns the rule that a leaf signs one message. */
[[nodiscard]] bool Sign(int height, Span<const uint8_t> seed, const NodeReader& nodes, uint32_t leaf,
                        Span<const uint8_t> msg, std::vector<uint8_t>& sig);

/** The reference implementation's signer, which recomputes the whole tree for
 *  each signature. Only for cross-checking Sign() in tests and benchmarks. */
[[nodiscard]] bool SignReference(int height, Span<const uint8_t> seed, Span<const uint8_t> root, uint32_t leaf,
                                 Span<const uint8_t> msg, std::vector<uint8_t>& sig);
} // namespace xmss

namespace slhdsa {
//! Security parameter n of SLH-DSA-SHA2-192s
inline constexpr size_t N{24};
//! PK.seed || PK.root
inline constexpr size_t PUBKEY_SIZE{2 * N};
//! SK.seed || SK.prf || PK.seed || PK.root
inline constexpr size_t SECKEY_SIZE{4 * N};
inline constexpr size_t SIG_SIZE{16224};
//! SK.seed || SK.prf || PK.seed
inline constexpr size_t SEED_SIZE{3 * N};
inline constexpr size_t RND_SIZE{N};
inline constexpr size_t MAX_CONTEXT_SIZE{255};

/** slh_keygen_internal: expands the three seeds into a key pair. */
[[nodiscard]] bool KeyGen(Span<const uint8_t> seed, std::vector<uint8_t>& pubkey, SecureVector& seckey);

/** slh_sign, pure mode with a context string. An empty `rnd` gives the deterministic variant
 *  of FIPS 205, RND_SIZE fresh random bytes the hedged one. There is no state: any number of
 *  messages may be signed, in any process that has the key. */
[[nodiscard]] bool Sign(Span<const uint8_t> seckey, Span<const uint8_t> msg, Span<const uint8_t> context,
                        Span<const uint8_t> rnd, std::vector<uint8_t>& sig);

/** slh_verify. Wrong sizes are a verification failure, never an error. */
[[nodiscard]] bool Verify(Span<const uint8_t> pubkey, Span<const uint8_t> msg, Span<const uint8_t> context,
                          Span<const uint8_t> sig);
} // namespace slhdsa

/** A Scheme::XMSS public key is two keys: the RFC 8391 key that attests, then the SLH-DSA key
 *  that signs everything else for the same holder (its management key). */
inline constexpr size_t XMSS_SCHEME_PUBKEY_SIZE{xmss::PUBKEY_SIZE + slhdsa::PUBKEY_SIZE};
/** The RFC 8391 part of a Scheme::XMSS public key, empty if the length is not that of one. */
[[nodiscard]] Span<const uint8_t> XmssAttestationPart(Span<const uint8_t> pubkey);
/** The SLH-DSA part of a Scheme::XMSS public key, empty if the length is not that of one. */
[[nodiscard]] Span<const uint8_t> XmssManagementPart(Span<const uint8_t> pubkey);

/** Whether `pubkey` is a well-formed public key of `scheme` (length, and for
 *  XMSS a supported OID). Neither scheme has invalid encodings beyond that. */
[[nodiscard]] bool IsWellFormedPubKey(Scheme scheme, Span<const uint8_t> pubkey);
/** Exact length of an attestation signature for a well-formed public key, 0 otherwise. */
[[nodiscard]] size_t SignatureSize(Scheme scheme, Span<const uint8_t> pubkey);
/** Exact length of a key-management signature of a scheme. */
[[nodiscard]] size_t ManagementSignatureSize(Scheme scheme);
//! Largest attestation signature of any supported scheme and parameter set
inline constexpr size_t MAX_SIGNATURE_SIZE{mldsa65::SIG_SIZE};
//! Largest key-management signature of any supported scheme
inline constexpr size_t MAX_MANAGEMENT_SIGNATURE_SIZE{slhdsa::SIG_SIZE};
//! Largest public key of any supported scheme
inline constexpr size_t MAX_PUBKEY_SIZE{mldsa65::PUBKEY_SIZE};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_PQSIG_H
