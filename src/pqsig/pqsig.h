// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_PQSIG_H
#define BITCOIN_PQSIG_PQSIG_H

#include <pqsig/shrincs.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

/** Post-quantum signature schemes usable in post-quantum outputs. */
namespace pqsig {

/**
 * The first byte of a public key in a post-quantum leaf script names its
 * scheme. 0x02 and 0x03 are the parity bytes of a compressed secp256k1 key, so
 * an ECDSA key is its usual 33 bytes.
 */
inline constexpr uint8_t KEY_TYPE_SHRINCS{0x01};
inline constexpr uint8_t KEY_TYPE_ECDSA_EVEN{0x02};
inline constexpr uint8_t KEY_TYPE_ECDSA_ODD{0x03};
inline constexpr uint8_t KEY_TYPE_SLHDSA_SHA2_128S{0x10};
//! 0x21 and 0x22 are left for the two larger parameter sets
inline constexpr uint8_t KEY_TYPE_MLDSA44{0x20};

inline constexpr size_t SLHDSA_SEED_SIZE{48};
inline constexpr size_t SLHDSA_SECKEY_SIZE{64};
inline constexpr size_t SLHDSA_PUBKEY_SIZE{32};
inline constexpr size_t SLHDSA_SIG_SIZE{7856};

using SlhDsaSecKey = std::array<uint8_t, SLHDSA_SECKEY_SIZE>;
using SlhDsaPubKey = std::array<uint8_t, SLHDSA_PUBKEY_SIZE>;

inline constexpr size_t MLDSA44_SEED_SIZE{32};
inline constexpr size_t MLDSA44_SECKEY_SIZE{2560};
inline constexpr size_t MLDSA44_PUBKEY_SIZE{1312};
inline constexpr size_t MLDSA44_SIG_SIZE{2420};
inline constexpr size_t MLDSA44_RND_SIZE{32};

using MlDsa44SecKey = std::array<uint8_t, MLDSA44_SECKEY_SIZE>;
using MlDsa44PubKey = std::array<uint8_t, MLDSA44_PUBKEY_SIZE>;

/** FIPS 205 slh_keygen_internal for SLH-DSA-SHA2-128s; seed is SK.seed | SK.prf | PK.seed. */
bool SlhDsaKeyGen(Span<const uint8_t> seed, SlhDsaSecKey& seckey, SlhDsaPubKey& pubkey);

/**
 * FIPS 205 slh_sign (pure, empty context) for SLH-DSA-SHA2-128s. addrnd is 16
 * bytes of fresh randomness for the hedged variant, or empty for the
 * deterministic one.
 */
bool SlhDsaSign(Span<const uint8_t> message, const SlhDsaSecKey& seckey, Span<const uint8_t> addrnd,
                std::vector<uint8_t>& signature);

/** FIPS 205 slh_verify (pure, empty context) for SLH-DSA-SHA2-128s. */
bool SlhDsaVerify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey);

/** FIPS 204 ML-DSA.KeyGen_internal for ML-DSA-44; seed is the 32 bytes xi. */
bool MlDsa44KeyGen(Span<const uint8_t> seed, MlDsa44SecKey& seckey, MlDsa44PubKey& pubkey);

/**
 * FIPS 204 ML-DSA.Sign (pure) for ML-DSA-44. rnd is 32 bytes: fresh randomness for the hedged
 * variant, zeroes for the deterministic one. Post-quantum outputs sign with an empty context.
 */
bool MlDsa44Sign(Span<const uint8_t> message, const MlDsa44SecKey& seckey, Span<const uint8_t> rnd,
                 std::vector<uint8_t>& signature, Span<const uint8_t> context = {});

/** FIPS 204 ML-DSA.Verify (pure) for ML-DSA-44. Post-quantum outputs verify with an empty context. */
bool MlDsa44Verify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey,
                   Span<const uint8_t> context = {});

/** SHRINCS verification with an empty context, as post-quantum outputs use it. */
bool ShrincsVerify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey);

/**
 * Sign message with the secret key of a SHRINCS, SLH-DSA or ML-DSA key, selected
 * by key_type, the way post-quantum outputs verify it.
 *
 * shrincs_state is the SHRINCS state counter to use, which the caller must
 * have recorded as used, or nullopt for the stateless path. It is ignored for
 * the other two. random is 16 fresh random bytes that hedge the stateless signatures.
 */
bool SignTyped(uint8_t key_type, Span<const uint8_t> seckey, std::optional<uint64_t> shrincs_state,
               Span<const uint8_t> random, Span<const uint8_t> message, std::vector<uint8_t>& signature);

/** Names a signature by its bytes. A SHRINCS signature made with a state is a function of key, state and message. */
uint256 SignatureId(Span<const uint8_t> signature);

/**
 * A SHRINCS signature made with a state that a node has verified under the key it names, in
 * the script of an input of a transaction that the node then refused for another reason.
 * Only a holder of the key can have made it, whatever the transaction is. A wallet that signs
 * with a state compares it with what it signed itself; it verifies nothing.
 */
struct VerifiedStatefulSignature {
    //! The typed public key
    std::vector<uint8_t> pubkey;
    //! The signature, without the hash type that follows it in the script
    std::vector<uint8_t> signature;
    //! SignatureId(signature)
    uint256 id;
    //! What the signature verified for: the signature hash of the input
    uint256 message;
};

/**
 * One line of what a node has recorded of the signatures made with a state under the keys that
 * wallets named to it (SignatureLedger): the first message that a signature verified for under
 * a key and a state, or a second, different one.
 */
struct LedgerEntry {
    //! The typed public key
    std::vector<uint8_t> pubkey;
    uint64_t state;
    uint256 message;
    //! The name of the signature that was verified for it
    uint256 signature_id;
    //! Whether another message was recorded under this key and state before
    bool second;
    //! Its place among the changes of the ledger
    uint64_t sequence;
};

} // namespace pqsig

#endif // BITCOIN_PQSIG_PQSIG_H
