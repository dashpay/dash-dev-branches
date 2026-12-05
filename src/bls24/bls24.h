// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_BLS24_BLS24_H
#define BITCOIN_BLS24_BLS24_H

#include <bls24/enabled.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

/**
 * BLS signatures on BLS24-509, a pairing-friendly curve with a 409-bit group order and a
 * 509-bit base field, in the minimal-signature layout: a signature is a point of G1 over the
 * base field, a public key is a point of G2 over its quartic extension.
 *
 * The curve arithmetic, the pairing and the mapping of messages to the curve are RELIC's
 * (src/relic). This layer adds the encodings, the signature scheme and the threshold
 * operations, and keeps RELIC's headers out of the rest of the code.
 */
namespace bls24 {
//! A number modulo the group order, big-endian
inline constexpr size_t SCALAR_SIZE{52};
//! A point of G1, compressed: a signature
inline constexpr size_t G1_SIZE{64};
//! A point of G2, compressed: a public key
inline constexpr size_t G2_SIZE{256};

//! Domain separation of the message mapping, in the form of the IETF BLS signature drafts
inline constexpr std::string_view SIG_DST{"BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_NUL_"};
//! Domain separation of a proof of possession of a secret key
inline constexpr std::string_view POP_DST{"BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_"};

//! A number modulo the group order that is no secret
using Scalar = std::array<uint8_t, SCALAR_SIZE>;

/**
 * A point of G1 or the point at infinity.
 *
 * The encoding is 64 bytes: the abscissa, big-endian, in the low 509 bits. Of the three high bits
 * of the first byte, 0x80 is always set, 0x40 marks the point at infinity, whose other bits are
 * all zero, and 0x20 is set when the ordinate is the larger of the two candidates.
 */
class G1
{
public:
    static constexpr size_t STORAGE_SIZE{200};

    G1();

    [[nodiscard]] bool IsInfinity() const;
    bool operator==(const G1& other) const;

    //! Returns false, and leaves infinity, unless the bytes are the encoding of infinity or of
    //! a point of the subgroup.
    [[nodiscard]] bool Decode(Span<const uint8_t> bytes);
    void Encode(uint8_t* out) const;

    void Add(const G1& other);
    void Sub(const G1& other);
    //! In variable time: for factors that are no secret
    void Mul(const uint8_t* scalar);

    unsigned char* Data() { return m_data.data(); }
    const unsigned char* Data() const { return m_data.data(); }

private:
    alignas(8) std::array<unsigned char, STORAGE_SIZE> m_data;
};

/**
 * A point of G2 or the point at infinity.
 *
 * The encoding is 256 bytes: the four coordinates c0..c3 of the abscissa
 * (c0 + c1*u) + (c2 + c3*u)*v, each as 64 bytes big-endian, in this order. The three high bits
 * of the first byte are the flags of G1, with the sign of the ordinate as the IETF
 * pairing-friendly curves draft defines it for an extension field.
 */
class G2
{
public:
    static constexpr size_t STORAGE_SIZE{776};

    G2();

    [[nodiscard]] bool IsInfinity() const;
    bool operator==(const G2& other) const;

    [[nodiscard]] bool Decode(Span<const uint8_t> bytes);
    void Encode(uint8_t* out) const;

    void Add(const G2& other);
    //! In variable time: for factors that are no secret
    void Mul(const uint8_t* scalar);
    //! With the regular method RELIC offers for secret factors
    void MulSecret(const uint8_t* scalar);

    unsigned char* Data() { return m_data.data(); }
    const unsigned char* Data() const { return m_data.data(); }

private:
    alignas(8) std::array<unsigned char, STORAGE_SIZE> m_data;
};

//! Whether the bytes are a number that can be a secret key: above zero and below the group order
[[nodiscard]] bool IsSecretScalar(const uint8_t* scalar);
//! out = a + b modulo the group order. The numbers are secrets; out may be a or b.
void ScalarAdd(uint8_t* out, const uint8_t* a, const uint8_t* b);
//! The polynomial with the given coefficients, lowest first, at the id. The numbers are secrets.
[[nodiscard]] bool SecretKeyShare(uint8_t* out, Span<const uint8_t* const> coefficients, const uint256& id);

//! The public key of a secret key: the generator of G2 times it
[[nodiscard]] G2 PublicKeyOf(const uint8_t* secret);
//! A message as a point of G1, by the hash_to_curve construction of RFC 9380 with
//! expand_message_xmd over SHA-384 and the Shallue-van de Woestijne map
[[nodiscard]] G1 HashToG1(Span<const uint8_t> message, std::string_view dst);
//! The signature of a 32-byte message hash under SIG_DST
[[nodiscard]] G1 Sign(const uint8_t* secret, const uint256& hash);
//! The signature, under POP_DST, of the encoding of the secret's own public key followed by the
//! context: what the key is registered for, so that the proof serves no other registration
[[nodiscard]] G1 ProvePossession(const uint8_t* secret, Span<const uint8_t> context);

//! e(sig, g2) == e(H(hash), pk). False for a key or signature at infinity.
[[nodiscard]] bool Verify(const G2& pk, const uint256& hash, const G1& sig);
//! e(sig, g2) == prod e(H(hash_i), pk_i). The caller makes sure the hashes are distinct.
[[nodiscard]] bool VerifyAggregated(Span<const G2* const> pks, Span<const uint256> hashes, const G1& sig);
[[nodiscard]] bool VerifyPossession(const G2& pk, const G1& proof, Span<const uint8_t> context);

//! The sum of the points, each times its factor, in variable time
[[nodiscard]] G1 WeightedSum(Span<const G1* const> points, Span<const Scalar> factors);
[[nodiscard]] G2 WeightedSum(Span<const G2* const> points, Span<const Scalar> factors);

//! The polynomial whose coefficients are the given points, lowest first, at the id
[[nodiscard]] bool PublicKeyShare(G2& out, Span<const G2* const> coefficients, const uint256& id);
//! The value at zero of the polynomial of lowest degree through the shares at their ids
[[nodiscard]] bool Recover(G1& out, Span<const G1* const> shares, Span<const uint256> ids);

//! The number of an id as a factor
[[nodiscard]] Scalar ScalarFromId(const uint256& id);

/**
 * The check of shares that a dealer has revealed, s_i for the ids x_i, against the polynomial whose coefficients
 * C_j it committed to, as one equation. For factors w_i that the checker chooses,
 *     sum_j (sum_i w_i x_i^j) C_j  -  (sum_i w_i s_i) g2
 * is the point at infinity whatever the w_i are if every s_i g2 is the polynomial's value at x_i, and for at most
 * one value of a w_i if one of them is not. Gives the factors of the C_j, lowest first, and after them the factor
 * of the generator of G2. False for a share that is no secret key and for the id zero. The shares are no secrets
 * any more: nothing here is done in constant time.
 */
[[nodiscard]] bool RevealedSharesFactors(std::vector<Scalar>& out, size_t coefficients, Span<const uint256> ids,
                                         Span<const Scalar> shares, Span<const Scalar> weights);
//! The generator of G2
[[nodiscard]] G2 GeneratorOfG2();

//! Whether a point is in the subgroup, by multiplying it by the group order. The decoders use
//! RELIC's faster test with the endomorphism; this is the definition, for tests to compare with.
[[nodiscard]] bool InSubgroupByOrder(const G1& point);
[[nodiscard]] bool InSubgroupByOrder(const G2& point);
//! Decodes a point of the curve without requiring it to be in the subgroup, for tests
[[nodiscard]] bool DecodeAnyCurvePoint(G1& out, Span<const uint8_t> bytes);
[[nodiscard]] bool DecodeAnyCurvePoint(G2& out, Span<const uint8_t> bytes);

//! The group order, big-endian
[[nodiscard]] Scalar GroupOrder();
} // namespace bls24

#endif // BITCOIN_BLS24_BLS24_H
