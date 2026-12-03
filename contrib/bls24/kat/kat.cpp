// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A known-answer harness for src/bls24 on a big-endian host: the vectors of
// contrib/bls24/reference.py, encodings both ways, signing, verification with the pairing,
// shares and recovery. Exits 0 only if every check holds.
#include <bls24/bls24.h>
#include <uint256.h>

#include <cstring>
#include <iostream>
#include <string>
#include <vector>

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { std::cout << "FAILED line " << __LINE__ << ": " << #cond << "\n"; failures++; } } while (0)

static const char HEX_DIGITS[] = "0123456789abcdef";

static uint8_t Nibble(char c) { return static_cast<uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10); }

static std::vector<uint8_t> Hex(const char* hex)
{
    std::vector<uint8_t> out;
    for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
        out.push_back(static_cast<uint8_t>(Nibble(hex[i]) << 4 | Nibble(hex[i + 1])));
    }
    return out;
}
template <typename T>
static std::string ToHex(const T& bytes)
{
    std::string out;
    for (uint8_t b : bytes) {
        out += HEX_DIGITS[b >> 4];
        out += HEX_DIGITS[b & 15];
    }
    return out;
}
static uint256 Id(const char* hex)
{
    const auto bytes = Hex(hex);
    uint256 id;
    std::memcpy(id.begin(), bytes.data(), 32);
    return id;
}

#include <vectors.inc>

int main()
{
    bls24::SetEnabled(true);
    const unsigned probe = 1;
    std::cout << "host is " << (*reinterpret_cast<const unsigned char*>(&probe) ? "little" : "big") << "-endian\n";
    CHECK(ToHex(bls24::GroupOrder()) == "0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998457fe001");

    for (const auto& v : HASH_VECTORS) {
        const auto msg = Hex(v.message);
        std::array<uint8_t, bls24::G1_SIZE> enc;
        bls24::HashToG1(msg, v.pop ? bls24::POP_DST : bls24::SIG_DST).Encode(enc.data());
        CHECK(ToHex(enc) == v.point);
    }
    for (const auto& v : KEY_VECTORS) {
        const auto secret = Hex(v.secret);
        const uint256 hash{Hex(v.hash)};
        const bls24::G2 pk = bls24::PublicKeyOf(secret.data());
        const bls24::G1 sig = bls24::Sign(secret.data(), hash);
        std::array<uint8_t, bls24::G2_SIZE> pk_enc;
        std::array<uint8_t, bls24::G1_SIZE> sig_enc, pop_enc;
        pk.Encode(pk_enc.data());
        sig.Encode(sig_enc.data());
        bls24::ProvePossession(secret.data(), {}).Encode(pop_enc.data());
        CHECK(ToHex(pk_enc) == v.pk);
        CHECK(ToHex(sig_enc) == v.sig);
        CHECK(ToHex(pop_enc) == v.pop);
        bls24::G2 pk2;
        bls24::G1 sig2;
        CHECK(pk2.Decode(Hex(v.pk)));
        CHECK(sig2.Decode(Hex(v.sig)));
        CHECK(pk2 == pk);
        CHECK(sig2 == sig);
        CHECK(bls24::Verify(pk2, hash, sig2));
        uint256 other{hash};
        *other.begin() ^= 1;
        CHECK(!bls24::Verify(pk2, other, sig2));
        bls24::G1 pop;
        CHECK(pop.Decode(Hex(v.pop)));
        CHECK(bls24::VerifyPossession(pk2, pop, {}));
    }
    for (const auto& v : ID_VECTORS) {
        CHECK(ToHex(bls24::ScalarFromId(Id(v.id))) == v.number);
    }
    {
        std::vector<std::vector<uint8_t>> coefficients;
        for (const char* c : SHARE_COEFFICIENTS) coefficients.push_back(Hex(c));
        std::vector<const uint8_t*> pointers;
        std::vector<bls24::G2> vvec;
        for (const auto& c : coefficients) {
            pointers.push_back(c.data());
            vvec.push_back(bls24::PublicKeyOf(c.data()));
        }
        std::vector<const bls24::G2*> vvec_pointers;
        for (const auto& c : vvec) vvec_pointers.push_back(&c);
        std::vector<bls24::G1> shares_sigs;
        std::vector<uint256> ids;
        const uint256 hash{Hex(KEY_VECTORS[0].hash)};
        for (const auto& v : SHARE_VECTORS) {
            std::array<uint8_t, bls24::SCALAR_SIZE> share;
            CHECK(bls24::SecretKeyShare(share.data(), pointers, Id(v.id)));
            CHECK(ToHex(share) == v.share);
            bls24::G2 pk_share;
            CHECK(bls24::PublicKeyShare(pk_share, vvec_pointers, Id(v.id)));
            std::array<uint8_t, bls24::G2_SIZE> enc;
            pk_share.Encode(enc.data());
            CHECK(ToHex(enc) == v.pk_share);
            shares_sigs.push_back(bls24::Sign(share.data(), hash));
            ids.push_back(Id(v.id));
        }
        // Three shares of a polynomial of degree two recover the signature of its constant term
        std::vector<const bls24::G1*> sig_pointers;
        for (const auto& s : shares_sigs) sig_pointers.push_back(&s);
        bls24::G1 recovered;
        CHECK(bls24::Recover(recovered, sig_pointers, ids));
        CHECK(bls24::Verify(vvec[0], hash, recovered));
        CHECK(recovered == bls24::Sign(coefficients[0].data(), hash));
    }
    {
        std::vector<bls24::G2> keys;
        for (int index : {3, 0, 2, 1}) keys.push_back(bls24::PublicKeyOf(Hex(KEY_VECTORS[index].secret).data()));
        std::vector<const bls24::G2*> pointers;
        for (const auto& k : keys) pointers.push_back(&k);
        const auto factors = bls24::SecureAggregationFactors(pointers);
        CHECK(factors.size() == 4);
        for (size_t i = 0; i < factors.size() && i < 4; i++) CHECK(ToHex(factors[i]) == WEIGHT_VECTORS[i]);
    }
    for (const auto& v : POSSESSION_VECTORS) {
        const auto secret = Hex(v.secret);
        const auto context = Hex(v.context);
        std::array<uint8_t, bls24::G1_SIZE> enc;
        const bls24::G1 proof = bls24::ProvePossession(secret.data(), context);
        proof.Encode(enc.data());
        CHECK(ToHex(enc) == v.proof);
        CHECK(bls24::VerifyPossession(bls24::PublicKeyOf(secret.data()), proof, context));
    }
    // A sum of more than ten points goes by the bucket method
    {
        std::vector<bls24::G2> points;
        std::vector<bls24::Scalar> factors;
        bls24::G2 expected;
        for (int i = 0; i < 13; i++) {
            std::array<uint8_t, bls24::SCALAR_SIZE> s{};
            s.back() = static_cast<uint8_t>(i + 2);
            s[20] = static_cast<uint8_t>(0x10 + i);
            points.push_back(bls24::PublicKeyOf(s.data()));
            bls24::Scalar f{};
            f[10] = static_cast<uint8_t>(3 * i + 1);
            f.back() = static_cast<uint8_t>(i);
            factors.push_back(f);
            bls24::G2 multiple{points.back()};
            multiple.Mul(f.data());
            expected.Add(multiple);
        }
        std::vector<const bls24::G2*> pointers;
        for (const auto& p : points) pointers.push_back(&p);
        CHECK(bls24::WeightedSum(Span<const bls24::G2* const>{pointers}, factors) == expected);
    }
    std::cout << (failures ? "FAIL" : "PASS") << ": " << failures << " failures\n";
    return failures ? 1 : 0;
}
