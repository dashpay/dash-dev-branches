// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/bls24.h>

#include <bls/bls.h>
#include <bls/bls_batchverifier.h>
#include <random.h>
#include <streams.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <functional>
#include <set>
#include <thread>
#include <vector>

namespace {
using Secret = std::array<uint8_t, bls24::SCALAR_SIZE>;
using SigBytes = std::array<uint8_t, bls24::G1_SIZE>;
using KeyBytes = std::array<uint8_t, bls24::G2_SIZE>;

Secret RandomSecret(FastRandomContext& rng)
{
    Secret secret;
    do {
        rng.fillrand(MakeWritableByteSpan(secret));
        // The group order has 409 bits
        secret[0] &= 0x01;
    } while (!bls24::IsSecretScalar(secret.data()));
    return secret;
}

SigBytes Encoded(const bls24::G1& point)
{
    SigBytes bytes;
    point.Encode(bytes.data());
    return bytes;
}

KeyBytes Encoded(const bls24::G2& point)
{
    KeyBytes bytes;
    point.Encode(bytes.data());
    return bytes;
}

uint256 Id(uint32_t n)
{
    // As Dash builds the id of a quorum member: a hash, read as a number
    return (HashWriter{} << n).GetHash();
}

struct Quorum {
    std::vector<Secret> coefficients;
    std::vector<bls24::G2> verification_vector;
    std::vector<uint256> ids;
    std::vector<Secret> shares;

    Quorum(FastRandomContext& rng, size_t size, size_t threshold)
    {
        for (size_t i{0}; i < threshold; i++) {
            coefficients.push_back(RandomSecret(rng));
            verification_vector.push_back(bls24::PublicKeyOf(coefficients.back().data()));
        }
        std::vector<const uint8_t*> pointers;
        for (const Secret& coefficient : coefficients) {
            pointers.push_back(coefficient.data());
        }
        for (size_t i{0}; i < size; i++) {
            ids.push_back(Id(i));
            BOOST_REQUIRE(bls24::SecretKeyShare(shares.emplace_back().data(), pointers, ids.back()));
        }
    }

    const bls24::G2& PublicKey() const { return verification_vector.front(); }

    bls24::G2 PublicKeyShare(size_t member) const
    {
        std::vector<const bls24::G2*> pointers;
        for (const bls24::G2& coefficient : verification_vector) {
            pointers.push_back(&coefficient);
        }
        bls24::G2 share;
        BOOST_REQUIRE(bls24::PublicKeyShare(share, pointers, ids[member]));
        return share;
    }
};

//! Recovers from the shares of the given members and checks the result against the quorum key.
void CheckRecovery(const Quorum& quorum, const std::vector<size_t>& signers, const uint256& hash, bool expect_valid)
{
    std::vector<bls24::G1> shares;
    std::vector<uint256> ids;
    for (const size_t member : signers) {
        shares.push_back(bls24::Sign(quorum.shares[member].data(), hash));
        ids.push_back(quorum.ids[member]);
    }
    std::vector<const bls24::G1*> pointers;
    for (const bls24::G1& share : shares) {
        pointers.push_back(&share);
    }
    bls24::G1 recovered;
    BOOST_REQUIRE(bls24::Recover(recovered, pointers, ids));
    BOOST_CHECK_EQUAL(bls24::Verify(quorum.PublicKey(), hash, recovered), expect_valid);
    if (expect_valid) {
        // The signature is unique: it is the one the whole secret would have made
        BOOST_CHECK(recovered == bls24::Sign(quorum.coefficients.front().data(), hash));
    }
}

void CheckQuorumShape(size_t size, size_t threshold, size_t shares_to_verify)
{
    FastRandomContext rng{uint256{static_cast<uint8_t>(size)}};
    const Quorum quorum{rng, size, threshold};
    const uint256 hash{rng.rand256()};

    // A member's signature share verifies under its public key share
    for (size_t i{0}; i < shares_to_verify; i++) {
        const size_t member{rng.randrange(size)};
        const bls24::G2 pk_share{quorum.PublicKeyShare(member)};
        BOOST_CHECK(pk_share == bls24::PublicKeyOf(quorum.shares[member].data()));
        BOOST_CHECK(bls24::Verify(pk_share, hash, bls24::Sign(quorum.shares[member].data(), hash)));
    }

    std::vector<size_t> members(size);
    for (size_t i{0}; i < size; i++) members[i] = i;
    std::shuffle(members.begin(), members.end(), rng);

    // Any threshold of members recovers the quorum's signature, and so does a different one
    CheckRecovery(quorum, {members.begin(), members.begin() + threshold}, hash, true);
    CheckRecovery(quorum, {members.end() - threshold, members.end()}, hash, true);
    // One share short of the threshold recovers something else
    CheckRecovery(quorum, {members.begin(), members.begin() + threshold - 1}, hash, false);
}

// Known answers from contrib/bls24/reference.py, an implementation of the curve, of RFC 9380's
// hash_to_curve and of the encodings that shares no code with RELIC or with src/bls24.
struct HashToCurveVector {
    const char* message;
    bool pop_domain;
    const char* point;
};

const HashToCurveVector HASH_TO_CURVE_VECTORS[]{
    {
        "",
        false,
        "b28cdc400607002713723d959fb2ad9ac18448540d605d2e02ffe96e6e2f9be8a2cc3a1f999b117a7fbd2bd7fe2ba3cb"
        "2df4a387769759b0866ee27539a69a1f",
    },
    {
        "",
        true,
        "8b4f99a63732a525605c1aeeef1f09157206912d6b053b6fbe54c79ed3f0c92834441620132a4abfc60058d786193ea2"
        "5f6ec087c542ef138f116f304332300f",
    },
    {
        "616263",
        false,
        "8bc5fc5b07e7f33ae394bc34a39748353e7c9d282b6b7a823f77ac2e86549c9d65a72bc23f7c32e45408d66f15f4e98b"
        "99c4d7a1809f9946e2e7b7d9cdd08054",
    },
    {
        "616263",
        true,
        "8d4996d94b2e1f432933e690af24f939c2fd24bb099d697684aed71f8fd545f37f7d35d47c54d2e49469fbb548518193"
        "b3165c7b924d9c378954bc3e29179a40",
    },
    {
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        false,
        "934eb6ac09dd4a5f53e7c22c375b86f82cdc2516cabfd89518536195f6102715de9b438b7f42235f0b53f8703d13fa33"
        "6ff93f312acdca32ae7bb5ea1f883b22",
    },
    {
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        true,
        "81e30951511502a670767b96c24dce51b0e2e5eb40ab8a20fb932592fb6f2a7f8f8b17db2c39da03842ba56172308593"
        "3b0b978bc85dd3e82dd8af71b6086193",
    },
    {
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        false,
        "8089ccd231780cc77402f775473325cae137cc9fb857275175633bbf165b247a37a5c3c6bbfd030f99f91805052de0c6"
        "bc93afb980245033ef8bb6581791cd6f",
    },
    {
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        true,
        "9313244b84fd34305773753e976bbf7c5ef42adb62238dc891629b34c87cf84f154a1e39451b60715f77c07a0de7b68d"
        "c08134a2069897ff4b44632c82b970b9",
    },
    {
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "6161616161616161",
        false,
        "ad5dc034528f399e2348db7ddbf66b843a7301eb95611af349747b655da0d8803de4550ce68fc1d5ddc56edd3f20cb6b"
        "4bfd9ac751829bec64510427a08b76d7",
    },
    {
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161"
        "6161616161616161",
        true,
        "b291a93a00c58b3fd0403a0e63843fd62f786590765e4527afdafcc1b52fcd05fd49a92d7aa6c5df643d0ac1b8cb3df2"
        "ad4dc8410dde4aeaf2af56cee9b852c8",
    },
};

struct KeyVector {
    const char* secret;
    const char* public_key;
    const char* message_hash;
    const char* signature;
    const char* possession;
};

const KeyVector KEY_VECTORS[]{
    {
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000001",
        "a927879267500f31e123685dfe56521992d6d0eede96f7efa385466503c9ac6bb88ba1fa43b53e8b98e9e7834feb83e1"
        "854ef3dc869fc9d41939ff7a1a3b90bb11382fdd19d128c8c8c5cee368ef3897d40035d21bc430b57262479dc3ea0627"
        "7c7680ace462dc3780e9140845d431e550106f15748785d7796a1063cff2ca7f122dbc587bbf831b166c137a1d87a5b3"
        "236f3a14022bbf90ca7ed890d3fd516e5b5196c7cbb4d77f10ceb26e17a6c9b6bb259bdb5dccf3a5c4bd8cda65154e75"
        "0eff036115647bc93867f07af4b118021e1a6f14b13133571643b1066e1528811644e97e22cc6b9da44b6bba7d573230"
        "e4744d30aa22dd5c826606f4770590b2",
        "9f648f5d813a2e9a7b6dc583745e9f3807abda5c244fb5d08f2bc3f01265a62a",
        "91e28804c2ebe0526337db423c922fc1640205975ec5dabf1d3060c19f3a0dbfff4bb837e6e26f116f022c6cc0890e45"
        "70b25c96837c0b777e688380e6b4a85c",
        "afe55578cc756c04dc93001883f53cf81c9e862de9f483e0425bd774ed0559992fce64d52e812ca47eabd28c48a0ad91"
        "ed2f9beeff096886d62e68892a07701a",
    },
    {
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000002",
        "83460e5d16846ca302ac2c5f6d144aafebea2ec1d31d2b2c1f6f1cba510374ee3c0d0c4c3fedfa96a8653292c577c414"
        "ca6d01c494424bdc28a177d619ed492100b6a4af688ba0f47b91a562d840a649a986e64d510373cfc574a31615607cd2"
        "5564b3fe8cbc89fe2c2ff3eb2c3113e1a6931d4d5866fc6fc3a396ae7e26607c05d4610c38570afdac7021b49efe2982"
        "71ab7d6b990241aa7145c3bcee27395fe35d59cf156df880fbf59f171b203bc1c6a319891e8204a24553e1bb8d35ac34"
        "001e22ffbc2a0b8ff2730c9fb270478a10fb72d318b902dff000d15180e9dbc225c335fe765cd2c30d2f030a88307507"
        "87caf9b5803c943dc15a617dc9b0cd70",
        "e7827fb319218c003ecb205296027022034fe43768dd96fb13eca7defa8f44af",
        "86e31cfbdcd15dd70b00ef9c32ab4fd7261232df3efad5a7dd181c2785e1cac05863a3a5ecc878d5c305f9ed51e170a8"
        "37a744f4d79a07df7935e344232d7246",
        "a64739cfe2b57f67d02481d72acc8814a57ab35e3ad03014e9beff054865cbf8eefdf87091f1079cb895d84d7d05cd6c"
        "3d8245a891bddfcdf250ec87611b116d",
    },
    {
        "0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998"
        "457fe000",
        "8927879267500f31e123685dfe56521992d6d0eede96f7efa385466503c9ac6bb88ba1fa43b53e8b98e9e7834feb83e1"
        "854ef3dc869fc9d41939ff7a1a3b90bb11382fdd19d128c8c8c5cee368ef3897d40035d21bc430b57262479dc3ea0627"
        "7c7680ace462dc3780e9140845d431e550106f15748785d7796a1063cff2ca7f122dbc587bbf831b166c137a1d87a5b3"
        "236f3a14022bbf90ca7ed890d3fd516e5b5196c7cbb4d77f10ceb26e17a6c9b6bb259bdb5dccf3a5c4bd8cda65154e75"
        "0eff036115647bc93867f07af4b118021e1a6f14b13133571643b1066e1528811644e97e22cc6b9da44b6bba7d573230"
        "e4744d30aa22dd5c826606f4770590b2",
        "1d7011af453e61dbdb19bc8561012c1826fa5e1e1213021a34def7a5ad004309",
        "8a9c771ac649bbf676af1ae84a364b44989470d14c5be90d9ecbfee3b8fc35f8379975847ba878825cb2f9372823d3ac"
        "d3281b80d6538c5b5dfdadbd85fc009a",
        "928429c581694fb66b09aa58530accac77f83823c2bacc760852534e8cae242cd7f78c67f09befdb08877560fb9e41f6"
        "5cc46f802f24c545815ee04f46a6521a",
    },
    {
        "00d4ddd14bee191aecceab6ad208a8fcb31bea4b0b71925a15c7de5d448fc9d22f35c51843171825ca4fa88b88f04328"
        "f7a9e613",
        "b294b105be9bc19c2cfefc76552a1b6edde50a0ce111f0aa70a1608516a8a63933e4e6aca988bde5ff93c14a88bbb1a0"
        "08231ddc1077fdf85e89e7b0115e1d8413b767779b46a874a0c01c64d4762575dbdb0c2e8b8149cb8d3b0b1b8605d1f2"
        "645271a75a130b565cd5ef05c51807702b3f07a2042a149c61add5fc6c3ebe3f06ed184b5af9057ae4d09911ad07e60b"
        "6a0af8db046643e2698cb9c4ac15662e12540f40d25f1872b94632684649f4c938eddaad3ac341fded8b61637de3a6c5"
        "0d6702972dbb60a941fda39b9e22b26da648c748501e8ac6860ace5bc6ceb97bd8eb8a1f898eb87cc638e62d92d8af40"
        "f37f05724c2d2d8d0b21f70d07cb35ef",
        "63764a44fe2a5397484cd96d9dc8c1fea0414ff6646068f4a62976798b6a3d27",
        "ac8aca9d3566af0075fd271fff76a0cf943513a8ca6ab8e0aed0390997e5d3eafc0d8b29b25f370b0730a3c5d0fa47f7"
        "05bc266b91cf5254921795c846dc3158",
        "90361f0b8ebddef55851210d77d96e4d7a080d597db07a1be0ba8fc1f396cf9ca2e5fee2582240bb491e84fbaca834fd"
        "0b6c256f0692535b2fb7f6df515725d8",
    },
};

const char* const G1_GENERATOR{
    "918f08cec4c82dcaa9c240b50ec60aaff53da181abb24f4f1bb96c09c696da1ffb1794746cf9a0582e5ed2ecb5689c3d"
    "57a6140ee29d099619c455279c82e2d3"};
const char* const G2_GENERATOR{
    "a927879267500f31e123685dfe56521992d6d0eede96f7efa385466503c9ac6bb88ba1fa43b53e8b98e9e7834feb83e1"
    "854ef3dc869fc9d41939ff7a1a3b90bb11382fdd19d128c8c8c5cee368ef3897d40035d21bc430b57262479dc3ea0627"
    "7c7680ace462dc3780e9140845d431e550106f15748785d7796a1063cff2ca7f122dbc587bbf831b166c137a1d87a5b3"
    "236f3a14022bbf90ca7ed890d3fd516e5b5196c7cbb4d77f10ceb26e17a6c9b6bb259bdb5dccf3a5c4bd8cda65154e75"
    "0eff036115647bc93867f07af4b118021e1a6f14b13133571643b1066e1528811644e97e22cc6b9da44b6bba7d573230"
    "e4744d30aa22dd5c826606f4770590b2"};
} // namespace

//! The curve is off on a network that has not configured it, as regtest has not by default
struct Bls24TestingSetup : BasicTestingSetup {
    Bls24TestingSetup() { bls24::SetEnabled(true); }
    ~Bls24TestingSetup() { bls24::SetEnabled(false); }
};

BOOST_FIXTURE_TEST_SUITE(bls24_tests, Bls24TestingSetup)

BOOST_AUTO_TEST_CASE(group_order_and_sizes)
{
    // r of BLS24-509 with x = -2^51 - 2^28 + 2^11 - 1, r = x^8 - x^4 + 1: 409 bits
    BOOST_CHECK_EQUAL(HexStr(bls24::GroupOrder()),
                      "0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998457fe001");
}

BOOST_AUTO_TEST_CASE(reference_vectors)
{
    for (const HashToCurveVector& vector : HASH_TO_CURVE_VECTORS) {
        const bls24::G1 point{bls24::HashToG1(ParseHex(vector.message), vector.pop_domain ? bls24::POP_DST : bls24::SIG_DST)};
        BOOST_CHECK_EQUAL(HexStr(Encoded(point)), vector.point);
    }
    for (const KeyVector& vector : KEY_VECTORS) {
        const std::vector<uint8_t> secret{ParseHex(vector.secret)};
        BOOST_REQUIRE_EQUAL(secret.size(), bls24::SCALAR_SIZE);
        BOOST_REQUIRE(bls24::IsSecretScalar(secret.data()));
        const uint256 hash{ParseHex(vector.message_hash)};

        const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
        const bls24::G1 sig{bls24::Sign(secret.data(), hash)};
        // The reference signs the key alone: no context
        const bls24::G1 proof{bls24::ProvePossession(secret.data(), {})};
        BOOST_CHECK_EQUAL(HexStr(Encoded(pk)), vector.public_key);
        BOOST_CHECK_EQUAL(HexStr(Encoded(sig)), vector.signature);
        BOOST_CHECK_EQUAL(HexStr(Encoded(proof)), vector.possession);

        // The reference's encodings decode to what was computed here, and verify
        bls24::G2 decoded_pk;
        bls24::G1 decoded_sig, decoded_proof;
        BOOST_REQUIRE(decoded_pk.Decode(ParseHex(vector.public_key)));
        BOOST_REQUIRE(decoded_sig.Decode(ParseHex(vector.signature)));
        BOOST_REQUIRE(decoded_proof.Decode(ParseHex(vector.possession)));
        BOOST_CHECK(decoded_pk == pk);
        BOOST_CHECK(bls24::Verify(decoded_pk, hash, decoded_sig));
        BOOST_CHECK(bls24::VerifyPossession(decoded_pk, decoded_proof, {}));
    }

    // The generators are the public key and, against the generator of G2, the key of secret one
    Secret one{};
    one.back() = 1;
    BOOST_CHECK_EQUAL(HexStr(Encoded(bls24::PublicKeyOf(one.data()))), G2_GENERATOR);
    bls24::G1 g1;
    BOOST_REQUIRE(g1.Decode(ParseHex(G1_GENERATOR)));
    BOOST_CHECK(bls24::InSubgroupByOrder(g1));
}

BOOST_AUTO_TEST_CASE(secret_scalar_bounds)
{
    Secret scalar{};
    BOOST_CHECK(!bls24::IsSecretScalar(scalar.data()));
    scalar.back() = 1;
    BOOST_CHECK(bls24::IsSecretScalar(scalar.data()));

    Secret order{bls24::GroupOrder()};
    BOOST_CHECK(!bls24::IsSecretScalar(order.data()));
    order.back() -= 1;
    BOOST_CHECK(bls24::IsSecretScalar(order.data()));
    scalar.fill(0xff);
    BOOST_CHECK(!bls24::IsSecretScalar(scalar.data()));

    // Sums wrap at the group order
    Secret one{}, sum;
    one.back() = 1;
    bls24::ScalarAdd(sum.data(), order.data(), one.data());
    BOOST_CHECK(std::all_of(sum.begin(), sum.end(), [](uint8_t b) { return b == 0; }));
}

BOOST_AUTO_TEST_CASE(point_encodings_round_trip)
{
    FastRandomContext rng{uint256{1}};
    for (int i{0}; i < 8; i++) {
        const Secret secret{RandomSecret(rng)};
        const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
        const bls24::G1 sig{bls24::Sign(secret.data(), rng.rand256())};

        const KeyBytes pk_bytes{Encoded(pk)};
        const SigBytes sig_bytes{Encoded(sig)};
        BOOST_CHECK(pk_bytes[0] & 0x80);
        BOOST_CHECK(sig_bytes[0] & 0x80);
        BOOST_CHECK(!(pk_bytes[0] & 0x40));

        bls24::G2 pk2;
        bls24::G1 sig2;
        BOOST_REQUIRE(pk2.Decode(pk_bytes));
        BOOST_REQUIRE(sig2.Decode(sig_bytes));
        BOOST_CHECK(pk2 == pk);
        BOOST_CHECK(sig2 == sig);
        BOOST_CHECK(Encoded(pk2) == pk_bytes);
        BOOST_CHECK(Encoded(sig2) == sig_bytes);

        // The other sign is the negated point, which is a different valid encoding
        SigBytes negated{sig_bytes};
        negated[0] ^= 0x20;
        bls24::G1 sig3;
        BOOST_REQUIRE(sig3.Decode(negated));
        BOOST_CHECK(!(sig3 == sig));
        sig3.Add(sig);
        BOOST_CHECK(sig3.IsInfinity());
    }
}

BOOST_AUTO_TEST_CASE(infinity_encoding)
{
    SigBytes g1{};
    KeyBytes g2{};
    g1[0] = 0xc0;
    g2[0] = 0xc0;
    BOOST_CHECK(Encoded(bls24::G1{}) == g1);
    BOOST_CHECK(Encoded(bls24::G2{}) == g2);

    bls24::G1 p1;
    bls24::G2 p2;
    BOOST_CHECK(p1.Decode(g1) && p1.IsInfinity());
    BOOST_CHECK(p2.Decode(g2) && p2.IsInfinity());

    // Infinity has one encoding: no sign, no other bit
    g1[0] = 0xe0;
    BOOST_CHECK(!p1.Decode(g1));
    g1[0] = 0xc0;
    g1[63] = 1;
    BOOST_CHECK(!p1.Decode(g1));
    g1[63] = 0;
    g1[0] = 0xc1;
    BOOST_CHECK(!p1.Decode(g1));
    g2[0] = 0xe0;
    BOOST_CHECK(!p2.Decode(g2));
    g2[0] = 0xc0;
    g2[255] = 1;
    BOOST_CHECK(!p2.Decode(g2));
}

BOOST_AUTO_TEST_CASE(malformed_points_are_rejected)
{
    FastRandomContext rng{uint256{2}};
    const Secret secret{RandomSecret(rng)};
    const SigBytes sig{Encoded(bls24::Sign(secret.data(), rng.rand256()))};
    const KeyBytes pk{Encoded(bls24::PublicKeyOf(secret.data()))};
    bls24::G1 p1;
    bls24::G2 p2;

    // Wrong lengths
    BOOST_CHECK(!p1.Decode(Span{sig}.first(63)));
    BOOST_CHECK(!p1.Decode(pk));
    BOOST_CHECK(!p2.Decode(sig));
    BOOST_CHECK(!p2.Decode(Span{pk}.first(255)));
    BOOST_CHECK(!p1.Decode({}));

    // All zero, which is what Dash writes for an object that is not set
    BOOST_CHECK(!p1.Decode(SigBytes{}));
    BOOST_CHECK(!p2.Decode(KeyBytes{}));

    // The compression flag is not optional
    SigBytes bad_sig{sig};
    bad_sig[0] &= 0x7f;
    BOOST_CHECK(!p1.Decode(bad_sig));
    KeyBytes bad_pk{pk};
    bad_pk[0] &= 0x7f;
    BOOST_CHECK(!p2.Decode(bad_pk));

    // A coordinate at or above the field modulus: every low bit set is above it
    bad_sig.fill(0xff);
    bad_sig[0] = 0x9f;
    BOOST_CHECK(!p1.Decode(bad_sig));
    for (size_t coordinate{0}; coordinate < 4; coordinate++) {
        bad_pk = pk;
        std::fill_n(bad_pk.begin() + 64 * coordinate, 64, 0xff);
        bad_pk[0] = (bad_pk[0] & 0x1f) | (pk[0] & 0xe0);
        BOOST_CHECK(!p2.Decode(bad_pk));
    }
    // The spare bits of the later coordinates of a G2 point are no flags and must be zero
    for (size_t coordinate{1}; coordinate < 4; coordinate++) {
        bad_pk = pk;
        bad_pk[64 * coordinate] |= 0x80;
        BOOST_CHECK(!p2.Decode(bad_pk));
    }
}

BOOST_AUTO_TEST_CASE(points_outside_the_subgroup_are_rejected)
{
    // The curves have cofactors of 101 and about 1,630 bits, so a random point of the curve is
    // almost never in the subgroup. Decoding must agree with multiplication by the group order.
    FastRandomContext rng{uint256{3}};
    int g1_on_curve{0}, g2_on_curve{0};
    for (int i{0}; i < 200 && (g1_on_curve < 12 || g2_on_curve < 6); i++) {
        SigBytes g1_bytes;
        rng.fillrand(MakeWritableByteSpan(g1_bytes));
        g1_bytes[0] = (g1_bytes[0] & 0x0f) | 0x80 | (i % 2 ? 0x20 : 0);
        bls24::G1 any1, p1;
        if (g1_on_curve < 12 && bls24::DecodeAnyCurvePoint(any1, g1_bytes)) {
            g1_on_curve++;
            BOOST_CHECK(!bls24::InSubgroupByOrder(any1));
            BOOST_CHECK(!p1.Decode(g1_bytes));
            BOOST_CHECK(p1.IsInfinity());
        }

        KeyBytes g2_bytes;
        rng.fillrand(MakeWritableByteSpan(g2_bytes));
        for (size_t coordinate{0}; coordinate < 4; coordinate++) {
            g2_bytes[64 * coordinate] &= 0x0f;
        }
        g2_bytes[0] |= 0x80 | (i % 2 ? 0x20 : 0);
        bls24::G2 any2, p2;
        if (g2_on_curve < 6 && bls24::DecodeAnyCurvePoint(any2, g2_bytes)) {
            g2_on_curve++;
            BOOST_CHECK(!bls24::InSubgroupByOrder(any2));
            BOOST_CHECK(!p2.Decode(g2_bytes));
            BOOST_CHECK(p2.IsInfinity());
        }
    }
    BOOST_CHECK_GE(g1_on_curve, 12);
    BOOST_CHECK_GE(g2_on_curve, 6);

    // And points of the subgroup pass both tests
    for (int i{0}; i < 4; i++) {
        const Secret secret{RandomSecret(rng)};
        const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
        const bls24::G1 sig{bls24::Sign(secret.data(), rng.rand256())};
        BOOST_CHECK(bls24::InSubgroupByOrder(pk));
        BOOST_CHECK(bls24::InSubgroupByOrder(sig));
    }
}

BOOST_AUTO_TEST_CASE(sign_and_verify)
{
    FastRandomContext rng{uint256{4}};
    const Secret secret{RandomSecret(rng)}, other{RandomSecret(rng)};
    const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
    const uint256 hash{rng.rand256()};
    const bls24::G1 sig{bls24::Sign(secret.data(), hash)};

    BOOST_CHECK(bls24::Verify(pk, hash, sig));
    BOOST_CHECK(!bls24::Verify(pk, rng.rand256(), sig));
    BOOST_CHECK(!bls24::Verify(bls24::PublicKeyOf(other.data()), hash, sig));
    BOOST_CHECK(!bls24::Verify(pk, hash, bls24::Sign(other.data(), hash)));

    // Signing is deterministic
    BOOST_CHECK(sig == bls24::Sign(secret.data(), hash));

    // Infinity is neither a key nor a signature, even though the pairing equation holds for both
    BOOST_CHECK(!bls24::Verify(bls24::G2{}, hash, bls24::G1{}));
    BOOST_CHECK(!bls24::Verify(pk, hash, bls24::G1{}));
    BOOST_CHECK(!bls24::Verify(bls24::G2{}, hash, sig));

    // A negated signature does not verify
    bls24::G1 negated;
    negated.Sub(sig);
    BOOST_CHECK(!bls24::Verify(pk, hash, negated));
}

BOOST_AUTO_TEST_CASE(aggregate_of_distinct_messages)
{
    FastRandomContext rng{uint256{5}};
    // More pairs than one run of the pairing product takes
    constexpr size_t N{19};
    std::vector<bls24::G2> pks;
    std::vector<uint256> hashes;
    bls24::G1 aggregate;
    for (size_t i{0}; i < N; i++) {
        const Secret secret{RandomSecret(rng)};
        pks.push_back(bls24::PublicKeyOf(secret.data()));
        hashes.push_back(rng.rand256());
        aggregate.Add(bls24::Sign(secret.data(), hashes.back()));
    }
    std::vector<const bls24::G2*> pointers;
    for (const bls24::G2& pk : pks) pointers.push_back(&pk);

    BOOST_CHECK(bls24::VerifyAggregated(pointers, hashes, aggregate));
    std::swap(hashes[3], hashes[17]);
    BOOST_CHECK(!bls24::VerifyAggregated(pointers, hashes, aggregate));
    std::swap(hashes[3], hashes[17]);
    pointers.pop_back();
    BOOST_CHECK(!bls24::VerifyAggregated(pointers, hashes, aggregate));
    hashes.pop_back();
    BOOST_CHECK(!bls24::VerifyAggregated(pointers, hashes, aggregate));
    BOOST_CHECK(!bls24::VerifyAggregated({}, {}, aggregate));
}

BOOST_AUTO_TEST_CASE(secure_aggregate_of_one_message)
{
    FastRandomContext rng{uint256{6}};
    constexpr size_t N{11};
    const uint256 hash{rng.rand256()};
    std::vector<bls24::G2> pks;
    std::vector<bls24::G1> sigs;
    for (size_t i{0}; i < N; i++) {
        const Secret secret{RandomSecret(rng)};
        pks.push_back(bls24::PublicKeyOf(secret.data()));
        sigs.push_back(bls24::Sign(secret.data(), hash));
    }
    std::vector<const bls24::G2*> pk_pointers;
    std::vector<const bls24::G1*> sig_pointers;
    for (size_t i{0}; i < N; i++) {
        pk_pointers.push_back(&pks[i]);
        sig_pointers.push_back(&sigs[i]);
    }
    const std::vector<bls24::Scalar> factors{bls24::SecureAggregationFactors(pk_pointers)};
    const bls24::G1 aggregate{bls24::WeightedSum(sig_pointers, factors)};
    BOOST_CHECK(bls24::Verify(bls24::WeightedSum(pk_pointers, factors), hash, aggregate));

    // The factors belong to the keys, whatever the order they are given in
    std::reverse(pk_pointers.begin(), pk_pointers.end());
    std::vector<bls24::Scalar> reversed{bls24::SecureAggregationFactors(pk_pointers)};
    std::reverse(reversed.begin(), reversed.end());
    BOOST_CHECK(reversed == factors);

    // The weighted sum is what the multiplications one by one give
    bls24::G1 naive;
    for (size_t i{0}; i < N; i++) {
        bls24::G1 term{sigs[i]};
        term.Mul(factors[i].data());
        naive.Add(term);
    }
    BOOST_CHECK(naive == aggregate);

    // An empty sum, and factors of zero
    BOOST_CHECK(bls24::WeightedSum(Span<const bls24::G1* const>{}, {}).IsInfinity());
    const std::vector<bls24::Scalar> zeros(N);
    BOOST_CHECK(bls24::WeightedSum(sig_pointers, zeros).IsInfinity());
    BOOST_CHECK(bls24::WeightedSum(Span<const bls24::G2* const>{pk_pointers}, zeros).IsInfinity());
}

BOOST_AUTO_TEST_CASE(threshold_recovery_at_dash_quorum_shapes)
{
    // The quorums of regtest, of InstantSend, of Platform and of ChainLocks
    CheckQuorumShape(3, 2, 3);
    CheckQuorumShape(4, 2, 2);
    CheckQuorumShape(60, 45, 2);
    CheckQuorumShape(100, 67, 2);
    CheckQuorumShape(400, 240, 1);
}

BOOST_AUTO_TEST_CASE(recovery_rejects_bad_shares)
{
    FastRandomContext rng{uint256{7}};
    const Quorum quorum{rng, 5, 3};
    const uint256 hash{rng.rand256()};
    std::vector<bls24::G1> shares;
    for (size_t i{0}; i < 3; i++) {
        shares.push_back(bls24::Sign(quorum.shares[i].data(), hash));
    }
    const std::vector<const bls24::G1*> pointers{&shares[0], &shares[1], &shares[2]};
    bls24::G1 recovered;

    // Two shares of one id, the id zero, and counts that do not match
    BOOST_CHECK(!bls24::Recover(recovered, pointers, std::vector{quorum.ids[0], quorum.ids[1], quorum.ids[1]}));
    BOOST_CHECK(!bls24::Recover(recovered, pointers, std::vector{quorum.ids[0], quorum.ids[1], uint256{}}));
    BOOST_CHECK(!bls24::Recover(recovered, pointers, std::vector{quorum.ids[0], quorum.ids[1]}));
    BOOST_CHECK(!bls24::Recover(recovered, {}, {}));

    // A share under the wrong id recovers a signature that does not verify
    BOOST_REQUIRE(bls24::Recover(recovered, pointers, std::vector{quorum.ids[0], quorum.ids[1], quorum.ids[3]}));
    BOOST_CHECK(!bls24::Verify(quorum.PublicKey(), hash, recovered));
    BOOST_REQUIRE(bls24::Recover(recovered, pointers, std::vector{quorum.ids[0], quorum.ids[1], quorum.ids[2]}));
    BOOST_CHECK(bls24::Verify(quorum.PublicKey(), hash, recovered));
}

BOOST_AUTO_TEST_CASE(proof_of_possession)
{
    FastRandomContext rng{uint256{8}};
    const Secret secret{RandomSecret(rng)}, other{RandomSecret(rng)};
    const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
    const std::vector<uint8_t> context{rng.randbytes(64)};
    const bls24::G1 proof{bls24::ProvePossession(secret.data(), context)};
    BOOST_CHECK(bls24::VerifyPossession(pk, proof, context));
    BOOST_CHECK(!bls24::VerifyPossession(bls24::PublicKeyOf(other.data()), proof, context));
    BOOST_CHECK(!bls24::VerifyPossession(pk, bls24::ProvePossession(other.data(), context), context));
    BOOST_CHECK(!bls24::VerifyPossession(bls24::G2{}, bls24::G1{}, context));

    // A proof is for what it was made for: not for another context, a shorter one or none
    std::vector<uint8_t> other_context{context};
    other_context[40] ^= 1;
    BOOST_CHECK(!bls24::VerifyPossession(pk, proof, other_context));
    BOOST_CHECK(!bls24::VerifyPossession(pk, proof, Span{context}.first(32)));
    BOOST_CHECK(!bls24::VerifyPossession(pk, proof, {}));
    BOOST_CHECK(!bls24::VerifyPossession(pk, bls24::ProvePossession(secret.data(), {}), context));

    // A proof is no signature of the key's bytes as a message, and the other way round
    const uint256 hash{rng.rand256()};
    BOOST_CHECK(!(bls24::HashToG1(hash, bls24::SIG_DST) == bls24::HashToG1(hash, bls24::POP_DST)));
}

BOOST_AUTO_TEST_CASE(every_thread_can_use_the_curve)
{
    // RELIC keeps the curve in a context of the thread, set up on first use
    FastRandomContext rng{uint256{9}};
    const Secret secret{RandomSecret(rng)};
    const bls24::G2 pk{bls24::PublicKeyOf(secret.data())};
    const uint256 hash{rng.rand256()};
    const SigBytes expected{Encoded(bls24::Sign(secret.data(), hash))};

    std::array<bool, 4> ok{};
    std::vector<std::thread> threads;
    for (size_t i{0}; i < ok.size(); i++) {
        threads.emplace_back([&, i] {
            const bls24::G1 sig{bls24::Sign(secret.data(), hash)};
            bls24::G1 bad;
            ok[i] = Encoded(sig) == expected && bls24::Verify(pk, hash, sig) && !bad.Decode(SigBytes{}) &&
                    bls24::Verify(pk, hash, sig);
        });
    }
    for (std::thread& thread : threads) thread.join();
    for (const bool result : ok) BOOST_CHECK(result);

    // Whatever a thread does first sets the context up: making a point, asking whether one is
    // the point at infinity, or reading a key or a signature off the wire as a node does with
    // what a peer sent
    CBLSSecretKey sk;
    sk.SetBytes(secret, BLSCurve::Bls24_509);
    const auto pk_bytes{sk.GetPublicKey().ToByteVector(BLSScheme::Bls24)};
    const auto sig_bytes{sk.Sign(hash).ToByteVector(BLSScheme::Bls24)};
    const bls24::G1 infinity_g1;
    const bls24::G2 infinity_g2;
    const std::vector<std::function<bool()>> first_uses{
        [] { return bls24::G1{}.IsInfinity(); },
        [] { return bls24::G2{}.IsInfinity(); },
        [&] { return infinity_g1.IsInfinity() && infinity_g2.IsInfinity(); },
        [&] { return !pk.IsInfinity(); },
        [&] {
            CBLSPublicKey read;
            read.SetBytes(pk_bytes, BLSScheme::Bls24);
            return read.IsValid() && read == sk.GetPublicKey();
        },
        [&] {
            CBLSSignature read;
            read.SetBytes(sig_bytes, BLSScheme::Bls24);
            return read.IsValid() && read.VerifyInsecure(sk.GetPublicKey(), hash);
        },
        [&] {
            CBLSSecretKey fresh;
            fresh.MakeNewKey(BLSCurve::Bls24_509);
            return fresh.IsValid() && fresh.ProvePossession({}).VerifyPossession(fresh.GetPublicKey(), {});
        },
        [&] { return bls24::IsSecretScalar(secret.data()); },
    };
    std::vector<char> first_ok(first_uses.size(), 0);
    threads.clear();
    for (size_t i{0}; i < first_uses.size(); i++) {
        threads.emplace_back([&, i] { first_ok[i] = first_uses[i]() ? 1 : 0; });
    }
    for (std::thread& thread : threads) thread.join();
    for (size_t i{0}; i < first_ok.size(); i++) BOOST_CHECK_MESSAGE(first_ok[i] == 1, "first use " << i);
}

// From here on the curve is used the way the rest of the code uses it: through the CBLS objects.

BOOST_AUTO_TEST_CASE(wrapper_objects_carry_their_curve)
{
    CBLSSecretKey sk;
    sk.MakeNewKey(BLSCurve::Bls24_509);
    BOOST_REQUIRE(sk.IsValid());
    BOOST_CHECK(sk.IsBls24());
    BOOST_CHECK(sk.GetCurve() == BLSCurve::Bls24_509);
    const CBLSPublicKey pk{sk.GetPublicKey()};
    const uint256 hash{InsecureRand256()};
    const CBLSSignature sig{sk.Sign(hash)};
    BOOST_CHECK(pk.IsValid() && pk.IsBls24());
    BOOST_CHECK(sig.IsValid() && sig.IsBls24());
    BOOST_CHECK(sig.VerifyInsecure(pk, hash));
    BOOST_CHECK(!sig.VerifyInsecure(pk, InsecureRand256()));

    // Sizes: a signature is the short object on this curve, a public key the long one
    BOOST_CHECK_EQUAL(sk.ToByteVector().size(), 52U);
    BOOST_CHECK_EQUAL(pk.ToByteVector().size(), 256U);
    BOOST_CHECK_EQUAL(sig.ToByteVector().size(), 64U);
    BOOST_CHECK_EQUAL(GetSerializeSize(sk), 52U);
    BOOST_CHECK_EQUAL(GetSerializeSize(pk), 256U);
    BOOST_CHECK_EQUAL(GetSerializeSize(sig), 64U);
    BOOST_CHECK_EQUAL(pk.ToString().size(), 512U);
    BOOST_CHECK_EQUAL(CBLSPublicKey::SizeFor(BLSScheme::Bls24), 256U);
    BOOST_CHECK_EQUAL(CBLSSignature::SizeFor(BLSScheme::Bls24), 64U);
    BOOST_CHECK_EQUAL(CBLSSecretKey::SizeFor(BLSCurve::Bls24_509), 52U);

    // Under a scheme of the other curve an object has no encoding: it is written as not set
    BOOST_CHECK(pk.ToByteVector(BLSScheme::Basic) == std::vector<uint8_t>(48, 0));
    BOOST_CHECK(sig.ToByteVector(BLSScheme::Basic) == std::vector<uint8_t>(96, 0));
    BOOST_CHECK(pk.ToBytes() == (std::array<uint8_t, 48>{}));

    // An object of BLS12-381 is what it always was
    CBLSSecretKey sk381;
    sk381.MakeNewKey();
    BOOST_CHECK(!sk381.IsBls24());
    const CBLSPublicKey pk381{sk381.GetPublicKey()};
    const CBLSSignature sig381{sk381.Sign(hash)};
    BOOST_CHECK_EQUAL(GetSerializeSize(pk381), 48U);
    BOOST_CHECK_EQUAL(GetSerializeSize(sig381), 96U);
    BOOST_CHECK(pk381.ToByteVector(BLSScheme::Bls24) == std::vector<uint8_t>(256, 0));
    BOOST_CHECK(sig381.VerifyInsecure(pk381, hash));

    // Objects of the two curves are never equal and never verify each other
    BOOST_CHECK(!(pk == pk381));
    BOOST_CHECK(!(sig == sig381));
    BOOST_CHECK(!sig.VerifyInsecure(pk381, hash));
    BOOST_CHECK(!sig381.VerifyInsecure(pk, hash));
    std::vector<CBLSPublicKey> mixed{pk, pk381};
    BOOST_CHECK(!sig.VerifySecureAggregated(mixed, hash));
    BOOST_CHECK(!sig381.VerifySecureAggregated(mixed, hash));

    // An object that is not set has no curve and takes the size of the scheme asked for
    BOOST_CHECK(!CBLSPublicKey{}.IsBls24());
    BOOST_CHECK_EQUAL(CBLSPublicKey{}.ToByteVector(BLSScheme::Bls24).size(), 256U);
    BOOST_CHECK_EQUAL(GetSerializeSize(CBLSSignature{}), 96U);
}

BOOST_AUTO_TEST_CASE(wrapper_serialization_names_the_scheme)
{
    CBLSSecretKey sk;
    sk.MakeNewKey(BLSCurve::Bls24_509);
    const CBLSPublicKey pk{sk.GetPublicKey()};
    const uint256 hash{InsecureRand256()};
    const CBLSSignature sig{sk.Sign(hash)};

    // Written under the scheme of its curve where none is named, read under the one named
    DataStream stream{};
    stream << pk << sig << sk;
    BOOST_CHECK_EQUAL(stream.size(), 256U + 64U + 52U);
    CBLSPublicKey pk2;
    CBLSSignature sig2;
    CBLSSecretKey sk2;
    pk2.Unserialize(stream, BLSScheme::Bls24);
    sig2.Unserialize(stream, BLSScheme::Bls24);
    sk2.Unserialize(stream, BLSCurve::Bls24_509);
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(pk2 == pk && sig2 == sig && sk2 == sk);
    BOOST_CHECK(pk2.GetHash() == pk.GetHash());

    // Zeros read as an object that is not set
    DataStream zeros{std::vector<uint8_t>(256 + 64, 0)};
    pk2.Unserialize(zeros, BLSScheme::Bls24);
    sig2.Unserialize(zeros, BLSScheme::Bls24);
    BOOST_CHECK(!pk2.IsValid() && !sig2.IsValid() && zeros.empty());

    // Anything else that is no encoding of a point of the subgroup fails the read
    for (const uint8_t fill : {uint8_t{0xff}, uint8_t{0x80}, uint8_t{0x01}}) {
        DataStream bad_pk{std::vector<uint8_t>(256, fill)};
        BOOST_CHECK_THROW(pk2.Unserialize(bad_pk, BLSScheme::Bls24), std::ios_base::failure);
        BOOST_CHECK(!pk2.IsValid());
        DataStream bad_sig{std::vector<uint8_t>(64, fill)};
        BOOST_CHECK_THROW(sig2.Unserialize(bad_sig, BLSScheme::Bls24), std::ios_base::failure);
        BOOST_CHECK(!sig2.IsValid());
    }
    // So does infinity, which is a point but neither a key nor a signature
    std::vector<uint8_t> infinity(64, 0);
    infinity[0] = 0xc0;
    DataStream infinite_sig{infinity};
    BOOST_CHECK_THROW(sig2.Unserialize(infinite_sig, BLSScheme::Bls24), std::ios_base::failure);
    // A secret key at or above the group order
    DataStream big_sk{std::vector<uint8_t>(52, 0xff)};
    BOOST_CHECK_THROW(sk2.Unserialize(big_sk, BLSCurve::Bls24_509), std::ios_base::failure);
    // And a read that runs out of bytes: the encodings of BLS12-381 are shorter
    DataStream short_pk{std::vector<uint8_t>(48, 0)};
    BOOST_CHECK_THROW(pk2.Unserialize(short_pk, BLSScheme::Bls24), std::ios_base::failure);

    // SetBytes and SetHexStr take the size of the scheme and nothing else
    CBLSPublicKey pk3;
    BOOST_CHECK(pk3.SetHexStr(pk.ToString(), BLSScheme::Bls24));
    BOOST_CHECK(pk3 == pk);
    BOOST_CHECK(!pk3.SetHexStr(pk.ToString()));
    BOOST_CHECK(!pk3.IsValid());
    pk3.SetBytes(pk.ToByteVector(), BLSScheme::Basic);
    BOOST_CHECK(!pk3.IsValid());
    CBLSSecretKey sk3{sk.ToByteVector(), BLSCurve::Bls24_509};
    BOOST_CHECK(sk3 == sk);
    BOOST_CHECK(!CBLSSecretKey{sk.ToByteVector()}.IsValid());

    // The lazy form keeps the bytes and decodes on first use
    CBLSLazySignature lazy;
    lazy.Set(sig);
    DataStream lazy_stream{};
    lazy_stream << lazy;
    BOOST_CHECK_EQUAL(lazy_stream.size(), 64U);
    CBLSLazySignature lazy2;
    lazy2.Unserialize(lazy_stream, BLSScheme::Bls24);
    BOOST_CHECK(lazy2.Get() == sig);
    BOOST_CHECK(lazy2 == lazy);
    BOOST_CHECK(lazy2.GetHash() == lazy.GetHash());
    BOOST_CHECK(lazy2.Get().VerifyInsecure(pk, hash));
    DataStream lazy_again{};
    lazy_again << lazy2;
    BOOST_CHECK_EQUAL(lazy_again.size(), 64U);
    // Bytes that are no signature decode to an object that is not set, as on BLS12-381
    DataStream lazy_bad{std::vector<uint8_t>(64, 0xff)};
    lazy2.Unserialize(lazy_bad, BLSScheme::Bls24);
    BOOST_CHECK(!lazy2.Get().IsValid());
    // A lazy signature of BLS12-381 is still 96 bytes
    CBLSSecretKey sk381;
    sk381.MakeNewKey();
    lazy.Set(sk381.Sign(hash));
    DataStream lazy381{};
    lazy381 << lazy;
    BOOST_CHECK_EQUAL(lazy381.size(), 96U);
}

BOOST_AUTO_TEST_CASE(wrapper_threshold_operations)
{
    constexpr size_t SIZE{5}, THRESHOLD{3};
    std::vector<CBLSSecretKey> coefficients(THRESHOLD);
    std::vector<CBLSPublicKey> verification_vector;
    for (CBLSSecretKey& coefficient : coefficients) {
        coefficient.MakeNewKey(BLSCurve::Bls24_509);
        verification_vector.push_back(coefficient.GetPublicKey());
    }
    const uint256 hash{InsecureRand256()};
    std::vector<CBLSId> ids;
    std::vector<CBLSSecretKey> shares(SIZE);
    std::vector<CBLSSignature> sig_shares;
    for (size_t i{0}; i < SIZE; i++) {
        ids.emplace_back(Id(i));
        BOOST_REQUIRE(shares[i].SecretKeyShare(coefficients, ids[i]));
        BOOST_CHECK(shares[i].IsBls24());
        CBLSPublicKey pk_share;
        BOOST_REQUIRE(pk_share.PublicKeyShare(verification_vector, ids[i]));
        BOOST_CHECK(pk_share == shares[i].GetPublicKey());
        sig_shares.push_back(shares[i].Sign(hash));
        BOOST_CHECK(sig_shares.back().VerifyInsecure(pk_share, hash));
    }
    CBLSSignature recovered;
    BOOST_REQUIRE(recovered.Recover(Span{sig_shares}.first(THRESHOLD), Span{ids}.first(THRESHOLD)));
    BOOST_CHECK(recovered.IsBls24());
    BOOST_CHECK(recovered.VerifyInsecure(verification_vector[0], hash));
    BOOST_CHECK(recovered == coefficients[0].Sign(hash));
    CBLSSignature recovered_again;
    BOOST_REQUIRE(recovered_again.Recover(Span{sig_shares}.last(THRESHOLD), Span{ids}.last(THRESHOLD)));
    BOOST_CHECK(recovered_again == recovered);

    // The DKG adds up the contributions of the members: keys, verification vectors, shares
    std::vector<CBLSSecretKey> two{coefficients[0], coefficients[1]};
    std::vector<CBLSPublicKey> two_pks{verification_vector[0], verification_vector[1]};
    const CBLSSecretKey sum{CBLSSecretKey::AggregateInsecure(two)};
    BOOST_CHECK(sum.GetPublicKey() == CBLSPublicKey::AggregateInsecure(two_pks));
    CBLSSecretKey running{coefficients[0]};
    running.AggregateInsecure(coefficients[1]);
    BOOST_CHECK(running == sum);
    std::vector<CBLSSignature> two_sigs{coefficients[0].Sign(hash), coefficients[1].Sign(hash)};
    BOOST_CHECK(CBLSSignature::AggregateInsecure(two_sigs).VerifyInsecure(sum.GetPublicKey(), hash));
    CBLSSignature difference{CBLSSignature::AggregateInsecure(two_sigs)};
    difference.SubInsecure(two_sigs[1]);
    BOOST_CHECK(difference == two_sigs[0]);

    // Shares of both curves in one recovery have no result
    CBLSSecretKey sk381;
    sk381.MakeNewKey();
    std::vector<CBLSSignature> mixed{sig_shares[0], sig_shares[1], sk381.Sign(hash)};
    BOOST_CHECK(!recovered.Recover(mixed, Span{ids}.first(THRESHOLD)));
    BOOST_CHECK(!recovered.IsValid());
}

BOOST_AUTO_TEST_CASE(wrapper_operator_key_operations)
{
    // What an operator key does for a quorum: it signs with the others into the members'
    // aggregate, it is verified in a batch under random weights, and it is the key the DKG
    // encrypts a member's share to.
    constexpr size_t N{4};
    const uint256 hash{InsecureRand256()};
    std::vector<CBLSSecretKey> sks(N);
    std::vector<CBLSPublicKey> pks;
    std::vector<CBLSSignature> sigs;
    for (CBLSSecretKey& sk : sks) {
        sk.MakeNewKey(BLSCurve::Bls24_509);
        pks.push_back(sk.GetPublicKey());
        sigs.push_back(sk.Sign(hash));
    }
    const CBLSSignature aggregate{CBLSSignature::AggregateSecure(sigs, pks, hash)};
    BOOST_REQUIRE(aggregate.IsValid() && aggregate.IsBls24());
    BOOST_CHECK(aggregate.VerifySecureAggregated(pks, hash));
    BOOST_CHECK(!aggregate.VerifySecureAggregated(Span{pks}.first(N - 1), hash));
    BOOST_CHECK(!aggregate.VerifySecureAggregated(pks, InsecureRand256()));
    // The plain sum is no secure aggregate
    BOOST_CHECK(!CBLSSignature::AggregateInsecure(sigs).VerifySecureAggregated(pks, hash));

    FastRandomContext rng{uint256{11}};
    const CBLSSecretKey weight{MakeBatchVerificationWeight(rng)};
    CBLSSignature weighted_sig{sigs[0]};
    CBLSPublicKey weighted_pk{pks[0]};
    weighted_sig.MulInsecure(weight);
    weighted_pk.MulInsecure(weight);
    BOOST_CHECK(weighted_sig.VerifyInsecure(weighted_pk, hash));
    BOOST_CHECK(!weighted_sig.VerifyInsecure(pks[0], hash));

    // Signatures of distinct messages, added up and verified in one go
    std::vector<uint256> hashes;
    std::vector<CBLSSignature> distinct;
    for (size_t i{0}; i < N; i++) {
        hashes.push_back(InsecureRand256());
        distinct.push_back(sks[i].Sign(hashes.back()));
    }
    const CBLSSignature sum{CBLSSignature::AggregateInsecure(distinct)};
    BOOST_CHECK(sum.VerifyInsecureAggregated(pks, hashes));
    std::swap(hashes[0], hashes[1]);
    BOOST_CHECK(!sum.VerifyInsecureAggregated(pks, hashes));

    // Both sides of a key exchange arrive at the same point
    CBLSPublicKey shared1, shared2;
    BOOST_REQUIRE(shared1.DHKeyExchange(sks[0], pks[1]));
    BOOST_REQUIRE(shared2.DHKeyExchange(sks[1], pks[0]));
    BOOST_CHECK(shared1 == shared2);
    BOOST_CHECK(shared1.IsBls24());
    CBLSSecretKey sk381;
    sk381.MakeNewKey();
    BOOST_CHECK(!shared1.DHKeyExchange(sk381, pks[1]));
    BOOST_CHECK(!shared1.DHKeyExchange(sks[0], sk381.GetPublicKey()));

    // A proof of possession is for the key that made it, and is no signature of a message
    const std::vector<uint8_t> context{1, 2, 3};
    const CBLSSignature proof{sks[0].ProvePossession(context)};
    BOOST_CHECK(proof.VerifyPossession(pks[0], context));
    BOOST_CHECK(!proof.VerifyPossession(pks[0], {}));
    BOOST_CHECK(!proof.VerifyPossession(pks[1], context));
    BOOST_CHECK(!sigs[0].VerifyPossession(pks[0], context));
    BOOST_CHECK(!sk381.ProvePossession(context).IsValid());
}

BOOST_AUTO_TEST_CASE(batch_verifier_keeps_the_curves_apart)
{
    // A peer relays signatures of quorums on both curves, and they are verified in one batch. A
    // source is bad for a signature that does not verify and for nothing else.
    struct Signed {
        uint256 hash;
        CBLSSignature sig;
        CBLSPublicKey pk;
    };
    const auto sign = [](BLSCurve curve, bool valid) {
        CBLSSecretKey sk;
        sk.MakeNewKey(curve);
        Signed out{InsecureRand256(), {}, sk.GetPublicKey()};
        out.sig = sk.Sign(valid ? out.hash : InsecureRand256());
        return out;
    };
    for (const bool secure : {false, true}) {
        for (const bool per_message : {false, true}) {
            CBLSBatchVerifier<int, int> all_valid(secure, per_message);
            int id{0};
            for (const int source : {1, 2}) {
                for (const BLSCurve curve : {BLSCurve::Bls12_381, BLSCurve::Bls24_509, BLSCurve::Bls12_381}) {
                    const Signed msg{sign(curve, /*valid=*/true)};
                    all_valid.PushMessage(source, id++, msg.hash, msg.sig, msg.pk);
                }
            }
            all_valid.Verify();
            BOOST_CHECK(all_valid.badSources.empty());
            BOOST_CHECK(all_valid.badMessages.empty());

            // One source with signatures of both curves and nothing wrong, and a batch of one source
            CBLSBatchVerifier<int, int> one_source(secure, per_message);
            for (const BLSCurve curve : {BLSCurve::Bls12_381, BLSCurve::Bls24_509}) {
                const Signed msg{sign(curve, /*valid=*/true)};
                one_source.PushMessage(7, id++, msg.hash, msg.sig, msg.pk);
            }
            one_source.Verify();
            BOOST_CHECK(one_source.badSources.empty());

            // A bad signature on one curve does not taint what the same batch holds of the other
            for (const BLSCurve bad_curve : {BLSCurve::Bls12_381, BLSCurve::Bls24_509}) {
                CBLSBatchVerifier<int, int> one_bad(secure, per_message);
                std::set<int> expected_bad;
                id = 0;
                for (const int source : {1, 2, 3}) {
                    for (const BLSCurve curve : {BLSCurve::Bls12_381, BLSCurve::Bls24_509}) {
                        const bool valid{!(source == 2 && curve == bad_curve)};
                        if (!valid) expected_bad.insert(id);
                        const Signed msg{sign(curve, valid)};
                        one_bad.PushMessage(source, id++, msg.hash, msg.sig, msg.pk);
                    }
                }
                one_bad.Verify();
                BOOST_CHECK(one_bad.badSources == std::set<int>{2});
                if (per_message) BOOST_CHECK(one_bad.badMessages == expected_bad);
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
