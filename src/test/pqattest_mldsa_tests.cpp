// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/pqsig.h>

#include <crypto/sha256.h>
#include <test/data/pqattest_mldsa65_acvp.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <string>
#include <vector>

using namespace pqattest;

namespace {
std::string Sha256Hex(Span<const uint8_t> data)
{
    std::array<uint8_t, CSHA256::OUTPUT_SIZE> hash;
    CSHA256().Write(data.data(), data.size()).Finalize(hash.data());
    return HexStr(hash);
}

std::vector<uint8_t> Bytes(const UniValue& value) { return ParseHex(value.get_str()); }
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqattest_mldsa_tests, BasicTestingSetup)

// FIPS 204 ML-DSA.KeyGen_internal against the NIST ACVP vectors.
BOOST_AUTO_TEST_CASE(acvp_keygen)
{
    const UniValue vectors{read_json(json_tests::pqattest_mldsa65_acvp)[0]["keygen"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 25U);
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        std::vector<uint8_t> pubkey;
        SecureVector seckey;
        BOOST_REQUIRE(mldsa65::KeyGen(Bytes(test["seed"]), pubkey, seckey));
        BOOST_CHECK_EQUAL(pubkey.size(), mldsa65::PUBKEY_SIZE);
        BOOST_CHECK_EQUAL(seckey.size(), mldsa65::SECKEY_SIZE);
        BOOST_CHECK_MESSAGE(Sha256Hex(pubkey) == test["pk_sha256"].get_str(), "tcId " << test["tcId"].getInt<int>());
        BOOST_CHECK_MESSAGE(Sha256Hex(seckey) == test["sk_sha256"].get_str(), "tcId " << test["tcId"].getInt<int>());
    }
}

// FIPS 204 ML-DSA.Sign (pure, with context) for both the deterministic and the hedged variant.
BOOST_AUTO_TEST_CASE(acvp_siggen)
{
    const UniValue vectors{read_json(json_tests::pqattest_mldsa65_acvp)[0]["siggen"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 12U);
    size_t deterministic{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        if (test["deterministic"].get_bool()) ++deterministic;
        std::vector<uint8_t> sig;
        BOOST_REQUIRE(
            mldsa65::Sign(Bytes(test["sk"]), Bytes(test["message"]), Bytes(test["context"]), Bytes(test["rnd"]), sig));
        BOOST_CHECK_EQUAL(sig.size(), mldsa65::SIG_SIZE);
        BOOST_CHECK_MESSAGE(Sha256Hex(sig) == test["sig_sha256"].get_str(), "tcId " << test["tcId"].getInt<int>());
    }
    BOOST_CHECK_EQUAL(deterministic, 6U);
}

// FIPS 204 ML-DSA.Verify, including the ACVP modified-signature and modified-message cases.
BOOST_AUTO_TEST_CASE(acvp_sigver)
{
    const UniValue vectors{read_json(json_tests::pqattest_mldsa65_acvp)[0]["sigver"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 15U);
    size_t accepted{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        const bool valid{mldsa65::Verify(Bytes(test["pk"]), Bytes(test["message"]), Bytes(test["context"]),
                                         Bytes(test["signature"]))};
        BOOST_CHECK_MESSAGE(valid == test["passed"].get_bool(),
                            "tcId " << test["tcId"].getInt<int>() << ": " << test["reason"].get_str());
        if (valid) ++accepted;
    }
    BOOST_CHECK(accepted > 0 && accepted < vectors.size());
}

BOOST_AUTO_TEST_CASE(sign_verify_and_malformed_input)
{
    const std::vector<uint8_t> seed(mldsa65::SEED_SIZE, 0x42);
    const std::vector<uint8_t> zero_rnd(mldsa65::RND_SIZE, 0);
    const std::vector<uint8_t> other_rnd(mldsa65::RND_SIZE, 1);
    const std::vector<uint8_t> msg{1, 2, 3};
    const std::vector<uint8_t> context{'c', 't', 'x'};
    std::vector<uint8_t> pubkey;
    SecureVector seckey;
    BOOST_REQUIRE(mldsa65::KeyGen(seed, pubkey, seckey));

    std::vector<uint8_t> sig;
    BOOST_REQUIRE(mldsa65::Sign(seckey, msg, context, zero_rnd, sig));
    BOOST_CHECK(mldsa65::Verify(pubkey, msg, context, sig));

    // Deterministic for fixed rnd; a different rnd gives a different, equally valid signature.
    std::vector<uint8_t> again;
    BOOST_REQUIRE(mldsa65::Sign(seckey, msg, context, zero_rnd, again));
    BOOST_CHECK(sig == again);
    std::vector<uint8_t> hedged;
    BOOST_REQUIRE(mldsa65::Sign(seckey, msg, context, other_rnd, hedged));
    BOOST_CHECK(sig != hedged);
    BOOST_CHECK(mldsa65::Verify(pubkey, msg, context, hedged));

    // The context string is part of what is signed.
    BOOST_CHECK(!mldsa65::Verify(pubkey, msg, std::vector<uint8_t>{'c', 't', 'y'}, sig));
    BOOST_CHECK(!mldsa65::Verify(pubkey, msg, {}, sig));
    BOOST_CHECK(!mldsa65::Verify(pubkey, std::vector<uint8_t>{1, 2, 4}, context, sig));

    // Every single-bit change of the signature's first and last bytes is rejected.
    for (const size_t pos : {size_t{0}, size_t{1}, sig.size() / 2, sig.size() - 1}) {
        for (int bit = 0; bit < 8; ++bit) {
            auto bad{sig};
            bad[pos] ^= uint8_t(1 << bit);
            BOOST_CHECK(!mldsa65::Verify(pubkey, msg, context, bad));
        }
    }

    // Wrong sizes are failures, not crashes.
    auto short_sig{sig};
    short_sig.pop_back();
    BOOST_CHECK(!mldsa65::Verify(pubkey, msg, context, short_sig));
    auto long_sig{sig};
    long_sig.push_back(0);
    BOOST_CHECK(!mldsa65::Verify(pubkey, msg, context, long_sig));
    BOOST_CHECK(!mldsa65::Verify(pubkey, msg, context, {}));
    auto short_key{pubkey};
    short_key.pop_back();
    BOOST_CHECK(!mldsa65::Verify(short_key, msg, context, sig));
    BOOST_CHECK(!mldsa65::Verify({}, msg, context, sig));
    const std::vector<uint8_t> long_context(mldsa65::MAX_CONTEXT_SIZE + 1, 0);
    BOOST_CHECK(!mldsa65::Verify(pubkey, msg, long_context, sig));

    std::vector<uint8_t> out;
    BOOST_CHECK(!mldsa65::Sign(seckey, msg, long_context, zero_rnd, out));
    BOOST_CHECK(!mldsa65::Sign(Span<const uint8_t>{seckey}.first(100), msg, context, zero_rnd, out));
    BOOST_CHECK(!mldsa65::Sign(seckey, msg, context, std::vector<uint8_t>(31, 0), out));
    SecureVector sk_out;
    BOOST_CHECK(!mldsa65::KeyGen(std::vector<uint8_t>(31, 0), out, sk_out));

    // A key from another seed does not verify.
    std::vector<uint8_t> other_pubkey;
    SecureVector other_seckey;
    BOOST_REQUIRE(mldsa65::KeyGen(std::vector<uint8_t>(mldsa65::SEED_SIZE, 0x43), other_pubkey, other_seckey));
    BOOST_CHECK(!mldsa65::Verify(other_pubkey, msg, context, sig));
}

BOOST_AUTO_TEST_CASE(scheme_helpers)
{
    BOOST_CHECK(IsValidScheme(1));
    BOOST_CHECK(IsValidScheme(2));
    BOOST_CHECK(!IsValidScheme(0));
    BOOST_CHECK(!IsValidScheme(3));
    BOOST_CHECK(!IsValidScheme(255));
    BOOST_CHECK(SchemeFromName("mldsa65") == Scheme::MLDSA65);
    BOOST_CHECK(SchemeFromName("xmss") == Scheme::XMSS);
    BOOST_CHECK(!SchemeFromName("bls"));
    BOOST_CHECK_EQUAL(SchemeName(Scheme::MLDSA65), "mldsa65");
    BOOST_CHECK_EQUAL(SchemeName(Scheme::XMSS), "xmss");

    const std::vector<uint8_t> mldsa_key(mldsa65::PUBKEY_SIZE, 0);
    BOOST_CHECK(IsWellFormedPubKey(Scheme::MLDSA65, mldsa_key));
    BOOST_CHECK(!IsWellFormedPubKey(Scheme::XMSS, mldsa_key));
    BOOST_CHECK_EQUAL(SignatureSize(Scheme::MLDSA65, mldsa_key), 3309U);
    BOOST_CHECK_EQUAL(SignatureSize(Scheme::MLDSA65, std::vector<uint8_t>(10, 0)), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
