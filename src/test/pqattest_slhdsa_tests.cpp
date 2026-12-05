// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/pqsig.h>

#include <crypto/sha256.h>
#include <test/data/pqattest_slhdsa192s_acvp.json.h>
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

BOOST_FIXTURE_TEST_SUITE(pqattest_slhdsa_tests, BasicTestingSetup)

// FIPS 205 slh_keygen_internal for SLH-DSA-SHA2-192s against the NIST ACVP vectors.
BOOST_AUTO_TEST_CASE(acvp_keygen)
{
    const UniValue vectors{read_json(json_tests::pqattest_slhdsa192s_acvp)[0]["keygen"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 10U);
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        std::vector<uint8_t> pubkey;
        SecureVector seckey;
        BOOST_REQUIRE(slhdsa::KeyGen(Bytes(test["seed"]), pubkey, seckey));
        BOOST_CHECK_MESSAGE(HexStr(pubkey) == test["pk"].get_str(), "tcId " << test["tcId"].getInt<int>());
        BOOST_CHECK_MESSAGE(HexStr(seckey) == test["sk"].get_str(), "tcId " << test["tcId"].getInt<int>());
    }
}

// FIPS 205 slh_sign (pure, with context) for both the deterministic and the hedged variant.
BOOST_AUTO_TEST_CASE(acvp_siggen)
{
    const UniValue vectors{read_json(json_tests::pqattest_slhdsa192s_acvp)[0]["siggen"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 14U);
    size_t deterministic{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        const std::vector<uint8_t> rnd{Bytes(test["rnd"])};
        BOOST_CHECK_EQUAL(rnd.empty(), test["deterministic"].get_bool());
        if (rnd.empty()) ++deterministic;
        std::vector<uint8_t> sig;
        BOOST_REQUIRE(slhdsa::Sign(Bytes(test["sk"]), Bytes(test["message"]), Bytes(test["context"]), rnd, sig));
        BOOST_CHECK_EQUAL(sig.size(), slhdsa::SIG_SIZE);
        BOOST_CHECK_MESSAGE(Sha256Hex(sig) == test["sig_sha256"].get_str(), "tcId " << test["tcId"].getInt<int>());
    }
    BOOST_CHECK_EQUAL(deterministic, 7U);
}

// FIPS 205 slh_verify, including the ACVP modified-signature, modified-message and wrong-length cases.
BOOST_AUTO_TEST_CASE(acvp_sigver)
{
    const UniValue vectors{read_json(json_tests::pqattest_slhdsa192s_acvp)[0]["sigver"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 14U);
    size_t accepted{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        const bool valid{slhdsa::Verify(Bytes(test["pk"]), Bytes(test["message"]), Bytes(test["context"]),
                                        Bytes(test["signature"]))};
        BOOST_CHECK_MESSAGE(valid == test["passed"].get_bool(),
                            "tcId " << test["tcId"].getInt<int>() << ": " << test["reason"].get_str());
        if (valid) ++accepted;
    }
    BOOST_CHECK_EQUAL(accepted, 2U);
}

BOOST_AUTO_TEST_CASE(sign_verify_and_malformed_input)
{
    std::vector<uint8_t> seed(slhdsa::SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i)
        seed[i] = static_cast<uint8_t>(i);
    const std::vector<uint8_t> msg(32, 0x42);
    const std::vector<uint8_t> context{'c', 't', 'x'};
    std::vector<uint8_t> pubkey;
    SecureVector seckey;
    BOOST_REQUIRE(slhdsa::KeyGen(seed, pubkey, seckey));
    BOOST_CHECK_EQUAL(pubkey.size(), slhdsa::PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(seckey.size(), slhdsa::SECKEY_SIZE);
    BOOST_CHECK(!slhdsa::KeyGen(Span{seed}.first(seed.size() - 1), pubkey, seckey));
    BOOST_REQUIRE(slhdsa::KeyGen(seed, pubkey, seckey));

    // No state: the same message twice is the same signature, and any number of other messages
    // may follow. Hedged signatures differ and verify as well.
    std::vector<uint8_t> sig;
    std::vector<uint8_t> again;
    std::vector<uint8_t> hedged;
    std::vector<uint8_t> other;
    BOOST_REQUIRE(slhdsa::Sign(seckey, msg, context, {}, sig));
    BOOST_REQUIRE(slhdsa::Sign(seckey, msg, context, {}, again));
    BOOST_REQUIRE(slhdsa::Sign(seckey, msg, context, std::vector<uint8_t>(slhdsa::RND_SIZE, 9), hedged));
    BOOST_REQUIRE(slhdsa::Sign(seckey, std::vector<uint8_t>(32, 0x43), context, {}, other));
    BOOST_CHECK(sig == again);
    BOOST_CHECK(sig != hedged);
    BOOST_CHECK(slhdsa::Verify(pubkey, msg, context, sig));
    BOOST_CHECK(slhdsa::Verify(pubkey, msg, context, hedged));
    BOOST_CHECK(slhdsa::Verify(pubkey, std::vector<uint8_t>(32, 0x43), context, other));
    BOOST_CHECK(!slhdsa::Sign(seckey, msg, context, std::vector<uint8_t>(slhdsa::RND_SIZE - 1), hedged));
    BOOST_CHECK(!slhdsa::Sign(Span<const uint8_t>{seckey}.first(seckey.size() - 1), msg, context, {}, hedged));

    // The context string is part of what is signed.
    BOOST_CHECK(!slhdsa::Verify(pubkey, msg, std::vector<uint8_t>{'c', 't', 'y'}, sig));
    BOOST_CHECK(!slhdsa::Verify(pubkey, msg, {}, sig));
    BOOST_CHECK(!slhdsa::Verify(pubkey, std::vector<uint8_t>(32, 0x43), context, sig));

    // A changed bit anywhere is rejected: the randomizer, the FORS part, the hypertree, the last byte.
    for (const size_t pos : {size_t{0}, slhdsa::N, size_t{6000}, size_t{12000}, sig.size() - 1}) {
        auto bad{sig};
        bad[pos] ^= 0x80;
        BOOST_CHECK(!slhdsa::Verify(pubkey, msg, context, bad));
    }

    // Wrong sizes are failures, not crashes.
    auto short_sig{sig};
    short_sig.pop_back();
    BOOST_CHECK(!slhdsa::Verify(pubkey, msg, context, short_sig));
    auto long_sig{sig};
    long_sig.push_back(0);
    BOOST_CHECK(!slhdsa::Verify(pubkey, msg, context, long_sig));
    BOOST_CHECK(!slhdsa::Verify(pubkey, msg, context, {}));
    auto short_key{pubkey};
    short_key.pop_back();
    BOOST_CHECK(!slhdsa::Verify(short_key, msg, context, sig));
    BOOST_CHECK(!slhdsa::Verify({}, msg, context, sig));
    auto other_key{pubkey};
    other_key.back() ^= 1;
    BOOST_CHECK(!slhdsa::Verify(other_key, msg, context, sig));
    const std::vector<uint8_t> long_context(slhdsa::MAX_CONTEXT_SIZE + 1, 0);
    BOOST_CHECK(!slhdsa::Verify(pubkey, msg, long_context, sig));
    BOOST_CHECK(!slhdsa::Sign(seckey, msg, long_context, {}, hedged));
}

BOOST_AUTO_TEST_SUITE_END()
