// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/pqsig.h>

#include <crypto/sha256.h>
#include <test/data/pqsig_mldsa44_acvp.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <string>
#include <vector>

namespace {
std::string Sha256Hex(Span<const uint8_t> data)
{
    std::array<uint8_t, CSHA256::OUTPUT_SIZE> hash;
    CSHA256().Write(data.data(), data.size()).Finalize(hash.data());
    return HexStr(hash);
}

std::vector<uint8_t> Bytes(const UniValue& value) { return ParseHex(value.get_str()); }

pqsig::MlDsa44SecKey SecKey(const UniValue& value)
{
    const std::vector<uint8_t> bytes{Bytes(value)};
    pqsig::MlDsa44SecKey key;
    BOOST_REQUIRE_EQUAL(bytes.size(), key.size());
    std::copy(bytes.begin(), bytes.end(), key.begin());
    return key;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqsig_mldsa_tests, BasicTestingSetup)

// FIPS 204 ML-DSA.KeyGen_internal against the NIST ACVP vectors
BOOST_AUTO_TEST_CASE(acvp_keygen)
{
    const UniValue vectors{read_json(json_tests::pqsig_mldsa44_acvp)[0]["keygen"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 25U);
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        pqsig::MlDsa44SecKey seckey;
        pqsig::MlDsa44PubKey pubkey;
        BOOST_REQUIRE(pqsig::MlDsa44KeyGen(Bytes(test["seed"]), seckey, pubkey));
        BOOST_CHECK_MESSAGE(Sha256Hex(pubkey) == test["pk_sha256"].get_str(), "tcId " << test["tcId"].getInt<int>());
        BOOST_CHECK_MESSAGE(Sha256Hex(seckey) == test["sk_sha256"].get_str(), "tcId " << test["tcId"].getInt<int>());
    }
}

// FIPS 204 ML-DSA.Sign (pure), the deterministic and the hedged variant, with a context and,
// as post-quantum outputs sign, with none
BOOST_AUTO_TEST_CASE(acvp_siggen)
{
    const UniValue vectors{read_json(json_tests::pqsig_mldsa44_acvp)[0]["siggen"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 14U);
    size_t deterministic{0}, without_context{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        if (test["deterministic"].get_bool()) ++deterministic;
        const std::vector<uint8_t> context{Bytes(test["context"])};
        std::vector<uint8_t> sig;
        BOOST_REQUIRE(pqsig::MlDsa44Sign(Bytes(test["message"]), SecKey(test["sk"]), Bytes(test["rnd"]), sig, context));
        BOOST_CHECK_EQUAL(sig.size(), pqsig::MLDSA44_SIG_SIZE);
        BOOST_CHECK_MESSAGE(Sha256Hex(sig) == test["sig_sha256"].get_str(), "tcId " << test["tcId"].getInt<int>());
        if (context.empty()) {
            // The default of the argument is the empty context
            ++without_context;
            std::vector<uint8_t> by_default;
            BOOST_REQUIRE(pqsig::MlDsa44Sign(Bytes(test["message"]), SecKey(test["sk"]), Bytes(test["rnd"]), by_default));
            BOOST_CHECK(by_default == sig);
        }
    }
    BOOST_CHECK_EQUAL(deterministic, 7U);
    BOOST_CHECK_EQUAL(without_context, 2U);
}

// FIPS 204 ML-DSA.Verify, with the ACVP cases of a modified signature, message and key
BOOST_AUTO_TEST_CASE(acvp_sigver)
{
    const UniValue vectors{read_json(json_tests::pqsig_mldsa44_acvp)[0]["sigver"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 15U);
    size_t accepted{0};
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        const bool valid{pqsig::MlDsa44Verify(Bytes(test["message"]), Bytes(test["signature"]), Bytes(test["pk"]), Bytes(test["context"]))};
        BOOST_CHECK_MESSAGE(valid == test["passed"].get_bool(), "tcId " << test["tcId"].getInt<int>() << ": " << test["reason"].get_str());
        if (valid) ++accepted;
    }
    BOOST_CHECK(accepted > 0 && accepted < vectors.size());
}

BOOST_AUTO_TEST_CASE(sign_verify_and_malformed_input)
{
    const std::vector<uint8_t> seed(pqsig::MLDSA44_SEED_SIZE, 0x42);
    const std::vector<uint8_t> zero_rnd(pqsig::MLDSA44_RND_SIZE, 0);
    const std::vector<uint8_t> other_rnd(pqsig::MLDSA44_RND_SIZE, 1);
    const std::vector<uint8_t> msg(32, 0x5a);
    pqsig::MlDsa44SecKey seckey;
    pqsig::MlDsa44PubKey pubkey;
    BOOST_REQUIRE(pqsig::MlDsa44KeyGen(seed, seckey, pubkey));
    BOOST_CHECK(!pqsig::MlDsa44KeyGen(Span{seed}.first(31), seckey, pubkey));

    std::vector<uint8_t> sig;
    BOOST_REQUIRE(pqsig::MlDsa44Sign(msg, seckey, zero_rnd, sig));
    BOOST_CHECK_EQUAL(sig.size(), pqsig::MLDSA44_SIG_SIZE);
    BOOST_CHECK(pqsig::MlDsa44Verify(msg, sig, pubkey));

    // The same for the same randomness; other randomness gives another signature that is as valid
    std::vector<uint8_t> again;
    BOOST_REQUIRE(pqsig::MlDsa44Sign(msg, seckey, zero_rnd, again));
    BOOST_CHECK(sig == again);
    std::vector<uint8_t> hedged;
    BOOST_REQUIRE(pqsig::MlDsa44Sign(msg, seckey, other_rnd, hedged));
    BOOST_CHECK(sig != hedged);
    BOOST_CHECK(pqsig::MlDsa44Verify(msg, hedged, pubkey));
    BOOST_CHECK(!pqsig::MlDsa44Sign(msg, seckey, Span{zero_rnd}.first(16), again));

    // The context is part of what is signed, and so is every bit of the message
    const std::vector<uint8_t> context{'c', 't', 'x'};
    BOOST_CHECK(!pqsig::MlDsa44Verify(msg, sig, pubkey, context));
    std::vector<uint8_t> other_msg{msg};
    other_msg[31] ^= 1;
    BOOST_CHECK(!pqsig::MlDsa44Verify(other_msg, sig, pubkey));

    // A change of one bit of the signature is a signature that fails
    for (const size_t pos : {size_t{0}, size_t{1}, sig.size() / 2, sig.size() - 1}) {
        for (int bit = 0; bit < 8; ++bit) {
            auto bad{sig};
            bad[pos] ^= uint8_t(1 << bit);
            BOOST_CHECK(!pqsig::MlDsa44Verify(msg, bad, pubkey));
        }
    }

    // A wrong size is a failure, not a crash
    auto short_sig{sig};
    short_sig.pop_back();
    BOOST_CHECK(!pqsig::MlDsa44Verify(msg, short_sig, pubkey));
    auto long_sig{sig};
    long_sig.push_back(0);
    BOOST_CHECK(!pqsig::MlDsa44Verify(msg, long_sig, pubkey));
    BOOST_CHECK(!pqsig::MlDsa44Verify(msg, {}, pubkey));
    BOOST_CHECK(!pqsig::MlDsa44Verify(msg, sig, Span{pubkey}.first(pubkey.size() - 1)));
    BOOST_CHECK(!pqsig::MlDsa44Verify(msg, sig, {}));
    BOOST_CHECK(!pqsig::MlDsa44Verify(msg, sig, pubkey, std::vector<uint8_t>(256, 0)));

    // SignTyped signs as post-quantum outputs verify: with an empty context
    const std::vector<uint8_t> random(pqsig::SIGN_RANDOM_SIZE, 7);
    std::vector<uint8_t> typed_sig;
    BOOST_REQUIRE(pqsig::SignTyped(pqsig::KEY_TYPE_MLDSA44, seckey, std::nullopt, random, msg, typed_sig));
    BOOST_CHECK(pqsig::MlDsa44Verify(msg, typed_sig, pubkey));
    // All 32 bytes reach the scheme as its rnd: the signature is the one it makes with them
    std::array<uint8_t, pqsig::MLDSA44_RND_SIZE> rnd;
    rnd.fill(7);
    std::vector<uint8_t> direct_sig;
    BOOST_REQUIRE(pqsig::MlDsa44Sign(msg, seckey, rnd, direct_sig));
    BOOST_CHECK(typed_sig == direct_sig);
    rnd[31] = 8;
    BOOST_REQUIRE(pqsig::MlDsa44Sign(msg, seckey, rnd, direct_sig));
    BOOST_CHECK(typed_sig != direct_sig);
    BOOST_CHECK(!pqsig::SignTyped(pqsig::KEY_TYPE_MLDSA44, seckey, std::nullopt, Span{random}.first(16), msg, typed_sig));
    BOOST_CHECK(!pqsig::SignTyped(pqsig::KEY_TYPE_MLDSA44, Span{seckey}.first(100), std::nullopt, random, msg, typed_sig));
}

BOOST_AUTO_TEST_CASE(signatures_that_only_a_loose_decoder_takes)
{
    // A signature is its challenge (32 bytes), the response z (4 polynomials of 576 bytes) and
    // the hint: 80 index bytes, then for each of the 4 polynomials the count of indices up to
    // and with it. FIPS 204 reads the hint strictly: the indices of a polynomial go up, the
    // index bytes that are not used are zero, and the counts do not go down or past 80. A
    // verifier that reads it loosely takes the first two of the signatures below for the
    // valid one they were made from, and a chain with both verifiers splits at such a spend.
    constexpr size_t Z_OFFSET{32};
    constexpr size_t HINT_OFFSET{32 + 4 * 576};
    constexpr size_t OMEGA{80};
    BOOST_REQUIRE_EQUAL(HINT_OFFSET + OMEGA + 4, pqsig::MLDSA44_SIG_SIZE);

    std::vector<uint8_t> seed(pqsig::MLDSA44_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i);
    const std::vector<uint8_t> zero_rnd(pqsig::MLDSA44_RND_SIZE, 0);
    pqsig::MlDsa44SecKey seckey;
    pqsig::MlDsa44PubKey pubkey;
    BOOST_REQUIRE(pqsig::MlDsa44KeyGen(seed, seckey, pubkey));

    // The first message, counting up its first byte, whose signature has two indices in its
    // first polynomial and an index byte to spare
    std::vector<uint8_t> msg(32, 0x5a);
    std::vector<uint8_t> sig;
    for (int first = 0; first < 256; ++first) {
        msg[0] = static_cast<uint8_t>(first);
        BOOST_REQUIRE(pqsig::MlDsa44Sign(msg, seckey, zero_rnd, sig));
        if (sig[HINT_OFFSET + OMEGA] >= 2 && sig[HINT_OFFSET + OMEGA + 3] < OMEGA) break;
    }
    const size_t in_first{sig[HINT_OFFSET + OMEGA]};
    const size_t total{sig[HINT_OFFSET + OMEGA + 3]};
    BOOST_REQUIRE(in_first >= 2 && total < OMEGA);
    BOOST_REQUIRE(pqsig::MlDsa44Verify(msg, sig, pubkey));
    const auto sha{[](const std::vector<uint8_t>& data) {
        uint256 out;
        CSHA256().Write(data.data(), data.size()).Finalize(out.begin());
        return HexStr(out);
    }};
    BOOST_CHECK_EQUAL(HexStr(Span{msg}.first(1)), "00");
    BOOST_CHECK_EQUAL(sha({pubkey.begin(), pubkey.end()}), "9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46");
    BOOST_CHECK_EQUAL(sha(sig), "a0e2b64c775000360d1e66bf441150d62edc77d8f0fdbda11db263861e9470f8");

    const auto refused{[&](const std::vector<uint8_t>& changed, const std::string& expected_sha) {
        BOOST_CHECK(changed != sig);
        BOOST_CHECK(!pqsig::MlDsa44Verify(msg, changed, pubkey));
        BOOST_CHECK_EQUAL(sha(changed), expected_sha);
    }};
    // 1. Two indices of the first polynomial change places: the same hint, read loosely
    {
        auto changed{sig};
        std::swap(changed[HINT_OFFSET], changed[HINT_OFFSET + 1]);
        refused(changed, "502792406974c63e15fb595395667c30b5ed274cd0bc5a734c78eaf39e41dc6c");
    }
    // 2. An index byte that is not used is not zero
    {
        auto changed{sig};
        BOOST_REQUIRE_EQUAL(changed[HINT_OFFSET + total], 0);
        changed[HINT_OFFSET + total] = 1;
        refused(changed, "c71d8d31e44a1a4058ecc140c3d5e2f29166cd70bd7b7adf85d492e38402bf00");
    }
    // 3. More indices than a signature may have
    {
        auto changed{sig};
        changed[HINT_OFFSET + OMEGA + 3] = OMEGA + 1;
        refused(changed, "ecf9407d78e565b24270e919be2bbc63350cbcded70b978042145ba5f99d49a3");
    }
    // 4. A count that goes down
    {
        auto changed{sig};
        changed[HINT_OFFSET + OMEGA + 1] = static_cast<uint8_t>(in_first - 1);
        refused(changed, "b21976a4d1b58fa5d5965926a0944915150bb3236962a2865c22a08063e335d2");
    }
    // 5. A coefficient of z at its bound exactly. A coefficient is written as 2^17 less its
    // value, in 18 bits; its size has to be below 2^17 - 78. The first is made -(2^17 - 78),
    // which is written as 2^18 - 78: a verifier that asks for "at most" takes it.
    {
        auto changed{sig};
        constexpr uint32_t AT_THE_BOUND{(1U << 18) - 78};
        changed[Z_OFFSET] = AT_THE_BOUND & 0xff;
        changed[Z_OFFSET + 1] = (AT_THE_BOUND >> 8) & 0xff;
        changed[Z_OFFSET + 2] = static_cast<uint8_t>((changed[Z_OFFSET + 2] & ~0x03) | (AT_THE_BOUND >> 16));
        refused(changed, "a418745c94d7b33c1aab12412323259b9f21896fef580fdb384b1f2e45fc01ad");
    }
}

BOOST_AUTO_TEST_SUITE_END()
