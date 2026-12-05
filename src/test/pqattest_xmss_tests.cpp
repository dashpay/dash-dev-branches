// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/pqsig.h>

#include <test/data/pqattest_xmss_kat.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <vector>

using namespace pqattest;

namespace {
std::vector<uint8_t> Bytes(const UniValue& value) { return ParseHex(value.get_str()); }

xmss::NodeReader ReaderFor(int height, const std::vector<uint8_t>& nodes)
{
    return [height, &nodes](int level, uint32_t index, Span<uint8_t> out) {
        if (level < 0 || level > height || index >= (xmss::LeafCount(height) >> level)) return false;
        const auto* begin{nodes.data() + xmss::NodeOffset(height, level, index) * xmss::HASH_SIZE};
        std::copy(begin, begin + xmss::HASH_SIZE, out.begin());
        return true;
    };
}

Span<const uint8_t> Root(int height, const std::vector<uint8_t>& nodes)
{
    return Span<const uint8_t>{nodes}.subspan(xmss::NodeOffset(height, height, 0) * xmss::HASH_SIZE, xmss::HASH_SIZE);
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqattest_xmss_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(parameters)
{
    BOOST_CHECK_EQUAL(xmss::SigSize(10), 2500U);
    BOOST_CHECK_EQUAL(xmss::SigSize(16), 2692U);
    BOOST_CHECK_EQUAL(xmss::SigSize(20), 2820U);
    BOOST_CHECK_EQUAL(xmss::LeafCount(10), 1024U);
    BOOST_CHECK_EQUAL(xmss::LeafCount(20), 1048576U);
    BOOST_CHECK_EQUAL(xmss::NodeCount(10), 2047U);
    BOOST_CHECK_EQUAL(xmss::NodeOffset(10, 0, 5), 5U);
    BOOST_CHECK_EQUAL(xmss::NodeOffset(10, 1, 0), 1024U);
    BOOST_CHECK_EQUAL(xmss::NodeOffset(10, 10, 0), 2046U);
    BOOST_CHECK(xmss::OidForHeight(10) == 1U);
    BOOST_CHECK(xmss::OidForHeight(16) == 2U);
    BOOST_CHECK(xmss::OidForHeight(20) == 3U);
    BOOST_CHECK(!xmss::OidForHeight(12));
    BOOST_CHECK(!xmss::HeightFromOid(0));
    BOOST_CHECK(!xmss::HeightFromOid(4)); // XMSS-SHA2_10_512
    BOOST_CHECK(!xmss::IsSupportedHeight(0));

    std::vector<uint8_t> pubkey(xmss::PUBKEY_SIZE, 0);
    BOOST_CHECK(!xmss::HeightFromPubKey(pubkey));
    pubkey[3] = 2;
    BOOST_CHECK(xmss::HeightFromPubKey(pubkey) == 16);
    // A key of the scheme is this key followed by the SLH-DSA key that manages it
    BOOST_CHECK(!IsWellFormedPubKey(Scheme::XMSS, pubkey));
    BOOST_CHECK(XmssAttestationPart(pubkey).empty() && XmssManagementPart(pubkey).empty());
    std::vector<uint8_t> scheme_key{pubkey};
    scheme_key.resize(XMSS_SCHEME_PUBKEY_SIZE, 0x77);
    BOOST_CHECK(IsWellFormedPubKey(Scheme::XMSS, scheme_key));
    BOOST_CHECK_EQUAL(SignatureSize(Scheme::XMSS, scheme_key), 2692U);
    BOOST_CHECK(std::ranges::equal(XmssAttestationPart(scheme_key), pubkey));
    BOOST_CHECK_EQUAL(XmssManagementPart(scheme_key).size(), slhdsa::PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(ManagementSignatureSize(Scheme::XMSS), slhdsa::SIG_SIZE);
    BOOST_CHECK_EQUAL(ManagementSignatureSize(Scheme::MLDSA65), mldsa65::SIG_SIZE);
    scheme_key.push_back(0);
    BOOST_CHECK(!IsWellFormedPubKey(Scheme::XMSS, scheme_key));
    BOOST_CHECK_EQUAL(SignatureSize(Scheme::XMSS, scheme_key), 0U);
    pubkey.push_back(0);
    BOOST_CHECK(!xmss::HeightFromPubKey(pubkey));
    BOOST_CHECK(!IsWellFormedPubKey(Scheme::XMSS, pubkey));
    BOOST_CHECK_EQUAL(SignatureSize(Scheme::XMSS, pubkey), 0U);

    BOOST_CHECK(!xmss::LeafIndex(std::vector<uint8_t>{1, 2, 3}));
    BOOST_CHECK(xmss::LeafIndex(std::vector<uint8_t>{0, 0, 1, 2}) == 258U);
}

// Signatures produced by the reference implementation, as shipped with Botan, for h = 10, 16 and 20.
BOOST_AUTO_TEST_CASE(kat_verify)
{
    const UniValue vectors{read_json(json_tests::pqattest_xmss_kat)[0]["verify"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 9U);
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        const auto pubkey{Bytes(test["pubkey"])};
        BOOST_CHECK(xmss::HeightFromPubKey(pubkey) == test["height"].getInt<int>());
        BOOST_CHECK_MESSAGE(xmss::Verify(pubkey, Bytes(test["msg"]), Bytes(test["signature"])), "vector " << i);
    }
}

BOOST_AUTO_TEST_CASE(kat_invalid)
{
    const UniValue vectors{read_json(json_tests::pqattest_xmss_kat)[0]["invalid"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 30U);
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        BOOST_CHECK_MESSAGE(!xmss::Verify(Bytes(test["pubkey"]), Bytes(test["msg"]), Bytes(test["signature"])),
                            "vector " << i);
    }
}

BOOST_AUTO_TEST_CASE(kat_keygen)
{
    const UniValue vectors{read_json(json_tests::pqattest_xmss_kat)[0]["keygen"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 1U);
    const UniValue& test{vectors[0]};
    const int height{test["height"].getInt<int>()};
    const auto seed{Bytes(test["seed"])};
    std::vector<uint8_t> nodes;
    BOOST_REQUIRE(xmss::BuildTree(height, seed, /*threads=*/1, nodes));
    BOOST_CHECK_EQUAL(nodes.size(), xmss::NodeCount(height) * xmss::HASH_SIZE);
    BOOST_CHECK(xmss::MakePubKey(height, seed, Root(height, nodes)) == Bytes(test["pubkey"]));
}

// The cached-tree signer must reproduce the reference signatures byte for byte.
BOOST_AUTO_TEST_CASE(kat_sign)
{
    const UniValue vectors{read_json(json_tests::pqattest_xmss_kat)[0]["sign"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 3U);
    for (size_t i = 0; i < vectors.size(); ++i) {
        const UniValue& test{vectors[i]};
        const int height{test["height"].getInt<int>()};
        const auto seed{Bytes(test["seed"])};
        const auto msg{Bytes(test["msg"])};
        const auto leaf{test["leaf"].getInt<uint32_t>()};
        std::vector<uint8_t> nodes;
        BOOST_REQUIRE(xmss::BuildTree(height, seed, /*threads=*/2, nodes));
        BOOST_CHECK(HexStr(Root(height, nodes)) == test["root"].get_str());
        std::vector<uint8_t> sig;
        BOOST_REQUIRE(xmss::Sign(height, seed, ReaderFor(height, nodes), leaf, msg, sig));
        BOOST_CHECK_MESSAGE(HexStr(sig) == test["signature"].get_str(), "vector " << i);
        BOOST_CHECK(xmss::Verify(xmss::MakePubKey(height, seed, Root(height, nodes)), msg, sig));
    }
}

BOOST_AUTO_TEST_CASE(sign_matches_reference_and_malformed_input)
{
    const int height{10};
    std::vector<uint8_t> seed(xmss::SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i)
        seed[i] = static_cast<uint8_t>(i * 7 + 1);
    const std::vector<uint8_t> msg(32, 0xab);

    std::vector<uint8_t> nodes;
    BOOST_REQUIRE(xmss::BuildTree(height, seed, /*threads=*/1, nodes));
    std::vector<uint8_t> nodes_threaded;
    BOOST_REQUIRE(xmss::BuildTree(height, seed, /*threads=*/5, nodes_threaded));
    BOOST_CHECK(nodes == nodes_threaded);

    const auto reader{ReaderFor(height, nodes)};
    const auto pubkey{xmss::MakePubKey(height, seed, Root(height, nodes))};
    BOOST_REQUIRE_EQUAL(pubkey.size(), xmss::PUBKEY_SIZE);

    // The reference signer recomputes the tree, so compare only a few leaves. It wipes its secret key
    // before using the last leaf, so the last leaf it can sign with is 2^h - 2.
    std::vector<uint8_t> sig;
    for (const uint32_t leaf : {0U, 16U, 517U, 1022U}) {
        BOOST_REQUIRE(xmss::Sign(height, seed, reader, leaf, msg, sig));
        std::vector<uint8_t> reference;
        BOOST_REQUIRE(xmss::SignReference(height, seed, Root(height, nodes), leaf, msg, reference));
        BOOST_CHECK_MESSAGE(sig == reference, "leaf " << leaf);
        BOOST_CHECK(xmss::LeafIndex(sig) == leaf);
        BOOST_CHECK(xmss::Verify(pubkey, msg, sig));
    }

    // The last leaf is an ordinary leaf for the verifier.
    BOOST_REQUIRE(xmss::Sign(height, seed, reader, 1023, msg, sig));
    BOOST_CHECK(xmss::LeafIndex(sig) == 1023U);
    BOOST_CHECK(xmss::Verify(pubkey, msg, sig));

    // Same leaf, same message: same signature. Different message: different signature.
    BOOST_REQUIRE(xmss::Sign(height, seed, reader, 42, msg, sig));
    std::vector<uint8_t> again;
    BOOST_REQUIRE(xmss::Sign(height, seed, reader, 42, msg, again));
    BOOST_CHECK(sig == again);
    BOOST_CHECK(!xmss::Verify(pubkey, std::vector<uint8_t>(32, 0xac), sig));

    // One flipped bit anywhere is rejected: index, randomizer, WOTS chains, authentication path.
    const size_t wots_begin{xmss::INDEX_SIZE + xmss::HASH_SIZE};
    const size_t auth_begin{wots_begin + xmss::WOTS_LEN * xmss::HASH_SIZE};
    for (const size_t pos : {size_t{3}, size_t{4}, wots_begin, wots_begin + 700, auth_begin, sig.size() - 1}) {
        auto bad{sig};
        bad[pos] ^= 1;
        BOOST_CHECK_MESSAGE(!xmss::Verify(pubkey, msg, bad), "position " << pos);
    }

    // A leaf index outside the tree is rejected before any hashing, whatever follows it.
    auto out_of_range{sig};
    out_of_range[1] = 0x01; // 65536 + 42
    BOOST_CHECK(!xmss::Verify(pubkey, msg, out_of_range));
    out_of_range = sig;
    out_of_range[2] = 0x04; // 1024 + 42: same leaf modulo the tree size
    BOOST_CHECK(!xmss::Verify(pubkey, msg, out_of_range));

    // Wrong sizes and wrong parameter sets.
    auto short_sig{sig};
    short_sig.pop_back();
    BOOST_CHECK(!xmss::Verify(pubkey, msg, short_sig));
    auto long_sig{sig};
    long_sig.push_back(0);
    BOOST_CHECK(!xmss::Verify(pubkey, msg, long_sig));
    BOOST_CHECK(!xmss::Verify(pubkey, msg, {}));
    auto other_oid{pubkey};
    other_oid[3] = 2; // claims h = 16
    BOOST_CHECK(!xmss::Verify(other_oid, msg, sig));
    other_oid[3] = 9; // not a parameter set this code supports
    BOOST_CHECK(!xmss::Verify(other_oid, msg, sig));
    BOOST_CHECK(!xmss::Verify(Span<const uint8_t>{pubkey}.first(67), msg, sig));
    auto other_root{pubkey};
    other_root[10] ^= 1;
    BOOST_CHECK(!xmss::Verify(other_root, msg, sig));

    // Signing refuses bad input instead of producing something.
    std::vector<uint8_t> out;
    BOOST_CHECK(!xmss::Sign(height, seed, reader, 1024, msg, out));
    BOOST_CHECK(!xmss::Sign(12, seed, reader, 0, msg, out));
    BOOST_CHECK(!xmss::Sign(height, Span<const uint8_t>{seed}.first(95), reader, 0, msg, out));
    BOOST_CHECK(!xmss::Sign(height, seed, {}, 0, msg, out));
    const xmss::NodeReader failing{[](int, uint32_t, Span<uint8_t>) { return false; }};
    BOOST_CHECK(!xmss::Sign(height, seed, failing, 0, msg, out));
    BOOST_CHECK(!xmss::BuildTree(12, seed, 1, out));
    BOOST_CHECK(!xmss::BuildTree(height, Span<const uint8_t>{seed}.first(64), 1, out));
    BOOST_CHECK(!xmss::BuildTree(height, seed, 1, out, [] { return true; }));
    BOOST_CHECK(out.empty());
    BOOST_CHECK(xmss::MakePubKey(11, seed, Root(height, nodes)).empty());
}

BOOST_AUTO_TEST_SUITE_END()
