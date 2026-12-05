// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainlock/clsig.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <evo/cbtx.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/evochainstate.h>
#include <evo/evodb.h>
#include <evo/netinfo.h>
#include <evo/simplifiedmns.h>
#include <evo/smldiff.h>
#include <evo/specialtx.h>
#include <hash.h>
#include <net.h>
#include <netbase.h>
#include <node/protocol_version.h>
#include <pqattest/attkey.h>
#include <pqattest/certificate.h>
#include <pqattest/deployment.h>
#include <pqattest/keystore.h>
#include <pqattest/manager.h>
#include <pqattest/params.h>
#include <pqattest/protx.h>
#include <pqattest/protx_check.h>
#include <pqattest/quorum.h>
#include <pqattest/registration.h>
#include <pqattest/relay.h>
#include <primitives/transaction.h>
#include <protocol_ser_params.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <txrequest.h>
#include <util/chaintype.h>
#include <util/fs.h>
#include <util/string.h>
#include <validation.h>
#include <versionbits.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <limits>
#include <memory>
#include <set>
#include <string>
#include <vector>

using namespace pqattest;

namespace {
constexpr int XMSS_TEST_HEIGHT{10};
const uint256 CHAIN_ID{uint256S("c0ffee")};

uint256 TestHash(uint32_t n) { return (HashWriter{} << std::string{"pqattest_tests"} << n).GetHash(); }

struct TestKey {
    std::unique_ptr<SigningKey> signer;
    CAttestationKey registered;
};

TestKey MakeKey(const fs::path& root, Scheme scheme, int index, int32_t start_height = 0)
{
    const SecureVector seed(SigningKey::SeedSize(scheme), static_cast<uint8_t>(index + 1));
    std::string error;
    auto signer{SigningKey::GenerateFromSeed(root / fs::u8path(strprintf("key-%d-%d", static_cast<int>(scheme), index)),
                                             scheme, XMSS_TEST_HEIGHT,
                                             {CHAIN_ID, scheme == Scheme::XMSS ? start_height : 0}, seed, /*threads=*/2,
                                             error)};
    BOOST_REQUIRE_MESSAGE(signer, error);
    CAttestationKey registered{signer->Registered()};
    BOOST_REQUIRE(registered.IsBoundTo(CHAIN_ID));
    return {std::move(signer), std::move(registered)};
}

std::vector<uint8_t> Attest(TestKey& key, int32_t height, const uint256& block_hash)
{
    std::vector<uint8_t> sig;
    BOOST_REQUIRE_EQUAL(SignErrorString(key.signer->SignAttestation(key.registered, height, block_hash, sig)), "ok");
    return sig;
}

//! Bytes with the shape of a Scheme::XMSS public key of a tree height
std::vector<uint8_t> XmssShapedKey(int height, uint8_t fill = 0x22)
{
    std::vector<uint8_t> pub(XMSS_SCHEME_PUBKEY_SIZE, fill);
    pub[0] = pub[1] = pub[2] = 0;
    pub[3] = static_cast<uint8_t>(*xmss::OidForHeight(height));
    return pub;
}

Quorum MakeQuorum(const Consensus::PQQuorumParams& params, Scheme scheme, int cycle_height, const std::vector<TestKey>& keys)
{
    Quorum quorum;
    quorum.params = params;
    quorum.scheme = static_cast<uint8_t>(scheme);
    quorum.cycleHeight = cycle_height;
    for (size_t i = 0; i < keys.size(); ++i) {
        auto dmn{std::make_shared<CDeterministicMN>(i)};
        dmn->proTxHash = TestHash(1000 + i);
        dmn->pdmnState = std::make_shared<CDeterministicMNState>();
        quorum.members.push_back({dmn, std::make_shared<const CAttestationKey>(keys[i].registered)});
    }
    return quorum;
}

CChainLockCert MakeCert(const Quorum& quorum, std::vector<TestKey>& keys, const std::vector<int>& signer_indexes,
                        int32_t height, const uint256& block_hash)
{
    CChainLockCert cert;
    cert.scheme = quorum.scheme;
    cert.nHeight = height;
    cert.blockHash = block_hash;
    cert.signers.assign(quorum.members.size(), false);
    for (const int index : signer_indexes) {
        cert.signers[index] = true;
        cert.sigs.push_back(Attest(keys[index], height, block_hash));
    }
    return cert;
}

template <typename T>
std::vector<uint8_t> Ser(const T& obj)
{
    DataStream stream{};
    stream << obj;
    const auto bytes{MakeUCharSpan(stream)};
    return {bytes.begin(), bytes.end()};
}

template <typename T>
bool Deserializes(Span<const uint8_t> bytes)
{
    try {
        DataStream stream{bytes};
        T obj;
        stream >> obj;
        return stream.empty();
    } catch (const std::ios_base::failure&) {
        return false;
    }
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqattest_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(attestation_key_rules)
{
    const std::vector<uint8_t> mldsa_pub(mldsa65::PUBKEY_SIZE, 0x11);
    BOOST_CHECK(CAttestationKey(1, 0, mldsa_pub).IsWellFormed());
    BOOST_CHECK(!CAttestationKey(1, 1, mldsa_pub).IsWellFormed());
    BOOST_CHECK(!CAttestationKey(1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE - 1, 0x11)).IsWellFormed());
    BOOST_CHECK(!CAttestationKey(0, 0, mldsa_pub).IsWellFormed());
    BOOST_CHECK(!CAttestationKey(3, 0, mldsa_pub).IsWellFormed());
    BOOST_CHECK(!CAttestationKey().IsWellFormed());
    BOOST_CHECK(CAttestationKey().IsNull());

    const CAttestationKey mldsa{1, 0, mldsa_pub};
    BOOST_CHECK(!mldsa.XmssHeight());
    BOOST_CHECK_EQUAL(mldsa.SignatureSize(), mldsa65::SIG_SIZE);
    BOOST_CHECK(mldsa.CoversHeights(0, std::numeric_limits<int>::max()));
    BOOST_CHECK(!mldsa.LeafForHeight(5));

    for (const int height : {10, 16, 20}) {
        std::vector<uint8_t> pub{XmssShapedKey(height)};
        const CAttestationKey key{2, 1000, pub};
        BOOST_REQUIRE(key.IsWellFormed());
        BOOST_CHECK_EQUAL(*key.XmssHeight(), height);
        BOOST_CHECK_EQUAL(key.SignatureSize(), xmss::SigSize(height));
        // Every leaf stands for a block height: none is set aside for anything else
        const int64_t heights{int64_t{1} << height};
        BOOST_CHECK_EQUAL(key.LastHeight(), 1000 + heights - 1);
        BOOST_CHECK(!key.LeafForHeight(999));
        BOOST_CHECK_EQUAL(*key.LeafForHeight(1000), 0U);
        BOOST_CHECK_EQUAL(*key.LeafForHeight(static_cast<int>(key.LastHeight())), (uint32_t{1} << height) - 1);
        BOOST_CHECK(!key.LeafForHeight(static_cast<int>(key.LastHeight()) + 1));
        BOOST_CHECK(key.CoversHeights(1000, static_cast<int>(key.LastHeight())));
        BOOST_CHECK(!key.CoversHeights(999, 1000));
        BOOST_CHECK(!key.CoversHeights(1000, static_cast<int>(key.LastHeight()) + 1));

        BOOST_CHECK(!CAttestationKey(2, -1, pub).IsWellFormed());
        // The start height is where the key is used, not what the key is.
        BOOST_CHECK(CAttestationKey(2, 5, pub).GetId() == key.GetId());
        BOOST_CHECK(CAttestationKey(2, 5, pub) != key);
        // The RFC 8391 key alone, without the management key behind it, is not a key of the scheme
        BOOST_CHECK(
            !CAttestationKey(2, 1000, std::vector<uint8_t>(pub.begin(), pub.begin() + xmss::PUBKEY_SIZE)).IsWellFormed());
        pub.push_back(0);
        BOOST_CHECK(!CAttestationKey(2, 1000, pub).IsWellFormed());
        pub.pop_back();
        // Well-formed is not bound: the SEED of these bytes names no chain and no start height
        BOOST_CHECK(!key.IsBoundTo(CHAIN_ID));
        const uint256 seed{XmssPublicSeed(CHAIN_ID, 1000, XmssManagementPart(pub))};
        std::copy(seed.begin(), seed.end(), pub.begin() + xmss::OID_SIZE + xmss::HASH_SIZE);
        BOOST_CHECK(CAttestationKey(2, 1000, pub).IsBoundTo(CHAIN_ID));
        BOOST_CHECK(!CAttestationKey(2, 1001, pub).IsBoundTo(CHAIN_ID));
        BOOST_CHECK(!CAttestationKey(2, 1000, pub).IsBoundTo(TestHash(1)));
        pub[3] = 0x7f;
        BOOST_CHECK(!CAttestationKey(2, 1000, pub).IsWellFormed());
        BOOST_CHECK(!CAttestationKey(2, 1000, pub).IsBoundTo(CHAIN_ID));
    }
    // A stateless key has nothing to bind
    BOOST_CHECK(mldsa.IsBoundTo(CHAIN_ID) && mldsa.IsBoundTo(TestHash(1)));
    // A key near the end of the height range must not overflow.
    const CAttestationKey late{2, std::numeric_limits<int32_t>::max() - 5, XmssShapedKey(20)};
    BOOST_CHECK(late.IsWellFormed());
    BOOST_CHECK(late.CoversHeights(std::numeric_limits<int32_t>::max() - 5, std::numeric_limits<int32_t>::max()));
    BOOST_CHECK_EQUAL(*late.LeafForHeight(std::numeric_limits<int32_t>::max()), 5U);

    // The same bytes under another scheme are another key.
    BOOST_CHECK(CAttestationKey(1, 0, mldsa_pub).GetId() != CAttestationKey(2, 0, mldsa_pub).GetId());
}

BOOST_AUTO_TEST_CASE(attestation_key_serialization)
{
    const CAttestationKey mldsa{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)};
    std::vector<uint8_t> xmss_pub(XMSS_SCHEME_PUBKEY_SIZE, 0x22);
    xmss_pub[0] = xmss_pub[1] = xmss_pub[2] = 0;
    xmss_pub[3] = 1;
    const CAttestationKey xmss_key{2, 77, xmss_pub};

    for (const auto& key : {mldsa, xmss_key}) {
        const auto bytes{Ser(key)};
        DataStream stream{bytes};
        CAttestationKey read;
        stream >> read;
        BOOST_CHECK(read == key);
        BOOST_CHECK(read.GetId() == key.GetId());
        for (size_t cut = 0; cut < bytes.size(); cut += 97) {
            BOOST_CHECK(!Deserializes<CAttestationKey>(Span{bytes}.first(cut)));
        }
    }
    // A public key longer than any scheme has is refused before it is read.
    DataStream oversized{};
    oversized << uint8_t{1} << int32_t{0};
    WriteCompactSize(oversized, MAX_PUBKEY_SIZE + 1);
    oversized << std::vector<uint8_t>(MAX_PUBKEY_SIZE + 1, 0);
    BOOST_CHECK(!Deserializes<CAttestationKey>(MakeUCharSpan(oversized)));
    DataStream huge{};
    huge << uint8_t{1} << int32_t{0};
    WriteCompactSize(huge, uint64_t{1} << 31);
    BOOST_CHECK(!Deserializes<CAttestationKey>(MakeUCharSpan(huge)));

    CAttestationKeySet set;
    BOOST_CHECK(set.empty());
    set.Set(xmss_key, 410);
    set.Set(mldsa, 400);
    BOOST_REQUIRE_EQUAL(set.size(), 2U);
    BOOST_CHECK_EQUAL(set.Keys()[0]->SchemeByte(), 1);
    BOOST_CHECK_EQUAL(set.Keys()[1]->SchemeByte(), 2);
    BOOST_CHECK(*set.Get(2) == xmss_key);
    BOOST_CHECK(set.Get(3) == nullptr);
    // A slot knows since when it holds its key
    BOOST_CHECK_EQUAL(set.SinceHeight(1), 400);
    BOOST_CHECK_EQUAL(set.SinceHeight(2), 410);
    BOOST_CHECK_EQUAL(set.SinceHeight(3), -1);
    const CAttestationKey replacement{2, 99, xmss_pub};
    set.Set(replacement, 420);
    BOOST_REQUIRE_EQUAL(set.size(), 2U);
    BOOST_CHECK(*set.Get(2) == replacement);
    BOOST_CHECK_EQUAL(set.SinceHeight(1), 400);
    BOOST_CHECK_EQUAL(set.SinceHeight(2), 420);

    const auto set_bytes{Ser(set)};
    DataStream stream{set_bytes};
    CAttestationKeySet read;
    stream >> read;
    BOOST_CHECK(read == set);
    BOOST_CHECK_EQUAL(read.SinceHeight(2), 420);
    // The same key in the same slot since another height is another state of the slot
    CAttestationKeySet later{set};
    later.Set(replacement, 421);
    BOOST_CHECK(later != set);
    later.Remove(2);
    BOOST_CHECK_EQUAL(later.size(), 1U);
    BOOST_CHECK_EQUAL(later.SinceHeight(2), -1);
    BOOST_CHECK_EQUAL(later.SinceHeight(1), 400);

    // One encoding per set: neither reordered, nor with a scheme twice, nor more than MAX_KEYS.
    DataStream reordered{};
    WriteCompactSize(reordered, 2);
    reordered << xmss_key << int32_t{1} << mldsa << int32_t{1};
    BOOST_CHECK(!Deserializes<CAttestationKeySet>(MakeUCharSpan(reordered)));
    DataStream repeated{};
    WriteCompactSize(repeated, 2);
    repeated << mldsa << int32_t{1} << mldsa << int32_t{1};
    BOOST_CHECK(!Deserializes<CAttestationKeySet>(MakeUCharSpan(repeated)));
    DataStream many{};
    WriteCompactSize(many, CAttestationKeySet::MAX_KEYS + 1);
    for (uint8_t scheme = 1; scheme <= CAttestationKeySet::MAX_KEYS + 1; ++scheme) {
        many << CAttestationKey{scheme, 0, {}};
    }
    BOOST_CHECK(!Deserializes<CAttestationKeySet>(MakeUCharSpan(many)));
}

BOOST_AUTO_TEST_CASE(signed_messages_are_domain_separated)
{
    const uint256 a{TestHash(1)}, b{TestHash(2)}, c{TestHash(3)};
    const CAttestationKey key{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)};
    const CAttestationKey other_key{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x12)};

    std::set<uint256> hashes;
    const auto distinct = [&](const uint256& hash) { BOOST_CHECK(hashes.insert(hash).second); };
    distinct(AttestationHash(a, 7, b));
    distinct(AttestationHash(c, 7, b));
    distinct(AttestationHash(a, 8, b));
    distinct(AttestationHash(a, 7, c));
    distinct(PopHash(a, b, key));
    distinct(PopHash(c, b, key));
    distinct(PopHash(a, c, key));
    distinct(PopHash(a, b, other_key));
    const uint256 inputs{TestHash(11)};
    distinct(RotateHash(a, b, key.GetId(), 90, other_key, 500, inputs));
    distinct(RotateHash(c, b, key.GetId(), 90, other_key, 500, inputs));
    distinct(RotateHash(a, c, key.GetId(), 90, other_key, 500, inputs));
    distinct(RotateHash(a, b, other_key.GetId(), 90, other_key, 500, inputs));
    distinct(RotateHash(a, b, key.GetId(), 90, key, 500, inputs));
    // An authorisation by an attestation key is good until one height and for one thing
    distinct(RotateHash(a, b, key.GetId(), 90, other_key, 501, inputs));
    distinct(ExitHash(a, b, key.GetId(), 90, 500, inputs));
    distinct(ExitHash(c, b, key.GetId(), 90, 500, inputs));
    distinct(ExitHash(a, c, key.GetId(), 90, 500, inputs));
    distinct(ExitHash(a, b, other_key.GetId(), 90, 500, inputs));
    distinct(ExitHash(a, b, key.GetId(), 90, 501, inputs));
    // And for one tenure of the key in its slot: a key that comes back to a slot it left does
    // not answer for what it signed the time before
    distinct(RotateHash(a, b, key.GetId(), 91, other_key, 500, inputs));
    distinct(ExitHash(a, b, key.GetId(), 91, 500, inputs));
    // And for one transaction: the inputs that pay for it
    distinct(RotateHash(a, b, key.GetId(), 90, other_key, 500, TestHash(12)));
    distinct(ExitHash(a, b, key.GetId(), 90, 500, TestHash(12)));
    distinct(DomainSignHash(a, "platform/vote", b, c));
    distinct(DomainSignHash(c, "platform/vote", b, c));
    distinct(DomainSignHash(a, "platform/votf", b, c));
    distinct(DomainSignHash(a, "platform/vote", c, c));
    distinct(DomainSignHash(a, "platform/vote", b, b));
    // A domain cannot be chosen so that it collides with the fixed messages.
    distinct(DomainSignHash(a, "DashPQCL/attest/v1", b, c));

    // The start height of an XMSS key decides its leaves, so both proofs bind it.
    std::vector<uint8_t> xmss_pub(XMSS_SCHEME_PUBKEY_SIZE, 0x22);
    xmss_pub[0] = xmss_pub[1] = xmss_pub[2] = 0;
    xmss_pub[3] = 1;
    distinct(PopHash(a, b, CAttestationKey{2, 100, xmss_pub}));
    distinct(PopHash(a, b, CAttestationKey{2, 101, xmss_pub}));
    distinct(RotateHash(a, b, key.GetId(), 90, CAttestationKey{2, 100, xmss_pub}, 500, inputs));
    distinct(RotateHash(a, b, key.GetId(), 90, CAttestationKey{2, 101, xmss_pub}, 500, inputs));

    BOOST_CHECK(ChainId(Params().GetConsensus()) == Params().GenesisBlock().GetHash());
    const auto regtest{CreateChainParams(ArgsManager{}, ChainType::REGTEST)};
    BOOST_CHECK(ChainId(regtest->GetConsensus()) == regtest->GenesisBlock().GetHash());
    BOOST_CHECK(ChainId(regtest->GetConsensus()) != ChainId(Params().GetConsensus()));
}

BOOST_AUTO_TEST_CASE(signature_rules_per_scheme)
{
    const fs::path root{m_args.GetDataDirBase() / "pqattest_signature_rules"};
    const uint256 block{TestHash(10)}, other_block{TestHash(11)};

    for (const Scheme scheme : {Scheme::MLDSA65, Scheme::XMSS}) {
        TestKey key{MakeKey(root, scheme, 0, /*start_height=*/500)};
        const auto sig{Attest(key, 600, block)};
        BOOST_CHECK_EQUAL(sig.size(), key.registered.SignatureSize());
        BOOST_CHECK(VerifyAttestation(key.registered, CHAIN_ID, 600, block, sig));
        BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 601, block, sig));
        BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, other_block, sig));
        BOOST_CHECK(!VerifyAttestation(key.registered, TestHash(12), 600, block, sig));
        BOOST_CHECK_EQUAL(key.registered.StartHeight(), scheme == Scheme::XMSS ? 500 : 0);
        auto bad{sig};
        bad.back() ^= 1;
        BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, block, bad));
        bad = sig;
        bad.pop_back();
        BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, block, bad));
        BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, block, {}));

        // An attestation is not a management or a domain signature, and the reverse.
        const uint256 attest_msg{AttestationHash(CHAIN_ID, 600, block)};
        BOOST_CHECK(!VerifyDomainSignature(key.registered, DomainSignHash(CHAIN_ID, "x", attest_msg, attest_msg), sig));
        const uint256 pop{PopHash(CHAIN_ID, TestHash(13), key.registered)};
        std::vector<uint8_t> pop_sig;
        BOOST_REQUIRE(key.signer->SignManagement(pop, pop_sig) == SignError::OK);
        BOOST_CHECK_EQUAL(pop_sig.size(), ManagementSignatureSize(scheme));
        BOOST_CHECK(VerifyManagement(key.registered, pop, pop_sig));
        BOOST_CHECK(!VerifyManagement(key.registered, PopHash(CHAIN_ID, TestHash(14), key.registered), pop_sig));

        const uint256 domain_msg{DomainSignHash(CHAIN_ID, "platform/vote", TestHash(15), TestHash(16))};
        std::vector<uint8_t> domain_sig;
        if (scheme == Scheme::MLDSA65) {
            BOOST_REQUIRE(key.signer->SignDomain(domain_msg, domain_sig) == SignError::OK);
            BOOST_CHECK(VerifyDomainSignature(key.registered, domain_msg, domain_sig));
            BOOST_CHECK(!VerifyDomainSignature(key.registered, attest_msg, domain_sig));
        } else {
            BOOST_CHECK(key.signer->SignDomain(domain_msg, domain_sig) == SignError::UNSUPPORTED);
            BOOST_CHECK(!VerifyDomainSignature(key.registered, attest_msg, sig));

            // The leaf is part of the statement: the same key registered from another start
            // height binds this signature's leaf to another block height.
            const CAttestationKey shifted{2, 499, key.registered.PubKey()};
            BOOST_CHECK(!VerifyAttestation(shifted, CHAIN_ID, 600, block, sig));
            BOOST_CHECK_EQUAL(*xmss::LeafIndex(sig), *key.registered.LeafForHeight(600));
            BOOST_CHECK_EQUAL(*xmss::LeafIndex(sig), 100U);
            // The XMSS key attests and does nothing else; the management key does the rest and
            // cannot attest.
            BOOST_CHECK(xmss::Verify(XmssAttestationPart(key.registered.PubKey()), Span{attest_msg.begin(), 32}, sig));
            BOOST_CHECK(!VerifyManagement(key.registered, attest_msg, sig));
            BOOST_CHECK_EQUAL(pop_sig.size(), slhdsa::SIG_SIZE);
            BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, block, pop_sig));
            std::vector<uint8_t> management_attest;
            BOOST_REQUIRE(key.signer->SignManagement(attest_msg, management_attest) == SignError::OK);
            BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, block, management_attest));
        }
    }
}

BOOST_AUTO_TEST_CASE(certificate_serialization)
{
    CChainLockCert cert;
    cert.scheme = 2;
    cert.nHeight = 123456;
    cert.blockHash = TestHash(20);
    cert.signers = {true, false, true, true, false, false, false, false, true};
    cert.sigs = {std::vector<uint8_t>(2500, 1), std::vector<uint8_t>(2500, 2), std::vector<uint8_t>(2500, 3),
                 std::vector<uint8_t>(2500, 4)};
    const auto bytes{Ser(cert)};
    BOOST_CHECK_EQUAL(bytes.size(), 1U + 1 + 4 + 32 + 1 + 2 + 4 * (3 + 2500));
    BOOST_CHECK_LE(bytes.size(), MaxCertificateSize(9));
    BOOST_CHECK_EQUAL(bytes[38], 9);
    BOOST_CHECK_EQUAL(bytes[39], 0x0d);
    BOOST_CHECK_EQUAL(bytes[40], 0x01);

    DataStream stream{bytes};
    CChainLockCert read;
    stream >> read;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(read.GetHash() == cert.GetHash());
    BOOST_CHECK(read.signers == cert.signers);
    BOOST_CHECK(read.sigs == cert.sigs);
    BOOST_CHECK_EQUAL(read.CountSigners(), 4U);

    for (size_t cut = 0; cut < bytes.size(); cut += 61) {
        BOOST_CHECK(!Deserializes<CChainLockCert>(Span{bytes}.first(cut)));
    }
    BOOST_CHECK(!Deserializes<CChainLockCert>(Span{bytes}.first(bytes.size() - 1)));
    auto trailing{bytes};
    trailing.push_back(0);
    BOOST_CHECK(!Deserializes<CChainLockCert>(trailing));

    auto mutated{bytes};
    mutated[0] = 2; // unknown version
    BOOST_CHECK(!Deserializes<CChainLockCert>(mutated));
    mutated = bytes;
    mutated[40] = 0x03; // a signer bit beyond the member count
    BOOST_CHECK(!Deserializes<CChainLockCert>(mutated));
    mutated = bytes;
    mutated[40] = 0x00; // one signer less than signatures follow
    BOOST_CHECK(!Deserializes<CChainLockCert>(mutated));

    // Neither the member count nor a signature length can make the reader allocate much.
    DataStream too_many{};
    too_many << uint8_t{1} << uint8_t{2} << int32_t{1} << uint256{};
    WriteCompactSize(too_many, Consensus::MAX_PQ_QUORUM_SIZE + 1);
    too_many << std::vector<uint8_t>(64, 0);
    BOOST_CHECK(!Deserializes<CChainLockCert>(MakeUCharSpan(too_many)));
    DataStream long_sig{};
    long_sig << uint8_t{1} << uint8_t{2} << int32_t{1} << uint256{};
    WriteCompactSize(long_sig, 1);
    long_sig << uint8_t{1};
    WriteCompactSize(long_sig, MAX_SIGNATURE_SIZE + 1);
    long_sig << std::vector<uint8_t>(MAX_SIGNATURE_SIZE + 1, 0);
    BOOST_CHECK(!Deserializes<CChainLockCert>(MakeUCharSpan(long_sig)));

    // The largest certificate a quorum of the largest size can have fits the bound.
    CChainLockCert full;
    full.scheme = 1;
    full.signers.assign(Consensus::MAX_PQ_QUORUM_SIZE, true);
    full.sigs.assign(Consensus::MAX_PQ_QUORUM_SIZE, std::vector<uint8_t>(MAX_SIGNATURE_SIZE, 0));
    BOOST_CHECK_LE(::GetSerializeSize(full), MaxCertificateSize(Consensus::MAX_PQ_QUORUM_SIZE));
    BOOST_CHECK_LT(MaxCertificateSize(Consensus::MAX_PQ_QUORUM_SIZE), size_t{MAX_PROTOCOL_MESSAGE_LENGTH});

    CAttestation attestation;
    attestation.nHeight = 9;
    attestation.blockHash = TestHash(21);
    attestation.proTxHash = TestHash(22);
    attestation.scheme = 1;
    attestation.vchSig.assign(mldsa65::SIG_SIZE, 7);
    const auto att_bytes{Ser(attestation)};
    BOOST_CHECK_EQUAL(att_bytes.size(), 4U + 32 + 32 + 1 + 3 + mldsa65::SIG_SIZE);
    BOOST_CHECK(Deserializes<CAttestation>(att_bytes));
    BOOST_CHECK(!Deserializes<CAttestation>(Span{att_bytes}.first(att_bytes.size() - 1)));
    DataStream long_att{};
    long_att << int32_t{9} << uint256{} << uint256{} << uint8_t{1};
    WriteCompactSize(long_att, MAX_SIGNATURE_SIZE + 1);
    long_att << std::vector<uint8_t>(MAX_SIGNATURE_SIZE + 1, 0);
    BOOST_CHECK(!Deserializes<CAttestation>(MakeUCharSpan(long_att)));
}

BOOST_AUTO_TEST_CASE(certificate_verification)
{
    const fs::path root{m_args.GetDataDirBase() / "pqattest_certificate"};
    const Consensus::PQQuorumParams params{Consensus::LLMQType::LLMQ_PQ_TEST,
                                           "test",
                                           /*size=*/5,
                                           /*threshold=*/4,
                                           /*cycleLength=*/8,
                                           4,
                                           false};
    const uint256 block{TestHash(30)};
    constexpr int CYCLE{704};
    constexpr int HEIGHT{706};

    for (const Scheme scheme : {Scheme::MLDSA65, Scheme::XMSS}) {
        std::vector<TestKey> keys;
        for (int i = 0; i < params.size; ++i)
            keys.push_back(MakeKey(root, scheme, i, /*start_height=*/700));
        const Quorum quorum{MakeQuorum(params, scheme, CYCLE, keys)};
        const auto verify = [&](const CChainLockCert& cert) {
            return CertErrorString(VerifyCertificate(cert, quorum, CHAIN_ID));
        };

        const CChainLockCert good{MakeCert(quorum, keys, {0, 1, 3, 4}, HEIGHT, block)};
        BOOST_CHECK_EQUAL(verify(good), "ok");
        BOOST_CHECK_EQUAL(verify(MakeCert(quorum, keys, {0, 1, 2, 3, 4}, HEIGHT, block)), "ok");
        BOOST_CHECK_EQUAL(verify(MakeCert(quorum, keys, {0, 1, 3}, HEIGHT, block)), "below-threshold");
        BOOST_CHECK_EQUAL(verify(MakeCert(quorum, keys, {}, HEIGHT, block)), "below-threshold");

        // Round trip through the wire format
        {
            const auto bytes{Ser(good)};
            DataStream stream{bytes};
            CChainLockCert read;
            stream >> read;
            BOOST_CHECK_EQUAL(verify(read), "ok");
        }

        CChainLockCert cert{good};
        cert.scheme = scheme == Scheme::XMSS ? 1 : 2;
        BOOST_CHECK_EQUAL(verify(cert), "wrong-scheme");
        cert = good;
        cert.nHeight = CYCLE - 1;
        BOOST_CHECK_EQUAL(verify(cert), "wrong-cycle");
        cert.nHeight = CYCLE + params.cycleLength;
        BOOST_CHECK_EQUAL(verify(cert), "wrong-cycle");
        // Another height of the same cycle, or another block: the signatures are for neither.
        cert = good;
        cert.nHeight = HEIGHT + 1;
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        cert = good;
        cert.blockHash = TestHash(31);
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        BOOST_CHECK_EQUAL(CertErrorString(VerifyCertificate(good, quorum, TestHash(32))), "bad-signature");

        cert = good;
        cert.signers.push_back(false);
        BOOST_CHECK_EQUAL(verify(cert), "malformed");
        cert = good;
        cert.signers.pop_back();
        BOOST_CHECK_EQUAL(verify(cert), "malformed");
        cert = good;
        cert.sigs.pop_back();
        BOOST_CHECK_EQUAL(verify(cert), "malformed");
        cert = good;
        cert.sigs.push_back(cert.sigs.back());
        BOOST_CHECK_EQUAL(verify(cert), "malformed");

        // The bits say who signed: the same signatures claimed for other members are invalid.
        cert = good;
        cert.signers = {true, true, true, true, false};
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        cert = good;
        std::swap(cert.sigs[0], cert.sigs[1]);
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        // A member counted twice is not expressible, and repeating a signature does not help.
        cert = good;
        cert.sigs[1] = cert.sigs[0];
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");

        // Every signature carried must be valid, also beyond the threshold.
        cert = MakeCert(quorum, keys, {0, 1, 2, 3, 4}, HEIGHT, block);
        cert.sigs[4].back() ^= 1;
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        cert = good;
        cert.sigs[2].pop_back();
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        cert = good;
        cert.sigs[2].clear();
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");

        // A quorum without members certifies nothing.
        Quorum empty{quorum};
        empty.members.clear();
        cert = good;
        cert.signers.clear();
        cert.sigs.clear();
        BOOST_CHECK_EQUAL(CertErrorString(VerifyCertificate(cert, empty, CHAIN_ID)), "malformed");

        // Single attestations
        CAttestation attestation;
        attestation.nHeight = HEIGHT;
        attestation.blockHash = block;
        attestation.proTxHash = quorum.members[3].dmn->proTxHash;
        attestation.scheme = quorum.scheme;
        attestation.vchSig = Attest(keys[3], HEIGHT, block);
        int member{-1};
        BOOST_CHECK(VerifyAttestationMessage(attestation, quorum, CHAIN_ID, member) == CertError::OK);
        BOOST_CHECK_EQUAL(member, 3);
        CAttestation wrong{attestation};
        wrong.proTxHash = quorum.members[2].dmn->proTxHash;
        BOOST_CHECK(VerifyAttestationMessage(wrong, quorum, CHAIN_ID, member) == CertError::BAD_SIGNATURE);
        BOOST_CHECK_EQUAL(member, -1);
        wrong.proTxHash = TestHash(33);
        BOOST_CHECK(VerifyAttestationMessage(wrong, quorum, CHAIN_ID, member) == CertError::MALFORMED);
        wrong = attestation;
        wrong.scheme ^= 3;
        BOOST_CHECK(VerifyAttestationMessage(wrong, quorum, CHAIN_ID, member) == CertError::WRONG_SCHEME);
        wrong = attestation;
        wrong.nHeight = CYCLE + params.cycleLength;
        BOOST_CHECK(VerifyAttestationMessage(wrong, quorum, CHAIN_ID, member) == CertError::WRONG_CYCLE);
        wrong = attestation;
        wrong.vchSig.push_back(0);
        BOOST_CHECK(VerifyAttestationMessage(wrong, quorum, CHAIN_ID, member) == CertError::BAD_SIGNATURE);
    }
}

BOOST_AUTO_TEST_CASE(quorum_member_selection)
{
    std::vector<uint8_t> xmss_pub(XMSS_SCHEME_PUBKEY_SIZE, 0x22);
    xmss_pub[0] = xmss_pub[1] = xmss_pub[2] = 0;
    xmss_pub[3] = 1; // height 10: 1024 block heights
    const auto mldsa_key = [](uint8_t n) { return CAttestationKey{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, n)}; };

    constexpr int CYCLE{2400};
    CDeterministicMNList list;
    std::set<uint256> eligible_xmss, eligible_mldsa, eligible_evo_xmss;
    const auto add = [&](int i, MnType type, bool confirmed, bool banned, std::optional<int32_t> xmss_start, bool mldsa) {
        const uint256 protx{TestHash(2000 + i)};
        auto state{std::make_shared<CDeterministicMNState>()};
        state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
        state->keyIDOwner.begin()[0] = static_cast<uint8_t>(i + 1);
        if (confirmed) state->UpdateConfirmedHash(protx, TestHash(3000 + i));
        if (banned) state->BanIfNotBanned(100);
        if (xmss_start) {
            auto pub{xmss_pub};
            pub[10] = static_cast<uint8_t>(i);
            state->attKeys.Set(CAttestationKey{2, *xmss_start, pub}, 50);
        }
        if (mldsa) state->attKeys.Set(mldsa_key(static_cast<uint8_t>(i)), 50);
        auto mn{std::make_shared<CDeterministicMN>(i, type)};
        mn->proTxHash = protx;
        mn->collateralOutpoint = COutPoint{protx, 0};
        mn->pdmnState = state;
        list.AddMN(mn);
        return protx;
    };
    int index{0};
    for (int i = 0; i < 6; ++i)
        eligible_xmss.insert(add(index++, MnType::Regular, true, false, CYCLE - 500, false));
    for (int i = 0; i < 4; ++i) {
        const uint256 protx{add(index++, MnType::Evo, true, false, CYCLE, true)};
        eligible_xmss.insert(protx);
        eligible_evo_xmss.insert(protx);
        eligible_mldsa.insert(protx);
    }
    for (int i = 0; i < 3; ++i)
        eligible_mldsa.insert(add(index++, MnType::Regular, true, false, std::nullopt, true));
    add(index++, MnType::Regular, true, false, std::nullopt, false);      // no key
    add(index++, MnType::Regular, false, false, CYCLE, true);             // registration not confirmed
    add(index++, MnType::Regular, true, true, CYCLE, true);               // banned
    add(index++, MnType::Regular, true, false, CYCLE + 1, false);         // key starts after the cycle does
    add(index++, MnType::Regular, true, false, CYCLE - 1024 + 23, false); // key ends one block before the cycle does
    eligible_xmss.insert(add(index++, MnType::Regular, true, false, CYCLE - 1024 + 24, false)); // ends with the cycle

    const uint256 modifier{QuorumModifier(Consensus::LLMQType::LLMQ_PQ_TEST, TestHash(40))};
    const auto select = [&](int size, bool evo_only, uint8_t scheme, const uint256& mod) {
        const Consensus::PQQuorumParams params{Consensus::LLMQType::LLMQ_PQ_TEST, "test", size, size, 24, 4, evo_only};
        std::vector<uint256> members;
        for (const auto& member : SelectMembers(params, scheme, list, mod, CYCLE)) {
            BOOST_CHECK_EQUAL(member.key->SchemeByte(), scheme);
            BOOST_CHECK(member.dmn->pdmnState->attKeys.Get(scheme) == member.key.get());
            members.push_back(member.dmn->proTxHash);
        }
        return members;
    };
    const auto all_xmss{select(11, false, 2, modifier)};
    BOOST_CHECK_EQUAL(all_xmss.size(), 11U);
    BOOST_CHECK(std::set<uint256>(all_xmss.begin(), all_xmss.end()) == eligible_xmss);
    // One masternode short: no quorum, not a smaller one.
    BOOST_CHECK(select(12, false, 2, modifier).empty());

    const auto all_mldsa{select(7, false, 1, modifier)};
    BOOST_CHECK(std::set<uint256>(all_mldsa.begin(), all_mldsa.end()) == eligible_mldsa);
    BOOST_CHECK(select(8, false, 1, modifier).empty());
    const auto evo{select(4, true, 2, modifier)};
    BOOST_CHECK(std::set<uint256>(evo.begin(), evo.end()) == eligible_evo_xmss);
    BOOST_CHECK(select(5, true, 2, modifier).empty());
    BOOST_CHECK(select(1, false, 3, modifier).empty());

    // A smaller quorum is the head of the same ranking, and the ranking follows the modifier.
    const auto five{select(5, false, 2, modifier)};
    BOOST_REQUIRE_EQUAL(five.size(), 5U);
    BOOST_CHECK(std::equal(five.begin(), five.end(), all_xmss.begin()));
    BOOST_CHECK(select(5, false, 2, modifier) == five);
    const uint256 other_modifier{QuorumModifier(Consensus::LLMQType::LLMQ_PQ_TEST, TestHash(41))};
    BOOST_CHECK(select(11, false, 2, other_modifier) != all_xmss);
    BOOST_CHECK(QuorumModifier(Consensus::LLMQType::LLMQ_PQ_TEST_EVO, TestHash(40)) != modifier);
    BOOST_CHECK(QuorumModifier(Consensus::LLMQType::LLMQ_PQ_TEST, TestHash(40)) == modifier);

    const Consensus::PQQuorumParams cycle_params{Consensus::LLMQType::LLMQ_PQ_TEST, "test", 4, 3, 24, 4, false};
    BOOST_CHECK_EQUAL(CycleHeight(cycle_params, 2399), 2376);
    BOOST_CHECK_EQUAL(CycleHeight(cycle_params, 2400), 2400);
    BOOST_CHECK_EQUAL(CycleHeight(cycle_params, 2423), 2400);
    BOOST_CHECK_EQUAL(CycleHeight(cycle_params, 2424), 2424);
}

// A block that counts as validated and whose masternode list this node does not hold (a stale
// branch after -reindex-chainstate): the list manager would answer with an empty list, and a
// certificate would be judged by a quorum without members.
BOOST_FIXTURE_TEST_CASE(no_quorum_from_a_block_without_a_list, TestChainV19Setup)
{
    constexpr int WORK_HEIGHT{104};
    const Consensus::PQQuorumParams params{Consensus::LLMQType::LLMQ_PQ_TEST, "test", 4, 3, 8, 4, false};
    auto& dmnman{*Assert(m_node.chainman)->ActiveEvo().dmnman};
    const QuorumManager quorums{dmnman};
    const CBlockIndex* const work_block{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain()[WORK_HEIGHT])};
    BOOST_REQUIRE(work_block != nullptr);

    BOOST_CHECK(dmnman.HasListDataForBlock(work_block));
    const auto quorum{quorums.GetQuorum(params, 1, work_block, WORK_HEIGHT + WORK_DEPTH)};
    BOOST_REQUIRE(quorum != nullptr);
    BOOST_CHECK(quorum->workBlock == work_block && !quorum->IsValid());

    const uint256 unknown_hash{TestHash(104)};
    CBlockIndex unknown;
    unknown.phashBlock = &unknown_hash;
    unknown.nHeight = WORK_HEIGHT;
    unknown.pprev = const_cast<CBlockIndex*>(work_block->pprev);
    BOOST_CHECK(!dmnman.HasListDataForBlock(&unknown));
    BOOST_CHECK(quorums.GetQuorum(params, 1, &unknown, WORK_HEIGHT + WORK_DEPTH) == nullptr);
}

BOOST_AUTO_TEST_CASE(frozen_attesters_keep_their_seats)
{
    constexpr int CYCLE{2400};
    const auto key_of = [](uint8_t n, int32_t start = 0) {
        return start == 0 ? CAttestationKey{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, n)} : [&] {
            std::vector<uint8_t> pub(XMSS_SCHEME_PUBKEY_SIZE, n);
            pub[0] = pub[1] = pub[2] = 0;
            pub[3] = 1;
            return CAttestationKey{2, start, pub};
        }();
    };
    CDeterministicMNList list{TestHash(1), 2000, 0};
    std::vector<uint256> protx;
    for (int i = 0; i < 6; ++i) {
        protx.push_back(TestHash(2000 + i));
        auto state{std::make_shared<CDeterministicMNState>()};
        state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
        state->keyIDOwner.begin()[0] = static_cast<uint8_t>(i + 1);
        state->UpdateConfirmedHash(protx.back(), TestHash(3000 + i));
        auto mn{std::make_shared<CDeterministicMN>(i, MnType::Regular)};
        mn->proTxHash = protx.back();
        mn->collateralOutpoint = COutPoint{protx.back(), 0};
        mn->pdmnState = state;
        list.AddMN(mn);
    }
    const auto plain_bytes{Ser(list)};
    BOOST_CHECK(!list.HasAttestationData());
    const auto holder_of = [](const CDeterministicMNList& l, const CAttestationKey& key) {
        const auto holder{FindAttestationKeyHolder(l, key.GetId())};
        return holder ? holder->proTxHash : uint256{};
    };

    const auto update = [](CDeterministicMNList& l, const uint256& hash, const auto& change) {
        auto state{std::make_shared<CDeterministicMNState>(*l.GetListedMN(hash)->pdmnState)};
        change(*state);
        if (l.GetMN(hash)) {
            l.UpdateMN(hash, state);
        } else {
            l.UpdateDepartedAttester(hash, state);
        }
    };
    const auto members = [&](const CDeterministicMNList& l, int size) {
        const Consensus::PQQuorumParams params{Consensus::LLMQType::LLMQ_PQ_TEST, "test", size, size, 24, 4, false};
        std::set<uint256> out;
        for (const auto& member : SelectMembers(params, 1, l, TestHash(40), CYCLE))
            out.insert(member.dmn->proTxHash);
        return out;
    };
    // The step from one block's list to the next, as the list manager stores and replays it
    const auto next_block = [&](const CDeterministicMNList& from, const auto& change) {
        CDeterministicMNList to{from};
        to.SetHeight(from.GetHeight() + 1);
        to.SetBlockHash(TestHash(from.GetHeight() + 1));
        change(to);
        const auto built{from.BuildStoredDiff(to)};
        DataStream diff_stream{Ser(built)};
        CDeterministicMNListDiff diff;
        diff_stream >> diff;
        BOOST_CHECK(diff_stream.empty() && Ser(diff) == Ser(built));
        BOOST_CHECK_EQUAL(Ser(from.BuildDiff(to)) == Ser(built), !built.HasAttesterChanges());
        CBlockIndex index;
        const uint256 hash{to.GetBlockHash()};
        index.phashBlock = &hash;
        index.nHeight = to.GetHeight();
        CDeterministicMNList replayed{from};
        replayed.ApplyDiff(&index, diff);
        BOOST_CHECK(replayed.IsEqual(to));
        BOOST_CHECK(Ser(replayed) == Ser(to));
        DataStream stream{Ser(to)};
        CDeterministicMNList read;
        stream >> read;
        BOOST_CHECK(stream.empty() && read.IsEqual(to) && Ser(read) == Ser(to));
        return to;
    };

    // Five of the six register a key. A key sits in one slot, and the slot knows since when.
    list = next_block(list, [&](CDeterministicMNList& l) {
        for (int i = 0; i < 5; ++i)
            update(l, protx[i], [&](auto& state) { state.attKeys.Set(key_of(i + 1), l.GetHeight()); });
    });
    BOOST_CHECK(list.HasAttestationData());
    BOOST_CHECK(holder_of(list, key_of(1)) == protx[0]);
    BOOST_CHECK(holder_of(list, key_of(9)).IsNull());
    BOOST_CHECK_EQUAL(list.GetMN(protx[0])->pdmnState->attKeys.SinceHeight(1), 2001);
    BOOST_CHECK(Ser(list).size() > plain_bytes.size());
    BOOST_CHECK(members(list, 5).size() == 5 && members(list, 6).empty());

    // A slot whose key is replaced fifty times is stored at the size it had: the list holds the
    // keys there are and nothing about the keys there were.
    {
        const size_t stored{Ser(list).size()};
        CDeterministicMNList replaced{list};
        for (uint8_t n = 100; n < 150; ++n) {
            replaced = next_block(replaced, [&](CDeterministicMNList& l) {
                update(l, protx[0], [&](auto& state) { state.attKeys.Set(key_of(n), l.GetHeight()); });
            });
            BOOST_CHECK_EQUAL(Ser(replaced).size(), stored);
        }
        BOOST_CHECK(holder_of(replaced, key_of(1)).IsNull() && holder_of(replaced, key_of(148)).IsNull());
        BOOST_CHECK(holder_of(replaced, key_of(149)) == protx[0]);
    }

    // Before the freeze the keys go with the operator, a ban costs the seat, and a masternode
    // that leaves the list is gone. A key that lost its slot is free: nothing but the list of
    // the slots there are says which keys are taken, and no record of the past is kept.
    {
        const auto open{next_block(list, [&](CDeterministicMNList& l) {
            update(l, protx[0], [](auto& state) { state.BanIfNotBanned(2001); });
            update(l, protx[1], [](auto& state) { state.ResetOperatorAttestationKeys(); });
            l.RemoveMN(protx[2]);
        })};
        BOOST_CHECK(members(open, 2) == (std::set<uint256>{protx[3], protx[4]}));
        BOOST_CHECK(members(open, 3).empty());
        BOOST_CHECK_EQUAL(open.GetDepartedAttestersCount(), 0U);
        BOOST_CHECK(holder_of(open, key_of(2)).IsNull() && holder_of(open, key_of(3)).IsNull());
        BOOST_CHECK(holder_of(open, key_of(4)) == protx[3]);
        const auto again{next_block(open, [&](CDeterministicMNList& l) {
            update(l, protx[1], [&](auto& state) { state.attKeys.Set(key_of(2), l.GetHeight()); });
        })};
        BOOST_CHECK(holder_of(again, key_of(2)) == protx[1]);
        BOOST_CHECK_EQUAL(again.GetMN(protx[1])->pdmnState->attKeys.SinceHeight(1), 2003);
        BOOST_CHECK(members(again, 3) == (std::set<uint256>{protx[1], protx[3], protx[4]}));
    }

    // A key that was registered and lost within one block leaves nothing behind, whether the
    // operator changed or the masternode left: a stored diff needs no word about it.
    {
        const auto lost{next_block(list, [&](CDeterministicMNList& l) {
            update(l, protx[3], [&](auto& state) { state.attKeys.Set(key_of(23), l.GetHeight()); });
            update(l, protx[3], [](auto& state) { state.ResetOperatorAttestationKeys(); });
            update(l, protx[4], [&](auto& state) { state.attKeys.Set(key_of(24), l.GetHeight()); });
            l.RemoveMN(protx[4]);
        })};
        BOOST_CHECK(holder_of(lost, key_of(23)).IsNull() && holder_of(lost, key_of(24)).IsNull());
        BOOST_CHECK(lost.GetMN(protx[3])->pdmnState->attKeys.empty());
        BOOST_CHECK(!list.BuildStoredDiff(lost).HasAttesterChanges());
    }

    // A holder that leaves in the block of the freeze is frozen first
    {
        const auto left{next_block(list, [&](CDeterministicMNList& l) {
            for (int i = 0; i < 5; ++i)
                update(l, protx[i], [](auto& state) { state.attKeysFrozen = true; });
            l.RemoveMN(protx[2]);
        })};
        BOOST_CHECK(left.GetDepartedAttester(protx[2]) != nullptr);
        BOOST_CHECK(members(left, 5).size() == 5);
    }

    // The freeze: one state change per key holder.
    list = next_block(list, [&](CDeterministicMNList& l) {
        for (int i = 0; i < 5; ++i)
            update(l, protx[i], [](auto& state) { state.attKeysFrozen = true; });
    });
    const auto sml_before{list.to_sml()->CalcMerkleRoot()};

    // From then on none of that takes a seat: not a ban (an operator key revokes, quorum
    // commitments punish), not a new operator key (the owner key decides), not the collateral.
    list = next_block(list, [&](CDeterministicMNList& l) {
        update(l, protx[0], [](auto& state) { state.BanIfNotBanned(2003); });
        update(l, protx[1], [](auto& state) {
            state.ResetOperatorFields();
            state.ResetOperatorAttestationKeys();
            state.BanIfNotBanned(2003);
        });
        l.RemoveMN(protx[2]);
        // A rotation in the block the masternode leaves in is not lost on the way out
        update(l, protx[3], [&](auto& state) { state.attKeys.Set(key_of(13), l.GetHeight()); });
        l.RemoveMN(protx[3]);
    });
    BOOST_CHECK(members(list, 5) == (std::set<uint256>(protx.begin(), protx.begin() + 5)));
    BOOST_CHECK_EQUAL(list.GetAllMNsCount(), 4U);
    BOOST_CHECK_EQUAL(list.GetDepartedAttestersCount(), 2U);
    BOOST_CHECK(list.GetMN(protx[2]) == nullptr && list.GetDepartedAttester(protx[2]) != nullptr);
    BOOST_CHECK(list.GetDepartedAttester(protx[3])->pdmnState->attKeys.Get(1)->GetId() == key_of(13).GetId());
    // A key in the slot of a departed attester is taken like any other
    BOOST_CHECK(holder_of(list, key_of(13)) == protx[3]);
    BOOST_CHECK(holder_of(list, key_of(4)).IsNull());
    // A departed attester stays in the simplified list, as an entry that is not valid
    BOOST_CHECK_EQUAL(list.to_sml()->mnList.size(), 6U);
    BOOST_CHECK(list.to_sml()->CalcMerkleRoot() != sml_before);
    for (const auto& entry : list.to_sml()->mnList) {
        if (entry->proRegTxHash == protx[2]) BOOST_CHECK(!entry->isValid && entry->attKeys.size() == 1);
    }
    {
        const auto before{list};
        CDeterministicMNList after{list};
        after.SetBlockHash(TestHash(77));
        const auto diff{BuildSimplifiedDiff(before, after, false)};
        BOOST_CHECK(diff.mnList.empty() && diff.deletedMNs.empty());
    }

    // A holder that gives up its key and leaves in one block is not kept
    {
        const auto gone{next_block(list, [&](CDeterministicMNList& l) {
            update(l, protx[4], [](auto& state) { state.attKeys.Remove(1); });
            l.RemoveMN(protx[4]);
        })};
        BOOST_CHECK(gone.GetListedMN(protx[4]) == nullptr);
        BOOST_CHECK_EQUAL(gone.GetDepartedAttestersCount(), 2U);
        BOOST_CHECK(members(gone, 4).size() == 4 && members(gone, 5).empty());
    }

    // Only the attestation key changes a frozen slot: it replaces itself, also for a holder that
    // is no longer a masternode, and it can give the slot up.
    list = next_block(list, [&](CDeterministicMNList& l) {
        update(l, protx[2], [&](auto& state) { state.attKeys.Set(key_of(12), l.GetHeight()); });
        update(l, protx[4], [&](auto& state) { state.attKeys.Set(key_of(14), l.GetHeight()); });
    });
    BOOST_CHECK(list.GetDepartedAttester(protx[2])->pdmnState->attKeys.Get(1)->GetId() == key_of(12).GetId());
    BOOST_CHECK(members(list, 5).size() == 5);
    list = next_block(list, [&](CDeterministicMNList& l) {
        update(l, protx[3], [](auto& state) { state.attKeys.Remove(1); });
        update(l, protx[0], [](auto& state) { state.attKeys.Remove(1); });
    });
    BOOST_CHECK(list.GetDepartedAttester(protx[3]) == nullptr);
    BOOST_CHECK_EQUAL(list.GetDepartedAttestersCount(), 1U);
    BOOST_CHECK(list.GetMN(protx[0])->pdmnState->attKeysFrozen && list.GetMN(protx[0])->pdmnState->attKeys.empty());
    BOOST_CHECK(members(list, 3) == (std::set<uint256>{protx[1], protx[2], protx[4]}));
    BOOST_CHECK(members(list, 4).empty());
    // The keys that left their slots are held by nobody; the three that are left are
    for (const uint8_t gone : {1, 3, 4, 5, 13})
        BOOST_CHECK(holder_of(list, key_of(gone)).IsNull());
    BOOST_CHECK(holder_of(list, key_of(2)) == protx[1] && holder_of(list, key_of(12)) == protx[2] &&
                holder_of(list, key_of(14)) == protx[4]);
    // Without a departed attester the list is stored without the mark again
    {
        const auto no_departed{next_block(list, [&](CDeterministicMNList& l) {
            update(l, protx[2], [](auto& state) { state.attKeys.Remove(1); });
        })};
        BOOST_CHECK_EQUAL(no_departed.GetDepartedAttestersCount(), 0U);
        BOOST_CHECK_EQUAL(ReadLE32(Ser(no_departed).data() + 32), static_cast<uint32_t>(no_departed.GetHeight()));
        BOOST_CHECK(no_departed.HasAttestationData());
    }
    BOOST_CHECK_EQUAL(ReadLE32(Ser(list).data() + 32), static_cast<uint32_t>(list.GetHeight()) | 0x40000000U);

    // A list on which no key was ever registered is stored byte for byte as before.
    {
        DataStream stream{plain_bytes};
        CDeterministicMNList read;
        stream >> read;
        BOOST_CHECK(stream.empty() && Ser(read) == plain_bytes && !read.HasAttestationData());
        BOOST_CHECK_EQUAL(ReadLE32(plain_bytes.data() + 32), 2000U);
    }
}

BOOST_AUTO_TEST_CASE(masternode_state_carries_keys)
{
    CDeterministicMNState plain;
    plain.netInfo = NetInfoInterface::MakeNetInfo(plain.nVersion);
    plain.nRegisteredHeight = 5;
    const auto plain_bytes{Ser(plain)};

    CDeterministicMNState with_keys{plain};
    std::vector<uint8_t> xmss_pub(XMSS_SCHEME_PUBKEY_SIZE, 0x22);
    xmss_pub[0] = xmss_pub[1] = xmss_pub[2] = 0;
    xmss_pub[3] = 2;
    const CAttestationKey xmss_key{2, 900, xmss_pub};
    with_keys.attKeys.Set(xmss_key, 880);
    const auto key_bytes{Ser(with_keys)};
    // Without keys nothing about the stored state changes; with keys only the keys and the
    // freeze marker are added.
    BOOST_CHECK_EQUAL(key_bytes.size(), plain_bytes.size() + ::GetSerializeSize(with_keys.attKeys) + 1);
    {
        DataStream stream{plain_bytes};
        CDeterministicMNState read;
        stream >> read;
        BOOST_CHECK(stream.empty());
        BOOST_CHECK(read.attKeys.empty());
        BOOST_CHECK_EQUAL(read.nVersion, plain.nVersion);
        BOOST_CHECK(Ser(read) == plain_bytes);
    }
    {
        DataStream stream{key_bytes};
        CDeterministicMNState read;
        stream >> read;
        BOOST_CHECK(stream.empty());
        BOOST_CHECK(read.attKeys == with_keys.attKeys);
        BOOST_CHECK(!read.attKeysFrozen);
        BOOST_CHECK_EQUAL(read.nVersion, plain.nVersion);
        BOOST_CHECK(Ser(read) == key_bytes);
    }
    {
        // The marker of the freeze is state of its own: it survives the keys.
        CDeterministicMNState frozen{with_keys};
        frozen.attKeysFrozen = true;
        BOOST_CHECK_EQUAL(CDeterministicMNStateDiff(with_keys, frozen).fields,
                          static_cast<uint32_t>(CDeterministicMNStateDiff::Field_attKeysFrozen));
        frozen.ResetOperatorAttestationKeys();
        BOOST_CHECK(frozen.attKeys == with_keys.attKeys);
        frozen.attKeys.Remove(2);
        DataStream stream{Ser(frozen)};
        CDeterministicMNState read;
        stream >> read;
        BOOST_CHECK(stream.empty() && read.attKeys.empty() && read.attKeysFrozen);

        CDeterministicMNState open{with_keys};
        open.ResetOperatorAttestationKeys();
        BOOST_CHECK(open.attKeys.empty());
    }

    // The state diff has a field for the keys and applies it both ways.
    const CDeterministicMNStateDiff added{plain, with_keys};
    BOOST_CHECK_EQUAL(added.fields, static_cast<uint32_t>(CDeterministicMNStateDiff::Field_attKeys));
    CDeterministicMNState applied{plain};
    {
        DataStream stream{};
        stream << added;
        CDeterministicMNStateDiff read;
        stream >> read;
        read.ApplyToState(applied);
    }
    BOOST_CHECK(applied.attKeys == with_keys.attKeys);
    const CDeterministicMNStateDiff removed{with_keys, plain};
    BOOST_CHECK_EQUAL(removed.fields, static_cast<uint32_t>(CDeterministicMNStateDiff::Field_attKeys));
    removed.ApplyToState(applied);
    BOOST_CHECK(applied.attKeys.empty());
    BOOST_CHECK_EQUAL(CDeterministicMNStateDiff(plain, plain).fields, 0U);

    // The simplified list entry names each key by scheme, start height, id and the height since
    // which it holds its slot, in its hash and on the wire: 41 bytes a key whatever the scheme.
    CSimplifiedMNListEntry entry;
    entry.nVersion = ProTxVersion::BasicBLS;
    entry.netInfo = NetInfoInterface::MakeNetInfo(entry.nVersion);
    entry.proRegTxHash = TestHash(50);
    entry.isValid = true;
    const uint256 without{entry.CalcHash()};
    const auto network{ProtocolSerParams::Network(PROTOCOL_VERSION)};
    const auto entry_plain_bytes{Ser(network(entry))};
    pqattest::CAttestationKeySet entry_keys;
    entry_keys.Set(xmss_key, 880);
    entry_keys.Set(CAttestationKey{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)}, 870);
    entry.attKeys = entry_keys.Refs();
    BOOST_CHECK_EQUAL(entry.attKeys.size(), 2U);
    BOOST_CHECK(entry.attKeys[1].keyId == xmss_key.GetId() && entry.attKeys[1].startHeight == 900);
    BOOST_CHECK(entry.attKeys[0].sinceHeight == 870 && entry.attKeys[1].sinceHeight == 880);
    const uint256 with{entry.CalcHash()};
    BOOST_CHECK(with != without);
    {
        const auto bytes{Ser(network(entry))};
        BOOST_CHECK_EQUAL(bytes.size(), entry_plain_bytes.size() + 1 + 2 * 41);
        DataStream stream{bytes};
        CSimplifiedMNListEntry read;
        stream >> network(read);
        BOOST_CHECK(stream.empty());
        BOOST_CHECK(read == entry);
        BOOST_CHECK_EQUAL(read.nVersion, entry.nVersion);
        BOOST_CHECK(read.CalcHash() == with);
    }
    {
        // A peer of a protocol version before the keyed form is sent the entry as that version
        // has it: the version field without the bit it would take for a version number, and no
        // key. It reads what it is sent, and its list does not add up to the root.
        const auto older{ProtocolSerParams::Network(SMNLE_ATTESTATION_KEYS_PROTO_VERSION - 1)};
        BOOST_CHECK(Ser(older(entry)) == entry_plain_bytes);
        DataStream stream{Ser(older(entry))};
        CSimplifiedMNListEntry read;
        stream >> older(read);
        BOOST_CHECK(stream.empty() && read.attKeys.empty());
        BOOST_CHECK_EQUAL(read.nVersion, entry.nVersion);
        BOOST_CHECK(read.CalcHash() == without);
        // A node speaks the version it sends keyed entries to, whatever number a release gives it
        BOOST_CHECK_LE(SMNLE_ATTESTATION_KEYS_PROTO_VERSION, PROTOCOL_VERSION);
        BOOST_CHECK_GT(SMNLE_ATTESTATION_KEYS_PROTO_VERSION, MIN_MASTERNODE_PROTO_VERSION);
    }
    // Since when a key holds its slot is consensus state: authorisations name it and the freeze
    // goes by it, so the entry's hash, and with it the list root, covers it
    entry_keys.Set(xmss_key, 881);
    entry.attKeys = entry_keys.Refs();
    BOOST_CHECK(entry.CalcHash() != with);
    entry_keys.Set(xmss_key, 880);
    entry.attKeys = entry_keys.Refs();
    BOOST_CHECK(entry.CalcHash() == with);
    entry_keys.Set(CAttestationKey{2, 901, xmss_pub}, 880);
    entry.attKeys = entry_keys.Refs();
    BOOST_CHECK(entry.CalcHash() != with);
    xmss_pub[20] ^= 1;
    entry_keys.Set(CAttestationKey{2, 900, xmss_pub}, 880);
    entry.attKeys = entry_keys.Refs();
    BOOST_CHECK(entry.CalcHash() != with);
    entry.attKeys.clear();
    BOOST_CHECK(entry.CalcHash() == without);
    BOOST_CHECK(Ser(network(entry)) == entry_plain_bytes);
}

BOOST_AUTO_TEST_CASE(update_attestation_payload)
{
    CProUpAttTx payload;
    payload.proTxHash = TestHash(60);
    payload.key = CAttestationKey{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)};
    payload.inputsHash = TestHash(61);
    payload.vchPopSig.assign(mldsa65::SIG_SIZE, 0x33);
    payload.authType = CProUpAttTx::AUTH_OPERATOR;
    payload.vchAuthSig.assign(96, 0x44);

    const auto valid = [](const CProUpAttTx& tx) {
        TxValidationState state;
        return tx.IsTriviallyValid(state) ? std::string{"ok"} : state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(valid(payload), "ok");

    const auto bytes{Ser(payload)};
    {
        DataStream stream{bytes};
        CProUpAttTx read;
        stream >> read;
        BOOST_CHECK(stream.empty());
        BOOST_CHECK(Ser(read) == bytes);
        BOOST_CHECK(read.key == payload.key);
    }
    for (size_t cut = 2; cut < bytes.size(); cut += 211) {
        BOOST_CHECK(!Deserializes<CProUpAttTx>(Span{bytes}.first(cut)));
    }

    // The authorisation signs everything but itself.
    const uint256 sig_hash{::SerializeSigHash(payload)};
    CProUpAttTx changed{payload};
    changed.vchAuthSig.assign(96, 0x55);
    BOOST_CHECK(::SerializeSigHash(changed) == sig_hash);
    changed = payload;
    changed.vchPopSig[0] ^= 1;
    BOOST_CHECK(::SerializeSigHash(changed) != sig_hash);
    changed = payload;
    changed.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
    BOOST_CHECK(::SerializeSigHash(changed) != sig_hash);
    changed = payload;
    changed.key = CAttestationKey{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x12)};
    BOOST_CHECK(::SerializeSigHash(changed) != sig_hash);

    changed = payload;
    changed.nVersion = 0;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-version");
    changed.nVersion = 2;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-version");
    changed = payload;
    changed.key = CAttestationKey{1, 0, std::vector<uint8_t>(100, 0x11)};
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-key");
    changed.key = CAttestationKey{1, 7, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)};
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-key");
    changed.key = CAttestationKey{9, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)};
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-key");
    changed = payload;
    changed.vchPopSig.pop_back();
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-pop-size");
    changed = payload;
    changed.authType = 3;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-type");
    changed = payload;
    changed.nAuthExpiry = 1;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-expiry");
    BOOST_CHECK(::SerializeSigHash(changed) != sig_hash);
    changed = payload;
    changed.vchAuthSig.push_back(0);
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-size");
    changed = payload;
    changed.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
    changed.vchAuthSig.clear();
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-size");
    // A key is replaced by a key of its scheme: the authorisation has that scheme's size
    changed.vchAuthSig.assign(slhdsa::SIG_SIZE, 0);
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-size");
    changed.vchAuthSig.assign(mldsa65::SIG_SIZE, 0);
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-expiry");
    changed.nAuthExpiry = 700;
    BOOST_CHECK_EQUAL(valid(changed), "ok");
    // An authorisation by a key names its tenure: the key that signs and since when it holds
    // the slot. Which key that is, is the list's to say; the height is one.
    changed.authKeyId = TestHash(63);
    changed.nAuthSince = 650;
    BOOST_CHECK_EQUAL(valid(changed), "ok");
    // (and the length of the longer signature takes three bytes where it took one)
    BOOST_CHECK_EQUAL(Ser(changed).size(), Ser(payload).size() - 96 + mldsa65::SIG_SIZE + 2 + 32 + 4);
    {
        const auto tenure_bytes{Ser(changed)};
        DataStream stream{tenure_bytes};
        CProUpAttTx read;
        stream >> read;
        BOOST_CHECK(stream.empty() && read.authKeyId == changed.authKeyId && read.nAuthSince == 650);
        BOOST_CHECK(Ser(read) == tenure_bytes);
    }
    changed.nAuthSince = -1;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-tenure");
    changed.nAuthSince = 650;
    // A key that leaves its slot proves nothing, is good until a height like a rotation, and
    // names itself
    changed.authType = CProUpAttTx::AUTH_EXIT;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-pop-size");
    changed.vchPopSig.clear();
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-tenure");
    changed.authKeyId = changed.key.GetId();
    BOOST_CHECK_EQUAL(valid(changed), "ok");
    changed.nAuthExpiry = 0;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-expiry");
    // The operator's authorisation has no such fields: the payload is as long as it was
    BOOST_CHECK_EQUAL(Ser(payload).size(),
                      size_t{2 + 32 + 1 + 4 + 3 + mldsa65::PUBKEY_SIZE + 32 + 3 + mldsa65::SIG_SIZE + 1 + 4 + 1 + 96});

    Registration registration{payload.proTxHash, payload.key, payload.vchPopSig};
    const auto reg_bytes{Ser(registration)};
    BOOST_CHECK(Deserializes<Registration>(reg_bytes));
    BOOST_CHECK(!Deserializes<Registration>(Span{reg_bytes}.first(reg_bytes.size() - 1)));

    // An XMSS key's management signatures are SLH-DSA signatures: of the new key for its proof
    // of possession, of the old key for its replacement. The largest payload is such a rotation.
    CProUpAttTx rotation{payload};
    rotation.key = CAttestationKey{2, 800, XmssShapedKey(20)};
    BOOST_CHECK_EQUAL(valid(rotation), "bad-proupatt-pop-size");
    rotation.vchPopSig.assign(slhdsa::SIG_SIZE, 0x33);
    BOOST_CHECK_EQUAL(valid(rotation), "ok");
    rotation.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
    rotation.nAuthExpiry = 900;
    BOOST_CHECK_EQUAL(valid(rotation), "bad-proupatt-auth-size");
    rotation.vchAuthSig.assign(xmss::SigSize(20), 0x44);
    BOOST_CHECK_EQUAL(valid(rotation), "bad-proupatt-auth-size");
    rotation.vchAuthSig.assign(slhdsa::SIG_SIZE, 0x44);
    BOOST_CHECK_EQUAL(valid(rotation), "ok");
    const auto rotation_bytes{Ser(rotation)};
    // The sizes the specification gives: an XMSS registration by operator key, a replacement
    // by key and an exit, then the same for ML-DSA-65
    {
        CProUpAttTx by_operator{rotation};
        by_operator.authType = CProUpAttTx::AUTH_OPERATOR;
        by_operator.nAuthExpiry = 0;
        by_operator.vchAuthSig.assign(96, 0);
        CProUpAttTx leaves{rotation};
        leaves.authType = CProUpAttTx::AUTH_EXIT;
        leaves.vchPopSig.clear();
        BOOST_CHECK_EQUAL(Ser(by_operator).size(), 16517U);
        BOOST_CHECK_EQUAL(rotation_bytes.size(), 32683U);
        BOOST_CHECK_EQUAL(Ser(leaves).size(), 16457U);
        CProUpAttTx mldsa_leaves{payload};
        mldsa_leaves.authType = CProUpAttTx::AUTH_EXIT;
        mldsa_leaves.vchPopSig.clear();
        mldsa_leaves.vchAuthSig.assign(mldsa65::SIG_SIZE, 0);
        CProUpAttTx mldsa_replaces{payload};
        mldsa_replaces.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
        mldsa_replaces.vchAuthSig.assign(mldsa65::SIG_SIZE, 0);
        BOOST_CHECK_EQUAL(Ser(payload).size(), 5440U);
        BOOST_CHECK_EQUAL(Ser(mldsa_replaces).size(), 8691U);
        BOOST_CHECK_EQUAL(Ser(mldsa_leaves).size(), 5380U);
    }
    BOOST_CHECK(Deserializes<CProUpAttTx>(rotation_bytes));
    BOOST_CHECK_GT(rotation_bytes.size(), size_t{MAX_TX_EXTRA_PAYLOAD});
    BOOST_CHECK_LE(rotation_bytes.size(), size_t{MAX_TX_EXTRA_PAYLOAD_ATTESTATION});
    // The largest ML-DSA payload still fits the limit every other special transaction has
    CProUpAttTx mldsa_rotation{payload};
    mldsa_rotation.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
    mldsa_rotation.nAuthExpiry = 900;
    mldsa_rotation.vchAuthSig.assign(mldsa65::SIG_SIZE, 0x44);
    BOOST_CHECK_EQUAL(valid(mldsa_rotation), "ok");
    BOOST_CHECK_LE(Ser(mldsa_rotation).size(), size_t{MAX_TX_EXTRA_PAYLOAD});
    // The payload limit is the type's own
    CMutableTransaction mtx;
    mtx.nVersion = 3;
    mtx.vin.emplace_back(COutPoint{TestHash(62), 0});
    mtx.vout.emplace_back(1, CScript{} << OP_TRUE);
    mtx.vExtraPayload.assign(rotation_bytes.begin(), rotation_bytes.end());
    const auto check = [&](uint16_t type, size_t payload_size) {
        mtx.nType = type;
        mtx.vExtraPayload.resize(payload_size);
        TxValidationState state;
        return CheckTransaction(CTransaction{mtx}, state) ? std::string{"ok"} : state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(check(TRANSACTION_PROVIDER_UPDATE_ATTESTATION, rotation_bytes.size()), "ok");
    BOOST_CHECK_EQUAL(check(TRANSACTION_PROVIDER_UPDATE_ATTESTATION, MAX_TX_EXTRA_PAYLOAD_ATTESTATION), "ok");
    BOOST_CHECK_EQUAL(check(TRANSACTION_PROVIDER_UPDATE_ATTESTATION, MAX_TX_EXTRA_PAYLOAD_ATTESTATION + 1),
                      "bad-txns-payload-oversize");
    BOOST_CHECK_EQUAL(check(TRANSACTION_PROVIDER_UPDATE_SERVICE, MAX_TX_EXTRA_PAYLOAD), "ok");
    BOOST_CHECK_EQUAL(check(TRANSACTION_PROVIDER_UPDATE_SERVICE, MAX_TX_EXTRA_PAYLOAD + 1),
                      "bad-txns-payload-oversize");
    // Where the caller knows the deployment is not active the type has every other type's limit
    const auto check_inactive = [&](size_t payload_size) {
        mtx.nType = TRANSACTION_PROVIDER_UPDATE_ATTESTATION;
        mtx.vExtraPayload.resize(payload_size);
        TxValidationState state;
        return CheckTransaction(CTransaction{mtx}, state, {.attestation = false}) ? std::string{"ok"}
                                                                                         : state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(check_inactive(MAX_TX_EXTRA_PAYLOAD), "ok");
    BOOST_CHECK_EQUAL(check_inactive(MAX_TX_EXTRA_PAYLOAD + 1), "bad-txns-payload-oversize");
    BOOST_CHECK_EQUAL(check_inactive(MAX_TX_EXTRA_PAYLOAD_ATTESTATION), "bad-txns-payload-oversize");
}

BOOST_AUTO_TEST_CASE(what_a_refused_update_costs_its_sender)
{
    // Every way CheckProUpAttTx refuses a transaction, with what it costs the peer that sent
    // it: nothing where the answer depends on this node's tip, the score of invalid data where
    // it cannot. No signature decides before the cheap checks have.
    const Consensus::Params& params{Params().GetConsensus()};
    const uint256 chain_id{ChainId(params)};
    const fs::path root{m_args.GetDataDirBase() / "scores"};
    TestKey in_slot{MakeKey(root, Scheme::MLDSA65, 0)};
    TestKey successor{MakeKey(root, Scheme::MLDSA65, 1)};
    TestKey elsewhere{MakeKey(root, Scheme::MLDSA65, 2)};
    constexpr int HEIGHT{1000};
    constexpr int SINCE{900};

    CBLSSecretKey operator_key;
    operator_key.MakeNewKey();
    CDeterministicMNList list{TestHash(80), HEIGHT - 1, 0};
    const auto add = [&](uint32_t n, const CAttestationKey* key, int since) {
        auto state{std::make_shared<CDeterministicMNState>()};
        state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
        state->keyIDOwner.begin()[0] = static_cast<uint8_t>(n);
        state->pubKeyOperator.Set(n == 1 ? operator_key.GetPublicKey() : [] {
            CBLSSecretKey other;
            other.MakeNewKey();
            return other.GetPublicKey();
        }());
        if (key != nullptr) state->attKeys.Set(*key, since);
        auto mn{std::make_shared<CDeterministicMN>(n, MnType::Regular)};
        mn->proTxHash = TestHash(8000 + n);
        mn->collateralOutpoint = COutPoint{mn->proTxHash, 0};
        mn->pdmnState = state;
        list.AddMN(mn);
        return mn->proTxHash;
    };
    const uint256 with_key{add(1, &in_slot.registered, SINCE)};
    const uint256 without_key{add(2, nullptr, 0)};
    add(3, &elsewhere.registered, SINCE);

    const auto management = [](TestKey& key, const uint256& hash) {
        std::vector<uint8_t> sig;
        BOOST_REQUIRE(key.signer->SignManagement(hash, sig) == SignError::OK);
        return sig;
    };
    const auto make_tx = [](CProUpAttTx payload, const CBLSSecretKey* signer = nullptr) {
        CMutableTransaction mtx;
        mtx.nVersion = 3;
        mtx.nType = TRANSACTION_PROVIDER_UPDATE_ATTESTATION;
        mtx.vin.emplace_back(COutPoint{TestHash(81), 0});
        mtx.vout.emplace_back(1, CScript{} << OP_TRUE);
        payload.inputsHash = CalcTxInputsHash(CTransaction{mtx});
        if (signer != nullptr)
            payload.vchAuthSig = signer->Sign(::SerializeSigHash(payload)).ToByteVector(BLSScheme::Basic);
        SetTxPayload(mtx, payload);
        return CTransaction{mtx};
    };
    // Every transaction that make_tx() makes spends the same input
    const uint256 inputs_hash{GetTxPayload<CProUpAttTx>(make_tx(CProUpAttTx{}))->inputsHash};
    // A registration by the operator key, a replacement by the key in the slot, and its exit
    const auto by_operator = [&](const uint256& pro_tx, TestKey& key) {
        CProUpAttTx payload;
        payload.proTxHash = pro_tx;
        payload.key = key.registered;
        payload.vchPopSig = management(key, PopHash(chain_id, pro_tx, key.registered));
        payload.authType = CProUpAttTx::AUTH_OPERATOR;
        payload.vchAuthSig.assign(CBLSSignature::SerSize, 0);
        return payload;
    };
    const auto by_key_until = [&](int since, int expiry) {
        CProUpAttTx payload;
        payload.proTxHash = with_key;
        payload.key = successor.registered;
        payload.vchPopSig = management(successor, PopHash(chain_id, with_key, successor.registered));
        payload.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
        payload.nAuthExpiry = expiry;
        payload.authKeyId = in_slot.registered.GetId();
        payload.nAuthSince = since;
        payload.inputsHash = inputs_hash;
        payload.vchAuthSig = management(in_slot, payload.KeyAuthHash(chain_id));
        return payload;
    };
    const auto by_key = [&](int since) { return by_key_until(since, HEIGHT + 100); };
    const auto leaves = [&](int since) {
        CProUpAttTx payload;
        payload.proTxHash = with_key;
        payload.key = in_slot.registered;
        payload.authType = CProUpAttTx::AUTH_EXIT;
        payload.nAuthExpiry = HEIGHT + 100;
        payload.authKeyId = in_slot.registered.GetId();
        payload.nAuthSince = since;
        payload.inputsHash = inputs_hash;
        payload.vchAuthSig = management(in_slot, payload.KeyAuthHash(chain_id));
        return payload;
    };
    const AttestationTxRules before_freeze{true, false};
    const AttestationTxRules frozen{true, true};
    const AttestationKeyHolders holders{IndexAttestationKeyHolders(list)};
    BOOST_CHECK_EQUAL(holders.size(), 2U);
    BOOST_CHECK(holders.at(in_slot.registered.GetId()) == with_key);

    using Result = TxValidationResult;
    const auto check = [&](const CTransaction& tx, const AttestationTxRules& rules, const std::string& reason,
                           Result result, bool check_sigs = true) {
        // The same answer with the index of key holders and with a walk of the list
        for (const AttestationKeyHolders* const index : {&holders, static_cast<const AttestationKeyHolders*>(nullptr)}) {
            TxValidationState state;
            const bool ok{CheckProUpAttTx(tx, list, HEIGHT, params, rules, state, check_sigs, index)};
            BOOST_CHECK_EQUAL(ok ? std::string{"ok"} : state.GetRejectReason(), reason);
            if (!ok) BOOST_CHECK_MESSAGE(state.GetResult() == result, reason << " scored otherwise");
        }
    };
    const Result unscored{Result::TX_BAD_SPECIAL};
    const Result scored{Result::TX_CONSENSUS};
    const auto garbled = [](std::vector<uint8_t> sig) {
        sig[sig.size() / 2] ^= 1;
        return sig;
    };

    // By the operator key
    const CProUpAttTx registration{by_operator(without_key, successor)};
    check(make_tx(registration, &operator_key), before_freeze, "bad-protx-sig",
          scored); // signed by another masternode's operator
    const CProUpAttTx own_registration{by_operator(with_key, successor)};
    check(make_tx(own_registration, &operator_key), before_freeze, "ok", scored);
    check(make_tx(own_registration, &operator_key), {false, false}, "bad-proupatt-too-early", scored);
    check(make_tx(own_registration), before_freeze, "bad-protx-sig", scored);
    check(make_tx(own_registration), before_freeze, "ok", scored, /*check_sigs=*/false);
    check(make_tx(own_registration, &operator_key), frozen, "bad-proupatt-frozen", unscored);
    {
        CProUpAttTx changed{own_registration};
        changed.vchPopSig = garbled(changed.vchPopSig);
        // A proof of possession fails for everybody, on every branch
        check(make_tx(changed, &operator_key), before_freeze, "bad-proupatt-pop", scored);
        changed = own_registration;
        changed.proTxHash = TestHash(8999);
        check(make_tx(changed, &operator_key), before_freeze, "bad-protx-hash", unscored);
        // A key that sits in a slot, here or elsewhere: decided before its proof is looked at
        changed = by_operator(with_key, elsewhere);
        changed.vchPopSig = garbled(changed.vchPopSig);
        check(make_tx(changed, &operator_key), before_freeze, "bad-proupatt-dup-key", unscored);
        changed = by_operator(with_key, in_slot);
        check(make_tx(changed, &operator_key), before_freeze, "bad-proupatt-dup-key", unscored);
    }
    {
        // The inputs the transaction commits to: the transaction is wrong in itself, as in base
        CMutableTransaction mtx{make_tx(own_registration, &operator_key)};
        mtx.vin[0].prevout.n = 1;
        check(CTransaction{mtx}, before_freeze, "bad-protx-inputs-hash", scored);
    }

    {
        // A chain can take registrations of one scheme only (PQCLParams::registrationSchemes).
        // A key of the other is then refused for its scheme byte, before anything else of it
        // is looked at, and a key of the chain's scheme is registered as before.
        const SecureVector seed(SigningKey::SeedSize(Scheme::XMSS), 9);
        std::string error;
        TestKey of_other_scheme{SigningKey::GenerateFromSeed(root / "other-scheme", Scheme::XMSS, XMSS_TEST_HEIGHT,
                                                             {chain_id, HEIGHT}, seed, /*threads=*/2, error),
                                CAttestationKey{}};
        BOOST_REQUIRE_MESSAGE(of_other_scheme.signer, error);
        of_other_scheme.registered = of_other_scheme.signer->Registered();
        const CTransaction tx{make_tx(by_operator(with_key, of_other_scheme), &operator_key)};
        Consensus::Params both_schemes{params};
        both_schemes.pqcl.registrationSchemes = 0x03;
        both_schemes.pqcl.minXmssHeight = XMSS_TEST_HEIGHT;
        TxValidationState both_state;
        BOOST_CHECK_MESSAGE(CheckProUpAttTx(tx, list, HEIGHT, both_schemes, before_freeze, both_state, /*check_sigs=*/true),
                            both_state.GetRejectReason());
        Consensus::Params one_scheme{both_schemes};
        one_scheme.pqcl.registrationSchemes = 0x01;
        TxValidationState state;
        BOOST_CHECK(!CheckProUpAttTx(tx, list, HEIGHT, one_scheme, before_freeze, state, /*check_sigs=*/true));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-proupatt-scheme");
        BOOST_CHECK(state.GetResult() == unscored);
        TxValidationState own_state;
        BOOST_CHECK(CheckProUpAttTx(make_tx(own_registration, &operator_key), list, HEIGHT, one_scheme, before_freeze,
                                    own_state, /*check_sigs=*/true));
    }

    // By the key in the slot
    const CProUpAttTx rotation{by_key(SINCE)};
    check(make_tx(rotation), frozen, "ok", scored);
    check(make_tx(rotation), before_freeze, "bad-proupatt-auth-type", unscored);
    {
        CProUpAttTx changed{rotation};
        changed.vchAuthSig = garbled(changed.vchAuthSig);
        // Signed, as the transaction itself says, by the key that is in the slot: nobody accepts it
        check(make_tx(changed), frozen, "bad-proupatt-auth", scored);
        check(make_tx(changed), frozen, "ok", scored, /*check_sigs=*/false);
        changed = rotation;
        changed.vchPopSig = garbled(changed.vchPopSig);
        check(make_tx(changed), frozen, "bad-proupatt-pop", scored);
    }
    // Another tenure: the key entered the slot at another height on the sender's chain, or the
    // slot holds another key there. Valid where it came from, and refused before either
    // signature is looked at, whatever they are.
    for (const bool broken : {false, true}) {
        CProUpAttTx other_since{by_key(SINCE - 1)};
        CProUpAttTx other_key{by_key(SINCE)};
        other_key.authKeyId = elsewhere.registered.GetId();
        CProUpAttTx later{by_key(HEIGHT)};
        for (CProUpAttTx* const payload : {&other_since, &other_key, &later}) {
            if (broken) {
                payload->vchPopSig = garbled(payload->vchPopSig);
                payload->vchAuthSig = garbled(payload->vchAuthSig);
            }
            check(make_tx(*payload), frozen, "bad-proupatt-auth-tenure", unscored);
        }
    }
    {
        // The slot of a masternode without a key has no tenure
        CProUpAttTx changed{rotation};
        changed.proTxHash = without_key;
        check(make_tx(changed), frozen, "bad-proupatt-slot-empty", unscored);
        // Good for a while, and not for longer than a week of blocks ahead
        check(make_tx(by_key_until(SINCE, HEIGHT - 1)), frozen, "bad-proupatt-auth-expiry", unscored);
        check(make_tx(by_key_until(SINCE, HEIGHT)), frozen, "ok", scored);
        check(make_tx(by_key_until(SINCE, HEIGHT + CProUpAttTx::MAX_AUTH_VALIDITY)), frozen, "ok", scored);
        check(make_tx(by_key_until(SINCE, HEIGHT + CProUpAttTx::MAX_AUTH_VALIDITY + 1)), frozen,
              "bad-proupatt-auth-expiry", unscored);
    }

    // An exit, before the freeze and after it
    const CProUpAttTx exit{leaves(SINCE)};
    check(make_tx(exit), before_freeze, "ok", scored);
    check(make_tx(exit), frozen, "ok", scored);
    // What a key authorises is one transaction: its authorisation names the inputs. Whoever
    // puts it on a transaction of their own has a transaction nobody accepts.
    for (const CProUpAttTx* const authorised : {&rotation, &exit}) {
        CMutableTransaction mtx{make_tx(*authorised)};
        mtx.vin[0].prevout = COutPoint{TestHash(82), 0};
        CProUpAttTx copied{*authorised};
        copied.inputsHash = CalcTxInputsHash(CTransaction{mtx});
        SetTxPayload(mtx, copied);
        check(CTransaction{mtx}, frozen, "bad-proupatt-auth", scored);
        check(CTransaction{mtx}, frozen, "ok", scored, /*check_sigs=*/false);
    }
    {
        CProUpAttTx changed{exit};
        changed.vchAuthSig = garbled(changed.vchAuthSig);
        check(make_tx(changed), frozen, "bad-proupatt-auth", scored);
        changed = leaves(SINCE + 1);
        changed.vchAuthSig = garbled(changed.vchAuthSig);
        check(make_tx(changed), frozen, "bad-proupatt-auth-tenure", unscored);
        changed = exit;
        changed.proTxHash = without_key;
        check(make_tx(changed), frozen, "bad-proupatt-slot-empty", unscored);
    }

    // What the mempool asks of what it holds when the tip has moved: no signature, one walk
    {
        const int never{std::numeric_limits<int>::max()};
        const PendingUpdateCheck after{list, HEIGHT, params, frozen, never};
        const PendingUpdateCheck before{list, HEIGHT, params, before_freeze, never};
        BOOST_CHECK(!after.IsStale(make_tx(rotation)));
        BOOST_CHECK(after.IsStale(make_tx(by_key(SINCE - 1))));
        BOOST_CHECK(after.IsStale(make_tx(own_registration, &operator_key)));
        BOOST_CHECK(!before.IsStale(make_tx(own_registration, &operator_key)));
        BOOST_CHECK(!before.IsStale(make_tx(exit)));
        // After a reorganisation the operator key the transaction was verified under is asked for
        const uint256 verified_under{list.GetMN(with_key)->pdmnState->OperatorKey().GetHash()};
        const uint256 another{TestHash(82)};
        BOOST_CHECK(!before.IsStale(make_tx(own_registration, &operator_key), &verified_under));
        BOOST_CHECK(before.IsStale(make_tx(own_registration, &operator_key), &another));
        BOOST_CHECK(!after.IsStale(make_tx(rotation), &another));
        // The freeze block empties a slot that changed in the contest window before it looks at
        // any transaction: an update by that slot's key would be mined for nothing
        const PendingUpdateCheck freeze_block{list, HEIGHT, params, frozen, SINCE};
        const PendingUpdateCheck window_after{list, HEIGHT, params, frozen, SINCE + 1};
        BOOST_CHECK(freeze_block.IsStale(make_tx(rotation)) && freeze_block.IsStale(make_tx(exit)));
        BOOST_CHECK(!window_after.IsStale(make_tx(rotation)) && !window_after.IsStale(make_tx(exit)));
        BOOST_CHECK(NamesSlotVoidedAtFreeze(make_tx(rotation), list, SINCE));
        BOOST_CHECK(!NamesSlotVoidedAtFreeze(make_tx(rotation), list, SINCE + 1));
        BOOST_CHECK(!NamesSlotVoidedAtFreeze(make_tx(own_registration, &operator_key), list, SINCE));
    }
}

BOOST_AUTO_TEST_CASE(retired_coinbase_field_is_checked_as_written)
{
    CCbTx cbtx;
    cbtx.nVersion = CCbTx::Version::CLSIG_AND_BALANCE;
    cbtx.nHeight = 1234;
    cbtx.merkleRootMNList = TestHash(70);
    cbtx.merkleRootQuorums = TestHash(71);
    cbtx.creditPoolBalance = 5 * COIN;
    const auto payload{Ser(cbtx)};
    // version (2), height (4), two roots (64), then the height offset and the signature
    constexpr size_t FIELD{2 + 4 + 32 + 32};
    BOOST_REQUIRE_EQUAL(payload.size(), FIELD + 1 + CBLSSignature::SerSize + 8);
    BOOST_CHECK(chainlock::CoinbaseChainLockFieldIsNull(payload));

    for (const size_t offset : {FIELD, FIELD + 1, FIELD + 50, FIELD + CBLSSignature::SerSize}) {
        auto changed{payload};
        changed[offset] = 1;
        BOOST_CHECK(!chainlock::CoinbaseChainLockFieldIsNull(changed));
    }
    // Bytes that are no signature at all decode to "no signature": the bytes decide, not the decoding.
    auto garbage{payload};
    std::fill(garbage.begin() + FIELD + 1, garbage.begin() + FIELD + 1 + CBLSSignature::SerSize, uint8_t{0xff});
    BOOST_CHECK(!chainlock::CoinbaseChainLockFieldIsNull(garbage));
    DataStream stream{garbage};
    CCbTx decoded;
    stream >> decoded;
    BOOST_CHECK(!decoded.bestCLSignature.Get().IsValid());
    // What follows the field does not matter, a payload too short to hold it is not null.
    auto balance{payload};
    balance.back() ^= 1;
    BOOST_CHECK(chainlock::CoinbaseChainLockFieldIsNull(balance));
    BOOST_CHECK(!chainlock::CoinbaseChainLockFieldIsNull(Span{payload}.first(FIELD + CBLSSignature::SerSize)));
    BOOST_CHECK(!chainlock::CoinbaseChainLockFieldIsNull({}));
}

namespace {
struct PqclActiveSetup : public TestChainSetup {
    PqclActiveSetup() :
        TestChainSetup(100, ChainType::REGTEST, {"-pqclactivationheight=1", "-pqclparams=mldsa65:4:3:8"})
    {
    }
};
} // namespace

BOOST_FIXTURE_TEST_CASE(waiting_certificates_of_chosen_peers_stay, PqclActiveSetup)
{
    // A certificate for a block this node does not have waits for it, and the room for waiting
    // certificates is bounded. Peers that connected to this node push out what other such peers
    // made it wait for, not what the peers it chose itself did.
    Manager::Options options;
    options.memory_only = true;
    Manager manager{*Assert(m_node.chainman), *m_node.chainman->ActiveEvo().dmnman, *Assert(m_node.chainlocks), options};
    const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    (void)manager.UpdatedBlockTip(tip);
    const auto offer = [&](NodeId from, uint32_t n, bool outbound) {
        CChainLockCert cert;
        cert.scheme = 1;
        cert.nHeight = tip->nHeight + 1;
        cert.blockHash = TestHash(9000 + n);
        cert.signers = {true, true, true, false};
        cert.sigs.assign(3, std::vector<uint8_t>(mldsa65::SIG_SIZE, static_cast<uint8_t>(n)));
        (void)manager.ProcessCertificate(from, cert, nullptr, outbound);
        return manager.HasPending(cert.blockHash);
    };
    const auto waiting = [&](uint32_t n) { return manager.HasPending(TestHash(9000 + n)); };
    const auto count = [&] { return manager.GetInfo()["pending"].getInt<int>(); };

    BOOST_CHECK(offer(/*from=*/1, 0, /*outbound=*/true));
    for (uint32_t i = 1; i <= 20; ++i)
        BOOST_CHECK(offer(100 + i, i, /*outbound=*/false));
    BOOST_CHECK_EQUAL(count(), 16);
    BOOST_CHECK(waiting(0));
    BOOST_CHECK(!waiting(1) && !waiting(5) && waiting(6) && waiting(20));
    // A peer has room for two; its third displaces its own first
    BOOST_CHECK(offer(120, 21, false) && offer(120, 22, false));
    BOOST_CHECK(!waiting(20) && waiting(21) && waiting(22) && waiting(0));

    // The peers this node chose displace the others, and then each other
    for (uint32_t i = 2; i <= 16; ++i)
        BOOST_CHECK(offer(i, 30 + i, /*outbound=*/true));
    BOOST_CHECK_EQUAL(count(), 16);
    BOOST_CHECK(waiting(0) && !waiting(21) && !waiting(22));
    BOOST_CHECK(!offer(200, 60, /*outbound=*/false));
    BOOST_CHECK_EQUAL(count(), 16);
    BOOST_CHECK(waiting(0));
    BOOST_CHECK(offer(17, 61, /*outbound=*/true));
    BOOST_CHECK(!waiting(0) && waiting(32));
    BOOST_CHECK_EQUAL(count(), 16);
}

BOOST_AUTO_TEST_CASE(stage_heights_are_the_chain_parameters)
{
    // Enforcement and freeze are heights of the chain parameters, whenever the deployment became
    // active. A stage that the activation came too late for is not reached at all.
    const auto chain_with = [](const std::string& params, int activation) {
        ArgsManager args;
        args.ForceSetArg("-pqclparams", params);
        args.ForceSetArg("-pqclactivationheight", ToString(activation));
        return CreateChainParams(args, ChainType::REGTEST);
    };
    const auto stages_with = [&](const std::string& params, int activation) {
        VersionBitsCache cache;
        return GetStages(nullptr, chain_with(params, activation)->GetConsensus(), cache);
    };
    {
        const Stages stages{stages_with("xmss:4:3:8:400:480", 300)};
        BOOST_CHECK_EQUAL(stages.activation, 300);
        BOOST_CHECK_EQUAL(stages.enforcement, 400);
        BOOST_CHECK_EQUAL(stages.freeze, 480);
        BOOST_CHECK(stages.Active(300) && !stages.Active(299));
        BOOST_CHECK(stages.Enforced(400) && !stages.Enforced(399));
        BOOST_CHECK(stages.Frozen(480) && !stages.Frozen(479));
    }
    {
        // The same heights with another activation: they do not move with it
        const Stages stages{stages_with("xmss:4:3:8:400:480", 350)};
        BOOST_CHECK_EQUAL(stages.enforcement, 400);
        BOOST_CHECK_EQUAL(stages.freeze, 480);
    }
    {
        // An activation after the enforcement height does not reach that stage, whatever the
        // height. A version bit can become active that late; a configured height is refused.
        Consensus::Params consensus{chain_with("xmss:4:3:8:400", 392)->GetConsensus()};
        VersionBitsCache cache;
        BOOST_CHECK_EQUAL(GetStages(nullptr, consensus, cache).enforcement, 400);
        consensus.pqcl.activationHeight = 400;
        BOOST_CHECK_EQUAL(GetStages(nullptr, consensus, cache).enforcement, 400);
        consensus.pqcl.activationHeight = 401;
        const Stages late{GetStages(nullptr, consensus, cache)};
        BOOST_CHECK_EQUAL(late.activation, 401);
        BOOST_CHECK_EQUAL(late.enforcement, Stages::NEVER);
        BOOST_CHECK(!late.Enforced(1000000));
    }
    {
        const Stages stages{stages_with("xmss:4:3:8:-1:480", 300)};
        BOOST_CHECK_EQUAL(stages.enforcement, Stages::NEVER);
        BOOST_CHECK_EQUAL(stages.freeze, 480);
    }

    // The freeze needs the activation to lie a registration lead before it, and before its
    // contest window: every key enters its slot at or after the activation, and the window
    // voids what entered in it. Regtest's lead is 8 blocks.
    BOOST_CHECK_EQUAL(stages_with("xmss:4:3:8:-1:480", 472).freeze, 480);
    BOOST_CHECK_EQUAL(stages_with("xmss:4:3:8:-1:480:20", 452).freeze, 480);
    BOOST_CHECK_EQUAL(stages_with("xmss:4:3:8:-1:480:20:50", 410).freeze, 480);
    BOOST_CHECK_EQUAL(stages_with("xmss:4:3:8:400", 392).enforcement, 400);
    BOOST_CHECK_EQUAL(stages_with("xmss:4:3:8:400:480:0:50", 350).enforcement, 400);
    // With the activation at a configured height the parameters are refused
    for (const auto& [params, activation] : std::vector<std::pair<std::string, int>>{
             {"xmss:4:3:8:-1:480", 473},       // inside the lead
             {"xmss:4:3:8:-1:480", 480},       // at the freeze
             {"xmss:4:3:8:-1:480", 500},       // after it
             {"xmss:4:3:8:-1:480:20", 453},    // the lead reaches into the window
             {"xmss:4:3:8:-1:480:20", 461},    // inside the window: the freeze would void every slot
             {"xmss:4:3:8:-1:480:20:50", 411}, // a lead of the chain's choosing
             // Certificates enforced before the lead is over: no key may be registered yet
             {"xmss:4:3:8:400", 393},
             {"xmss:4:3:8:400", 400},
             {"xmss:4:3:8:400", 401},
             {"xmss:4:3:8:400:480:0:50", 351},
         }) {
        BOOST_CHECK_THROW(chain_with(params, activation), std::runtime_error);
    }
    // With a version bit the activation is known when it happens, and the freeze is then not reached
    {
        Consensus::PQCLParams pqcl;
        pqcl.freezeHeight = 480;
        pqcl.freezeContestWindow = 20;
        pqcl.freezeRegistrationLead = 8;
        BOOST_CHECK(pqcl.FreezeReachedFrom(452));
        BOOST_CHECK(!pqcl.FreezeReachedFrom(453));
        BOOST_CHECK(!pqcl.FreezeReachedFrom(479));
        BOOST_CHECK(!pqcl.FreezeReachedFrom(480));
        pqcl.freezeHeight = Consensus::PQCLParams::NEVER;
        BOOST_CHECK(!pqcl.FreezeReachedFrom(1));
        // The lead a chain has unless it says otherwise is a day of blocks
        BOOST_CHECK_EQUAL(Consensus::PQCLParams{}.freezeRegistrationLead, 576);
    }
}

BOOST_FIXTURE_TEST_CASE(attestation_data_format_is_marked, TestChainV19Setup)
{
    // The mark answers one question: did this database's chain ever have attestation data, and
    // was it this build's. A database without a mark and without such data is not asked,
    // wherever its tip lies: one written by a release that does not know the deployment, or by
    // this build with the deployment not configured, has a tip past the activation and nothing
    // to be misread.
    auto& dmnman{*Assert(m_node.chainman)->ActiveEvo().dmnman};
    BOOST_CHECK(!dmnman.AttestationFormatMark());
    BOOST_CHECK(dmnman.CanReadAttestationData(/*tip_holds_attestation_data=*/false));
    // Data without a mark is the first builds': refused
    BOOST_CHECK(!dmnman.CanReadAttestationData(/*tip_holds_attestation_data=*/true));
    // The mark is written with the block that brings the first datum. A block that fails to
    // connect takes it back out with the rest of its database transaction, and the next block
    // puts it there again.
    CEvoDB& evodb{*Assert(m_node.chainman)->ActiveEvo().evodb};
    {
        LOCK(::cs_main);
        auto failed_block{evodb.BeginTransaction()};
        dmnman.MarkAttestationFormat();
        BOOST_CHECK(dmnman.CanReadAttestationData(/*tip_holds_attestation_data=*/true));
        failed_block->Rollback();
    }
    BOOST_CHECK(!dmnman.AttestationFormatMark());
    BOOST_CHECK(!dmnman.CanReadAttestationData(/*tip_holds_attestation_data=*/true));
    {
        LOCK(::cs_main);
        auto next_block{evodb.BeginTransaction()};
        dmnman.MarkAttestationFormat();
        next_block->Commit();
    }
    BOOST_CHECK(dmnman.AttestationFormatMark() == CDeterministicMNManager::ATTESTATION_FORMAT);
    // Once written the mark stays, and with this build's mark the database opens whatever its
    // tip list holds: the last key may have left its slot since
    BOOST_CHECK(dmnman.CanReadAttestationData(/*tip_holds_attestation_data=*/true));
    BOOST_CHECK(dmnman.CanReadAttestationData(/*tip_holds_attestation_data=*/false));
    dmnman.MarkAttestationFormat();
    BOOST_CHECK(dmnman.CanReadAttestationData(/*tip_holds_attestation_data=*/true));
    // The mark of another build: refused, with data at the tip and without. The blocks that
    // brought the data are in the chain, and this build does not validate them again. (The
    // round before this one asked the tip list first, and opened such a database once its
    // keys had all left.)
    for (const uint32_t other : {3U, 4U, 6U}) {
        {
            LOCK(::cs_main);
            auto block{evodb.BeginTransaction()};
            evodb.Write(std::string{"dmn_pqcl"}, other);
            block->Commit();
        }
        BOOST_CHECK(dmnman.AttestationFormatMark() == other);
        BOOST_CHECK(!dmnman.CanReadAttestationData(/*tip_holds_attestation_data=*/true));
        BOOST_CHECK(!dmnman.CanReadAttestationData(/*tip_holds_attestation_data=*/false));
        {
            LOCK(::cs_main);
            auto block{evodb.BeginTransaction()};
            dmnman.MarkAttestationFormat();
            block->Commit();
        }
        BOOST_CHECK(dmnman.CanReadAttestationData(/*tip_holds_attestation_data=*/true));
    }
}

BOOST_AUTO_TEST_CASE(certificates_are_not_enforced_just_above_a_version_bit_activation)
{
    // A node that is below the activation does not know the stages, and is handed locks for
    // heights up to eight blocks above its tip
    Consensus::PQCLParams pqcl;
    const auto nearest = [&](int enforce, int64_t period, int min_activation_height) {
        pqcl.enforceHeight = enforce;
        return pqcl.ActivationNearEnforcement(period, min_activation_height);
    };
    BOOST_CHECK(!nearest(Consensus::PQCLParams::NEVER, 10, 0));
    // The bit becomes active at a multiple of its period: the last one at or below the height
    BOOST_CHECK_EQUAL(nearest(340, 10, 250).value_or(-1), 340);
    BOOST_CHECK_EQUAL(nearest(303, 10, 300).value_or(-1), 300);
    BOOST_CHECK_EQUAL(nearest(347, 10, 250).value_or(-1), 340);
    BOOST_CHECK(!nearest(348, 10, 250));
    BOOST_CHECK(!nearest(349, 10, 250));
    // It does not become active below its minimum activation height
    BOOST_CHECK(!nearest(347, 10, 341));
    BOOST_CHECK_EQUAL(nearest(347, 10, 340).value_or(-1), 340);
    // Every multiple is that close with a period shorter than the margin
    BOOST_CHECK_EQUAL(nearest(349, 4, 0).value_or(-1), 348);
    BOOST_CHECK_EQUAL(nearest(10 * 2016 + 7, 2016, 0).value_or(-1), 10 * 2016);
    BOOST_CHECK(!nearest(10 * 2016 + 8, 2016, 0));
    BOOST_CHECK(!nearest(10 * 2016 - 1, 2016, 0));

    // A chain whose activation is by version bit is refused such a height when it starts
    const auto regtest_with = [](const std::string& params, const std::string& how, const std::string& value) {
        ArgsManager args;
        args.ForceSetArg("-pqclparams", params);
        args.ForceSetArg(how, value);
        return CreateChainParams(args, ChainType::REGTEST);
    };
    const std::string bit{"pqcl:0:999999999999:300:10:8:6:5:0"};
    BOOST_CHECK_THROW(regtest_with("mldsa65:4:3:8:303", "-vbparams", bit), std::runtime_error);
    BOOST_CHECK_THROW(regtest_with("mldsa65:4:3:8:340", "-vbparams", bit), std::runtime_error);
    BOOST_CHECK_NO_THROW(regtest_with("mldsa65:4:3:8:308", "-vbparams", bit));
    // Below the first height at which the bit can become active, the stage is not reached at all
    BOOST_CHECK_NO_THROW(regtest_with("mldsa65:4:3:8:293", "-vbparams", bit));
    BOOST_CHECK_NO_THROW(regtest_with("mldsa65:4:3:8", "-vbparams", bit));
    // With the activation at a configured height the stages are known at every tip: what is
    // asked of the enforcement height there is the registration lead, here of three blocks
    BOOST_CHECK_NO_THROW(regtest_with("mldsa65:4:3:8:303:480:0:3", "-pqclactivationheight", "300"));
}

BOOST_AUTO_TEST_CASE(chain_parameters)
{
    const auto main{CreateChainParams(ArgsManager{}, ChainType::MAIN)};
    const auto testnet{CreateChainParams(ArgsManager{}, ChainType::TESTNET)};
    for (const auto* params : {main.get(), testnet.get()}) {
        const auto& consensus{params->GetConsensus()};
        const auto& deployment{consensus.vDeployments[Consensus::DEPLOYMENT_PQCL]};
        BOOST_CHECK_EQUAL(deployment.bit, 17);
        BOOST_CHECK_EQUAL(deployment.nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
        BOOST_CHECK_EQUAL(consensus.pqcl.activationHeight, Consensus::PQCLParams::NEVER);
        BOOST_CHECK_EQUAL(consensus.pqcl.enforceHeight, Consensus::PQCLParams::NEVER);
        BOOST_CHECK_EQUAL(consensus.pqcl.freezeHeight, Consensus::PQCLParams::NEVER);
        BOOST_CHECK_EQUAL(consensus.pqcl.freezeContestWindow, 0);
        // What a chain that is configured by options is refused for when it starts
        BOOST_CHECK(!consensus.pqcl.ActivationNearEnforcement(
            deployment.nWindowSize ? deployment.nWindowSize : consensus.nMinerConfirmationWindow,
            deployment.min_activation_height));
        BOOST_CHECK_GE(consensus.pqcl.minXmssHeight, 16);
        // Certificates of a scheme of which no key can be registered would never have a quorum
        BOOST_CHECK(consensus.pqcl.SchemesConsistent());
        // ML-DSA-65 and nothing else: no XMSS key is registered on these networks
        BOOST_CHECK_EQUAL(consensus.pqcl.scheme, 1);
        BOOST_CHECK_EQUAL(consensus.pqcl.registrationSchemes, 0x01);
        for (const auto* quorum : {&consensus.pqcl.chainlocks, &consensus.pqcl.platform}) {
            BOOST_CHECK_GE(static_cast<int>(quorum->type), 130);
            BOOST_CHECK_LE(static_cast<int>(quorum->type), 139);
            BOOST_CHECK_LE(quorum->size, Consensus::MAX_PQ_QUORUM_SIZE);
            // More than two thirds: conflicting certificates need over a third of the quorum in both.
            BOOST_CHECK_GT(3 * quorum->threshold, 2 * quorum->size);
            BOOST_CHECK(consensus.pqcl.GetQuorum(quorum->type) == quorum);
            // No type shared with a BLS quorum.
            BOOST_CHECK(std::ranges::none_of(consensus.llmqs, [&](const auto& llmq) { return llmq.type == quorum->type; }));
        }
        BOOST_CHECK(consensus.pqcl.GetQuorum(Consensus::LLMQType::LLMQ_NONE) == nullptr);
        BOOST_CHECK(consensus.pqcl.GetQuorum(Consensus::LLMQType::LLMQ_50_60) == nullptr);
        BOOST_CHECK(consensus.pqcl.IsRegistrationScheme(1));
        BOOST_CHECK(!consensus.pqcl.IsRegistrationScheme(2));
        BOOST_CHECK(!consensus.pqcl.IsRegistrationScheme(0));
        BOOST_CHECK(!consensus.pqcl.IsRegistrationScheme(3));
        BOOST_CHECK(!consensus.pqcl.IsRegistrationScheme(9));
    }

    const auto regtest_with = [](const std::vector<std::string>& values) {
        ArgsManager args;
        for (const auto& value : values)
            args.ForceSetArg(value.substr(0, value.find('=')), value.substr(value.find('=') + 1));
        return CreateChainParams(args, ChainType::REGTEST);
    };
    {
        const auto params{regtest_with({"-pqclparams=mldsa65:6:5:16:400:480:20", "-pqclplatformparams=5:4:12"})};
        const auto& pqcl{params->GetConsensus().pqcl};
        BOOST_CHECK_EQUAL(pqcl.scheme, 1);
        BOOST_CHECK_EQUAL(pqcl.chainlocks.size, 6);
        BOOST_CHECK_EQUAL(pqcl.chainlocks.threshold, 5);
        BOOST_CHECK_EQUAL(pqcl.chainlocks.cycleLength, 16);
        BOOST_CHECK_EQUAL(pqcl.enforceHeight, 400);
        BOOST_CHECK_EQUAL(pqcl.freezeHeight, 480);
        BOOST_CHECK_EQUAL(pqcl.freezeContestWindow, 20);
        BOOST_CHECK_EQUAL(pqcl.platform.size, 5);
        BOOST_CHECK_EQUAL(pqcl.platform.threshold, 4);
        BOOST_CHECK_EQUAL(pqcl.platform.cycleLength, 12);
    }
    {
        const auto params{regtest_with({"-pqclparams=xmss:4:3:9"})};
        const auto& pqcl{params->GetConsensus().pqcl};
        BOOST_CHECK_EQUAL(pqcl.scheme, 2);
        BOOST_CHECK_EQUAL(pqcl.enforceHeight, Consensus::PQCLParams::NEVER);
        BOOST_CHECK_EQUAL(pqcl.freezeHeight, Consensus::PQCLParams::NEVER);
        BOOST_CHECK_EQUAL(pqcl.freezeContestWindow, 0);
        BOOST_CHECK_EQUAL(pqcl.activationHeight, Consensus::PQCLParams::NEVER);
    }
    BOOST_CHECK_EQUAL(regtest_with({"-pqclactivationheight=120"})->GetConsensus().pqcl.activationHeight, 120);
    for (const std::string bad : {"-pqclparams=ecdsa:4:3:9",
                                  "-pqclparams=xmss:4:5:9",
                                  "-pqclparams=xmss:4:0:9",
                                  "-pqclparams=xmss:0:0:9",
                                  "-pqclparams=xmss:401:300:9",
                                  "-pqclparams=xmss:4:3:0",
                                  "-pqclparams=xmss:4:3",
                                  "-pqclparams=xmss:4:3:9:-2",
                                  "-pqclparams=xmss:4:3:9:1:2:3:4",
                                  "-pqclparams=xmss:4:3:9:1:2:-1",
                                  "-pqclparams=xmss:4:3:9:1:2:3",
                                  "-pqclparams=xmss:4:3:9:1:-1:3",
                                  "-pqclparams=xmss:a:3:9",
                                  "-pqclplatformparams=4:5:9",
                                  "-pqclparams=xmss:4:3:9:-1:480:0:0",
                                  "-pqclparams=xmss:4:3:9:-1:480:0:8:1",
                                  "-pqclplatformparams=4:3",
                                  "-pqclactivationheight=0",
                                  "-pqclactivationheight=-1",
                                  "-pqclactivationheight=x",
                                  "-pqclregschemes=ecdsa",
                                  "-pqclregschemes=",
                                  "-pqclregschemes=mldsa65,",
                                  // Certificates are XMSS unless -pqclparams says otherwise
                                  "-pqclregschemes=mldsa65"}) {
        BOOST_CHECK_THROW(regtest_with({bad}), std::runtime_error);
    }
    // The schemes of which a chain registers keys. The certificate scheme has to be one of
    // them: a chain on which no key of that scheme can be registered never has a quorum.
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::DEVNET, ChainType::REGTEST}) {
        ArgsManager args;
        if (chain == ChainType::DEVNET) args.ForceSetArg("-devnet", "pqcl-unit");
        BOOST_CHECK(CreateChainParams(args, chain)->GetConsensus().pqcl.SchemesConsistent());
    }
    BOOST_CHECK_EQUAL(regtest_with({})->GetConsensus().pqcl.registrationSchemes, 0x03);
    BOOST_CHECK_EQUAL(regtest_with({"-pqclregschemes=xmss,mldsa65"})->GetConsensus().pqcl.registrationSchemes, 0x03);
    BOOST_CHECK_EQUAL(regtest_with({"-pqclregschemes=xmss"})->GetConsensus().pqcl.registrationSchemes, 0x02);
    {
        const auto params{regtest_with({"-pqclparams=mldsa65:4:3:8", "-pqclregschemes=mldsa65"})};
        const auto& pqcl{params->GetConsensus().pqcl};
        BOOST_CHECK_EQUAL(pqcl.registrationSchemes, 0x01);
        BOOST_CHECK(pqcl.IsRegistrationKey(1, 0));
        BOOST_CHECK(!pqcl.IsRegistrationKey(2, 20));
    }
    BOOST_CHECK_THROW(regtest_with({"-pqclparams=xmss:4:3:8", "-pqclregschemes=mldsa65"}), std::runtime_error);
    BOOST_CHECK_THROW(regtest_with({"-pqclparams=mldsa65:4:3:8", "-pqclregschemes=xmss"}), std::runtime_error);
    {
        // Mainnet registers ML-DSA-65 keys and no XMSS key of any height
        const auto params{CreateChainParams(ArgsManager{}, ChainType::MAIN)};
        const auto& pqcl{params->GetConsensus().pqcl};
        BOOST_CHECK(pqcl.IsRegistrationKey(1, 0));
        BOOST_CHECK(!pqcl.IsRegistrationKey(2, 10) && !pqcl.IsRegistrationKey(2, 16) && !pqcl.IsRegistrationKey(2, 20));
    }
    {
        // Where XMSS keys are registered, the tree has the network's least height
        const auto params{regtest_with({})};
        Consensus::Params with_tall_trees{params->GetConsensus()};
        with_tall_trees.pqcl.minXmssHeight = 16;
        BOOST_CHECK(with_tall_trees.pqcl.IsRegistrationKey(2, 16) && with_tall_trees.pqcl.IsRegistrationKey(2, 20));
        BOOST_CHECK(!with_tall_trees.pqcl.IsRegistrationKey(2, 10));
    }

    // On a devnet -vbparams was never read. It is read for pqcl now, and for nothing else: what a
    // devnet's configuration says there about other deployments, well formed or not, is still
    // not looked at.
    const auto devnet_with = [](const std::vector<std::string>& vbparams) {
        ArgsManager args;
        args.AddArg("-devnet", "", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
        args.AddArg("-vbparams", "", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
        std::vector<std::string> strings{"dashd", "-devnet=pqcltest"};
        for (const auto& value : vbparams)
            strings.push_back("-vbparams=" + value);
        std::vector<const char*> argv;
        for (const auto& string : strings)
            argv.push_back(string.c_str());
        std::string error;
        BOOST_REQUIRE_MESSAGE(args.ParseParameters(argv.size(), argv.data(), error), error);
        return CreateChainParams(args, ChainType::DEVNET);
    };
    {
        const auto params{devnet_with({"testdummy:not-a-number:7", "nonsense", "v24:0:999999999999:0:10:8:6:5:0",
                                       "pqcl:1:999999999999:50:10:8:6:5:0"})};
        const auto& deployments{params->GetConsensus().vDeployments};
        BOOST_CHECK_EQUAL(deployments[Consensus::DEPLOYMENT_PQCL].nStartTime, 1);
        BOOST_CHECK_EQUAL(deployments[Consensus::DEPLOYMENT_PQCL].min_activation_height, 50);
        const auto plain{devnet_with({})};
        BOOST_CHECK_EQUAL(deployments[Consensus::DEPLOYMENT_V24].nStartTime,
                          plain->GetConsensus().vDeployments[Consensus::DEPLOYMENT_V24].nStartTime);
        BOOST_CHECK_EQUAL(plain->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQCL].nStartTime,
                          Consensus::BIP9Deployment::NEVER_ACTIVE);
    }
    BOOST_CHECK_THROW(devnet_with({"pqcl:not-a-number:7"}), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(a_peer_that_lets_requests_run_out_is_counted_by_its_address)
{
    using namespace std::chrono_literals;
    using pqattest::ExpiredRequests;
    const auto address = [](const std::string& ip) { return LookupHost(ip, false).value(); };
    // A peer that chose this node, as its address says who it is
    const auto inbound = [&](const std::string& ip, NodeId id) {
        const CNetAddr addr{address(ip)};
        return ExpiredRequests::KeyFor(addr, addr.GetNetClass(), /*inbound=*/true, id);
    };
    const std::chrono::microseconds interval{5s};
    std::chrono::microseconds now{1000h};
    ExpiredRequests expired{/*limit=*/8, /*window=*/1h, /*max_addresses=*/4};

    // A peer at an address that costs something to have: every connection from there is the
    // same peer
    const auto first{inbound("8.8.8.8", 1)};
    const auto again{inbound("8.8.8.8", 2)};
    BOOST_CHECK(first == again);
    for (int occasion{1}; occasion <= 7; ++occasion) {
        // The requests that run out together are one occasion
        BOOST_CHECK(!expired.Expired(occasion % 2 ? first : again, now, interval));
        BOOST_CHECK(!expired.Expired(first, now + 1s, interval));
        BOOST_CHECK(!expired.AskedLast(again, now));
        now += interval;
    }
    BOOST_CHECK(expired.Expired(first, now, interval));
    // Connecting again does not help it,
    expired.Disconnected(first);
    BOOST_CHECK(expired.AskedLast(inbound("8.8.8.8", 3), now));
    // a peer at another address is not held to it,
    BOOST_CHECK(!expired.AskedLast(inbound("8.8.4.4", 4), now));
    // and after the hour it is asked as at first
    BOOST_CHECK(expired.AskedLast(first, now + 59min));
    BOOST_CHECK(!expired.AskedLast(first, now + 61min));
    BOOST_CHECK(!expired.Expired(first, now + 61min, interval));
    BOOST_CHECK(!expired.AskedLast(first, now + 61min));

    // IPv6 addresses come by the /48, and one that carries an IPv4 address is that address
    BOOST_CHECK(inbound("2a01:4f8:c0c:1::1", 1) == inbound("2a01:4f8:c0c:ffff:1234::2", 2));
    BOOST_CHECK(inbound("2a01:4f8:c0c:1::1", 1) != inbound("2a01:4f8:c0d:1::1", 2));
    BOOST_CHECK(inbound("2002:0808:0808::1", 1) == first);
    BOOST_CHECK(inbound("2a01:4f8:c0c:1::1", 1) != first);

    // Over a network in which an address costs nothing, all who come in are one. A connection
    // through this machine's Tor daemon comes from this machine.
    const auto onion{ExpiredRequests::KeyFor(address("127.0.0.1"), NET_ONION, /*inbound=*/true, 5)};
    BOOST_CHECK(onion == ExpiredRequests::KeyFor(address("127.0.0.1"), NET_ONION, /*inbound=*/true, 6));
    BOOST_CHECK(onion != ExpiredRequests::KeyFor(address("127.0.0.1"), NET_I2P, /*inbound=*/true, 6));
    BOOST_CHECK(onion != inbound("127.0.0.1", 5));
    expired.Disconnected(onion);
    // A peer this node chose is its address, in such a network as well
    const CNetAddr service{address("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion")};
    const CNetAddr other_service{address("xa4r2iadxm55fbnqgwwi5mymqdcofiu3w6rpbtqn7b2dyn7mgwj64jyd.onion")};
    BOOST_REQUIRE(service.IsTor() && other_service.IsTor());
    BOOST_CHECK(ExpiredRequests::KeyFor(service, NET_ONION, /*inbound=*/false, 7) ==
                ExpiredRequests::KeyFor(service, NET_ONION, /*inbound=*/false, 8));
    BOOST_CHECK(ExpiredRequests::KeyFor(service, NET_ONION, /*inbound=*/false, 7) !=
                ExpiredRequests::KeyFor(other_service, NET_ONION, /*inbound=*/false, 8));
    BOOST_CHECK(ExpiredRequests::KeyFor(service, NET_ONION, /*inbound=*/false, 7) != onion);
    BOOST_CHECK(ExpiredRequests::KeyFor(address("8.8.8.8"), NET_IPV4, /*inbound=*/false, 9) != first);

    // Addresses that say nothing of who connects: each connection counts for itself, to
    // this node or from it, and what was counted for it goes with it
    const auto local{inbound("127.0.0.1", 5)};
    BOOST_CHECK(local != inbound("127.0.0.1", 6));
    BOOST_CHECK(inbound("192.168.1.2", 7) != inbound("192.168.1.2", 8));
    BOOST_CHECK(ExpiredRequests::KeyFor(address("127.0.0.1"), NET_IPV4, /*inbound=*/false, 7) !=
                ExpiredRequests::KeyFor(address("127.0.0.1"), NET_IPV4, /*inbound=*/false, 8));
    for (int occasion{1}; occasion <= 8; ++occasion) {
        expired.Expired(local, now, interval);
        now += interval;
    }
    BOOST_CHECK(expired.AskedLast(local, now));
    BOOST_CHECK(!expired.AskedLast(inbound("127.0.0.1", 6), now));
    expired.Disconnected(local);
    BOOST_CHECK(!expired.AskedLast(local, now));

    // The table is bounded: counts whose hour is over go first
    now += 2h;
    for (int n{0}; n < 10; ++n) {
        expired.Expired(inbound(strprintf("9.9.9.%d", n), 100 + n), now, interval);
        BOOST_CHECK(expired.Size() <= 4);
    }
}

BOOST_AUTO_TEST_CASE(a_request_is_marked_once_as_one_that_another_peer_was_asked_beside)
{
    using namespace std::chrono_literals;
    TxRequestTracker tracker{/*deterministic=*/true};
    std::chrono::microseconds now{1000h};
    const std::chrono::microseconds interval{5s};
    const NodeId unchosen{1}, chosen{2}, crowd{100};
    const auto object = [](int n) { return CInv{MSG_PQCL_ATT, uint256{static_cast<uint8_t>(n)}}; };
    // What a peer of the crowd announces: nothing anybody has
    const auto junk = [](int peer, int n) {
        uint256 hash;
        hash.begin()[0] = static_cast<uint8_t>(peer);
        hash.begin()[1] = static_cast<uint8_t>(n);
        hash.begin()[2] = 0xff;
        return CInv{MSG_PQCL_ATT, hash};
    };
    const auto request = [&](NodeId peer) {
        std::vector<std::pair<NodeId, CInv>> expired;
        const auto requestable{tracker.GetRequestable(peer, now, &expired)};
        for (const CInv& inv : requestable) tracker.RequestedTx(peer, inv, now + interval);
        return requestable.size();
    };

    // Nothing is out for it
    BOOST_CHECK(!tracker.MarkAskedBeside(object(1), now));
    tracker.ReceivedInv(unchosen, object(1), /*preferred=*/false, now);
    BOOST_CHECK(!tracker.MarkAskedBeside(object(1), now));
    // Out to a peer that was not preferred: one peer is asked beside it, and no second one
    BOOST_CHECK_EQUAL(request(unchosen), 1U);
    BOOST_CHECK(tracker.MarkAskedBeside(object(1), now));
    BOOST_CHECK(!tracker.MarkAskedBeside(object(1), now));
    BOOST_CHECK(!tracker.MarkAskedBeside(object(1), now + 1s));
    // An attestation is not the certificate of the same hash
    BOOST_CHECK(!tracker.MarkAskedBeside(CInv{MSG_PQCL_CERT, object(1).hash}, now));
    // Out to a preferred peer: nobody is asked beside that
    tracker.ReceivedInv(chosen, object(2), /*preferred=*/true, now);
    BOOST_CHECK_EQUAL(request(chosen), 1U);
    BOOST_CHECK(!tracker.MarkAskedBeside(object(2), now));

    // The mark is the request's own. Whatever else is announced and asked for, by however
    // many peers that never answer, a request that is out can be marked,
    for (int peer{0}; peer < 50; ++peer) {
        for (int n{0}; n < 100; ++n) {
            tracker.ReceivedInv(crowd + peer, junk(peer, n), /*preferred=*/false, now);
        }
        BOOST_CHECK_EQUAL(request(crowd + peer), 100U);
    }
    tracker.ReceivedInv(unchosen, object(3), /*preferred=*/false, now);
    BOOST_CHECK_EQUAL(request(unchosen), 1U);
    BOOST_CHECK(tracker.MarkAskedBeside(object(3), now));
    BOOST_CHECK(!tracker.MarkAskedBeside(object(3), now));
    // and each of theirs once
    BOOST_CHECK(tracker.MarkAskedBeside(junk(7, 7), now));
    BOOST_CHECK(!tracker.MarkAskedBeside(junk(7, 7), now));

    // A request that has run out is none, also before the tracker has been told the time
    tracker.ReceivedInv(unchosen, object(4), /*preferred=*/false, now);
    BOOST_CHECK_EQUAL(request(unchosen), 1U);
    BOOST_CHECK(!tracker.MarkAskedBeside(object(4), now + interval));
    BOOST_CHECK(tracker.MarkAskedBeside(object(4), now + interval - 1us));
    // The next request for the object is another request
    now += interval;
    tracker.ReceivedInv(crowd, object(4), /*preferred=*/false, now);
    BOOST_CHECK_EQUAL(request(crowd), 1U);
    BOOST_CHECK(tracker.MarkAskedBeside(object(4), now));
    // Nothing of it is left when the requests are gone
    now += interval;
    for (NodeId peer{0}; peer < 200; ++peer) request(peer);
    BOOST_CHECK(!tracker.MarkAskedBeside(object(1), now));
    BOOST_CHECK(!tracker.MarkAskedBeside(object(3), now));
    BOOST_CHECK(!tracker.MarkAskedBeside(object(4), now));
    tracker.SanityCheck();
}

BOOST_AUTO_TEST_SUITE_END()
