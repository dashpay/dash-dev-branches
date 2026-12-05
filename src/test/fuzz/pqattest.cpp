// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/validation.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/simplifiedmns.h>
#include <node/protocol_version.h>
#include <pqattest/attkey.h>
#include <pqattest/certificate.h>
#include <pqattest/keystore.h>
#include <pqattest/pqsig.h>
#include <pqattest/protx.h>
#include <pqattest/quorum.h>
#include <pqattest/registration.h>
#include <protocol_ser_params.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/fs.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <memory>
#include <optional>
#include <string>
#include <vector>

using namespace pqattest;

namespace {
const uint256 CHAIN_ID{uint256S("f0f0")};

/** Reads a T from the whole buffer. A T that reads must write back the bytes it was read
 *  from: every encoding here is canonical. */
template <typename T>
std::optional<T> ReadCanonical(Span<const uint8_t> buffer)
{
    DataStream stream{buffer};
    T obj;
    try {
        stream >> obj;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
    const size_t consumed{buffer.size() - stream.size()};
    DataStream out{};
    out << obj;
    assert(out.size() == consumed);
    assert(std::equal(out.begin(), out.end(), MakeByteSpan(buffer).begin()));
    return obj;
}

void TouchKey(const CAttestationKey& key)
{
    (void)key.GetId();
    (void)key.ToString();
    (void)key.ToJson();
    if (!key.IsWellFormed()) return;
    assert(key.SignatureSize() > 0 && key.SignatureSize() <= MAX_SIGNATURE_SIZE);
    assert(key.LastHeight() >= key.StartHeight());
    assert(key.CoversHeights(key.StartHeight(), key.StartHeight()));
    if (key.GetScheme() == Scheme::XMSS) {
        assert(key.XmssHeight());
        assert(*key.LeafForHeight(key.StartHeight()) == 0);
        if (key.StartHeight() > 0) assert(!key.LeafForHeight(key.StartHeight() - 1));
    } else {
        assert(!key.LeafForHeight(key.StartHeight()));
    }
}

struct TestQuorum {
    Quorum quorum;
    //! A valid signature of each member on (HEIGHT, BLOCK)
    std::vector<std::vector<uint8_t>> sigs;
    static constexpr int HEIGHT{100};
    uint256 block{uint256S("b10c")};
};

/** Three ML-DSA-65 members with fixed keys, threshold two. Built once. */
const TestQuorum& GetTestQuorum()
{
    static const TestQuorum instance{[] {
        TestQuorum test;
        test.quorum.params = Consensus::PQQuorumParams{Consensus::LLMQType::LLMQ_PQ_TEST, "fuzz", 3, 2, 8, 1, false};
        test.quorum.scheme = static_cast<uint8_t>(Scheme::MLDSA65);
        test.quorum.cycleHeight = 96;
        const uint256 msg{AttestationHash(CHAIN_ID, TestQuorum::HEIGHT, test.block)};
        const Span<const uint8_t> context{reinterpret_cast<const uint8_t*>(MLDSA_CONTEXT.data()), MLDSA_CONTEXT.size()};
        for (uint8_t i = 0; i < 3; ++i) {
            const std::array<uint8_t, mldsa65::SEED_SIZE> seed{i};
            const std::array<uint8_t, mldsa65::RND_SIZE> rnd{};
            std::vector<uint8_t> pubkey, sig;
            SecureVector seckey;
            const bool ok{mldsa65::KeyGen(seed, pubkey, seckey) &&
                          mldsa65::Sign(seckey, Span{msg.begin(), msg.size()}, context, rnd, sig)};
            assert(ok);
            auto dmn{std::make_shared<CDeterministicMN>(i)};
            dmn->proTxHash = uint256{static_cast<uint8_t>(i + 1)};
            dmn->pdmnState = std::make_shared<CDeterministicMNState>();
            test.quorum.members.push_back(
                {dmn, std::make_shared<const CAttestationKey>(static_cast<uint8_t>(Scheme::MLDSA65), 0, pubkey)});
            test.sigs.push_back(std::move(sig));
        }
        return test;
    }()};
    return instance;
}

/** A key of each scheme, bound to CHAIN_ID, with a signature of each kind it makes. */
struct SignedKey {
    CAttestationKey key;
    int32_t height;
    std::vector<uint8_t> attestation;
    std::vector<uint8_t> management;
};
constexpr int32_t SIGNED_START{1000};
const uint256 SIGNED_BLOCK{uint256S("51")};
const uint256 SIGNED_MSG{uint256S("52")};
std::array<SignedKey, 2> g_signed;

//! An ML-DSA-65 key and a signature of the input's own making, then damaged as the input says. A
//! signature made of input alone is refused at the first bound the library checks: what lies
//! behind that is reached by signatures that were valid, under keys that differ.
void VerifyOwnKey(FuzzedDataProvider& provider)
{
    auto seed{provider.ConsumeBytes<uint8_t>(mldsa65::SEED_SIZE)};
    seed.resize(mldsa65::SEED_SIZE);
    auto rnd{provider.ConsumeBytes<uint8_t>(mldsa65::RND_SIZE)};
    rnd.resize(mldsa65::RND_SIZE);
    const uint256 msg{ConsumeUInt256(provider)};
    const Span<const uint8_t> msg_bytes{msg.begin(), msg.size()};
    const Span<const uint8_t> context{reinterpret_cast<const uint8_t*>(MLDSA_CONTEXT.data()), MLDSA_CONTEXT.size()};
    std::vector<uint8_t> pubkey;
    SecureVector seckey;
    std::vector<uint8_t> sig;
    const bool made{mldsa65::KeyGen(seed, pubkey, seckey) && mldsa65::Sign(seckey, msg_bytes, context, rnd, sig)};
    assert(made);
    assert(mldsa65::Verify(pubkey, msg_bytes, context, sig));

    std::vector<uint8_t> other_sig{sig};
    std::vector<uint8_t> other_pubkey{pubkey};
    const bool in_key{provider.ConsumeBool()};
    std::vector<uint8_t>& damaged{in_key ? other_pubkey : other_sig};
    for (int changes{provider.ConsumeIntegralInRange<int>(1, 4)}; changes > 0; --changes) {
        damaged[provider.ConsumeIntegralInRange<size_t>(0, damaged.size() - 1)] ^= provider.ConsumeIntegralInRange<uint8_t>(1, 255);
    }
    // Two changes of one byte may undo each other
    if (other_sig == sig && other_pubkey == pubkey) return;
    assert(!mldsa65::Verify(other_pubkey, msg_bytes, context, other_sig));
}

void initialize_pqattest_verify()
{
    static const auto testing_setup = MakeNoLogFileContext<>();
    for (const Scheme scheme : {Scheme::MLDSA65, Scheme::XMSS}) {
        const size_t slot{scheme == Scheme::MLDSA65 ? 0U : 1U};
        const std::vector<uint8_t> seed(SigningKey::SeedSize(scheme), 7);
        std::string error;
        const auto signer{
            SigningKey::GenerateFromSeed(testing_setup->m_path_root / fs::u8path(strprintf("fuzz-key-%d", slot)), scheme,
                                         /*xmss_height=*/10, {CHAIN_ID, scheme == Scheme::XMSS ? SIGNED_START : 0}, seed,
                                         /*threads=*/1, error)};
        assert(signer);
        SignedKey& made{g_signed[slot]};
        made.key = signer->Registered();
        made.height = made.key.StartHeight() + 3;
        const bool ok{signer->SignAttestation(made.key, made.height, SIGNED_BLOCK, made.attestation) == SignError::OK &&
                      signer->SignManagement(SIGNED_MSG, made.management) == SignError::OK};
        assert(ok);
        assert(made.key.IsBoundTo(CHAIN_ID));
    }
}

/** A real signature under a real key, with one thing changed by the input: nothing but the
 *  untouched pair verifies. */
void VerifyDamaged(FuzzedDataProvider& provider)
{
    const SignedKey& made{g_signed[provider.ConsumeBool() ? 1 : 0]};
    const bool xmss_key{made.key.GetScheme() == Scheme::XMSS};
    uint8_t scheme{made.key.SchemeByte()};
    int32_t start_height{made.key.StartHeight()};
    std::vector<uint8_t> pubkey{made.key.PubKey().begin(), made.key.PubKey().end()};
    std::vector<uint8_t> attestation{made.attestation};
    std::vector<uint8_t> management{made.management};
    int32_t height{made.height};
    uint256 block{SIGNED_BLOCK};
    uint256 msg{SIGNED_MSG};
    uint256 chain_id{CHAIN_ID};
    const auto flip = [&](std::vector<uint8_t>& bytes) {
        bytes[provider.ConsumeIntegralInRange<size_t>(0, bytes.size() - 1)] ^= provider.ConsumeIntegralInRange<uint8_t>(1, 255);
    };

    // What the change may leave valid: each signature is over its own message under its own part of the key
    bool attestation_stands{true}, management_stands{true}, bound{true};
    const int what{provider.ConsumeIntegralInRange<int>(0, 9)};
    switch (what) {
    case 0:
        break;
    case 1:
        flip(attestation);
        attestation_stands = false;
        break;
    case 2:
        flip(management);
        management_stands = false;
        break;
    case 3:
        attestation.resize(provider.ConsumeIntegralInRange<size_t>(0, attestation.size() - 1));
        management.resize(provider.ConsumeIntegralInRange<size_t>(0, management.size() - 1));
        attestation_stands = management_stands = false;
        break;
    case 4:
        height = provider.ConsumeIntegral<int32_t>();
        attestation_stands = height == made.height;
        break;
    case 5:
        block.begin()[provider.ConsumeIntegralInRange<size_t>(0, 31)] ^= 1;
        msg.begin()[provider.ConsumeIntegralInRange<size_t>(0, 31)] ^= 1;
        attestation_stands = management_stands = false;
        break;
    case 6:
        // The chain is in the attestation's message and, for XMSS, in the key
        chain_id.begin()[provider.ConsumeIntegralInRange<size_t>(0, 31)] ^= 1;
        attestation_stands = false;
        bound = !xmss_key;
        break;
    case 7:
        // An XMSS key commits to its start height, and a key of the other scheme has none. The
        // management key signs for itself: what it is good for is the caller's to bind.
        start_height = provider.ConsumeIntegral<int32_t>();
        if (start_height != made.key.StartHeight()) {
            attestation_stands = bound = false;
            management_stands = xmss_key && start_height >= 0;
        }
        break;
    case 8: {
        // One byte of the public key. An XMSS key is OID | root | SEED | management key. SEED
        // commits to the start height and the management key, not to the tree: a key with
        // another root or another tree height is bound and signs nothing that was signed.
        const size_t at{provider.ConsumeIntegralInRange<size_t>(0, pubkey.size() - 1)};
        pubkey[at] ^= provider.ConsumeIntegralInRange<uint8_t>(1, 255);
        const bool well_formed{IsWellFormedPubKey(made.key.GetScheme(), pubkey)};
        const bool tree{xmss_key && at < xmss::OID_SIZE + xmss::HASH_SIZE};
        const bool management_part{xmss_key && at >= pubkey.size() - XmssManagementPart(pubkey).size()};
        bound = well_formed && (!xmss_key || tree);
        attestation_stands = false;
        management_stands = well_formed && xmss_key && !management_part;
        break;
    }
    default:
        scheme = provider.ConsumeIntegral<uint8_t>();
        if (scheme != made.key.SchemeByte()) attestation_stands = management_stands = bound = false;
        break;
    }

    const CAttestationKey key{scheme, start_height, pubkey};
    TouchKey(key);
    assert(key.IsBoundTo(chain_id) == bound);
    // An attestation verifies only under a key that is bound, whatever the signature
    assert(VerifyAttestation(key, chain_id, height, block, attestation) == (attestation_stands && bound));
    assert(VerifyManagement(key, msg, management) == management_stands);
    // One kind of signature is never another: the messages are of different domains
    assert(!VerifyAttestation(key, chain_id, height, block, management));
    assert(!VerifyManagement(key, msg, attestation));
}
} // namespace

FUZZ_TARGET(pqattest_deserialize)
{
    if (buffer.empty()) return;
    const uint8_t which{buffer[0]};
    const auto data{buffer.subspan(1)};
    switch (which % 8) {
    case 0:
        if (const auto key{ReadCanonical<CAttestationKey>(data)}) TouchKey(*key);
        break;
    case 1:
        if (const auto set{ReadCanonical<CAttestationKeySet>(data)}) {
            assert(set->size() <= CAttestationKeySet::MAX_KEYS);
            for (const auto& key : set->Keys()) {
                TouchKey(*key);
                assert(set->Get(key->SchemeByte()) == key.get());
            }
            (void)set->ToJson();
        }
        break;
    case 2:
        if (const auto attestation{ReadCanonical<CAttestation>(data)}) {
            assert(attestation->vchSig.size() <= MAX_SIGNATURE_SIZE);
            (void)attestation->GetHash();
            (void)attestation->GetInvId();
            (void)attestation->ToString();
        }
        break;
    case 3:
        if (const auto cert{ReadCanonical<CChainLockCert>(data)}) {
            assert(cert->signers.size() <= static_cast<size_t>(Consensus::MAX_PQ_QUORUM_SIZE));
            assert(cert->sigs.size() == cert->CountSigners());
            assert(::GetSerializeSize(*cert) <= MaxCertificateSize(Consensus::MAX_PQ_QUORUM_SIZE));
            (void)cert->GetHash();
            (void)cert->GetInvId();
            (void)cert->ToJson();
        }
        break;
    case 4: {
        DataStream stream{data};
        CProUpAttTx payload;
        try {
            stream >> payload;
        } catch (const std::ios_base::failure&) {
            break;
        }
        TxValidationState state;
        if (payload.IsTriviallyValid(state)) {
            assert(payload.key.IsWellFormed());
            assert(payload.vchPopSig.size() ==
                   (payload.authType == CProUpAttTx::AUTH_EXIT ? 0 : ManagementSignatureSize(payload.key.GetScheme())));
            assert((payload.nAuthExpiry == 0) == (payload.authType == CProUpAttTx::AUTH_OPERATOR));
        }
        (void)payload.ToString();
        (void)payload.ToJson();
        (void)::SerializeSigHash(payload);
        (void)payload.KeyAuthHash(uint256::ONE);
        break;
    }
    case 5:
        if (const auto registration{ReadCanonical<Registration>(data)}) TouchKey(registration->key);
        break;
    case 6: {
        // A simplified masternode list entry as a peer below the keyed form gets it: without
        // the keys, and under a version field that does not say there are any
        DataStream stream{data};
        CSimplifiedMNListEntry entry;
        try {
            stream >> ProtocolSerParams::Network(PROTOCOL_VERSION)(entry);
        } catch (const std::exception&) {
            break;
        }
        const auto older{ProtocolSerParams::Network(SMNLE_ATTESTATION_KEYS_PROTO_VERSION - 1)};
        DataStream written{};
        written << older(entry);
        CSimplifiedMNListEntry reread;
        written >> older(reread);
        assert(written.empty());
        assert(reread.attKeys.empty());
        break;
    }
    case 7: {
        // A simplified masternode list entry as a peer sends it, with the keys it names by id
        DataStream stream{data};
        CSimplifiedMNListEntry entry;
        const auto network{ProtocolSerParams::Network(PROTOCOL_VERSION)};
        try {
            stream >> network(entry);
        } catch (const std::exception&) {
            break;
        }
        assert(entry.attKeys.size() <= CAttestationKeySet::MAX_KEYS);
        DataStream again{};
        again << network(entry);
        CSimplifiedMNListEntry reread;
        again >> network(reread);
        assert(reread.attKeys == entry.attKeys);
        (void)entry.CalcHash();
        break;
    }
    }
}

FUZZ_TARGET(pqattest_verify, .init = initialize_pqattest_verify)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    switch (provider.ConsumeIntegralInRange<int>(0, 2)) {
    case 0:
        break;
    case 1:
        VerifyDamaged(provider);
        return;
    default:
        VerifyOwnKey(provider);
        return;
    }
    const uint256 msg{ConsumeUInt256(provider)};
    const Span<const uint8_t> msg_bytes{msg.begin(), msg.size()};
    const int32_t height{provider.ConsumeIntegral<int32_t>()};
    const int32_t start_height{provider.ConsumeIntegral<int32_t>()};
    const uint8_t scheme{provider.ConsumeIntegral<uint8_t>()};

    // A public key that is sometimes exactly the right shape, so that verification gets past the length checks
    std::vector<uint8_t> pubkey;
    switch (provider.ConsumeIntegralInRange<int>(0, 2)) {
    case 0:
        pubkey = provider.ConsumeBytes<uint8_t>(mldsa65::PUBKEY_SIZE);
        pubkey.resize(mldsa65::PUBKEY_SIZE);
        break;
    case 1:
        pubkey = provider.ConsumeBytes<uint8_t>(XMSS_SCHEME_PUBKEY_SIZE);
        pubkey.resize(XMSS_SCHEME_PUBKEY_SIZE);
        pubkey[0] = pubkey[1] = pubkey[2] = 0;
        pubkey[3] = 1 + pubkey[3] % 3;
        break;
    default:
        pubkey = ConsumeRandomLengthByteVector(provider, MAX_PUBKEY_SIZE + 8);
        break;
    }
    std::vector<uint8_t> sig;
    switch (provider.ConsumeIntegralInRange<int>(0, 5)) {
    case 0:
        sig.resize(mldsa65::SIG_SIZE);
        break;
    case 1:
    case 2:
    case 3:
        sig.resize(xmss::SigSize(provider.PickValueInArray({10, 16, 20})));
        break;
    case 4:
        sig.resize(slhdsa::SIG_SIZE);
        break;
    default:
        sig.resize(provider.ConsumeIntegralInRange<size_t>(0, MAX_SIGNATURE_SIZE + 8));
        break;
    }
    const auto sig_bytes{provider.ConsumeBytes<uint8_t>(sig.size())};
    std::copy(sig_bytes.begin(), sig_bytes.end(), sig.begin());

    const Span<const uint8_t> context{reinterpret_cast<const uint8_t*>(MLDSA_CONTEXT.data()), MLDSA_CONTEXT.size()};
    (void)mldsa65::Verify(pubkey, msg_bytes, context, sig);
    (void)xmss::Verify(XmssAttestationPart(pubkey), msg_bytes, sig);
    (void)xmss::Verify(pubkey, msg_bytes, sig);
    (void)slhdsa::Verify(XmssManagementPart(pubkey), msg_bytes, context, sig);
    (void)xmss::LeafIndex(sig);
    (void)xmss::HeightFromPubKey(pubkey);
    (void)IsWellFormedPubKey(Scheme::MLDSA65, pubkey);
    (void)IsWellFormedPubKey(Scheme::XMSS, pubkey);

    const CAttestationKey key{scheme, start_height, pubkey};
    TouchKey(key);
    (void)key.IsBoundTo(CHAIN_ID);
    // No signature made of fuzz input verifies under a key made of fuzz input.
    assert(!VerifyAttestation(key, CHAIN_ID, height, msg, sig));
    assert(!VerifyManagement(key, msg, sig));
    assert(!VerifyDomainSignature(key, msg, sig));
}

FUZZ_TARGET(pqattest_certificate)
{
    const TestQuorum& test{GetTestQuorum()};
    FuzzedDataProvider provider{buffer.data(), buffer.size()};

    CChainLockCert cert;
    if (provider.ConsumeBool()) {
        // Start from a valid certificate and let the input damage it
        cert.scheme = test.quorum.scheme;
        cert.nHeight = TestQuorum::HEIGHT;
        cert.blockHash = test.block;
        cert.signers.assign(3, false);
        for (size_t i = 0; i < 3; ++i) {
            if (!provider.ConsumeBool()) continue;
            cert.signers[i] = true;
            cert.sigs.push_back(test.sigs[provider.ConsumeBool() ? i : provider.ConsumeIntegralInRange<size_t>(0, 2)]);
        }
        if (provider.ConsumeBool()) cert.nHeight = provider.ConsumeIntegral<int32_t>();
        if (provider.ConsumeBool()) cert.scheme = provider.ConsumeIntegral<uint8_t>();
        if (provider.ConsumeBool()) cert.blockHash = ConsumeUInt256(provider);
        if (provider.ConsumeBool() && !cert.sigs.empty()) {
            auto& sig{cert.sigs[provider.ConsumeIntegralInRange<size_t>(0, cert.sigs.size() - 1)]};
            if (provider.ConsumeBool()) {
                sig.resize(provider.ConsumeIntegralInRange<size_t>(0, MAX_SIGNATURE_SIZE));
            } else if (!sig.empty()) {
                sig[provider.ConsumeIntegralInRange<size_t>(0, sig.size() - 1)] ^=
                    provider.ConsumeIntegralInRange<uint8_t>(1, 255);
            }
        }
        if (provider.ConsumeBool()) cert.signers.resize(provider.ConsumeIntegralInRange<size_t>(0, 8));
        if (provider.ConsumeBool()) cert.sigs.resize(provider.ConsumeIntegralInRange<size_t>(0, 4));
    } else {
        const auto read{ReadCanonical<CChainLockCert>(provider.ConsumeRemainingBytes<uint8_t>())};
        if (!read) return;
        cert = *read;
    }

    const CertError result{VerifyCertificate(cert, test.quorum, CHAIN_ID)};
    (void)CertErrorString(result);
    if (result == CertError::OK) {
        // Only the real signatures of the claimed members on the real block pass.
        assert(cert.scheme == test.quorum.scheme && cert.nHeight == TestQuorum::HEIGHT && cert.blockHash == test.block);
        assert(cert.signers.size() == 3 && cert.CountSigners() >= 2);
        size_t index{0};
        for (size_t i = 0; i < 3; ++i) {
            if (cert.signers[i]) assert(cert.sigs[index++] == test.sigs[i]);
        }
    }

    CAttestation attestation;
    attestation.nHeight = cert.nHeight;
    attestation.blockHash = cert.blockHash;
    attestation.scheme = cert.scheme;
    attestation.proTxHash = uint256{static_cast<uint8_t>(1 + (buffer.size() % 4))};
    if (!cert.sigs.empty()) attestation.vchSig = cert.sigs[0];
    int member{-1};
    if (VerifyAttestationMessage(attestation, test.quorum, CHAIN_ID, member) == CertError::OK) {
        assert(member >= 0 && member < 3 && attestation.vchSig == test.sigs[member]);
    } else {
        assert(member == -1);
    }
}

FUZZ_TARGET(pqattest_signer_files)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const bool fix_checksums{provider.ConsumeBool()};
    const uint256 key_id{uint256S("1d")};

    if (provider.ConsumeBool()) {
        std::vector<uint8_t> data{ConsumeRandomLengthByteVector(provider, 4096)};
        if (fix_checksums && data.size() >= 4) {
            const auto check{keyfile::Checksum(Span<const uint8_t>{data}.first(data.size() - 4))};
            std::copy(check.begin(), check.end(), data.end() - 4);
        }
        std::string error;
        const auto key{keyfile::ParseKeyFile(data, error)};
        if (key) {
            assert(error.empty());
            assert(key->scheme == Scheme::XMSS
                       ? key->seed.size() == xmss::SEED_SIZE && key->management_seed.size() == slhdsa::SEED_SIZE
                       : key->seed.size() == mldsa65::SEED_SIZE && key->management_seed.empty());
            assert(IsWellFormedPubKey(key->scheme, key->pubkey));
            assert((CAttestationKey{static_cast<uint8_t>(key->scheme), key->start_height, key->pubkey}.IsWellFormed()));
        } else {
            assert(!error.empty());
        }
        return;
    }

    std::vector<uint8_t> data;
    const bool own_header{provider.ConsumeBool()};
    if (own_header) {
        data = {'P', 'Q', 'J', '2'};
        data.insert(data.end(), key_id.begin(), key_id.end());
    }
    LIMITED_WHILE(provider.remaining_bytes() > 0, 2000)
    {
        if (provider.ConsumeBool()) {
            keyfile::JournalRecord record;
            record.type = provider.ConsumeIntegralInRange<uint8_t>(0, 4);
            record.height = provider.ConsumeIntegral<int32_t>();
            record.msg = ConsumeUInt256(provider);
            auto bytes{keyfile::EncodeJournalRecord(record)};
            if (!fix_checksums) bytes[provider.ConsumeIntegralInRange<size_t>(0, bytes.size() - 1)] ^= 1;
            data.insert(data.end(), bytes.begin(), bytes.end());
        } else {
            const auto raw{ConsumeRandomLengthByteVector(provider, 100)};
            data.insert(data.end(), raw.begin(), raw.end());
        }
    }
    const keyfile::Journal journal{keyfile::ParseJournal(data, key_id)};
    switch (journal.state) {
    case keyfile::JournalState::NOT_OURS:
        assert(journal.records.empty() && journal.valid_size == 0);
        break;
    case keyfile::JournalState::USABLE: {
        assert(journal.valid_size == keyfile::JOURNAL_HEADER_SIZE + journal.records.size() * keyfile::JOURNAL_RECORD_SIZE);
        assert(journal.valid_size <= data.size());
        // What follows the intact records is at most one record that was being written
        assert(data.size() - journal.valid_size <= keyfile::JOURNAL_RECORD_SIZE);
        // What a repaired journal reads back is exactly what was kept
        const keyfile::Journal again{keyfile::ParseJournal(Span<const uint8_t>{data}.first(journal.valid_size), key_id)};
        assert(again.state == keyfile::JournalState::USABLE && again.records.size() == journal.records.size());
        break;
    }
    case keyfile::JournalState::DAMAGED:
        assert(data.size() - journal.valid_size >= keyfile::JOURNAL_RECORD_SIZE);
        break;
    }
    for (const auto& record : journal.records) {
        assert(record.type >= SigningKey::RECORD_ATTESTATION && record.type <= SigningKey::RECORD_TYPE_LAST);
    }
    // The journal of one key is never read as that of another
    if (own_header) assert(keyfile::ParseJournal(data, uint256S("1e")).state == keyfile::JournalState::NOT_OURS);
}
