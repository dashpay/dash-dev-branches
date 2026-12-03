// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls24/bls24.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <evo/assetlocktx.h>
#include <evo/bls24keytx.h>
#include <evo/cbtx.h>
#include <evo/dmnstate.h>
#include <evo/mnhftx.h>
#include <evo/smldiff.h>
#include <instantsend/lock.h>
#include <llmq/commitment.h>
#include <llmq/dkgmessages.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <node/protocol_version.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <array>
#include <cassert>
#include <vector>

namespace {
/**
 * What decoding promises of any bytes: an accepted encoding is that of infinity or of a point of
 * the subgroup, it is the only encoding of that point, and a point of the curve that is refused
 * is outside of the subgroup. The subgroup is tested here by its definition, which is not the
 * test the decoder runs.
 */
template <typename Point, size_t SIZE>
void CheckDecoding(Span<const uint8_t> buffer)
{
    Point point;
    const bool accepted{point.Decode(buffer)};
    if (accepted) {
        assert(buffer.size() == SIZE);
        std::array<uint8_t, SIZE> encoded;
        point.Encode(encoded.data());
        assert(std::equal(buffer.begin(), buffer.end(), encoded.begin()));
        assert(point.IsInfinity() || bls24::InSubgroupByOrder(point));
        Point again;
        assert(again.Decode(encoded) && again == point);
        return;
    }
    assert(point.IsInfinity());
    Point any;
    if (bls24::DecodeAnyCurvePoint(any, buffer) && !any.IsInfinity()) {
        assert(!bls24::InSubgroupByOrder(any));
    }
}

template <typename Object, typename Scheme>
void CheckWrapper(Span<const uint8_t> buffer, Scheme scheme)
{
    DataStream stream{buffer};
    Object object;
    try {
        object.Unserialize(stream, scheme);
    } catch (const std::ios_base::failure&) {
        assert(!object.IsValid());
        return;
    }
    // What was read is either not set, from zeros, or is written back as the bytes it came from
    const auto consumed{buffer.first(Object::SizeFor(scheme))};
    const std::vector<uint8_t> written{object.ToByteVector(scheme)};
    assert(std::equal(consumed.begin(), consumed.end(), written.begin(), written.end()));
    assert(object.IsValid() == object.IsBls24());
    if (object.IsValid()) {
        DataStream out{};
        out << object;
        assert(out.size() == Object::SizeFor(scheme));
        Object copy;
        copy.SetBytes(written, scheme);
        assert(copy == object);
    }
}
/**
 * What reading promises of any bytes for a structure that carries keys or signatures of either
 * curve: it fails with the stream's exception or gives an object that is written and read back
 * as the same bytes.
 */
template <typename T, typename Read, typename Write>
void CheckStructure(Span<const uint8_t> buffer, Read&& read, Write&& write)
{
    T obj;
    try {
        DataStream stream{buffer};
        read(stream, obj);
    } catch (const std::ios_base::failure&) {
        return;
    }
    DataStream written{};
    write(written, obj);
    T again;
    DataStream stream{written};
    read(stream, again);
    assert(stream.empty());
    DataStream rewritten{};
    write(rewritten, again);
    assert(std::equal(written.begin(), written.end(), rewritten.begin(), rewritten.end()));
}

template <typename T>
void CheckStructure(Span<const uint8_t> buffer)
{
    CheckStructure<T>(buffer, [](DataStream& s, T& obj) { s >> obj; }, [](DataStream& s, const T& obj) { s << obj; });
}

//! The curve is off on a network that has not configured it: these targets are about it being on
void initialize_bls24() { bls24::SetEnabled(true); }
void initialize_bls24_structures()
{
    SelectParams(ChainType::REGTEST);
    initialize_bls24();
}
} // namespace

FUZZ_TARGET(bls24_structures_deserialize, .init = initialize_bls24_structures)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const auto which{provider.ConsumeIntegralInRange<int>(0, 17)};
    const std::vector<uint8_t> bytes{provider.ConsumeRemainingBytes<uint8_t>()};
    switch (which) {
    case 0: CheckStructure<chainlock::ChainLockSig>(bytes); break;
    case 1:
        // the form of the clsigbls24 message
        CheckStructure<chainlock::ChainLockSig>(
            bytes, [](DataStream& s, chainlock::ChainLockSig& obj) { obj.UnserializeWithScheme(s); },
            [](DataStream& s, const chainlock::ChainLockSig& obj) { s << obj; });
        break;
    case 2: CheckStructure<CCbTx>(bytes); break;
    case 3: CheckStructure<instantsend::InstantSendLock>(bytes); break;
    case 4: CheckStructure<MNHFTxPayload>(bytes); break;
    case 5: CheckStructure<CAssetUnlockPayload>(bytes); break;
    case 6: CheckStructure<CProUpBls24Tx>(bytes); break;
    case 7: CheckStructure<llmq::CFinalCommitment>(bytes); break;
    case 8: CheckStructure<llmq::CDKGContribution>(bytes); break;
    case 9: CheckStructure<llmq::CDKGComplaint>(bytes); break;
    case 10: CheckStructure<llmq::CDKGJustification>(bytes); break;
    case 11: CheckStructure<llmq::CDKGPrematureCommitment>(bytes); break;
    case 12: CheckStructure<llmq::CSigShare>(bytes); break;
    case 13: CheckStructure<llmq::CRecoveredSig>(bytes); break;
    case 14:
    case 17: {
        // the message a batch comes in names the curve of its shares: qbsigs or qbsigs24
        const BLSScheme scheme{which == 14 ? BLSScheme::Basic : BLSScheme::Bls24};
        CheckStructure<llmq::CBatchedSigShares>(
            bytes, [&](DataStream& s, llmq::CBatchedSigShares& obj) { obj.scheme = scheme; s >> obj; },
            [](DataStream& s, const llmq::CBatchedSigShares& obj) { s << obj; });
        break;
    }
    case 15: CheckStructure<CDeterministicMNState>(bytes); break;
    case 16: {
        const auto params{ProtocolSerParams::Network(PROTOCOL_VERSION)};
        CheckStructure<CSimplifiedMNListDiff>(
            bytes, [&](DataStream& s, CSimplifiedMNListDiff& obj) { s >> params(obj); },
            [&](DataStream& s, const CSimplifiedMNListDiff& obj) { s << params(obj); });
        break;
    }
    }
}

FUZZ_TARGET(bls24_decode_g1, .init = initialize_bls24) { CheckDecoding<bls24::G1, bls24::G1_SIZE>(buffer); }

FUZZ_TARGET(bls24_decode_g2, .init = initialize_bls24) { CheckDecoding<bls24::G2, bls24::G2_SIZE>(buffer); }

FUZZ_TARGET(bls24_objects_deserialize, .init = initialize_bls24)
{
    CheckWrapper<CBLSPublicKey>(buffer, BLSScheme::Bls24);
    CheckWrapper<CBLSSignature>(buffer, BLSScheme::Bls24);
    CheckWrapper<CBLSSecretKey>(buffer, BLSCurve::Bls24_509);

    // The lazy form of a signature accepts any bytes and decodes them to the same result
    DataStream stream{buffer};
    CBLSLazySignature lazy;
    try {
        lazy.Unserialize(stream, BLSScheme::Bls24);
    } catch (const std::ios_base::failure&) {
        return;
    }
    CBLSSignature direct;
    direct.SetBytes(buffer.first(CBLSSignature::SizeFor(BLSScheme::Bls24)), BLSScheme::Bls24);
    assert(lazy.Get().IsValid() == direct.IsValid());
    if (direct.IsValid()) assert(lazy.Get() == direct);
}

FUZZ_TARGET(bls24_verify, .init = initialize_bls24)
{
    // A public key, a signature and a message, all from the input: verification of whatever
    // decodes must give an answer, and the same one each time.
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const std::vector<uint8_t> pk_bytes{provider.ConsumeBytes<uint8_t>(bls24::G2_SIZE)};
    const std::vector<uint8_t> sig_bytes{provider.ConsumeBytes<uint8_t>(bls24::G1_SIZE)};
    const uint256 hash{ConsumeUInt256(provider)};

    CBLSPublicKey pk;
    CBLSSignature sig;
    pk.SetBytes(pk_bytes, BLSScheme::Bls24);
    sig.SetBytes(sig_bytes, BLSScheme::Bls24);
    const bool valid{sig.VerifyInsecure(pk, hash)};
    assert(!valid || (pk.IsValid() && sig.IsValid()));
    assert(valid == sig.VerifyInsecure(pk, hash));
    std::vector<CBLSPublicKey> pks{pk};
    std::vector<uint256> hashes{hash};
    if (sig.IsValid() && pk.IsValid()) {
        assert(valid == sig.VerifyInsecureAggregated(pks, hashes));
        (void)sig.VerifySecureAggregated(pks, hash);
        (void)sig.VerifyPossession(pk, hash);
    }
}
