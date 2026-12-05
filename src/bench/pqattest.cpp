// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <chainparams.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/netinfo.h>
#include <evo/specialtx.h>
#include <hash.h>
#include <pqattest/attkey.h>
#include <pqattest/certificate.h>
#include <pqattest/pqsig.h>
#include <pqattest/protx.h>
#include <pqattest/protx_check.h>
#include <pqattest/quorum.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <support/allocators/secure.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <limits>
#include <memory>
#include <string>
#include <vector>

using namespace pqattest;

namespace {
const uint256 CHAIN_ID{uint256S("be7c")};
const uint256 BLOCK{uint256S("b10c")};
constexpr int HEIGHT{1000};
constexpr int CYCLE{984};

Span<const uint8_t> HashBytes(const uint256& hash) { return {hash.begin(), hash.size()}; }
Span<const uint8_t> Context() { return {reinterpret_cast<const uint8_t*>(MLDSA_CONTEXT.data()), MLDSA_CONTEXT.size()}; }

struct MldsaKey {
    std::vector<uint8_t> pubkey;
    SecureVector seckey;
};

MldsaKey MakeMldsaKey(uint32_t n)
{
    std::array<uint8_t, mldsa65::SEED_SIZE> seed{};
    WriteLE32(seed.data(), n);
    MldsaKey key;
    const bool ok{mldsa65::KeyGen(seed, key.pubkey, key.seckey)};
    assert(ok);
    return key;
}

std::vector<uint8_t> MldsaSign(const MldsaKey& key, const uint256& msg)
{
    const std::array<uint8_t, mldsa65::RND_SIZE> rnd{};
    std::vector<uint8_t> sig;
    const bool ok{mldsa65::Sign(key.seckey, HashBytes(msg), Context(), rnd, sig)};
    assert(ok);
    return sig;
}

struct XmssKey {
    int height;
    std::vector<uint8_t> seed;
    std::vector<uint8_t> nodes;
    std::vector<uint8_t> pubkey;

    //! The management key of every key here: no attestation looks at it, the key's SEED names it
    static std::vector<uint8_t> Management() { return std::vector<uint8_t>(slhdsa::PUBKEY_SIZE, 0x6b); }

    /** As a signer makes it: the public SEED, the last third of the seed, commits to the chain,
     *  the start height and the management key. An attestation verifies under no other key. */
    explicit XmssKey(int height_in, int threads, int32_t start_height = 0) :
        height{height_in},
        seed(xmss::SEED_SIZE, 0x5a)
    {
        const uint256 public_seed{XmssPublicSeed(CHAIN_ID, start_height, Management())};
        std::copy(public_seed.begin(), public_seed.end(), seed.end() - xmss::HASH_SIZE);
        const bool ok{xmss::BuildTree(height, seed, threads, nodes)};
        assert(ok);
        const uint8_t* const root{nodes.data() + xmss::NodeOffset(height, height, 0) * xmss::HASH_SIZE};
        pubkey = xmss::MakePubKey(height, seed, Span{root, xmss::HASH_SIZE});
    }

    //! The key as it is registered: followed by a management key, which no attestation looks at
    [[nodiscard]] std::vector<uint8_t> SchemeKey() const
    {
        std::vector<uint8_t> scheme_key{pubkey};
        const auto management{Management()};
        scheme_key.insert(scheme_key.end(), management.begin(), management.end());
        return scheme_key;
    }

    std::vector<uint8_t> Sign(uint32_t leaf, const uint256& msg) const
    {
        const xmss::NodeReader reader{[this](int level, uint32_t index, Span<uint8_t> out) {
            const uint8_t* const node{nodes.data() + xmss::NodeOffset(height, level, index) * xmss::HASH_SIZE};
            std::copy(node, node + xmss::HASH_SIZE, out.begin());
            return true;
        }};
        std::vector<uint8_t> sig;
        const bool ok{xmss::Sign(height, seed, reader, leaf, HashBytes(msg), sig)};
        assert(ok);
        return sig;
    }
};

Quorum MakeQuorum(Scheme scheme, int size, int threshold, const std::vector<CAttestationKey>& keys)
{
    Quorum quorum;
    quorum.params =
        Consensus::PQQuorumParams{Consensus::LLMQType::LLMQ_PQ_TEST, "bench", size, threshold, 24, 1, false};
    quorum.scheme = static_cast<uint8_t>(scheme);
    quorum.cycleHeight = CYCLE;
    for (int i = 0; i < size; ++i) {
        auto dmn{std::make_shared<CDeterministicMN>(i)};
        dmn->proTxHash = (HashWriter{} << i).GetHash();
        dmn->pdmnState = std::make_shared<CDeterministicMNState>();
        quorum.members.push_back({dmn, std::make_shared<const CAttestationKey>(keys[i % keys.size()])});
    }
    return quorum;
}

void MldsaKeyGen(benchmark::Bench& bench)
{
    uint32_t n{0};
    bench.run([&] {
        const MldsaKey key{MakeMldsaKey(n++)};
        ankerl::nanobench::doNotOptimizeAway(key.pubkey.data());
    });
}

void MldsaSignBench(benchmark::Bench& bench)
{
    const MldsaKey key{MakeMldsaKey(1)};
    uint32_t n{0};
    // The number of rejection rounds, and with it the time, depends on the message.
    bench.minEpochIterations(200).run([&] {
        const auto sig{MldsaSign(key, (HashWriter{} << n++).GetHash())};
        ankerl::nanobench::doNotOptimizeAway(sig.data());
    });
}

void MldsaVerifyBench(benchmark::Bench& bench)
{
    const MldsaKey key{MakeMldsaKey(1)};
    const auto sig{MldsaSign(key, BLOCK)};
    bench.run([&] {
        const bool ok{mldsa65::Verify(key.pubkey, HashBytes(BLOCK), Context(), sig)};
        assert(ok);
    });
}

struct SlhDsaKey {
    std::vector<uint8_t> pubkey;
    SecureVector seckey;
};

SlhDsaKey MakeSlhDsaKey(uint32_t n)
{
    std::vector<uint8_t> seed(slhdsa::SEED_SIZE, 0x3c);
    WriteLE32(seed.data(), n);
    SlhDsaKey key;
    const bool ok{slhdsa::KeyGen(seed, key.pubkey, key.seckey)};
    assert(ok);
    return key;
}

void SlhDsaKeyGen(benchmark::Bench& bench)
{
    uint32_t n{0};
    bench.run([&] {
        const SlhDsaKey key{MakeSlhDsaKey(n++)};
        ankerl::nanobench::doNotOptimizeAway(key.pubkey.data());
    });
}

/** What a registration, a rotation or an exit of an XMSS key costs its holder */
void SlhDsaSignBench(benchmark::Bench& bench)
{
    const SlhDsaKey key{MakeSlhDsaKey(1)};
    uint32_t n{0};
    bench.epochs(3).epochIterations(1).run([&] {
        std::vector<uint8_t> sig;
        const uint256 msg{(HashWriter{} << n++).GetHash()};
        const bool ok{slhdsa::Sign(key.seckey, HashBytes(msg), Context(), {}, sig)};
        assert(ok);
        ankerl::nanobench::doNotOptimizeAway(sig.data());
    });
}

/** What each of the one or two management signatures of a ProUpAttTx costs every node */
void SlhDsaVerifyBench(benchmark::Bench& bench)
{
    const SlhDsaKey key{MakeSlhDsaKey(1)};
    std::vector<uint8_t> sig;
    const bool signed_ok{slhdsa::Sign(key.seckey, HashBytes(BLOCK), Context(), {}, sig)};
    assert(signed_ok);
    bench.run([&] {
        const bool ok{slhdsa::Verify(key.pubkey, HashBytes(BLOCK), Context(), sig)};
        assert(ok);
    });
}

void XmssKeyGen(benchmark::Bench& bench, int height)
{
    // One thread: this is the CPU time of the tree, which threads only divide.
    bench.epochs(1).epochIterations(1).run([&] {
        const XmssKey key{height, /*threads=*/1};
        ankerl::nanobench::doNotOptimizeAway(key.pubkey.data());
    });
}

void XmssSign(benchmark::Bench& bench, int height)
{
    const XmssKey key{height, /*threads=*/4};
    uint32_t leaf{0};
    bench.run([&] {
        const auto sig{key.Sign(leaf, BLOCK)};
        leaf = (leaf + 1) % 512;
        ankerl::nanobench::doNotOptimizeAway(sig.data());
    });
}

/** Verification walks the same hash chains whether or not the signature is valid, and
 *  compares the root last. So the taller trees are measured with a signature that is not
 *  valid, which spares computing their keys. */
void XmssVerify(benchmark::Bench& bench, int height)
{
    std::vector<uint8_t> pubkey, sig;
    bool expect{false};
    if (height == 10) {
        const XmssKey key{height, /*threads=*/4};
        pubkey = key.pubkey;
        sig = key.Sign(0, BLOCK);
        expect = true;
    } else {
        pubkey = xmss::MakePubKey(height, std::vector<uint8_t>(xmss::SEED_SIZE, 0x5a), std::vector<uint8_t>(32, 0x11));
        sig.assign(xmss::SigSize(height), 0x33);
        sig[0] = 0;
        sig[1] = 0;
    }
    bench.run([&] {
        const bool ok{xmss::Verify(pubkey, HashBytes(BLOCK), sig)};
        assert(ok == expect);
    });
}

void CertVerifyMldsa(benchmark::Bench& bench, int size, int threshold)
{
    std::vector<MldsaKey> secrets;
    std::vector<CAttestationKey> keys;
    for (int i = 0; i < size; ++i) {
        secrets.push_back(MakeMldsaKey(i));
        keys.emplace_back(static_cast<uint8_t>(Scheme::MLDSA65), 0, secrets.back().pubkey);
    }
    const Quorum quorum{MakeQuorum(Scheme::MLDSA65, size, threshold, keys)};
    CChainLockCert cert;
    cert.scheme = quorum.scheme;
    cert.nHeight = HEIGHT;
    cert.blockHash = BLOCK;
    cert.signers.assign(size, false);
    const uint256 msg{AttestationHash(CHAIN_ID, HEIGHT, BLOCK)};
    for (int i = 0; i < threshold; ++i) {
        cert.signers[i] = true;
        cert.sigs.push_back(MldsaSign(secrets[i], msg));
    }
    bench.run([&] {
        const CertError result{VerifyCertificate(cert, quorum, CHAIN_ID)};
        assert(result == CertError::OK);
    });
}

/** Every member holds the same XMSS key here: the verifier does not notice, it checks each
 *  signature on its own, and one tree is computed instead of a hundred. */
void CertVerifyXmss(benchmark::Bench& bench, int size, int threshold)
{
    const XmssKey key{10, /*threads=*/4, /*start_height=*/CYCLE};
    const CAttestationKey registered{static_cast<uint8_t>(Scheme::XMSS), CYCLE, key.SchemeKey()};
    assert(registered.IsBoundTo(CHAIN_ID));
    const Quorum quorum{MakeQuorum(Scheme::XMSS, size, threshold, {registered})};
    CChainLockCert cert;
    cert.scheme = quorum.scheme;
    cert.nHeight = HEIGHT;
    cert.blockHash = BLOCK;
    cert.signers.assign(size, false);
    const auto sig{key.Sign(*registered.LeafForHeight(HEIGHT), AttestationHash(CHAIN_ID, HEIGHT, BLOCK))};
    for (int i = 0; i < threshold; ++i) {
        cert.signers[i] = true;
        cert.sigs.push_back(sig);
    }
    bench.run([&] {
        const CertError result{VerifyCertificate(cert, quorum, CHAIN_ID)};
        assert(result == CertError::OK);
    });
}

CAttestationKey ListKey(Scheme scheme, uint32_t n)
{
    std::vector<uint8_t> pubkey(scheme == Scheme::XMSS ? XMSS_SCHEME_PUBKEY_SIZE : mldsa65::PUBKEY_SIZE, 0x22);
    if (scheme == Scheme::XMSS) {
        pubkey[0] = pubkey[1] = pubkey[2] = 0;
        pubkey[3] = 3;
    }
    WriteLE32(pubkey.data() + 8, n);
    return CAttestationKey{static_cast<uint8_t>(scheme), 0, pubkey};
}

CDeterministicMNList ListWithKeys(Scheme scheme, int masternodes, bool both_slots = false)
{
    CDeterministicMNList list;
    for (int i = 0; i < masternodes; ++i) {
        const uint256 protx{(HashWriter{} << std::string{"bench"} << i).GetHash()};
        auto state{std::make_shared<CDeterministicMNState>()};
        state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
        WriteLE32(state->keyIDOwner.begin(), i + 1);
        state->UpdateConfirmedHash(protx, (HashWriter{} << protx).GetHash());
        state->attKeys.Set(ListKey(scheme, i), 0);
        if (both_slots) state->attKeys.Set(ListKey(scheme == Scheme::XMSS ? Scheme::MLDSA65 : Scheme::XMSS, i), 0);
        auto mn{std::make_shared<CDeterministicMN>(i)};
        mn->proTxHash = protx;
        mn->collateralOutpoint = COutPoint{protx, 0};
        mn->pdmnState = state;
        list.AddMN(mn);
    }
    return list;
}

//! The whole list as it is stored every 576 blocks
void StoreList(benchmark::Bench& bench, Scheme scheme, int masternodes)
{
    const CDeterministicMNList list{ListWithKeys(scheme, masternodes)};
    bench.minEpochIterations(20).run([&] {
        DataStream stream{};
        stream << list;
        assert(!stream.empty());
    });
}

/** What a node does with its pending attestation key updates when a block is connected, at
 *  the most there can be: every slot of every masternode has a replacement by its key waiting.
 *  No signature is verified. `indexed`: with one walk of the list for all of them, as the node
 *  does it; otherwise with a walk for each. */
void RecheckPending(benchmark::Bench& bench, int masternodes, bool indexed)
{
    const auto testing_setup{MakeNoLogFileContext<const BasicTestingSetup>(ChainType::REGTEST)};
    const Consensus::Params& params{Params().GetConsensus()};
    const uint256 chain_id{ChainId(params)};
    const CDeterministicMNList list{ListWithKeys(Scheme::XMSS, masternodes, /*both_slots=*/true)};
    std::vector<CTransactionRef> pending;
    size_t payload_bytes{0};
    list.ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) {
        for (const Scheme scheme : {Scheme::MLDSA65, Scheme::XMSS}) {
            const CAttestationKey& current{*dmn.pdmnState->attKeys.Get(static_cast<uint8_t>(scheme))};
            CProUpAttTx payload;
            payload.proTxHash = dmn.proTxHash;
            std::vector<uint8_t> pubkey{current.PubKey().begin(), current.PubKey().end()};
            pubkey[4] ^= 0xff;
            const int32_t start_height{scheme == Scheme::XMSS ? HEIGHT : 0};
            if (scheme == Scheme::XMSS) {
                const uint256 seed{XmssPublicSeed(chain_id, start_height, XmssManagementPart(pubkey))};
                std::copy(seed.begin(), seed.end(), pubkey.begin() + xmss::OID_SIZE + xmss::HASH_SIZE);
            }
            payload.key = CAttestationKey{static_cast<uint8_t>(scheme), start_height, pubkey};
            payload.vchPopSig.assign(ManagementSignatureSize(scheme), 0x44);
            payload.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
            payload.nAuthExpiry = HEIGHT + 100;
            payload.authKeyId = current.GetId();
            payload.nAuthSince = 0;
            payload.vchAuthSig.assign(ManagementSignatureSize(scheme), 0x55);
            CMutableTransaction mtx;
            mtx.nVersion = 3;
            mtx.nType = TRANSACTION_PROVIDER_UPDATE_ATTESTATION;
            mtx.vin.emplace_back(COutPoint{dmn.proTxHash, static_cast<uint32_t>(scheme)});
            mtx.vout.emplace_back(1, CScript{} << OP_TRUE);
            payload.inputsHash = CalcTxInputsHash(CTransaction{mtx});
            SetTxPayload(mtx, payload);
            payload_bytes += mtx.vExtraPayload.size();
            pending.push_back(MakeTransactionRef(std::move(mtx)));
        }
    });
    assert(pending.size() == static_cast<size_t>(2 * masternodes));
    const AttestationTxRules frozen{true, true};
    bench.unit("block").epochs(5).epochIterations(1).run([&] {
        size_t stale{0};
        if (indexed) {
            const PendingUpdateCheck check{list, HEIGHT, params, frozen, std::numeric_limits<int>::max()};
            for (const auto& tx : pending)
                stale += check.IsStale(*tx);
        } else {
            for (const auto& tx : pending) {
                TxValidationState state;
                stale += !CheckProUpAttTx(*tx, list, HEIGHT, params, frozen, state, /*check_sigs=*/false);
            }
        }
        assert(stale == 0);
    });
    ankerl::nanobench::doNotOptimizeAway(payload_bytes);
}

void SelectFrom(benchmark::Bench& bench, int masternodes)
{
    const CDeterministicMNList list{ListWithKeys(Scheme::XMSS, masternodes)};
    const uint256 modifier{QuorumModifier(Consensus::PQ_100_75.type, BLOCK)};
    bench.minEpochIterations(20).run([&] {
        const auto members{SelectMembers(Consensus::PQ_100_75, static_cast<uint8_t>(Scheme::XMSS), list, modifier, CYCLE)};
        assert(members.size() == 100);
    });
}
} // namespace

static void PQAttest_MLDSA65_KeyGen(benchmark::Bench& bench) { MldsaKeyGen(bench); }
static void PQAttest_MLDSA65_Sign(benchmark::Bench& bench) { MldsaSignBench(bench); }
static void PQAttest_MLDSA65_Verify(benchmark::Bench& bench) { MldsaVerifyBench(bench); }
static void PQAttest_SLHDSA192s_KeyGen(benchmark::Bench& bench) { SlhDsaKeyGen(bench); }
static void PQAttest_SLHDSA192s_Sign(benchmark::Bench& bench) { SlhDsaSignBench(bench); }
static void PQAttest_SLHDSA192s_Verify(benchmark::Bench& bench) { SlhDsaVerifyBench(bench); }
static void PQAttest_XMSS_KeyGen_h10(benchmark::Bench& bench) { XmssKeyGen(bench, 10); }
static void PQAttest_XMSS_KeyGen_h16(benchmark::Bench& bench) { XmssKeyGen(bench, 16); }
static void PQAttest_XMSS_KeyGen_h20(benchmark::Bench& bench) { XmssKeyGen(bench, 20); }
static void PQAttest_XMSS_Sign_h10(benchmark::Bench& bench) { XmssSign(bench, 10); }
static void PQAttest_XMSS_Sign_h16(benchmark::Bench& bench) { XmssSign(bench, 16); }
static void PQAttest_XMSS_Verify_h10(benchmark::Bench& bench) { XmssVerify(bench, 10); }
static void PQAttest_XMSS_Verify_h16(benchmark::Bench& bench) { XmssVerify(bench, 16); }
static void PQAttest_XMSS_Verify_h20(benchmark::Bench& bench) { XmssVerify(bench, 20); }
static void PQAttest_CertVerify_MLDSA65_3of4(benchmark::Bench& bench) { CertVerifyMldsa(bench, 4, 3); }
static void PQAttest_CertVerify_MLDSA65_9of12(benchmark::Bench& bench) { CertVerifyMldsa(bench, 12, 9); }
static void PQAttest_CertVerify_MLDSA65_38of50(benchmark::Bench& bench) { CertVerifyMldsa(bench, 50, 38); }
static void PQAttest_CertVerify_MLDSA65_75of100(benchmark::Bench& bench) { CertVerifyMldsa(bench, 100, 75); }
static void PQAttest_CertVerify_MLDSA65_240of400(benchmark::Bench& bench) { CertVerifyMldsa(bench, 400, 240); }
static void PQAttest_CertVerify_XMSS_3of4(benchmark::Bench& bench) { CertVerifyXmss(bench, 4, 3); }
static void PQAttest_CertVerify_XMSS_9of12(benchmark::Bench& bench) { CertVerifyXmss(bench, 12, 9); }
static void PQAttest_CertVerify_XMSS_38of50(benchmark::Bench& bench) { CertVerifyXmss(bench, 50, 38); }
static void PQAttest_CertVerify_XMSS_75of100(benchmark::Bench& bench) { CertVerifyXmss(bench, 100, 75); }
static void PQAttest_CertVerify_XMSS_240of400(benchmark::Bench& bench) { CertVerifyXmss(bench, 400, 240); }
static void PQAttest_SelectQuorum_100of3000(benchmark::Bench& bench) { SelectFrom(bench, 3000); }
static void PQAttest_StoreList_3000_MLDSA65(benchmark::Bench& bench) { StoreList(bench, Scheme::MLDSA65, 3000); }
static void PQAttest_StoreList_3000_XMSS(benchmark::Bench& bench) { StoreList(bench, Scheme::XMSS, 3000); }
static void PQAttest_RecheckPending_6000of3000(benchmark::Bench& bench) { RecheckPending(bench, 3000, true); }
static void PQAttest_RecheckPending_6000of3000_Walk(benchmark::Bench& bench) { RecheckPending(bench, 3000, false); }

BENCHMARK(PQAttest_MLDSA65_KeyGen, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_MLDSA65_Sign, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_MLDSA65_Verify, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_SLHDSA192s_KeyGen, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_SLHDSA192s_Sign, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_SLHDSA192s_Verify, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_XMSS_KeyGen_h10, benchmark::PriorityLevel::HIGH)
// Minutes of CPU time each: only when asked for by name or with -priority-level=low
BENCHMARK(PQAttest_XMSS_KeyGen_h16, benchmark::PriorityLevel::LOW)
BENCHMARK(PQAttest_XMSS_KeyGen_h20, benchmark::PriorityLevel::LOW)
BENCHMARK(PQAttest_XMSS_Sign_h10, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_XMSS_Sign_h16, benchmark::PriorityLevel::LOW)
BENCHMARK(PQAttest_XMSS_Verify_h10, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_XMSS_Verify_h16, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_XMSS_Verify_h20, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_MLDSA65_3of4, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_MLDSA65_9of12, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_MLDSA65_38of50, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_MLDSA65_75of100, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_MLDSA65_240of400, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_XMSS_3of4, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_XMSS_9of12, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_XMSS_38of50, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_XMSS_75of100, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_XMSS_240of400, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_SelectQuorum_100of3000, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_StoreList_3000_MLDSA65, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_StoreList_3000_XMSS, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_RecheckPending_6000of3000, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_RecheckPending_6000of3000_Walk, benchmark::PriorityLevel::LOW)
