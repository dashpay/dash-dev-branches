// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/consensus.h>
#include <core_io.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <key.h>
#include <key_io.h>
#include <policy/policy.h>
#include <pow.h>
#include <pqsig/ledger.h>
#include <pqsig/pqscript.h>
#include <pqsig/pqsig.h>
#include <pqsig/retirement.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <spork.h>
#include <test/util/setup_common.h>
#include <undo.h>
#include <util/strencodings.h>
#include <validation.h>
#include <validationinterface.h>
#include <versionbits.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <functional>
#include <future>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace {
using valtype = std::vector<unsigned char>;

constexpr unsigned int PQ_FLAGS{STANDARD_PQ_SCRIPT_VERIFY_FLAGS};

struct ShrincsKey {
    shrincs::SecKey sk;
    shrincs::PubKey pk;
    pqsig::TypedPubKey typed;
};

ShrincsKey MakeShrincsKey(uint8_t tweak, uint8_t depth = 4)
{
    std::vector<uint8_t> seed(shrincs::SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i * 7 + tweak);
    ShrincsKey key;
    BOOST_REQUIRE(shrincs::KeyGen(seed, shrincs::SHAPE_UNBALANCED, depth, key.sk, key.pk));
    key.typed = pqsig::TypedShrincsPubKey(key.pk);
    return key;
}

struct SlhDsaKey {
    pqsig::SlhDsaSecKey sk;
    pqsig::SlhDsaPubKey pk;
    pqsig::TypedPubKey typed;
};

SlhDsaKey MakeSlhDsaKey(uint8_t tweak)
{
    std::vector<uint8_t> seed(pqsig::SLHDSA_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i * 3 + tweak);
    SlhDsaKey key;
    BOOST_REQUIRE(pqsig::SlhDsaKeyGen(seed, key.sk, key.pk));
    key.typed = pqsig::TypedSlhDsaPubKey(key.pk);
    return key;
}

CKey MakeEcdsaKey(uint8_t tweak)
{
    std::array<unsigned char, 32> secret;
    secret.fill(tweak);
    secret[0] = 1;
    CKey key;
    key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}

/** A transaction that spends the given outputs, one per input, and the data to check it with. */
struct SpendContext {
    std::vector<CTxOut> spent;
    CMutableTransaction tx;

    explicit SpendContext(std::vector<CTxOut> spent_in) : spent{std::move(spent_in)}
    {
        tx.nVersion = 2;
        tx.nLockTime = 7;
        for (size_t i = 0; i < spent.size(); ++i) {
            tx.vin.emplace_back(COutPoint{uint256{static_cast<uint8_t>(i + 1)}, static_cast<uint32_t>(i)}, CScript{}, 0xfffffffe - i);
        }
        tx.vout.emplace_back(40 * COIN, CScript{} << OP_TRUE);
        tx.vout.emplace_back(2 * COIN, CScript{} << OP_2 << OP_DROP << OP_TRUE);
    }

    PrecomputedTransactionData TxData() const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        return txdata;
    }

    uint256 SigHash(size_t in, const uint256& leaf_hash, uint8_t hash_type, uint8_t key_type) const
    {
        ScriptExecutionData execdata;
        execdata.m_leaf_hash = leaf_hash;
        execdata.m_leaf_hash_init = true;
        uint256 hash;
        const PrecomputedTransactionData txdata{TxData()};
        BOOST_REQUIRE(SignatureHashPQ(hash, execdata, tx, in, hash_type, key_type, txdata));
        return hash;
    }

    ScriptError Verify(size_t in, unsigned int flags = PQ_FLAGS) const
    {
        const PrecomputedTransactionData txdata{TxData()};
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        const MutableTransactionSignatureChecker checker{&tx, static_cast<unsigned int>(in), spent[in].nValue, txdata, MissingDataBehavior::FAIL};
        const bool ok{VerifyScript(tx.vin[in].scriptSig, spent[in].scriptPubKey, flags, checker, &err)};
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        return err;
    }
};

valtype WithHashType(valtype sig, uint8_t hash_type = SIGHASH_ALL)
{
    sig.push_back(hash_type);
    return sig;
}

valtype ShrincsSig(const SpendContext& ctx, size_t in, const uint256& leaf_hash, const ShrincsKey& key,
                   std::optional<uint64_t> state, uint8_t hash_type = SIGHASH_ALL)
{
    const uint256 sighash{ctx.SigHash(in, leaf_hash, hash_type, pqsig::KEY_TYPE_SHRINCS)};
    auto sig = shrincs::Sign(sighash, {}, key.sk, state);
    BOOST_REQUIRE(sig.has_value());
    return WithHashType(*sig, hash_type);
}

valtype SlhDsaSig(const SpendContext& ctx, size_t in, const uint256& leaf_hash, const SlhDsaKey& key, uint8_t hash_type = SIGHASH_ALL)
{
    const uint256 sighash{ctx.SigHash(in, leaf_hash, hash_type, pqsig::KEY_TYPE_SLHDSA_SHA2_128S)};
    std::vector<uint8_t> sig;
    BOOST_REQUIRE(pqsig::SlhDsaSign(sighash, key.sk, {}, sig));
    return WithHashType(sig, hash_type);
}

valtype EcdsaSig(const SpendContext& ctx, size_t in, const uint256& leaf_hash, const CKey& key, uint8_t hash_type = SIGHASH_ALL)
{
    const uint256 sighash{ctx.SigHash(in, leaf_hash, hash_type, key.GetPubKey()[0])};
    valtype sig;
    BOOST_REQUIRE(key.Sign(sighash, sig));
    return WithHashType(sig, hash_type);
}

/** scriptSig of a spend: the stack elements, bottom first, then the leaf script and control block. */
CScript SpendScriptSig(const std::vector<valtype>& stack, const pqsig::LeafSpend& leaf)
{
    CScript script;
    for (const valtype& item : stack) {
        // A one-byte element holding 1 to 16 is only minimally pushed by OP_1 to OP_16.
        if (item.size() == 1 && item[0] >= 1 && item[0] <= 16) {
            script << CScript::EncodeOP_N(item[0]);
        } else {
            script << item;
        }
    }
    script << valtype{leaf.script.begin(), leaf.script.end()} << leaf.control;
    return script;
}

pqsig::ScriptTree SingleLeaf(const CScript& leaf_script)
{
    const auto tree = pqsig::BuildScriptTree({leaf_script});
    BOOST_REQUIRE(tree.has_value());
    return *tree;
}

CTxOut PQOutput(const pqsig::ScriptTree& tree, CAmount amount = 50 * COIN)
{
    return CTxOut{amount, pqsig::ScriptForMerkleRoot(tree.root)};
}

uint256 LeafHash(const pqsig::LeafSpend& leaf)
{
    return ComputePQLeafHash(PQ_LEAF_VERSION, leaf.script);
}

/** The chains the tests select have no schedule for post-quantum outputs. Most tests need one. */
void SelectParamsWithPQ(ChainType chain)
{
    SelectParams(chain);
    SetPQOutputsKnown(true);
}

struct PQOutputsKnownSetup : BasicTestingSetup {
    PQOutputsKnownSetup() { SetPQOutputsKnown(true); }
    ~PQOutputsKnownSetup() { SetPQOutputsKnown(false); }
};
//! The same with the node's managers, for the rules that ask the InstantSend manager
struct PQOutputsKnownTestingSetup : TestingSetup {
    PQOutputsKnownTestingSetup() { SetPQOutputsKnown(true); }
    ~PQOutputsKnownTestingSetup() { SetPQOutputsKnown(false); }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_script_tests, PQOutputsKnownSetup)

BOOST_AUTO_TEST_CASE(unknown_without_a_schedule)
{
    // On a chain whose rules do not schedule post-quantum outputs, the script is one of the many
    // that mean nothing and the address is not one: mainnet, testnet and regtest as they are.
    const CScript spk{pqsig::ScriptForMerkleRoot(uint256::ONE)};
    const std::string address{EncodeDestination(PQMerkleRoot{uint256::ONE})};
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST}) {
        SelectParams(chain);
        BOOST_CHECK(!ArePQOutputsKnown());
        std::vector<valtype> solutions;
        BOOST_CHECK(Solver(spk, solutions) == TxoutType::NONSTANDARD);
        CTxDestination dest;
        BOOST_CHECK(!ExtractDestination(spk, dest));
        BOOST_CHECK(!IsValidDestination(DecodeDestination(EncodeDestination(PQMerkleRoot{uint256::ONE}))));
        TxoutType type;
        BOOST_CHECK(!IsStandard(spk, std::nullopt, type, /*pq_active=*/true));
    }
    SelectParams(ChainType::MAIN);
    BOOST_CHECK(!IsValidDestination(DecodeDestination(address)));
    SetPQOutputsKnown(true);
    BOOST_CHECK(IsValidDestination(DecodeDestination(address)));
}

BOOST_AUTO_TEST_CASE(described_as_a_post_quantum_output_only_when_active)
{
    // What the node takes the script for does not follow the tip of its chain: a wallet's own
    // outputs and addresses are the same before and after a block. What the node tells whoever
    // asks about the script does: until the outputs are active, anyone can spend it.
    const CScript spk{PQOutput(SingleLeaf(CScript{} << OP_TRUE)).scriptPubKey};
    const auto described{[&] {
        UniValue out{UniValue::VOBJ};
        ScriptToUniv(spk, out, /*include_hex=*/true, /*include_address=*/true);
        return out;
    }};
    std::vector<valtype> solutions;
    const UniValue before{described()};
    BOOST_CHECK_EQUAL(before["type"].get_str(), "nonstandard");
    BOOST_CHECK(!before.exists("address"));
    BOOST_CHECK_EQUAL(before["desc"].get_str().substr(0, 8), "raw(5220");
    BOOST_CHECK(Solver(spk, solutions) == TxoutType::PQ_MERKLEROOT);

    pqsig::SetOutputsActiveAtTip(true);
    const UniValue active{described()};
    BOOST_CHECK_EQUAL(active["type"].get_str(), GetTxnOutputType(TxoutType::PQ_MERKLEROOT));
    BOOST_CHECK(active.exists("address"));
    BOOST_CHECK(active["desc"].get_str().substr(0, 4) != "raw(");
    pqsig::SetOutputsActiveAtTip(false);
    BOOST_CHECK_EQUAL(described().write(), before.write());
    BOOST_CHECK(Solver(spk, solutions) == TxoutType::PQ_MERKLEROOT);
}

BOOST_AUTO_TEST_CASE(tripwire_key_derivation)
{
    // 0x02 || SHA256(tag || counter) for the first counter that gives a curve point, which is 4.
    const CPubKey& key{pqsig::TripwirePubKey()};
    BOOST_CHECK(key.IsFullyValid());
    BOOST_CHECK_EQUAL(HexStr(key), "02bc037283009246c426ddbaf5d310790b31e58da8e3af9a67f13c415249f9523d");
    BOOST_CHECK(pqsig::DeriveTripwirePubKey() == key);
    BOOST_CHECK_EQUAL(pqsig::TRIPWIRE_TAG, "Dash PQ tripwire: secp256k1 point with unknown discrete logarithm");

    BOOST_CHECK(pqsig::IsTripwireScript(GetScriptForRawPubKey(key), key));
    BOOST_CHECK(pqsig::IsTripwireScript(GetScriptForDestination(PKHash(key)), key));
    BOOST_CHECK(!pqsig::IsTripwireScript(GetScriptForDestination(ScriptHash(GetScriptForRawPubKey(key))), key));
    BOOST_CHECK(!pqsig::IsTripwireScript(CScript{}, key));
    BOOST_CHECK(!pqsig::IsTripwireScript(GetScriptForRawPubKey(MakeEcdsaKey(9).GetPubKey()), key));

    // No network replaces the key unless it is told to at startup.
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST}) {
        const auto params = CreateChainParams(*m_node.args, chain);
        BOOST_CHECK(params->GetConsensus().pqTestTripwirePubKey.empty());
        BOOST_CHECK(pqsig::TripwirePubKeyFor(params->GetConsensus()) == key);
        BOOST_CHECK(params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ].nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE);
        BOOST_CHECK(params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_LOCKDOWN].nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE);
        BOOST_CHECK_EQUAL(params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ].bit, 18);
        BOOST_CHECK_EQUAL(params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_LOCKDOWN].bit, 19);
        BOOST_CHECK(params->GetConsensus().PQMasternodePayoutHeight == std::numeric_limits<int>::max());
        // Where Dash Platform runs, a retirement does not open post-quantum payouts by itself
        BOOST_CHECK_EQUAL(params->GetConsensus().fPQMasternodePayoutsWithRetirement, chain == ChainType::REGTEST);
        // While the deployments are not scheduled, their bits are as unknown to the check of
        // EHF signals as any bit that no deployment has
        BOOST_CHECK(params->IsValidMNActivation(18, /*timePast=*/1700000000));
        BOOST_CHECK(params->IsValidMNActivation(19, /*timePast=*/1700000000));
        BOOST_CHECK(params->IsValidMNActivation(20, /*timePast=*/1700000000));
        BOOST_CHECK_GE(params->GetConsensus().nPQRetirementGrace, 1);
    }
    // A devnet opens them with a retirement unless it is told not to
    CChainParams::DevNetOptions devnet;
    devnet.name = "pq";
    BOOST_CHECK(CChainParams::DevNet(devnet)->GetConsensus().fPQMasternodePayoutsWithRetirement);
    devnet.pq.masternode_payouts_with_retirement = false;
    BOOST_CHECK(!CChainParams::DevNet(devnet)->GetConsensus().fPQMasternodePayoutsWithRetirement);
}

BOOST_AUTO_TEST_CASE(the_grace_period_is_long_enough_for_two_cycles_of_new_quorums)
{
    // A lock of a quorum that was formed before the retirement was set is the one lock that a
    // node cannot judge by the chain alone when ECDSA is retired. The grace period is long
    // enough that, wherever in a DKG cycle the event falls, the quorums of two cycles that
    // began after it can sign before the retirement: two cycles, the mining window of the
    // second and the offset at which a signing quorum is chosen. Every chain but regtest
    // refuses less.
    const auto main{CreateChainParams(*m_node.args, ChainType::MAIN)};
    const auto testnet{CreateChainParams(*m_node.args, ChainType::TESTNET)};
    // (both sign locks with quorums of 288-block cycles whose mining window ends at block 50)
    BOOST_CHECK_EQUAL(main->MinPQRetirementGrace(), 2 * 288 + 50 + 8);
    BOOST_CHECK_EQUAL(testnet->MinPQRetirementGrace(), 634);
    BOOST_CHECK_EQUAL(main->GetConsensus().nPQRetirementGrace, 4032);
    // Three cycles on the test network: the least, and a cycle to spare
    BOOST_CHECK_EQUAL(testnet->GetConsensus().nPQRetirementGrace, 864);

    CChainParams::DevNetOptions devnet;
    devnet.name = "pq";
    // (the default quorums of a devnet: 48-block cycles, mining window to block 20)
    BOOST_CHECK_EQUAL(CChainParams::DevNet(devnet)->MinPQRetirementGrace(), 2 * 48 + 20 + 8);
    BOOST_CHECK_EQUAL(CChainParams::DevNet(devnet)->GetConsensus().nPQRetirementGrace, 864);
    devnet.pq.retirement_grace = 124;
    BOOST_CHECK_EQUAL(CChainParams::DevNet(devnet)->GetConsensus().nPQRetirementGrace, 124);
    devnet.pq.retirement_grace = 123;
    BOOST_CHECK_EXCEPTION(CChainParams::DevNet(devnet), std::runtime_error, HasReason("The grace period before ECDSA is retired (123 blocks) is shorter than two DKG cycles of the InstantSend quorums, their mining window and the signing offset (124 blocks)"));
    // The rule follows the quorums a devnet is told to use, and its default passes with any of them
    devnet.llmq_dip0024_instantsend = "llmq_60_75";
    devnet.pq.retirement_grace = 633;
    BOOST_CHECK_EXCEPTION(CChainParams::DevNet(devnet), std::runtime_error, HasReason("(634 blocks)"));
    devnet.pq.retirement_grace = 634;
    BOOST_CHECK_EQUAL(CChainParams::DevNet(devnet)->MinPQRetirementGrace(), 634);
    devnet.pq.retirement_grace.reset();
    BOOST_CHECK_EQUAL(CChainParams::DevNet(devnet)->GetConsensus().nPQRetirementGrace, 864);

    // Regtest is free: its tests retire ECDSA within a cycle
    CChainParams::RegTestOptions regtest;
    regtest.pq.retirement_grace = 1;
    const auto short_grace{CChainParams::RegTest(regtest)};
    BOOST_CHECK_EQUAL(short_grace->GetConsensus().nPQRetirementGrace, 1);
    BOOST_CHECK_GT(short_grace->MinPQRetirementGrace(), 1);
}

BOOST_AUTO_TEST_CASE(what_the_block_index_records_of_the_rules)
{
    // What is recorded of a block holds under one value of this hash. Everything the
    // post-quantum rules read when a block is connected is in it, and nothing else.
    const auto params = CreateChainParams(*m_node.args, ChainType::REGTEST);
    const Consensus::Params base{params->GetConsensus()};
    const uint256 hash{pqsig::TripwireMarkParamsHash(base)};
    BOOST_CHECK(pqsig::TripwireMarkParamsHash(base) == hash);

    const auto changed{[&](const std::function<void(Consensus::Params&)>& change) {
        Consensus::Params other{base};
        change(other);
        return pqsig::TripwireMarkParamsHash(other) != hash;
    }};
    BOOST_CHECK(changed([](Consensus::Params& p) { p.pqTestTripwirePubKey = ToByteVector(MakeEcdsaKey(3).GetPubKey()); }));
    for (const Consensus::DeploymentPos pos : {Consensus::DEPLOYMENT_PQ, Consensus::DEPLOYMENT_PQ_LOCKDOWN}) {
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nStartTime = 0; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nTimeout = 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].min_activation_height += 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nWindowSize += 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nThresholdStart += 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nThresholdMin += 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].nFalloffCoeff += 1; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].useEHF = !p.vDeployments[pos].useEHF; }));
        BOOST_CHECK(changed([pos](Consensus::Params& p) { p.vDeployments[pos].bit += 1; }));
    }
    BOOST_CHECK(changed([](Consensus::Params& p) { p.nPQRetirementGrace += 1; }));
    BOOST_CHECK(changed([](Consensus::Params& p) { p.PQMasternodePayoutHeight = 1000; }));
    BOOST_CHECK(changed([](Consensus::Params& p) { p.fPQMasternodePayoutsWithRetirement = !p.fPQMasternodePayoutsWithRetirement; }));

    // A parameter these rules do not read sends no node back over its chain
    BOOST_CHECK(!changed([](Consensus::Params& p) { p.vDeployments[Consensus::DEPLOYMENT_V24].nStartTime = 0; }));
    BOOST_CHECK(!changed([](Consensus::Params& p) { p.nPowTargetSpacing += 1; }));
    BOOST_CHECK(!changed([](Consensus::Params& p) { p.IPv4OptionalHeight = 7; }));

    // The revision of the rules is in it: the hash of the parameters of the main network is
    // fixed here, so that whoever changes it sees that nodes will connect their blocks again
    const auto main_params = CreateChainParams(*m_node.args, ChainType::MAIN);
    BOOST_CHECK_EQUAL(pqsig::PQ_RULES_REVISION, 5);
    BOOST_CHECK_EQUAL(pqsig::TripwireMarkParamsHash(main_params->GetConsensus()).ToString(), "9fb2854577aac0a9c54a061f989b28bf9394dbf760f5f7337449309151096a0d");
}

BOOST_AUTO_TEST_CASE(headers_that_show_blocks_ahead)
{
    // A wallet does not sign with a state while headers show blocks it has not seen. A header
    // counts if it costs what a block costs at that moment: one that is dated ahead of the
    // clock, to claim less work than a block needs now, does not.
    const auto block{[](const CBlockIndex* prev, uint32_t bits, int64_t time) {
        auto index{std::make_unique<CBlockIndex>()};
        index->pprev = const_cast<CBlockIndex*>(prev);
        index->nHeight = prev ? prev->nHeight + 1 : 0;
        index->nBits = bits;
        index->nTime = static_cast<uint32_t>(time);
        index->nChainWork = (prev ? prev->nChainWork : arith_uint256{}) + GetBlockProof(*index);
        return index;
    }};
    constexpr uint32_t HARD{0x1b0404cb};
    constexpr uint32_t EASY{0x1e0fffff};
    constexpr int64_t T{1'800'000'000};
    constexpr int64_t TOLERANCE{pqsig::HEADER_CLOCK_TOLERANCE};
    const auto genesis{block(nullptr, HARD, T - 150)};
    const auto tip{block(genesis.get(), HARD, T)};
    const int64_t now{T + 30};
    BOOST_CHECK(!pqsig::HeadersShowBlocksAhead(tip.get(), nullptr, now));
    BOOST_CHECK(!pqsig::HeadersShowBlocksAhead(nullptr, tip.get(), now));
    BOOST_CHECK(!pqsig::HeadersShowBlocksAhead(tip.get(), tip.get(), now));
    BOOST_CHECK(!pqsig::HeadersShowBlocksAhead(tip.get(), genesis.get(), now));

    // One block made now is one to wait for, whatever work it has: also a third of the tip's,
    // which is what the next block may have after a long gap, and also the least there is
    for (const uint32_t bits : {HARD, uint32_t{0x1b0c0e61}, EASY}) {
        const auto next{block(tip.get(), bits, now)};
        BOOST_CHECK(pqsig::HeadersShowBlocksAhead(tip.get(), next.get(), now));
        // A miner's clock may be a little ahead of this node's
        const auto ahead{block(tip.get(), bits, now + TOLERANCE)};
        BOOST_CHECK(pqsig::HeadersShowBlocksAhead(tip.get(), ahead.get(), now));
        const auto too_far{block(tip.get(), bits, now + TOLERANCE + 1)};
        BOOST_CHECK(!pqsig::HeadersShowBlocksAhead(tip.get(), too_far.get(), now));
        // When the clock has caught up with its date it is a block that could have been made
        BOOST_CHECK(pqsig::HeadersShowBlocksAhead(tip.get(), too_far.get(), now + 1));
    }
    // A rival of the tip with more work is a chain to move to
    const auto rival{block(genesis.get(), 0x1b0404ca, T)};
    BOOST_REQUIRE(rival->nChainWork > tip->nChainWork);
    BOOST_CHECK(pqsig::HeadersShowBlocksAhead(tip.get(), rival.get(), now));

    // Headers dated ahead of the clock on top of each other do not count, however many
    std::vector<std::unique_ptr<CBlockIndex>> chain;
    const CBlockIndex* top{tip.get()};
    for (int i = 0; i < 12; ++i) {
        top = chain.emplace_back(block(top, EASY, T + 601 * (i + 1))).get();
        BOOST_CHECK(!pqsig::HeadersShowBlocksAhead(tip.get(), top, now));
    }
    // Nor does one of them hide a block that was made now and that they stand on
    const auto real{block(tip.get(), HARD, now)};
    const auto on_real{block(real.get(), EASY, now + 601)};
    BOOST_CHECK(pqsig::HeadersShowBlocksAhead(tip.get(), on_real.get(), now));

    // What that is for, with the rules of the test network, which let a block that is dated
    // more than ten minutes after the one before it have a tenth of its work, and one dated
    // more than two hours after it the least there is. A chain of blocks made as fast as they
    // should be, at the difficulty of the test network's first years:
    const auto testnet{CreateChainParams(*m_node.args, ChainType::TESTNET)};
    const Consensus::Params& consensus{testnet->GetConsensus()};
    BOOST_REQUIRE(consensus.fPowAllowMinDifficultyBlocks);
    std::vector<std::unique_ptr<CBlockIndex>> testnet_chain;
    const CBlockIndex* testnet_tip{nullptr};
    const int first_height{consensus.nPowDGWHeight + 100};
    for (int i = 0; i < 30; ++i) {
        auto index{block(testnet_tip, HARD, T + i * consensus.nPowTargetSpacing)};
        index->nHeight = first_height + i;
        testnet_tip = testnet_chain.emplace_back(std::move(index)).get();
    }
    const int64_t tip_time{testnet_tip->GetBlockTime()};
    const auto header_at{[&](int64_t time) {
        CBlockHeader header;
        header.nTime = static_cast<uint32_t>(time);
        return block(testnet_tip, GetNextWorkRequired(testnet_tip, &header, consensus), time);
    }};
    const arith_uint256 full_work{GetBlockProof(*header_at(tip_time + 1))};
    // With the tip half a minute old, the cheaper headers are all dated ahead of the clock:
    // whoever wants one that counts pays for a block
    const auto tenth{header_at(tip_time + 4 * consensus.nPowTargetSpacing + 1)};
    const auto least{header_at(tip_time + 2 * 60 * 60 + 1)};
    BOOST_CHECK(GetBlockProof(*tenth) < full_work / 5);
    BOOST_CHECK(GetBlockProof(*least) < GetBlockProof(*tenth));
    const int64_t testnet_now{tip_time + 30};
    BOOST_CHECK(!pqsig::HeadersShowBlocksAhead(testnet_tip, tenth.get(), testnet_now));
    BOOST_CHECK(!pqsig::HeadersShowBlocksAhead(testnet_tip, least.get(), testnet_now));
    BOOST_CHECK(pqsig::HeadersShowBlocksAhead(testnet_tip, header_at(testnet_now).get(), testnet_now));
    BOOST_CHECK(GetBlockProof(*header_at(testnet_now)) == full_work);
    // Two of them on top of each other, which was enough under the rule before
    const auto second{block(tenth.get(), EASY, tenth->GetBlockTime() + 601)};
    BOOST_CHECK(!pqsig::HeadersShowBlocksAhead(testnet_tip, second.get(), testnet_now));
    // When the chain has stood still for ten minutes, a block costs a tenth, and so does a header
    BOOST_CHECK(pqsig::HeadersShowBlocksAhead(testnet_tip, tenth.get(), tenth->GetBlockTime()));
}

BOOST_AUTO_TEST_CASE(what_is_kept_of_a_block_for_refused_spends_is_bounded_by_the_size_of_the_block)
{
    const CScript post_quantum{CScript{} << OP_2 << std::vector<unsigned char>(32, 1)};
    BOOST_REQUIRE(post_quantum.IsPayToMerkleRoot());
    struct Spend {
        size_t inputs;
        //! The script of the outputs that the inputs after the first spend
        size_t script_size;
        //! What each of those inputs takes of the block: 41 bytes and its signature
        size_t input_size;
        bool spends_pq{true};
        //! What the first input takes of the block, if not the same
        size_t first_input_size{0};
    };
    // A block of a coinbase and these transactions, in this order. The first input of each
    // spends a post-quantum output if asked, the others an output with a script of
    // script_size.
    const auto block_of{[&](const std::vector<Spend>& spends) {
        std::pair<CBlock, CBlockUndo> made;
        auto& [block, undo]{made};
        block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
        for (size_t t = 0; t < spends.size(); ++t) {
            CMutableTransaction tx;
            undo.vtxundo.emplace_back();
            for (size_t i = 0; i < spends[t].inputs; ++i) {
                uint256 of_transaction;
                WriteLE32(of_transaction.begin(), static_cast<uint32_t>(t + 1));
                const size_t input_size{i == 0 && spends[t].first_input_size != 0 ? spends[t].first_input_size : spends[t].input_size};
                // (36 bytes of outpoint, the length of the script, the script and 4 of sequence)
                const std::vector<unsigned char> signature(input_size - (input_size - 41 < 253 ? 41 : 43), 0x30);
                tx.vin.emplace_back(COutPoint{of_transaction, static_cast<uint32_t>(i)}, CScript(signature.begin(), signature.end()));
                const std::vector<unsigned char> filler(spends[t].script_size, OP_NOP);
                const CScript script{i == 0 && spends[t].spends_pq ? post_quantum : CScript(filler.begin(), filler.end())};
                undo.vtxundo.back().vprevout.emplace_back(CTxOut{1, script}, 1, false);
            }
            block.vtx.push_back(MakeTransactionRef(tx));
        }
        return made;
    }};
    // Which of the transactions have their outputs kept, and what those count
    const auto kept_and_counted{[&](const std::vector<Spend>& spends) {
        const auto [block, undo]{block_of(spends)};
        std::map<size_t, size_t> outputs_of;
        size_t counted{0};
        for (const auto& [outpoint, output] : PQRecentlySpent::OfBlock(block, undo)) {
            ++outputs_of[ReadLE32(outpoint.hash.begin()) - 1];
            counted += PQRecentlySpent::BYTES_OF_AN_OUTPUT_WITHOUT_ITS_SCRIPT + output.scriptPubKey.size();
        }
        std::vector<size_t> which;
        for (const auto& [t, outputs] : outputs_of) {
            BOOST_CHECK_EQUAL(outputs, spends[t].inputs);
            which.push_back(t);
        }
        BOOST_CHECK_LE(counted, PQRecentlySpent::MaxBytesOf(block));
        return std::pair{which, counted};
    }};
    const auto kept{[&](const std::vector<Spend>& spends) { return kept_and_counted(spends).first; }};
    using Kept = std::vector<size_t>;
    // Every output of a transaction that spends a post-quantum output, and none of another
    BOOST_CHECK((kept({{3, 25, 148}, {3, 25, 148, false}, {1, 0, 589}}) == Kept{0, 2}));

    // Nothing of a transaction that spends an output with a script longer than any that a
    // standard transaction makes
    BOOST_CHECK_EQUAL(PQRecentlySpent::MAX_SCRIPT_SIZE, 201U);
    BOOST_CHECK((kept({{2, 202, 148}, {2, 201, 148}}) == Kept{1}));

    // Up to five times the bytes of the block itself, and not a byte more. (Inputs of 41
    // bytes, which unlock their outputs with nothing: only a miner spends such outputs.)
    BOOST_CHECK_EQUAL(PQRecentlySpent::MAX_BYTES_FOR_A_BYTE_OF_THE_BLOCK, 5U);
    const size_t each{PQRecentlySpent::BYTES_OF_AN_OUTPUT_WITHOUT_ITS_SCRIPT};
    {
        constexpr size_t OTHERS{40};
        const size_t bound{PQRecentlySpent::MaxBytesOf(block_of({{1 + OTHERS, 0, 41}}).first)};
        BOOST_CHECK_EQUAL(bound, 5 * ::GetSerializeSize(block_of({{1 + OTHERS, 0, 41}}).first));
        // The longest script that the others can have for the transaction to fit
        const size_t fits{(bound - (each + post_quantum.size())) / OTHERS - each};
        BOOST_REQUIRE_LT(fits, PQRecentlySpent::MAX_SCRIPT_SIZE);
        BOOST_CHECK((kept({{1 + OTHERS, fits, 41}}) == Kept{0}));
        BOOST_CHECK((kept({{1 + OTHERS, fits + 1, 41}}) == Kept{}));
    }
    // Over the bound the smallest are kept, wherever they stand in the block: what whoever
    // makes the block puts into it does not push out a payment that is smaller than it is
    {
        const Spend large{1 + 200, 201, 41}, middling{1 + 30, 201, 41}, payment{2, 25, 148};
        const size_t bound{PQRecentlySpent::MaxBytesOf(block_of({large, middling, payment}).first)};
        const size_t of_large{each + post_quantum.size() + 200 * (each + 201)}, of_middling{each + post_quantum.size() + 30 * (each + 201)};
        BOOST_REQUIRE_LT(of_middling + 2 * each + post_quantum.size() + 25, bound);
        BOOST_REQUIRE_GT(of_large + of_middling, bound);
        BOOST_CHECK((kept({large, middling, payment}) == Kept{1, 2}));
        BOOST_CHECK((kept({payment, large, middling}) == Kept{0, 2}));
        BOOST_CHECK((kept({middling, payment, large}) == Kept{0, 1}));
    }

    // No block of standard transactions is over the bound, at any size that blocks may have,
    // and that by counting bytes. Of the outputs that such transactions make, a bare multisig
    // of one of three keys of 65 bytes has the longest script for the bytes that spending it
    // takes: 201 bytes. It is spent with 114 bytes; with 103 by whoever signs with the nonce
    // one half, at no cost (review 9); with a few less by whoever tries for a short s as
    // well; and with 52, which is 41 bytes, an empty element and the shortest signature there
    // is, by whoever spends it with SIGHASH_SINGLE in an input that has no output of its
    // number: the message is then the number one for every transaction, and a key for which
    // a signature of 9 bytes signs it is easily made. No input is shorter.
    constexpr size_t MULTISIG_SCRIPT{201}, POST_QUANTUM_INPUT{41 + 548}, SHORTEST_MULTISIG_INPUT{41 + 1 + 1 + 9};
    BOOST_CHECK_EQUAL(MULTISIG_SCRIPT, PQRecentlySpent::MAX_SCRIPT_SIZE);
    BOOST_CHECK_LT(each + MULTISIG_SCRIPT, PQRecentlySpent::MAX_BYTES_FOR_A_BYTE_OF_THE_BLOCK * SHORTEST_MULTISIG_INPUT);
    for (const size_t multisig_input : {size_t{114}, size_t{103}, size_t{99}, SHORTEST_MULTISIG_INPUT}) {
        // Transactions of the largest standard size, nothing but such inputs behind the one
        // post-quantum input that each needs
        const size_t inputs_of_one{(MAX_STANDARD_TX_SIZE - 10 - POST_QUANTUM_INPUT - 34) / multisig_input};
        const size_t size_of_one{10 + POST_QUANTUM_INPUT + inputs_of_one * multisig_input + 34};
        for (const size_t block_size : {size_t{1'000'000}, size_t{MaxBlockSize()}, size_t{2} * MaxBlockSize()}) {
            const std::vector<Spend> spends(block_size / size_of_one, Spend{1 + inputs_of_one, MULTISIG_SCRIPT, multisig_input, true, POST_QUANTUM_INPUT});
            const auto [which, counted]{kept_and_counted(spends)};
            BOOST_CHECK_EQUAL(which.size(), spends.size());
            const size_t bytes_of_block{::GetSerializeSize(block_of(spends).first)};
            // More than twice the block; with the short signatures more than nine fourths of
            // it, which was the bound before, as a number of bytes for every block; and with
            // the shortest more than three times
            BOOST_CHECK_GT(counted, 2 * bytes_of_block);
            BOOST_CHECK_EQUAL(4 * counted > 9 * bytes_of_block, multisig_input < 114);
            BOOST_CHECK_EQUAL(counted > 3 * bytes_of_block, multisig_input == SHORTEST_MULTISIG_INPUT);
            BOOST_CHECK_LT(counted, 5 * bytes_of_block);
        }
    }
    // Outputs that only a miner makes and anyone then spends with standard transactions: a
    // bare multisig of one of twenty keys of 65 bytes is 1323 bytes and is spent with the
    // same 52, twenty-six times its bytes. Nothing is kept of what spends one (review 9's
    // second reading), and the payment next to them is.
    {
        std::vector<Spend> spends{{1 + 29, 25, 148, true, POST_QUANTUM_INPUT}};
        for (int i = 0; i < 300; ++i) spends.push_back({1 + 100, 1323, SHORTEST_MULTISIG_INPUT, true, POST_QUANTUM_INPUT});
        BOOST_CHECK_GT(300 * 100 * (each + 1323), PQRecentlySpent::MaxBytesOf(block_of(spends).first));
        BOOST_CHECK((kept(spends) == Kept{0}));
    }
    // What someone who is no miner did against a payment with 29 ordinary inputs, when the
    // bound was 2,000,000 bytes: 978 transactions of one post-quantum input and eight of
    // those, each counted a little less than the payment, in 1.6 MB of a block. The payment went.
    {
        std::vector<Spend> spends{{1 + 29, 25, 148, true, POST_QUANTUM_INPUT}};
        for (int i = 0; i < 978; ++i) spends.push_back({1 + 8, MULTISIG_SCRIPT, 114, true, POST_QUANTUM_INPUT});
        BOOST_CHECK_LT(::GetSerializeSize(block_of(spends).first), MaxBlockSize());
        BOOST_CHECK_GT(978 * (each + post_quantum.size() + 8 * (each + MULTISIG_SCRIPT)), 2'000'000U);
        BOOST_CHECK_EQUAL(kept(spends).size(), spends.size());
    }
}

namespace {
/** A signature as a node hands it on when it has verified it: made with this state of the key, for this message. */
pqsig::VerifiedStatefulSignature VerifiedUnder(const ShrincsKey& key, uint64_t state, uint8_t message)
{
    pqsig::VerifiedStatefulSignature verified;
    verified.pubkey = key.typed;
    verified.message = uint256{message};
    BOOST_REQUIRE(pqsig::SignTyped(pqsig::KEY_TYPE_SHRINCS, key.sk, state, std::array<uint8_t, 16>{}, verified.message, verified.signature));
    verified.id = pqsig::SignatureId(verified.signature);
    return verified;
}

/** The same signature as if it were under another key: the ledger verifies nothing, and reads the state from the signature. */
pqsig::VerifiedStatefulSignature Under(pqsig::VerifiedStatefulSignature verified, uint32_t other_key)
{
    verified.pubkey.assign(49, 0);
    verified.pubkey[0] = pqsig::KEY_TYPE_SHRINCS;
    WriteLE32(verified.pubkey.data() + 1, other_key);
    return verified;
}
} // namespace

BOOST_AUTO_TEST_CASE(what_a_node_records_of_signatures_under_named_keys)
{
    // (keys of depth 4: their states 0 to 3 are read as those of a key of the wallet's depth)
    const ShrincsKey named{MakeShrincsKey(1)}, stranger{MakeShrincsKey(2)};
    pqsig::SignatureLedger ledger{/*k0=*/11, /*k1=*/12};
    const size_t slots_at_start{ledger.TagSlots()};
    BOOST_CHECK_EQUAL(slots_at_start, 4U * 8192U);

    // Nothing is recorded under a key that nobody names
    BOOST_CHECK(!ledger.Note(VerifiedUnder(named, 0, 1)));
    BOOST_REQUIRE(ledger.Name({named.typed}));
    BOOST_CHECK(!ledger.Note(VerifiedUnder(stranger, 0, 1)));
    BOOST_CHECK_EQUAL(ledger.Entries(), 0U);

    // The first message for a key and state
    const auto first{VerifiedUnder(named, 0, 1)};
    BOOST_CHECK(ledger.Note(first));
    auto entries{ledger.Since(0)};
    BOOST_REQUIRE_EQUAL(entries.size(), 1U);
    BOOST_CHECK(entries[0].pubkey == named.typed && entries[0].state == 0 && entries[0].message == first.message &&
                entries[0].signature_id == first.id && !entries[0].second && entries[0].sequence == 1);
    // The same signature again, and another signature for the same message, change nothing
    BOOST_CHECK(!ledger.Note(first));
    auto signed_again{first};
    signed_again.id = uint256{77};
    BOOST_CHECK(!ledger.Note(signed_again));
    // A second message with the same state is the whole fact; a third adds nothing
    const auto second{VerifiedUnder(named, 0, 2)};
    BOOST_CHECK(ledger.Note(second));
    BOOST_CHECK(!ledger.Note(second));
    BOOST_CHECK(!ledger.Note(VerifiedUnder(named, 0, 3)));
    BOOST_CHECK(!ledger.Note(first));
    // Another state of the key
    BOOST_CHECK(ledger.Note(VerifiedUnder(named, 3, 1)));
    entries = ledger.Since(1);
    BOOST_REQUIRE_EQUAL(entries.size(), 2U);
    BOOST_CHECK(entries[0].state == 0 && entries[0].second && entries[0].message == second.message && entries[0].sequence == 2);
    BOOST_CHECK(entries[1].state == 3 && !entries[1].second && entries[1].sequence == 3);
    BOOST_CHECK(ledger.Since(3).empty());
    // A signature whose state is not read as the wallet's key structure has it (the last one
    // of this short key, and one made without a state) is not recorded
    BOOST_CHECK(!ledger.Note(VerifiedUnder(named, 4, 1)));
    pqsig::VerifiedStatefulSignature stateless{first};
    BOOST_REQUIRE(pqsig::SignTyped(pqsig::KEY_TYPE_SHRINCS, named.sk, std::nullopt, std::array<uint8_t, 16>{}, stateless.message, stateless.signature));
    BOOST_CHECK(!ledger.Note(stateless));
    BOOST_CHECK_EQUAL(ledger.Entries(), 3U);

    // The names are exact, however many there are: of 100,000 named keys each is known, and
    // of 100,000 others none is taken for one. The table of tags is at most half full.
    constexpr uint32_t MANY{100'000};
    std::vector<std::vector<uint8_t>> many;
    for (uint32_t i = 0; i < MANY; ++i) many.push_back(Under(first, i).pubkey);
    BOOST_REQUIRE(ledger.Name(many));
    BOOST_CHECK_EQUAL(ledger.NamedKeys(), MANY + 1U);
    BOOST_CHECK_GE(ledger.TagSlots(), 2U * (MANY + 1));
    BOOST_CHECK_LE(ledger.TagSlots(), 8U * (MANY + 1));
    for (uint32_t i = MANY; i < 2 * MANY; ++i) BOOST_REQUIRE(!ledger.Note(Under(first, i)));
    BOOST_CHECK_EQUAL(ledger.Entries(), 3U);
    for (uint32_t i = 0; i < MANY; i += 997) BOOST_REQUIRE(ledger.Note(Under(first, i)));
    BOOST_CHECK_EQUAL(ledger.Entries(), 3U + (MANY + 996) / 997);
    BOOST_CHECK_EQUAL(ledger.Since(3).size(), (MANY + 996) / 997);

    // A name is for good: named again, a key has what was recorded under it, and nothing is recorded twice
    BOOST_CHECK(ledger.Name({named.typed}));
    BOOST_CHECK_EQUAL(ledger.NamedKeys(), MANY + 1U);
    BOOST_CHECK_EQUAL(ledger.Since(0).size(), 3U + (MANY + 996) / 997);
    BOOST_CHECK(!ledger.Note(first) && !ledger.Note(second));
    BOOST_CHECK(!ledger.FailedToKeep());
}

BOOST_AUTO_TEST_CASE(what_a_node_recorded_is_there_after_the_node_has_stopped_or_died)
{
    // A wallet that is not loaded when a second signer's spend is refused, and a node that
    // dies before its wallet has read: the names and the record are in a file, written
    // before Name() and Note() return, and a node that starts takes them up.
    const ShrincsKey owner{MakeShrincsKey(1)}, other{MakeShrincsKey(2)}, stranger{MakeShrincsKey(3)};
    const fs::path file{m_args.GetDataDirBase() / "pq_signature_ledger.dat"};
    const auto same{[](const std::vector<pqsig::LedgerEntry>& a, const std::vector<pqsig::LedgerEntry>& b) {
        return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](const pqsig::LedgerEntry& x, const pqsig::LedgerEntry& y) {
            return x.pubkey == y.pubkey && x.state == y.state && x.message == y.message && x.signature_id == y.signature_id && x.second == y.second;
        });
    }};
    std::vector<pqsig::LedgerEntry> recorded;
    {
        pqsig::SignatureLedger ledger{11, 12};
        BOOST_CHECK(!ledger.KeepIn(file));
        // A node that no wallet named a key to has no file
        BOOST_CHECK(!ledger.Note(VerifiedUnder(owner, 0, 1)));
        BOOST_CHECK(!fs::exists(file));
        BOOST_CHECK(ledger.Name({owner.typed, other.typed}));
        BOOST_CHECK(fs::exists(file));
        BOOST_CHECK(ledger.Note(VerifiedUnder(owner, 0, 1)));
        BOOST_CHECK(ledger.Note(VerifiedUnder(other, 2, 1)));
        BOOST_CHECK(ledger.Note(VerifiedUnder(owner, 0, 2)));
        BOOST_CHECK(!ledger.Note(VerifiedUnder(stranger, 0, 1)));
        BOOST_CHECK(!ledger.FailedToKeep());
        recorded = ledger.Since(0);
        BOOST_REQUIRE_EQUAL(recorded.size(), 3U);
        {
            // What Note() returned from is in the file for whoever reads it, whether this
            // ledger lives on or not: a process that is killed here has lost nothing. (Read
            // from a copy: the ledger's thread may be writing the mark of its commit.)
            const fs::path copy{m_args.GetDataDirBase() / "pq_signature_ledger_as_it_is.dat"};
            fs::copy_file(file, copy, fs::copy_options::overwrite_existing);
            pqsig::SignatureLedger reader{13, 14};
            BOOST_CHECK(!reader.KeepIn(copy));
            BOOST_CHECK(same(reader.Since(0), recorded));
            BOOST_CHECK_EQUAL(reader.NamedKeys(), 2U);
        }
        // and is committed to the disk without anyone asking
        ledger.WaitUntilCommitted();
        BOOST_CHECK(!ledger.FailedToKeep());
        // (the ledger goes without a word to the file, as with a process that is killed)
    }
    const auto size_of_file{fs::file_size(file)};
    {
        // Another process, with other random numbers for its table of tags: the same keys
        // are named, the same is recorded in the same order, and it goes on from there
        pqsig::SignatureLedger ledger{21, 22};
        BOOST_CHECK(!ledger.KeepIn(file));
        BOOST_CHECK_EQUAL(ledger.NamedKeys(), 2U);
        BOOST_CHECK(same(ledger.Since(0), recorded));
        // A wallet that is loaded now names its keys again: nothing new, nothing written
        BOOST_CHECK(ledger.Name({owner.typed}));
        BOOST_CHECK_EQUAL(fs::file_size(file), size_of_file);
        // What was recorded is not recorded again, and a third message adds nothing
        BOOST_CHECK(!ledger.Note(VerifiedUnder(owner, 0, 1)) && !ledger.Note(VerifiedUnder(owner, 0, 3)));
        BOOST_CHECK_EQUAL(fs::file_size(file), size_of_file);
        BOOST_CHECK(ledger.Note(VerifiedUnder(other, 3, 1)));
        recorded = ledger.Since(0);
        BOOST_REQUIRE_EQUAL(recorded.size(), 4U);
    }
    // The file as a node leaves it that stops: it ends with the mark of its last commit
    const auto read_file{[&] {
        std::vector<uint8_t> bytes(fs::file_size(file));
        FILE* const opened{fsbridge::fopen(file, "rb")};
        BOOST_REQUIRE(opened != nullptr);
        BOOST_REQUIRE_EQUAL(fread(bytes.data(), 1, bytes.size(), opened), bytes.size());
        fclose(opened);
        return bytes;
    }};
    const auto write_file{[&](Span<const uint8_t> bytes) {
        FILE* const opened{fsbridge::fopen(file, "wb")};
        BOOST_REQUIRE(opened != nullptr);
        BOOST_REQUIRE_EQUAL(fwrite(bytes.data(), 1, bytes.size(), opened), bytes.size());
        fclose(opened);
    }};
    const std::vector<uint8_t> original{read_file()};
    const size_t whole{original.size()};
    constexpr size_t MARK{1 + 2 + 8 + 4};
    const size_t note{1 + 2 + (1 + owner.typed.size() + 8 + 32 + 32) + 4};
    const auto mark_of{[](uint64_t through) {
        std::vector<uint8_t> mark{3, 8, 0};
        mark.resize(3 + 8);
        WriteLE64(mark.data() + 3, through);
        uint8_t hash[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(mark.data(), mark.size()).Finalize(hash);
        mark.insert(mark.end(), hash, hash + 4);
        return mark;
    }};
    BOOST_REQUIRE_GT(whole, MARK + note);
    BOOST_CHECK(std::equal(original.end() - MARK, original.end(), mark_of(whole - MARK).begin()));

    // What a write that was cut short leaves at the end, at any length, is dropped, and the
    // file ends where the last whole record does: the last mark, or the record before it too
    for (const size_t cut : {size_t{1}, MARK - 1, MARK, MARK + 1, MARK + 40, MARK + note - 1}) {
        write_file(Span{original}.first(whole - cut));
        const bool last_record_lost{cut > MARK};
        pqsig::SignatureLedger ledger{31, 32};
        BOOST_CHECK(!ledger.KeepIn(file));
        BOOST_CHECK_EQUAL(ledger.Since(0).size(), last_record_lost ? 3U : 4U);
        BOOST_CHECK_EQUAL(fs::file_size(file), whole - MARK - (last_record_lost ? note : 0));
        BOOST_CHECK_EQUAL(ledger.Note(VerifiedUnder(other, 3, 1)), last_record_lost);
        BOOST_CHECK(same(ledger.Since(0), recorded));
        BOOST_CHECK(!ledger.FailedToKeep());
    }
    // So are bytes that never were a record, of any number and kind: a write of many names
    // at once that the machine did not live to commit can leave anything, and nobody was told
    // that it was written. A mark among them that speaks of the file before them changes nothing.
    for (const auto& [bytes, value, with_a_mark] : {std::tuple{size_t{200}, uint8_t{0xee}, false}, std::tuple{size_t{4000}, uint8_t{0}, false},
                                                      std::tuple{size_t{4000}, uint8_t{0xee}, false}, std::tuple{size_t{70'000}, uint8_t{0x5a}, true}}) {
        std::vector<uint8_t> content{original};
        content.insert(content.end(), bytes, value);
        if (with_a_mark) {
            const auto mark{mark_of(whole)};
            content.insert(content.end(), mark.begin(), mark.end());
            content.insert(content.end(), 100, value);
        }
        write_file(content);
        pqsig::SignatureLedger ledger{41, 42};
        BOOST_CHECK(!ledger.KeepIn(file));
        BOOST_CHECK(same(ledger.Since(0), recorded));
        BOOST_CHECK_EQUAL(ledger.NamedKeys(), 2U);
        BOOST_CHECK_EQUAL(fs::file_size(file), whole);
    }
    // A file that is damaged where it was committed is another matter: a mark behind the
    // damage says that the file was whole up to beyond it. The node does not start on it,
    // and does not write to it.
    {
        // (one byte of the first name; the marks of every later commit follow it)
        std::vector<uint8_t> content{original};
        content[8 + 5] ^= 1;
        write_file(content);
        pqsig::SignatureLedger ledger{51, 52};
        const auto error{ledger.KeepIn(file)};
        BOOST_REQUIRE(error.has_value());
        BOOST_CHECK(error->find("is damaged 8 bytes from its beginning") != std::string::npos);
        BOOST_CHECK_EQUAL(ledger.NamedKeys(), 0U);
        BOOST_CHECK(read_file() == content);
        // (and bytes that are no record, with a mark behind them that counts them as committed)
        content = original;
        content.insert(content.end(), 300, 0xee);
        const auto mark{mark_of(whole + 300)};
        content.insert(content.end(), mark.begin(), mark.end());
        write_file(content);
        pqsig::SignatureLedger second{53, 54};
        BOOST_CHECK(second.KeepIn(file).has_value());
        BOOST_CHECK(read_file() == content);
    }
    // A name waits for the disk while another thread hands signatures in: each is answered,
    // and the keys are named when the node starts again. (That the others are not held up
    // for the length of a commit is a matter of time, which this does not measure.)
    {
        const fs::path busy{m_args.GetDataDirBase() / "pq_signature_ledger_busy.dat"};
        std::vector<std::vector<uint8_t>> many;
        for (uint32_t i = 0; i < 1000; ++i) {
            std::vector<uint8_t> key{stranger.typed};
            WriteLE32(key.data() + 1, i);
            if (key != stranger.typed) many.push_back(std::move(key));
        }
        const auto of_a_stranger{VerifiedUnder(stranger, 0, 1)};
        {
            pqsig::SignatureLedger ledger{71, 72};
            BOOST_CHECK(!ledger.KeepIn(busy));
            std::thread wallet{[&] { BOOST_CHECK(ledger.Name(many)); }};
            for (int i = 0; i < 1000; ++i) BOOST_CHECK(!ledger.Note(of_a_stranger));
            wallet.join();
            BOOST_CHECK_EQUAL(ledger.NamedKeys(), many.size());
        }
        {
            pqsig::SignatureLedger again{73, 74};
            BOOST_CHECK(!again.KeepIn(busy));
            BOOST_CHECK_EQUAL(again.NamedKeys(), many.size());
        }
        fs::remove(busy);
    }
    // Neither on a file that is something else
    write_file(Span{original}.first(4));
    {
        pqsig::SignatureLedger ledger{61, 62};
        const auto error{ledger.KeepIn(file)};
        BOOST_REQUIRE(error.has_value());
        BOOST_CHECK(error->find("is not a ledger of post-quantum signatures") != std::string::npos);
    }
    fs::remove(file);
}

namespace {
struct LedgerReader final : CValidationInterface {
    int notices{0};
    uint64_t read_up_to{0};
    std::vector<pqsig::LedgerEntry> read;
    void PQSignatureLedgerChanged() override
    {
        ++notices;
        for (auto& entry : GetMainSignals().PQSignatureLedgerSince(read_up_to)) {
            read_up_to = entry.sequence;
            read.push_back(std::move(entry));
        }
    }
};
} // namespace

BOOST_FIXTURE_TEST_CASE(a_listener_reads_what_was_recorded_however_long_it_was_busy, TestChain100Setup)
{
    const ShrincsKey key{MakeShrincsKey(3)};
    const auto first{VerifiedUnder(key, 0, 1)};
    const auto reader{std::make_shared<LedgerReader>()};
    RegisterSharedValidationInterface(reader);
    // Of signatures under keys that nobody names nothing is recorded and nobody is told,
    // whoever sends them and however many of them he has
    for (uint32_t i = 0; i < 5000; ++i) BOOST_REQUIRE(GetMainSignals().PQStatefulSignaturesVerified({Under(first, i)}));
    SyncWithPQSignaturesQueue();
    BOOST_CHECK_EQUAL(reader->notices, 0);

    constexpr uint32_t KEYS{3 * 4096};
    std::vector<std::vector<uint8_t>> keys{key.typed};
    for (uint32_t i = 0; i < KEYS; ++i) keys.push_back(Under(first, i).pubkey);
    BOOST_REQUIRE(GetMainSignals().NamePQStatefulKeys(keys));
    // One signature, in however many refused transactions the node finds it: one notice
    for (int i = 0; i < 50; ++i) BOOST_REQUIRE(GetMainSignals().PQStatefulSignaturesVerified({first}));
    SyncWithPQSignaturesQueue();
    BOOST_CHECK_EQUAL(reader->notices, 1);
    BOOST_CHECK_EQUAL(reader->read.size(), 1U);

    // While a listener is busy, what is verified is recorded all the same, and no more than
    // one notice waits whatever comes. Three times as many new signatures as any earlier bound
    // of this channel: when the listener is free again it reads every one of them.
    std::promise<void> release;
    std::promise<void> entered;
    struct Blocker final : CValidationInterface {
        std::shared_future<void> wait;
        std::promise<void>* entered;
        bool first{true};
        void PQSignatureLedgerChanged() override
        {
            if (!std::exchange(first, false)) return;
            entered->set_value();
            wait.wait();
        }
    };
    const auto blocker{std::make_shared<Blocker>()};
    blocker->wait = release.get_future().share();
    blocker->entered = &entered;
    RegisterSharedValidationInterface(blocker);
    BOOST_REQUIRE(GetMainSignals().PQStatefulSignaturesVerified({VerifiedUnder(key, 1, 1)}));
    entered.get_future().wait();
    for (uint32_t i = 0; i < KEYS; ++i) BOOST_REQUIRE(GetMainSignals().PQStatefulSignaturesVerified({Under(first, i)}));
    release.set_value();
    SyncWithPQSignaturesQueue();
    BOOST_CHECK_EQUAL(reader->read.size(), 2U + KEYS);
    BOOST_CHECK_LE(reader->notices, 3);

    // A listener that comes later, and one after a block, reads the same from the start:
    // nothing was held for anyone, and nothing was dropped
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    BOOST_CHECK_EQUAL(GetMainSignals().PQSignatureLedgerSince(0).size(), 2U + KEYS);
    // What a peer sends again changes nothing and tells nobody
    const int notices_before{reader->notices};
    for (uint32_t i = 0; i < KEYS; i += 7) BOOST_REQUIRE(GetMainSignals().PQStatefulSignaturesVerified({Under(first, i)}));
    SyncWithPQSignaturesQueue();
    BOOST_CHECK_EQUAL(reader->notices, notices_before);

    UnregisterSharedValidationInterface(reader);
    UnregisterSharedValidationInterface(blocker);
}

BOOST_FIXTURE_TEST_CASE(a_lock_that_was_set_aside_waits_on_and_what_is_set_aside_has_bounds, TestChain100Setup)
{
    constexpr const char* REGTEST_SPORK_PRIVKEY{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_2_INSTANTSEND_ENABLED, 0).has_value());
    auto& isman{*m_node.isman};

    uint32_t made{0};
    struct Waiting {
        CTransactionRef tx;
        instantsend::InstantSendLockPtr islock;
        uint256 hash;
    };
    // A transaction with this many inputs and a lock for it, which comes without it
    const auto waits{[&](size_t inputs) {
        CMutableTransaction tx;
        ++made;
        for (size_t i = 0; i < inputs; ++i) tx.vin.emplace_back(COutPoint{uint256{1}, made * 4096 + static_cast<uint32_t>(i)});
        Waiting waiting;
        waiting.tx = MakeTransactionRef(tx);
        auto islock{std::make_shared<instantsend::InstantSendLock>()};
        islock->txid = waiting.tx->GetHash();
        for (const CTxIn& txin : tx.vin) islock->inputs.push_back(txin.prevout);
        waiting.islock = islock;
        waiting.hash = ::SerializeHash(*islock);
        isman.AddPendingISLock(waiting.hash, waiting.islock, /*from=*/0);
        return waiting;
    }};
    const auto known{[&](const Waiting& waiting) { return isman.AlreadyHave(CInv{MSG_ISDLOCK, waiting.hash}); }};
    const auto set_aside{[&] { return isman.SetAsideLocksThatWaitedSince(/*height=*/1000, /*tip_height=*/1000); }};

    // What comes back for a transaction is the lock as it came
    const auto joined{[&](const Waiting& waiting) {
        const auto islock{isman.AttachISLockToTx(waiting.tx)};
        return islock != nullptr && ::SerializeHash(*islock) == waiting.hash && islock->inputs == waiting.islock->inputs;
    }};

    // Set aside, a lock is known, waits for its transaction and is joined to it, as before
    const Waiting first{waits(2)};
    const Waiting second{waits(1)};
    BOOST_CHECK(known(first) && isman.IsWaitingForTx(first.tx->GetHash()) && isman.IsWaitingForTx(first.tx->GetHash(), /*in_queue=*/true));
    BOOST_CHECK_EQUAL(set_aside(), 2U);
    // (but it does not make the node fetch a transaction again that it has just refused)
    BOOST_CHECK(known(first) && isman.IsWaitingForTx(first.tx->GetHash()) && !isman.IsWaitingForTx(first.tx->GetHash(), /*in_queue=*/true));
    BOOST_CHECK(joined(first));
    BOOST_CHECK(known(first) && !isman.IsWaitingForTx(first.tx->GetHash()));
    BOOST_CHECK(isman.AttachISLockToTx(first.tx) == nullptr);
    BOOST_CHECK(known(second) && isman.IsWaitingForTx(second.tx->GetHash()));

    // The last 4096 are kept. One that is pushed out is one this node never received.
    std::vector<Waiting> later;
    for (int round = 0; round < 4; ++round) {
        for (int i = 0; i < 1024; ++i) later.push_back(waits(1));
        BOOST_CHECK_EQUAL(set_aside(), 1024U);
    }
    BOOST_CHECK(!known(second) && !isman.IsWaitingForTx(second.tx->GetHash()));
    BOOST_CHECK(isman.AttachISLockToTx(second.tx) == nullptr);
    BOOST_CHECK(known(later.front()) && known(later.back()));

    // A lock is kept at the same size whatever its transaction, so no lock is the first to
    // go for the number of outputs it names: 300 of 2000 inputs each push out the 300 oldest,
    // as 300 of one input would, and are kept themselves.
    std::vector<Waiting> large;
    for (int i = 0; i < 300; ++i) large.push_back(waits(2000));
    BOOST_CHECK_EQUAL(set_aside(), 300U);
    BOOST_CHECK(std::all_of(large.begin(), large.end(), known));
    BOOST_CHECK_EQUAL(std::count_if(later.begin(), later.begin() + 1024, known), 1024 - 300);
    BOOST_CHECK(std::all_of(later.begin() + 1024, later.end(), known));
    // Its transaction gives a lock its outputs back
    BOOST_CHECK(joined(large.front()));
    BOOST_CHECK(joined(later.back()));
    // A lock that names other outputs than its transaction spends is for nothing
    Waiting other_outputs{waits(3)};
    BOOST_CHECK_EQUAL(set_aside(), 1U);
    const CTransactionRef same_txid{other_outputs.tx};
    {
        // (a lock with the transaction's txid and the outputs of another: made by hand)
        auto islock{std::make_shared<instantsend::InstantSendLock>()};
        islock->txid = same_txid->GetHash();
        islock->inputs = {COutPoint{uint256{3}, 1}, COutPoint{uint256{3}, 2}, COutPoint{uint256{3}, 3}};
        Waiting forged{same_txid, islock, ::SerializeHash(*islock)};
        isman.AttachISLockToTx(same_txid);
        isman.AddPendingISLock(forged.hash, forged.islock, /*from=*/0);
        BOOST_CHECK_EQUAL(set_aside(), 1U);
        BOOST_CHECK(known(forged));
        BOOST_CHECK(isman.AttachISLockToTx(same_txid) == nullptr);
        BOOST_CHECK(!known(forged) && !isman.IsWaitingForTx(same_txid->GetHash()));
        // Next to the lock that the transaction has, such a one does not stand in its way
        const Waiting real{waits(3)};
        islock = std::make_shared<instantsend::InstantSendLock>();
        islock->txid = real.tx->GetHash();
        islock->inputs = {COutPoint{uint256{4}, 1}};
        isman.AddPendingISLock(::SerializeHash(*islock), islock, /*from=*/0);
        BOOST_CHECK_EQUAL(set_aside(), 2U);
        BOOST_CHECK(joined(real));
    }

    // A block of the chain spends, for another transaction, an output that a waiting lock
    // names: when that block is under a ChainLock the lock can never bind, and goes. One in
    // the queue too. A lock whose own transaction the block holds stays, and so does one
    // whose output was spent by a block that the ChainLock is not above.
    CBlockIndex parent, spending, on_another_branch;
    parent.nHeight = 1000;
    spending.nHeight = on_another_branch.nHeight = 1001;
    spending.pprev = on_another_branch.pprev = &parent;
    const Waiting spent_set_aside{waits(3)};
    const Waiting spent_beyond_what_is_looked_at{waits(40)};
    const Waiting mined_itself{waits(2)};
    const Waiting spent_elsewhere{waits(2)};
    BOOST_CHECK_EQUAL(set_aside(), 4U);
    const Waiting spent_in_queue{waits(2)};
    const auto spending_block{[](const std::vector<COutPoint>& outpoints, const CTransactionRef& with = nullptr) {
        CBlock block;
        block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
        CMutableTransaction other;
        for (const COutPoint& outpoint : outpoints) other.vin.emplace_back(outpoint);
        other.vout.emplace_back(1, CScript{} << OP_TRUE);
        block.vtx.push_back(MakeTransactionRef(other));
        if (with) block.vtx.push_back(with);
        return block;
    }};
    isman.NoteSpentByBlock(spending_block({spent_set_aside.islock->inputs[2], spent_beyond_what_is_looked_at.islock->inputs[39],
                                           spent_in_queue.islock->inputs[0]}, mined_itself.tx), &spending);
    isman.NoteSpentByBlock(spending_block({spent_elsewhere.islock->inputs[0]}), &on_another_branch);
    BOOST_CHECK(isman.IsWaitingForTx(spent_set_aside.tx->GetHash()) && isman.IsWaitingForTx(spent_in_queue.tx->GetHash()));
    BOOST_CHECK_EQUAL(isman.ForgetWaitingLocksSpentUnder(&parent), 0U);
    BOOST_CHECK_EQUAL(isman.ForgetWaitingLocksSpentUnder(&spending), 2U);
    // (they count as known still, so that they are not taken again; nothing waits for their transactions)
    BOOST_CHECK(known(spent_set_aside) && !isman.IsWaitingForTx(spent_set_aside.tx->GetHash()));
    BOOST_CHECK(known(spent_in_queue) && !isman.IsWaitingForTx(spent_in_queue.tx->GetHash()));
    BOOST_CHECK(isman.AttachISLockToTx(spent_set_aside.tx) == nullptr && isman.AttachISLockToTx(spent_in_queue.tx) == nullptr);
    BOOST_CHECK(known(spent_beyond_what_is_looked_at) && known(mined_itself) && known(spent_elsewhere));
    BOOST_CHECK(joined(mined_itself));
}

BOOST_FIXTURE_TEST_CASE(locks_that_name_nothing_the_node_sees_are_a_class_of_their_own, TestChain100Setup)
{
    // Anyone has copies of the locks of payments that are long in the chain. A node without an
    // index of transactions sees of such a lock that nothing it names is there, which is what
    // it sees of a lock whose payment and the payments before it are still to come. Both are
    // set aside at once, among the last 256 of their kind: whoever sends such locks pushes
    // out nothing but such locks, and a lock that names something the node sees keeps its place.
    constexpr const char* REGTEST_SPORK_PRIVKEY{"cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"};
    BOOST_REQUIRE(m_node.sporkman->SetSporkAddress(Params().SporkAddress()));
    BOOST_REQUIRE(m_node.sporkman->SetPrivKey(REGTEST_SPORK_PRIVKEY));
    BOOST_REQUIRE(m_node.sporkman->UpdateSpork(SPORK_2_INSTANTSEND_ENABLED, 0).has_value());
    auto& isman{*m_node.isman};

    uint32_t made{0};
    struct Waiting {
        CTransactionRef tx;
        instantsend::InstantSendLockPtr islock;
        uint256 hash;
    };
    const auto lock_for{[&](size_t inputs) {
        CMutableTransaction tx;
        ++made;
        for (size_t i = 0; i < inputs; ++i) tx.vin.emplace_back(COutPoint{uint256{1}, made * 4096 + static_cast<uint32_t>(i)});
        Waiting waiting;
        waiting.tx = MakeTransactionRef(tx);
        auto islock{std::make_shared<instantsend::InstantSendLock>()};
        islock->txid = waiting.tx->GetHash();
        for (const CTxIn& txin : tx.vin) islock->inputs.push_back(txin.prevout);
        waiting.islock = islock;
        waiting.hash = ::SerializeHash(*islock);
        return waiting;
    }};
    // (what the node sees of the outputs that a lock names is asked when the lock is about
    // to be pushed out: here, whether it holds a lock that it can place for the transaction
    // that makes the first of them)
    const auto names_nothing_seen{[&](Span<const COutPoint> named) { return !isman.HoldsSeenLockForAny({named.front().hash}); }};
    const auto unseen{[&](size_t inputs) {
        const Waiting waiting{lock_for(inputs)};
        isman.SetAsideUnseen(waiting.hash, *waiting.islock, names_nothing_seen);
        return waiting;
    }};
    const auto in_the_queue{[&](size_t inputs) {
        const Waiting waiting{lock_for(inputs)};
        isman.AddPendingISLock(waiting.hash, waiting.islock, /*from=*/0);
        return waiting;
    }};
    const auto known{[&](const Waiting& waiting) { return isman.AlreadyHave(CInv{MSG_ISDLOCK, waiting.hash}); }};
    const auto set_aside{[&] { return isman.SetAsideLocksThatWaitedSince(/*height=*/1000, /*tip_height=*/1000); }};
    const auto joined{[&](const Waiting& waiting) {
        const auto islock{isman.AttachISLockToTx(waiting.tx)};
        return islock != nullptr && ::SerializeHash(*islock) == waiting.hash && islock->inputs == waiting.islock->inputs;
    }};

    // Such a lock is known, waits for its transaction without making the node fetch one it has
    // refused, and is joined to its transaction when that comes
    const Waiting first{unseen(40)};
    BOOST_CHECK(known(first) && isman.IsWaitingForTx(first.tx->GetHash()) && !isman.IsWaitingForTx(first.tx->GetHash(), /*in_queue=*/true));
    BOOST_CHECK(joined(first));
    // (it is with the locks that are to be verified now)
    BOOST_CHECK(known(first) && !isman.IsWaitingForTx(first.tx->GetHash()));

    // The last 256 are kept, and a lock that waited out the queue is not pushed out by any number of them
    const Waiting waited{in_the_queue(1)};
    BOOST_CHECK_EQUAL(set_aside(), 1U);
    std::vector<Waiting> many;
    for (int i = 0; i < 600; ++i) many.push_back(unseen(1));
    BOOST_CHECK_EQUAL(llmq::CInstantSendManager::MAX_SET_ASIDE_UNSEEN, 256U);
    BOOST_CHECK(std::none_of(many.begin(), many.begin() + 344, known));
    BOOST_CHECK(std::all_of(many.begin() + 344, many.end(), known));
    BOOST_CHECK(known(waited) && isman.IsWaitingForTx(waited.tx->GetHash()));
    // Nor is one of them pushed out by the locks that wait out the queue, of which 4096 are kept
    for (int round = 0; round < 5; ++round) {
        for (int i = 0; i < 1024; ++i) in_the_queue(1);
        BOOST_CHECK_EQUAL(set_aside(), 1024U);
    }
    BOOST_CHECK(!known(waited));
    BOOST_CHECK(std::all_of(many.begin() + 344, many.end(), known));
    BOOST_CHECK(joined(many.back()) && joined(many[344]));
    BOOST_CHECK(isman.AttachISLockToTx(many[343].tx) == nullptr);

    // A lock in the queue, or one that waited it out, says that the transaction it is for is
    // on its way, and so explains why an output of that transaction is not in the chain yet.
    // One of these does not: a chain of them would vouch for itself.
    const Waiting queued{in_the_queue(1)};
    BOOST_CHECK(isman.HoldsSeenLockForAny({queued.tx->GetHash()}));
    BOOST_CHECK(isman.HoldsSeenLockForAny({uint256{77}, queued.tx->GetHash()}));
    BOOST_CHECK_EQUAL(set_aside(), 1U);
    BOOST_CHECK(isman.HoldsSeenLockForAny({queued.tx->GetHash()}));
    BOOST_CHECK(!isman.HoldsSeenLockForAny({many[400].tx->GetHash()}));
    BOOST_CHECK(!isman.HoldsSeenLockForAny({uint256{77}}));
    BOOST_CHECK(!isman.HoldsSeenLockForAny({}));

    // It is forgotten like any lock that waits when a block under a ChainLock has spent what it names
    CBlockIndex spending;
    spending.nHeight = 1001;
    CBlock block;
    block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
    CMutableTransaction other;
    other.vin.emplace_back(many[500].islock->inputs[0]);
    other.vout.emplace_back(1, CScript{} << OP_TRUE);
    block.vtx.push_back(MakeTransactionRef(other));
    isman.NoteSpentByBlock(block, &spending);
    BOOST_CHECK_EQUAL(isman.ForgetWaitingLocksSpentUnder(&spending), 1U);
    BOOST_CHECK(known(many[500]) && !isman.IsWaitingForTx(many[500].tx->GetHash()));
    // (and the place it had is free: 256 are kept again when one more comes)
    const Waiting one_more{unseen(1)};
    BOOST_CHECK(known(one_more) && known(many[345]));

    // The lock of a payment that came before the lock of the payment it spends from: it
    // names nothing the node sees when it comes. When the other lock is here, it is no
    // longer one that the copies push out, in whichever order the two came, and it is joined
    // to its payment when that comes.
    {
        const Waiting parent{lock_for(1)};
        CMutableTransaction spending_it;
        spending_it.vin.emplace_back(COutPoint{parent.tx->GetHash(), 0});
        Waiting child;
        child.tx = MakeTransactionRef(spending_it);
        auto islock{std::make_shared<instantsend::InstantSendLock>()};
        islock->txid = child.tx->GetHash();
        islock->inputs.push_back(spending_it.vin[0].prevout);
        child.islock = islock;
        child.hash = ::SerializeHash(*islock);
        isman.SetAsideUnseen(child.hash, *child.islock, names_nothing_seen);
        const Waiting orphaned{unseen(1)};
        isman.AddPendingISLock(parent.hash, parent.islock, /*from=*/0);
        for (int i = 0; i < 600; ++i) unseen(1);
        BOOST_CHECK(known(child) && isman.IsWaitingForTx(child.tx->GetHash()));
        BOOST_CHECK(!known(orphaned));
        // (it vouches in its turn for a lock that names what its payment makes)
        BOOST_CHECK(isman.HoldsSeenLockForAny({child.tx->GetHash()}));
        BOOST_CHECK(joined(child));
    }
}

BOOST_FIXTURE_TEST_CASE(nothing_recorded_where_nothing_is_scheduled, TestChain100Setup)
{
    // Where the outputs are not scheduled, the block index is what a version without this code
    // writes: no entry carries a bit of ours, and nothing is stored next to the entries
    LOCK(::cs_main);
    ChainstateManager& chainman{*m_node.chainman};
    BOOST_REQUIRE_EQUAL(chainman.ActiveChain().Height(), 100);
    bilingual_str error;
    BOOST_REQUIRE(chainman.DropStalePQTripwireMarks(error));
    for (const auto& [hash, index] : chainman.m_blockman.m_block_index) {
        BOOST_CHECK_EQUAL(index.nStatus & (BLOCK_PQ_TRIPWIRE | BLOCK_PQ_CHECKED), 0U);
    }
    const std::string key{"pqtripwiremarkparams"};
    uint256 stored;
    BOOST_CHECK(!chainman.m_blockman.m_block_tree_db->Read(key, stored));
    BOOST_REQUIRE(chainman.DisconnectPQUntrackedBlocks(error));
    BOOST_CHECK_EQUAL(chainman.ActiveChain().Height(), 100);

    // What an earlier build of this code left there is taken out: its bits and its record
    CBlockIndex* const marked{chainman.ActiveChain()[50]};
    marked->nStatus |= BLOCK_PQ_TRIPWIRE | BLOCK_PQ_CHECKED;
    BOOST_REQUIRE(chainman.m_blockman.m_block_tree_db->Write(key, uint256::ONE));
    BOOST_REQUIRE(chainman.DropStalePQTripwireMarks(error));
    BOOST_CHECK_EQUAL(marked->nStatus & (BLOCK_PQ_TRIPWIRE | BLOCK_PQ_CHECKED), 0U);
    BOOST_CHECK(!chainman.m_blockman.m_block_tree_db->Read(key, stored));
    BOOST_REQUIRE(chainman.DropStalePQTripwireMarks(error));
    BOOST_CHECK(!chainman.m_blockman.m_block_tree_db->Read(key, stored));
}

BOOST_AUTO_TEST_CASE(dip_test_vectors)
{
    // The fixed values the DIP lists under "Test vectors"
    const CPubKey& tripwire{pqsig::TripwirePubKey()};
    BOOST_CHECK_EQUAL(HexStr(tripwire.GetID()), "529a6642dae95ae305e71872372c106f0a1175ec");
    BOOST_CHECK_EQUAL(EncodeDestination(PKHash(tripwire)), "XiDcCr21QL3cpqkoxEhwHKVaFzYSa5ogY2");

    valtype counting(32);
    for (size_t i = 0; i < counting.size(); ++i) counting[i] = static_cast<unsigned char>(i);
    const uint256 counting_root{counting};
    BOOST_CHECK_EQUAL(HexStr(pqsig::ScriptForMerkleRoot(counting_root)), "5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    BOOST_CHECK_EQUAL(EncodeDestination(PQMerkleRoot{counting_root}), "Xq2RrfSBvQJw4eQ6vSrQHQs7jPSvyc5fbr4iSNdjV99N7LVahLSd");

    // From here on the values are those contrib/pqsig/gen_dip_vectors.py computes from the
    // text of the DIP, with no code of ours.
    pqsig::TypedPubKey slhdsa_key{pqsig::KEY_TYPE_SLHDSA_SHA2_128S};
    for (unsigned char i = 1; i <= 32; ++i) slhdsa_key.push_back(i);
    pqsig::TypedPubKey shrincs_key{pqsig::KEY_TYPE_SHRINCS};
    for (unsigned char i = 1; i <= 48; ++i) shrincs_key.push_back(i);
    const pqsig::TypedPubKey ecdsa_key{ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
    const CScript leaf_a{pqsig::AllOfLeafScript({slhdsa_key})};
    const CScript leaf_b{pqsig::AllOfLeafScript({shrincs_key})};
    const CScript leaf_c{pqsig::AllOfLeafScript({ecdsa_key})};
    BOOST_CHECK_EQUAL(HexStr(leaf_a), "21100102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20ac");
    BOOST_CHECK_EQUAL(HexStr(leaf_b), "31010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30ac");
    BOOST_CHECK_EQUAL(HexStr(leaf_c), "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac");
    const uint256 hash_a{ComputePQLeafHash(PQ_LEAF_VERSION, leaf_a)};
    const uint256 hash_b{ComputePQLeafHash(PQ_LEAF_VERSION, leaf_b)};
    const uint256 hash_c{ComputePQLeafHash(PQ_LEAF_VERSION, leaf_c)};
    BOOST_CHECK_EQUAL(HexStr(hash_a), "469005860639b70e270dcf9b76691037b25ebbcc1864c7a969407d018c76416a");
    BOOST_CHECK_EQUAL(HexStr(hash_b), "ffbf7a80a03a5f76ee14be30ef94939b6f30bcc23b74540dbbe2500924c103b0");
    BOOST_CHECK_EQUAL(HexStr(hash_c), "6e083c7c4c0e68871137e3b582cb9f20a1617290589d705a2a992bc663f644ac");

    const pqsig::ScriptTree one_leaf{SingleLeaf(leaf_a)};
    BOOST_CHECK(one_leaf.root == hash_a);
    BOOST_CHECK_EQUAL(HexStr(one_leaf.leaves[0].control), "d1");
    BOOST_CHECK_EQUAL(EncodeDestination(PQMerkleRoot{one_leaf.root}), "Xq2xvzLfz9b9WdCJCLpDX7SVNL6N29pXmKm2AW4yFG1TKcCpgv9j");

    const auto two_leaves{pqsig::BuildScriptTree({leaf_a, leaf_b})};
    BOOST_REQUIRE(two_leaves);
    BOOST_CHECK_EQUAL(HexStr(two_leaves->root), "b5f1d484fbbb53afdede90802432d51bf1d931318d98dd46f7791fe35a2d9d33");
    BOOST_CHECK_EQUAL(HexStr(two_leaves->leaves[0].control), "d1" + HexStr(hash_b));
    BOOST_CHECK_EQUAL(HexStr(two_leaves->leaves[1].control), "d1" + HexStr(hash_a));
    BOOST_CHECK_EQUAL(EncodeDestination(PQMerkleRoot{two_leaves->root}), "Xq3oz6T5kgdzmVzAHdtdJNKfjCMfUEfEq646thvovsAnWeLT8CPM");

    // Signature hashes. Input 0 spends the one-leaf tree of leaf c, input 1 the two-leaf tree of
    // a and b; once in a plain transaction, once in one that carries a payload.
    SpendContext ctx{{CTxOut{50 * COIN, pqsig::ScriptForMerkleRoot(hash_c)}, CTxOut{30 * COIN, pqsig::ScriptForMerkleRoot(two_leaves->root)}}};
    const auto sighash{[&](size_t in, const uint256& leaf, uint8_t hash_type, uint8_t key_type) {
        return HexStr(ctx.SigHash(in, leaf, hash_type, key_type));
    }};
    BOOST_CHECK_EQUAL(sighash(0, hash_c, SIGHASH_ALL, 0x02), "74b0db6c246606f273b31ee5294d493176457a5dbdafb068f9b069435d158f3c");
    BOOST_CHECK_EQUAL(sighash(1, hash_a, SIGHASH_ALL, pqsig::KEY_TYPE_SLHDSA_SHA2_128S), "a6c956caae95d2c0f7a5e7be21f96099ab2a2b7dffd8e6891856b32bea0a9bf6");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_ALL, pqsig::KEY_TYPE_SHRINCS), "f9573f248bb28d537beba1b5c888f9cfbdfa37e35974a613f1763f3763034808");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_NONE, pqsig::KEY_TYPE_SHRINCS), "e136a39fbae9cfa4fe66375bdc71bee88a902ceeced09706f5909bbd3361466e");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_SINGLE, pqsig::KEY_TYPE_SHRINCS), "486a5a386c3279c93124b358dd32c262c11b2ebf92791d079a730c956d0f8b17");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_ALL | SIGHASH_ANYONECANPAY, pqsig::KEY_TYPE_SHRINCS), "797e2a6b51032e7e27a5aab80ccc8fca5657143983a2548a63f3f4aaae96b0ec");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_NONE | SIGHASH_ANYONECANPAY, pqsig::KEY_TYPE_SHRINCS), "346863dc5f6139f74199d84595794970b7970b74efdef7b474253736a6246b50");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, pqsig::KEY_TYPE_SHRINCS), "2df0e77698ec6182394c6712fb092751493bf85cd4f19654f711d8ff5ac30fdc");
    ctx.tx.nVersion = 3;
    ctx.tx.nType = 8;
    for (unsigned char byte = 0xa0; byte < 0xb0; ++byte) ctx.tx.vExtraPayload.push_back(byte);
    BOOST_CHECK_EQUAL(sighash(0, hash_c, SIGHASH_ALL, 0x02), "cef87661a593a509f1ba83a2131bfc5c8fdeca70807145fba11b1949300a1044");
    BOOST_CHECK_EQUAL(sighash(1, hash_a, SIGHASH_ALL, pqsig::KEY_TYPE_SLHDSA_SHA2_128S), "9cee19ef939ac1a0f2da513056086e04645d29d31e50225f1be9b4f20b5cbb48");
    BOOST_CHECK_EQUAL(sighash(1, hash_b, SIGHASH_ALL, pqsig::KEY_TYPE_SHRINCS), "da0a918b8c517eff99579fccd66962bf2236e90832e13dc2325efcb2138b337d");

    SelectParamsWithPQ(ChainType::TESTNET);
    BOOST_CHECK_EQUAL(EncodeDestination(PKHash(tripwire)), "yTrDDo6SqshhAagMX62LKLuvYH2p45VYSm");
    BOOST_CHECK_EQUAL(EncodeDestination(PQMerkleRoot{counting_root}), "Tq12EN9xqstnGC1yERpToDnNVamYYA1maGDR9RdcNHb5EyHrR88U");
    BOOST_CHECK_EQUAL(EncodeDestination(PQMerkleRoot{one_leaf.root}), "Tq1ZJh4SudAziApAWKnH2vMk8XQyahkdjjuisZ4r8QTATEye7NiP");
    SelectParamsWithPQ(ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(output_type_and_address)
{
    const ShrincsKey key = MakeShrincsKey(1);
    const pqsig::ScriptTree tree = SingleLeaf(pqsig::AllOfLeafScript({key.typed}));
    const CScript spk = pqsig::ScriptForMerkleRoot(tree.root);
    BOOST_CHECK_EQUAL(spk.size(), 34U);
    BOOST_CHECK(spk.IsPayToMerkleRoot());
    BOOST_CHECK(!(CScript{} << OP_1 << ToByteVector(tree.root)).IsPayToMerkleRoot());
    BOOST_CHECK(!(CScript{} << OP_2 << valtype(31, 1)).IsPayToMerkleRoot());

    std::vector<valtype> solutions;
    BOOST_CHECK(Solver(spk, solutions) == TxoutType::PQ_MERKLEROOT);
    BOOST_REQUIRE_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(uint256{solutions[0]} == tree.root);
    BOOST_CHECK_EQUAL(GetTxnOutputType(TxoutType::PQ_MERKLEROOT), "pqmerkleroot");

    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(spk, dest));
    BOOST_REQUIRE(std::holds_alternative<PQMerkleRoot>(dest));
    BOOST_CHECK(IsValidDestination(dest));
    BOOST_CHECK(GetScriptForDestination(dest) == spk);

    const std::string address{EncodeDestination(dest)};
    BOOST_CHECK_EQUAL(address.substr(0, 2), "Xq");
    BOOST_CHECK_EQUAL(address.size(), 52U);
    BOOST_CHECK(DecodeDestination(address) == dest);
    std::string mutated{address};
    mutated[10] = mutated[10] == 'a' ? 'b' : 'a';
    BOOST_CHECK(!IsValidDestination(DecodeDestination(mutated)));

    // Testnet, devnets and regtest share another prefix, and an address of one network does
    // not decode on the other.
    SelectParamsWithPQ(ChainType::REGTEST);
    const std::string test_address{EncodeDestination(dest)};
    BOOST_CHECK_EQUAL(test_address.substr(0, 2), "Tq");
    BOOST_CHECK(DecodeDestination(test_address) == dest);
    BOOST_CHECK(!IsValidDestination(DecodeDestination(address)));
    SelectParamsWithPQ(ChainType::MAIN);
    BOOST_CHECK(!IsValidDestination(DecodeDestination(test_address)));
    // Legacy addresses are unaffected.
    const CTxDestination legacy{PKHash(MakeEcdsaKey(3).GetPubKey())};
    BOOST_CHECK(DecodeDestination(EncodeDestination(legacy)) == legacy);
}

BOOST_AUTO_TEST_CASE(standardness_and_dust)
{
    const ShrincsKey key = MakeShrincsKey(1);
    const CScript spk = pqsig::ScriptForMerkleRoot(SingleLeaf(pqsig::AllOfLeafScript({key.typed})).root);
    TxoutType type;
    BOOST_CHECK(!IsStandard(spk, std::nullopt, type));
    BOOST_CHECK(!IsStandard(spk, std::nullopt, type, /*pq_active=*/false));
    BOOST_CHECK(IsStandard(spk, std::nullopt, type, /*pq_active=*/true));
    BOOST_CHECK(type == TxoutType::PQ_MERKLEROOT);

    const CFeeRate rate{3000};
    const CTxOut legacy{0, GetScriptForDestination(PKHash(MakeEcdsaKey(3).GetPubKey()))};
    BOOST_CHECK_EQUAL(GetDustThreshold(legacy, rate), 546);
    // 43 bytes of output and 650 bytes to spend it
    BOOST_CHECK_EQUAL(GetDustThreshold(CTxOut{0, spk}, rate), 2079);

    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(COutPoint{uint256::ONE, 0}, CScript{} << valtype(2000, 1));
    tx.vout.emplace_back(COIN, spk);
    std::string reason;
    BOOST_CHECK(!IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
    BOOST_CHECK(IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason, /*pq_active=*/true));
    tx.vin[0].scriptSig = CScript{} << valtype(8000, 1) << valtype(8000, 1) << valtype(8000, 1) << valtype(1000, 1);
    BOOST_CHECK(!IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason, /*pq_active=*/true));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
    tx.vin[0].scriptSig = CScript{};
    BOOST_CHECK(!IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason, /*pq_active=*/false));
    BOOST_CHECK_EQUAL(reason, "scriptpubkey");
    tx.vout[0].nValue = 2078;
    BOOST_CHECK(!IsStandardTx(CTransaction{tx}, std::nullopt, true, rate, reason, /*pq_active=*/true));
    BOOST_CHECK_EQUAL(reason, "dust");
}

BOOST_AUTO_TEST_CASE(leaf_script_and_tree_helpers)
{
    const ShrincsKey shrincs_key = MakeShrincsKey(1);
    const SlhDsaKey slh_key = MakeSlhDsaKey(2);
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const pqsig::TypedPubKey ecdsa{pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())};

    BOOST_CHECK(pqsig::IsValidTypedPubKey(shrincs_key.typed));
    BOOST_CHECK(pqsig::IsValidTypedPubKey(slh_key.typed));
    BOOST_CHECK(pqsig::IsValidTypedPubKey(ecdsa));
    BOOST_CHECK(!pqsig::IsValidTypedPubKey({}));
    BOOST_CHECK(!pqsig::IsValidTypedPubKey(Span{shrincs_key.typed}.first(48)));
    BOOST_CHECK(!pqsig::IsValidTypedPubKey(valtype(33, 0x55)));
    CKey uncompressed;
    uncompressed.Set(ecdsa_key.begin(), ecdsa_key.end(), /*fCompressedIn=*/false);
    BOOST_CHECK(pqsig::TypedEcdsaPubKey(uncompressed.GetPubKey()).empty());

    for (const std::vector<pqsig::TypedPubKey>& keys : {std::vector<pqsig::TypedPubKey>{shrincs_key.typed},
                                                        {ecdsa, shrincs_key.typed},
                                                        {slh_key.typed, ecdsa, shrincs_key.typed}}) {
        const CScript script = pqsig::AllOfLeafScript(keys);
        const auto parsed = pqsig::ParseAllOfLeafScript(script);
        BOOST_REQUIRE(parsed.has_value());
        BOOST_CHECK(*parsed == keys);
    }
    BOOST_CHECK(!pqsig::ParseAllOfLeafScript(CScript{}).has_value());
    BOOST_CHECK(!pqsig::ParseAllOfLeafScript(CScript{} << shrincs_key.typed << OP_CHECKSIGVERIFY).has_value());
    BOOST_CHECK(!pqsig::ParseAllOfLeafScript(CScript{} << shrincs_key.typed << OP_CHECKSIG << OP_NOP).has_value());
    BOOST_CHECK(!pqsig::ParseAllOfLeafScript(CScript{} << valtype(33, 0x55) << OP_CHECKSIG).has_value());

    BOOST_CHECK(!pqsig::BuildScriptTree({}).has_value());
    // Every leaf of trees of 1 to 9 leaves proves the root through its control block.
    for (size_t count = 1; count <= 9; ++count) {
        std::vector<CScript> scripts;
        for (size_t i = 0; i < count; ++i) scripts.push_back(CScript{} << static_cast<int64_t>(i + 100) << OP_DROP << OP_TRUE);
        const auto tree = pqsig::BuildScriptTree(scripts);
        BOOST_REQUIRE(tree.has_value());
        BOOST_REQUIRE_EQUAL(tree->leaves.size(), count);
        for (size_t i = 0; i < count; ++i) {
            const pqsig::LeafSpend& leaf{tree->leaves[i]};
            BOOST_CHECK(leaf.script == scripts[i]);
            BOOST_CHECK_EQUAL(leaf.control[0], PQ_LEAF_VERSION | 1);
            BOOST_CHECK_EQUAL((leaf.control.size() - 1) % 32, 0U);
            BOOST_CHECK(ComputePQMerkleRoot(leaf.control, LeafHash(leaf)) == tree->root);
        }
        if (count == 1) {
            BOOST_CHECK(tree->root == ComputePQLeafHash(PQ_LEAF_VERSION, scripts[0]));
            BOOST_CHECK_EQUAL(tree->leaves[0].control.size(), 1U);
        }
    }
    // Branch hashing does not depend on the order of the children.
    const uint256 a{uint256::ONE}, b{uint256{2}};
    BOOST_CHECK(ComputePQBranchHash(a, b) == ComputePQBranchHash(b, a));
    BOOST_CHECK(ComputePQBranchHash(a, b) != ComputePQBranchHash(a, a));
}

BOOST_AUTO_TEST_CASE(valid_spends_with_each_scheme)
{
    const ShrincsKey shrincs_key = MakeShrincsKey(1);
    const SlhDsaKey slh_key = MakeSlhDsaKey(2);
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const pqsig::TypedPubKey ecdsa{pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())};

    const pqsig::ScriptTree shrincs_tree = SingleLeaf(pqsig::AllOfLeafScript({shrincs_key.typed}));
    const pqsig::ScriptTree slh_tree = SingleLeaf(pqsig::AllOfLeafScript({slh_key.typed}));
    const pqsig::ScriptTree ecdsa_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa}));
    const pqsig::ScriptTree hybrid_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa, shrincs_key.typed}));

    SpendContext ctx{{PQOutput(shrincs_tree), PQOutput(slh_tree, 3 * COIN), PQOutput(ecdsa_tree), PQOutput(hybrid_tree), PQOutput(shrincs_tree, COIN), PQOutput(shrincs_tree, 5 * COIN)}};
    const auto& sl{shrincs_tree.leaves[0]};
    ctx.tx.vin[0].scriptSig = SpendScriptSig({ShrincsSig(ctx, 0, LeafHash(sl), shrincs_key, 0)}, sl);
    ctx.tx.vin[1].scriptSig = SpendScriptSig({SlhDsaSig(ctx, 1, LeafHash(slh_tree.leaves[0]), slh_key)}, slh_tree.leaves[0]);
    ctx.tx.vin[2].scriptSig = SpendScriptSig({EcdsaSig(ctx, 2, LeafHash(ecdsa_tree.leaves[0]), ecdsa_key)}, ecdsa_tree.leaves[0]);
    const auto& hl{hybrid_tree.leaves[0]};
    // The script checks the ECDSA key first, so its signature is on top.
    ctx.tx.vin[3].scriptSig = SpendScriptSig({ShrincsSig(ctx, 3, LeafHash(hl), shrincs_key, 1), EcdsaSig(ctx, 3, LeafHash(hl), ecdsa_key)}, hl);
    // A later state, and the stateless path, of the same key
    ctx.tx.vin[4].scriptSig = SpendScriptSig({ShrincsSig(ctx, 4, LeafHash(sl), shrincs_key, 4)}, sl);
    ctx.tx.vin[5].scriptSig = SpendScriptSig({ShrincsSig(ctx, 5, LeafHash(sl), shrincs_key, std::nullopt)}, sl);

    for (size_t in = 0; in < ctx.tx.vin.size(); ++in) {
        BOOST_CHECK_MESSAGE(ctx.Verify(in) == SCRIPT_ERR_OK, "input " << in << ": " << ScriptErrorString(ctx.Verify(in)));
    }
    // Sizes of the spending data: signature, leaf script and control block with their push opcodes
    BOOST_CHECK_EQUAL(ctx.tx.vin[0].scriptSig.size(), 3 + 549 + 1 + 51 + 1 + 1U);
    BOOST_CHECK_EQUAL(ctx.tx.vin[1].scriptSig.size(), 3 + 7857 + 1 + 35 + 1 + 1U);
    BOOST_CHECK_EQUAL(ctx.tx.vin[5].scriptSig.size(), 3 + 5778 + 1 + 51 + 1 + 1U);

    // Without the post-quantum flag the old rules apply: a large element fails, and
    // the output is spendable with nothing at all.
    BOOST_CHECK(ctx.Verify(0, STANDARD_SCRIPT_VERIFY_FLAGS) == SCRIPT_ERR_PUSH_SIZE);
    ctx.tx.vin[0].scriptSig = CScript{};
    BOOST_CHECK(ctx.Verify(0, SCRIPT_VERIFY_P2SH) == SCRIPT_ERR_OK);
    BOOST_CHECK(ctx.Verify(0) == SCRIPT_ERR_PQ_SPEND_STACK);

    // Signatures are bound to their input.
    ctx.tx.vin[4].scriptSig = ctx.tx.vin[5].scriptSig;
    BOOST_CHECK(ctx.Verify(4) == SCRIPT_ERR_PQ_SIG);

    // The caching checker gives the same answers, with and without a warm cache.
    const CTransaction tx{ctx.tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{ctx.spent}, true);
    for (int round = 0; round < 2; ++round) {
        for (const size_t in : {size_t{1}, size_t{3}, size_t{5}}) {
            ScriptError err;
            BOOST_CHECK(VerifyScript(tx.vin[in].scriptSig, ctx.spent[in].scriptPubKey, PQ_FLAGS,
                                     CachingTransactionSignatureChecker{&tx, static_cast<unsigned int>(in), ctx.spent[in].nValue, txdata, /*storeIn=*/true}, &err));
        }
        ScriptError err;
        BOOST_CHECK(!VerifyScript(tx.vin[4].scriptSig, ctx.spent[4].scriptPubKey, PQ_FLAGS,
                                  CachingTransactionSignatureChecker{&tx, 4, ctx.spent[4].nValue, txdata, /*storeIn=*/true}, &err));
        BOOST_CHECK(err == SCRIPT_ERR_PQ_SIG);
    }
}

BOOST_AUTO_TEST_CASE(merkle_paths_and_control_blocks)
{
    const ShrincsKey key_a = MakeShrincsKey(1);
    const ShrincsKey key_b = MakeShrincsKey(2);
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const std::vector<CScript> scripts{
        pqsig::AllOfLeafScript({pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())}),
        pqsig::AllOfLeafScript({key_a.typed}),
        pqsig::AllOfLeafScript({key_b.typed}),
    };
    const auto tree = pqsig::BuildScriptTree(scripts);
    BOOST_REQUIRE(tree.has_value());
    SpendContext ctx{{PQOutput(*tree), PQOutput(*tree), PQOutput(*tree)}};
    ctx.tx.vin[0].scriptSig = SpendScriptSig({EcdsaSig(ctx, 0, LeafHash(tree->leaves[0]), ecdsa_key)}, tree->leaves[0]);
    ctx.tx.vin[1].scriptSig = SpendScriptSig({ShrincsSig(ctx, 1, LeafHash(tree->leaves[1]), key_a, 0)}, tree->leaves[1]);
    ctx.tx.vin[2].scriptSig = SpendScriptSig({ShrincsSig(ctx, 2, LeafHash(tree->leaves[2]), key_b, 0)}, tree->leaves[2]);
    for (size_t in = 0; in < 3; ++in) BOOST_CHECK(ctx.Verify(in) == SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(tree->leaves[0].control.size(), 1 + 2 * 32U);
    BOOST_CHECK_EQUAL(tree->leaves[2].control.size(), 1 + 32U);

    const valtype sig{ShrincsSig(ctx, 1, LeafHash(tree->leaves[1]), key_a, 0)};
    const auto with_control = [&](valtype control) {
        pqsig::LeafSpend leaf{tree->leaves[1]};
        leaf.control = std::move(control);
        ctx.tx.vin[1].scriptSig = SpendScriptSig({sig}, leaf);
        return ctx.Verify(1);
    };
    const valtype good{tree->leaves[1].control};
    BOOST_CHECK(with_control(good) == SCRIPT_ERR_OK);
    // A path to another leaf, a damaged path, and paths of the wrong length
    BOOST_CHECK(with_control(tree->leaves[2].control) == SCRIPT_ERR_PQ_ROOT_MISMATCH);
    valtype flipped{good};
    flipped[40] ^= 1;
    BOOST_CHECK(with_control(flipped) == SCRIPT_ERR_PQ_ROOT_MISMATCH);
    BOOST_CHECK(with_control(valtype(good.begin(), good.begin() + 33)) == SCRIPT_ERR_PQ_ROOT_MISMATCH);
    BOOST_CHECK(with_control({}) == SCRIPT_ERR_PQ_CONTROL_SIZE);
    BOOST_CHECK(with_control(valtype(good.begin(), good.end() - 1)) == SCRIPT_ERR_PQ_CONTROL_SIZE);
    valtype longer{good};
    longer.push_back(0);
    BOOST_CHECK(with_control(longer) == SCRIPT_ERR_PQ_CONTROL_SIZE);
    BOOST_CHECK(with_control(valtype(1 + 32 * 129, 0xd1)) == SCRIPT_ERR_PQ_CONTROL_SIZE);
    BOOST_CHECK(with_control(valtype(1 + 32 * 128, 0xd1)) == SCRIPT_ERR_PQ_ROOT_MISMATCH);
    // The low bit of the control byte must be set.
    valtype even{good};
    even[0] = PQ_LEAF_VERSION;
    BOOST_CHECK(with_control(even) == SCRIPT_ERR_PQ_CONTROL_SIZE);
    // Another leaf version commits to another leaf hash.
    valtype other_version{good};
    other_version[0] = 0xc1;
    BOOST_CHECK(with_control(other_version) == SCRIPT_ERR_PQ_ROOT_MISMATCH);

    // A leaf of a version reserved for upgrades passes whatever its script is, and is discouraged.
    const CScript nonsense{CScript{} << OP_RETURN};
    const uint256 future_leaf{ComputePQLeafHash(0xc2, nonsense)};
    SpendContext future{{CTxOut{COIN, pqsig::ScriptForMerkleRoot(future_leaf)}}};
    future.tx.vin[0].scriptSig = CScript{} << valtype{nonsense.begin(), nonsense.end()} << valtype{0xc3};
    BOOST_CHECK(future.Verify(0, PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ) == SCRIPT_ERR_OK);
    BOOST_CHECK(future.Verify(0) == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ_LEAF_VERSION);
}

BOOST_AUTO_TEST_CASE(invalid_signatures_and_keys)
{
    const ShrincsKey key = MakeShrincsKey(1);
    const SlhDsaKey slh_key = MakeSlhDsaKey(2);
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const pqsig::ScriptTree tree = SingleLeaf(pqsig::AllOfLeafScript({key.typed}));
    const auto& leaf{tree.leaves[0]};
    SpendContext ctx{{PQOutput(tree)}};
    const valtype good{ShrincsSig(ctx, 0, LeafHash(leaf), key, 0)};
    const auto with_sig = [&](const valtype& sig) {
        ctx.tx.vin[0].scriptSig = SpendScriptSig({sig}, leaf);
        return ctx.Verify(0);
    };
    BOOST_CHECK(with_sig(good) == SCRIPT_ERR_OK);

    for (const size_t pos : {size_t{0}, size_t{1}, size_t{17}, size_t{18}, size_t{20}, size_t{300}, good.size() - 2}) {
        valtype bad{good};
        bad[pos] ^= 0x04;
        const ScriptError err{with_sig(bad)};
        BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_PQ_SIG, "byte " << pos << ": " << ScriptErrorString(err));
    }
    // Hash type: another defined one signs another message, an undefined one is refused outright.
    valtype other_type{good};
    other_type.back() = SIGHASH_NONE;
    BOOST_CHECK(with_sig(other_type) == SCRIPT_ERR_PQ_SIG);
    for (const uint8_t undefined : {uint8_t{0}, uint8_t{4}, uint8_t{0x80}, uint8_t{0x84}, uint8_t{0x41}}) {
        valtype bad{good};
        bad.back() = undefined;
        BOOST_CHECK(with_sig(bad) == SCRIPT_ERR_SIG_HASHTYPE);
    }
    // Sizes no SHRINCS signature has
    BOOST_CHECK(with_sig(valtype(548, 1)) == SCRIPT_ERR_PQ_SIG_SIZE);
    BOOST_CHECK(with_sig(valtype(5779, 1)) == SCRIPT_ERR_PQ_SIG_SIZE);
    BOOST_CHECK(with_sig(valtype(1, SIGHASH_ALL)) == SCRIPT_ERR_PQ_SIG_SIZE);
    // A size some SHRINCS signature has, with contents none has
    BOOST_CHECK(with_sig(valtype(549, 1)) == SCRIPT_ERR_PQ_SIG);
    // An empty signature is a failed check, not a failed script, until the script ends on it.
    BOOST_CHECK(with_sig({}) == SCRIPT_ERR_EVAL_FALSE);

    const auto run_leaf = [&](const CScript& leaf_script, const std::vector<valtype>& stack, unsigned int flags = PQ_FLAGS) {
        const pqsig::ScriptTree t = SingleLeaf(leaf_script);
        SpendContext c{{PQOutput(t)}};
        c.tx.vin[0].scriptSig = SpendScriptSig(stack, t.leaves[0]);
        return c.Verify(0, flags);
    };
    BOOST_CHECK(run_leaf(CScript{} << key.typed << OP_CHECKSIGVERIFY << OP_TRUE, {{}}) == SCRIPT_ERR_CHECKSIGVERIFY);
    BOOST_CHECK(run_leaf(CScript{} << key.typed << OP_CHECKSIG << OP_NOT, {{}}) == SCRIPT_ERR_OK);

    // Public keys: empty, of the wrong size for their type, and of a type that is never valid
    const valtype any_sig(549, 1);
    BOOST_CHECK(run_leaf(CScript{} << valtype{} << OP_CHECKSIG, {any_sig}) == SCRIPT_ERR_PUBKEYTYPE);
    BOOST_CHECK(run_leaf(CScript{} << valtype(key.typed.begin(), key.typed.end() - 1) << OP_CHECKSIG, {any_sig}) == SCRIPT_ERR_PUBKEYTYPE);
    BOOST_CHECK(run_leaf(CScript{} << valtype(slh_key.typed.begin(), slh_key.typed.end() - 1) << OP_CHECKSIG, {{}}) == SCRIPT_ERR_PUBKEYTYPE);
    valtype long_ecdsa{pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())};
    long_ecdsa.push_back(0);
    BOOST_CHECK(run_leaf(CScript{} << long_ecdsa << OP_CHECKSIG, {any_sig}) == SCRIPT_ERR_PUBKEYTYPE);
    CKey uncompressed;
    uncompressed.Set(ecdsa_key.begin(), ecdsa_key.end(), false);
    BOOST_CHECK(run_leaf(CScript{} << ToByteVector(uncompressed.GetPubKey()) << OP_CHECKSIG, {any_sig}) == SCRIPT_ERR_PUBKEYTYPE);
    for (const uint8_t never : {uint8_t{0}, uint8_t{4}, uint8_t{6}, uint8_t{7}}) {
        BOOST_CHECK(run_leaf(CScript{} << valtype(33, never) << OP_CHECKSIG, {any_sig}) == SCRIPT_ERR_PUBKEYTYPE);
    }
    // A key type reserved for upgrades accepts any non-empty signature, and is discouraged.
    const CScript reserved{CScript{} << valtype(20, 0x55) << OP_CHECKSIG};
    BOOST_CHECK(run_leaf(reserved, {valtype{1}}) == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ_KEY_TYPE);
    BOOST_CHECK(run_leaf(reserved, {valtype{1}}, PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(reserved, {{}}, PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ) == SCRIPT_ERR_EVAL_FALSE);

    // ECDSA in a leaf: strict encoding and low S are consensus there.
    const pqsig::ScriptTree ecdsa_tree = SingleLeaf(pqsig::AllOfLeafScript({pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())}));
    SpendContext ectx{{PQOutput(ecdsa_tree)}};
    const valtype ecdsa_good{EcdsaSig(ectx, 0, LeafHash(ecdsa_tree.leaves[0]), ecdsa_key)};
    const auto with_ecdsa = [&](const valtype& sig) {
        ectx.tx.vin[0].scriptSig = SpendScriptSig({sig}, ecdsa_tree.leaves[0]);
        return ectx.Verify(0, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ);
    };
    BOOST_CHECK(with_ecdsa(ecdsa_good) == SCRIPT_ERR_OK);
    valtype wrong{ecdsa_good};
    wrong[10] ^= 1;
    BOOST_CHECK(with_ecdsa(wrong) == SCRIPT_ERR_PQ_SIG);
    BOOST_CHECK(with_ecdsa(valtype(72, 1)) == SCRIPT_ERR_SIG_DER);
    valtype bad_type{ecdsa_good};
    bad_type.back() = 0x04;
    BOOST_CHECK(with_ecdsa(bad_type) == SCRIPT_ERR_SIG_HASHTYPE);
    // The legacy signature hash does not verify in a leaf.
    valtype legacy_sig;
    BOOST_REQUIRE(ecdsa_key.Sign(SignatureHash(ecdsa_tree.leaves[0].script, ectx.tx, 0, SIGHASH_ALL, 50 * COIN, SigVersion::BASE), legacy_sig));
    BOOST_CHECK(with_ecdsa(WithHashType(legacy_sig)) == SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(signature_hash_commitments)
{
    const ShrincsKey key = MakeShrincsKey(1);
    const pqsig::ScriptTree tree = SingleLeaf(pqsig::AllOfLeafScript({key.typed}));
    const auto& leaf{tree.leaves[0]};
    const uint256 leaf_hash{LeafHash(leaf)};
    const CTxOut other{7 * COIN, GetScriptForDestination(PKHash(MakeEcdsaKey(3).GetPubKey()))};

    const auto signed_ctx = [&](uint8_t hash_type) {
        SpendContext ctx{{other, PQOutput(tree), other}};
        ctx.tx.vin[1].scriptSig = SpendScriptSig({ShrincsSig(ctx, 1, leaf_hash, key, 0, hash_type)}, leaf);
        BOOST_REQUIRE(ctx.Verify(1) == SCRIPT_ERR_OK);
        return ctx;
    };
    const auto expect = [&](uint8_t hash_type, const std::function<void(SpendContext&)>& mutate, bool still_valid, const std::string& what) {
        SpendContext ctx = signed_ctx(hash_type);
        mutate(ctx);
        BOOST_CHECK_MESSAGE((ctx.Verify(1) == SCRIPT_ERR_OK) == still_valid, what << " under hash type " << int{hash_type});
    };

    for (const uint8_t base : {uint8_t{SIGHASH_ALL}, uint8_t{SIGHASH_NONE}, uint8_t{SIGHASH_SINGLE}}) {
        for (const uint8_t acp : {uint8_t{0}, uint8_t{SIGHASH_ANYONECANPAY}}) {
            const uint8_t ht = base | acp;
            const bool commits_all_inputs{acp == 0};
            // Always committed: version, type, lock time, extra payload, this input's outpoint,
            // sequence, amount and script.
            expect(ht, [](SpendContext& c) { c.tx.nVersion = 1; }, false, "version");
            expect(ht, [](SpendContext& c) { c.tx.nType = 9; }, false, "type");
            expect(ht, [](SpendContext& c) { c.tx.nLockTime += 1; }, false, "lock time");
            expect(ht, [](SpendContext& c) { c.tx.nVersion = 3; c.tx.nType = 0; }, false, "special version");
            expect(ht, [](SpendContext& c) { c.tx.vExtraPayload = {1, 2, 3}; }, false, "extra payload");
            expect(ht, [](SpendContext& c) { c.tx.vin[1].prevout.n += 1; }, false, "own outpoint");
            expect(ht, [](SpendContext& c) { c.tx.vin[1].nSequence -= 1; }, false, "own sequence");
            expect(ht, [](SpendContext& c) { c.spent[1].nValue -= 1; }, false, "own amount");
            // Other inputs
            expect(ht, [](SpendContext& c) { c.tx.vin[0].prevout.n += 1; }, !commits_all_inputs, "other outpoint");
            expect(ht, [](SpendContext& c) { c.tx.vin[2].nSequence -= 1; }, !commits_all_inputs, "other sequence");
            expect(ht, [](SpendContext& c) { c.spent[0].nValue += 1; }, !commits_all_inputs, "other amount");
            expect(ht, [](SpendContext& c) { c.spent[2].scriptPubKey << OP_NOP; }, !commits_all_inputs, "other script");
            // The scriptSigs of other inputs are never committed.
            expect(ht, [](SpendContext& c) { c.tx.vin[0].scriptSig << OP_TRUE; }, true, "other scriptSig");
            // Outputs
            expect(ht, [](SpendContext& c) { c.tx.vout[1].nValue -= 1; }, base == SIGHASH_NONE, "matching output");
            expect(ht, [](SpendContext& c) { c.tx.vout[0].nValue -= 1; }, base != SIGHASH_ALL, "other output");
            expect(ht, [](SpendContext& c) { c.tx.vout.emplace_back(1, CScript{} << OP_TRUE); }, base != SIGHASH_ALL, "added output");
        }
    }
    // SIGHASH_SINGLE commits to the output at the input's index and to no other.
    expect(SIGHASH_SINGLE, [](SpendContext& c) { c.tx.vout[1].scriptPubKey << OP_NOP; }, false, "matching output script");

    // SIGHASH_SINGLE without a matching output has no signature hash at all.
    SpendContext ctx{{other, PQOutput(tree), other}};
    ctx.tx.vout.resize(1);
    ScriptExecutionData execdata;
    execdata.m_leaf_hash = leaf_hash;
    execdata.m_leaf_hash_init = true;
    uint256 hash;
    const PrecomputedTransactionData txdata{ctx.TxData()};
    BOOST_CHECK(!SignatureHashPQ(hash, execdata, ctx.tx, 1, SIGHASH_SINGLE, pqsig::KEY_TYPE_SHRINCS, txdata));
    BOOST_CHECK(SignatureHashPQ(hash, execdata, ctx.tx, 0, SIGHASH_SINGLE, pqsig::KEY_TYPE_SHRINCS, txdata));
    BOOST_CHECK(!SignatureHashPQ(hash, execdata, ctx.tx, 0, 0, pqsig::KEY_TYPE_SHRINCS, txdata));
    BOOST_CHECK(!SignatureHashPQ(hash, execdata, ctx.tx, 0, 4, pqsig::KEY_TYPE_SHRINCS, txdata));
    // The leaf and the key type are committed.
    uint256 base_hash, other_hash;
    BOOST_REQUIRE(SignatureHashPQ(base_hash, execdata, ctx.tx, 0, SIGHASH_ALL, pqsig::KEY_TYPE_SHRINCS, txdata));
    BOOST_REQUIRE(SignatureHashPQ(other_hash, execdata, ctx.tx, 0, SIGHASH_ALL, pqsig::KEY_TYPE_SLHDSA_SHA2_128S, txdata));
    BOOST_CHECK(base_hash != other_hash);
    execdata.m_leaf_hash = uint256::ONE;
    BOOST_REQUIRE(SignatureHashPQ(other_hash, execdata, ctx.tx, 0, SIGHASH_ALL, pqsig::KEY_TYPE_SHRINCS, txdata));
    BOOST_CHECK(base_hash != other_hash);
    // Without the spent outputs there is nothing to sign or verify.
    PrecomputedTransactionData no_spent;
    no_spent.Init(ctx.tx, {}, true);
    BOOST_CHECK(!SignatureHashPQ(hash, execdata, ctx.tx, 0, SIGHASH_ALL, pqsig::KEY_TYPE_SHRINCS, no_spent));
}

BOOST_AUTO_TEST_CASE(scriptsig_rules)
{
    const ShrincsKey key = MakeShrincsKey(1);
    const pqsig::ScriptTree tree = SingleLeaf(pqsig::AllOfLeafScript({key.typed}));
    const auto& leaf{tree.leaves[0]};
    SpendContext ctx{{PQOutput(tree)}};
    const valtype sig{ShrincsSig(ctx, 0, LeafHash(leaf), key, 0)};
    const valtype script_bytes{leaf.script.begin(), leaf.script.end()};
    const auto with_scriptsig = [&](const CScript& script_sig) {
        ctx.tx.vin[0].scriptSig = script_sig;
        return ctx.Verify(0);
    };
    BOOST_CHECK(with_scriptsig(CScript{} << sig << script_bytes << leaf.control) == SCRIPT_ERR_OK);
    // Anything but a push
    BOOST_CHECK(with_scriptsig(CScript{} << sig << OP_NOP << script_bytes << leaf.control) == SCRIPT_ERR_SIG_PUSHONLY);
    BOOST_CHECK(with_scriptsig(CScript{} << sig << OP_RESERVED << script_bytes << leaf.control) == SCRIPT_ERR_SIG_PUSHONLY);
    // A push that is not minimal: the control block through OP_PUSHDATA1
    CScript non_minimal{CScript{} << sig << script_bytes};
    non_minimal << OP_PUSHDATA1 << static_cast<opcodetype>(leaf.control.size());
    non_minimal.insert(non_minimal.end(), leaf.control.begin(), leaf.control.end());
    BOOST_CHECK(with_scriptsig(non_minimal) == SCRIPT_ERR_MINIMALDATA);
    // A truncated push
    CScript truncated{CScript{} << sig << script_bytes};
    truncated << static_cast<opcodetype>(5) << OP_NOP;
    BOOST_CHECK(with_scriptsig(truncated) == SCRIPT_ERR_BAD_OPCODE);
    // An element left over, below or above the signature
    BOOST_CHECK(with_scriptsig(CScript{} << valtype{0x42} << sig << script_bytes << leaf.control) == SCRIPT_ERR_CLEANSTACK);
    // A one-byte element holding 1 to 16 must be pushed with OP_1 to OP_16.
    BOOST_CHECK(with_scriptsig(CScript{} << valtype{5} << sig << script_bytes << leaf.control) == SCRIPT_ERR_MINIMALDATA);
    BOOST_CHECK(with_scriptsig(CScript{} << OP_5 << sig << script_bytes << leaf.control) == SCRIPT_ERR_CLEANSTACK);
    // Too few elements
    BOOST_CHECK(with_scriptsig(CScript{} << leaf.control) == SCRIPT_ERR_PQ_SPEND_STACK);
    BOOST_CHECK(with_scriptsig(CScript{} << script_bytes << leaf.control) == SCRIPT_ERR_INVALID_STACK_OPERATION);

    // Element and scriptSig size limits, on a leaf that drops what it is given
    const pqsig::ScriptTree drop_tree = SingleLeaf(CScript{} << OP_DROP << OP_TRUE);
    const auto& drop_leaf{drop_tree.leaves[0]};
    SpendContext dctx{{PQOutput(drop_tree)}};
    dctx.tx.vin[0].scriptSig = SpendScriptSig({valtype(MAX_PQ_SCRIPT_ELEMENT_SIZE, 1)}, drop_leaf);
    BOOST_CHECK(dctx.Verify(0) == SCRIPT_ERR_OK);
    dctx.tx.vin[0].scriptSig = SpendScriptSig({valtype(MAX_PQ_SCRIPT_ELEMENT_SIZE + 1, 1)}, drop_leaf);
    BOOST_CHECK(dctx.Verify(0) == SCRIPT_ERR_PUSH_SIZE);

    const pqsig::ScriptTree many_tree = SingleLeaf(CScript{} << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_DROP << OP_TRUE);
    SpendContext mctx{{PQOutput(many_tree)}};
    std::vector<valtype> big(13, valtype(7680, 1));
    mctx.tx.vin[0].scriptSig = SpendScriptSig(big, many_tree.leaves[0]);
    BOOST_CHECK_GT(mctx.tx.vin[0].scriptSig.size(), MAX_PQ_SCRIPTSIG_SIZE - 150);
    BOOST_CHECK_LE(mctx.tx.vin[0].scriptSig.size(), MAX_PQ_SCRIPTSIG_SIZE);
    BOOST_CHECK(mctx.Verify(0) == SCRIPT_ERR_OK);
    big[0].resize(7900);
    mctx.tx.vin[0].scriptSig = SpendScriptSig(big, many_tree.leaves[0]);
    BOOST_CHECK_GT(mctx.tx.vin[0].scriptSig.size(), MAX_PQ_SCRIPTSIG_SIZE);
    BOOST_CHECK(mctx.Verify(0) == SCRIPT_ERR_SCRIPT_SIZE);

    // More elements than the stack may hold
    const pqsig::ScriptTree true_tree = SingleLeaf(CScript{} << OP_TRUE);
    SpendContext sctx{{PQOutput(true_tree)}};
    sctx.tx.vin[0].scriptSig = SpendScriptSig(std::vector<valtype>(MAX_STACK_SIZE, valtype{}), true_tree.leaves[0]);
    BOOST_CHECK(sctx.Verify(0) == SCRIPT_ERR_STACK_SIZE);
}

BOOST_AUTO_TEST_CASE(leaf_script_rules)
{
    const auto run_leaf = [&](const CScript& leaf_script, const std::vector<valtype>& stack) {
        const pqsig::ScriptTree t = SingleLeaf(leaf_script);
        SpendContext c{{PQOutput(t)}};
        c.tx.vin[0].scriptSig = SpendScriptSig(stack, t.leaves[0]);
        return c.Verify(0);
    };
    const valtype big(600, 3);
    const valtype small(MAX_SCRIPT_ELEMENT_SIZE, 3);

    // Opcodes that are not available, executed or not
    for (const opcodetype op : {OP_CODESEPARATOR, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKDATASIG, OP_CHECKDATASIGVERIFY}) {
        BOOST_CHECK(run_leaf(CScript{} << OP_TRUE << OP_FALSE << OP_IF << op << OP_ENDIF, {}) == SCRIPT_ERR_PQ_OPCODE);
    }
    // OP_IF takes exactly empty or 0x01.
    const CScript branch{CScript{} << OP_IF << OP_TRUE << OP_ELSE << OP_TRUE << OP_ENDIF};
    BOOST_CHECK(run_leaf(branch, {valtype{1}}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(branch, {valtype{}}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(branch, {valtype{2}}) == SCRIPT_ERR_PQ_MINIMALIF);
    BOOST_CHECK(run_leaf(branch, {valtype{0}}) == SCRIPT_ERR_PQ_MINIMALIF);
    BOOST_CHECK(run_leaf(branch, {valtype{1, 0}}) == SCRIPT_ERR_PQ_MINIMALIF);
    BOOST_CHECK(run_leaf(CScript{} << OP_NOTIF << OP_TRUE << OP_ELSE << OP_TRUE << OP_ENDIF, {valtype{2}}) == SCRIPT_ERR_PQ_MINIMALIF);
    // Numbers must be minimally encoded.
    BOOST_CHECK(run_leaf(CScript{} << OP_1ADD << OP_DROP << OP_TRUE, {valtype{1, 0}}) == SCRIPT_ERR_UNKNOWN_ERROR);
    // Pushes in the script itself keep the 520 byte limit.
    BOOST_CHECK(run_leaf(CScript{} << valtype(521, 1) << OP_DROP << OP_TRUE, {}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << small << OP_DROP << OP_TRUE, {}) == SCRIPT_ERR_OK);
    // A leaf script is itself an element of the scriptSig, which bounds its size.
    CScript long_script;
    for (int i = 0; i < 15; ++i) long_script << small << OP_DROP;
    long_script << OP_TRUE;
    BOOST_CHECK_LE(long_script.size(), size_t{MAX_PQ_SCRIPT_ELEMENT_SIZE});
    BOOST_CHECK(run_leaf(long_script, {}) == SCRIPT_ERR_OK);
    long_script << small << OP_DROP;
    BOOST_CHECK_GT(long_script.size(), size_t{MAX_PQ_SCRIPT_ELEMENT_SIZE});
    BOOST_CHECK(run_leaf(long_script, {}) == SCRIPT_ERR_PUSH_SIZE);

    // A large element may be moved, measured, compared, hashed and dropped, but not copied.
    BOOST_CHECK(run_leaf(CScript{} << OP_DROP << OP_TRUE, {big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_SIZE << 600 << OP_EQUALVERIFY << OP_DROP << OP_TRUE, {big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_SHA256 << OP_SIZE << 32 << OP_EQUALVERIFY << OP_DROP << OP_TRUE, {big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_EQUAL, {big, big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_SWAP << OP_DROP << OP_SIZE << 600 << OP_EQUALVERIFY << OP_DROP << OP_TRUE, {valtype{9}, big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_TOALTSTACK << OP_FROMALTSTACK << OP_DROP << OP_TRUE, {big}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_1 << OP_ROLL << OP_DROP << OP_DROP << OP_TRUE, {big, valtype{9}}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_DUP << OP_2DROP << OP_TRUE, {big}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_IFDUP << OP_2DROP << OP_TRUE, {big}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_2DUP << OP_2DROP << OP_2DROP << OP_TRUE, {big, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_2DUP << OP_2DROP << OP_2DROP << OP_TRUE, {valtype{9}, big}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_3DUP << OP_2DROP << OP_2DROP << OP_2DROP << OP_TRUE, {valtype{9}, big, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_OVER << OP_2DROP << OP_DROP << OP_TRUE, {big, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_2OVER << OP_2DROP << OP_2DROP << OP_2DROP << OP_TRUE, {big, valtype{9}, valtype{9}, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_1 << OP_PICK << OP_2DROP << OP_DROP << OP_TRUE, {big, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK(run_leaf(CScript{} << OP_TUCK << OP_2DROP << OP_DROP << OP_TRUE, {valtype{9}, big}) == SCRIPT_ERR_PUSH_SIZE);
    // At the limit a copy is allowed.
    BOOST_CHECK(run_leaf(CScript{} << OP_DUP << OP_2DROP << OP_TRUE, {small}) == SCRIPT_ERR_OK);
    BOOST_CHECK(run_leaf(CScript{} << OP_TUCK << OP_2DROP << OP_DROP << OP_TRUE, {valtype{9}, small}) == SCRIPT_ERR_OK);
    // OP_CAT cannot build a large element.
    BOOST_CHECK(run_leaf(CScript{} << OP_CAT << OP_DROP << OP_TRUE, {small, valtype{9}}) == SCRIPT_ERR_PUSH_SIZE);
}

BOOST_AUTO_TEST_CASE(validation_budget)
{
    // One ECDSA signature checked again and again: each check costs 50 units against a budget of
    // 50 plus the size of the scriptSig, and each repetition adds only 36 bytes of script.
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const pqsig::TypedPubKey ecdsa{pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())};
    const auto run = [&](int repeats) {
        CScript leaf_script;
        for (int i = 0; i < repeats; ++i) leaf_script << OP_DUP << ecdsa << OP_CHECKSIGVERIFY;
        leaf_script << ecdsa << OP_CHECKSIG;
        const pqsig::ScriptTree tree = SingleLeaf(leaf_script);
        SpendContext ctx{{PQOutput(tree)}};
        ctx.tx.vin[0].scriptSig = SpendScriptSig({EcdsaSig(ctx, 0, LeafHash(tree.leaves[0]), ecdsa_key)}, tree.leaves[0]);
        const int64_t budget{PQ_VALIDATION_BUDGET_OFFSET + static_cast<int64_t>(ctx.tx.vin[0].scriptSig.size())};
        const bool affordable{budget >= PQ_VALIDATION_COST_ECDSA * (repeats + 1)};
        const ScriptError err{ctx.Verify(0)};
        BOOST_CHECK_MESSAGE(err == (affordable ? SCRIPT_ERR_OK : SCRIPT_ERR_PQ_VALIDATION_BUDGET), repeats << " repeats: " << ScriptErrorString(err));
        return affordable;
    };
    bool seen_affordable{false}, seen_exceeded{false};
    for (int repeats = 0; repeats <= 14; ++repeats) {
        (run(repeats) ? seen_affordable : seen_exceeded) = true;
    }
    BOOST_CHECK(seen_affordable && seen_exceeded);

    // A check against a key type that is not defined yet costs what the cheapest check costs,
    // so that the type can be given a cost later without a spend that is valid today failing.
    {
        const pqsig::TypedPubKey future_key{0x20, 0x01};
        const auto run_future{[&](int checks) {
            CScript leaf_script;
            for (int i = 1; i < checks; ++i) leaf_script << OP_DUP << future_key << OP_CHECKSIGVERIFY;
            leaf_script << future_key << OP_CHECKSIG;
            const pqsig::ScriptTree tree = SingleLeaf(leaf_script);
            SpendContext ctx{{PQOutput(tree)}};
            ctx.tx.vin[0].scriptSig = SpendScriptSig({valtype{0x2a}}, tree.leaves[0]);
            const int64_t budget{PQ_VALIDATION_BUDGET_OFFSET + static_cast<int64_t>(ctx.tx.vin[0].scriptSig.size())};
            const ScriptError err{ctx.Verify(0, PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ)};
            BOOST_CHECK_MESSAGE(err == (budget >= PQ_VALIDATION_COST_UNKNOWN * checks ? SCRIPT_ERR_OK : SCRIPT_ERR_PQ_VALIDATION_BUDGET),
                                checks << " checks of an unknown key type: " << ScriptErrorString(err));
            return err;
        }};
        BOOST_CHECK(run_future(1) == SCRIPT_ERR_OK);
        BOOST_CHECK(run_future(14) == SCRIPT_ERR_PQ_VALIDATION_BUDGET);
        BOOST_CHECK_EQUAL(PQ_VALIDATION_COST_UNKNOWN, std::min({PQ_VALIDATION_COST_ECDSA, PQ_VALIDATION_COST_SHRINCS, PQ_VALIDATION_COST_SLHDSA}));
    }

    // Every post-quantum signature is larger than what its check costs.
    BOOST_CHECK_LT(PQ_VALIDATION_COST_SHRINCS, int64_t{shrincs::STATEFUL_SIG_SIZE_MIN});
    BOOST_CHECK_LT(PQ_VALIDATION_COST_SLHDSA, int64_t{pqsig::SLHDSA_SIG_SIZE});
}

/** Spends of every kind of output that the retirement of ECDSA tells apart, each valid before it. */
struct SpendsOfEveryKind {
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const CPubKey pubkey{ecdsa_key.GetPubKey()};
    std::optional<SpendContext> spends;
    //! What rests on ECDSA alone: every legacy signature check, and a leaf that only checks ECDSA.
    //! A check against a key of an unknown type counts as a post-quantum one: if it did not, a
    //! fork that defines the type would make a spend valid that is invalid now.
    const std::vector<bool> ecdsa_only{true, true, true, true, true, false, true, false, false, false, false, false, true, false, false};

    SpendsOfEveryKind()
    {
        const ShrincsKey shrincs_key = MakeShrincsKey(1);
        const SlhDsaKey slh_key = MakeSlhDsaKey(2);
        const CKey ecdsa_key2 = MakeEcdsaKey(4);
        const pqsig::TypedPubKey ecdsa{pqsig::TypedEcdsaPubKey(pubkey)};

        const pqsig::ScriptTree ecdsa_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa}));
        const pqsig::ScriptTree hybrid_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa, shrincs_key.typed}));
        const pqsig::ScriptTree shrincs_tree = SingleLeaf(pqsig::AllOfLeafScript({shrincs_key.typed}));
        const pqsig::ScriptTree slh_tree = SingleLeaf(pqsig::AllOfLeafScript({slh_key.typed}));
        const pqsig::ScriptTree hashlock_tree = SingleLeaf(CScript{} << OP_SHA256 << OP_SIZE << 32 << OP_EQUALVERIFY << OP_DROP << OP_TRUE);
        const pqsig::ScriptTree reserved_tree = SingleLeaf(CScript{} << valtype(20, 0x55) << OP_CHECKSIG);
        // An ECDSA key and a key of a type that a later fork may define
        const pqsig::ScriptTree upgrade_tree = SingleLeaf(CScript{} << ecdsa << OP_CHECKSIGVERIFY << valtype(20, 0x55) << OP_CHECKSIG);
        // Either an ECDSA signature or a SHRINCS one
        const pqsig::ScriptTree either_tree = SingleLeaf(CScript{} << OP_IF << ecdsa << OP_ELSE << shrincs_key.typed << OP_ENDIF << OP_CHECKSIG);

        const CScript p2pkh{GetScriptForDestination(PKHash(pubkey))};
        const CScript p2pk{GetScriptForRawPubKey(pubkey)};
        const CScript multisig{GetScriptForMultisig(1, {pubkey, ecdsa_key2.GetPubKey()})};
        const CScript p2sh{GetScriptForDestination(ScriptHash(multisig))};
        const CScript datasig{CScript{} << ToByteVector(pubkey) << OP_CHECKDATASIG};
        const CScript anyone{CScript{} << OP_TRUE};

        spends.emplace(std::vector<CTxOut>{CTxOut{COIN, p2pkh}, CTxOut{COIN, p2pk}, CTxOut{COIN, multisig}, CTxOut{COIN, p2sh}, CTxOut{COIN, datasig}, CTxOut{COIN, anyone},
                          PQOutput(ecdsa_tree), PQOutput(hybrid_tree), PQOutput(shrincs_tree), PQOutput(slh_tree), PQOutput(hashlock_tree),
                          PQOutput(reserved_tree), PQOutput(either_tree), PQOutput(either_tree), PQOutput(upgrade_tree)});
        SpendContext& ctx{*spends};
        const auto legacy_sig = [&](size_t in, const CScript& script_code) {
            valtype sig;
            BOOST_REQUIRE(ecdsa_key.Sign(SignatureHash(script_code, ctx.tx, in, SIGHASH_ALL, COIN, SigVersion::BASE), sig));
            return WithHashType(sig);
        };
        ctx.tx.vin[0].scriptSig = CScript{} << legacy_sig(0, p2pkh) << ToByteVector(pubkey);
        ctx.tx.vin[1].scriptSig = CScript{} << legacy_sig(1, p2pk);
        ctx.tx.vin[2].scriptSig = CScript{} << OP_0 << legacy_sig(2, multisig);
        ctx.tx.vin[3].scriptSig = CScript{} << OP_0 << legacy_sig(3, multisig) << valtype{multisig.begin(), multisig.end()};
        {
            const valtype message{1, 2, 3};
            uint256 digest;
            CSHA256().Write(message.data(), message.size()).Finalize(digest.begin());
            valtype sig;
            BOOST_REQUIRE(ecdsa_key.Sign(digest, sig));
            // OP_CHECKDATASIG takes a signature with a trailing byte, as OP_CHECKSIG does.
            ctx.tx.vin[4].scriptSig = CScript{} << WithHashType(sig) << message;
        }
        ctx.tx.vin[6].scriptSig = SpendScriptSig({EcdsaSig(ctx, 6, LeafHash(ecdsa_tree.leaves[0]), ecdsa_key)}, ecdsa_tree.leaves[0]);
        const auto& hl{hybrid_tree.leaves[0]};
        ctx.tx.vin[7].scriptSig = SpendScriptSig({ShrincsSig(ctx, 7, LeafHash(hl), shrincs_key, 0), EcdsaSig(ctx, 7, LeafHash(hl), ecdsa_key)}, hl);
        ctx.tx.vin[8].scriptSig = SpendScriptSig({ShrincsSig(ctx, 8, LeafHash(shrincs_tree.leaves[0]), shrincs_key, 1)}, shrincs_tree.leaves[0]);
        ctx.tx.vin[9].scriptSig = SpendScriptSig({SlhDsaSig(ctx, 9, LeafHash(slh_tree.leaves[0]), slh_key)}, slh_tree.leaves[0]);
        ctx.tx.vin[10].scriptSig = SpendScriptSig({valtype(700, 1)}, hashlock_tree.leaves[0]);
        ctx.tx.vin[11].scriptSig = SpendScriptSig({valtype{1}}, reserved_tree.leaves[0]);
        const auto& el{either_tree.leaves[0]};
        ctx.tx.vin[12].scriptSig = SpendScriptSig({EcdsaSig(ctx, 12, LeafHash(el), ecdsa_key), valtype{1}}, el);
        ctx.tx.vin[13].scriptSig = SpendScriptSig({ShrincsSig(ctx, 13, LeafHash(el), shrincs_key, 2), valtype{}}, el);
        const auto& ul{upgrade_tree.leaves[0]};
        ctx.tx.vin[14].scriptSig = SpendScriptSig({valtype{1}, EcdsaSig(ctx, 14, LeafHash(ul), ecdsa_key)}, ul);
        BOOST_REQUIRE_EQUAL(ecdsa_only.size(), ctx.tx.vin.size());
    }
};

BOOST_AUTO_TEST_CASE(ecdsa_retirement_rule)
{
    const SpendsOfEveryKind kinds;
    const SpendContext& ctx{*kinds.spends};
    const std::vector<bool>& ecdsa_only{kinds.ecdsa_only};
    const CPubKey& pubkey{kinds.pubkey};

    const unsigned int before{(PQ_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ)};
    const unsigned int after{before | SCRIPT_VERIFY_ECDSA_RETIRED};
    for (size_t in = 0; in < ctx.tx.vin.size(); ++in) {
        BOOST_CHECK_MESSAGE(ctx.Verify(in, before) == SCRIPT_ERR_OK, "input " << in << " before: " << ScriptErrorString(ctx.Verify(in, before)));
        const ScriptError err{ctx.Verify(in, after)};
        BOOST_CHECK_MESSAGE(err == (ecdsa_only[in] ? SCRIPT_ERR_ECDSA_RETIRED : SCRIPT_ERR_OK), "input " << in << " after: " << ScriptErrorString(err));
    }
    // The retirement flag alone, without post-quantum outputs, still retires legacy spends.
    BOOST_CHECK(ctx.Verify(0, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_ECDSA_RETIRED) == SCRIPT_ERR_ECDSA_RETIRED);
    // A failed ECDSA check does not count: this script is satisfied without any signature.
    SpendContext not_ctx{{CTxOut{COIN, CScript{} << ToByteVector(pubkey) << OP_CHECKSIG << OP_NOT}}};
    not_ctx.tx.vin[0].scriptSig = CScript{} << OP_0;
    BOOST_CHECK(not_ctx.Verify(0, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_ECDSA_RETIRED) == SCRIPT_ERR_OK);
}

// The locks that CInstantSendManager::IsVoidAtEcdsaRetirement is asked about, here and in the
// digest of the rules: that rule decides which blocks are valid once ECDSA is retired.
struct LockCases {
    explicit LockCases(llmq::CInstantSendManager& isman_in) : isman{isman_in} {}

    llmq::CInstantSendManager& isman;
    uint32_t made{0};
    std::set<uint256> not_in_chain;
    //! Transactions whose outputs in the chain are not post-quantum outputs
    std::set<uint256> other_kind;
    size_t looked_up{0};
    instantsend::InstantSendLockPtr sound, unsound, unknown, other_sound, child_of_unsound, child_of_nothing, grandchild, child_of_sound, largest, top;
    std::vector<instantsend::InstantSendLockPtr> package;

    static uint256 TxidOf(uint32_t n) { return (HashWriter{} << std::string{"a transaction"} << n).GetSHA256(); }

    llmq::CInstantSendManager::ChainOutput ChainOutput()
    {
        return [this](const COutPoint& outpoint) {
            ++looked_up;
            if (not_in_chain.count(outpoint.hash) > 0) return llmq::CInstantSendManager::LockedOutput::NOT_IN_CHAIN;
            return other_kind.count(outpoint.hash) > 0 ? llmq::CInstantSendManager::LockedOutput::OTHER : llmq::CInstantSendManager::LockedOutput::POST_QUANTUM;
        };
    }

    /** A lock of a transaction that is in no block, with this many inputs: one output of each
     *  of the parents, the rest outputs of the chain, post-quantum ones or of another kind. */
    instantsend::InstantSendLockPtr LockOf(size_t inputs, const std::vector<uint256>& parents = {}, bool of_other_kind = false)
    {
        auto lock{std::make_shared<instantsend::InstantSendLock>()};
        lock->txid = TxidOf(++made);
        for (const uint256& parent : parents) lock->inputs.emplace_back(parent, 0);
        const uint256 funding{TxidOf(++made)};
        if (of_other_kind) other_kind.insert(funding);
        while (lock->inputs.size() < inputs) lock->inputs.emplace_back(funding, static_cast<uint32_t>(lock->inputs.size()));
        not_in_chain.insert(lock->txid);
        return lock;
    }

    /** sound: what the scripts of its transaction showed, if the node ran them */
    instantsend::InstantSendLockPtr Store(const instantsend::InstantSendLockPtr& lock, std::optional<bool> sound)
    {
        isman.WriteNewISLock(::SerializeHash(*lock), lock, std::nullopt, sound ? std::optional<bool>{!*sound} : std::nullopt);
        return lock;
    }

    bool IsVoid(const instantsend::InstantSendLockPtr& lock)
    {
        looked_up = 0;
        return isman.IsVoidAtEcdsaRetirement(*lock, ChainOutput());
    }

    std::vector<std::pair<std::string, bool>> Verdicts()
    {
        std::vector<std::pair<std::string, bool>> verdicts;
        const auto judge{[&](const std::string& name, const instantsend::InstantSendLockPtr& lock) {
            verdicts.emplace_back(name, IsVoid(lock));
            return lock;
        }};
        // The record decides where the chain cannot: nothing says that a transaction with an
        // ECDSA-only input is sound, and a lock the node has no record for is one of those as
        // far as it can tell
        sound = judge("sound", Store(LockOf(2), true));
        unsound = judge("unsound", Store(LockOf(2), false));
        unknown = judge("no record", Store(LockOf(2), std::nullopt));
        // The chain decides where it can: an output of another kind than post-quantum
        other_sound = judge("another kind of output, sound", Store(LockOf(2, {}, true), true));
        judge("another kind of output, no record", Store(LockOf(2, {}, true), std::nullopt));
        {
            const auto mixed{LockOf(3)};
            const uint256 other_funding{TxidOf(++made)};
            other_kind.insert(other_funding);
            mixed->inputs.emplace_back(other_funding, 0);
            judge("one output of another kind among them, sound", Store(mixed, true));
        }
        // An output that is not in the chain: the lock binds if the lock above it does
        child_of_sound = judge("child of sound", Store(LockOf(2, {sound->txid}), true));
        child_of_unsound = judge("child of unsound", Store(LockOf(2, {unsound->txid}), true));
        child_of_nothing = LockOf(2, {TxidOf(++made)});
        not_in_chain.insert(child_of_nothing->inputs[0].hash);
        judge("child of nothing", Store(child_of_nothing, true));
        judge("child of another kind of output", Store(LockOf(2, {other_sound->txid}), true));
        grandchild = judge("grandchild", Store(LockOf(2, {child_of_sound->txid, child_of_unsound->txid}), true));
        // The largest transaction a block holds
        largest = judge("the largest transaction", Store(LockOf(instantsend::InstantSendLock::MAX_INPUTS), true));
        // The most a mempool holds under one transaction: DEFAULT_ANCESTOR_LIMIT transactions, itself
        // included, that are DEFAULT_ANCESTOR_SIZE_LIMIT_KVB together, with the smallest inputs there are
        constexpr size_t SMALLEST_INPUT{41};
        constexpr size_t MOST_INPUTS{DEFAULT_ANCESTOR_SIZE_LIMIT_KVB * 1000 / SMALLEST_INPUT};
        for (size_t i{0}; i < DEFAULT_ANCESTOR_LIMIT; ++i) {
            package.push_back(Store(LockOf(MOST_INPUTS / DEFAULT_ANCESTOR_LIMIT, package.empty() ? std::vector<uint256>{} : std::vector<uint256>{package.back()->txid}), true));
        }
        judge("the top of the largest package", package.back());
        // Thirty layers of two locks, each spending an output of both locks of the layer below
        std::vector<uint256> layer;
        for (int depth{0}; depth < 30; ++depth) {
            std::vector<uint256> next;
            for (int i{0}; i < 2; ++i) {
                top = Store(LockOf(2, layer), true);
                next.push_back(top->txid);
            }
            layer = next;
        }
        judge("the top of thirty layers", top);
        // Past what any mempool holds the answer is the safe one: a chain of more transactions
        // than four times the ancestor limit, or more outputs than one lock can name
        std::vector<instantsend::InstantSendLockPtr> chain;
        for (size_t i{0}; i < 4 * DEFAULT_ANCESTOR_LIMIT + 1; ++i) {
            chain.push_back(Store(LockOf(1, chain.empty() ? std::vector<uint256>{} : std::vector<uint256>{chain.back()->txid}), true));
        }
        judge("the last lock within the limit", chain[4 * DEFAULT_ANCESTOR_LIMIT - 1]);
        judge("the first lock past the limit", chain.back());
        judge("above the largest transaction", Store(LockOf(2, {largest->txid}), true));
        // A lock that waits for its transaction is asked about by the transaction, before its
        // scripts are run: the chain, and the locks of what it spends from outside the chain
        const auto waited{[&](const std::string& name, const std::vector<COutPoint>& spent) {
            CMutableTransaction tx;
            for (const COutPoint& outpoint : spent) tx.vin.emplace_back(outpoint);
            looked_up = 0;
            verdicts.emplace_back("waited for, " + name, isman.LockOfTxIsVoidAtEcdsaRetirement(CTransaction{tx}, ChainOutput()));
        }};
        const uint256 pq_funding{TxidOf(++made)}, other_funding{TxidOf(++made)};
        other_kind.insert(other_funding);
        waited("outputs of the chain", {{pq_funding, 0}, {pq_funding, 1}});
        waited("an output of another kind", {{pq_funding, 0}, {other_funding, 0}});
        waited("on sound", {{pq_funding, 0}, {sound->txid, 0}});
        waited("on unsound", {{pq_funding, 0}, {unsound->txid, 0}});
        waited("on no record", {{unknown->txid, 0}});
        waited("on nothing", {{child_of_nothing->inputs[0].hash, 1}});
        waited("on a child of unsound", {{child_of_unsound->txid, 0}});
        return verdicts;
    }

    /**
     * What the chain held at an outpoint before a block, as a block is asked when it is
     * connected: the block spends a key-hash output, a post-quantum one and a script-hash one,
     * and in a second transaction an output of the first.
     */
    static std::vector<std::pair<std::string, int>> OutputsBeforeABlock()
    {
        using LockedOutput = llmq::CInstantSendManager::LockedOutput;
        const std::vector<unsigned char> root(32, 0x42), key_hash(20, 0x42);
        const CScript post_quantum{CScript{} << OP_2 << root};
        const CScript to_key_hash{CScript{} << OP_DUP << OP_HASH160 << key_hash << OP_EQUALVERIFY << OP_CHECKSIG};
        const CScript to_script_hash{CScript{} << OP_HASH160 << key_hash << OP_EQUAL};
        const COutPoint spent_key_hash{TxidOf(9001), 0}, spent_post_quantum{TxidOf(9002), 1}, spent_script_hash{TxidOf(9003), 2};
        const COutPoint left_key_hash{TxidOf(9004), 0}, left_post_quantum{TxidOf(9005), 0}, nowhere{TxidOf(9006), 0};

        CBlock block;
        CMutableTransaction coinbase;
        coinbase.vin.emplace_back(COutPoint{});
        coinbase.vout.emplace_back(COIN, post_quantum);
        CMutableTransaction first;
        for (const COutPoint& outpoint : {spent_key_hash, spent_post_quantum, spent_script_hash}) first.vin.emplace_back(outpoint);
        first.vout.emplace_back(COIN, post_quantum);
        first.vout.emplace_back(COIN, to_key_hash);
        CMutableTransaction second;
        second.vin.emplace_back(COutPoint{first.GetHash(), 0});
        second.vout.emplace_back(COIN, post_quantum);
        for (const auto& tx : {coinbase, first, second}) block.vtx.push_back(MakeTransactionRef(tx));

        CBlockUndo undo;
        undo.vtxundo.resize(2);
        for (const CScript& script : {to_key_hash, post_quantum, to_script_hash}) undo.vtxundo[0].vprevout.emplace_back(CTxOut{COIN, script}, 1, false);
        undo.vtxundo[1].vprevout.emplace_back(CTxOut{COIN, post_quantum}, 2, false);

        // The view after the block: what the block made, and what it left alone
        const std::map<COutPoint, LockedOutput> after{
            {COutPoint{block.vtx[0]->GetHash(), 0}, LockedOutput::POST_QUANTUM},
            {COutPoint{first.GetHash(), 1}, LockedOutput::OTHER},
            {COutPoint{second.GetHash(), 0}, LockedOutput::POST_QUANTUM},
            {left_key_hash, LockedOutput::OTHER},
            {left_post_quantum, LockedOutput::POST_QUANTUM},
        };
        const auto before{llmq::CInstantSendManager::ChainOutputBeforeBlock(block, undo, [&](const COutPoint& outpoint) {
            const auto it{after.find(outpoint)};
            return it == after.end() ? LockedOutput::NOT_IN_CHAIN : it->second;
        })};
        const std::vector<std::pair<std::string, COutPoint>> asked{
            {"a key-hash output the block spends", spent_key_hash},
            {"a post-quantum output the block spends", spent_post_quantum},
            {"a script-hash output the block spends", spent_script_hash},
            {"another output of a transaction the block spends from", COutPoint{spent_key_hash.hash, 1}},
            {"an output the block makes and spends", COutPoint{first.GetHash(), 0}},
            {"an output the block makes", COutPoint{first.GetHash(), 1}},
            {"an output of the block's last transaction", COutPoint{second.GetHash(), 0}},
            {"the block's reward", COutPoint{block.vtx[0]->GetHash(), 0}},
            {"a key-hash output the block leaves alone", left_key_hash},
            {"a post-quantum output the block leaves alone", left_post_quantum},
            {"an output that is nowhere", nowhere},
        };
        std::vector<std::pair<std::string, int>> kinds;
        for (const auto& [name, outpoint] : asked) kinds.emplace_back(name, static_cast<int>(before(outpoint)));
        return kinds;
    }

    /** What kind of output a script is, for the test of the chain. */
    static std::vector<std::pair<std::string, int>> KindsOfOutput()
    {
        const std::vector<unsigned char> root(32, 0x42), longer(33, 0x42), key_hash(20, 0x42);
        const std::vector<std::pair<std::string, CScript>> scripts{
            {"post-quantum", CScript{} << OP_2 << root},
            {"empty", CScript{}},
            {"key hash", CScript{} << OP_DUP << OP_HASH160 << key_hash << OP_EQUALVERIFY << OP_CHECKSIG},
            {"script hash", CScript{} << OP_HASH160 << key_hash << OP_EQUAL},
            {"key", CScript{} << longer << OP_CHECKSIG},
            {"data", CScript{} << OP_RETURN << root},
            {"anyone's", CScript{} << OP_TRUE},
            {"OP_1 and 32 bytes", CScript{} << OP_1 << root},
            {"OP_3 and 32 bytes", CScript{} << OP_3 << root},
            {"OP_2 and 33 bytes", CScript{} << OP_2 << longer},
            {"OP_2 and 20 bytes", CScript{} << OP_2 << key_hash},
            {"OP_2, 32 bytes and more", CScript{} << OP_2 << root << OP_NOP},
            {"32 bytes alone", CScript{} << root},
        };
        std::vector<std::pair<std::string, int>> kinds;
        for (const auto& [name, script] : scripts) {
            kinds.emplace_back(name, static_cast<int>(llmq::CInstantSendManager::KindOfLockedOutput(script)));
        }
        return kinds;
    }
};

// What the post-quantum rules decide on a fixed set of cases, as one value for each revision of
// the rules (pqsig::PQ_RULES_REVISION). A change to what the rules accept changes the value, and
// the test below fails until the revision is raised and a row is added for it: with another
// revision every node connects again the blocks that a version with the other rules connected.
// A row that is there is never changed (test/lint/lint-pq-rules-revision.py).
// BEGIN PQ_RULES_DIGESTS
const std::vector<std::pair<int32_t, std::string>> PQ_RULES_DIGESTS{
    {2, "c9057bb03e7be65b373a23e0aa65f4af65e7563894b2d3a7032ba9d0db77fd47"},
    {3, "e3cb1553d471394416f5a24127d38256af34cd6b64247b8040605eb6f5083ec1"},
    {4, "f1dc4b674c812314ff9b93ba5b134f23d3fc541e9802f43884bd17e4268a4458"},
    {5, "a7f7182feed82a3c83fa164adc2777a9cb77e3bc530e518b8c13c6ada8c3984a"},
};
// END PQ_RULES_DIGESTS

BOOST_FIXTURE_TEST_CASE(the_revision_of_the_rules_follows_the_rules, PQOutputsKnownTestingSetup)
{
    HashWriter verdicts{};
    const auto note_state{[&](const pqsig::RetirementState& state) {
        verdicts << state.pq_active << state.tripwire_height.value_or(-1) << state.lockdown_height.value_or(-1)
                 << state.retirement_height.value_or(-1) << state.ecdsa_retired << state.retirement_foreseen;
    }};

    // The state of each block of a chain: with nothing scheduled, with post-quantum outputs
    // active, with a proof of the tripwire in one block and in two, with one in a block of
    // another branch, and with the lockdown active
    const Consensus::Params regtest{CreateChainParams(*m_node.args, ChainType::REGTEST)->GetConsensus()};
    Consensus::Params active{regtest};
    active.vDeployments[Consensus::DEPLOYMENT_PQ].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
    active.nPQRetirementGrace = 4;
    Consensus::Params locked_down{active};
    locked_down.vDeployments[Consensus::DEPLOYMENT_PQ_LOCKDOWN].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;

    std::vector<CBlockIndex> chain(14);
    for (size_t i = 0; i < chain.size(); ++i) {
        chain[i].nHeight = static_cast<int>(i);
        chain[i].pprev = i > 0 ? &chain[i - 1] : nullptr;
    }
    CBlockIndex other_branch;
    other_branch.nHeight = 5;
    other_branch.pprev = &chain[4];

    std::vector<pqsig::RetirementState> states;
    const auto walk{[&](const Consensus::Params& params, const std::set<const CBlockIndex*>& marked) {
        VersionBitsCache cache;
        for (const CBlockIndex& prev : chain) {
            const pqsig::RetirementState state{pqsig::GetRetirementState(&prev, params, cache, marked)};
            note_state(state);
            verdicts << pqsig::ScriptFlagsFor(state);
            // Payouts of masternodes at post-quantum outputs: from a height of their own, and
            // with a retirement in sight where the chain says so
            for (const int payout_height : {8, std::numeric_limits<int>::max()}) {
                for (const bool with_retirement : {false, true}) {
                    Consensus::Params payouts{params};
                    payouts.PQMasternodePayoutHeight = payout_height;
                    payouts.fPQMasternodePayoutsWithRetirement = with_retirement;
                    verdicts << pqsig::MasternodePayoutsAllowed(state, prev.nHeight + 1, payouts);
                }
            }
            states.push_back(state);
        }
    }};
    walk(regtest, {});
    walk(regtest, {&chain[6]});
    walk(active, {});
    walk(active, {&chain[6]});
    walk(active, {&chain[9], &chain[6]});
    walk(active, {&other_branch});
    walk(locked_down, {});
    walk(locked_down, {&chain[1]});
    // Among them: nothing active, active with no retirement in sight, a grace period, and ECDSA retired
    const auto have{[&](bool pq_active, bool foreseen, bool retired) {
        return std::any_of(states.begin(), states.end(), [&](const pqsig::RetirementState& state) {
            return state.pq_active == pq_active && state.retirement_foreseen == foreseen && state.ecdsa_retired == retired;
        });
    }};
    BOOST_REQUIRE(have(false, false, false) && have(true, false, false) && have(true, true, false) && have(true, true, true));

    // What leaves the mempool, and can be in no block, by what was recorded of a transaction
    for (const auto& [version, type] : std::vector<std::pair<uint16_t, uint16_t>>{
             {2, TRANSACTION_NORMAL}, {3, TRANSACTION_NORMAL}, {3, TRANSACTION_PROVIDER_REGISTER}, {3, TRANSACTION_PROVIDER_UPDATE_REGISTRAR},
             {3, TRANSACTION_ASSET_LOCK}, {3, TRANSACTION_ASSET_UNLOCK}, {3, TRANSACTION_MNHF_SIGNAL}}) {
        CMutableTransaction mtx;
        mtx.nVersion = version;
        mtx.nType = type;
        const CTransaction tx{mtx};
        for (int facts = 0; facts < 8; ++facts) {
            const PQFacts recorded{.spends_pq = (facts & 1) != 0, .creates_pq = (facts & 2) != 0, .rests_on_ecdsa_alone = (facts & 4) != 0};
            for (const pqsig::RetirementState& state : states) {
                verdicts << PQRulesRefuse(tx, recorded, state);
            }
        }
    }

    // Spends of every kind, and each post-quantum output spent with nothing at all, under the
    // script rules of a block before the activation, after it, and with ECDSA retired
    constexpr unsigned int BLOCK_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
                                       SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_NULLDUMMY};
    const SpendsOfEveryKind kinds;
    SpendContext with_nothing{*kinds.spends};
    for (CTxIn& in : with_nothing.tx.vin) in.scriptSig = CScript{};
    for (const auto& [pq_active, retired] : {std::pair{false, false}, std::pair{true, false}, std::pair{true, true}}) {
        pqsig::RetirementState state;
        state.pq_active = pq_active;
        state.ecdsa_retired = retired;
        const unsigned int flags{BLOCK_FLAGS | pqsig::ScriptFlagsFor(state)};
        for (size_t in = 0; in < kinds.spends->tx.vin.size(); ++in) {
            const ScriptError err{kinds.spends->Verify(in, flags)};
            verdicts << (err == SCRIPT_ERR_OK) << (err == SCRIPT_ERR_ECDSA_RETIRED) << (with_nothing.Verify(in, flags) == SCRIPT_ERR_OK);
        }
    }

    // Which InstantSend locks bind once ECDSA is retired: a block that spends what a binding
    // lock names for another transaction is invalid until a ChainLock says otherwise
    for (const auto& [name, is_void] : LockCases{*Assert(m_node.isman)}.Verdicts()) verdicts << name << is_void;
    for (const auto& [name, kind] : LockCases::KindsOfOutput()) verdicts << name << kind;
    // and what the chain held of the outputs a lock names before the block that is asked
    for (const auto& [name, kind] : LockCases::OutputsBeforeABlock()) verdicts << name << kind;

    const std::string digest{HexStr(verdicts.GetSHA256())};
    BOOST_REQUIRE(!PQ_RULES_DIGESTS.empty());
    BOOST_CHECK_MESSAGE(PQ_RULES_DIGESTS.back().first == pqsig::PQ_RULES_REVISION,
                        "the last row of PQ_RULES_DIGESTS is for revision " << PQ_RULES_DIGESTS.back().first << ", the rules are at " << pqsig::PQ_RULES_REVISION);
    BOOST_CHECK_MESSAGE(digest == PQ_RULES_DIGESTS.back().second,
                        "what the rules decide on the cases of this test is " << digest << ", not what the last row of PQ_RULES_DIGESTS has: "
                        "raise pqsig::PQ_RULES_REVISION and add a row for the new revision with this value");
}

BOOST_AUTO_TEST_CASE(mempool_follows_recorded_facts)
{
    // What leaves the mempool when the rules change is decided from what was recorded of each
    // transaction when it was accepted
    CMutableTransaction plain;
    plain.vin.resize(1);
    plain.vout.resize(1);
    CMutableTransaction unlock{plain};
    unlock.vin.clear();
    unlock.nVersion = 3;
    unlock.nType = TRANSACTION_ASSET_UNLOCK;

    pqsig::RetirementState inactive, active, retired;
    active.pq_active = true;
    retired.pq_active = true;
    retired.ecdsa_retired = true;

    const PQFacts none{};
    const PQFacts spends{.spends_pq = true};
    const PQFacts creates{.creates_pq = true};
    const PQFacts ecdsa_alone{.rests_on_ecdsa_alone = true};
    const PQFacts ecdsa_alone_to_pq{.creates_pq = true, .rests_on_ecdsa_alone = true};

    // Before the activation, and after a reorganisation to before it: nothing that spends or
    // makes a post-quantum output, as either would be anyone's
    BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, none, inactive));
    BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, ecdsa_alone, inactive));
    BOOST_CHECK(PQRulesRefuse(CTransaction{plain}, spends, inactive));
    BOOST_CHECK(PQRulesRefuse(CTransaction{plain}, creates, inactive));
    BOOST_CHECK(!PQRulesRefuse(CTransaction{unlock}, none, inactive));

    // With the outputs active everything stays
    for (const PQFacts& facts : {none, spends, creates, ecdsa_alone, ecdsa_alone_to_pq}) {
        BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, facts, active));
    }
    BOOST_CHECK(!PQRulesRefuse(CTransaction{unlock}, none, active));

    // With ECDSA retired: an input that rests on ECDSA alone, wherever it pays, and an asset
    // unlock, which nothing but a quorum's BLS signature authorises
    BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, none, retired));
    BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, spends, retired));
    BOOST_CHECK(!PQRulesRefuse(CTransaction{plain}, creates, retired));
    BOOST_CHECK(PQRulesRefuse(CTransaction{plain}, ecdsa_alone, retired));
    BOOST_CHECK(PQRulesRefuse(CTransaction{plain}, ecdsa_alone_to_pq, retired));
    BOOST_CHECK(PQRulesRefuse(CTransaction{unlock}, none, retired));
}

BOOST_AUTO_TEST_CASE(signing_through_providers)
{
    const ShrincsKey shrincs_key = MakeShrincsKey(1);
    const SlhDsaKey slh_key = MakeSlhDsaKey(2);
    const CKey ecdsa_key = MakeEcdsaKey(3);
    const pqsig::TypedPubKey ecdsa{pqsig::TypedEcdsaPubKey(ecdsa_key.GetPubKey())};

    const pqsig::ScriptTree shrincs_tree = SingleLeaf(pqsig::AllOfLeafScript({shrincs_key.typed}));
    const pqsig::ScriptTree slh_tree = SingleLeaf(pqsig::AllOfLeafScript({slh_key.typed}));
    const pqsig::ScriptTree hybrid_tree = SingleLeaf(pqsig::AllOfLeafScript({ecdsa, shrincs_key.typed}));
    // Two leaves: ECDSA alone, or SHRINCS alone
    const auto fallback_tree = pqsig::BuildScriptTree({pqsig::AllOfLeafScript({ecdsa}), pqsig::AllOfLeafScript({shrincs_key.typed})});
    BOOST_REQUIRE(fallback_tree.has_value());
    const CScript legacy{GetScriptForDestination(PKHash(ecdsa_key.GetPubKey()))};

    FlatSigningProvider provider;
    provider.keys[ecdsa_key.GetPubKey().GetID()] = ecdsa_key;
    provider.pubkeys[ecdsa_key.GetPubKey().GetID()] = ecdsa_key.GetPubKey();
    provider.pq_keys[shrincs_key.typed] = FlatSigningProvider::PQSecret{shrincs_key.sk.begin(), shrincs_key.sk.end()};
    provider.pq_keys[slh_key.typed] = FlatSigningProvider::PQSecret{slh_key.sk.begin(), slh_key.sk.end()};
    provider.pq_leaves[shrincs_tree.root] = shrincs_tree.leaves;
    provider.pq_leaves[slh_tree.root] = slh_tree.leaves;
    provider.pq_leaves[hybrid_tree.root] = hybrid_tree.leaves;
    provider.pq_leaves[fallback_tree->root] = fallback_tree->leaves;

    SpendContext ctx{{PQOutput(shrincs_tree), PQOutput(slh_tree), PQOutput(hybrid_tree), PQOutput(*fallback_tree), CTxOut{COIN, legacy}}};
    std::map<COutPoint, Coin> coins;
    for (size_t i = 0; i < ctx.spent.size(); ++i) coins[ctx.tx.vin[i].prevout] = Coin{ctx.spent[i], 1, false};

    // Dummy signatures have the sizes of the real ones this provider would make.
    for (size_t in = 0; in < ctx.spent.size(); ++in) BOOST_CHECK(IsSolvable(provider, ctx.spent[in].scriptPubKey));
    SignatureData dummy;
    BOOST_REQUIRE(ProduceSignature(provider, DUMMY_MAXIMUM_SIGNATURE_CREATOR, ctx.spent[0].scriptPubKey, dummy));
    BOOST_CHECK_EQUAL(dummy.scriptSig.size(), 3 + shrincs::STATELESS_SIG_SIZE + 1 + 1 + 51 + 1 + 1);

    std::map<int, bilingual_str> errors;
    BOOST_CHECK(SignTransaction(ctx.tx, &provider, coins, SIGHASH_ALL, errors));
    BOOST_CHECK(errors.empty());
    for (size_t in = 0; in < ctx.spent.size(); ++in) {
        BOOST_CHECK_MESSAGE(ctx.Verify(in) == SCRIPT_ERR_OK, "input " << in << ": " << ScriptErrorString(ctx.Verify(in)));
    }
    BOOST_CHECK_EQUAL(ctx.tx.vin[0].scriptSig.size(), dummy.scriptSig.size());
    // The first leaf that can be signed is used: ECDSA for the two-leaf output.
    BOOST_CHECK_LT(ctx.tx.vin[3].scriptSig.size(), 200U);

    // Signing again changes nothing: complete inputs are recognised and left alone.
    const CMutableTransaction signed_tx{ctx.tx};
    BOOST_CHECK(SignTransaction(ctx.tx, &provider, coins, SIGHASH_ALL, errors));
    for (size_t in = 0; in < ctx.spent.size(); ++in) BOOST_CHECK(ctx.tx.vin[in].scriptSig == signed_tx.vin[in].scriptSig);
    PrecomputedTransactionData txdata{ctx.TxData()};
    BOOST_CHECK(DataFromTransaction(ctx.tx, 0, ctx.spent[0], &txdata).complete);
    BOOST_CHECK(!DataFromTransaction(ctx.tx, 0, ctx.spent[0]).complete);

    // Without the ECDSA key the two-leaf output is signed through its SHRINCS leaf, and the
    // hybrid one cannot be signed.
    FlatSigningProvider pq_only{provider};
    pq_only.keys.clear();
    SpendContext ctx2{ctx.spent};
    BOOST_CHECK(!SignTransaction(ctx2.tx, &pq_only, coins, SIGHASH_ALL, errors));
    BOOST_CHECK(errors.count(2) && errors.count(4));
    BOOST_CHECK(!errors.count(0) && !errors.count(1) && !errors.count(3));
    BOOST_CHECK(ctx2.Verify(3) == SCRIPT_ERR_OK);
    BOOST_CHECK_GT(ctx2.tx.vin[3].scriptSig.size(), shrincs::STATELESS_SIG_SIZE);
    BOOST_CHECK(ctx2.tx.vin[2].scriptSig.empty());

    // A provider that hides secrets signs nothing but still knows the scripts.
    const HidingSigningProvider hiding{&provider, /*hide_secret=*/true, /*hide_origin=*/false};
    SpendContext ctx3{ctx.spent};
    BOOST_CHECK(!SignTransaction(ctx3.tx, &hiding, coins, SIGHASH_ALL, errors));
    BOOST_CHECK_EQUAL(errors.size(), ctx.spent.size());
    BOOST_CHECK(IsSolvable(hiding, ctx.spent[0].scriptPubKey));

    // With a spent output unknown there is no signature hash, so nothing post-quantum is signed.
    SpendContext ctx4{ctx.spent};
    std::map<COutPoint, Coin> partial{coins};
    partial.erase(ctx4.tx.vin[4].prevout);
    BOOST_CHECK(!SignTransaction(ctx4.tx, &provider, partial, SIGHASH_ALL, errors));
    BOOST_CHECK(ctx4.tx.vin[0].scriptSig.empty());
}

BOOST_FIXTURE_TEST_CASE(which_locks_bind_once_ecdsa_is_retired, TestingSetup)
{
    // CInstantSendManager::IsVoidAtEcdsaRetirement. A lock that names an output in the chain
    // which is not post-quantum binds nothing, whatever the node recorded. Any other binds only
    // with the node's record that its transaction is sound, and only if every output it
    // spends is in the chain or comes from a transaction whose lock binds. No lock is void for
    // what it costs to judge, if it is one that masternodes sign: of a transaction of any size,
    // on top of as many unconfirmed transactions as a mempool holds.
    LockCases cases{*Assert(m_node.isman)};
    const std::map<std::string, bool> expected{
        {"sound", false}, {"unsound", true}, {"no record", true},
        {"another kind of output, sound", true}, {"another kind of output, no record", true}, {"one output of another kind among them, sound", true},
        {"child of sound", false}, {"child of unsound", true}, {"child of nothing", true}, {"child of another kind of output", true}, {"grandchild", true},
        {"the largest transaction", false}, {"the top of the largest package", false}, {"the top of thirty layers", false},
        {"the last lock within the limit", false}, {"the first lock past the limit", true}, {"above the largest transaction", true},
        {"waited for, outputs of the chain", false}, {"waited for, an output of another kind", true}, {"waited for, on sound", false},
        {"waited for, on unsound", true}, {"waited for, on no record", true}, {"waited for, on nothing", true}, {"waited for, on a child of unsound", true},
    };
    const auto verdicts{cases.Verdicts()};
    BOOST_CHECK_EQUAL(verdicts.size(), expected.size());
    for (const auto& [name, is_void] : verdicts) {
        BOOST_REQUIRE_MESSAGE(expected.count(name) == 1, name);
        BOOST_CHECK_MESSAGE(is_void == expected.at(name), name << ": void " << is_void);
    }
    auto& isman{*Assert(m_node.isman)};

    // Before a block: what the block spends is what its undo data has, what it makes was in no
    // block, and the rest is as the view has it
    {
        using LockedOutput = llmq::CInstantSendManager::LockedOutput;
        const std::map<std::string, LockedOutput> expected{
            {"a key-hash output the block spends", LockedOutput::OTHER},
            {"a post-quantum output the block spends", LockedOutput::POST_QUANTUM},
            {"a script-hash output the block spends", LockedOutput::OTHER},
            {"another output of a transaction the block spends from", LockedOutput::NOT_IN_CHAIN},
            {"an output the block makes and spends", LockedOutput::NOT_IN_CHAIN},
            {"an output the block makes", LockedOutput::NOT_IN_CHAIN},
            {"an output of the block's last transaction", LockedOutput::NOT_IN_CHAIN},
            {"the block's reward", LockedOutput::NOT_IN_CHAIN},
            {"a key-hash output the block leaves alone", LockedOutput::OTHER},
            {"a post-quantum output the block leaves alone", LockedOutput::POST_QUANTUM},
            {"an output that is nowhere", LockedOutput::NOT_IN_CHAIN},
        };
        const auto before{LockCases::OutputsBeforeABlock()};
        BOOST_CHECK_EQUAL(before.size(), expected.size());
        for (const auto& [name, kind] : before) BOOST_CHECK_MESSAGE(kind == static_cast<int>(expected.at(name)), name);
    }

    // Only OP_2 and 32 bytes, with nothing after them, is a post-quantum output
    for (const auto& [name, kind] : LockCases::KindsOfOutput()) {
        const auto expected_kind{name == "post-quantum" ? llmq::CInstantSendManager::LockedOutput::POST_QUANTUM : llmq::CInstantSendManager::LockedOutput::OTHER};
        BOOST_CHECK_MESSAGE(kind == static_cast<int>(expected_kind), name);
    }

    // What the chain shows by itself is the first of the two tests, and needs nothing stored
    const auto on_other{cases.LockOf(2, {}, /*other_kind=*/true)}, on_pq{cases.LockOf(2)};
    BOOST_CHECK(llmq::CInstantSendManager::ChainShowsVoidAtEcdsaRetirement(*on_other, cases.ChainOutput()));
    BOOST_CHECK(!llmq::CInstantSendManager::ChainShowsVoidAtEcdsaRetirement(*on_pq, cases.ChainOutput()));
    BOOST_CHECK(!llmq::CInstantSendManager::ChainShowsVoidAtEcdsaRetirement(*cases.child_of_nothing, cases.ChainOutput()));

    // The record is written with the lock, and follows what is learned of the transaction later
    BOOST_CHECK(!cases.IsVoid(cases.sound));
    isman.NoteRestsOnEcdsaAlone(cases.sound->txid, true);
    BOOST_CHECK(cases.IsVoid(cases.sound));
    isman.NoteRestsOnEcdsaAlone(cases.sound->txid, false);
    BOOST_CHECK(!cases.IsVoid(cases.sound));

    // The largest transaction a block holds: its lock is not void for its size
    BOOST_CHECK(!cases.IsVoid(cases.largest));
    BOOST_CHECK_EQUAL(cases.looked_up, instantsend::InstantSendLock::MAX_INPUTS);

    // Nothing above the lowest lock of a package holds once that one does not
    isman.NoteRestsOnEcdsaAlone(cases.package.front()->txid, true);
    BOOST_CHECK(cases.IsVoid(cases.package.back()));
    BOOST_CHECK(cases.IsVoid(cases.package[cases.package.size() / 2]));
    isman.NoteRestsOnEcdsaAlone(cases.package.front()->txid, false);
    BOOST_CHECK(!cases.IsVoid(cases.package.back()));

    // Each lock is judged once, however many ways lead to it: thirty layers of two locks, each
    // spending an output of both locks of the layer below, are sixty questions and not two to
    // the power of thirty
    BOOST_CHECK(!cases.IsVoid(cases.top));
    BOOST_CHECK_LE(cases.looked_up, size_t{30 * 2 * 2});

    // With ECDSA retired, what is void and in no mempool is not kept, with a record or without
    const auto in_no_mempool{[](const uint256&) { return false; }};
    BOOST_CHECK(isman.IsLocked(cases.child_of_unsound->txid) && isman.IsLocked(cases.unsound->txid) && isman.IsLocked(cases.sound->txid));
    // (nothing if the chain has moved on since the caller was told of it: a block that this
    // node has not been told of may hold a transaction that looks unmined)
    BOOST_CHECK_EQUAL(isman.RemoveLocksVoidAtEcdsaRetirement(in_no_mempool, cases.ChainOutput(), [] { return false; }), 0U);
    BOOST_CHECK(isman.IsLocked(cases.child_of_unsound->txid) && isman.IsLocked(cases.unsound->txid));
    BOOST_CHECK_GT(isman.RemoveLocksVoidAtEcdsaRetirement(in_no_mempool, cases.ChainOutput(), [] { return true; }), 0U);
    for (const auto& gone : {cases.unsound, cases.unknown, cases.other_sound, cases.child_of_unsound, cases.child_of_nothing, cases.grandchild}) {
        BOOST_CHECK(!isman.IsLocked(gone->txid));
    }
    for (const auto& kept : {cases.sound, cases.child_of_sound, cases.largest, cases.top}) {
        BOOST_CHECK(isman.IsLocked(kept->txid));
    }
}

BOOST_AUTO_TEST_SUITE_END()
