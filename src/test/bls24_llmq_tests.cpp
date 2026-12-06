// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <banman.h>
#include <bls/bls.h>
#include <bls/bls_ies.h>
#include <bls24/bls24.h>
#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainlock/clsig.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <deploymentstatus.h>
#include <evo/assetlocktx.h>
#include <evo/bls24keytx.h>
#include <evo/cbtx.h>
#include <evo/dmnstate.h>
#include <evo/evochainstate.h>
#include <evo/mnhftx.h>
#include <evo/smldiff.h>
#include <evo/specialtx.h>
#include <evo/specialtxman.h>
#include <hash.h>
#include <instantsend/db.h>
#include <instantsend/lock.h>
#include <instantsend/relock_walk.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <llmq/dkgmessages.h>
#include <llmq/dkgsession.h>
#include <llmq/net_quorum.h>
#include <llmq/params.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <llmq/utils.h>
#include <masternode/meta.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <node/protocol_version.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <test/data/bls24_vectors.json.h>
#include <test/util/json.h>
#include <test/util/net.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <util/translation.h>
#include <validationinterface.h>
#include <versionbits.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <deque>
#include <map>
#include <set>
#include <thread>
#include <vector>

// The structures that carry keys and signatures of the quorums on BLS24-509: what they are
// written as, that what is written is read back as the same, and what they refuse to read.

namespace {
constexpr size_t PK{256};
constexpr size_t SIG{64};
constexpr size_t SK{52};
constexpr size_t PK_381{48};
constexpr size_t SIG_381{96};

CBLSSecretKey NewKey(BLSCurve curve = BLSCurve::Bls24_509)
{
    CBLSSecretKey sk;
    sk.MakeNewKey(curve);
    return sk;
}

template <typename T>
std::vector<uint8_t> Bytes(const T& obj)
{
    DataStream ss{};
    ss << obj;
    return {UCharCast(ss.data()), UCharCast(ss.data() + ss.size())};
}

template <typename T>
T Read(const std::vector<uint8_t>& bytes)
{
    DataStream ss{bytes};
    T obj;
    ss >> obj;
    BOOST_CHECK(ss.empty());
    return obj;
}

template <typename T>
bool Reads(const std::vector<uint8_t>& bytes)
{
    try {
        DataStream ss{bytes};
        T obj;
        ss >> obj;
        return ss.empty();
    } catch (const std::ios_base::failure&) {
        return false;
    }
}

//! Written, read and written again gives the same bytes, of the size given
template <typename T>
std::vector<uint8_t> RoundTrip(const T& obj, size_t expected_size)
{
    const std::vector<uint8_t> bytes{Bytes(obj)};
    BOOST_CHECK_EQUAL(bytes.size(), expected_size);
    BOOST_CHECK(Bytes(Read<T>(bytes)) == bytes);
    return bytes;
}

constexpr Consensus::LLMQType BLS24_TYPE{Consensus::LLMQType::LLMQ_TEST_BLS24};
constexpr Consensus::LLMQType BLS24_ROTATED_TYPE{Consensus::LLMQType::LLMQ_TEST_DIP0024_BLS24};
constexpr Consensus::LLMQType BASE_TYPE{Consensus::LLMQType::LLMQ_TEST};
} // namespace

//! The curve is off on a network that has not configured it, as regtest has not by default
struct Bls24TestingSetup : BasicTestingSetup {
    //! What the parameters that BasicTestingSetup selected say
    const bool m_was_enabled{bls24::Enabled()};
    Bls24TestingSetup() { bls24::SetEnabled(true); }
    ~Bls24TestingSetup() { bls24::SetEnabled(m_was_enabled); }
};

BOOST_FIXTURE_TEST_SUITE(bls24_llmq_tests, Bls24TestingSetup)

BOOST_AUTO_TEST_CASE(quorum_types_name_their_curve)
{
    // 111 is taken by another implementation and stays unused
    BOOST_CHECK(!Consensus::IsBls24LLMQ(static_cast<Consensus::LLMQType>(111)));
    size_t count{0};
    for (const auto& params : Consensus::available_llmqs) {
        const uint8_t value{static_cast<uint8_t>(params.type)};
        // The numbers reserved for the curve: 110 to 119 and 140 to 149. 140 and 141 are retired
        BOOST_CHECK_EQUAL(params.bls24, value == 110 || (value >= 112 && value <= 119) || (value >= 142 && value <= 144));
        BOOST_CHECK(value != 140 && value != 141);
        BOOST_CHECK_EQUAL(Consensus::IsBls24LLMQ(params.type), params.bls24);
        BOOST_CHECK(llmq::GetBLSScheme(params.type) == (params.bls24 ? BLSScheme::Bls24 : BLSScheme::Basic));
        // A member left out of a commitment is penalised by a type on BLS12-381 until the quorums on BLS24-509 sign,
        // and by a type on BLS24-509 from then: by one curve at a time. A type on BLS24-509 penalises by its own
        // default: the regtest and devnet shapes do, the shapes whose DKG has not been measured do not.
        Consensus::Params consensus;
        const bool measured{params.size <= 12};
        BOOST_CHECK_EQUAL(params.dkgPoSePenalty, !params.bls24 || measured);
        for (const bool bls24_signing : {false, true}) {
            BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, bls24_signing, /*height=*/1000, /*switch_height=*/500),
                              params.bls24 ? measured && bls24_signing : !bls24_signing);
        }
        // A network turns the penalty of a type on BLS24-509 on from a height, or off, and that of no other type.
        // No height that it names makes such a type penalise before the quorums on BLS24-509 sign.
        consensus.bls24DkgPoSeHeights[params.type] = 1000;
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 999, /*switch_height=*/500), false);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 1000, /*switch_height=*/500), params.bls24);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/false, 999, /*switch_height=*/500), !params.bls24);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/false, 1000, /*switch_height=*/500),
                          !params.bls24);
        consensus.bls24DkgPoSeHeights[params.type] = 0;
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/false, 1000, /*switch_height=*/500),
                          !params.bls24);
        consensus.bls24DkgPoSeHeights[params.type] = -1;
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 1000000, /*switch_height=*/500), false);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/false, 1000000, /*switch_height=*/500),
                          !params.bls24);
        // Or from a number of blocks after the switch that the chain decides, for a network that knows no height of
        // its switch when its release is made: not before that block, and never on a chain that has decided none
        consensus.bls24DkgPoSeHeights.erase(params.type);
        consensus.bls24DkgPoSeAfterSwitch[params.type] = 300;
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 799, /*switch_height=*/500), false);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 800, /*switch_height=*/500), params.bls24);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 800, /*switch_height=*/501), false);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, 1000000, /*switch_height=*/0), false);
        BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/false, 800, /*switch_height=*/0), !params.bls24);
        if (params.bls24) BOOST_CHECK_EQUAL(consensus.Bls24DkgPoSeHeight(params), -1);
        // The largest number of blocks a network can name means never, at every height
        consensus.bls24DkgPoSeAfterSwitch[params.type] = std::numeric_limits<int>::max();
        for (const int height : {800, 1'000'000, std::numeric_limits<int>::max()}) {
            BOOST_CHECK_EQUAL(llmq::CommitmentPenalisesMembers(consensus, params, /*bls24_signing=*/true, height, /*switch_height=*/500), false);
        }
        consensus.bls24DkgPoSeAfterSwitch[params.type] = 300;
        // What a type of mainnet's sizes is, for the members' connections and the relay of a recovered signature
        BOOST_CHECK_EQUAL(Consensus::IsMainnetSizedLLMQ(params.type),
                          params.size >= 100 || params.type == Consensus::LLMQType::LLMQ_NONE);
        if (!params.bls24) continue;
        count++;
        const std::string_view name{params.name};
        BOOST_REQUIRE(name.ends_with("_bls24"));
        // A complaint may name as many members as the quorum has above its threshold. Not fewer: members too few
        // to keep the quorum from signing could then deal a member wrong shares that it may not complain of.
        const size_t names{llmq::CDKGSession::MaxComplaintsOfMember(params, params.size)};
        BOOST_CHECK_EQUAL(names + params.threshold, static_cast<size_t>(params.size));
        BOOST_CHECK(names >= 1 && names >= static_cast<size_t>(params.size - params.minSize));
        BOOST_CHECK_EQUAL(llmq::CDKGSession::MaxComplaintsOfMember(params, params.minSize),
                          names - (params.size - params.minSize));
        BOOST_CHECK_EQUAL(llmq::CDKGSession::MaxComplaintsOfMember(params, params.threshold), 0U);
        BOOST_CHECK_EQUAL(params.dkgMiningWindowStart,
                          5 * params.dkgPhaseBlocks + (params.useRotation ? params.signingActiveQuorumCount : 0));
        BOOST_CHECK(params.dkgMiningWindowEnd < params.dkgInterval);
        // Two types are shapes of their own, for the roles that types of 400 members have on BLS12-381: the life
        // and the turnover of those, a quarter of the members, and phases as long as a member of 100 needs
        if (params.type == Consensus::LLMQType::LLMQ_100_67_CL_BLS24 || params.type == Consensus::LLMQType::LLMQ_100_85_BLS24) {
            const bool chainlocks{params.type == Consensus::LLMQType::LLMQ_100_67_CL_BLS24};
            const auto& role{*std::ranges::find_if(Consensus::available_llmqs, [&](const auto& other) {
                return other.type == (chainlocks ? Consensus::LLMQType::LLMQ_400_60 : Consensus::LLMQType::LLMQ_400_85);
            })};
            BOOST_CHECK_EQUAL(params.size, 100);
            BOOST_CHECK_EQUAL(params.threshold, chainlocks ? 67 : 85);
            BOOST_CHECK_EQUAL(params.minSize, chainlocks ? 80 : 88);
            BOOST_CHECK(!params.useRotation);
            BOOST_CHECK_EQUAL(params.dkgInterval, role.dkgInterval);
            BOOST_CHECK_EQUAL(params.signingActiveQuorumCount, role.signingActiveQuorumCount);
            BOOST_CHECK_EQUAL(params.keepOldConnections, role.keepOldConnections);
            BOOST_CHECK_EQUAL(params.keepOldKeys, role.keepOldKeys);
            BOOST_CHECK_EQUAL(params.dkgMiningWindowEnd - params.dkgMiningWindowStart,
                              role.dkgMiningWindowEnd - role.dkgMiningWindowStart);
            BOOST_CHECK_EQUAL(params.dkgPhaseBlocks, chainlocks ? 10 : 11);
            BOOST_CHECK_EQUAL(names, chainlocks ? 33U : 15U);
            continue;
        }
        // Every other has the shape of the type whose name it extends
        const auto base{std::ranges::find_if(Consensus::available_llmqs, [&](const auto& other) {
            return other.name == name.substr(0, name.size() - 6);
        })};
        BOOST_REQUIRE(base != Consensus::available_llmqs.end());
        BOOST_CHECK_EQUAL(base->size, params.size);
        BOOST_CHECK_EQUAL(base->minSize, params.minSize);
        BOOST_CHECK_EQUAL(base->threshold, params.threshold);
        BOOST_CHECK_EQUAL(base->useRotation, params.useRotation);
        // The phases of a DKG are as long as a member of the shape needs on this curve: those of the type on
        // BLS12-381 for the shapes of regtest and devnets and for 25 members, longer for 50 and more, and longer
        // again for the rotating type of 60, whose 32 DKGs of a cycle begin a block apart and overlap at a member.
        // A DKG is six phases and the blocks in which its commitment is mined, and all of it lies between two DKGs.
        const int phase_blocks{params.size >= 100 ? 5
                               : params.size >= 50  ? (params.useRotation ? 6 : 3)
                                                    : 2};
        BOOST_CHECK_EQUAL(params.dkgPhaseBlocks, phase_blocks);
        BOOST_CHECK(params.dkgPhaseBlocks >= base->dkgPhaseBlocks);
        BOOST_CHECK_EQUAL(params.dkgMiningWindowEnd - params.dkgMiningWindowStart,
                          base->dkgMiningWindowEnd - base->dkgMiningWindowStart);
        // One shape does not fit the time between two DKGs of its type on BLS12-381 and has twice that, with half
        // as many quorums for the same time
        const int stretch{params.type == Consensus::LLMQType::LLMQ_100_67_BLS24 ? 2 : 1};
        BOOST_CHECK_EQUAL(params.dkgInterval, stretch * base->dkgInterval);
        BOOST_CHECK_EQUAL(params.signingActiveQuorumCount * stretch, base->signingActiveQuorumCount);
        if (params.type == Consensus::LLMQType::LLMQ_100_67_BLS24) BOOST_CHECK_EQUAL(names, 33U);
        if (params.type == Consensus::LLMQType::LLMQ_TEST_DIP0024_BLS24) BOOST_CHECK_EQUAL(names, 1U);
    }
    BOOST_CHECK_EQUAL(count, 12U);
    BOOST_CHECK(!Consensus::IsBls24LLMQ(Consensus::LLMQType::LLMQ_NONE));

    // The data of old quorums is cleaned up at a block at which no type of the chain is in a phase of a DKG. With
    // mainnet's types, which are on BLS12-381, that is block 58 of every 576, as develop has it. With the six
    // shapes on BLS24-509 beside them it is 87: at 58 the last indices of the rotating type are in their
    // commitment phase, and the next block at which every type is past its phases is the 40th of a DKG of the
    // Platform shape, which runs one every 48 blocks.
    const auto main_params{CreateChainParams(ArgsManager{}, ChainType::MAIN)};
    std::vector<Consensus::LLMQParams> llmqs{main_params->GetConsensus().llmqs};
    BOOST_CHECK(std::ranges::none_of(llmqs, [](const auto& params) { return params.bls24; }));
    BOOST_CHECK_EQUAL(llmq::QuorumDataCleanupOffset(llmqs), 58);
    for (const auto& params : Consensus::available_llmqs) {
        if (params.bls24 && params.size >= 25) llmqs.push_back(params);
    }
    BOOST_CHECK_EQUAL(llmqs.size(), main_params->GetConsensus().llmqs.size() + 6);
    const int offset{llmq::QuorumDataCleanupOffset(llmqs)};
    BOOST_CHECK_EQUAL(offset, 87);
    for (const auto& params : llmqs) {
        BOOST_CHECK(offset % params.dkgInterval >= params.dkgMiningWindowStart);
        if (params.type == Consensus::LLMQType::LLMQ_60_75_BLS24) BOOST_CHECK(58 < params.dkgMiningWindowStart);
    }
    // The block is one of every 576. A type whose DKGs do not repeat with that has its phases at another block of
    // each 576, and nothing is said for it: develop's block
    llmqs.back().dkgInterval = 100;
    BOOST_CHECK_EQUAL(llmq::QuorumDataCleanupOffset(llmqs), 58);
}

BOOST_AUTO_TEST_CASE(deployment_with_a_fixed_height)
{
    // A chain of 60 blocks, longer than two of regtest's signalling windows
    std::vector<CBlockIndex> blocks(60);
    for (size_t i{0}; i < blocks.size(); i++) {
        blocks[i].nHeight = static_cast<int>(i);
        blocks[i].pprev = i == 0 ? nullptr : &blocks[i - 1];
        blocks[i].nTime = 1700000000 + i;
        blocks[i].nVersion = VERSIONBITS_TOP_BITS;
        blocks[i].BuildSkip();
    }
    const auto& defaults{Params().GetConsensus()};
    const uint32_t bit{VersionBitsCache::Mask(defaults, Consensus::DEPLOYMENT_BLS24)};
    BOOST_CHECK_EQUAL(bit, uint32_t{1} << 15);

    // As shipped the deployment never starts, on whatever chain
    {
        VersionBitsCache cache;
        BOOST_CHECK_EQUAL(defaults.vDeployments[Consensus::DEPLOYMENT_BLS24].nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
        for (const CBlockIndex& block : blocks) {
            BOOST_CHECK(cache.State(&block, defaults, Consensus::DEPLOYMENT_BLS24) == ThresholdState::FAILED);
        }
    }

    // With a height it is active for the block at that height and every later one, whatever the
    // blocks signal. It is never in a state in which a block signals for it.
    Consensus::Params params{defaults};
    params.vDeployments[Consensus::DEPLOYMENT_BLS24].nStartTime = 0;
    params.vDeployments[Consensus::DEPLOYMENT_BLS24].nFixedActivationHeight = 37;
    // A devnet looks at no signalling this low: the height holds there too
    params.MinBIP9WarningHeight = 2018;
    VersionBitsCache cache;
    BOOST_CHECK(cache.State(nullptr, params, Consensus::DEPLOYMENT_BLS24) == ThresholdState::DEFINED);
    for (const CBlockIndex& parent : blocks) {
        const bool active{parent.nHeight + 1 >= 37};
        BOOST_CHECK(cache.State(&parent, params, Consensus::DEPLOYMENT_BLS24) ==
                    (active ? ThresholdState::ACTIVE : ThresholdState::DEFINED));
        BOOST_CHECK_EQUAL(cache.StateSinceHeight(&parent, params, Consensus::DEPLOYMENT_BLS24), active ? 37 : 0);
    }
    params.vDeployments[Consensus::DEPLOYMENT_BLS24].nFixedActivationHeight = 0;
    VersionBitsCache from_genesis;
    BOOST_CHECK(from_genesis.State(nullptr, params, Consensus::DEPLOYMENT_BLS24) == ThresholdState::ACTIVE);
    BOOST_CHECK(from_genesis.State(&blocks[0], params, Consensus::DEPLOYMENT_BLS24) == ThresholdState::ACTIVE);

    // The height brings the quorum types on the curve, by which a payload is read as of the curve. There is no network
    // with the deployment and without them: the deployment takes no signalling parameters
    BOOST_CHECK(!defaults.HasBls24Quorums());
    CChainParams::RegTestOptions with_height;
    with_height.bls24.activation_height = 37;
    const auto regtest{CChainParams::RegTest(with_height)};
    BOOST_CHECK(regtest->GetConsensus().HasBls24Quorums());
    BOOST_CHECK_EQUAL(regtest->GetConsensus().vDeployments[Consensus::DEPLOYMENT_BLS24].nFixedActivationHeight, 37);
    // The types that take over a role run DKGs, and a role may be left with BLS12-381. On a devnet the shapes of the
    // other networks are there to be given a role by an option, and have none without
    BOOST_CHECK(regtest->GetConsensus().HasBls24Role(Consensus::LLMQType::LLMQ_TEST_PLATFORM_BLS24));
    with_height.bls24.llmq_platform = "none";
    const auto without_platform{CChainParams::RegTest(with_height)};
    BOOST_CHECK(!without_platform->GetConsensus().HasBls24Role(Consensus::LLMQType::LLMQ_TEST_PLATFORM_BLS24));
    BOOST_CHECK(without_platform->GetConsensus().HasBls24Role(BLS24_TYPE));
    BOOST_CHECK(!without_platform->GetConsensus().HasBls24Role(Consensus::LLMQType::LLMQ_NONE));
    CChainParams::DevNetOptions devnet_options;
    devnet_options.name = "bls24";
    devnet_options.bls24.activation_height = 37;
    const auto devnet{CChainParams::DevNet(devnet_options)};
    for (const auto& params : devnet->GetConsensus().llmqs) {
        if (params.bls24 && params.size > 12) BOOST_CHECK(!devnet->GetConsensus().HasBls24Role(params.type));
    }
    BOOST_CHECK(devnet->GetConsensus().HasBls24Role(Consensus::LLMQType::LLMQ_DEVNET_BLS24));
    devnet_options.bls24.llmq_chainlocks = "llmq_100_67_cl_bls24";
    devnet_options.bls24.llmq_mnhf = "llmq_100_85_bls24";
    const auto with_mainnet_shapes{CChainParams::DevNet(devnet_options)};
    BOOST_CHECK(with_mainnet_shapes->GetConsensus().HasBls24Role(Consensus::LLMQType::LLMQ_100_67_CL_BLS24));
    BOOST_CHECK(with_mainnet_shapes->GetConsensus().HasBls24Role(Consensus::LLMQType::LLMQ_100_85_BLS24));
    BOOST_CHECK(!with_mainnet_shapes->GetConsensus().HasBls24Role(Consensus::LLMQType::LLMQ_100_67_BLS24));
    BOOST_CHECK(with_mainnet_shapes->GetConsensus().ChainLocksType(/*bls24_signing=*/true) == Consensus::LLMQType::LLMQ_100_67_CL_BLS24);
    BOOST_CHECK(with_mainnet_shapes->GetConsensus().ChainLocksType(/*bls24_signing=*/false) == Consensus::LLMQType::LLMQ_DEVNET);
    BOOST_CHECK(with_mainnet_shapes->GetConsensus().MnhfType(/*bls24_signing=*/true) == Consensus::LLMQType::LLMQ_100_85_BLS24);
    // The retired names are names of nothing
    for (const char* retired : {"llmq_400_60_bls24", "llmq_400_85_bls24"}) {
        devnet_options.bls24.llmq_chainlocks = retired;
        BOOST_CHECK_THROW(CChainParams::DevNet(devnet_options), std::runtime_error);
    }

    // What a block's EHF signals and asset unlocks are signed on follows the type of the role: BLS12-381 until the
    // quorums on BLS24-509 sign, and after that too where the role was left with it
    for (const bool signing : {false, true}) {
        BOOST_CHECK_EQUAL(regtest->GetConsensus().MnhfOnBls24(signing), signing);
        BOOST_CHECK_EQUAL(regtest->GetConsensus().PlatformOnBls24(signing), signing);
        BOOST_CHECK_EQUAL(without_platform->GetConsensus().MnhfOnBls24(signing), signing);
        BOOST_CHECK(!without_platform->GetConsensus().PlatformOnBls24(signing));
        BOOST_CHECK(!defaults.MnhfOnBls24(signing));
        BOOST_CHECK(!defaults.PlatformOnBls24(signing));
    }
    CChainParams::RegTestOptions without_mnhf;
    without_mnhf.bls24.activation_height = 37;
    without_mnhf.bls24.llmq_mnhf = "none";
    BOOST_CHECK(!CChainParams::RegTest(without_mnhf)->GetConsensus().MnhfOnBls24(/*bls24_signing=*/true));
    BOOST_CHECK(CChainParams::RegTest(without_mnhf)->GetConsensus().PlatformOnBls24(/*bls24_signing=*/true));

    for (const bool height : {false, true}) {
        CChainParams::RegTestOptions signalled;
        if (height) signalled.bls24.activation_height = 37;
        signalled.version_bits_parameters[Consensus::DEPLOYMENT_BLS24] = {.start_time = 0,
                                                                          .timeout = 999999999999,
                                                                          .min_activation_height = 0};
        BOOST_CHECK_EXCEPTION(CChainParams::RegTest(signalled), std::runtime_error,
                              HasReason("The bls24 deployment takes no -vbparams"));
    }
}

BOOST_AUTO_TEST_CASE(dkg_messages)
{
    const size_t members{3};
    const size_t threshold{2};
    const uint256 quorum_hash{InsecureRand256()};
    const uint256 pro_tx_hash{InsecureRand256()};
    const CBLSSecretKey operator_key{NewKey()};
    const size_t prefix{1 + 32 + 32};

    llmq::CDKGContribution contribution;
    contribution.llmqType = BLS24_TYPE;
    contribution.quorumHash = quorum_hash;
    contribution.proTxHash = pro_tx_hash;
    std::vector<CBLSPublicKey> vvec;
    for (size_t i{0}; i < threshold; i++) vvec.push_back(NewKey().GetPublicKey());
    contribution.vvec = std::make_shared<std::vector<CBLSPublicKey>>(vvec);
    contribution.contributions = std::make_shared<CBLSIESMultiRecipientObjects<CBLSSecretKey>>();
    contribution.contributions->curve = BLSCurve::Bls24_509;
    contribution.contributions->InitEncrypt(members);
    std::vector<CBLSSecretKey> recipients;
    std::vector<CBLSSecretKey> shares;
    for (size_t i{0}; i < members; i++) {
        recipients.push_back(NewKey());
        shares.push_back(NewKey());
        BOOST_REQUIRE(contribution.contributions->Encrypt(i, recipients[i].GetPublicKey(), shares[i]));
    }
    contribution.sig = operator_key.Sign(contribution.GetSignHash());
    // A share of 52 bytes is padded to 64, four blocks of the cipher
    const size_t blob{1 + 64};
    const auto contribution_bytes{
        RoundTrip(contribution, prefix + 1 + threshold * PK + PK + 32 + 1 + members * blob + SIG)};
    const auto read_contribution{Read<llmq::CDKGContribution>(contribution_bytes)};
    BOOST_CHECK(read_contribution.sig.VerifyInsecure(operator_key.GetPublicKey(), read_contribution.GetSignHash()));
    // What is signed can be had from the bytes of the message, without decoding a key of it: a
    // session authenticates the sender on that before it decodes the verification vector
    BOOST_CHECK(llmq::CDKGSession::ContributionSignHash(MakeByteSpan(contribution_bytes), SIG) == contribution.GetSignHash());
    {
        std::vector<uint8_t> other_vvec{contribution_bytes};
        other_vvec[prefix + 1 + 5] ^= 1;
        BOOST_CHECK(llmq::CDKGSession::ContributionSignHash(MakeByteSpan(other_vvec), SIG) != contribution.GetSignHash());
        std::vector<uint8_t> other_sig{contribution_bytes};
        other_sig.back() ^= 1;
        BOOST_CHECK(llmq::CDKGSession::ContributionSignHash(MakeByteSpan(other_sig), SIG) == contribution.GetSignHash());
    }
    for (size_t i{0}; i < members; i++) {
        CBLSSecretKey share;
        BOOST_REQUIRE(read_contribution.contributions->Decrypt(i, recipients[i], share));
        BOOST_CHECK(share == shares[i]);
        BOOST_CHECK(share.IsBls24());
        // Not with the key of another member
        CBLSSecretKey other;
        BOOST_CHECK(!read_contribution.contributions->Decrypt(i, recipients[(i + 1) % members], other) || other != shares[i]);
    }
    // The same fields of a quorum on BLS12-381 are smaller keys and a larger signature
    llmq::CDKGContribution contribution_381;
    contribution_381.llmqType = BASE_TYPE;
    contribution_381.vvec = std::make_shared<std::vector<CBLSPublicKey>>();
    for (size_t i{0}; i < threshold; i++) contribution_381.vvec->push_back(NewKey(BLSCurve::Bls12_381).GetPublicKey());
    contribution_381.contributions = std::make_shared<CBLSIESMultiRecipientObjects<CBLSSecretKey>>();
    contribution_381.contributions->InitEncrypt(members);
    for (size_t i{0}; i < members; i++) {
        BOOST_REQUIRE(contribution_381.contributions->Encrypt(i, NewKey(BLSCurve::Bls12_381).GetPublicKey(),
                                                              NewKey(BLSCurve::Bls12_381)));
    }
    contribution_381.sig = NewKey(BLSCurve::Bls12_381).Sign(contribution_381.GetSignHash());
    RoundTrip(contribution_381, prefix + 1 + threshold * PK_381 + PK_381 + 32 + 1 + members * (1 + 32) + SIG_381);

    llmq::CDKGComplaint complaint;
    complaint.llmqType = BLS24_TYPE;
    complaint.quorumHash = quorum_hash;
    complaint.proTxHash = pro_tx_hash;
    complaint.badMembers.assign(members, false);
    complaint.complainForMembers.assign(members, false);
    complaint.complainForMembers[1] = true;
    complaint.sig = operator_key.Sign(complaint.GetSignHash());
    const auto complaint_bytes{RoundTrip(complaint, prefix + 2 * (1 + 1) + SIG)};
    const auto read_complaint{Read<llmq::CDKGComplaint>(complaint_bytes)};
    BOOST_CHECK(read_complaint.sig.VerifyInsecure(operator_key.GetPublicKey(), read_complaint.GetSignHash()));

    llmq::CDKGJustification justification;
    justification.llmqType = BLS24_TYPE;
    justification.quorumHash = quorum_hash;
    justification.proTxHash = pro_tx_hash;
    justification.contributions.push_back({1, shares[1]});
    justification.contributions.push_back({2, shares[2]});
    justification.sig = operator_key.Sign(justification.GetSignHash());
    const auto justification_bytes{RoundTrip(justification, prefix + 1 + 2 * (4 + SK) + SIG)};
    const auto read_justification{Read<llmq::CDKGJustification>(justification_bytes)};
    BOOST_CHECK(read_justification.contributions[1].key == shares[2]);
    BOOST_CHECK(read_justification.sig.VerifyInsecure(operator_key.GetPublicKey(), read_justification.GetSignHash()));

    llmq::CDKGPrematureCommitment commitment;
    commitment.llmqType = BLS24_TYPE;
    commitment.quorumHash = quorum_hash;
    commitment.proTxHash = pro_tx_hash;
    commitment.validMembers.assign(members, true);
    commitment.quorumPublicKey = vvec[0];
    commitment.quorumVvecHash = InsecureRand256();
    commitment.quorumSig = shares[0].Sign(commitment.GetSignHash());
    commitment.sig = operator_key.Sign(commitment.GetSignHash());
    const auto commitment_bytes{RoundTrip(commitment, prefix + (1 + 1) + PK + 32 + SIG + SIG)};
    const auto read_commitment{Read<llmq::CDKGPrematureCommitment>(commitment_bytes)};
    BOOST_CHECK(read_commitment.quorumPublicKey == vvec[0]);
    BOOST_CHECK(read_commitment.sig.VerifyInsecure(operator_key.GetPublicKey(), read_commitment.GetSignHash()));
    BOOST_CHECK(read_commitment.quorumSig.VerifyInsecure(shares[0].GetPublicKey(), read_commitment.GetSignHash()));

    // Bytes that are no point of the group fail the read of every one of them
    for (const auto* bytes : {&contribution_bytes, &complaint_bytes, &justification_bytes, &commitment_bytes}) {
        std::vector<uint8_t> bad{*bytes};
        bad[bad.size() - 5] ^= 0x01;
        const bool reads{bytes == &contribution_bytes   ? Reads<llmq::CDKGContribution>(bad) :
                         bytes == &complaint_bytes      ? Reads<llmq::CDKGComplaint>(bad) :
                         bytes == &justification_bytes  ? Reads<llmq::CDKGJustification>(bad) :
                                                          Reads<llmq::CDKGPrematureCommitment>(bad)};
        // The byte changed is of the x coordinate of the signature: about half of all values are the
        // coordinate of a point of the curve, and one in 2^101 of those is in the group
        BOOST_CHECK(!reads);
    }
    // A message of the size of the other curve is not read
    std::vector<uint8_t> as_other_type{commitment_bytes};
    as_other_type[0] = static_cast<uint8_t>(BASE_TYPE);
    BOOST_CHECK(!Reads<llmq::CDKGPrematureCommitment>(as_other_type));
}

BOOST_AUTO_TEST_CASE(final_commitment_versions)
{
    const size_t members{3};
    const CBLSSecretKey quorum_key{NewKey()};
    for (const bool indexed : {false, true}) {
        llmq::CFinalCommitment qc;
        qc.nVersion = indexed ? llmq::CFinalCommitment::BLS24_INDEXED_QUORUM_VERSION
                              : llmq::CFinalCommitment::BLS24_NON_INDEXED_QUORUM_VERSION;
        qc.llmqType = indexed ? BLS24_ROTATED_TYPE : BLS24_TYPE;
        qc.quorumHash = InsecureRand256();
        qc.quorumIndex = indexed ? 1 : 0;
        qc.signers.assign(members, true);
        qc.validMembers.assign(members, true);
        qc.quorumPublicKey = quorum_key.GetPublicKey();
        qc.quorumVvecHash = InsecureRand256();
        qc.quorumSig = quorum_key.Sign(InsecureRand256());
        qc.membersSig = quorum_key.Sign(InsecureRand256());
        BOOST_CHECK(qc.GetBLSScheme() == BLSScheme::Bls24);
        BOOST_CHECK_EQUAL(qc.IsIndexed(), indexed);
        const auto bytes{RoundTrip(qc, 2 + 1 + 32 + (indexed ? 2 : 0) + 2 * (1 + 1) + PK + 32 + SIG + SIG)};
        const auto read{Read<llmq::CFinalCommitment>(bytes)};
        BOOST_CHECK(read.quorumPublicKey == qc.quorumPublicKey);
        BOOST_CHECK(read.quorumSig == qc.quorumSig);
        BOOST_CHECK(read.membersSig == qc.membersSig);

        // The same commitment with a version of BLS12-381 is not read: the sizes differ
        std::vector<uint8_t> other_version{bytes};
        other_version[0] = indexed ? llmq::CFinalCommitment::BASIC_BLS_INDEXED_QUORUM_VERSION
                                   : llmq::CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION;
        BOOST_CHECK(!Reads<llmq::CFinalCommitment>(other_version));

        // A message that names the type before the deployment is active is read as on a network without the
        // curve: there the version is an unknown one, of a commitment without an index and with the key and the
        // signatures of BLS12-381. The layout of the curve is not read so, and the other one is.
        {
            const bls24::WithoutCurve as_without_the_curve;
            BOOST_CHECK(!bls24::Enabled());
            {
                const bls24::WithoutCurve again;
                BOOST_CHECK(!bls24::Enabled());
            }
            BOOST_CHECK(!bls24::Enabled());
            bool enabled_elsewhere{false};
            std::thread{[&] { enabled_elsewhere = bls24::Enabled(); }}.join();
            BOOST_CHECK(enabled_elsewhere);
            BOOST_CHECK(!Reads<llmq::CFinalCommitment>(bytes));
            const CBLSSecretKey key_381{NewKey(BLSCurve::Bls12_381)};
            llmq::CFinalCommitment unknown{qc};
            unknown.quorumPublicKey = key_381.GetPublicKey();
            unknown.quorumSig = key_381.Sign(InsecureRand256());
            unknown.membersSig = unknown.quorumSig;
            BOOST_CHECK(!unknown.IsBls24Version() && !unknown.IsIndexed());
            BOOST_CHECK(unknown.GetBLSScheme() == BLSScheme::Basic);
            RoundTrip(unknown, 2 + 1 + 32 + 2 * (1 + 1) + 48 + 32 + 96 + 96);
        }
        BOOST_CHECK(bls24::Enabled());
    }
    const auto& params{*std::ranges::find_if(Consensus::available_llmqs, [](const auto& p) { return p.type == BLS24_TYPE; })};
    BOOST_CHECK_EQUAL(llmq::CFinalCommitment::GetVersion(params, false, true), 5);
    BOOST_CHECK_EQUAL(llmq::CFinalCommitment::GetVersion(params, true, true), 6);
    BOOST_CHECK_EQUAL(llmq::CFinalCommitment::GetVersion(params, false, false), 5);
}

BOOST_AUTO_TEST_CASE(members_signature_of_a_commitment)
{
    // The signers of a commitment sign its hash with their operator keys, and the commitment carries one signature
    // for them all. On BLS12-381 it is the aggregate with factors. On BLS24-509 it is the sum, verified against
    // the sum of the keys: every such key was registered with a proof of possession.
    constexpr size_t N{5};
    const uint256 hash{InsecureRand256()};
    for (const BLSScheme scheme : {BLSScheme::Basic, BLSScheme::Bls24}) {
        std::vector<CBLSPublicKey> pks;
        std::vector<CBLSSignature> sigs;
        for (size_t i{0}; i < N; i++) {
            const CBLSSecretKey sk{NewKey(BLSCurveOf(scheme))};
            pks.push_back(sk.GetPublicKey());
            sigs.push_back(sk.Sign(hash));
        }
        const CBLSSignature members_sig{llmq::utils::AggregateMembersSig(sigs, pks, hash, scheme)};
        BOOST_REQUIRE(members_sig.IsValid());
        BOOST_CHECK(llmq::utils::VerifyMembersSig(members_sig, pks, hash, scheme));
        BOOST_CHECK((llmq::utils::BlsCheck{members_sig, pks, hash, "members", scheme})());
        // Not of fewer signers, of another hash, or of one signer more than signed
        BOOST_CHECK(!llmq::utils::VerifyMembersSig(members_sig, Span{pks}.first(N - 1), hash, scheme));
        BOOST_CHECK(!llmq::utils::VerifyMembersSig(members_sig, pks, InsecureRand256(), scheme));
        BOOST_CHECK(!llmq::utils::VerifyMembersSig(llmq::utils::AggregateMembersSig(Span{sigs}.first(N - 1),
                                                                                    Span{pks}.first(N - 1), hash, scheme),
                                                   pks, hash, scheme));
        // Each curve has its rule and refuses what the other's rule makes
        const CBLSSignature sum{CBLSSignature::AggregateInsecure(sigs)};
        if (scheme == BLSScheme::Bls24) {
            BOOST_CHECK(members_sig == sum);
            BOOST_CHECK(!CBLSSignature::AggregateSecure(sigs, pks, hash).IsValid());
            BOOST_CHECK(!members_sig.VerifySecureAggregated(pks, hash));
            BOOST_CHECK(!llmq::utils::VerifyMembersSig(members_sig, pks, hash, BLSScheme::Basic));
        } else {
            BOOST_CHECK(members_sig == CBLSSignature::AggregateSecure(sigs, pks, hash));
            BOOST_CHECK(!llmq::utils::VerifyMembersSig(sum, pks, hash, scheme));
            BOOST_CHECK(!(llmq::utils::BlsCheck{sum, pks, hash, "sum", scheme})());
            BOOST_CHECK(!llmq::utils::VerifyMembersSig(members_sig, pks, hash, BLSScheme::Bls24));
        }
    }
}

BOOST_AUTO_TEST_CASE(recovered_signatures_and_signature_shares)
{
    const CBLSSecretKey key{NewKey()};
    const uint256 hash{InsecureRand256()};
    CBLSLazySignature lazy;
    lazy.Set(key.Sign(hash));
    const llmq::CRecoveredSig recovered{BLS24_TYPE, InsecureRand256(), InsecureRand256(), hash, lazy};
    const auto bytes{Bytes(recovered)};
    BOOST_CHECK_EQUAL(bytes.size(), 1 + 32 + 32 + 32 + SIG);
    DataStream ss{bytes};
    llmq::CRecoveredSig read;
    ss >> read;
    BOOST_CHECK(ss.empty());
    BOOST_CHECK(read.sig.Get() == key.Sign(hash));
    BOOST_CHECK(read.GetHash() == recovered.GetHash());

    // That of a quorum on BLS12-381 is as it was
    const CBLSSecretKey key_381{NewKey(BLSCurve::Bls12_381)};
    CBLSLazySignature lazy_381;
    lazy_381.Set(key_381.Sign(hash));
    const llmq::CRecoveredSig recovered_381{BASE_TYPE, InsecureRand256(), InsecureRand256(), hash, lazy_381};
    BOOST_CHECK_EQUAL(Bytes(recovered_381).size(), 1 + 32 + 32 + 32 + SIG_381);

    // A signature share names its quorum type as a recovered signature does
    const llmq::CSigShare share{BLS24_TYPE, InsecureRand256(), InsecureRand256(), hash, 2, lazy};
    const auto share_bytes{Bytes(share)};
    BOOST_CHECK_EQUAL(share_bytes.size(), 1 + 32 + 2 + 32 + 32 + SIG);
    BOOST_CHECK(Read<llmq::CSigShare>(share_bytes).sigShare.Get() == key.Sign(hash));

    llmq::CBatchedSigShares batch;
    batch.scheme = BLSScheme::Bls24;
    batch.sessionId = 7;
    for (uint16_t member{0}; member < 3; member++) {
        CBLSLazySignature share;
        share.Set(NewKey().Sign(hash));
        batch.sigShares.emplace_back(member, share);
    }
    const auto batch_bytes{Bytes(batch)};
    BOOST_CHECK_EQUAL(batch_bytes.size(), 1 + 1 + 3 * (2 + SIG));
    llmq::CBatchedSigShares read_batch;
    read_batch.scheme = BLSScheme::Bls24;
    DataStream batch_stream{batch_bytes};
    batch_stream >> read_batch;
    BOOST_CHECK(batch_stream.empty());
    BOOST_CHECK(read_batch.sigShares[2].second.Get() == batch.sigShares[2].second.Get());
    // Read as shares of BLS12-381 the batch does not end where it should
    llmq::CBatchedSigShares wrong;
    DataStream wrong_stream{batch_bytes};
    BOOST_CHECK_THROW(wrong_stream >> wrong, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(chainlock_message_forms)
{
    const uint256 block_hash{InsecureRand256()};
    const int32_t height{1234};

    // BLS12-381: what the "clsig" message always carried
    const CBLSSignature sig_381{NewKey(BLSCurve::Bls12_381).Sign(block_hash)};
    const chainlock::ChainLockSig clsig_381{height, block_hash, sig_381};
    BOOST_CHECK_EQUAL(clsig_381.GetScheme(), chainlock::ChainLockSig::SCHEME_BLS12_381);
    const auto bytes_381{Bytes(clsig_381)};
    BOOST_CHECK_EQUAL(bytes_381.size(), 4 + 32 + SIG_381);
    BOOST_CHECK(Bytes(Read<chainlock::ChainLockSig>(bytes_381)) == bytes_381);

    // BLS24-509: a scheme id and the proof as a byte string
    const CBLSSignature sig{NewKey().Sign(block_hash)};
    const chainlock::ChainLockSig clsig{height, block_hash, sig};
    BOOST_CHECK_EQUAL(clsig.GetScheme(), chainlock::ChainLockSig::SCHEME_BLS24_509);
    const auto bytes{Bytes(clsig)};
    BOOST_CHECK_EQUAL(bytes.size(), 4 + 32 + 1 + 1 + SIG);
    BOOST_CHECK_EQUAL(bytes[36], 1);
    BOOST_CHECK_EQUAL(bytes[37], SIG);

    const auto read_with_scheme = [](const std::vector<uint8_t>& data, chainlock::ChainLockSig& out) {
        try {
            DataStream ss{data};
            out.UnserializeWithScheme(ss);
            return ss.empty();
        } catch (const std::ios_base::failure&) {
            return false;
        }
    };
    chainlock::ChainLockSig read;
    BOOST_REQUIRE(read_with_scheme(bytes, read));
    BOOST_CHECK(read.getSig() == sig);
    BOOST_CHECK_EQUAL(read.getHeight(), height);
    BOOST_CHECK(read.getBlockHash() == block_hash);
    BOOST_CHECK(Bytes(read) == bytes);
    BOOST_CHECK(::SerializeHash(read) == ::SerializeHash(clsig));
    BOOST_CHECK(::SerializeHash(clsig) != ::SerializeHash(clsig_381));

    // Up to the last checkpoint of a release the chain is given by the release: a ChainLock of BLS12-381 there is
    // left aside, one of BLS24-509 is not
    BOOST_CHECK(clsig_381.IsSupersededByCheckpoint(height + 1));
    BOOST_CHECK(clsig_381.IsSupersededByCheckpoint(height));
    BOOST_CHECK(!clsig_381.IsSupersededByCheckpoint(height - 1));
    BOOST_CHECK(!clsig.IsSupersededByCheckpoint(height + 1));

    chainlock::ChainLockSig rejected;
    std::vector<uint8_t> bad{bytes};
    bad[36] = 0; // the scheme of BLS12-381 has its own message
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    bad[36] = 2; // a scheme that is not known
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    bad = bytes;
    bad[37] = SIG - 1; // a proof that is too short
    bad.pop_back();
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    bad = bytes;
    bad.back() ^= 1; // not a point of the group
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    bad = bytes;
    std::fill(bad.begin() + 38, bad.end(), 0); // no signature
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    bad = bytes;
    bad.push_back(0); // more than the proof
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    // A proof longer than any known is refused before it is read
    bad.assign(bytes.begin(), bytes.begin() + 37);
    bad.push_back(97);
    bad.resize(bad.size() + 97, 1);
    BOOST_CHECK(!read_with_scheme(bad, rejected));
    // The form of BLS12-381 is not that of a scheme
    BOOST_CHECK(!read_with_scheme(bytes_381, rejected));
    // The other way round the 64 bytes are not the 96 of the old form
    BOOST_CHECK(!Reads<chainlock::ChainLockSig>(bytes));
}

BOOST_AUTO_TEST_CASE(coinbase_payload_version_5)
{
    const uint256 block_hash{InsecureRand256()};
    CCbTx v4;
    v4.nVersion = CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS;
    v4.nHeight = 1000;
    v4.merkleRootMNList = InsecureRand256();
    v4.merkleRootQuorums = InsecureRand256();
    v4.bestCLHeightDiff = 3;
    v4.bestCLSignature.Set(NewKey(BLSCurve::Bls12_381).Sign(block_hash));
    v4.creditPoolBalance = 123456789;
    v4.merkleRootAssetUnlocks = InsecureRand256();
    const auto v4_bytes{RoundTrip(v4, 2 + 4 + 32 + 32 + 1 + SIG_381 + 8 + 32)};

    // Version 5 with a ChainLock of BLS12-381: the fields of version 4, then scheme 0, no proof
    // and the switch height
    const size_t SWITCH{4};
    CCbTx v5{v4};
    v5.nVersion = CCbTx::Version::CLSIG_SCHEME;
    v5.bls24SwitchHeight = 0x01020304;
    const auto v5_bytes{RoundTrip(v5, v4_bytes.size() + 1 + 1 + SWITCH)};
    BOOST_CHECK(std::equal(v4_bytes.begin() + 2, v4_bytes.end(), v5_bytes.begin() + 2));
    BOOST_CHECK_EQUAL(v5_bytes[v4_bytes.size()], CCbTx::CL_SCHEME_BLS12_381);
    BOOST_CHECK_EQUAL(v5_bytes[v4_bytes.size() + 1], 0);
    BOOST_CHECK_EQUAL(HexStr(Span{v5_bytes}.last(SWITCH)), "04030201");
    BOOST_CHECK_EQUAL(Read<CCbTx>(v5_bytes).bls24SwitchHeight, 0x01020304U);

    // With one of BLS24-509: the 96 bytes are zero and nothing before the new fields has moved
    const CBLSSignature sig{NewKey().Sign(block_hash)};
    CCbTx v5_bls24{v5};
    v5_bls24.bestCLSignature.Set(sig);
    const auto v5_bls24_bytes{RoundTrip(v5_bls24, v4_bytes.size() + 1 + 1 + SIG + SWITCH)};
    const size_t sig_offset{2 + 4 + 32 + 32 + 1};
    BOOST_CHECK(std::all_of(v5_bls24_bytes.begin() + sig_offset, v5_bls24_bytes.begin() + sig_offset + SIG_381,
                            [](uint8_t b) { return b == 0; }));
    // The credit pool balance and the root after it are where version 4 has them
    BOOST_CHECK(std::equal(v4_bytes.begin() + sig_offset + SIG_381, v4_bytes.end(),
                           v5_bls24_bytes.begin() + sig_offset + SIG_381));
    BOOST_CHECK_EQUAL(v5_bls24_bytes[v4_bytes.size()], CCbTx::CL_SCHEME_BLS24_509);
    BOOST_CHECK_EQUAL(v5_bls24_bytes[v4_bytes.size() + 1], SIG);
    const CCbTx read{Read<CCbTx>(v5_bls24_bytes)};
    BOOST_CHECK(read.bestCLSignature.Get() == sig);
    BOOST_CHECK(read.bestCLSignature.Get().IsBls24());
    BOOST_CHECK_EQUAL(read.creditPoolBalance, v4.creditPoolBalance);
    BOOST_CHECK(read.merkleRootAssetUnlocks == v4.merkleRootAssetUnlocks);

    // No ChainLock at all
    CCbTx v5_null{v5};
    v5_null.bestCLHeightDiff = 0;
    v5_null.bestCLSignature = CBLSLazySignature();
    const auto v5_null_bytes{RoundTrip(v5_null, v4_bytes.size() + 2 + SWITCH)};
    BOOST_CHECK(!Read<CCbTx>(v5_null_bytes).bestCLSignature.Get().IsValid());

    TxValidationState state;
    BOOST_CHECK(CheckCbTx(Read<CCbTx>(v5_bls24_bytes), /*pindexPrev=*/nullptr, /*is_v24_active=*/true, state));
    BOOST_CHECK(CheckCbTx(Read<CCbTx>(v5_bytes), /*pindexPrev=*/nullptr, /*is_v24_active=*/true, state));

    // What version 5 does not read
    std::vector<uint8_t> bad{v5_bls24_bytes};
    bad[v4_bytes.size()] = 2; // a scheme that is not known
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bls24_bytes;
    bad[v4_bytes.size()] = CCbTx::CL_SCHEME_BLS12_381; // a proof next to the scheme that has none
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bls24_bytes;
    std::copy(v4_bytes.begin() + sig_offset, v4_bytes.begin() + sig_offset + SIG_381, bad.begin() + sig_offset);
    BOOST_CHECK(!Reads<CCbTx>(bad)); // two ChainLocks
    bad = v5_bls24_bytes;
    std::fill(bad.end() - SWITCH - SIG, bad.end() - SWITCH, 0); // a proof of zeros
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bls24_bytes;
    bad[v4_bytes.size() + 1] = SIG - 1; // a proof of the wrong size
    bad.erase(bad.end() - SWITCH - 1);
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bytes;
    bad[v4_bytes.size()] = CCbTx::CL_SCHEME_BLS24_509; // the scheme without its proof
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bytes;
    bad.pop_back(); // a switch height that is cut short
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad = v5_bytes;
    bad.resize(v4_bytes.size() + 2); // version 5 without the switch height
    BOOST_CHECK(!Reads<CCbTx>(bad));
    bad.resize(v4_bytes.size()); // and without any of the new fields
    BOOST_CHECK(!Reads<CCbTx>(bad));
    // A proof that is no point of the group is read, as the 96 bytes are, and fails the check
    bad = v5_bls24_bytes;
    bad[bad.size() - SWITCH - 1] ^= 1;
    BOOST_REQUIRE(Reads<CCbTx>(bad));
    TxValidationState bad_state;
    BOOST_CHECK(!CheckCbTx(Read<CCbTx>(bad), /*pindexPrev=*/nullptr, /*is_v24_active=*/true, bad_state));
    BOOST_CHECK_EQUAL(bad_state.GetRejectReason(), "bad-cbtx-payload");

    // Earlier versions never write a signature of BLS24-509 into the 96 bytes
    CCbTx v4_with_bls24{v4};
    v4_with_bls24.bestCLSignature.Set(sig);
    const auto v4_with_bls24_bytes{Bytes(v4_with_bls24)};
    BOOST_CHECK_EQUAL(v4_with_bls24_bytes.size(), v4_bytes.size());
    BOOST_CHECK(std::all_of(v4_with_bls24_bytes.begin() + sig_offset, v4_with_bls24_bytes.begin() + sig_offset + SIG_381,
                            [](uint8_t b) { return b == 0; }));
}

BOOST_AUTO_TEST_CASE(instantsend_lock_version_2)
{
    instantsend::InstantSendLock lock;
    lock.inputs = {COutPoint{InsecureRand256(), 0}, COutPoint{InsecureRand256(), 1}};
    lock.txid = InsecureRand256();
    lock.cycleHash = InsecureRand256();
    const size_t without_sig{1 + 1 + 2 * 36 + 32 + 32};

    lock.sig.Set(NewKey(BLSCurve::Bls12_381).Sign(lock.txid));
    BOOST_CHECK_EQUAL(lock.nVersion, 1);
    const auto v1_bytes{RoundTrip(lock, without_sig + SIG_381)};

    lock.nVersion = instantsend::InstantSendLock::BLS24_VERSION;
    const CBLSSignature sig{NewKey().Sign(lock.txid)};
    lock.sig.Set(sig);
    const auto v2_bytes{RoundTrip(lock, without_sig + SIG)};
    BOOST_CHECK_EQUAL(v2_bytes[0], 2);
    BOOST_CHECK(Read<instantsend::InstantSendLock>(v2_bytes).sig.Get() == sig);
    // The request a lock is signed for does not depend on its version
    BOOST_CHECK(Read<instantsend::InstantSendLock>(v1_bytes).GetRequestId() == lock.GetRequestId());

    // A lock that names the other version does not end where it should
    std::vector<uint8_t> bad{v2_bytes};
    bad[0] = 1;
    BOOST_CHECK(!Reads<instantsend::InstantSendLock>(bad));
    bad = v1_bytes;
    bad[0] = 2;
    BOOST_CHECK(!Reads<instantsend::InstantSendLock>(bad));

    // Which blocks a lock binds around a switch at height 1000, decided 24 blocks below it. The
    // rule is of the block alone: it does not ask at which tip the lock arrived.
    using Lock = instantsend::InstantSendLock;
    const int switch_height{1000};
    // On a chain that has decided no switch the first version binds every block, the second none
    for (const int height : {1, 976, 999, 1000, 1001}) {
        BOOST_CHECK(Lock::Binds(1, 0, height));
        BOOST_CHECK(!Lock::Binds(2, 0, height));
    }
    // Decided: both bind the blocks below the switch
    for (const int height : {977, 998, 999}) {
        BOOST_CHECK(Lock::Binds(1, switch_height, height));
        BOOST_CHECK(Lock::Binds(2, switch_height, height));
    }
    // From the switch the first version binds nothing, whenever it was signed or taken
    for (const int height : {1000, 1001, 1008, 1100}) {
        BOOST_CHECK(!Lock::Binds(1, switch_height, height));
        BOOST_CHECK(Lock::Binds(2, switch_height, height));
    }
    // A lock of the first version binds nothing in a block that the release gives, as a ChainLock of BLS12-381
    // names none: no lock changes a block up to the last checkpoint. A rule of the block's height, the
    // checkpoint's own included, whatever the tip of the node. One of the second version binds there
    const int checkpoint{990};
    for (const int height : {0, 989, 990}) {
        BOOST_CHECK(Lock::IsSupersededByCheckpoint(1, height, checkpoint));
        BOOST_CHECK(!Lock::IsSupersededByCheckpoint(2, height, checkpoint));
    }
    for (const int height : {991, 999, 1000}) {
        BOOST_CHECK(!Lock::IsSupersededByCheckpoint(1, height, checkpoint));
    }
    // Without a checkpoint no block is given
    BOOST_CHECK(!Lock::IsSupersededByCheckpoint(1, 0, -1));
    // No block is left for a lock of the first version where the release gives every block below the switch
    // that the chain decided, and one is left until the chain has decided
    BOOST_CHECK(!Lock::Bls12LocksBindNothing(switch_height, switch_height - 2));
    BOOST_CHECK(Lock::Bls12LocksBindNothing(switch_height, switch_height - 1));
    BOOST_CHECK(Lock::Bls12LocksBindNothing(switch_height, switch_height + 100));
    BOOST_CHECK(!Lock::Bls12LocksBindNothing(0, switch_height + 100));
    BOOST_CHECK(!Lock::Bls12LocksBindNothing(0, -1));
    // No other version
    BOOST_CHECK(!Lock::Binds(0, switch_height, 990));
    BOOST_CHECK(!Lock::Binds(3, switch_height, 990));
    BOOST_CHECK(!Lock::Binds(0, 0, 990));

    BOOST_CHECK_EQUAL(instantsend::InstantSendLock::VersionFor(BLS24_ROTATED_TYPE), 2);
    BOOST_CHECK_EQUAL(instantsend::InstantSendLock::VersionFor(Consensus::LLMQType::LLMQ_TEST_DIP0024), 1);
}

BOOST_AUTO_TEST_CASE(instantsend_kept_lock_index)
{
    // A transaction with a lock of each curve. The one of BLS24-509 is the transaction's lock and the one of
    // BLS12-381 is kept beside it under an index of its own, whichever of the two was written first.
    const auto make_lock = [](uint8_t version, const uint256& txid, const std::vector<COutPoint>& inputs) {
        auto lock{std::make_shared<instantsend::InstantSendLock>()};
        lock->nVersion = version;
        lock->txid = txid;
        lock->inputs = inputs;
        lock->cycleHash = uint256::ONE;
        lock->sig.Set(
            NewKey(version == instantsend::InstantSendLock::BLS24_VERSION ? BLSCurve::Bls24_509 : BLSCurve::Bls12_381)
                .Sign(txid));
        return lock;
    };
    const uint256 txid{InsecureRand256()};
    const uint256 parent{InsecureRand256()};
    const std::vector<COutPoint> inputs{COutPoint{parent, 0}, COutPoint{parent, 1}};
    const auto lock1{make_lock(instantsend::InstantSendLock::CURRENT_VERSION, txid, inputs)};
    const auto lock2{make_lock(instantsend::InstantSendLock::BLS24_VERSION, txid, inputs)};
    const uint256 hash1{::SerializeHash(*lock1)};
    const uint256 hash2{::SerializeHash(*lock2)};
    const fs::path path{m_args.GetDataDirBase() / "kept_lock_index"};

    for (const bool bls12_first : {true, false}) {
        instantsend::CInstantSendDb db{util::DbWrapperParams{path, /*memory=*/true, /*wipe=*/true}};
        BOOST_CHECK(!db.HasBls24LockBeside(*lock1));
        if (bls12_first) {
            BOOST_CHECK(db.WriteNewInstantSendLock(hash1, lock1).empty());
            BOOST_CHECK(db.GetInstantSendLockHashByTxid(txid) == hash1);
            BOOST_CHECK(db.GetKeptLockByTxid(txid) == nullptr);
            BOOST_CHECK(!db.HasBls24LockBeside(*lock1));
            const auto superseded{db.WriteNewInstantSendLock(hash2, lock2)};
            BOOST_REQUIRE_EQUAL(superseded.size(), 1U);
            BOOST_CHECK(superseded[0] == hash1);
        } else {
            BOOST_CHECK(db.WriteNewInstantSendLock(hash2, lock2).empty());
            BOOST_CHECK(db.HasBls24LockBeside(*lock1));
            BOOST_CHECK(db.WriteNewInstantSendLock(hash1, lock1, /*kept=*/true).empty());
        }
        // The same state either way
        BOOST_CHECK(db.GetInstantSendLockHashByTxid(txid) == hash2);
        BOOST_REQUIRE(db.GetKeptLockByTxid(txid) != nullptr);
        BOOST_CHECK(::SerializeHash(*db.GetKeptLockByTxid(txid)) == hash1);
        for (const auto& in : inputs) {
            BOOST_REQUIRE(db.GetInstantSendLockByInput(in) != nullptr);
            BOOST_CHECK(::SerializeHash(*db.GetInstantSendLockByInput(in)) == hash2);
            BOOST_REQUIRE(db.GetKeptLockByInput(in) != nullptr);
            BOOST_CHECK(::SerializeHash(*db.GetKeptLockByInput(in)) == hash1);
        }
        BOOST_CHECK(db.KnownInstantSendLock(hash1));
        BOOST_CHECK(db.KnownInstantSendLock(hash2));
        BOOST_CHECK(db.HasBls24LockBeside(*lock1));

        // The transaction is mined and its block confirmed: the lock of BLS24-509 goes and the kept one with it
        db.WriteInstantSendLockMined(hash2, 100);
        BOOST_CHECK_EQUAL(db.RemoveConfirmedInstantSendLocks(100).count(hash2), 1U);
        BOOST_CHECK(db.GetKeptLockByTxid(txid) == nullptr);
        for (const auto& in : inputs) {
            BOOST_CHECK(db.GetKeptLockByInput(in) == nullptr);
        }
        // Both are remembered, so that neither is taken again
        BOOST_CHECK(db.KnownInstantSendLock(hash1));
        BOOST_CHECK(db.KnownInstantSendLock(hash2));
        // The lookups by transaction still answer for the lock that went, from their caches. The database does
        // not, and a lock of BLS12-381 that came now would be kept beside nothing.
        BOOST_CHECK(!db.HasBls24LockBeside(*lock1));
    }

    // A database that has a kept lock when it is opened reads the second index
    {
        instantsend::CInstantSendDb db{util::DbWrapperParams{path, /*memory=*/false, /*wipe=*/true}};
        db.WriteNewInstantSendLock(hash1, lock1);
        db.WriteNewInstantSendLock(hash2, lock2);
    }
    {
        instantsend::CInstantSendDb db{util::DbWrapperParams{path, /*memory=*/false, /*wipe=*/false}};
        BOOST_REQUIRE(db.GetKeptLockByTxid(txid) != nullptr);
        BOOST_CHECK(::SerializeHash(*db.GetKeptLockByTxid(txid)) == hash1);
        BOOST_CHECK(db.GetInstantSendLockHashByTxid(txid) == hash2);
    }
}

namespace {
/** Quorum members with a walk each through the transactions that wait (the real instantsend::RelockWalk), and a
 *  model of what is around it. A member that signs for a transaction casts its share at once; a signing session
 *  lives SESSION_LIFE from its last share; a threshold of shares in one session makes the lock `latency` later,
 *  and every member has it `propagation` after that. Nothing passes between the members but those locks and the
 *  blocks, which each member has at a moment of its own. Time is in ticks of half a second; each member's clock
 *  is `ahead` seconds off. */
struct RelockModel {
    static constexpr int64_t TICKS_A_SECOND{2};
    static constexpr int64_t SESSION_LIFE{60 * TICKS_A_SECOND};
    struct Session {
        int64_t last_share{-1};
        std::vector<bool> signers;
        int count{0};
    };
    //! A pair of transactions that spend the same input: one half of the members has the one and the other
    //! half the other, from the tick at which the pair came (-1 until it has)
    struct Pair {
        uint256 a, b;
        int64_t came_at{-1};
        int made_at_height{0};
    };
    //! What a transaction with no lock spends, for those that are not named in `weights`
    static constexpr uint64_t WEIGHT{1'000};

    const int threshold;
    const size_t sessions_of_a_tx;
    const int64_t latency;
    const int64_t propagation;
    std::vector<int64_t> ahead;
    std::vector<instantsend::RelockWalk> walks;
    //! The transactions with a lock of BLS12-381, and those with none
    std::vector<uint256> all;
    std::vector<uint256> unlocked;
    std::vector<Pair> pairs;
    //! What each transaction of a pair spends: the coin age of the input that the two share
    uint64_t pair_weight{0};
    //! A block has one of the two this many blocks after the pair was made, and both leave; 0: never
    int pair_life_blocks{0};
    Uint256HashMap<uint64_t> weights;
    //! The blocks, and each member's height
    std::vector<uint256> chain;
    std::vector<int> height;
    //! A member lists at every block it gets, and when its list is this old: a minute, as a node does. A run that
    //! is about nothing but the blocks leaves that out.
    int64_t list_every{60 * TICKS_A_SECOND};
    std::vector<int64_t> listed_at;
    Uint256HashMap<Session> sessions;
    Uint256HashMap<int64_t> locked_at;
    Uint256HashSet known;
    std::deque<std::pair<int64_t, uint256>> on_the_way;
    //! parent of a transaction that cannot be signed for before the parent's lock is known
    Uint256HashMap<uint256> parents;
    int64_t tick{0};
    size_t starts{0};
    size_t most_placed{0};
    size_t most_open{0};

    RelockModel(int members, int threshold_in, size_t sessions_in, double latency_seconds, double propagation_seconds) :
        threshold{threshold_in},
        sessions_of_a_tx{sessions_in},
        latency{static_cast<int64_t>(latency_seconds * TICKS_A_SECOND)},
        propagation{static_cast<int64_t>(propagation_seconds * TICKS_A_SECOND)},
        ahead(members, 0),
        walks(members),
        // A chain that begins one block above a height at which the basis changes
        chain(8 * instantsend::RelockWalk::BASIS_BLOCKS + 2),
        height(members, static_cast<int>(chain.size()) - 1),
        listed_at(members, 0)
    {
        for (uint256& block : chain)
            block = InsecureRand256();
    }

    [[nodiscard]] const uint256& Basis(size_t m) const { return chain[instantsend::RelockWalk::BasisHeight(height[m])]; }
    //! Every transaction that can be locked is, and every member knows (a pair never is)
    [[nodiscard]] bool Done() const { return known.size() == all.size() + unlocked.size(); }

    //! Member m lists what waits, as its chain is
    void List(size_t m)
    {
        const int basis_height{instantsend::RelockWalk::BasisHeight(height[m])};
        std::vector<uint256> with_lock;
        std::vector<std::pair<uint256, uint64_t>> without;
        for (const uint256& txid : all) {
            if (known.count(txid) == 0) with_lock.push_back(txid);
        }
        for (const uint256& txid : unlocked) {
            if (known.count(txid) != 0) continue;
            const auto weight{weights.find(txid)};
            without.emplace_back(txid, weight == weights.end() ? WEIGHT : weight->second);
        }
        for (const Pair& pair : pairs) {
            // Not before it has reached the members, nor when a block has one of the two
            if (pair.came_at < 0) continue;
            if (pair_life_blocks != 0 && height[m] >= pair.made_at_height + pair_life_blocks) continue;
            without.emplace_back(m < walks.size() / 2 ? pair.a : pair.b, pair_weight);
        }
        walks[m].SetList(chain[basis_height], with_lock, without);
        listed_at[m] = tick;
    }
    void ListAll()
    {
        for (size_t m{0}; m < walks.size(); m++)
            List(m);
    }

    void Step(size_t m)
    {
        walks[m].Step(
            tick / TICKS_A_SECOND + ahead[m], [&](const uint256& txid) { return known.count(txid) == 0; },
            [&](const uint256& txid, uint256& parent) -> size_t {
                if (const auto it{parents.find(txid)}; it != parents.end() && known.count(it->second) == 0) {
                    parent = it->second;
                    return 0;
                }
                ++starts;
                Session& session{sessions[txid]};
                if (session.last_share < 0 || tick - session.last_share >= SESSION_LIFE) {
                    session.signers.assign(walks.size(), false);
                    session.count = 0;
                }
                session.last_share = tick;
                if (!session.signers[m]) {
                    session.signers[m] = true;
                    ++session.count;
                }
                if (session.count >= threshold && locked_at.emplace(txid, tick + latency).second) {
                    on_the_way.emplace_back(tick + latency + propagation, txid);
                }
                return sessions_of_a_tx;
            });
        most_placed = std::max(most_placed, walks[m].PlacedSessions());
        most_open = std::max(most_open, walks[m].OpenSessions());
    }

    void Tick()
    {
        while (!on_the_way.empty() && on_the_way.front().first <= tick) {
            const uint256 txid{on_the_way.front().second};
            on_the_way.pop_front();
            known.insert(txid);
            for (auto& walk : walks)
                walk.Locked(txid);
        }
        for (size_t m{0}; m < walks.size(); m++)
            Step(m);
        ++tick;
    }

    //! Runs until everything is locked, without a block. Returns the seconds, or -1.
    int64_t RunTo(int64_t seconds)
    {
        while (tick < seconds * TICKS_A_SECOND && !Done())
            Tick();
        return Done() ? tick / TICKS_A_SECOND : int64_t{-1};
    }

    /** Runs with a block every `block_seconds`, which member m has (m % 5) ticks after the first, and the first
     *  `late_members` another `late_seconds` after that. Each member lists at each block it gets and every minute.
     *  With `ground` a payer makes that many pairs at every block until `ground_until_seconds`, half of them to
     *  stand first among those that spend as much under the basis that the block's height has and half under the
     *  one that comes next, and they reach every member five seconds after the block. Returns the seconds after
     *  which every member had every lock, or -1. */
    int64_t Run(int64_t limit_seconds, int64_t block_seconds, size_t late_members = 0, int64_t late_seconds = 0,
                int ground = 0, int64_t ground_until_seconds = std::numeric_limits<int64_t>::max())
    {
        using instantsend::RelockWalk;
        struct Arrival {
            int64_t at;
            size_t member;
            int height;
        };
        std::vector<Arrival> blocks_on_the_way;
        std::vector<std::pair<int64_t, size_t>> pairs_on_the_way;
        while (tick < limit_seconds * TICKS_A_SECOND) {
            if (tick % (block_seconds * TICKS_A_SECOND) == 0) {
                const int at_height{static_cast<int>(chain.size())};
                chain.push_back(InsecureRand256());
                for (size_t m{0}; m < walks.size(); m++) {
                    blocks_on_the_way.push_back({tick + static_cast<int64_t>(m % 5) +
                                                     (m < late_members ? late_seconds * TICKS_A_SECOND : 0),
                                                 m, at_height});
                }
                const uint256 targets[2]{chain[RelockWalk::BasisHeight(at_height)],
                                         chain[at_height / RelockWalk::BASIS_BLOCKS * RelockWalk::BASIS_BLOCKS]};
                for (int i{0}; i < ground && tick / TICKS_A_SECOND < ground_until_seconds; i++) {
                    const auto first_of = [&] {
                        uint256 txid;
                        do {
                            txid = InsecureRand256();
                        } while (*RelockWalk::Place(targets[i % 2], txid).begin() != 0);
                        return txid;
                    };
                    pairs_on_the_way.emplace_back(tick + 5 * TICKS_A_SECOND, pairs.size());
                    pairs.push_back({first_of(), first_of(), -1, at_height});
                }
            }
            std::erase_if(pairs_on_the_way, [&](const auto& arrival) {
                if (arrival.first > tick) return false;
                pairs[arrival.second].came_at = tick;
                return true;
            });
            std::vector<bool> lists(walks.size(), false);
            std::erase_if(blocks_on_the_way, [&](const Arrival& arrival) {
                if (arrival.at > tick) return false;
                height[arrival.member] = std::max(height[arrival.member], arrival.height);
                lists[arrival.member] = true;
                return true;
            });
            for (size_t m{0}; m < walks.size(); m++) {
                if (lists[m] || (list_every != 0 && tick - listed_at[m] >= list_every)) List(m);
            }
            Tick();
            if (Done()) return tick / TICKS_A_SECOND;
        }
        return -1;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(members_that_lock_again_come_together)
{
    // Four members of which three have to sign, and sixty transactions of one input
    using instantsend::RelockWalk;
    std::vector<uint256> all;
    for (int i{0}; i < 60; i++)
        all.push_back(InsecureRand256());
    const auto model = [&] {
        RelockModel made{4, 3, 2, 0, 0};
        made.all = all;
        return made;
    };

    // Members that begin with the same list lock everything in the time it takes to go through it
    RelockModel together{model()};
    together.ListAll();
    const int64_t together_after{together.RunTo(400)};
    BOOST_CHECK(together_after >= 0 && together_after < 30);
    BOOST_CHECK(together.most_placed <= RelockWalk::SESSION_BUDGET);
    BOOST_CHECK_EQUAL(together.starts, 4 * all.size());

    // No member's time of day is in it: with clocks that are seconds, an hour and a day apart the run is the same
    // run, to the number of times a member signed
    for (const auto& ahead : {std::vector<int64_t>{0, 2, 4, 7}, std::vector<int64_t>{7, 0, 53, 57},
                              std::vector<int64_t>{0, 3600, -7200, 86400}}) {
        RelockModel apart_clocks{model()};
        apart_clocks.chain = together.chain;
        apart_clocks.ahead = ahead;
        apart_clocks.ListAll();
        BOOST_CHECK_EQUAL(apart_clocks.RunTo(400), together_after);
        BOOST_CHECK_EQUAL(apart_clocks.starts, together.starts);
    }

    // And neither is the block that a member has last: with every member at a block of its own, of those that
    // have one basis, the run is the same run
    {
        RelockModel apart_tips{model()};
        apart_tips.chain = together.chain;
        for (int i{0}; i < RelockWalk::BASIS_BLOCKS - 2; i++)
            apart_tips.chain.push_back(InsecureRand256());
        for (size_t m{0}; m < 4; m++)
            apart_tips.height[m] += static_cast<int>(2 * m);
        BOOST_CHECK(apart_tips.Basis(0) == apart_tips.Basis(3));
        apart_tips.ListAll();
        BOOST_CHECK_EQUAL(apart_tips.RunTo(400), together_after);
        BOOST_CHECK_EQUAL(apart_tips.starts, together.starts);
    }

    // Two members have heard of every other transaction first, and two of the rest: each pair signs for
    // transactions that the other pair has not signed for, and no transaction has its three signers. Three
    // seconds later all four list everything. The budget is for the first of the list as it is: each pair signs
    // for what the other began with, whose sessions are still open, and everything is locked in the time it
    // takes to go through the list.
    const uint256 basis{together.Basis(0)};
    std::vector<uint256> even, odd;
    for (size_t i{0}; i < all.size(); i++)
        (i % 2 == 0 ? even : odd).push_back(all[i]);
    RelockModel apart{model()};
    apart.chain = together.chain;
    for (size_t m{0}; m < 4; m++)
        apart.walks[m].SetList(basis, m < 2 ? even : odd, {});
    BOOST_CHECK_EQUAL(apart.RunTo(3), -1);
    BOOST_CHECK_EQUAL(apart.known.size(), 0U);
    apart.ListAll();
    const int64_t apart_after{apart.RunTo(400)};
    BOOST_CHECK(apart_after >= 3 && apart_after <= 3 + together_after + 2);
    BOOST_CHECK(apart.most_open > RelockWalk::SESSION_BUDGET && apart.most_open <= RelockWalk::MAX_OPEN);

    // Two of the four are at the list a hundred seconds before the others, which is what a member is that has
    // the block that changes the basis first. Nothing is locked without the others, and nothing tells the two to
    // move on: they keep what they signed for, sign for it again when its sessions have run out, go on to the
    // next transactions up to MAX_OPEN sessions, and pass nothing over. When the others come everything is
    // locked in the time it takes to go through the list. (With an order of each member's own tip, and a
    // transaction given up after RETRY_SECONDS, the two were at other transactions by then for good.)
    RelockModel ahead{model()};
    ahead.chain = together.chain;
    ahead.List(0);
    ahead.List(1);
    BOOST_CHECK_EQUAL(ahead.RunTo(100), -1);
    BOOST_CHECK_EQUAL(ahead.known.size(), 0U);
    BOOST_CHECK_EQUAL(ahead.walks[0].OpenSessions(), 2 * RelockWalk::SESSION_BUDGET);
    for (const uint256& txid : all)
        BOOST_CHECK(!ahead.walks[0].PassedOver(txid) && !ahead.walks[1].PassedOver(txid));
    ahead.List(2);
    ahead.List(3);
    const int64_t ahead_after{ahead.RunTo(500)};
    BOOST_CHECK(ahead_after >= 100 && ahead_after <= 100 + together_after + 2);
    BOOST_CHECK(ahead.most_open <= RelockWalk::MAX_OPEN);

    // A transaction that only two of the four have, and that stands among the first of the order. Those two sign
    // for it, and pass it over when PASS_LOCKS transactions that stand behind it have been locked and they need
    // the place: the two are not kept from anything by it. When they are through the list they sign for it again,
    // and again each time its sessions have run out.
    uint256 extra;
    {
        std::vector<uint256> places;
        places.reserve(all.size());
        for (const uint256& txid : all)
            places.push_back(RelockWalk::Place(basis, txid));
        std::sort(places.begin(), places.end());
        do {
            extra = InsecureRand256();
        } while (!(RelockWalk::Place(basis, extra) < places[4]));
    }
    RelockModel short_of_signers{model()};
    short_of_signers.chain = together.chain;
    std::vector<uint256> with_one_more{all};
    with_one_more.push_back(extra);
    for (size_t m{0}; m < 4; m++)
        short_of_signers.walks[m].SetList(basis, m < 2 ? with_one_more : all, {});
    bool passed_over{false};
    while (short_of_signers.tick < 400 * RelockModel::TICKS_A_SECOND && !short_of_signers.Done()) {
        short_of_signers.Tick();
        passed_over |= short_of_signers.walks[0].PassedOver(extra) && short_of_signers.walks[1].PassedOver(extra) &&
                       !short_of_signers.walks[0].HasPlace(extra);
    }
    const int64_t without_it{short_of_signers.tick / RelockModel::TICKS_A_SECOND};
    BOOST_CHECK(short_of_signers.Done() && without_it <= together_after + 2);
    BOOST_CHECK(passed_over);
    short_of_signers.Tick();
    short_of_signers.Tick();
    BOOST_CHECK(short_of_signers.walks[0].HasPlace(extra) && short_of_signers.walks[1].HasPlace(extra));
    const size_t starts_then{short_of_signers.starts};
    for (int64_t until{without_it + 10 * RelockWalk::RETRY_SECONDS};
         short_of_signers.tick < until * RelockModel::TICKS_A_SECOND;)
        short_of_signers.Tick();
    BOOST_CHECK(short_of_signers.starts - starts_then >= 2 * 9 && short_of_signers.starts - starts_then <= 2 * 11);
    BOOST_CHECK(short_of_signers.most_placed <= RelockWalk::SESSION_BUDGET);
    // No block changes that, and under the next basis it is signed for anew
    const size_t open_then{short_of_signers.walks[0].OpenSessions()};
    for (size_t m{0}; m < 2; m++) {
        short_of_signers.walks[m].SetList(basis, {extra}, {});
        BOOST_CHECK(short_of_signers.walks[m].HasPlace(extra) && !short_of_signers.walks[m].PassedOver(extra));
        short_of_signers.walks[m].SetList(InsecureRand256(), {extra}, {});
        BOOST_CHECK(!short_of_signers.walks[m].HasPlace(extra) && !short_of_signers.walks[m].PassedOver(extra));
    }
    short_of_signers.Tick();
    BOOST_CHECK(short_of_signers.walks[0].HasPlace(extra) && short_of_signers.walks[1].HasPlace(extra));
    BOOST_CHECK_EQUAL(short_of_signers.walks[0].OpenSessions(), open_then);

    // A member that was not there when the others began is where they are at once: at the first that wait
    RelockModel late{model()};
    late.chain = together.chain;
    for (size_t m{0}; m < 3; m++)
        late.List(m);
    late.RunTo(1);
    late.List(3);
    const size_t starts_before{late.starts};
    const int64_t late_after{late.RunTo(400)};
    BOOST_CHECK(late_after >= 0 && late_after <= together_after + 2);
    BOOST_CHECK(late.starts > starts_before);

    // A transaction whose parent waits for its own lock takes no place, and is signed for when that lock comes
    RelockModel chain{model()};
    for (size_t i{1}; i < chain.all.size(); i++)
        chain.parents.emplace(chain.all[i], chain.all[i - 1]);
    chain.ListAll();
    const int64_t chain_after{chain.RunTo(400)};
    BOOST_CHECK(chain_after >= 0 && chain_after <= 60);
    BOOST_CHECK_EQUAL(chain.starts, 4 * chain.all.size());

    // The parent may have been signed for under the basis before, and its lock may first be seen as a transaction
    // that waits no more: the child is signed for then as well
    {
        std::vector<uint256> ordered{all.begin(), all.begin() + 14};
        std::sort(ordered.begin(), ordered.end(), [&](const uint256& a, const uint256& b) {
            return RelockWalk::Place(basis, a) < RelockWalk::Place(basis, b);
        });
        const uint256 child{ordered.front()}, parent{ordered.back()};
        Uint256HashSet gone;
        size_t signed_for{0};
        RelockWalk carried;
        const auto step = [&] {
            carried.Step(
                0, [&](const uint256& txid) { return gone.count(txid) == 0; },
                [&](const uint256& txid, uint256& blocked_by) -> size_t {
                    if (txid == child && gone.count(parent) == 0) {
                        blocked_by = parent;
                        return 0;
                    }
                    ++signed_for;
                    return 2;
                });
        };
        carried.SetList(InsecureRand256(), {parent}, {});
        step();
        carried.SetList(basis, ordered, {});
        step();
        // The twelve between the two have the budget, and the parent's sessions are those of the basis before
        BOOST_CHECK_EQUAL(signed_for, 13U);
        BOOST_CHECK(!carried.HasPlace(parent) && !carried.HasPlace(child));
        BOOST_CHECK_EQUAL(carried.OpenSessions(), RelockWalk::SESSION_BUDGET + 2);
        gone.insert(parent);
        gone.insert(ordered[1]);
        step();
        BOOST_CHECK(carried.HasPlace(child));
    }

    // Bases that follow each other at once (a member that connects many blocks in a row): what was signed for
    // under a basis keeps its sessions until they have run out, and they are counted, so that a member opens no
    // more than MAX_OPEN sessions however many bases it is given. Nothing locks here: one member alone.
    RelockModel burst{model()};
    for (int bases{0}; bases < 10; bases++) {
        burst.walks[0].SetList(InsecureRand256(), all, {});
        burst.Step(0);
        BOOST_CHECK(burst.walks[0].PlacedSessions() <= RelockWalk::SESSION_BUDGET);
        BOOST_CHECK(burst.walks[0].OpenSessions() <= RelockWalk::MAX_OPEN);
    }
    // One that the member signs for again under a later basis is the same sessions, counted once
    BOOST_CHECK_EQUAL(burst.walks[0].OpenSessions(), RelockWalk::MAX_OPEN);
    BOOST_CHECK(burst.starts >= RelockWalk::MAX_OPEN / 2);
    // A list that is made again under the same basis signs for nothing again
    burst.walks[0].SetList(basis, all, {});
    burst.Step(0);
    const size_t burst_starts{burst.starts};
    burst.walks[0].SetList(basis, all, {});
    burst.Step(0);
    BOOST_CHECK_EQUAL(burst.starts, burst_starts);

    // The transactions that have a lock of BLS12-381 come before those that have none, in the order of the
    // basis. Those that have none are in the order of the coin age they spend, the most first, and in the order
    // of the basis where that is equal: the first three spend 9, the next three 5, and the rest nothing.
    RelockWalk classes;
    std::vector<uint256> order;
    {
        std::vector<std::pair<uint256, uint64_t>> without;
        for (size_t i{4}; i < 30; i++)
            without.emplace_back(all[i], i < 7 ? 9 : i < 10 ? 5 : 0);
        // Whatever order they are given in
        std::reverse(without.begin(), without.end());
        classes.SetList(basis, {all.begin(), all.begin() + 4}, without);
    }
    classes.Step(
        0, [](const uint256&) { return true; },
        [&](const uint256& txid, uint256&) {
            order.push_back(txid);
            return size_t{2};
        });
    BOOST_REQUIRE_EQUAL(order.size(), RelockWalk::SESSION_BUDGET / 2);
    for (size_t i{0}; i < order.size(); i++) {
        const auto part_of = [&](const uint256& txid) {
            const auto at{std::find(all.begin(), all.end(), txid) - all.begin()};
            return at < 4 ? 0 : at < 7 ? 1 : at < 10 ? 2 : 3;
        };
        BOOST_CHECK_EQUAL(part_of(order[i]), i < 4 ? 0 : i < 7 ? 1 : i < 10 ? 2 : 3);
        if (i > 0 && part_of(order[i - 1]) == part_of(order[i])) {
            BOOST_CHECK(RelockWalk::Place(basis, order[i - 1]) < RelockWalk::Place(basis, order[i]));
        }
    }
    BOOST_CHECK(std::equal(order.begin(), order.end(), classes.Queue().begin()));

    // What a transaction spends: the value of each coin times the blocks it is below the basis, by session. A
    // coin at the basis, above it or in no block counts as one block old.
    BOOST_CHECK_EQUAL(RelockWalk::Weight({{100, 90}}, 2, 100), 500U);
    BOOST_CHECK_EQUAL(RelockWalk::Weight({{100, 90}, {7, 99}, {1'000, 100}, {1'000, 101}, {1'000, -1}}, 2, 100), 2'003U);
    BOOST_CHECK_EQUAL(RelockWalk::Weight({{1'000, 100}}, 1, 100), RelockWalk::Weight({{1'000, -1}}, 1, 100));
    BOOST_CHECK_EQUAL(RelockWalk::Weight({{100, 90}, {7, 99}}, 3, 100), 335U);
    BOOST_CHECK_EQUAL(RelockWalk::Weight({}, 1, 100), 0U);
    BOOST_CHECK_EQUAL(RelockWalk::Weight({{100, 90}}, 0, 100), 0U);
    BOOST_CHECK_EQUAL(RelockWalk::Weight({{-5, 90}}, 1, 100), 0U);
    // A thousand coins from two million blocks below fit the number. A hundred thousand do not, nor does all
    // the money there is: the sum stops at the most, on every member alike
    constexpr uint64_t MOST{std::numeric_limits<uint64_t>::max()};
    BOOST_CHECK_EQUAL(RelockWalk::Weight({{int64_t{1'000} * 100'000'000, 0}}, 1, 2'000'000),
                      uint64_t{1'000} * 100'000'000 * 2'000'000);
    BOOST_CHECK_EQUAL(RelockWalk::Weight({{int64_t{100'000} * 100'000'000, 0}}, 1, 2'000'000), MOST);
    BOOST_CHECK_EQUAL(RelockWalk::Weight({{int64_t{21'000'000} * 100'000'000, 0}}, 1, 4'000'000), MOST);
    BOOST_CHECK_EQUAL(RelockWalk::Weight({{std::numeric_limits<int64_t>::max(), 0}}, 1, 3), MOST);
    BOOST_CHECK_EQUAL(RelockWalk::Weight({{std::numeric_limits<int64_t>::max(), 0}, {std::numeric_limits<int64_t>::max(), 1}}, 2, 2),
                      MOST / 2);

    // What a member has passed over once stands behind what it has not, under every basis: a transaction that
    // is never locked is not among the first of every order
    {
        std::vector<uint256> ordered{all.begin(), all.begin() + 30};
        std::sort(ordered.begin(), ordered.end(), [&](const uint256& a, const uint256& b) {
            return RelockWalk::Place(basis, a) < RelockWalk::Place(basis, b);
        });
        const uint256 never{ordered.front()};
        Uint256HashSet gone;
        RelockWalk memory;
        const auto step = [&] {
            memory.Step(
                0, [&](const uint256& txid) { return gone.count(txid) == 0; }, [](const uint256&, uint256&) { return size_t{2}; });
        };
        memory.SetList(basis, ordered, {});
        step();
        BOOST_CHECK(memory.HasPlace(never));
        // Transactions that stand behind it are locked. The member takes the next ones for them and then needs a
        // place: it has one when PASS_LOCKS locks have come, and not before. One lock can be a chance.
        for (int i{0}; i < RelockWalk::PASS_LOCKS; i++) {
            BOOST_CHECK(memory.HasPlace(never));
            gone.insert(ordered[5 + i]);
            memory.Locked(ordered[5 + i]);
            step();
        }
        BOOST_CHECK(!memory.HasPlace(never) && memory.PassedOver(never));
        // A lock of a transaction that the member did not sign for under this basis is no such evidence
        {
            RelockWalk other_order;
            Uint256HashSet locked;
            const auto other_step = [&] {
                other_order.Step(
                    0, [&](const uint256& txid) { return locked.count(txid) == 0; },
                    [](const uint256&, uint256&) { return size_t{2}; });
            };
            // The last of the list are signed for under one basis, and locked under the next, where they stand
            // behind what the member signs for
            other_order.SetList(InsecureRand256(), {ordered.end() - 6, ordered.end()}, {});
            other_step();
            other_order.SetList(basis, ordered, {});
            other_step();
            for (auto it = ordered.end() - 6; it != ordered.end(); ++it) {
                locked.insert(*it);
                other_order.Locked(*it);
                other_step();
            }
            for (size_t i{0}; i < RelockWalk::SESSION_BUDGET / 2; i++)
                BOOST_CHECK(other_order.HasPlace(ordered[i]) && !other_order.PassedOver(ordered[i]));
        }
        uint256 other;
        do {
            other = InsecureRand256();
        } while (std::any_of(ordered.begin(), ordered.end(), [&](const uint256& txid) {
            return RelockWalk::Place(other, txid) < RelockWalk::Place(other, never);
        }));
        std::vector<uint256> waiting;
        for (const uint256& txid : ordered) {
            if (gone.count(txid) == 0) waiting.push_back(txid);
        }
        memory.SetList(other, waiting, {});
        step();
        BOOST_CHECK(!memory.HasPlace(never) && !memory.PassedOver(never));
        // A member that has no such memory, as after a restart, signs for it first
        RelockWalk restarted;
        restarted.SetList(other, waiting, {});
        restarted.Step(
            0, [&](const uint256& txid) { return gone.count(txid) == 0; }, [](const uint256&, uint256&) { return size_t{2}; });
        BOOST_CHECK(restarted.HasPlace(never));
    }

    // A member whose places are all taken by transactions that nobody locks sees no lock, and so has no evidence
    // to pass anything over on. Of those, the ones that the others were past before give their places up after
    // STALE_SECONDS when another waits, so that the member comes to every transaction of its list; one that the
    // others were never past keeps its place.
    {
        std::vector<uint256> ordered{all.begin(), all.begin() + 40};
        std::sort(ordered.begin(), ordered.end(), [&](const uint256& a, const uint256& b) {
            return RelockWalk::Place(basis, a) < RelockWalk::Place(basis, b);
        });
        Uint256HashSet gone;
        RelockWalk stale;
        const auto step = [&](int64_t now) {
            stale.Step(
                now, [&](const uint256& txid) { return gone.count(txid) == 0; },
                [](const uint256&, uint256&) { return size_t{2}; });
        };
        const auto placed = [&](size_t first, size_t last) {
            return std::all_of(ordered.begin() + first, ordered.begin() + last,
                               [&](const uint256& txid) { return stale.HasPlace(txid); });
        };
        const auto none_placed = [&](size_t first, size_t last) {
            return std::none_of(ordered.begin() + first, ordered.begin() + last,
                                [&](const uint256& txid) { return stale.HasPlace(txid); });
        };
        stale.SetList(basis, ordered, {});
        step(0);
        BOOST_CHECK(placed(0, 12) && none_placed(12, 40));
        // The last three of those are locked: the nine before them have been passed by the others
        for (size_t i{9}; i < 12; i++) {
            gone.insert(ordered[i]);
            stale.Locked(ordered[i]);
        }
        step(0);
        BOOST_CHECK(none_placed(0, 9) && placed(12, 24));
        // Nothing is locked from here on. The member goes on to the end of its list, and then to those nine
        // again, of which eight fit
        step(RelockWalk::RETRY_SECONDS);
        step(2 * RelockWalk::RETRY_SECONDS);
        step(2 * RelockWalk::RETRY_SECONDS);
        BOOST_CHECK(placed(0, 8) && !stale.HasPlace(ordered[8]) && placed(12, 40));
        BOOST_CHECK_EQUAL(stale.OpenSessions(), RelockWalk::MAX_OPEN);
        // Until those eight have had their places for STALE_SECONDS nothing moves
        const int64_t signed_at{2 * RelockWalk::RETRY_SECONDS};
        for (int64_t now{signed_at}; now < signed_at + RelockWalk::STALE_SECONDS; now += 5) {
            step(now);
            BOOST_CHECK(placed(0, 8) && !stale.HasPlace(ordered[8]));
        }
        // Then they give them up, and the ninth has its turn. Those that the others were never past keep theirs
        step(signed_at + RelockWalk::STALE_SECONDS);
        BOOST_CHECK(none_placed(0, 8) && stale.HasPlace(ordered[8]) && placed(12, 40));
        BOOST_CHECK(stale.OpenSessions() <= RelockWalk::MAX_OPEN);
        for (int64_t now{signed_at + RelockWalk::STALE_SECONDS}; now < signed_at + 20 * RelockWalk::STALE_SECONDS; now += 5) {
            step(now);
            BOOST_CHECK(placed(12, 40));
            BOOST_CHECK(stale.OpenSessions() <= RelockWalk::MAX_OPEN);
        }
        // With nothing waiting for a place, one that the others were past keeps its place as well
        for (size_t i{12}; i < 40; i++) {
            gone.insert(ordered[i]);
            stale.Locked(ordered[i]);
        }
        step(signed_at + 20 * RelockWalk::STALE_SECONDS);
        step(signed_at + 20 * RelockWalk::STALE_SECONDS);
        BOOST_CHECK(placed(0, 9));
        for (int64_t now{signed_at + 20 * RelockWalk::STALE_SECONDS}; now < signed_at + 30 * RelockWalk::STALE_SECONDS; now += 5) {
            step(now);
            BOOST_CHECK(placed(0, 9));
        }
    }

    // A member under whose basis nothing that it signed for was locked: what has had a place for STALE_SECONDS
    // when the basis changes stands behind under the bases that follow. A member is at the same transactions
    // for one basis at most, also where nothing was ever locked behind them. What it signed for more lately
    // than that is not touched, and nothing is where one lock came: the others may be on their way.
    {
        const std::vector<uint256> listed{all.begin(), all.begin() + 40};
        const auto ordered_by = [&](const uint256& order, std::vector<uint256> txids) {
            std::sort(txids.begin(), txids.end(), [&](const uint256& a, const uint256& b) {
                return RelockWalk::Place(order, a) < RelockWalk::Place(order, b);
            });
            return txids;
        };
        const std::vector<uint256> ordered{ordered_by(basis, listed)};
        RelockWalk held;
        const auto step = [&](int64_t now) {
            held.Step(
                now, [](const uint256&) { return true; }, [](const uint256&, uint256&) { return size_t{2}; });
        };
        held.SetList(basis, listed, {});
        // Twelve at once, twelve more each time the sessions of the last have run out, and there the member stops
        step(0);
        step(RelockWalk::RETRY_SECONDS);
        step(2 * RelockWalk::RETRY_SECONDS);
        step(4 * RelockWalk::RETRY_SECONDS);
        for (size_t i{0}; i < 40; i++)
            BOOST_CHECK_EQUAL(held.HasPlace(ordered[i]), i < 36);
        BOOST_CHECK_EQUAL(held.OpenSessions(), RelockWalk::MAX_OPEN);
        // The next basis, 260 seconds after the first twelve were signed for, 195 after the second and 130 after
        // the third: the first 24 stand behind the other sixteen, which are in the order of the new basis. The
        // member signs for those when the sessions of the basis before have run out.
        const uint256 next{InsecureRand256()};
        held.SetList(next, listed, {});
        step(4 * RelockWalk::RETRY_SECONDS);
        BOOST_CHECK_EQUAL(held.PlacedSessions(), 0U);
        BOOST_CHECK_EQUAL(held.OpenSessions(), RelockWalk::MAX_OPEN);
        step(5 * RelockWalk::RETRY_SECONDS);
        const std::vector<uint256> fresh{ordered_by(next, {ordered.begin() + 24, ordered.end()})};
        for (size_t i{0}; i < 24; i++)
            BOOST_CHECK(!held.HasPlace(ordered[i]) && !held.PassedOver(ordered[i]));
        for (size_t i{0}; i < fresh.size(); i++)
            BOOST_CHECK_EQUAL(held.HasPlace(fresh[i]), i < 12);
        BOOST_CHECK(held.OpenSessions() <= RelockWalk::MAX_OPEN);
        // A second less, and nothing stands behind: the first of the next order are signed for, whichever they
        // were before
        RelockWalk quick;
        const auto quick_step = [&](int64_t now) {
            quick.Step(
                now, [](const uint256&) { return true; }, [](const uint256&, uint256&) { return size_t{2}; });
        };
        quick.SetList(basis, listed, {});
        quick_step(0);
        quick_step(RelockWalk::STALE_SECONDS - 1);
        quick.SetList(next, listed, {});
        quick_step(RelockWalk::STALE_SECONDS - 1 + RelockWalk::RETRY_SECONDS);
        const std::vector<uint256> reordered{ordered_by(next, listed)};
        for (size_t i{0}; i < reordered.size(); i++)
            BOOST_CHECK_EQUAL(quick.HasPlace(reordered[i]), i < 12);
        // And the member of the first run with one lock under its basis: the others are there, and slow. Nothing
        // stands behind, however long it has had its places
        RelockWalk slow;
        Uint256HashSet locked;
        const auto slow_step = [&](int64_t now) {
            slow.Step(
                now, [&](const uint256& txid) { return locked.count(txid) == 0; },
                [](const uint256&, uint256&) { return size_t{2}; });
        };
        slow.SetList(basis, listed, {});
        slow_step(0);
        locked.insert(ordered[11]);
        slow.Locked(ordered[11]);
        slow_step(RelockWalk::RETRY_SECONDS);
        slow_step(2 * RelockWalk::RETRY_SECONDS);
        slow_step(4 * RelockWalk::RETRY_SECONDS);
        slow.SetList(next, listed, {});
        slow_step(5 * RelockWalk::RETRY_SECONDS);
        std::vector<uint256> waiting{listed};
        std::erase(waiting, ordered[11]);
        const std::vector<uint256> in_next_order{ordered_by(next, waiting)};
        for (size_t i{0}; i < in_next_order.size(); i++)
            BOOST_CHECK_EQUAL(slow.HasPlace(in_next_order[i]), i < 12);
        // The one lock has to be of a transaction that waited when the basis began. One that came since, stands
        // first and is locked (anybody can make such a transaction) says nothing of the others being at this
        // member's list: what it has held for long stands behind as in the first run.
        uint256 came;
        do {
            came = InsecureRand256();
        } while (!(RelockWalk::Place(basis, came) < RelockWalk::Place(basis, ordered[0])));
        std::vector<uint256> with_came{listed};
        with_came.push_back(came);
        RelockWalk since;
        locked.clear();
        const auto since_step = [&](int64_t now) {
            since.Step(
                now, [&](const uint256& txid) { return locked.count(txid) == 0; },
                [](const uint256&, uint256&) { return size_t{2}; });
        };
        since.SetList(basis, listed, {});
        since_step(0);
        since.SetList(basis, with_came, {});
        since_step(1);
        BOOST_CHECK(since.HasPlace(came));
        locked.insert(came);
        since.Locked(came);
        since_step(RelockWalk::RETRY_SECONDS);
        since_step(2 * RelockWalk::RETRY_SECONDS);
        since_step(4 * RelockWalk::RETRY_SECONDS);
        for (size_t i{0}; i < 40; i++)
            BOOST_CHECK_EQUAL(since.HasPlace(ordered[i]), i < 36);
        since.SetList(next, listed, {});
        since_step(5 * RelockWalk::RETRY_SECONDS);
        for (size_t i{0}; i < 24; i++)
            BOOST_CHECK(!since.HasPlace(ordered[i]) && !since.PassedOver(ordered[i]));
        for (size_t i{0}; i < fresh.size(); i++)
            BOOST_CHECK_EQUAL(since.HasPlace(fresh[i]), i < 12);
    }

    // A transaction with no lock that the member signed for gives its place to one that spends more coin age
    // when that one needs it, without a lock: the one that spends the least first. To one that spends as much
    // or less it does not, and it stands behind nothing for it afterwards.
    {
        const std::vector<uint256> listed{all.begin(), all.begin() + 40};
        std::vector<uint256> ordered{listed};
        std::sort(ordered.begin(), ordered.end(), [&](const uint256& a, const uint256& b) {
            return RelockWalk::Place(basis, a) < RelockWalk::Place(basis, b);
        });
        const auto weighing = [&](uint64_t first_36, uint64_t last_4) {
            std::vector<std::pair<uint256, uint64_t>> list;
            for (size_t i{0}; i < ordered.size(); i++)
                list.emplace_back(ordered[i], i < 36 ? first_36 : last_4);
            return list;
        };
        for (const bool others_spend_more : {true, false}) {
            RelockWalk held;
            const auto step = [&](int64_t now) {
                held.Step(
                    now, [](const uint256&) { return true; }, [](const uint256&, uint256&) { return size_t{2}; });
            };
            // The member has signed for 36 and keeps as many sessions open as it may; four came after them
            held.SetList(basis, {}, weighing(3, 3));
            step(0);
            step(RelockWalk::RETRY_SECONDS);
            step(2 * RelockWalk::RETRY_SECONDS);
            BOOST_CHECK_EQUAL(held.OpenSessions(), RelockWalk::MAX_OPEN);
            for (size_t i{0}; i < 40; i++)
                BOOST_CHECK_EQUAL(held.HasPlace(ordered[i]), i < 36);
            // The four spend more than the 36, or less
            held.SetList(basis, {}, weighing(3, others_spend_more ? 4 : 2));
            step(2 * RelockWalk::RETRY_SECONDS + 1);
            for (size_t i{0}; i < 36; i++) {
                BOOST_CHECK_EQUAL(held.HasPlace(ordered[i]), !others_spend_more);
                BOOST_CHECK_EQUAL(held.PassedOver(ordered[i]), others_spend_more);
            }
            // Their sessions are open until they have run out; then the other four are signed for
            BOOST_CHECK_EQUAL(held.OpenSessions(), RelockWalk::MAX_OPEN);
            step(3 * RelockWalk::RETRY_SECONDS + 1);
            for (size_t i{36}; i < 40; i++)
                BOOST_CHECK_EQUAL(held.HasPlace(ordered[i]), others_spend_more);
            if (!others_spend_more) continue;
            // Under the next basis the 36 are in their order again, behind the four and before one that spends
            // nothing: they were passed over for those that spend more, not because the others were past them
            const uint256 next{InsecureRand256()};
            auto list{weighing(3, 4)};
            list.emplace_back(all[40], 0);
            held.SetList(next, {}, list);
            const auto& queue{held.Queue()};
            BOOST_REQUIRE_EQUAL(queue.size(), 41U);
            for (size_t i{0}; i < 4; i++)
                BOOST_CHECK(std::find(ordered.begin() + 36, ordered.end(), queue[i]) != ordered.end());
            BOOST_CHECK(queue.back() == all[40]);
        }
    }

    // One that the others were past before takes no place so, whatever it spends: it stands behind in the order.
    // And it gives its place to one that they were not past, whatever that one spends.
    {
        std::vector<uint256> ordered{all.begin(), all.begin() + 19};
        std::sort(ordered.begin(), ordered.end(), [&](const uint256& a, const uint256& b) {
            return RelockWalk::Place(basis, a) < RelockWalk::Place(basis, b);
        });
        //! Four that spend a hundred times what the others do, and fourteen or fifteen others
        const std::vector<uint256> heavy{ordered.begin(), ordered.begin() + 4};
        const std::vector<uint256> light{ordered.begin() + 4, ordered.end()};
        std::set<uint256> locked;
        const auto list = [&](size_t lights) {
            std::vector<std::pair<uint256, uint64_t>> listed;
            listed.reserve(heavy.size() + lights);
            for (const uint256& txid : heavy)
                listed.emplace_back(txid, 300);
            for (size_t i{0}; i < lights; i++) {
                if (locked.count(light[i]) == 0) listed.emplace_back(light[i], 3);
            }
            return listed;
        };
        RelockWalk past;
        // Six sessions a transaction: four are signed for in the life of a session, twelve are open at most
        const auto step = [&](int64_t now) {
            past.Step(
                now, [&](const uint256& txid) { return locked.count(txid) == 0; },
                [](const uint256&, uint256&) { return size_t{6}; });
        };
        const auto placed = [&](const std::vector<uint256>& txids) {
            return std::count_if(txids.begin(), txids.end(), [&](const uint256& txid) { return past.HasPlace(txid); });
        };
        const auto passed = [&](const std::vector<uint256>& txids) {
            return std::count_if(txids.begin(), txids.end(), [&](const uint256& txid) { return past.PassedOver(txid); });
        };
        // The member signs for the four, then for the next four, of which three are locked: the others have
        // been past the four, and they are passed over for the light ones that wait
        const int64_t life{RelockWalk::RETRY_SECONDS};
        past.SetList(basis, {}, list(14));
        step(0);
        BOOST_CHECK_EQUAL(placed(heavy), 4);
        step(life);
        BOOST_CHECK_EQUAL(placed(light), 4);
        for (size_t i{0}; i < 3; i++) {
            locked.insert(light[i]);
            past.Locked(light[i]);
        }
        step(life + 1);
        BOOST_CHECK_EQUAL(passed(heavy), 4);
        // The member goes through its list, eleven light ones, and the four have their turn again, behind
        // them: one finds room. The next finds none, and no light one gives its place up for it, a hundred
        // times the coin age or not.
        step(2 * life + 1);
        step(3 * life + 1);
        BOOST_CHECK_EQUAL(placed(light), 11);
        past.SetList(basis, {}, list(14));
        for (int64_t now{3 * life + 2}; now < 3 * life + 5; now++) {
            step(now);
            BOOST_CHECK_EQUAL(placed(heavy), 1);
            BOOST_CHECK_EQUAL(placed(light), 11);
            BOOST_CHECK_EQUAL(passed(light), 0);
            BOOST_CHECK_EQUAL(past.OpenSessions(), RelockWalk::MAX_OPEN);
        }
        // One more that the others were not past comes, which spends as little as the other light ones: the
        // one of the four that has a place gives it up, and no light one does
        past.SetList(basis, {}, list(15));
        step(3 * life + 5);
        BOOST_CHECK_EQUAL(placed(heavy), 0);
        BOOST_CHECK_EQUAL(passed(light), 0);
        step(4 * life + 5);
        BOOST_CHECK(past.HasPlace(light[14]));
    }

    // The sessions that are open: a member begins no transaction while MAX_OPEN are, so with transactions of four
    // inputs, five sessions each, one fewer and those of one transaction can be
    {
        RelockWalk wide;
        wide.SetList(basis, all, {});
        size_t most{0};
        for (int64_t now{0}; now < 10 * RelockWalk::RETRY_SECONDS; now += 13) {
            wide.Step(
                now, [](const uint256&) { return true; }, [](const uint256&, uint256&) { return size_t{5}; });
            most = std::max(most, wide.OpenSessions());
        }
        BOOST_CHECK(most > RelockWalk::MAX_OPEN && most <= RelockWalk::MAX_OPEN - 1 + 5);
        BOOST_CHECK(wide.PlacedSessions() <= RelockWalk::MAX_OPEN - 1 + 5);
    }

    // The basis: a block that is BASIS_BLOCKS or more below the tip, and the same one for BASIS_BLOCKS blocks
    const int span{RelockWalk::BASIS_BLOCKS};
    for (int tip_height{0}; tip_height < 10 * span; tip_height++) {
        const int basis_height{RelockWalk::BasisHeight(tip_height)};
        BOOST_CHECK_EQUAL(basis_height % span, 0);
        if (tip_height >= span) BOOST_CHECK(tip_height - basis_height >= span && tip_height - basis_height < 2 * span);
        BOOST_CHECK(RelockWalk::BasisHeight(tip_height + 1) >= basis_height);
    }
}

BOOST_AUTO_TEST_CASE(locking_again_at_scale_with_clocks_and_tips_apart)
{
    // The quorum that locks on mainnet, 45 of 60, and transactions of two inputs that wait: a lock one second
    // after its 45th share, known to the members half a second later.
    const auto run = [](size_t txs, int64_t block_seconds, const std::vector<int64_t>& ahead, size_t late_members,
                        int64_t late_seconds) {
        FastRandomContext rng{uint256{42}};
        SeedInsecureRand(SeedRand::ZEROS);
        RelockModel model{60, 45, 3, 1.0, 0.5};
        for (size_t i{0}; i < txs; i++)
            model.all.push_back(rng.rand256());
        for (size_t m{0}; m < ahead.size(); m++)
            model.ahead[m] = ahead[m];
        model.list_every = 0;
        const int64_t after{model.Run(/*limit_seconds=*/12 * 3600, block_seconds, late_members, late_seconds)};
        // Members that are together need no more than the budget; members that are before the others keep more open
        if (late_members == 0) BOOST_CHECK(model.most_placed <= instantsend::RelockWalk::SESSION_BUDGET);
        BOOST_CHECK(model.most_open <= instantsend::RelockWalk::MAX_OPEN);
        return std::make_pair(after, model.starts);
    };
    // 20,000 transactions and a block every ten minutes. With the members' clocks apart by what the sixth review
    // stalled the walk of the round before with (a quarter of the members three seconds ahead), by minutes, and
    // by a day, the run is the run with equal clocks.
    const auto equal{run(20000, 600, {}, 0, 0)};
    // Eight transactions at a time, each for a second and a half
    BOOST_CHECK(equal.first > 0 && equal.first < 20000 * 2 / 8);
    BOOST_CHECK(run(20000, 600, std::vector<int64_t>(16, 3), 0, 0) == equal);
    const auto fewer{run(6000, 600, {}, 0, 0)};
    std::vector<int64_t> half(30, 120);
    half.resize(45, 86400);
    BOOST_CHECK(run(6000, 600, half, 0, 0) == fewer);

    // Members that have every block late, with a block every 150 seconds. The seventh review stalled the walk
    // of the round before with 16 of the 60 two minutes behind at every block, when the order was that of each
    // member's tip (11 of 20,000 locked in an hour). The order is that of a block that the late members have as
    // well, and no block moves a member on: the members that have the block that changes the basis first keep
    // what they sign for until the others come, two minutes later, once in BASIS_BLOCKS blocks. 8,000
    // transactions take the members past one such block.
    const auto on_time{run(8000, 150, {}, 0, 0)};
    BOOST_CHECK(on_time.first > 1200 + 150 && on_time.first < 8000 * 2 / 8);
    for (const size_t late_members : {size_t{16}, size_t{20}}) {
        const auto late{run(8000, 150, {}, late_members, 120)};
        BOOST_CHECK_MESSAGE(late.first > 0 && late.first * 100 <= on_time.first * 138,
                            late_members << " members late: " << late.first << " s against " << on_time.first);
    }
}

BOOST_AUTO_TEST_CASE(locking_again_while_a_payer_makes_transactions_for_the_first_places)
{
    // 45 of 60 and 2,000 transactions with no lock. A payer knows the block that gives the order as soon as it
    // is mined and makes pairs of transactions that spend the same input, one for each half of the members, so
    // that neither is ever locked, whose places under that block begin with a zero byte: 200 pairs at every
    // block. On the head that the seventh review read, where the order was that of the hashes under the tip, 60
    // such pairs a block left 293 of the 2,000 waiting after four hours. The order is that of the coin age a
    // transaction spends, which a payer cannot try until it is large, and of the hashes only where that is
    // equal. No member is told anything of a pair, so there is nothing that one member knows of it and another
    // does not.
    struct Result {
        int64_t all_after;
        size_t locked;
        size_t heavy_locked;
    };
    //! `heavy` of the 2,000 spend ten times what the others do. A pair is in the members' lists until the
    //! second block after it was made has one of the two, or for ever.
    const auto run = [](int ground, uint64_t pair_weight, size_t heavy = 0,
                        int64_t ground_until_seconds = std::numeric_limits<int64_t>::max(), int pair_life_blocks = 2) {
        FastRandomContext rng{uint256{43}};
        SeedInsecureRand(SeedRand::ZEROS);
        RelockModel model{60, 45, 3, 1.0, 0.5};
        for (int i{0}; i < 2000; i++)
            model.unlocked.push_back(rng.rand256());
        for (size_t i{0}; i < heavy; i++)
            model.weights.emplace(model.unlocked[i], 10 * RelockModel::WEIGHT);
        model.pair_weight = pair_weight;
        model.pair_life_blocks = pair_life_blocks;
        const int64_t after{model.Run(/*limit_seconds=*/4 * 3600, /*block_seconds=*/150, 0, 0, ground, ground_until_seconds)};
        BOOST_CHECK(model.most_open <= instantsend::RelockWalk::MAX_OPEN);
        size_t heavy_locked{0};
        for (size_t i{0}; i < heavy; i++)
            heavy_locked += model.known.count(model.unlocked[i]);
        return Result{after, model.known.size(), heavy_locked};
    };
    const int64_t alone{run(0, 0).all_after};
    BOOST_CHECK(alone > 0 && alone < 2000 * 2 / 8);
    // Pairs that spend coins younger than the basis, or less coin age than the transactions that wait, and
    // that no block ever takes: as alone
    for (const uint64_t pair_weight : {uint64_t{0}, RelockModel::WEIGHT - 1}) {
        const int64_t beside_pairs{run(200, pair_weight, 0, std::numeric_limits<int64_t>::max(), /*pair_life_blocks=*/0).all_after};
        BOOST_CHECK_MESSAGE(beside_pairs > 0 && beside_pairs <= alone + 2, beside_pairs << " s against " << alone);
    }
    // What is still the payer's: pairs that spend more coin age than a waiting transaction stand before it, for
    // as long as the payer makes them, 24 at every block here. The transactions that spend more than the pairs
    // are locked as if there were no payer, and the others when the payer has stopped.
    const Result outspent{run(24, 2 * RelockModel::WEIGHT, /*heavy=*/500)};
    BOOST_CHECK_EQUAL(outspent.all_after, -1);
    BOOST_CHECK_EQUAL(outspent.heavy_locked, 500U);
    BOOST_CHECK_MESSAGE(outspent.locked < 1000, outspent.locked);
    const Result stopped{run(24, 2 * RelockModel::WEIGHT, /*heavy=*/500, /*ground_until_seconds=*/3600)};
    BOOST_CHECK_MESSAGE(stopped.all_after > 3600 && stopped.all_after <= 3600 + 2 * alone, stopped.all_after << " s");
    // Fewer pairs than fill a member's sessions do not hold the others back for good: the members pass them over
    // when three locks have come behind them, or when their sessions have run out and the next are signed for
    // (in this model every member is at the same step, and it is the second; 635 s)
    const int64_t few{run(8, 2 * RelockModel::WEIGHT).all_after};
    BOOST_CHECK_MESSAGE(few > 0 && few <= 2 * alone, few << " s against " << alone);
}

BOOST_AUTO_TEST_CASE(ehf_signal_version_2)
{
    MNHFTxPayload payload;
    payload.signal.versionBit = 9;
    payload.signal.quorumHash = InsecureRand256();
    const uint256 request_id{payload.GetRequestId()};
    payload.signal.sig = NewKey(BLSCurve::Bls12_381).Sign(request_id);
    const auto v1_bytes{RoundTrip(payload, 1 + 1 + 32 + SIG_381)};

    payload.nVersion = MNHFTxPayload::BLS24_VERSION;
    payload.signal.sig = NewKey().Sign(request_id);
    const auto v2_bytes{RoundTrip(payload, 1 + 1 + 32 + SIG)};
    BOOST_CHECK(payload.GetRequestId() == request_id);
    TxValidationState state;
    BOOST_CHECK(payload.IsTriviallyValid(state));
    BOOST_CHECK(payload.GetBLSScheme() == BLSScheme::Bls24);

    // What is signed has the place of the signature, of the size of its version, as zeros
    MNHFTxPayload unsigned_payload{payload};
    unsigned_payload.signal.sig = CBLSSignature();
    const auto unsigned_bytes{Bytes(unsigned_payload)};
    BOOST_CHECK_EQUAL(unsigned_bytes.size(), v2_bytes.size());
    BOOST_CHECK(std::all_of(unsigned_bytes.end() - SIG, unsigned_bytes.end(), [](uint8_t b) { return b == 0; }));

    std::vector<uint8_t> bad{v2_bytes};
    bad[0] = 1;
    BOOST_CHECK(!Reads<MNHFTxPayload>(bad));
    bad = v1_bytes;
    bad[0] = 2;
    BOOST_CHECK(!Reads<MNHFTxPayload>(bad));
    payload.nVersion = 3;
    BOOST_CHECK(!payload.IsTriviallyValid(state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-mnhf-version");
}

BOOST_AUTO_TEST_CASE(asset_unlock_version_3)
{
    const uint256 quorum_hash{InsecureRand256()};
    const CBLSSecretKey key{NewKey()};
    const CBLSSignature sig{key.Sign(InsecureRand256())};

    const CAssetUnlockPayload v2{2, 77, 3000, 1500, quorum_hash, NewKey(BLSCurve::Bls12_381).Sign(quorum_hash)};
    const auto v2_bytes{RoundTrip(v2, ASSET_UNLOCK_PAYLOAD_SIZE)};

    const CAssetUnlockPayload v3{3, 77, 3000, 1500, quorum_hash, sig};
    const auto v3_bytes{RoundTrip(v3, 1 + 8 + 4 + 4 + 32 + 1 + 1 + SIG)};
    BOOST_CHECK(v3.IsBls24());
    BOOST_CHECK(!v2.IsBls24());
    BOOST_CHECK(std::equal(v2_bytes.begin() + 1, v2_bytes.begin() + 49, v3_bytes.begin() + 1));
    BOOST_CHECK_EQUAL(v3_bytes[49], CAssetUnlockPayload::SCHEME_BLS24_509);
    BOOST_CHECK_EQUAL(v3_bytes[50], SIG);
    BOOST_CHECK(Read<CAssetUnlockPayload>(v3_bytes).getQuorumSig() == sig);

    // What a quorum signs: the payload with its scheme and an empty proof
    const CAssetUnlockPayload unsigned_v3{3, 77, 3000, 1500, quorum_hash, CBLSSignature{}};
    const auto unsigned_bytes{RoundTrip(unsigned_v3, 1 + 8 + 4 + 4 + 32 + 1 + 1)};
    BOOST_CHECK(std::equal(unsigned_bytes.begin(), unsigned_bytes.begin() + 50, v3_bytes.begin()));
    BOOST_CHECK_EQUAL(unsigned_bytes[50], 0);

    std::vector<uint8_t> bad{v3_bytes};
    bad[49] = 0; // no scheme
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad[49] = 2; // a scheme that is not known
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad = v3_bytes;
    bad[50] = SIG - 1;
    bad.pop_back();
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad = v3_bytes;
    bad.back() ^= 1; // not a point of the group
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad = v3_bytes;
    bad.push_back(0);
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad.assign(v3_bytes.begin(), v3_bytes.begin() + 50);
    bad.push_back(SIG_381); // a signature of BLS12-381 as the proof
    bad.resize(bad.size() + SIG_381, 1);
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));
    bad = v2_bytes;
    bad[0] = 3; // version 2 renamed
    BOOST_CHECK(!Reads<CAssetUnlockPayload>(bad));

    // The transaction hash of version 3 leaves the signing info out, as that of version 2 zeroes it:
    // one withdrawal has one txid whoever signed it and for whichever height
    const auto unlock_tx = [](const CAssetUnlockPayload& payload) {
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = TRANSACTION_ASSET_UNLOCK;
        tx.vout.emplace_back(1000, CScript() << OP_TRUE);
        SetTxPayload(tx, payload);
        return tx;
    };
    const CMutableTransaction tx_a{unlock_tx(v3)};
    const CMutableTransaction tx_b{unlock_tx(CAssetUnlockPayload{3, 77, 3000, 1600, InsecureRand256(), NewKey().Sign(quorum_hash)})};
    const CMutableTransaction tx_unsigned{unlock_tx(unsigned_v3)};
    const CMutableTransaction tx_other_index{unlock_tx(CAssetUnlockPayload{3, 78, 3000, 1500, quorum_hash, sig})};
    const CMutableTransaction tx_other_fee{unlock_tx(CAssetUnlockPayload{3, 77, 3001, 1500, quorum_hash, sig})};
    BOOST_CHECK(IsAssetUnlockPayload(tx_a) && IsAssetUnlockWithStableTxid(tx_a));
    BOOST_CHECK(IsAssetUnlockPayload(tx_unsigned) && IsAssetUnlockWithStableTxid(tx_unsigned));
    BOOST_CHECK(tx_a.GetHash() == tx_b.GetHash());
    BOOST_CHECK(tx_a.GetHash() == tx_unsigned.GetHash());
    BOOST_CHECK(tx_a.GetHash() != tx_other_index.GetHash());
    BOOST_CHECK(tx_a.GetHash() != tx_other_fee.GetHash());
    BOOST_CHECK(CTransaction{tx_a}.GetHash() == tx_a.GetHash());
    // Each instance still has its own hash for the commitment of the coinbase
    BOOST_CHECK(CTransaction{tx_a}.GetInstanceHash() != CTransaction{tx_b}.GetInstanceHash());
    // The outputs are part of the txid as before
    CMutableTransaction tx_other_output{tx_a};
    tx_other_output.vout[0].nValue++;
    BOOST_CHECK(tx_a.GetHash() != tx_other_output.GetHash());
    // And it is not the txid of the same withdrawal as version 2
    const CMutableTransaction tx_v2{unlock_tx(v2)};
    BOOST_CHECK(IsAssetUnlockWithStableTxid(tx_v2));
    BOOST_CHECK(tx_v2.GetHash() != tx_a.GetHash());
    BOOST_CHECK_EQUAL(GetAssetUnlockIndex(tx_a), 77U);
    // Payloads of other sizes are no asset unlock payloads, whatever their version byte
    CMutableTransaction tx_short{tx_a};
    tx_short.vExtraPayload.resize(ASSET_UNLOCK_SCHEME_PAYLOAD_MIN_SIZE - 1);
    BOOST_CHECK(!IsAssetUnlockPayload(tx_short));
    CMutableTransaction tx_long{tx_a};
    tx_long.vExtraPayload.resize(ASSET_UNLOCK_SCHEME_PAYLOAD_MAX_SIZE + 1);
    BOOST_CHECK(!IsAssetUnlockPayload(tx_long));
}

BOOST_AUTO_TEST_CASE(reference_vectors_of_messages)
{
    // What a quorum on BLS24-509 signs and how the signed objects are written, as contrib/bls24/reference.py builds
    // them byte by byte (src/test/data/bls24_vectors.json, "messages"): this code's own objects serialise to those
    // bytes, hash to those hashes and verify those signatures.
    const UniValue all{read_json(json_tests::bls24_vectors)};
    const UniValue& vectors{all[0]["messages"]};
    const auto hash_of = [](const UniValue& hex) { return uint256{ParseHex(hex.get_str())}; };
    const auto key_of = [](const UniValue& hex) {
        CBLSPublicKey key;
        key.SetBytes(ParseHex(hex.get_str()), BLSScheme::Bls24);
        BOOST_REQUIRE(key.IsValid());
        return key;
    };
    const auto signature_of = [](const UniValue& hex) {
        CBLSSignature signature;
        signature.SetBytes(ParseHex(hex.get_str()), BLSScheme::Bls24);
        BOOST_REQUIRE(signature.IsValid());
        return signature;
    };
    const auto type_of = [](const UniValue& vector) {
        return static_cast<Consensus::LLMQType>(vector["llmq_type"].getInt<int>());
    };
    const auto transaction_of = [](const UniValue& hex) {
        CMutableTransaction tx;
        DataStream ss{ParseHex(hex.get_str())};
        ss >> TX_NO_WITNESS(tx);
        BOOST_CHECK(ss.empty());
        return tx;
    };
    const CBLSPublicKey quorum_key{key_of(vectors["quorum_public_key"])};
    const uint256 quorum_hash{hash_of(vectors["quorum_hash"])};

    {
        const UniValue& vector{vectors["chainlock"]};
        const CBLSSignature signature{signature_of(vector["signature"])};
        const chainlock::ChainLockSig clsig{vector["height"].getInt<int32_t>(), hash_of(vector["block_hash"]), signature};
        BOOST_CHECK_EQUAL(HexStr(Bytes(clsig)), vector["clsigbls24"].get_str());
        BOOST_CHECK(::SerializeHash(clsig) == hash_of(vector["inventory_hash"]));
        const uint256 request_id{chainlock::GenSigRequestId(clsig.getHeight())};
        BOOST_CHECK(request_id == hash_of(vector["request_id"]));
        const llmq::SignHash sign_hash{type_of(vector), quorum_hash, request_id, clsig.getBlockHash()};
        BOOST_CHECK(sign_hash.Get() == hash_of(vector["sign_hash"]));
        BOOST_CHECK(signature.VerifyInsecure(quorum_key, sign_hash.Get()));
    }
    {
        const UniValue& vector{vectors["instantsend_lock"]};
        instantsend::InstantSendLock lock;
        lock.nVersion = instantsend::InstantSendLock::BLS24_VERSION;
        for (const UniValue& input : vector["inputs"].getValues()) {
            lock.inputs.emplace_back(Txid::FromUint256(hash_of(input["txid"])), input["index"].getInt<uint32_t>());
        }
        lock.txid = hash_of(vector["txid"]);
        lock.cycleHash = hash_of(vector["cycle_hash"]);
        const CBLSSignature signature{signature_of(vector["signature"])};
        lock.sig.Set(signature);
        BOOST_CHECK_EQUAL(HexStr(Bytes(lock)), vector["isdlock"].get_str());
        BOOST_CHECK(::SerializeHash(lock) == hash_of(vector["inventory_hash"]));
        BOOST_CHECK(lock.GetRequestId() == hash_of(vector["request_id"]));
        for (size_t i{0}; i < lock.inputs.size(); i++) {
            BOOST_CHECK(instantsend::GenInputLockRequestId(lock.inputs[i]) == hash_of(vector["input_request_ids"][i]));
        }
        const llmq::SignHash sign_hash{type_of(vector), quorum_hash, lock.GetRequestId(), lock.txid};
        BOOST_CHECK(sign_hash.Get() == hash_of(vector["sign_hash"]));
        BOOST_CHECK(signature.VerifyInsecure(quorum_key, sign_hash.Get()));
    }
    BOOST_REQUIRE_EQUAL(vectors["commitments"].size(), 2U);
    for (const UniValue& vector : vectors["commitments"].getValues()) {
        llmq::CFinalCommitment qc;
        qc.nVersion = vector["version"].getInt<uint16_t>();
        qc.llmqType = type_of(vector);
        qc.quorumHash = quorum_hash;
        qc.quorumIndex = vector["quorum_index"].isNull() ? 0 : vector["quorum_index"].getInt<int16_t>();
        std::vector<CBLSPublicKey> signers;
        for (size_t i{0}; i < vector["signers"].size(); i++) {
            qc.signers.push_back(vector["signers"][i].get_bool());
            qc.validMembers.push_back(vector["valid_members"][i].get_bool());
            if (qc.signers.back()) signers.push_back(key_of(vector["operator_public_keys"][i]));
        }
        qc.quorumPublicKey = quorum_key;
        qc.quorumVvecHash = hash_of(vector["verification_vector_hash"]);
        qc.quorumSig = signature_of(vector["quorum_signature"]);
        qc.membersSig = signature_of(vector["members_signature"]);
        BOOST_CHECK(qc.GetBLSScheme() == BLSScheme::Bls24);
        BOOST_CHECK_EQUAL(qc.IsIndexed(), !vector["quorum_index"].isNull());
        BOOST_CHECK_EQUAL(HexStr(Bytes(qc)), vector["serialised"].get_str());
        const uint256 commitment_hash{llmq::BuildCommitmentHash(qc.llmqType, qc.quorumHash, qc.validMembers,
                                                                qc.quorumPublicKey, qc.quorumVvecHash, BLSScheme::Bls24)};
        BOOST_CHECK(commitment_hash == hash_of(vector["commitment_hash"]));
        BOOST_CHECK(qc.quorumSig.VerifyInsecure(quorum_key, commitment_hash));
        BOOST_CHECK(llmq::utils::VerifyMembersSig(qc.membersSig, signers, commitment_hash, BLSScheme::Bls24));
        BOOST_CHECK_EQUAL(CBLSPublicKey::AggregateInsecure(signers).ToString(), vector["sum_of_signers_keys"].get_str());
        // Not under the keys of all the members where one of them did not sign
        std::vector<CBLSPublicKey> everyone;
        for (const UniValue& key : vector["operator_public_keys"].getValues()) {
            everyone.push_back(key_of(key));
        }
        BOOST_CHECK(!llmq::utils::VerifyMembersSig(qc.membersSig, everyone, commitment_hash, BLSScheme::Bls24));
    }
    BOOST_REQUIRE_EQUAL(vectors["coinbase_payloads"].size(), 2U);
    for (const UniValue& vector : vectors["coinbase_payloads"].getValues()) {
        CCbTx cbtx;
        cbtx.nVersion = CCbTx::Version::CLSIG_SCHEME;
        cbtx.nHeight = vector["height"].getInt<int32_t>();
        cbtx.merkleRootMNList = hash_of(vector["merkle_root_mn_list"]);
        cbtx.merkleRootQuorums = hash_of(vector["merkle_root_quorums"]);
        cbtx.bestCLHeightDiff = vector["best_cl_height_diff"].getInt<uint32_t>();
        cbtx.creditPoolBalance = vector["credit_pool_balance"].getInt<int64_t>();
        cbtx.merkleRootAssetUnlocks = hash_of(vector["merkle_root_asset_unlocks"]);
        cbtx.bls24SwitchHeight = vector["bls24_switch_height"].getInt<uint32_t>();
        const bool with_chainlock{vector["best_cl_scheme"].getInt<int>() == CCbTx::CL_SCHEME_BLS24_509};
        if (with_chainlock) cbtx.bestCLSignature.Set(signature_of(vector["best_cl_proof"]));
        BOOST_CHECK_EQUAL(HexStr(Bytes(cbtx)), vector["serialised"].get_str());
        const CCbTx read{Read<CCbTx>(ParseHex(vector["serialised"].get_str()))};
        BOOST_CHECK_EQUAL(read.bestCLSignature.Get().IsValid(), with_chainlock);
        BOOST_CHECK_EQUAL(read.bls24SwitchHeight, cbtx.bls24SwitchHeight);
        BOOST_CHECK_EQUAL(read.creditPoolBalance, cbtx.creditPoolBalance);
    }
    {
        const UniValue& vector{vectors["asset_unlock"]};
        const CBLSSignature signature{signature_of(vector["signature"])};
        const uint64_t index{vector["index"].getInt<uint64_t>()};
        const CAssetUnlockPayload payload{
            3,           index,    vector["fee"].getInt<uint32_t>(), vector["requested_height"].getInt<uint32_t>(),
            quorum_hash, signature};
        BOOST_CHECK_EQUAL(HexStr(Bytes(payload)), vector["payload"].get_str());
        const CAssetUnlockPayload without_proof{
            3, index, payload.getFee(), payload.getRequestedHeight(), quorum_hash, CBLSSignature{}};
        BOOST_CHECK_EQUAL(HexStr(Bytes(without_proof)), vector["payload_without_proof"].get_str());
        CMutableTransaction tx{transaction_of(vector["transaction"])};
        BOOST_CHECK_EQUAL(tx.nType, TRANSACTION_ASSET_UNLOCK);
        BOOST_CHECK_EQUAL(HexStr(tx.vExtraPayload), vector["payload"].get_str());
        // The id of the transaction is that of its first 13 bytes of payload: whichever quorum signs it, and when
        BOOST_CHECK(tx.GetHash().ToUint256() == hash_of(vector["txid"]));
        BOOST_CHECK(CTransaction{tx}.GetHash().ToUint256() == hash_of(vector["txid"]));
        // What the quorum signs is the transaction with the proof left out (CheckAssetUnlockTx)
        CMutableTransaction unsigned_tx{tx};
        SetTxPayload(unsigned_tx, without_proof);
        const uint256 message_hash{::SerializeHash(unsigned_tx)};
        BOOST_CHECK(message_hash == hash_of(vector["message_hash"]));
        const uint256 request_id{::SerializeHash(std::make_pair(std::string{"plwdtx"}, index))};
        BOOST_CHECK(request_id == hash_of(vector["request_id"]));
        const llmq::SignHash sign_hash{type_of(vector), quorum_hash, request_id, message_hash};
        BOOST_CHECK(sign_hash.Get() == hash_of(vector["sign_hash"]));
        BOOST_CHECK(signature.VerifyInsecure(quorum_key, sign_hash.Get()));
    }
    {
        const UniValue& vector{vectors["ehf_signal"]};
        const CBLSSignature signature{signature_of(vector["signature"])};
        MNHFTxPayload payload;
        payload.nVersion = MNHFTxPayload::BLS24_VERSION;
        payload.signal.versionBit = vector["version_bit"].getInt<uint8_t>();
        payload.signal.quorumHash = quorum_hash;
        payload.signal.sig = signature;
        BOOST_CHECK_EQUAL(HexStr(Bytes(payload)), vector["payload"].get_str());
        BOOST_CHECK(payload.GetRequestId() == hash_of(vector["request_id"]));
        CMutableTransaction tx{transaction_of(vector["transaction"])};
        BOOST_CHECK_EQUAL(tx.nType, TRANSACTION_MNHF_SIGNAL);
        MNHFTxPayload unsigned_payload{payload};
        unsigned_payload.signal.sig = CBLSSignature();
        BOOST_CHECK_EQUAL(HexStr(Bytes(unsigned_payload)), vector["payload_without_signature"].get_str());
        SetTxPayload(tx, unsigned_payload);
        const uint256 message_hash{tx.GetHash().ToUint256()};
        BOOST_CHECK(message_hash == hash_of(vector["message_hash"]));
        const llmq::SignHash sign_hash{type_of(vector), quorum_hash, payload.GetRequestId(), message_hash};
        BOOST_CHECK(sign_hash.Get() == hash_of(vector["sign_hash"]));
        BOOST_CHECK(signature.VerifyInsecure(quorum_key, sign_hash.Get()));
    }
    {
        const UniValue& vector{vectors["recovered_signature"]};
        CBLSLazySignature lazy;
        lazy.Set(signature_of(vector["signature"]));
        const llmq::CRecoveredSig recovered{type_of(vector), quorum_hash, hash_of(vector["request_id"]),
                                            hash_of(vector["message_hash"]), lazy};
        BOOST_CHECK_EQUAL(HexStr(Bytes(recovered)), vector["qsigrec"].get_str());
        BOOST_CHECK(recovered.GetHash() == hash_of(vector["inventory_hash"]));
        BOOST_CHECK(recovered.buildSignHash().Get() == hash_of(vectors["chainlock"]["sign_hash"]));
    }
}

BOOST_AUTO_TEST_CASE(masternode_list_diff_version_2)
{
    const auto params{ProtocolSerParams::Network(PROTOCOL_VERSION)};
    const auto bytes_of = [&](const CSimplifiedMNListDiff& diff) {
        DataStream ss{};
        ss << params(diff);
        return std::vector<uint8_t>{UCharCast(ss.data()), UCharCast(ss.data() + ss.size())};
    };
    const auto read = [&](const std::vector<uint8_t>& bytes, CSimplifiedMNListDiff& diff) {
        try {
            DataStream ss{bytes};
            ss >> params(diff);
            return ss.empty();
        } catch (const std::ios_base::failure&) {
            return false;
        }
    };
    const uint256 hash{InsecureRand256()};
    const CBLSSignature sig_381{NewKey(BLSCurve::Bls12_381).Sign(hash)};
    const CBLSSignature sig_bls24{NewKey().Sign(hash)};

    // Only ChainLock signatures of BLS12-381 and the place of one that is missing: version 1 as it was
    CSimplifiedMNListDiff v1;
    v1.quorumsCLSigs[sig_381] = {0, 2};
    v1.quorumsCLSigs[CBLSSignature()] = {1};
    BOOST_CHECK_EQUAL(v1.nVersion, CSimplifiedMNListDiff::CURRENT_VERSION);
    const auto v1_bytes{bytes_of(v1)};
    CSimplifiedMNListDiff v1_read;
    BOOST_REQUIRE(read(v1_bytes, v1_read));
    BOOST_CHECK(v1_read.quorumsCLSigs == v1.quorumsCLSigs);
    const size_t before_sigs{v1_bytes.size() - (1 + (SIG_381 + 1 + 2 * 2) + (SIG_381 + 1 + 2))};

    // With one of BLS24-509 among them every entry names its scheme
    CSimplifiedMNListDiff v2{v1};
    v2.quorumsCLSigs[sig_bls24] = {3, 4};
    v2.nVersion = CSimplifiedMNListDiff::CLSIG_SCHEME_VERSION;
    const auto v2_bytes{bytes_of(v2)};
    BOOST_CHECK_EQUAL(v2_bytes.size(), before_sigs + 1 + (1 + 1 + SIG_381 + 1 + 2 * 2) + (1 + 1 + SIG_381 + 1 + 2) +
                                           (1 + 1 + SIG + 1 + 2 * 2));
    // Nothing ahead of the signatures differs but the version, which is first
    BOOST_CHECK(std::equal(v1_bytes.begin() + 2, v1_bytes.begin() + before_sigs, v2_bytes.begin() + 2));
    CSimplifiedMNListDiff v2_read;
    BOOST_REQUIRE(read(v2_bytes, v2_read));
    BOOST_CHECK_EQUAL(v2_read.nVersion, 2);
    BOOST_CHECK(v2_read.quorumsCLSigs == v2.quorumsCLSigs);
    BOOST_CHECK(v2_read.quorumsCLSigs.at(sig_bls24) == (std::set<uint16_t>{3, 4}));
    BOOST_CHECK(v2_read.quorumsCLSigs.at(CBLSSignature()) == (std::set<uint16_t>{1}));
    BOOST_CHECK(bytes_of(v2_read) == v2_bytes);

    // What version 2 does not read: a scheme that is not known and a signature of the size of
    // the other scheme. The entries are in the order of the map, so the first is looked up.
    const auto entries{v2.GetCLSigEntries()};
    BOOST_REQUIRE_EQUAL(entries.size(), 3U);
    for (size_t i{0}; i < entries.size(); i++) {
        auto bad{entries};
        bad[i].first = 2;
        CSimplifiedMNListDiff rejected;
        BOOST_CHECK_THROW(rejected.SetCLSigEntries(bad), std::ios_base::failure);
        bad = entries;
        bad[i].first ^= 1;
        BOOST_CHECK_THROW(rejected.SetCLSigEntries(bad), std::ios_base::failure);
        bad = entries;
        bad[i].second.first.pop_back();
        BOOST_CHECK_THROW(rejected.SetCLSigEntries(bad), std::ios_base::failure);
    }
    std::vector<uint8_t> wrong_version{v2_bytes};
    wrong_version[0] = 1;
    CSimplifiedMNListDiff rejected;
    BOOST_CHECK(!read(wrong_version, rejected));
    wrong_version = v1_bytes;
    wrong_version[0] = 2;
    BOOST_CHECK(!read(wrong_version, rejected));
}

BOOST_AUTO_TEST_CASE(operator_key_transaction)
{
    const CBLSSecretKey key{NewKey()};
    CProUpBls24Tx ptx;
    ptx.proTxHash = InsecureRand256();
    ptx.pubKeyOperatorBls24 = key.GetPublicKey();
    ptx.possession = key.ProvePossession(CProUpBls24Tx::PossessionContext(ptx.proTxHash));
    ptx.inputsHash = InsecureRand256();
    const size_t without_sig{2 + 32 + 1 + PK + SIG + 32};

    const std::pair<CProUpBls24Tx::Auth, size_t> auths[]{
        {CProUpBls24Tx::Auth::OPERATOR_BLS12_381, SIG_381},
        {CProUpBls24Tx::Auth::OPERATOR_BLS24, SIG},
        {CProUpBls24Tx::Auth::OWNER, 65},
    };
    for (const auto& [auth, sig_size] : auths) {
        ptx.auth = auth;
        ptx.vchSig.assign(sig_size, 1);
        const auto bytes{RoundTrip(ptx, without_sig + 1 + sig_size)};
        TxValidationState state;
        BOOST_CHECK(ptx.IsTriviallyValid(state, /*check_sigs=*/true));
        // The signature is not part of what is signed
        CProUpBls24Tx other{ptx};
        other.vchSig.assign(sig_size, 2);
        BOOST_CHECK(::SerializeSigHash(other) == ::SerializeSigHash(ptx));
        other.inputsHash = InsecureRand256();
        BOOST_CHECK(::SerializeSigHash(other) != ::SerializeSigHash(ptx));
        // A signature of the size of another way to authorise
        for (const auto& [other_auth, other_size] : auths) {
            if (other_size == sig_size) continue;
            CProUpBls24Tx wrong{ptx};
            wrong.vchSig.assign(other_size, 1);
            TxValidationState wrong_state;
            BOOST_CHECK(!wrong.IsTriviallyValid(wrong_state, /*check_sigs=*/true));
            BOOST_CHECK_EQUAL(wrong_state.GetRejectReason(), "bad-protx-bls24-auth");
        }
        // A way to authorise that is not known is read and then refused
        std::vector<uint8_t> unknown_auth{bytes};
        unknown_auth[34] = 3;
        BOOST_REQUIRE(Reads<CProUpBls24Tx>(unknown_auth));
        TxValidationState unknown_state;
        BOOST_CHECK(!Read<CProUpBls24Tx>(unknown_auth).IsTriviallyValid(unknown_state, /*check_sigs=*/true));
        BOOST_CHECK_EQUAL(unknown_state.GetRejectReason(), "bad-protx-bls24-auth");
    }

    TxValidationState state;
    CProUpBls24Tx bad{ptx};
    bad.nVersion = 2;
    BOOST_CHECK(!bad.IsTriviallyValid(state, true));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-protx-version");

    // The proof of possession of another key, and a signature that is none
    bad = ptx;
    bad.possession = NewKey().ProvePossession(CProUpBls24Tx::PossessionContext(ptx.proTxHash));
    state = TxValidationState{};
    BOOST_CHECK(!bad.IsTriviallyValid(state, true));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-protx-bls24-possession");
    // A key that is chosen to cancel another masternode's in a sum of keys: a key of one's own less that key.
    // Nobody has its secret, and the proof that the secret of one's own key makes is none for it. Were such a
    // key registered, the signature of its holder alone would be "the signature of both" under the sum of the
    // two keys, which is what the members' signature of a commitment is verified against.
    {
        const CBLSSecretKey own{NewKey()}, other{NewKey()};
        bls24::G2 rogue_point, own_point;
        BOOST_REQUIRE(rogue_point.Decode(other.GetPublicKey().ToByteVector(BLSScheme::Bls24)));
        BOOST_REQUIRE(own_point.Decode(own.GetPublicKey().ToByteVector(BLSScheme::Bls24)));
        bls24::Scalar minus_one{bls24::GroupOrder()};
        --minus_one.back();
        rogue_point.Mul(minus_one.data());
        rogue_point.Add(own_point);
        std::vector<uint8_t> rogue_bytes(bls24::G2_SIZE);
        rogue_point.Encode(rogue_bytes.data());
        CBLSPublicKey rogue;
        rogue.SetBytes(rogue_bytes, BLSScheme::Bls24);
        BOOST_REQUIRE(rogue.IsValid());
        const uint256 hash{InsecureRand256()};
        std::vector<CBLSPublicKey> both{other.GetPublicKey(), rogue};
        BOOST_CHECK(own.Sign(hash).VerifyAggregatedOfPossessedKeys(both, hash));
        bad = ptx;
        bad.pubKeyOperatorBls24 = rogue;
        for (const CBLSSecretKey& prover : {own, other, key}) {
            bad.possession = prover.ProvePossession(CProUpBls24Tx::PossessionContext(ptx.proTxHash));
            state = TxValidationState{};
            BOOST_CHECK(!bad.IsTriviallyValid(state, true));
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-protx-bls24-possession");
        }
        bad = ptx;
    }
    // The proof this key made for another masternode, for another chain, and for nothing in particular
    for (const auto& context : {CProUpBls24Tx::PossessionContext(InsecureRand256()),
                                [&] {
                                    auto other_chain{CProUpBls24Tx::PossessionContext(ptx.proTxHash)};
                                    other_chain.back() ^= 1;
                                    return other_chain;
                                }(),
                                std::vector<uint8_t>{}}) {
        bad.possession = key.ProvePossession(context);
        state = TxValidationState{};
        BOOST_CHECK(!bad.IsTriviallyValid(state, true));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-protx-bls24-possession");
    }
    // It is the hash of the masternode and then the genesis block of the chain
    const auto context{CProUpBls24Tx::PossessionContext(ptx.proTxHash)};
    BOOST_REQUIRE_EQUAL(context.size(), 64U);
    BOOST_CHECK(std::equal(ptx.proTxHash.begin(), ptx.proTxHash.end(), context.begin()));
    const uint256 genesis{Params().GenesisBlock().GetHash()};
    BOOST_CHECK(std::equal(genesis.begin(), genesis.end(), context.begin() + 32));
    BOOST_CHECK(bad.IsTriviallyValid(state, /*check_sigs=*/false));
    // A signature of the key is no proof: of the hash of the key, or of the very bytes that the proof signs,
    // hashed as a message is. A proof is mapped to the curve under a tag of its own.
    for (const uint256& signed_hash : {::SerializeHash(key.GetPublicKey()), [&] {
                                           std::vector<uint8_t> message{key.GetPublicKey().ToByteVector(BLSScheme::Bls24)};
                                           message.insert(message.end(), context.begin(), context.end());
                                           return Hash(message);
                                       }()}) {
        bad.possession = key.Sign(signed_hash);
        state = TxValidationState{};
        BOOST_CHECK(!bad.IsTriviallyValid(state, true));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-protx-bls24-possession");
    }

    // No key, and a key of the other curve
    bad = ptx;
    bad.pubKeyOperatorBls24 = CBLSPublicKey();
    state = TxValidationState{};
    BOOST_CHECK(!bad.IsTriviallyValid(state, true));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-protx-bls24-key");
    bad.pubKeyOperatorBls24 = NewKey(BLSCurve::Bls12_381).GetPublicKey();
    state = TxValidationState{};
    BOOST_CHECK(!bad.IsTriviallyValid(state, true));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-protx-bls24-key");

    // A signature longer than any way to authorise has is not read
    ptx.auth = CProUpBls24Tx::Auth::OPERATOR_BLS12_381;
    ptx.vchSig.assign(CProUpBls24Tx::MAX_SIG_SIZE + 1, 1);
    BOOST_CHECK(!Reads<CProUpBls24Tx>(Bytes(ptx)));
}

BOOST_AUTO_TEST_CASE(switch_waits_for_every_condition)
{
    // Decision heights: every window of blocks, and not before the delay after activation
    Consensus::Params params;
    params.nBls24SwitchWindow = 24;
    params.nBls24SwitchDelay = 120;
    BOOST_CHECK(params.IsBls24DecisionHeight(480, /*active_since=*/360));
    BOOST_CHECK(params.IsBls24DecisionHeight(504, 360));
    BOOST_CHECK(!params.IsBls24DecisionHeight(456, 360));
    BOOST_CHECK(!params.IsBls24DecisionHeight(479, 360));
    BOOST_CHECK(!params.IsBls24DecisionHeight(481, 360));
    BOOST_CHECK(params.IsBls24DecisionHeight(480, 300));
    BOOST_CHECK(!params.IsBls24DecisionHeight(480, 361));

    // The share of the keys: four fifths, and a list without masternodes has none
    BOOST_CHECK(params.HasBls24KeyShare(/*registered=*/4, /*valid=*/5));
    BOOST_CHECK(!params.HasBls24KeyShare(3, 5));
    BOOST_CHECK(params.HasBls24KeyShare(80, 100));
    BOOST_CHECK(!params.HasBls24KeyShare(79, 100));
    BOOST_CHECK(params.HasBls24KeyShare(13, 16));
    BOOST_CHECK(!params.HasBls24KeyShare(12, 16));
    BOOST_CHECK(!params.HasBls24KeyShare(0, 0));
    params.nBls24MinKeyPercent = 100;
    BOOST_CHECK(!params.HasBls24KeyShare(4, 5));
    BOOST_CHECK(params.HasBls24KeyShare(5, 5));

    // What a block at a decision height asks of its parent, one condition missing at a time
    CSpecialTxProcessor::Bls24SwitchStatus ready;
    ready.valid = 10;
    ready.registered = ready.required = 8;
    ready.valid_evo = 5;
    ready.registered_evo = ready.required_evo = 4;
    ready.quorums = {{Consensus::LLMQType::LLMQ_TEST_BLS24, 2, 2}, {Consensus::LLMQType::LLMQ_TEST_PLATFORM_BLS24, 4, 4}};
    BOOST_CHECK(ready.Ready());
    auto status{ready};
    status.registered = 7;
    BOOST_CHECK(!status.Ready());
    status = ready;
    status.registered_evo = 3;
    BOOST_CHECK(!status.Ready());
    status = ready;
    status.quorums[1].mined = 3;
    BOOST_CHECK(!status.Ready());
    // A key counts for a masternode that takes part: of those with a key, as many as there are valid seats among
    // the seats of the quorums in use. Ten with a key of ten, eight asked for: with a fifth of the seats left out
    // that is eight, with one seat more it is seven.
    status = ready;
    status.registered = 10;
    status.seats = 20;
    status.valid_seats = 16;
    BOOST_CHECK(status.Ready());
    status.valid_seats = 15;
    BOOST_CHECK(!status.Ready());
    // With exactly the share of keys that is asked for, every seat has to be valid
    status.registered = 8;
    status.valid_seats = 19;
    BOOST_CHECK(!status.Ready());
    status.valid_seats = 20;
    BOOST_CHECK(status.Ready());
    // The evo masternodes by the seats of the quorums that Platform passes to
    status.seats_evo = 12;
    status.valid_seats_evo = 11;
    BOOST_CHECK(!status.Ready());
    status.registered_evo = 5;
    BOOST_CHECK(status.Ready());
    using Status = CSpecialTxProcessor::Bls24SwitchStatus;
    BOOST_CHECK_EQUAL(Status::TakingPart(2400, 3520, 3520), 2400U);
    BOOST_CHECK_EQUAL(Status::TakingPart(2400, 3520, 3168), 2160U);
    BOOST_CHECK_EQUAL(Status::TakingPart(2400, 0, 0), 2400U);
    BOOST_CHECK_EQUAL(Status::TakingPart(0, 20, 20), 0U);
    status = ready;
    // Platform is to pass to a quorum on BLS24-509 and v24, which its asset unlocks need, is not active
    status.withdrawals_ready = false;
    BOOST_CHECK(!status.Ready());
}

BOOST_AUTO_TEST_CASE(masternode_state_with_operator_key)
{
    CDeterministicMNState state;
    state.nVersion = ProTxVersion::BasicBLS;
    state.pubKeyOperator.Set(NewKey(BLSCurve::Bls12_381).GetPublicKey());
    state.netInfo = NetInfoInterface::MakeNetInfo(state.nVersion);
    state.keyIDOwner = CKeyID{uint160{std::vector<uint8_t>(20, 7)}};
    state.keyIDVoting = state.keyIDOwner;
    BOOST_CHECK(!state.HasBls24OperatorKey());
    // What signs for the operator: its key on BLS12-381 until the quorums on BLS24-509 sign, then nothing
    BOOST_CHECK(*Assert(state.OperatorSigningKey(/*bls24_signing=*/false)) == state.pubKeyOperator.Get());
    BOOST_CHECK(state.OperatorSigningKey(/*bls24_signing=*/true) == nullptr);
    const auto without_key{Bytes(state)};
    BOOST_CHECK(Bytes(Read<CDeterministicMNState>(without_key)) == without_key);

    const CBLSPublicKey key{NewKey().GetPublicKey()};
    state.pubKeyOperatorBls24.Set(key);
    BOOST_CHECK(state.HasBls24OperatorKey());
    // and with a key on BLS24-509 that key, before the switch and after it
    for (const bool bls24_signing : {false, true})
        BOOST_CHECK(*Assert(state.OperatorSigningKey(bls24_signing)) == key);
    const auto with_key{Bytes(state)};
    // The key is what is added, after everything a state without one has
    BOOST_CHECK_EQUAL(with_key.size(), without_key.size() + PK);
    BOOST_CHECK(std::equal(with_key.end() - PK, with_key.end(), key.ToByteVector(BLSScheme::Bls24).begin()));
    const auto read{Read<CDeterministicMNState>(with_key)};
    BOOST_CHECK(read.pubKeyOperatorBls24.Get() == key);
    BOOST_CHECK(read.pubKeyOperator == state.pubKeyOperator);
    BOOST_CHECK(read.QuorumOperatorKey(/*bls24=*/true) == key);
    BOOST_CHECK(read.QuorumOperatorKey(/*bls24=*/false) == state.pubKeyOperator.Get());

    // A change of the key is a field of the diff between two states, and only that
    CDeterministicMNState changed{state};
    changed.pubKeyOperatorBls24.Set(NewKey().GetPublicKey());
    const CDeterministicMNStateDiff diff{state, changed};
    BOOST_CHECK_EQUAL(diff.fields, static_cast<uint32_t>(CDeterministicMNStateDiff::Field_pubKeyOperatorBls24));
    const auto diff_bytes{Bytes(diff)};
    CDeterministicMNStateDiff read_diff{Read<CDeterministicMNStateDiff>(diff_bytes)};
    CDeterministicMNState applied{state};
    read_diff.ApplyToState(applied);
    BOOST_CHECK(applied.pubKeyOperatorBls24 == changed.pubKeyOperatorBls24);
    BOOST_CHECK(applied.pubKeyOperator == state.pubKeyOperator);
    BOOST_CHECK(CDeterministicMNStateDiff(state, state).fields == 0);

    // A new operator key on BLS12-381 is a new operator: the key on BLS24-509 goes with the old one
    changed.ResetOperatorFields();
    BOOST_CHECK(!changed.HasBls24OperatorKey());
}

//! A node with a chain on which the deployment is active
BOOST_FIXTURE_TEST_CASE(coin_age_of_a_waiting_transaction_is_the_same_at_every_tip, TestChain100Setup)
{
    // The order in which quorum members lock again what waits without a lock is that of the coin age a
    // transaction spends below the basis (instantsend::RelockWeight). A member reads it from its own unspent
    // outputs and its mempool, and members whose tips differ read the same number: a coin below the basis is at
    // the same height for all of them, and every other counts as one block old, in a block or not.
    using instantsend::RelockWalk;
    const auto weight = [&](const CMutableTransaction& tx, int basis_height) {
        LOCK(::cs_main);
        const CCoinsViewMemPool coins{&m_node.chainman->ActiveChainstate().CoinsTip(), *m_node.mempool};
        return instantsend::RelockWeight(CTransaction{tx}, coins, basis_height);
    };
    const auto spending = [](const std::vector<COutPoint>& outpoints) {
        CMutableTransaction tx;
        for (const COutPoint& outpoint : outpoints)
            tx.vin.emplace_back(outpoint);
        tx.vout.emplace_back(1, CScript{} << OP_TRUE);
        return tx;
    };
    const CScript script{CScript{} << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    //! The coinbases of blocks 5 and 20
    const COutPoint old_coin{m_coinbase_txns[4]->GetHash(), 0}, younger_coin{m_coinbase_txns[19]->GetHash(), 0};
    const uint64_t value{static_cast<uint64_t>(m_coinbase_txns[4]->vout[0].nValue)};
    BOOST_REQUIRE_EQUAL(m_coinbase_txns[19]->vout[0].nValue, m_coinbase_txns[4]->vout[0].nValue);

    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return m_node.chainman->ActiveHeight()), 100);
    const int basis{RelockWalk::BasisHeight(100)};
    BOOST_REQUIRE_EQUAL(basis, 88);
    const auto one{spending({old_coin})}, two{spending({old_coin, younger_coin})};
    BOOST_CHECK(weight(one, basis) == value * (88 - 5) / 2);
    BOOST_CHECK(weight(two, basis) == (value * (88 - 5) + value * (88 - 20)) / 3);

    // A transaction that waits in the mempool and one that spends its output: the output is in no block
    const CAmount paid{3 * COIN};
    const CMutableTransaction parent{CreateValidMempoolTransaction(m_coinbase_txns[0], 0, 1, coinbaseKey, script, paid)};
    const auto child{spending({COutPoint{parent.GetHash(), 0}})};
    const auto child_and_old{spending({COutPoint{parent.GetHash(), 0}, old_coin})};
    BOOST_CHECK(weight(child, basis) == static_cast<uint64_t>(paid) / 2);
    BOOST_CHECK(weight(child_and_old, basis) == (static_cast<uint64_t>(paid) + value * (88 - 5)) / 3);

    // A member that is three blocks ahead has the same basis, and reads the same. Its first block has the
    // parent: the output is in a block above the basis there, and counts as it did.
    std::vector<CBlock> blocks;
    blocks.push_back(CreateAndProcessBlock({parent}, script));
    for (int i{0}; i < 2; i++)
        blocks.push_back(CreateAndProcessBlock({}, script));
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return m_node.chainman->ActiveHeight()), 103);
    BOOST_REQUIRE(!m_node.mempool->exists(parent.GetHash()));
    BOOST_CHECK_EQUAL(RelockWalk::BasisHeight(103), basis);
    BOOST_CHECK(weight(one, basis) == value * (88 - 5) / 2);
    BOOST_CHECK(weight(two, basis) == (value * (88 - 5) + value * (88 - 20)) / 3);
    BOOST_CHECK(weight(child, basis) == static_cast<uint64_t>(paid) / 2);
    BOOST_CHECK(weight(child_and_old, basis) == (static_cast<uint64_t>(paid) + value * (88 - 5)) / 3);

    // A coin of the basis block itself is one block old, and so is one above it
    const COutPoint at_basis{m_coinbase_txns[87]->GetHash(), 0}, young{blocks[1].vtx[0]->GetHash(), 0};
    const uint64_t young_value{static_cast<uint64_t>(blocks[1].vtx[0]->vout[0].nValue)};
    BOOST_CHECK(weight(spending({at_basis}), basis) == value / 2);
    BOOST_CHECK(weight(spending({young}), basis) == young_value / 2);
    BOOST_CHECK(weight(spending({old_coin, young}), basis) == (value * (88 - 5) + young_value) / 3);

    // A transaction with an input that is neither unspent nor made by a waiting transaction does not wait:
    // it has no number, and is not listed
    BOOST_CHECK(!weight(spending({COutPoint{InsecureRand256(), 0}}), basis));
    BOOST_CHECK(!weight(spending({old_coin, COutPoint{InsecureRand256(), 0}}), basis));

    // The next basis is the same for the members above it, and everything below it is older by its eight blocks
    blocks.push_back(CreateAndProcessBlock({}, script));
    BOOST_CHECK_EQUAL(RelockWalk::BasisHeight(104), 96);
    BOOST_CHECK(weight(one, 96) == value * (96 - 5) / 2);
    BOOST_CHECK(weight(spending({at_basis}), 96) == value * (96 - 88) / 2);
    // A member that is still below it has the basis before, and the number of that
    BOOST_CHECK(weight(one, basis) == value * (88 - 5) / 2);

    // An asset unlock spends no output; a quorum signed it and nobody can make one at will
    CMutableTransaction unlock;
    unlock.nVersion = CTransaction::SPECIAL_VERSION;
    unlock.nType = TRANSACTION_ASSET_UNLOCK;
    unlock.vExtraPayload.assign(ASSET_UNLOCK_PAYLOAD_SIZE, 0);
    unlock.vExtraPayload[0] = 1;
    BOOST_REQUIRE(IsAssetUnlockPayload(unlock));
    BOOST_CHECK(weight(unlock, basis) == std::numeric_limits<uint64_t>::max());
}

struct Bls24ActiveChainSetup : TestChain100Setup {
    Bls24ActiveChainSetup() :
        TestChain100Setup{ChainType::REGTEST, {"-bls24activationheight=50"}}
    {
    }
};

BOOST_FIXTURE_TEST_CASE(commitments_asked_of_inbound_peers_at_one_tip, Bls24ActiveChainSetup)
{
    // A final commitment from a peer is verified before it is known to be of use, and one that fails costs its
    // sender a connection, which is free to whoever has addresses. What a node asks the peers that connected to it
    // for is therefore bounded for the node and not for a source: so many commitments that nobody has announced
    // before, between one tip and the next, from however many addresses. The peers the node chose, and those its
    // operator named or exempted, are always asked: an honest commitment comes from them. What a peer announces
    // beyond the tip's number is kept for it and asked for at the next tip (p2p_bls24_commitment_budget.py has
    // the shares of the peers and the peers that send nothing).
    LOCK(NetEventsInterface::g_msgproc_mutex);
    BOOST_REQUIRE(llmq::GetBls24State(*m_node.chainman, WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())).enabled);
    {
        // What a node compares when it starts: the switch that the tip's coinbase names with its record. This
        // tip is from before DIP3, its coinbase has no payload and names none.
        LOCK(::cs_main);
        const CBlockIndex* const tip{m_node.chainman->ActiveTip()};
        BOOST_REQUIRE(!DeploymentActiveAt(*tip, *m_node.chainman, Consensus::DEPLOYMENT_DIP0003));
        bilingual_str error;
        BOOST_CHECK(m_node.chainman->CheckBls24Decisions(m_node.chainman->ActiveChainstate(), error));
    }

    BanMan* const banman{Assert(m_node.banman.get())};
    auto* const connman{static_cast<ConnmanTestMsg*>(m_node.connman.get())};
    PeerManager* const peerman{m_node.peerman.get()};
    // A new tip is what gives the node the next sixteen, and the fixture's peer manager does not hear of one
    RegisterValidationInterface(peerman);
    //! Every peer at an address of its own
    uint32_t addresses{0};
    const auto fresh_address = [&] {
        struct in_addr in;
        in.s_addr = htonl(0xa0b0c000 + ++addresses);
        return CAddress{CService{CNetAddr{in}, Params().GetDefaultPort()}, NODE_NONE};
    };
    uint8_t commitments{0};
    const auto new_commitment = [&] {
        uint256 hash;
        *hash.begin() = ++commitments;
        return hash;
    };

    NodeId id{0};
    //! Whether a peer of this kind is asked for the commitment after it announced it. `seconds` is how long it is
    //! given: a second source of a commitment is asked when the first has not answered.
    const auto asked = [&](const uint256& hash, ConnectionType type, const CAddress& addr,
                           NetPermissionFlags permissions = NetPermissionFlags::None,
                           int seconds = 30) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        CNode* node{new CNode{id++, /*sock=*/nullptr, addr, /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0, CAddress(),
                              /*addrNameIn=*/"", type, /*inbound_onion=*/false,
                              CNodeOptions{.permission_flags = permissions}}};
        connman->AddTestNode(*node);
        connman->Handshake(*node, /*successfully_connected=*/true, ServiceFlags(NODE_NETWORK),
                           ServiceFlags(NODE_NETWORK), PROTOCOL_VERSION, /*relay_txs=*/true);
        (void)connman->ReceiveMsgFrom(*node, NetMsg::Make(NetMsgType::INV,
                                                          std::vector<CInv>{CInv{MSG_QUORUM_FINAL_COMMITMENT, hash}}));
        node->fPauseSend = false;
        connman->ProcessMessagesOnce(*node);
        bool got_request{false};
        for (int second{0}; second < seconds && !got_request; second += 5) {
            SetMockTime(GetTime() + 5);
            peerman->SendMessages(node);
            LOCK(node->cs_vSend);
            got_request = std::ranges::any_of(node->vSendMsg, [](const CSerializedNetMsg& msg) {
                return msg.m_type == NetMsgType::GETDATA;
            });
        }
        BOOST_CHECK(!node->fDisconnect);
        return got_request;
    };
    //! Whether a peer that was not asked when it announced has been asked since
    const auto asked_since = [&](NodeId peer) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        CNode* const node{connman->TestNodes().at(peer)};
        peerman->SendMessages(node);
        LOCK(node->cs_vSend);
        return std::ranges::any_of(node->vSendMsg, [](const CSerializedNetMsg& msg) { return msg.m_type == NetMsgType::GETDATA; });
    };
    SetMockTime(GetTime());

    // Sixteen commitments from sixteen addresses are asked for, and the seventeenth from no address
    uint256 first;
    for (int i{0}; i < 16; i++) {
        const uint256 hash{new_commitment()};
        if (i == 0) first = hash;
        BOOST_CHECK(asked(hash, ConnectionType::INBOUND, fresh_address()));
    }
    std::vector<NodeId> passed_over{id, id + 1};
    BOOST_CHECK(!asked(new_commitment(), ConnectionType::INBOUND, fresh_address()));
    BOOST_CHECK(!asked(new_commitment(), ConnectionType::INBOUND, fresh_address()));
    // A peer that the node chose is asked, and one that the operator named or exempted
    const uint256 from_chosen{new_commitment()};
    BOOST_CHECK(asked(from_chosen, ConnectionType::OUTBOUND_FULL_RELAY, fresh_address()));
    BOOST_CHECK(asked(new_commitment(), ConnectionType::MANUAL, fresh_address()));
    BOOST_CHECK(asked(new_commitment(), ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::NoBan));
    // What they are asked for takes nothing of what the others may be asked for, and gives them nothing
    passed_over.push_back(id);
    BOOST_CHECK(!asked(new_commitment(), ConnectionType::INBOUND, fresh_address()));
    // An inbound peer that announces a commitment that was announced before is one more source of it: it is asked
    // when the peer that announced it first has not answered
    BOOST_CHECK(asked(first, ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/300));
    BOOST_CHECK(asked(from_chosen, ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/300));

    // The next tip: sixteen more, of which the first are what was passed over at the tip before
    for (const NodeId peer : passed_over)
        BOOST_CHECK(!asked_since(peer));
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    SyncWithValidationInterfaceQueue();
    for (const NodeId peer : passed_over)
        BOOST_CHECK(asked_since(peer));
    // An inbound peer at a discouraged address is not asked, and takes nothing of the sixteen
    const CAddress discouraged{fresh_address()};
    banman->Discourage(discouraged);
    BOOST_CHECK(!asked(new_commitment(), ConnectionType::INBOUND, discouraged));
    for (size_t i{passed_over.size()}; i < 16; i++) {
        BOOST_CHECK(asked(new_commitment(), ConnectionType::INBOUND, fresh_address()));
    }
    BOOST_CHECK(!asked(new_commitment(), ConnectionType::INBOUND, fresh_address()));
    // The operator's own choice is asked, whatever is held against its address
    BOOST_CHECK(asked(new_commitment(), ConnectionType::MANUAL, discouraged));

    // A peer whose answers this node took for mining comes before the others at the next tip, for as many as it
    // has such answers; an answer that is of no use and not wrong gives its sender nothing
    {
        auto& held{*m_node.chainman->ActiveEvo().quorum_block_processor};
        // A commitment from a peer goes through every handler of a message; the fixture has not loaded what
        // one of them reads
        if (!m_node.mn_metaman->IsValid()) BOOST_REQUIRE(m_node.mn_metaman->LoadCache(/*load_cache=*/false));
        const auto next_tip = [&] {
            CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
            SyncWithValidationInterfaceQueue();
        };
        //! What a peer was asked for since it was last looked at
        const auto requests = [&](NodeId peer) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
            CNode* const node{connman->TestNodes().at(peer)};
            SetMockTime(GetTime() + 5);
            peerman->SendMessages(node);
            LOCK(node->cs_vSend);
            size_t count{0};
            for (const CSerializedNetMsg& msg : node->vSendMsg) {
                if (msg.m_type != NetMsgType::GETDATA) continue;
                std::vector<CInv> invs;
                DataStream{msg.data} >> invs;
                count += std::ranges::count_if(invs, [](const CInv& inv) { return inv.type == MSG_QUORUM_FINAL_COMMITMENT; });
            }
            node->vSendMsg.clear();
            return count;
        };
        const auto announce = [&](NodeId peer, const std::vector<uint256>& hashes) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
            CNode* const node{connman->TestNodes().at(peer)};
            std::vector<CInv> invs;
            invs.reserve(hashes.size());
            for (const uint256& hash : hashes)
                invs.emplace_back(MSG_QUORUM_FINAL_COMMITMENT, hash);
            (void)connman->ReceiveMsgFrom(*node, NetMsg::Make(NetMsgType::INV, invs));
            node->fPauseSend = false;
            connman->ProcessMessagesOnce(*node);
        };
        const auto answer = [&](NodeId peer, const llmq::CFinalCommitment& commitment) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
            CNode* const node{connman->TestNodes().at(peer)};
            (void)connman->ReceiveMsgFrom(*node, NetMsg::Make(NetMsgType::QFCOMMITMENT, commitment));
            node->fPauseSend = false;
            connman->ProcessMessagesOnce(*node);
            BOOST_CHECK(!node->fDisconnect);
        };
        //! A commitment of a quorum of the chain, as the bytes of one are; whether it is of use is this test's
        //! to say, by holding it for mining before the peer's answer comes
        const auto commitment_of = [&](Consensus::LLMQType type, const uint256& quorum_hash) {
            llmq::CFinalCommitment commitment{*Assert(Params().GetLLMQ(type)), quorum_hash};
            commitment.nVersion = llmq::CFinalCommitment::BLS24_NON_INDEXED_QUORUM_VERSION;
            return commitment;
        };
        next_tip();
        const uint256 quorum_hash{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain()[96]->GetBlockHash())};
        // Two peers, each asked for two commitments. The first's are held for mining when its answers come;
        // the second answers with commitments of a block that nobody knows.
        const NodeId relay{id}, free_sender{id + 1};
        const auto useful_1{commitment_of(Consensus::LLMQType::LLMQ_TEST_BLS24, quorum_hash)};
        const auto useful_2{commitment_of(Consensus::LLMQType::LLMQ_TEST_PLATFORM_BLS24, quorum_hash)};
        const auto useless_1{commitment_of(Consensus::LLMQType::LLMQ_TEST_BLS24, InsecureRand256())};
        const auto useless_2{commitment_of(Consensus::LLMQType::LLMQ_TEST_PLATFORM_BLS24, InsecureRand256())};
        BOOST_CHECK(asked(::SerializeHash(useful_1), ConnectionType::INBOUND, fresh_address()));
        BOOST_CHECK(asked(::SerializeHash(useless_1), ConnectionType::INBOUND, fresh_address()));
        (void)requests(relay);
        (void)requests(free_sender);
        announce(relay, {::SerializeHash(useful_2)});
        announce(free_sender, {::SerializeHash(useless_2)});
        BOOST_CHECK_EQUAL(requests(relay), 1U);
        BOOST_CHECK_EQUAL(requests(free_sender), 1U);
        // A third peer announces the first peer's two as well, and is asked for them when the first has not
        // answered for a while: it answers after the first, with what the node holds by then
        const NodeId second_source{id};
        BOOST_CHECK(asked(::SerializeHash(useful_1), ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/300));
        announce(second_source, {::SerializeHash(useful_2)});
        (void)requests(second_source);
        for (const auto* commitment : {&useful_1, &useful_2}) {
            BOOST_REQUIRE(held.AddMineableCommitment(*commitment));
            answer(relay, *commitment);
            answer(second_source, *commitment);
        }
        for (const auto* commitment : {&useless_1, &useless_2})
            answer(free_sender, *commitment);

        // At the next tip forty peers at forty addresses announce one each before these two announce five each:
        // the tip's sixteen are used up, and what the two announced is kept
        next_tip();
        for (int i{0}; i < 40; i++)
            (void)asked(new_commitment(), ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/5);
        std::vector<uint256> of_relay, of_free_sender, of_second_source;
        for (int i{0}; i < 5; i++) {
            of_relay.push_back(new_commitment());
            of_free_sender.push_back(new_commitment());
            of_second_source.push_back(new_commitment());
        }
        for (const NodeId peer : {relay, free_sender, second_source})
            (void)requests(peer);
        announce(relay, of_relay);
        announce(free_sender, of_free_sender);
        announce(second_source, of_second_source);
        for (const NodeId peer : {relay, free_sender, second_source})
            BOOST_CHECK_EQUAL(requests(peer), 0U);
        // The tip after: the peer whose two answers brought the node what it holds is asked for two before
        // anybody, and has its turn with the others for the rest. The peer that answered for free has that
        // turn alone, and so has the peer whose answers came second.
        next_tip();
        const size_t relay_asked{requests(relay)};
        BOOST_CHECK_MESSAGE(relay_asked >= 2 && relay_asked <= 3, relay_asked);
        for (const NodeId peer : {free_sender, second_source}) {
            const size_t peer_asked{requests(peer)};
            BOOST_CHECK_MESSAGE(peer_asked <= 1, peer << " " << peer_asked);
        }
        // What was of no use from the one peer is not asked of another that connected to the node
        BOOST_CHECK(!asked(::SerializeHash(useless_1), ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/300));
        BOOST_CHECK(asked(::SerializeHash(useless_1), ConnectionType::OUTBOUND_FULL_RELAY, fresh_address()));
        // Nor of one that announced it while the first peer was being asked: it would be asked when the first
        // has answered, and the answer was of no use
        const auto useless_3{commitment_of(Consensus::LLMQType::LLMQ_TEST_BLS24, InsecureRand256())};
        const NodeId asked_first{id}, announced_meanwhile{id + 1};
        BOOST_CHECK(asked(::SerializeHash(useless_3), ConnectionType::OUTBOUND_FULL_RELAY, fresh_address()));
        BOOST_CHECK(!asked(::SerializeHash(useless_3), ConnectionType::INBOUND, fresh_address(), NetPermissionFlags::None, /*seconds=*/5));
        answer(asked_first, useless_3);
        size_t asked_after{0};
        for (int i{0}; i < 60; i++)
            asked_after += requests(announced_meanwhile);
        BOOST_CHECK_EQUAL(asked_after, 0U);
    }
    SetMockTime(0);

    UnregisterValidationInterface(peerman);
    for (CNode* node : connman->TestNodes()) {
        peerman->FinalizeNode(*node);
    }
    connman->ClearTestNodes();
}

BOOST_FIXTURE_TEST_CASE(transactions_asked_of_a_peer_keep_the_limits_of_requests, Bls24ActiveChainSetup)
{
    // A masternode asks peers for the transactions of the locks it holds without them (AskForLockedTxs), each as
    // an announcement by the peer that the node makes up itself. Such a request keeps what holds for what a peer
    // announces: a peer with a hundred requests outstanding is asked two seconds later than one with none.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto* const connman{static_cast<ConnmanTestMsg*>(m_node.connman.get())};
    PeerManager* const peerman{m_node.peerman.get()};
    SetMockTime(GetTime());

    const auto connect = [&](NodeId id) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        struct in_addr in;
        in.s_addr = htonl(0xa0b0d001 + static_cast<uint32_t>(id));
        CNode* node{new CNode{id, /*sock=*/nullptr, CAddress{CService{CNetAddr{in}, Params().GetDefaultPort()}, NODE_NONE},
                              /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0, CAddress(), /*addrNameIn=*/"",
                              ConnectionType::OUTBOUND_FULL_RELAY, /*inbound_onion=*/false}};
        connman->AddTestNode(*node);
        connman->Handshake(*node, /*successfully_connected=*/true, ServiceFlags(NODE_NETWORK),
                           ServiceFlags(NODE_NETWORK), PROTOCOL_VERSION, /*relay_txs=*/true);
        node->fPauseSend = false;
        return node;
    };
    //! Whether the node has asked the peer for the transaction
    const auto asked_for = [&](CNode* node, const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        peerman->SendMessages(node);
        LOCK(node->cs_vSend);
        return std::ranges::any_of(node->vSendMsg, [&](const CSerializedNetMsg& msg) {
            if (msg.m_type != NetMsgType::GETDATA) return false;
            std::vector<CInv> asked;
            DataStream{msg.data} >> asked;
            return std::ranges::any_of(asked, [&](const CInv& inv) { return inv.type == MSG_TX && inv.hash == txid; });
        });
    };

    CNode* const idle{connect(0)};
    CNode* const busy{connect(1)};
    // More than a hundred commitments that the busy peer announced are asked of it, and it sends none
    std::vector<CInv> announced;
    for (uint8_t i{1}; i <= 120; i++) {
        uint256 hash;
        *hash.begin() = i;
        *(hash.begin() + 1) = 0xcc;
        announced.emplace_back(MSG_QUORUM_FINAL_COMMITMENT, hash);
    }
    (void)connman->ReceiveMsgFrom(*busy, NetMsg::Make(NetMsgType::INV, announced));
    connman->ProcessMessagesOnce(*busy);
    peerman->SendMessages(busy);
    {
        LOCK(busy->cs_vSend);
        BOOST_CHECK(std::ranges::any_of(busy->vSendMsg, [](const CSerializedNetMsg& msg) { return msg.m_type == NetMsgType::GETDATA; }));
    }

    uint256 of_idle, of_busy;
    *of_idle.begin() = 0xa1;
    *of_busy.begin() = 0xa2;
    BOOST_CHECK(peerman->PeerAskPeerForTransaction(idle->GetId(), of_idle));
    BOOST_CHECK(peerman->PeerAskPeerForTransaction(busy->GetId(), of_busy));
    BOOST_CHECK(asked_for(idle, of_idle));
    BOOST_CHECK(!asked_for(busy, of_busy));
    SetMockTime(GetTime() + 1);
    BOOST_CHECK(!asked_for(busy, of_busy));
    SetMockTime(GetTime() + 1);
    BOOST_CHECK(asked_for(busy, of_busy));
    // A peer that is gone is asked for nothing
    BOOST_CHECK(!peerman->PeerAskPeerForTransaction(/*peer=*/77, of_busy));
    SetMockTime(0);

    for (CNode* node : connman->TestNodes()) {
        peerman->FinalizeNode(*node);
    }
    connman->ClearTestNodes();
}

BOOST_AUTO_TEST_SUITE_END()
