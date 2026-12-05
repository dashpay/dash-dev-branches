// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/pqcl.h>

#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <core_io.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/evochainstate.h>
#include <evo/specialtx.h>
#include <net_processing.h>
#include <node/blockstorage.h>
#include <node/context.h>
#include <node/transaction.h>
#include <pqattest/deployment.h>
#include <pqattest/keystore.h>
#include <pqattest/manager.h>
#include <pqattest/protx.h>
#include <pqattest/protx_check.h>
#include <pqattest/registration.h>
#include <pqattest/signer.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <shutdown.h>
#include <streams.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <validation.h>

#include <univalue.h>

using node::NodeContext;

namespace {

pqattest::Manager& EnsureManager(const NodeContext& node)
{
    if (!node.pqcl_manager) throw JSONRPCError(RPC_INTERNAL_ERROR, "Attestation manager not available");
    return *node.pqcl_manager;
}

pqattest::KeyStore& EnsureKeyStore(const NodeContext& node)
{
    if (!node.pqcl_keystore) throw JSONRPCError(RPC_INTERNAL_ERROR, "Attestation keystore not available");
    return *node.pqcl_keystore;
}

const CBlockIndex* ActiveTip(const NodeContext& node)
{
    const ChainstateManager& chainman{EnsureChainman(node)};
    return WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip());
}

CDeterministicMNList TipList(const NodeContext& node)
{
    return EnsureChainman(node).ActiveEvo().dmnman->GetListAtChainTip();
}

template <typename T>
std::optional<T> DecodeHex(const std::string& hex)
{
    if (!IsHex(hex)) return std::nullopt;
    const std::vector<unsigned char> bytes{ParseHex(hex)};
    DataStream stream{bytes};
    try {
        T object;
        stream >> object;
        if (!stream.empty()) return std::nullopt;
        return object;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

template <typename T>
std::string EncodeHex(const T& object)
{
    DataStream stream{};
    stream << object;
    return HexStr(stream);
}

std::string SchemeString(uint8_t scheme)
{
    return pqattest::IsValidScheme(scheme) ? std::string{pqattest::SchemeName(static_cast<pqattest::Scheme>(scheme))}
                                           : strprintf("unknown-%d", scheme);
}

UniValue QuorumParamsToJson(const Consensus::PQQuorumParams& params)
{
    UniValue obj{UniValue::VOBJ};
    obj.pushKV("type", static_cast<int>(params.type));
    obj.pushKV("name", std::string{params.name});
    obj.pushKV("size", params.size);
    obj.pushKV("threshold", params.threshold);
    obj.pushKV("cycleLength", params.cycleLength);
    obj.pushKV("evoOnly", params.evoOnly);
    return obj;
}

UniValue QuorumToJson(const pqattest::Quorum& quorum, const CBlockIndex* cycle_block)
{
    UniValue obj{UniValue::VOBJ};
    obj.pushKV("height", quorum.cycleHeight);
    obj.pushKV("type", std::string{quorum.params.name});
    obj.pushKV("llmqType", static_cast<int>(quorum.params.type));
    // The first block of the cycle names the quorum, as the first block of a DKG names an LLMQ.
    // The members are known eight blocks before it exists.
    if (cycle_block != nullptr) obj.pushKV("quorumHash", cycle_block->GetBlockHash().ToString());
    obj.pushKV("quorumIndex", 0);
    obj.pushKV("lastHeight", quorum.LastHeight());
    obj.pushKV("workBlockHash", quorum.workBlock->GetBlockHash().ToString());
    obj.pushKV("workBlockHeight", quorum.workBlock->nHeight);
    obj.pushKV("modifier", quorum.modifier.ToString());
    obj.pushKV("scheme", SchemeString(quorum.scheme));
    obj.pushKV("schemeId", quorum.scheme);
    obj.pushKV("size", quorum.params.size);
    obj.pushKV("threshold", quorum.params.threshold);
    obj.pushKV("valid", quorum.IsValid());
    UniValue members{UniValue::VARR};
    for (const auto& member : quorum.members) {
        UniValue mo{UniValue::VOBJ};
        mo.pushKV("proTxHash", member.dmn->proTxHash.ToString());
        mo.pushKV("addresses", GetNetInfoWithLegacyFields(*member.dmn->pdmnState, member.dmn->nType));
        mo.pushKV("pubKeyOperator", member.dmn->pdmnState->OperatorKey().ToString());
        mo.pushKV("valid", true);
        mo.pushKV("attestationKey", member.key->ToJson());
        members.push_back(mo);
    }
    obj.pushKV("members", members);
    return obj;
}

UniValue StagesToJson(const pqattest::Stages& stages)
{
    const auto height = [](int value) {
        return value == pqattest::Stages::NEVER ? UniValue{UniValue::VNULL} : UniValue{value};
    };
    UniValue obj{UniValue::VOBJ};
    obj.pushKV("activationHeight", height(stages.activation));
    obj.pushKV("enforcementHeight", height(stages.enforcement));
    obj.pushKV("freezeHeight", height(stages.freeze));
    return obj;
}

RPCHelpMan pqcl_help()
{
    return RPCHelpMan{
        "pqcl",
        "Set of commands for masternode attestation keys and ChainLock certificates (deployment \"pqcl\").\n"
        "To get help on individual commands, use \"help pqcl command\".\n"
        "\nAvailable commands:\n"
        "  status        - Deployment stages, quorum parameters, best certificate and signer state\n"
        "  keygen        - Generate an attestation key on this node\n"
        "  listkeys      - List the attestation keys of this node\n"
        "  registration  - Create the registration of a key for a masternode (proof of possession)\n"
        "  authorize     - Sign a transaction that replaces a registered key or empties its slot, with that key\n"
        "  txstatus      - Whether an attestation key update took effect\n"
        "  quorum        - Show the attestation quorum of a height\n"
        "  getcert       - Return a ChainLock certificate\n"
        "  verifycert    - Verify a ChainLock certificate\n"
        "  submitcert    - Submit a ChainLock certificate\n"
        "  sign          - Sign a request in a named domain with this node's attestation key\n"
        "  verifysig     - Verify such a signature against a masternode's registered key\n",
        {
            {"command", RPCArg::Type::STR, RPCArg::Optional::NO, "The command to execute"},
        },
        RPCResults{},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Must be a valid command");
        },
    };
}

RPCHelpMan pqcl_status()
{
    return RPCHelpMan{
        "pqcl status",
        "Returns the state of the pqcl deployment on the active chain, the attestation quorum of the tip,\n"
        "the best ChainLock certificate and, on a masternode, what its signer last did.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ,
            "",
            "",
            {
                {RPCResult::Type::NUM, "height", "Height of the active tip"},
                {RPCResult::Type::BOOL, "active", "Whether attestation keys can be registered in the next block"},
                {RPCResult::Type::BOOL, "enforced", "Whether the ChainLock of the next block is a certificate"},
                {RPCResult::Type::BOOL, "frozen", "Whether registration by operator key has ended for the next block"},
                {RPCResult::Type::OBJ,
                 "stages",
                 "Heights at which each stage begins on this chain; null if not reached or never",
                 {},
                 /*skip_type_check=*/true},
                {RPCResult::Type::ANY, "configuredEnforcementHeight",
                 "The enforcement height of the chain parameters, reached or not; null if none"},
                {RPCResult::Type::ANY, "configuredFreezeHeight",
                 "The freeze height of the chain parameters, reached or not; null if none"},
                {RPCResult::Type::NUM, "freezeContestWindow", "Blocks before the freeze in which a key change voids its slot"},
                {RPCResult::Type::STR, "scheme", "Signature scheme of ChainLock certificates"},
                {RPCResult::Type::OBJ, "chainlocksQuorum", "Parameters of the ChainLock attestation quorum", {}, /*skip_type_check=*/true},
                {RPCResult::Type::OBJ, "platformQuorum", "Parameters of the Platform attestation quorum", {}, /*skip_type_check=*/true},
                {RPCResult::Type::NUM, "registeredKeys",
                 "Masternodes and departed attesters holding a key of the certificate scheme"},
                {RPCResult::Type::NUM, "departedAttesters",
                 "Holders of frozen keys that are no longer masternodes and keep their seats"},
                {RPCResult::Type::OBJ, "tipQuorum", /*optional=*/true, "The quorum that attests the tip", {}, /*skip_type_check=*/true},
                {RPCResult::Type::OBJ, "bestCertificate", /*optional=*/true, "The best certificate known", {}, /*skip_type_check=*/true},
                {RPCResult::Type::NUM, "attestationSets", "Blocks for which attestations are being collected"},
                {RPCResult::Type::NUM, "attestations", "Attestations held"},
                {RPCResult::Type::NUM, "pending", "Attestations and certificates waiting for their block"},
                {RPCResult::Type::NUM, "equivocations", "Times a masternode was seen attesting two blocks at one height"},
                {RPCResult::Type::NUM, "displacedLocks",
                 "Times a higher certificate replaced the best one without being on its chain"},
                {RPCResult::Type::ARR,
                 "participation",
                 "For the last cycles this node followed: how many members of the cycle's quorum it saw attest "
                 "at least once. A member that is never seen is a seat that does not sign",
                 {{RPCResult::Type::OBJ,
                   "",
                   "",
                   {{RPCResult::Type::NUM, "cycleHeight", "First block height of the cycle"},
                    {RPCResult::Type::NUM, "members", "Members of the cycle's quorum"},
                    {RPCResult::Type::NUM, "attested", "Members seen attesting in the cycle"}}}}},
                {RPCResult::Type::NUM, "localKeys", "Attestation keys in this node's keystore"},
                {RPCResult::Type::ARR,
                 "keysWithTwin",
                 "Keys of this node that another node was seen signing with; they do not attest until restart",
                 {{RPCResult::Type::STR_HEX, "", "Key id"}}},
                {RPCResult::Type::STR, "signer", /*optional=*/true,
                 "Masternodes only: outcome of the last attestation attempt"},
                {RPCResult::Type::NUM, "signerHeight", /*optional=*/true,
                 "Masternodes only: height of the tip that attempt was about, -1 before the first"},
                {RPCResult::Type::NUM, "signerPeers", /*optional=*/true,
                 "Masternodes only: outbound peers heard from in the last seconds; with fewer than "
                 "-pqclfloorpeers no key attests a height it has no record of"},
                {RPCResult::Type::NUM, "signerClockOffset", /*optional=*/true,
                 "Masternodes only: median of those peers' clocks less this node's clock, in seconds. When the "
                 "peers find it more than two block intervals further behind than it is known to be, the keys "
                 "give up their restart floors"},
                {RPCResult::Type::STR, "signerWaits", /*optional=*/true,
                 "Masternodes only: why no key attests a height it has no record of at the moment, if the reason "
                 "is that outbound peers do not answer (too few of them, or of those connected to before this "
                 "node's clock jumped)"},
                {RPCResult::Type::ARR, "registrationSchemes", "The schemes of which this chain registers keys",
                 {{RPCResult::Type::STR, "", "Scheme"}}},
            }},
        RPCExamples{HelpExampleCli("pqcl", "status")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const ChainstateManager& chainman{EnsureChainman(node)};
            pqattest::Manager& manager{EnsureManager(node)};
            const CBlockIndex* const tip{ActiveTip(node)};
            const pqattest::Stages stages{pqattest::GetStages(tip, chainman)};
            const int next_height{tip ? tip->nHeight + 1 : 0};
            const Consensus::PQCLParams& params{chainman.GetConsensus().pqcl};

            UniValue ret{manager.GetInfo()};
            ret.pushKV("height", tip ? tip->nHeight : -1);
            ret.pushKV("active", stages.Active(next_height));
            ret.pushKV("enforced", stages.Enforced(next_height));
            ret.pushKV("frozen", stages.Frozen(next_height));
            ret.pushKV("stages", StagesToJson(stages));
            // What the chain parameters say, whether or not the deployment is active yet
            const auto configured = [](int height) {
                return height == Consensus::PQCLParams::NEVER ? UniValue{UniValue::VNULL} : UniValue{height};
            };
            ret.pushKV("configuredEnforcementHeight", configured(params.enforceHeight));
            ret.pushKV("configuredFreezeHeight", configured(params.freezeHeight));
            ret.pushKV("freezeContestWindow", params.freezeContestWindow);
            ret.pushKV("scheme", SchemeString(params.scheme));
            ret.pushKV("chainlocksQuorum", QuorumParamsToJson(params.chainlocks));
            ret.pushKV("platformQuorum", QuorumParamsToJson(params.platform));
            int registered{0};
            const auto tip_list{TipList(node)};
            tip_list.ForEachListedMN([&](const CDeterministicMN& dmn) {
                if (dmn.pdmnState->attKeys.Get(params.scheme) != nullptr) ++registered;
            });
            ret.pushKV("registeredKeys", registered);
            ret.pushKV("departedAttesters", static_cast<uint64_t>(tip_list.GetDepartedAttestersCount()));
            if (tip != nullptr && stages.Active(tip->nHeight)) {
                if (const auto quorum{manager.GetQuorumForBlock(tip)}) {
                    UniValue q{UniValue::VOBJ};
                    q.pushKV("cycleHeight", quorum->cycleHeight);
                    q.pushKV("valid", quorum->IsValid());
                    q.pushKV("members", static_cast<uint64_t>(quorum->members.size()));
                    ret.pushKV("tipQuorum", q);
                }
            }
            const auto local_keys{EnsureKeyStore(node).All()};
            ret.pushKV("localKeys", static_cast<uint64_t>(local_keys.size()));
            UniValue twins{UniValue::VARR};
            for (const auto& key : local_keys) {
                if (key->GetInfo().twin_detected) twins.push_back(key->GetId().ToString());
            }
            ret.pushKV("keysWithTwin", twins);
            if (node.pqcl_signer) {
                ret.pushKV("signer", node.pqcl_signer->LastStatus());
                ret.pushKV("signerHeight", node.pqcl_signer->StatusHeight());
                const pqattest::PeerWitness witness{node.pqcl_signer->LastWitness()};
                ret.pushKV("signerPeers", witness.live);
                if (witness.clock_offset) ret.pushKV("signerClockOffset", witness.clock_offset->count());
                if (const std::string hold{node.pqcl_signer->WitnessHold()}; !hold.empty()) ret.pushKV("signerWaits", hold);
            }
            UniValue schemes{UniValue::VARR};
            for (uint8_t scheme{1}; scheme <= 2; ++scheme) {
                if (params.IsRegistrationScheme(scheme)) schemes.push_back(SchemeString(scheme));
            }
            ret.pushKV("registrationSchemes", schemes);
            return ret;
        },
    };
}

UniValue KeyToJson(const NodeContext& node, const pqattest::SigningKey& key)
{
    UniValue obj{UniValue::VOBJ};
    obj.pushKV("keyId", key.GetId().ToString());
    obj.pushKV("scheme", std::string{pqattest::SchemeName(key.GetScheme())});
    if (const auto height{key.XmssHeight()}) obj.pushKV("xmssHeight", *height);
    obj.pushKV("pubKey", HexStr(key.PubKey()));
    const auto info{key.GetInfo()};
    obj.pushKV("attestedHeights", static_cast<uint64_t>(info.attested_heights));
    if (info.highest_attested_height) obj.pushKV("highestAttestedHeight", *info.highest_attested_height);
    obj.pushKV("journalLost", info.journal_lost);
    if (info.floor) obj.pushKV("floor", *info.floor);
    obj.pushKV("twinDetected", info.twin_detected);
    obj.pushKV("journalFailed", info.journal_failed);
    if (key.XmssHeight()) obj.pushKV("tree", info.tree);
    obj.pushKV("registrable", info.registrable);
    obj.pushKV("startHeight", key.Registered().StartHeight());
    if (key.Registered().XmssHeight()) obj.pushKV("lastHeight", key.Registered().LastHeight());
    if (const auto holder{pqattest::FindAttestationKeyHolder(TipList(node), key.GetId())}) {
        obj.pushKV("proTxHash", holder->proTxHash.ToString());
    }
    return obj;
}

const std::vector<RPCResult> KEY_RESULT{
    {RPCResult::Type::STR_HEX, "keyId", "Hash identifying the public key"},
    {RPCResult::Type::STR, "scheme", "Signature scheme"},
    {RPCResult::Type::NUM, "xmssHeight", /*optional=*/true, "XMSS tree height"},
    {RPCResult::Type::STR_HEX, "pubKey", "The public key"},
    {RPCResult::Type::NUM, "attestedHeights", "Block heights this key has attested according to its journal"},
    {RPCResult::Type::NUM, "highestAttestedHeight", /*optional=*/true, "Highest of them"},
    {RPCResult::Type::BOOL, "journalLost", "The signing journal was missing when the key was loaded"},
    {RPCResult::Type::NUM, "floor", /*optional=*/true, "Heights below this are not attested unless the journal has them"},
    {RPCResult::Type::BOOL, "twinDetected",
     "An attestation by this key that this node did not make was seen: another node signs with a copy of the "
     "key. This node does not attest with it until it is restarted"},
    {RPCResult::Type::BOOL, "journalFailed", "A journal write failed beyond repair: no attestation until restart"},
    {RPCResult::Type::STR, "tree", /*optional=*/true,
     "XMSS: state of the tree cache: ok, rebuilding or failed; none for a key that is not registrable"},
    {RPCResult::Type::BOOL, "registrable",
     "Whether this chain registers keys of this scheme and tree height. A key that is not attests nothing"},
    {RPCResult::Type::NUM, "startHeight", "First height the key attests: fixed when an XMSS key is generated, 0 for ML-DSA"},
    {RPCResult::Type::NUM, "lastHeight", /*optional=*/true, "Last height an XMSS key can attest"},
    {RPCResult::Type::STR_HEX, "proTxHash", /*optional=*/true, "The masternode the key is registered for at the tip"},
};

RPCHelpMan pqcl_keygen()
{
    return RPCHelpMan{
        "pqcl keygen",
        "Generates an attestation key and stores it in this node's keystore (<datadir>/pqcl/keys).\n"
        "An XMSS key is a tree of 2^height one-time keys, one per block height it will attest, and computing\n"
        "it takes about 2^height * 0.8 ms of CPU time: seconds for 10, a minute for 16, a quarter of an hour for 20.\n"
        "The key is made for this chain and, XMSS, for one start height: neither can be changed afterwards.\n"
        "The key never leaves this node. Never run a second node with a copy of a key directory.\n",
        {
            {"scheme", RPCArg::Type::STR, RPCArg::Optional::NO, "\"mldsa65\" or \"xmss\""},
            {"xmss_height", RPCArg::Type::NUM, RPCArg::Default{16},
             "XMSS tree height: 10, 16 or 20. The key attests 2^height consecutive block heights."},
            {"threads", RPCArg::Type::NUM, RPCArg::DefaultHint{"up to 4"}, "Threads used to compute an XMSS tree"},
            {"start_height", RPCArg::Type::NUM, RPCArg::DefaultHint{"the next block"},
             "XMSS only: the block height the key's first one-time key stands for. Heights before the\n"
             "registration is mined are lost, and a registration is refused more than 4032 blocks before it."},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", KEY_RESULT},
        RPCExamples{HelpExampleCli("pqcl", "keygen xmss 20") + HelpExampleCli("pqcl", "keygen mldsa65")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const auto scheme{pqattest::SchemeFromName(request.params[0].get_str())};
            if (!scheme) throw JSONRPCError(RPC_INVALID_PARAMETER, "scheme must be \"mldsa65\" or \"xmss\"");
            const int xmss_height{request.params[1].isNull() ? 16 : request.params[1].getInt<int>()};
            if (*scheme == pqattest::Scheme::XMSS && !pqattest::xmss::IsSupportedHeight(xmss_height)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "xmss_height must be 10, 16 or 20");
            }
            // What the registration would be refused for, said before a tree is computed
            const Consensus::PQCLParams& pqcl{EnsureChainman(node).GetConsensus().pqcl};
            if (!pqcl.IsRegistrationScheme(static_cast<uint8_t>(*scheme))) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("this chain registers no %s key", request.params[0].get_str()));
            }
            if (*scheme == pqattest::Scheme::XMSS && xmss_height < pqcl.minXmssHeight) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("this chain registers no XMSS key of a tree height below %d",
                                             pqcl.minXmssHeight));
            }
            const int threads{request.params[2].isNull() ? pqattest::DefaultKeyThreads() : request.params[2].getInt<int>()};
            if (threads < 1 || threads > 64)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "threads must be between 1 and 64");
            int start_height{0};
            if (*scheme == pqattest::Scheme::XMSS) {
                const CBlockIndex* const tip{ActiveTip(node)};
                start_height = request.params[3].isNull() ? (tip ? tip->nHeight + 1 : 0) : request.params[3].getInt<int>();
                if (start_height < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "start_height must not be negative");
            } else if (!request.params[3].isNull() && request.params[3].getInt<int>() != 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "start_height must be 0 for a stateless scheme");
            }
            std::string error;
            const auto key{EnsureKeyStore(node).Generate(*scheme, xmss_height, start_height, threads, error,
                                                         [] { return ShutdownRequested(); })};
            if (!key) throw JSONRPCError(RPC_MISC_ERROR, "Key generation failed: " + error);
            return KeyToJson(node, *key);
        },
    };
}

RPCHelpMan pqcl_listkeys()
{
    return RPCHelpMan{
        "pqcl listkeys",
        "Lists the attestation keys in this node's keystore with what their journals record.\n",
        {},
        RPCResult{RPCResult::Type::ARR, "", "", {{RPCResult::Type::OBJ, "", "", KEY_RESULT}}},
        RPCExamples{HelpExampleCli("pqcl", "listkeys")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            UniValue ret{UniValue::VARR};
            for (const auto& key : EnsureKeyStore(node).All())
                ret.push_back(KeyToJson(node, *key));
            return ret;
        },
    };
}

std::shared_ptr<pqattest::SigningKey> EnsureKey(const NodeContext& node, const UniValue& param)
{
    const uint256 key_id{ParseHashV(param, "keyId")};
    auto key{EnsureKeyStore(node).Get(key_id)};
    if (!key) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Key not found in this node's keystore");
    return key;
}

RPCHelpMan pqcl_registration()
{
    return RPCHelpMan{
        "pqcl registration",
        "Creates the registration of one of this node's attestation keys for a masternode: the key, the\n"
        "first block height it attests, and its proof of possession. The result goes to a wallet's\n"
        "\"protx pqcl_register\" (authorised by the operator key) or \"protx pqcl_prepare_rotate\"\n"
        "(authorised by the key it replaces), which pays for the transaction.\n"
        "The proof is signed by the key itself (ML-DSA) or by its management key (XMSS). Neither keeps\n"
        "state: the call can be repeated. A key sits in one slot at a time.\n",
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The masternode"},
            {"keyId", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The key, as listed by \"pqcl listkeys\""},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR_HEX, "registration", "The serialized registration"},
                      {RPCResult::Type::STR_HEX, "keyId", "Hash identifying the public key"},
                      {RPCResult::Type::NUM, "startHeight", "First height the key attests"},
                      {RPCResult::Type::NUM, "lastHeight", /*optional=*/true, "Last height an XMSS key can attest"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "registration \"proTxHash\" \"keyId\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const ChainstateManager& chainman{EnsureChainman(node)};
            pqattest::Registration registration;
            registration.proTxHash = ParseHashV(request.params[0], "proTxHash");
            const auto key{EnsureKey(node, request.params[1])};
            // Consensus refuses a key that sits in a slot; saying so here saves a fee.
            if (const auto holder{pqattest::FindAttestationKeyHolder(TipList(node), key->GetId())}) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("This key is registered for masternode %s. A key "
                                                                    "sits in one slot at a time.",
                                                                    holder->proTxHash.ToString()));
            }
            if (!key->GetInfo().registrable) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "this chain registers no key of this scheme or XMSS tree height");
            }
            registration.key = key->Registered();
            const uint256 pop_hash{pqattest::PopHash(pqattest::ChainId(chainman.GetConsensus()), registration.proTxHash,
                                                     registration.key)};
            if (const auto error{key->SignManagement(pop_hash, registration.vchPopSig)}; error != pqattest::SignError::OK) {
                throw JSONRPCError(RPC_MISC_ERROR,
                                   "Cannot sign the proof of possession: " + pqattest::SignErrorString(error));
            }
            UniValue ret{UniValue::VOBJ};
            ret.pushKV("registration", EncodeHex(registration));
            ret.pushKV("keyId", registration.key.GetId().ToString());
            ret.pushKV("startHeight", registration.key.StartHeight());
            if (registration.key.XmssHeight()) ret.pushKV("lastHeight", registration.key.LastHeight());
            return ret;
        },
    };
}

RPCHelpMan pqcl_authorize()
{
    return RPCHelpMan{
        "pqcl authorize",
        "Signs, with the attestation key that a masternode has in a slot, a transaction that replaces that key\n"
        "or empties the slot. The transaction comes from a wallet's \"protx pqcl_prepare_rotate\" or \"protx\n"
        "pqcl_prepare_exit\"; the key must be in this node's keystore. This is how a key is rotated or leaves\n"
        "once registration by operator key is frozen. Pass the result with the transaction to \"protx\n"
        "pqcl_submit\" on that wallet.\n"
        "The authorisation is for this transaction: it names the inputs that pay for it, the key that signs\n"
        "and since when that key holds the slot, and the last block height it is good for.\n"
        "Whoever holds the key says what it means to authorise, and nothing else is signed: once registration\n"
        "by operator key is frozen, a slot that was given to another key or emptied cannot be had back. A node\n"
        "may hold the keys of several slots, so an exit is stated with the key that leaves.\n"
        "An XMSS key signs this with its management key, which keeps no state.\n",
        {
            {"tx", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The prepared transaction"},
            {"action", RPCArg::Type::STR, RPCArg::Optional::NO,
             "What the transaction is to do: \"exit:<keyId>\" with the id of the key that leaves its slot, or\n"
             "\"rotate:<newKeyId>\" with the id of the key that is to replace the one in the slot. A replacement\n"
             "may name the masternode as well, \"rotate:<proTxHash>:<newKeyId>\", and has to if the new key is not\n"
             "in this node's keystore. A transaction that does anything else is refused."},
            {"force", RPCArg::Type::BOOL, RPCArg::Default{false},
             "Authorise a replacement by a key that is not in this node's keystore. Whoever holds that key holds\n"
             "the slot from then on. The action then names the masternode."},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR_HEX, "authorization", "The authorisation"},
                      {RPCResult::Type::STR, "type", "What was authorised: \"replacement\" or \"exit\""},
                      {RPCResult::Type::STR_HEX, "proTxHash", "The masternode"},
                      {RPCResult::Type::STR_HEX, "keyId", "The key that signed, which is the key in the slot"},
                      {RPCResult::Type::STR_HEX, "newKeyId", /*optional=*/true, "The key that replaces it"},
                      {RPCResult::Type::NUM, "expiryHeight", "Last block height the authorisation is good for"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "authorize \"tx\" \"rotate:<newKeyId>\"") +
                    HelpExampleCli("pqcl", "authorize \"tx\" \"exit:<keyId>\"") +
                    HelpExampleCli("pqcl", "authorize \"tx\" \"rotate:<proTxHash>:<newKeyId>\" true")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const ChainstateManager& chainman{EnsureChainman(node)};
            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[0].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
            }
            const CTransaction tx{mtx};
            const auto payload{tx.nType == TRANSACTION_PROVIDER_UPDATE_ATTESTATION ? GetTxPayload<CProUpAttTx>(tx)
                                                                                    : std::nullopt};
            if (!payload || payload->authType == CProUpAttTx::AUTH_OPERATOR) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "not an attestation key update that an attestation key authorises");
            }
            const bool is_exit{payload->authType == CProUpAttTx::AUTH_EXIT};
            const auto dmn{TipList(node).GetListedMN(payload->proTxHash)};
            if (!dmn) throw JSONRPCError(RPC_INVALID_PARAMETER, "masternode not found");
            const uint8_t scheme{payload->key.SchemeByte()};
            const auto* current{dmn->pdmnState->attKeys.Get(scheme)};
            if (current == nullptr) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "the masternode has no key of this scheme");
            }
            // What consensus will ask of the transaction, asked before a key signs for it
            if (current->GetId() != payload->authKeyId ||
                dmn->pdmnState->attKeys.SinceHeight(scheme) != payload->nAuthSince) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "the transaction was prepared for another key in the slot, or for an earlier time "
                                   "of this key in it; prepare it again");
            }
            if (is_exit && payload->key != *current) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "the key that leaves is not the key in the slot");
            }
            if (payload->inputsHash != CalcTxInputsHash(tx)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "the transaction does not name its own inputs");
            }
            // What the holder of the key means to authorise, and nothing else. A keystore may hold
            // the keys of several slots: an exit names the key that leaves. A successor of this
            // node's own stays with this node whichever slot it goes to, and is named by its id.
            // A key of somebody else's making takes the slot from the holder: the masternode is
            // named with it.
            const bool foreign{!is_exit && !EnsureKeyStore(node).Get(payload->key.GetId())};
            const std::string named{strprintf("rotate:%s:%s", payload->proTxHash.ToString(), payload->key.GetId().ToString())};
            const std::string does{is_exit ? "exit:" + current->GetId().ToString()
                                   : foreign ? named : "rotate:" + payload->key.GetId().ToString()};
            const std::string& stated{request.params[1].get_str()};
            if (stated != does && (is_exit || stated != named)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("the transaction is not what was to be authorised: its action is \"%s\"", does));
            }
            if (foreign && (request.params[2].isNull() || !request.params[2].get_bool())) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "the key that is to replace the one in the slot is not in this node's keystore: "
                                   "whoever holds it would hold the slot. Pass force=true to authorise it all the same");
            }
            const auto key{EnsureKeyStore(node).Get(current->GetId())};
            if (!key) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "the key in the slot is not in this node's keystore");
            }
            std::vector<uint8_t> sig;
            const uint256 auth_hash{payload->KeyAuthHash(pqattest::ChainId(chainman.GetConsensus()))};
            if (const auto error{key->SignManagement(auth_hash, sig)}; error != pqattest::SignError::OK) {
                throw JSONRPCError(RPC_MISC_ERROR, "Cannot sign the authorisation: " + pqattest::SignErrorString(error));
            }
            UniValue ret{UniValue::VOBJ};
            ret.pushKV("authorization", HexStr(sig));
            ret.pushKV("type", is_exit ? "exit" : "replacement");
            ret.pushKV("proTxHash", payload->proTxHash.ToString());
            ret.pushKV("keyId", current->GetId().ToString());
            if (!is_exit) ret.pushKV("newKeyId", payload->key.GetId().ToString());
            ret.pushKV("expiryHeight", payload->nAuthExpiry);
            return ret;
        },
    };
}

RPCHelpMan pqcl_txstatus()
{
    return RPCHelpMan{
        "pqcl txstatus",
        "Says whether an attestation key update (ProUpAttTx) took effect. A block can carry one that changes\n"
        "nothing: another transaction of the same block changed its slot, took its key or changed the operator\n"
        "key before it, or the block is the freeze block and emptied the slot. Such a block is valid and the\n"
        "fee is paid. Nodes do not keep two such transactions in their mempools, so it takes a block built\n"
        "another way; this command is how to find out.\n"
        "The answer is read off the masternode list before and after the block, not off the order of the\n"
        "block's transactions. So it is the same for two transactions of one block that carry the same key\n"
        "for the same slot (\"applied\" for both, though the first did it), and before the freeze an exit or\n"
        "a registration whose masternode leaves the list in the same block is reported as \"ignored\": the\n"
        "list after the block is the same whether it took effect first or not.\n"
        "The transaction is looked up in the mempool, in the block given, or with -txindex.\n",
        {
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction"},
            {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "The block the transaction is in"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR_HEX, "proTxHash", "The masternode"},
                      {RPCResult::Type::STR, "scheme", "The slot"},
                      {RPCResult::Type::STR_HEX, "keyId", "The key the transaction registers, or the key that leaves"},
                      {RPCResult::Type::NUM, "authType", "0 by the operator key, 1 by the key it replaces, 2 an exit"},
                      {RPCResult::Type::STR, "status",
                       "\"pending\" (in the mempool), \"applied\" (after the block the slot holds the key since "
                       "that block; for an exit: the slot held the key before the block and is empty after it, and "
                       "neither the freeze nor the masternode leaving the list emptied it), \"ignored\" (the block "
                       "carries the transaction and the slot is as if it did not), \"not-in-active-chain\""},
                      {RPCResult::Type::NUM, "height", /*optional=*/true, "Height of the block"},
                      {RPCResult::Type::STR_HEX, "blockHash", /*optional=*/true, "The block"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "txstatus \"txid\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            ChainstateManager& chainman{EnsureChainman(node)};
            const uint256 txid{ParseHashV(request.params[0], "txid")};
            const CBlockIndex* given{nullptr};
            if (!request.params[1].isNull()) {
                const uint256 block_hash{ParseHashV(request.params[1], "blockhash")};
                given = WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(block_hash));
                if (given == nullptr) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
            }
            uint256 block_hash;
            const CTransactionRef tx{node::GetTransaction(given, node.mempool.get(), txid, block_hash, chainman.m_blockman)};
            if (!tx) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "No such transaction in the mempool or the block given. "
                                                               "Name its block, or use -txindex");
            }
            const auto payload{tx->nType == CProUpAttTx::SPECIALTX_TYPE ? GetTxPayload<CProUpAttTx>(*tx) : std::nullopt};
            if (!payload) throw JSONRPCError(RPC_INVALID_PARAMETER, "Not an attestation key update");

            const uint8_t scheme{payload->key.SchemeByte()};
            UniValue ret{UniValue::VOBJ};
            ret.pushKV("proTxHash", payload->proTxHash.ToString());
            ret.pushKV("scheme", SchemeString(scheme));
            ret.pushKV("keyId", payload->key.GetId().ToString());
            ret.pushKV("authType", payload->authType);
            if (block_hash.IsNull()) {
                ret.pushKV("status", "pending");
                return ret;
            }
            LOCK(::cs_main);
            const CBlockIndex* const pindex{chainman.m_blockman.LookupBlockIndex(block_hash)};
            if (pindex == nullptr || pindex->pprev == nullptr || !chainman.ActiveChain().Contains(pindex)) {
                ret.pushKV("status", "not-in-active-chain");
                return ret;
            }
            // What the slot held before the block and holds after it
            auto& dmnman{*chainman.ActiveEvo().dmnman};
            const auto prev_list{dmnman.GetListForBlock(pindex->pprev)};
            const auto list{dmnman.GetListForBlock(pindex)};
            const auto slot = [&](const CDeterministicMNList& mn_list) -> std::pair<uint256, int32_t> {
                const auto dmn{mn_list.GetListedMN(payload->proTxHash)};
                const pqattest::CAttestationKey* const key{dmn ? dmn->pdmnState->attKeys.Get(scheme) : nullptr};
                return {key != nullptr ? key->GetId() : uint256{}, dmn ? dmn->pdmnState->attKeys.SinceHeight(scheme) : -1};
            };
            const auto before{slot(prev_list)};
            const auto after{slot(list)};
            bool applied;
            if (payload->authType == CProUpAttTx::AUTH_EXIT) {
                // The key was in the slot and the slot is empty, and not because the freeze block
                // emptied it before it looked at any transaction, or because the masternode left
                // the list with its keys (before the freeze: which of the two came first in the
                // block makes no difference to the list, and the exit is reported as ignored)
                const pqattest::Stages stages{pqattest::GetStages(pindex->pprev, chainman)};
                const bool voided_at_freeze{stages.freeze == pindex->nHeight &&
                                            before.second >=
                                                pindex->nHeight - chainman.GetConsensus().pqcl.freezeContestWindow};
                const bool left_with_keys{!stages.Frozen(pindex->nHeight) && prev_list.GetMN(payload->proTxHash) != nullptr &&
                                          list.GetMN(payload->proTxHash) == nullptr};
                applied = before.first == payload->key.GetId() && after.first.IsNull() && !voided_at_freeze &&
                          !left_with_keys;
            } else {
                applied = after == std::make_pair(payload->key.GetId(), int32_t{pindex->nHeight});
            }
            ret.pushKV("status", applied ? "applied" : "ignored");
            ret.pushKV("height", pindex->nHeight);
            ret.pushKV("blockHash", block_hash.ToString());
            return ret;
        },
    };
}

RPCHelpMan pqcl_quorum()
{
    return RPCHelpMan{
        "pqcl quorum",
        "Returns the attestation quorum of a block height on the active chain: the cycle it belongs to, the\n"
        "block its members were drawn from, and the members in signer-bitmap order with their keys.\n",
        {
            {"height", RPCArg::Type::NUM, RPCArg::DefaultHint{"tip height"},
             "A block height; up to eight blocks above the tip once a cycle's work block exists"},
            {"llmqType", RPCArg::Type::NUM, RPCArg::DefaultHint{"the ChainLock attestation quorum"},
             "Attestation quorum type"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "The quorum, as \"quorum info\" returns it", {}, /*skip_type_check=*/true},
        RPCExamples{HelpExampleCli("pqcl", "quorum")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const ChainstateManager& chainman{EnsureChainman(node)};
            const CBlockIndex* const tip{ActiveTip(node)};
            if (tip == nullptr) throw JSONRPCError(RPC_MISC_ERROR, "no chain");
            const int height{request.params[0].isNull() ? tip->nHeight : request.params[0].getInt<int>()};
            const Consensus::PQCLParams& pqcl{chainman.GetConsensus().pqcl};
            const Consensus::PQQuorumParams* params{&pqcl.chainlocks};
            if (!request.params[1].isNull()) {
                params = pqcl.GetQuorum(static_cast<Consensus::LLMQType>(request.params[1].getInt<uint8_t>()));
                if (params == nullptr)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "not an attestation quorum type of this chain");
            }
            if (!pqattest::GetStages(tip, chainman).Active(height)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "pqcl is not active at this height");
            }
            const auto quorum{EnsureManager(node).GetQuorum(*params, tip, height)};
            if (!quorum) throw JSONRPCError(RPC_INVALID_PARAMETER, "no quorum can be computed for this height");
            const CBlockIndex* const cycle_block{
                quorum->cycleHeight <= tip->nHeight ? tip->GetAncestor(quorum->cycleHeight) : nullptr};
            return QuorumToJson(*quorum, cycle_block);
        },
    };
}

UniValue CertToJson(const pqattest::CChainLockCert& cert, bool with_hex)
{
    UniValue obj{cert.ToJson()};
    if (with_hex) obj.pushKV("hex", EncodeHex(cert));
    return obj;
}

RPCHelpMan pqcl_getcert()
{
    return RPCHelpMan{
        "pqcl getcert",
        "Returns a ChainLock certificate: the best one, or the one stored for a height.\n",
        {
            {"height", RPCArg::Type::NUM, RPCArg::DefaultHint{"the best certificate"}, "Block height"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::NUM, "version", "Certificate version"},
                      {RPCResult::Type::STR, "scheme", "Signature scheme"},
                      {RPCResult::Type::NUM, "schemeId", "Scheme byte"},
                      {RPCResult::Type::NUM, "height", "Height of the certified block"},
                      {RPCResult::Type::STR_HEX, "blockHash", "Hash of the certified block"},
                      {RPCResult::Type::STR, "signers", "One character per quorum member, 1 for each that signed"},
                      {RPCResult::Type::NUM, "signerCount", "Number of signatures"},
                      {RPCResult::Type::STR_HEX, "hash", "Hash of the certificate"},
                      {RPCResult::Type::NUM, "size", "Serialized size in bytes"},
                      {RPCResult::Type::STR_HEX, "hex", "The serialized certificate"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "getcert")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            pqattest::Manager& manager{EnsureManager(node)};
            const auto cert{request.params[0].isNull() ? manager.GetBestCertificate()
                                                       : manager.GetCertificateForHeight(request.params[0].getInt<int>())};
            if (!cert) throw JSONRPCError(RPC_MISC_ERROR, "No certificate found");
            return CertToJson(*cert, /*with_hex=*/true);
        },
    };
}

pqattest::CChainLockCert ParseCert(const UniValue& param)
{
    auto cert{DecodeHex<pqattest::CChainLockCert>(param.get_str())};
    if (!cert) throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "certificate does not decode");
    return *cert;
}

RPCHelpMan pqcl_verifycert()
{
    return RPCHelpMan{
        "pqcl verifycert",
        "Verifies a ChainLock certificate against the quorum of its block without storing it.\n",
        {
            {"cert", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The serialized certificate"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::BOOL, "valid", "Whether every signature verifies and the threshold is met"},
                      {RPCResult::Type::STR, "error", /*optional=*/true, "Why not"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "verifycert \"hex\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            std::string error;
            const bool valid{EnsureManager(node).VerifyCertificate(ParseCert(request.params[0]), error)};
            UniValue ret{UniValue::VOBJ};
            ret.pushKV("valid", valid);
            if (!valid) ret.pushKV("error", error);
            return ret;
        },
    };
}

RPCHelpMan pqcl_submitcert()
{
    return RPCHelpMan{
        "pqcl submitcert",
        "Submits a ChainLock certificate as if a peer had sent it. If it is valid and above the best\n"
        "certificate it is stored, relayed and, where certificates are enforced, becomes the ChainLock.\n",
        {
            {"cert", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The serialized certificate"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::BOOL, "accepted", "Whether the certificate became the best certificate"},
                      {RPCResult::Type::STR, "reason", /*optional=*/true, "Why not"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "submitcert \"hex\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            std::string reason;
            auto result{EnsureManager(node).ProcessCertificate(/*from=*/-1, ParseCert(request.params[0]), &reason)};
            const bool accepted{!result.m_inventory.empty()};
            EnsurePeerman(node).PostProcessMessage(std::move(result));
            UniValue ret{UniValue::VOBJ};
            ret.pushKV("accepted", accepted);
            if (!accepted) ret.pushKV("reason", reason);
            return ret;
        },
    };
}

RPCHelpMan pqcl_sign()
{
    return RPCHelpMan{
        "pqcl sign",
        "Signs a request with one of this node's attestation keys: the hash of the network, a domain name\n"
        "chosen by the caller, a request id and a message hash. This is the attestation-key counterpart of\n"
        "\"quorum platformsign\": one signature by one masternode, with no quorum key share behind it.\n"
        "No domain can produce a ChainLock attestation or a key-management signature.\n"
        "Only stateless schemes (mldsa65) can sign here: an XMSS key has one leaf per block height and none\n"
        "for anything else.\n",
        {
            {"domain", RPCArg::Type::STR, RPCArg::Optional::NO, "What the signature is for, for example \"platform/vote\""},
            {"requestId", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Request id"},
            {"msgHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Message hash"},
            {"keyId", RPCArg::Type::STR_HEX, RPCArg::DefaultHint{"this node's only stateless key"}, "The key to sign with"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR_HEX, "keyId", "The key that signed"},
                      {RPCResult::Type::STR, "scheme", "Its scheme"},
                      {RPCResult::Type::STR_HEX, "signHash", "The hash that was signed"},
                      {RPCResult::Type::STR_HEX, "signature", "The signature"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "sign \"platform/vote\" \"requestId\" \"msgHash\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const std::string domain{request.params[0].get_str()};
            if (domain.empty() || domain.size() > 64)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "domain must be 1 to 64 characters");
            const uint256 request_id{ParseHashV(request.params[1], "requestId")};
            const uint256 msg_hash{ParseHashV(request.params[2], "msgHash")};
            std::shared_ptr<pqattest::SigningKey> key;
            if (!request.params[3].isNull()) {
                key = EnsureKey(node, request.params[3]);
            } else {
                for (const auto& candidate : EnsureKeyStore(node).All()) {
                    if (candidate->GetScheme() != pqattest::Scheme::MLDSA65) continue;
                    if (key)
                        throw JSONRPCError(RPC_INVALID_PARAMETER,
                                           "several stateless keys in the keystore: name one with keyId");
                    key = candidate;
                }
                if (!key)
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                                       "no stateless attestation key in this node's keystore");
            }
            const uint256 sign_hash{pqattest::DomainSignHash(pqattest::ChainId(EnsureChainman(node).GetConsensus()),
                                                             domain, request_id, msg_hash)};
            std::vector<uint8_t> sig;
            if (const auto error{key->SignDomain(sign_hash, sig)}; error != pqattest::SignError::OK) {
                throw JSONRPCError(RPC_MISC_ERROR, "Cannot sign: " + pqattest::SignErrorString(error));
            }
            UniValue ret{UniValue::VOBJ};
            ret.pushKV("keyId", key->GetId().ToString());
            ret.pushKV("scheme", std::string{pqattest::SchemeName(key->GetScheme())});
            ret.pushKV("signHash", sign_hash.ToString());
            ret.pushKV("signature", HexStr(sig));
            return ret;
        },
    };
}

RPCHelpMan pqcl_verifysig()
{
    return RPCHelpMan{
        "pqcl verifysig",
        "Verifies a \"pqcl sign\" signature against the stateless attestation key a masternode has registered at the "
        "tip.\n",
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The masternode"},
            {"domain", RPCArg::Type::STR, RPCArg::Optional::NO, "The domain that was signed for"},
            {"requestId", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Request id"},
            {"msgHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Message hash"},
            {"signature", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The signature"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "Whether the signature is valid"},
        RPCExamples{HelpExampleCli("pqcl", "verifysig \"proTxHash\" \"platform/vote\" \"requestId\" \"msgHash\" "
                                           "\"signature\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const auto dmn{TipList(node).GetMN(ParseHashV(request.params[0], "proTxHash"))};
            if (!dmn) throw JSONRPCError(RPC_INVALID_PARAMETER, "masternode not found");
            const auto* key{dmn->pdmnState->attKeys.Get(static_cast<uint8_t>(pqattest::Scheme::MLDSA65))};
            if (key == nullptr) return false;
            const uint256 sign_hash{pqattest::DomainSignHash(pqattest::ChainId(EnsureChainman(node).GetConsensus()),
                                                             request.params[1].get_str(),
                                                             ParseHashV(request.params[2], "requestId"),
                                                             ParseHashV(request.params[3], "msgHash"))};
            return pqattest::VerifyDomainSignature(*key, sign_hash, ParseHexV(request.params[4], "signature"));
        },
    };
}

/** The certificate named by `proof_hex` (serialized, or by hash from this node's store) for the block, if it is one. */
std::optional<pqattest::CChainLockCert> ResolveProof(const NodeContext& node, const uint256& block_hash, int height,
                                                     const std::string& proof_hex, bool& is_proof)
{
    is_proof = false;
    // A BLS signature is 96 bytes, or 64 of BLS24-509; in its place can stand a certificate or the hash of one.
    if (!IsHex(proof_hex) || proof_hex.size() == 2 * CBLSSignature::SerSize ||
        proof_hex.size() == 2 * CBLSSignature::Bls24SerSize) {
        return std::nullopt;
    }
    if (proof_hex.size() == 2 * uint256::size()) {
        is_proof = true;
        const uint256 proof_hash{uint256S(proof_hex)};
        pqattest::Manager& manager{EnsureManager(node)};
        auto cert{manager.GetCertificate(proof_hash)};
        if (!cert && height >= 0) cert = manager.GetCertificateForBlock(height, block_hash);
        if (!cert || cert->GetHash() != proof_hash) return std::nullopt;
        return *cert;
    }
    // What is neither is no proof: it is refused as a malformed signature always was
    auto cert{DecodeHex<pqattest::CChainLockCert>(proof_hex)};
    is_proof = cert.has_value();
    return cert;
}

const CRPCCommand COMMANDS[]{
    {"evo", &pqcl_help},         {"evo", &pqcl_status},     {"evo", &pqcl_keygen},     {"evo", &pqcl_listkeys},
    {"evo", &pqcl_registration}, {"evo", &pqcl_authorize},  {"evo", &pqcl_quorum},
    {"evo", &pqcl_getcert},      {"evo", &pqcl_verifycert}, {"evo", &pqcl_submitcert}, {"evo", &pqcl_sign},
    {"evo", &pqcl_verifysig},    {"evo", &pqcl_txstatus},
};

} // namespace

namespace pqattest {

std::vector<RPCResult> ChainLockProofHelp()
{
    return {
        {RPCResult::Type::STR, "proof_scheme", /*optional=*/true,
         "Only when the ChainLock is a certificate of masternode attestations: its signature scheme. \"signature\" is "
         "then all zero"},
        {RPCResult::Type::NUM, "proof_scheme_id", /*optional=*/true, "Scheme byte of the certificate"},
        {RPCResult::Type::STR_HEX, "proof_hash", /*optional=*/true, "Hash of the certificate"},
        {RPCResult::Type::STR_HEX, "proof", /*optional=*/true,
         "The serialized certificate; verifychainlock and submitchainlock accept it or its hash in place of a "
         "signature"},
    };
}

void AddChainLockProofFields(const NodeContext& node, const chainlock::ChainLockSig& lock, UniValue& result)
{
    if (lock.getSig().IsValid() || !node.pqcl_manager) return;
    const auto cert{node.pqcl_manager->GetCertificateForBlock(lock.getHeight(), lock.getBlockHash())};
    if (!cert) return;
    result.pushKV("proof_scheme", SchemeString(cert->scheme));
    result.pushKV("proof_scheme_id", cert->scheme);
    result.pushKV("proof_hash", cert->GetHash().ToString());
    result.pushKV("proof", EncodeHex(*cert));
}

std::optional<bool> VerifyChainLockProof(const NodeContext& node, const uint256& block_hash, int height,
                                         const std::string& proof_hex)
{
    bool is_proof{false};
    const auto cert{ResolveProof(node, block_hash, height, proof_hex, is_proof)};
    if (!is_proof) return std::nullopt;
    if (!cert || cert->blockHash != block_hash || (height >= 0 && cert->nHeight != height)) return false;
    std::string error;
    return EnsureManager(node).VerifyCertificate(*cert, error);
}

std::optional<int> SubmitChainLockProof(const NodeContext& node, const uint256& block_hash, int height,
                                        const std::string& proof_hex)
{
    bool is_proof{false};
    const auto cert{ResolveProof(node, block_hash, height, proof_hex, is_proof)};
    if (!is_proof) return std::nullopt;
    if (!cert || cert->blockHash != block_hash || cert->nHeight != height) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "invalid certificate");
    }
    pqattest::Manager& manager{EnsureManager(node)};
    const auto best{manager.GetBestCertificate()};
    if (!best || cert->nHeight > best->nHeight) {
        std::string reason;
        auto result{manager.ProcessCertificate(/*from=*/-1, *cert, &reason)};
        if (result.m_inventory.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "invalid certificate: " + reason);
        EnsurePeerman(node).PostProcessMessage(std::move(result));
    }
    CHECK_NONFATAL(node.chainlocks);
    return node.chainlocks->GetBestChainLock().getHeight();
}

bool PushFixedActivation(const CBlockIndex* blockindex, const Consensus::Params& params, UniValue& softforks)
{
    const int height{params.pqcl.activationHeight};
    if (height == Consensus::PQCLParams::NEVER) return false;
    UniValue rv{UniValue::VOBJ};
    rv.pushKV("type", "buried");
    // As for buried deployments: active from when the chain height is one below the activation height
    rv.pushKV("active", blockindex != nullptr && blockindex->nHeight + 1 >= height);
    rv.pushKV("height", height);
    softforks.pushKV("pqcl", rv);
    return true;
}

bool IsAttestationQuorumType(Consensus::LLMQType type)
{
    return Params().GetConsensus().pqcl.GetQuorum(type) != nullptr;
}

UniValue AttestationQuorumInfo(const NodeContext& node, Consensus::LLMQType type, const uint256& quorum_hash)
{
    const ChainstateManager& chainman{EnsureChainman(node)};
    const Consensus::PQQuorumParams* const params{chainman.GetConsensus().pqcl.GetQuorum(type)};
    CHECK_NONFATAL(params != nullptr);
    const CBlockIndex* const cycle_block{WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(quorum_hash))};
    if (cycle_block == nullptr || cycle_block->nHeight % params->cycleLength != 0 ||
        !pqattest::GetStages(cycle_block->pprev, chainman).Active(cycle_block->nHeight)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "quorum not found");
    }
    const auto quorum{EnsureManager(node).GetQuorum(*params, cycle_block, cycle_block->nHeight)};
    if (!quorum || !quorum->IsValid()) throw JSONRPCError(RPC_INVALID_PARAMETER, "quorum not found");
    UniValue ret{QuorumToJson(*quorum, cycle_block)};
    ret.pushKV("minedBlock", cycle_block->GetBlockHash().ToString());
    return ret;
}

void AppendAttestationQuorums(const NodeContext& node, const CBlockIndex* pindex, UniValue& result)
{
    if (pindex == nullptr || !node.pqcl_manager) return;
    const ChainstateManager& chainman{EnsureChainman(node)};
    const pqattest::Stages stages{pqattest::GetStages(pindex->pprev, chainman)};
    if (!stages.Active(pindex->nHeight)) return;
    const Consensus::PQCLParams& pqcl{chainman.GetConsensus().pqcl};
    for (const Consensus::PQQuorumParams* params : {&pqcl.chainlocks, &pqcl.platform}) {
        UniValue list{UniValue::VARR};
        int cycle_height{pqattest::CycleHeight(*params, pindex->nHeight)};
        for (int i = 0; i < params->activeCount && cycle_height >= 0 && stages.Active(cycle_height);
             ++i, cycle_height -= params->cycleLength) {
            const auto quorum{node.pqcl_manager->GetQuorum(*params, pindex, cycle_height)};
            if (!quorum || !quorum->IsValid()) continue;
            const CBlockIndex* const cycle_block{pindex->GetAncestor(cycle_height)};
            UniValue details{UniValue::VOBJ};
            details.pushKV("creationHeight", cycle_height);
            details.pushKV("minedBlockHash", cycle_block->GetBlockHash().ToString());
            details.pushKV("numValidMembers", static_cast<uint64_t>(quorum->members.size()));
            details.pushKV("healthRatio", "1.00");
            UniValue entry{UniValue::VOBJ};
            entry.pushKV(cycle_block->GetBlockHash().ToString(), details);
            list.push_back(entry);
        }
        result.pushKV(std::string{params->name}, list);
    }
}

} // namespace pqattest

void RegisterPQCLRPCCommands(CRPCTable& t)
{
    for (const auto& command : COMMANDS) {
        t.appendCommand(command.name, &command);
    }
}
