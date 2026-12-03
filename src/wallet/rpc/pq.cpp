// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <core_io.h>
#include <key_io.h>
#include <rpc/util.h>
#include <util/translation.h>
#include <wallet/pqscriptpubkeyman.h>
#include <wallet/rpc/util.h>
#include <wallet/wallet.h>

#include <univalue.h>

namespace wallet {
namespace {
PQScriptPubKeyMan& EnsurePQScriptPubKeyMan(CWallet& wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    PQScriptPubKeyMan* man{wallet.GetPQScriptPubKeyMan()};
    if (!man) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Post-quantum addresses need a descriptor wallet with private keys");
    }
    return *man;
}

PQAddressType ParseTypeParam(const UniValue& value)
{
    if (value.isNull()) return PQAddressType::SHRINCS;
    const auto type = ParsePQAddressType(value.get_str());
    if (!type) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Unknown post-quantum address type '%s'", value.get_str()));
    }
    return *type;
}

const std::string TYPE_HELP{
    "\"shrincs\": a SHRINCS key. \"slhdsa\": an SLH-DSA-SHA2-128s key. \"hybrid\": a secp256k1 key and a SHRINCS key, "
    "which both sign every spend. \"fallback\": a secp256k1 key that signs alone until the retirement of ECDSA is "
    "scheduled, and a SHRINCS key that signs alone from then on"};
} // namespace

RPCHelpMan pqgetnewaddress()
{
    return RPCHelpMan{"pqgetnewaddress",
        "\nReturns a new post-quantum Dash address for receiving payments.\n"
        "Its keys are derived from the wallet seed. Making one needs the wallet unlocked unless an unused\n"
        "address of that type is ready (see pqkeypoolrefill).\n"
        "Fails while post-quantum outputs are not active on the chain, as anyone could spend such an output.\n",
        {
            {"label", RPCArg::Type::STR, RPCArg::Default{""}, "The label for the address"},
            {"address_type", RPCArg::Type::STR, RPCArg::Default{"shrincs"}, TYPE_HELP},
        },
        RPCResult{RPCResult::Type::STR, "address", "The new post-quantum Dash address"},
        RPCExamples{HelpExampleCli("pqgetnewaddress", "") + HelpExampleCli("pqgetnewaddress", "\"\" hybrid")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);
    const std::string label{LabelFromValue(request.params[0])};
    const PQAddressType type{ParseTypeParam(request.params[1])};
    PQScriptPubKeyMan& man{EnsurePQScriptPubKeyMan(*pwallet)};
    pwallet->RefreshPQChainState();
    if (!pwallet->GetPQChainState().active) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Post-quantum outputs are not active on this chain");
    }
    const auto dest = man.GetNewPQDestination(type);
    if (!dest) throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(dest).original);
    pwallet->SetAddressBook(*dest, label, AddressPurpose::RECEIVE);
    return EncodeDestination(*dest);
},
    };
}

RPCHelpMan pqkeypoolrefill()
{
    return RPCHelpMan{"pqkeypoolrefill",
        "\nMakes post-quantum addresses of one type ready ahead of their use. Needs the wallet unlocked.\n"
        "A wallet restored from its seed finds its earlier post-quantum addresses this way: refill each\n"
        "type that was in use with at least as many addresses as were handed out, then rescan.\n",
        {
            {"address_type", RPCArg::Type::STR, RPCArg::Default{"shrincs"}, TYPE_HELP},
            {"count", RPCArg::Type::NUM, RPCArg::Default{DEFAULT_PQ_KEYPOOL_SIZE}, "How many unused addresses to have ready"},
        },
        RPCResult{RPCResult::Type::NONE, "", ""},
        RPCExamples{HelpExampleCli("pqkeypoolrefill", "shrincs 20")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);
    const PQAddressType type{ParseTypeParam(request.params[0])};
    const int64_t count{request.params[1].isNull() ? DEFAULT_PQ_KEYPOOL_SIZE : request.params[1].getInt<int64_t>()};
    if (count < 1 || count > 10000) throw JSONRPCError(RPC_INVALID_PARAMETER, "count must be between 1 and 10000");
    EnsureWalletIsUnlocked(*pwallet);
    bilingual_str error;
    if (!EnsurePQScriptPubKeyMan(*pwallet).TopUpType(type, static_cast<unsigned int>(count), error)) {
        throw JSONRPCError(RPC_WALLET_ERROR, error.empty() ? "Failed to generate post-quantum keys" : error.original);
    }
    return UniValue::VNULL;
},
    };
}

RPCHelpMan pqsetstateful()
{
    return RPCHelpMan{"pqsetstateful",
        "\nAllows or forbids the stateful path of this wallet's SHRINCS keys.\n"
        "A stateful signature is 548 bytes and up, a stateless one 5777 bytes. Signing twice from one state\n"
        "lets an observer forge, which happens when two copies of a wallet sign independently. A wallet\n"
        "whose seed was generated in this file allows the stateful path by default; a wallet created from\n"
        "an existing seed and a wallet file restored from a backup do not.\n"
        "Only allow it if no other wallet, device or copy of this file uses this seed for post-quantum\n"
        "addresses. Forbidding it uses up the remaining states of the existing keys for good.\n",
        {
            {"allow", RPCArg::Type::BOOL, RPCArg::Optional::NO, "Whether SHRINCS keys may sign on their stateful path"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "The setting now in effect"},
        RPCExamples{HelpExampleCli("pqsetstateful", "false")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);
    PQScriptPubKeyMan& man{EnsurePQScriptPubKeyMan(*pwallet)};
    if (!man.SetStatefulAllowed(request.params[0].get_bool())) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Failed to write to the wallet database");
    }
    return man.IsStatefulAllowed();
},
    };
}

RPCHelpMan pqgetwalletinfo()
{
    return RPCHelpMan{"pqgetwalletinfo",
        "\nReturns the state of this wallet's post-quantum addresses.\n",
        {
            {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "List every address with its SHRINCS state"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "supported", "Whether this wallet can have post-quantum addresses"},
                {RPCResult::Type::BOOL, "active", /*optional=*/true, "Whether post-quantum outputs are active on the chain"},
                {RPCResult::Type::BOOL, "retirement_scheduled", /*optional=*/true, "Whether the retirement of ECDSA has been started"},
                {RPCResult::Type::BOOL, "ecdsa_retired", /*optional=*/true, "Whether spends that rest on ECDSA alone are invalid"},
                {RPCResult::Type::BOOL, "stateful_allowed", /*optional=*/true, "Whether SHRINCS keys may sign on their stateful path"},
                {RPCResult::Type::BOOL, "change_is_post_quantum", /*optional=*/true, "Whether change goes to a post-quantum address"},
                {RPCResult::Type::OBJ_DYN, "types", /*optional=*/true, "Per address type",
                {
                    {RPCResult::Type::OBJ, "type", "",
                    {
                        {RPCResult::Type::NUM, "handed_out", "Addresses handed out"},
                        {RPCResult::Type::NUM, "ready", "Unused addresses ready"},
                    }},
                }},
                {RPCResult::Type::ARR, "addresses", /*optional=*/true, "With verbose",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "address", ""},
                        {RPCResult::Type::STR, "type", ""},
                        {RPCResult::Type::NUM, "index", ""},
                        {RPCResult::Type::BOOL, "handed_out", ""},
                        {RPCResult::Type::NUM, "shrincs_state", /*optional=*/true, "Stateful signatures issued, or possibly issued"},
                        {RPCResult::Type::NUM, "shrincs_stateful_left", /*optional=*/true, "Stateful signatures left. 0: the next signature is stateless"},
                    }},
                }},
            }},
        RPCExamples{HelpExampleCli("pqgetwalletinfo", "") + HelpExampleCli("pqgetwalletinfo", "true")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);
    UniValue result(UniValue::VOBJ);
    PQScriptPubKeyMan* man{pwallet->GetPQScriptPubKeyMan()};
    result.pushKV("supported", man != nullptr);
    if (!man) return result;

    pwallet->RefreshPQChainState();
    const PQChainState chain_state{pwallet->GetPQChainState()};
    result.pushKV("active", chain_state.active);
    result.pushKV("retirement_scheduled", chain_state.retirement_scheduled);
    result.pushKV("ecdsa_retired", chain_state.ecdsa_retired);
    result.pushKV("stateful_allowed", man->IsStatefulAllowed());
    result.pushKV("change_is_post_quantum", pwallet->WantsPQChange());

    const auto addresses = man->ListAddresses();
    UniValue types(UniValue::VOBJ);
    for (const PQAddressType type : PQ_ADDRESS_TYPES) {
        int64_t handed_out{0}, ready{0};
        for (const auto& info : addresses) {
            if (info.type != type) continue;
            (info.handed_out ? handed_out : ready) += 1;
        }
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("handed_out", handed_out);
        entry.pushKV("ready", ready);
        types.pushKV(FormatPQAddressType(type), entry);
    }
    result.pushKV("types", types);

    if (!request.params[0].isNull() && request.params[0].get_bool()) {
        UniValue list(UniValue::VARR);
        for (const auto& info : addresses) {
            UniValue entry(UniValue::VOBJ);
            CTxDestination dest;
            ExtractDestination(info.script, dest);
            entry.pushKV("address", EncodeDestination(dest));
            entry.pushKV("type", FormatPQAddressType(info.type));
            entry.pushKV("index", info.index);
            entry.pushKV("handed_out", info.handed_out);
            if (info.state_next) entry.pushKV("shrincs_state", *info.state_next);
            if (info.stateful_left) entry.pushKV("shrincs_stateful_left", *info.stateful_left);
            list.push_back(entry);
        }
        result.pushKV("addresses", list);
    }
    return result;
},
    };
}

} // namespace wallet
