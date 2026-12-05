// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/args.h>
#include <core_io.h>
#include <key_io.h>
#include <rpc/util.h>
#include <util/translation.h>
#include <wallet/pqscriptpubkeyman.h>
#include <wallet/rpc/util.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>

#include <univalue.h>

#include <algorithm>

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
    PQScriptPubKeyMan& man{EnsurePQScriptPubKeyMan(*pwallet)};
    // (no key is made, and so none is named to the node, where there is nothing to pay to it)
    if (!pwallet->GetPQChainState().active) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Post-quantum outputs are not active on this chain");
    }
    // A wallet whose keys are of an earlier derivation is told so also when none is missing
    if (!man.TopUpType(type, static_cast<unsigned int>(count), error) || !man.MayMakeAddresses(error)) {
        throw JSONRPCError(RPC_WALLET_ERROR, error.empty() ? "Failed to generate post-quantum keys" : error.original);
    }
    return UniValue::VNULL;
},
    };
}

RPCHelpMan pqsetstateful()
{
    return RPCHelpMan{"pqsetstateful",
        "\nTurns stateful SHRINCS signing on or off for this wallet. It is off unless turned on.\n"
        "A stateless SHRINCS signature is 5777 bytes. A stateful one is 548 bytes and up, and is made with\n"
        "a state of the key that must never be used twice: two signatures made with one state let whoever\n"
        "sees them forge a third, and take every coin at that address.\n"
        "\nTurning it on is a promise that only you can keep:\n"
        " - this wallet file is the only thing that will ever sign with this wallet's seed;\n"
        " - it will never be replaced by a copy of itself, of whatever age and however made (a backup,\n"
        "   a snapshot of the machine or of the disk, a synchronised folder);\n"
        " - nobody will make a wallet from its seed words while this one is in use.\n"
        "The wallet guards against what it can see: copies made with backupwallet or dash-wallet do not\n"
        "sign statefully, nor does a copy of the wallet file that is loaded in another data directory or\n"
        "after the original was used, and a signature that this wallet did not make ends stateful signing.\n"
        "It cannot see a copy of the whole data directory or of the machine. That is what the promise is for.\n"
        "\nIt can be turned on only in the session that created the wallet with a new seed, and it applies to\n"
        "the addresses made after that. Once it has ended, for whatever reason, it cannot start again in\n"
        "this wallet: the keys sign stateless from then on.\n"
        "\nThe SHRINCS addresses that are made before the next block sign with a state at once: this call fills\n"
        "the wallet's ready addresses up to as many as it keeps (-pqkeypool; what was ready before stays\n"
        "stateless), and pqkeypoolrefill right after it makes more. No copy\n"
        "of the wallet can have used those. An address made at a later block signs without a state until the\n"
        "wallet has looked through the chain since this call for it, because a copy could have used it first:\n"
        "pqgetwalletinfo says how many wait and from which height to run rescanblockchain. With -blockfilterindex\n"
        "the wallet does that itself each time it is loaded.\n",
        {
            {"stateful", RPCArg::Type::BOOL, RPCArg::Optional::NO, "Whether SHRINCS keys sign on their stateful path"},
            {"promise", RPCArg::Type::STR, RPCArg::Default{""}, "To turn it on, these words: \"" + PQ_STATEFUL_PROMISE + "\""},
        },
        RPCResult{RPCResult::Type::BOOL, "", "Whether the wallet signs statefully now"},
        RPCExamples{HelpExampleCli("pqsetstateful", "true \"" + PQ_STATEFUL_PROMISE + "\"") + HelpExampleCli("pqsetstateful", "false")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);
    PQScriptPubKeyMan& man{EnsurePQScriptPubKeyMan(*pwallet)};
    if (request.params[0].get_bool()) {
        if (!pwallet->GetPQChainState().active) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Post-quantum outputs are not active on this chain");
        }
        const bool was_allowed{man.IsStatefulAllowed()};
        const auto enabled{man.EnableStateful(request.params[1].isNull() ? "" : request.params[1].get_str())};
        if (!enabled) throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(enabled).original);
        if (!was_allowed) {
            // What is made now is what no copy of the wallet can have used
            bilingual_str unused_error;
            const int64_t keypool{std::clamp<int64_t>(gArgs.GetIntArg("-pqkeypool", DEFAULT_PQ_KEYPOOL_SIZE), 1, 1000)};
            man.TopUpType(PQAddressType::SHRINCS, static_cast<unsigned int>(keypool), unused_error);
        }
    } else {
        man.DisableStateful();
    }
    return man.IsStatefulAllowed();
},
    };
}

RPCHelpMan pqsweepreused()
{
    return RPCHelpMan{"pqsweepreused",
        "\nMoves the coins of every address whose SHRINCS key signed two different messages with one state\n"
        "to a new address of this wallet. Such a key lets whoever saw both signatures forge more.\n"
        "The wallet does this by itself when it finds such a key and is unlocked (see -pqsweepreused).\n"
        "Needs the wallet unlocked.\n",
        {},
        RPCResult{RPCResult::Type::ARR, "", "The transactions sent", {{RPCResult::Type::STR_HEX, "txid", ""}}},
        RPCExamples{HelpExampleCli("pqsweepreused", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    pwallet->BlockUntilSyncedToCurrentChain();
    const auto swept{SweepReusedPQCoins(*pwallet)};
    if (!swept) throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(swept).original);
    UniValue result(UniValue::VARR);
    for (const uint256& txid : *swept) result.push_back(txid.GetHex());
    return result;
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
                {RPCResult::Type::BOOL, "stateful_allowed", /*optional=*/true, "Whether SHRINCS keys that have states left sign on their stateful path. Off unless turned on with pqsetstateful"},
                {RPCResult::Type::STR, "stateful_ended", /*optional=*/true, "Why stateful signing ended in this wallet, if it did. It cannot start again"},
                {RPCResult::Type::STR, "stateful_waiting", /*optional=*/true, "Why SHRINCS keys sign on the stateless path for now although stateful signing is allowed: what the wallet waits for"},
                {RPCResult::Type::NUM, "stateful_scan_waiting", /*optional=*/true, "How many addresses were made after stateful signing was turned on and sign on the stateless path until the chain since then has been looked through for them: another copy of the wallet could have used them first"},
                {RPCResult::Type::NUM, "stateful_scan_from", /*optional=*/true, "The height to give rescanblockchain for those addresses. With -blockfilterindex the wallet does this itself when it is loaded"},
                {RPCResult::Type::NUM, "stateful_scan_lacks_block", /*optional=*/true, "How many of those addresses the wallet cannot look through the chain for on this node, which has pruned a block that may pay them. They stay on the stateless path, and the wallet does not try again while it is loaded here"},
                {RPCResult::Type::NUM, "stateful_scan_pruned_height", /*optional=*/true, "The lowest such block"},
                {RPCResult::Type::NUM, "key_scheme", /*optional=*/true, "The version of the derivation of this wallet's post-quantum keys from its seed, also one that this version does not know (see warnings). Absent while a wallet whose records an earlier version wrote has not been unlocked, and for such records of a seed that the wallet does not hold"},
                {RPCResult::Type::STR, "cannot_sign", /*optional=*/true, "If this version cannot sign for the coins at this wallet's post-quantum addresses: why. They are not spendable and are not chosen for a payment"},
                {RPCResult::Type::BOOL, "key_scheme_makes_addresses", /*optional=*/true, "Whether this version makes and hands out addresses in this wallet. Not for an earlier derivation, where it signs for the addresses there are so that the coins can be moved to another wallet, and not when the wallet's seed was replaced since its post-quantum addresses were made"},
                {RPCResult::Type::ARR, "warnings", /*optional=*/true, "What needs attention", {{RPCResult::Type::STR, "", ""}}},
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
                        {RPCResult::Type::BOOL, "shrincs_waits_for_scan", /*optional=*/true, "The address signs on the stateless path until the chain has been looked through for it (stateful_scan_from)"},
                        {RPCResult::Type::BOOL, "shrincs_reused", /*optional=*/true, "Two messages were signed with one state of this address's key, or another wallet signs with the key and may have done that: its coins are not safe here"},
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
    if (const auto ended{man->GetStatefulEnded()}) result.pushKV("stateful_ended", ended->reason);
    if (const std::string waiting{man->StatefulWaitingReason()}; !waiting.empty()) result.pushKV("stateful_waiting", waiting);
    if (const auto scan_from{pwallet->PQStatefulScanStart()}) {
        result.pushKV("stateful_scan_waiting", static_cast<uint64_t>(man->KeysWaitingForScan().size()));
        result.pushKV("stateful_scan_from", *scan_from);
        if (const auto lacking{man->ScanLacksBlocks()}) {
            result.pushKV("stateful_scan_lacks_block", static_cast<uint64_t>(lacking->first));
            result.pushKV("stateful_scan_pruned_height", lacking->second);
        }
    }
    const auto cannot_sign{man->CannotSignReason()};
    if (const auto scheme{man->KeyScheme()}; scheme && *scheme != PQKeyScheme::UNKNOWN) {
        // Records without a number, of a seed that the wallet does not hold, are of a scheme
        // that cannot be told: none is named
        const bool told{!cannot_sign || man->RecordedSchemeNumber() != static_cast<uint8_t>(PQKeyScheme::UNKNOWN)};
        if (told) result.pushKV("key_scheme", static_cast<int>(*scheme));
        bilingual_str why_not;
        result.pushKV("key_scheme_makes_addresses", man->MayMakeAddresses(why_not));
    } else if (scheme) {
        // A number this version does not know: it is said, with what follows from it
        result.pushKV("key_scheme", static_cast<int>(*CHECK_NONFATAL(man->RecordedSchemeNumber())));
        result.pushKV("key_scheme_makes_addresses", false);
    }
    if (cannot_sign) result.pushKV("cannot_sign", *cannot_sign);
    UniValue warnings(UniValue::VARR);
    for (const std::string& warning : man->Warnings()) warnings.push_back(warning);
    result.pushKV("warnings", warnings);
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
            if (info.waits_for_scan) entry.pushKV("shrincs_waits_for_scan", true);
            if (info.reused) entry.pushKV("shrincs_reused", true);
            list.push_back(entry);
        }
        result.pushKV("addresses", list);
    }
    return result;
},
    };
}

} // namespace wallet
