// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <script/script.h>
#include <common/args.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/util/setup_common.h>
#include <wallet/pqscriptpubkeyman.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <memory>
#include <optional>
#include <vector>

namespace wallet {
namespace {
const TestingSetup* g_setup;

void initialize_pq_wallet_records()
{
    static const auto testing_setup{MakeNoLogFileContext<const TestingSetup>()};
    g_setup = testing_setup.get();
    SetPQOutputsKnown(true);
}

/**
 * Records as a wallet file may hold them, loaded into a key manager that has no seed, and
 * then everything the wallet does with what was loaded.
 */
FUZZ_TARGET(pq_wallet_records, .init = initialize_pq_wallet_records)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    CWallet wallet{g_setup->m_node.chain.get(), "", CreateMockableWalletDatabase()};
    PQScriptPubKeyMan man{wallet, wallet.cs_wallet,
                          [](SecureVector&) { return false; },
                          [](const platformkeys::Path&, platformkeys::ExtKey256&) { return false; },
                          /*coin_type=*/1, /*keypool_size=*/2, gArgs.GetDataDirBase() / "pqpermits"};

    LIMITED_WHILE(provider.ConsumeBool(), 30)
    {
        const auto type{static_cast<PQAddressType>(provider.ConsumeIntegral<uint8_t>())};
        const uint32_t index{provider.ConsumeIntegralInRange<uint32_t>(0, 4)};
        CallOneOf(
            provider,
            [&] {
                if (const auto record{ConsumeDeserializable<PQKeyRecord>(provider)}) man.LoadKey(type, index, *record);
            },
            [&] {
                if (const auto state{ConsumeDeserializable<PQKeyState>(provider)}) man.LoadState(type, index, *state);
            },
            [&] { man.LoadNextIndex(type, provider.ConsumeIntegral<uint32_t>()); },
            [&] {
                if (const auto meta{ConsumeDeserializable<PQMeta>(provider)}) man.LoadMeta(*meta);
            },
            [&] {
                if (const auto used{ConsumeDeserializable<PQUsedState>(provider)}) man.LoadUsedState(type, index, provider.ConsumeIntegral<uint64_t>(), *used);
            },
            [&] {
                if (const auto permit{ConsumeDeserializable<PQStatefulPermit>(provider)}) man.LoadStatefulPermit(*permit);
            },
            [&] {
                if (const auto ended{ConsumeDeserializable<PQStatefulEnded>(provider)}) man.LoadStatefulEnded(*ended);
            });
    }
    if (provider.ConsumeBool()) {
        const int height{provider.ConsumeIntegralInRange<int>(-1, 1000)};
        man.SetChainPosition([height]() -> std::optional<std::pair<int, uint256>> {
            if (height < 0) return std::nullopt;
            return std::pair{height, uint256{static_cast<uint8_t>(height)}};
        });
    }
    man.FinishLoad(provider.ConsumeBool());
    if (provider.ConsumeBool()) (void)man.CommitLoad();
    if (provider.ConsumeBool()) man.SetSeedGeneratedHere(ConsumeUInt256(provider));

    // An input as a wallet is shown it: with a witness and the scriptSig that commits to it,
    // or without the witness, as a node that has dropped it has the transaction
    CTxIn spending_input;
    LIMITED_WHILE(provider.ConsumeBool(), 6)
    {
        spending_input.scriptWitness.stack.push_back(provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 700)));
    }
    spending_input.scriptSig = WitnessCommitmentScript(spending_input.scriptWitness);
    if (provider.ConsumeBool()) spending_input.scriptWitness.SetNull();
    for (const auto& info : man.ListAddresses()) {
        assert(man.IsMine(info.script) == ISMINE_SPENDABLE);
        const auto solving{man.GetSolvingProvider(info.script)};
        assert(solving);
        CTxDestination dest;
        assert(ExtractDestination(info.script, dest));
        std::vector<pqsig::LeafSpend> leaves;
        if (solving->GetPQLeafSpends(uint256{std::get<PQMerkleRoot>(dest)}, leaves)) {
            for (const pqsig::LeafSpend& leaf : leaves) {
                if (const auto keys{pqsig::ParseAllOfLeafScript(leaf.script)}) {
                    for (const auto& key : *keys) (void)solving->GetPQSignatureSize(key);
                }
            }
        }
        WalletBatch batch{wallet.GetDatabase()};
        man.ObserveSpend(batch, info.script, spending_input);
        (void)man.MarkUnusedAddresses(batch, info.script, std::nullopt);
        man.NotePaymentInBlock(info.script, provider.ConsumeIntegralInRange<int>(0, 1000));
    }
    {
        // What a node says it recorded, under a key that may be one of the wallet's
        pqsig::LedgerEntry seen;
        seen.pubkey = ConsumeRandomLengthByteVector(provider, 40);
        seen.state = provider.ConsumeIntegralInRange<uint64_t>(0, 300);
        seen.message = ConsumeUInt256(provider);
        seen.signature_id = ConsumeUInt256(provider);
        seen.second = provider.ConsumeBool();
        seen.sequence = provider.ConsumeIntegral<uint64_t>();
        (void)man.ObserveVerifiedSignature(seen);
    }
    (void)man.KeyScheme();
    {
        const auto waiting{man.KeysWaitingForScan()};
        (void)man.ScanFromHeight();
        (void)man.StatefulBirth();
        man.NoteScanned(waiting, provider.ConsumeIntegralInRange<int>(0, 1000), provider.ConsumeIntegralInRange<int>(0, 1000));
    }
    for (const PQAddressType type : PQ_ADDRESS_TYPES) {
        (void)man.PeekPQDestination(type);
        (void)man.GetNewPQDestination(type);
    }
    (void)man.TopUp();
    (void)man.EnableStateful(provider.ConsumeBool() ? PQ_STATEFUL_PROMISE : provider.ConsumeRandomLengthString(80));
    if (provider.ConsumeBool()) man.DisableStateful();
    (void)man.IsStatefulAllowed();
    (void)man.Warnings();
    (void)man.TakeAlerts();
    (void)man.ReusedScripts();
    (void)man.IsInUse();
    (void)man.GetScriptPubKeys();
}
} // namespace
} // namespace wallet
