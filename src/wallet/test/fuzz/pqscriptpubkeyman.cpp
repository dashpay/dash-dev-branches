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

#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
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
        // Mostly the first few, where records meet each other, and the ends of what an index can be
        const uint32_t index{provider.ConsumeBool() ? provider.ConsumeIntegralInRange<uint32_t>(0, 4)
                                                    : provider.PickValueInArray<uint32_t>({PQ_MAX_KEY_INDEX - 1, PQ_MAX_KEY_INDEX, PQ_MAX_KEY_INDEX + 1,
                                                                                           std::numeric_limits<uint32_t>::max() - 1, std::numeric_limits<uint32_t>::max()})};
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

    const CScript script_sig{ConsumeScript(provider)};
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
        man.ObserveSpend(batch, info.script, script_sig);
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
    {
        // The scan that the wallet runs by itself: what it is told to do, and what it says it did
        const bool chain_has_it{provider.ConsumeBool()};
        const auto needs{man.ScanNeeds(provider.ConsumeIntegralInRange<int>(0, 1000), [&](int, const uint256&) { return chain_has_it; })};
        std::map<PQScriptPubKeyMan::KeyId, int> begun;
        std::set<PQScriptPubKeyMan::KeyId> lacking;
        for (const auto& need : needs) {
            assert(need.from >= 0 && need.to >= 0);
            assert(man.IsMine(need.script) == ISMINE_SPENDABLE);
            begun.emplace(need.id, provider.ConsumeBool() ? need.from : provider.ConsumeIntegralInRange<int>(0, 1000));
            if (provider.ConsumeBool()) lacking.insert(need.id);
        }
        const int end_height{provider.ConsumeIntegralInRange<int>(-1, 1000)};
        man.NoteScannedFor(begun, end_height, uint256{static_cast<uint8_t>(end_height & 0xff)});
        man.NoteScanLacksBlock(lacking, provider.ConsumeIntegralInRange<int>(0, 1000));
        const auto lacks{man.ScanLacksBlocks()};
        assert(!lacks || (lacks->first <= man.KeysWaitingForScan().size() && lacks->first <= lacking.size()));
        for (const auto& need : man.ScanNeeds(0, [](int, const uint256&) { return true; })) assert(!lacking.count(need.id));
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
