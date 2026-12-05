// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/common.h>
#include <pqsig/ledger.h>
#include <pqsig/pqsig.h>
#include <pqsig/shrincs.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <undo.h>
#include <util/fs.h>
#include <validation.h>
#include <validationinterface.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <condition_variable>
#include <cstdio>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace {
constexpr uint64_t STATES{6};
//! A signature for each of the first states, and behind them one that no state is read from.
//! Of a signature the ledger reads the state and nothing else.
std::vector<std::vector<uint8_t>> g_signatures;

std::vector<uint8_t> KeyOf(uint32_t which)
{
    std::vector<uint8_t> key(1 + shrincs::PUBKEY_SIZE, 0);
    key[0] = pqsig::KEY_TYPE_SHRINCS;
    key[1] = static_cast<uint8_t>(which);
    key[2] = static_cast<uint8_t>(which >> 8);
    key[3] = static_cast<uint8_t>(which >> 16);
    return key;
}

/** What the ledger has to hold after what was done to it. */
struct Model {
    struct Change {
        uint32_t key;
        uint64_t state;
        uint8_t message;
        bool second;
    };
    std::set<uint32_t> named;
    //! For a key and state: the first message and, if there is one, the second
    std::map<std::pair<uint32_t, uint64_t>, std::pair<uint8_t, std::optional<uint8_t>>> states;
    std::vector<Change> changes;

    //! A name is for good
    void Name(uint32_t key) { named.insert(key); }
    bool Note(uint32_t key, size_t signature, uint8_t message)
    {
        if (named.count(key) == 0 || signature >= STATES) return false;
        const auto [it, is_new]{states.try_emplace({key, signature}, message, std::nullopt)};
        if (is_new) {
            changes.push_back({key, signature, message, false});
            return true;
        }
        if (it->second.first == message || it->second.second) return false;
        it->second.second = message;
        changes.push_back({key, signature, message, true});
        return true;
    }
    void Check(const std::vector<pqsig::LedgerEntry>& entries, size_t from) const
    {
        assert(entries.size() == changes.size() - from);
        for (size_t i = 0; i < entries.size(); ++i) {
            const Change& change{changes[from + i]};
            assert(entries[i].pubkey == KeyOf(change.key));
            assert(entries[i].state == change.state);
            assert(entries[i].message == uint256{change.message});
            assert(entries[i].second == change.second);
            assert(i == 0 || entries[i].sequence > entries[i - 1].sequence);
        }
    }
};

pqsig::VerifiedStatefulSignature Verified(uint32_t key, size_t signature, uint8_t message, uint8_t id)
{
    pqsig::VerifiedStatefulSignature verified;
    verified.pubkey = KeyOf(key);
    verified.signature = g_signatures.at(signature);
    verified.message = uint256{message};
    verified.id = uint256{id};
    return verified;
}

struct Reader final : CValidationInterface {
    std::mutex mutex;
    std::condition_variable released;
    bool held{false};
    int notices{0};
    void PQSignatureLedgerChanged() override
    {
        std::unique_lock lock{mutex};
        released.wait(lock, [&] { return !held; });
        ++notices;
    }
    void Hold(bool hold)
    {
        {
            const std::lock_guard lock{mutex};
            held = hold;
        }
        released.notify_all();
    }
};
} // namespace

const ChainTestingSetup* g_setup;

void initialize_pq_ledger()
{
    static const auto testing_setup = MakeNoLogFileContext<const ChainTestingSetup>();
    g_setup = testing_setup.get();
    const std::vector<uint8_t> seed(shrincs::SEED_SIZE, 5);
    shrincs::SecKey seckey;
    shrincs::PubKey pubkey;
    const bool made{shrincs::KeyGen(seed, shrincs::SHAPE_UNBALANCED, /*depth=*/8, seckey, pubkey)};
    assert(made);
    const uint256 message{1};
    for (uint64_t state = 0; state < STATES; ++state) {
        std::vector<uint8_t> signature;
        const bool is_signed{pqsig::SignTyped(pqsig::KEY_TYPE_SHRINCS, seckey, state, std::array<uint8_t, 16>{}, message, signature)};
        assert(is_signed);
        assert(shrincs::StateCounterFromSignature(signature, pqsig::SignatureLedger::SHAPE, pqsig::SignatureLedger::DEPTH) == state);
        g_signatures.push_back(std::move(signature));
    }
    g_signatures.emplace_back(700, 0xff);
    assert(!shrincs::StateCounterFromSignature(g_signatures.back(), pqsig::SignatureLedger::SHAPE, pqsig::SignatureLedger::DEPTH));
}

FUZZ_TARGET(pq_signature_ledger, .init = initialize_pq_ledger)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    // Kept in a file or not: the ledger holds the same, also when the node that keeps it has
    // stopped and started, with whatever a crash left at the end of the file
    const fs::path file{g_setup->m_args.GetDataDirBase() / "fuzzed_pq_signature_ledger.dat"};
    fs::remove(file);
    const bool kept_in_a_file{provider.ConsumeBool()};
    auto ledger{std::make_unique<pqsig::SignatureLedger>(provider.ConsumeIntegral<uint64_t>(), provider.ConsumeIntegral<uint64_t>())};
    if (kept_in_a_file) assert(!ledger->KeepIn(file));
    Model model;
    //! Keys named in one go, to make the table of tags grow: [10000, 10000 + many)
    uint32_t many{0};
    LIMITED_WHILE(provider.ConsumeBool(), 2000)
    {
        const uint32_t key{provider.ConsumeIntegralInRange<uint32_t>(0, 23)};
        switch (provider.ConsumeIntegralInRange<int>(0, 5)) {
        case 0:
            assert(ledger->Name({KeyOf(key)}));
            model.Name(key);
            break;
        case 1: {
            if (!kept_in_a_file) break;
            // The process ends, perhaps in the middle of a record, and another takes the file up
            ledger.reset();
            // (of a kind that is no record's, so that it cannot be one that was written whole)
            std::vector<uint8_t> cut_short{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 300))};
            if (!cut_short.empty()) cut_short[0] = 0xff;
            if (!cut_short.empty() && fs::exists(file)) {
                FILE* const appended{fsbridge::fopen(file, "ab")};
                assert(appended != nullptr && fwrite(cut_short.data(), 1, cut_short.size(), appended) == cut_short.size());
                fclose(appended);
            }
            ledger = std::make_unique<pqsig::SignatureLedger>(provider.ConsumeIntegral<uint64_t>(), provider.ConsumeIntegral<uint64_t>());
            assert(!ledger->KeepIn(file));
            break;
        }
        case 2: {
            if (many != 0) break;
            many = provider.ConsumeIntegralInRange<uint32_t>(1, 40000);
            std::vector<std::vector<uint8_t>> keys;
            for (uint32_t i = 0; i < many; ++i) {
                keys.push_back(KeyOf(10000 + i));
                model.Name(10000 + i);
            }
            assert(ledger->Name(keys));
            // A table that is at most half full, and no smaller than every node's
            assert(ledger->TagSlots() >= 2 * ledger->NamedKeys() && ledger->TagSlots() >= 4 * 8192);
            break;
        }
        case 3: {
            // Under a key of the many, or just beyond them, which nobody named
            const uint32_t beyond{10000 + provider.ConsumeIntegralInRange<uint32_t>(0, 80000)};
            const size_t signature{provider.ConsumeIntegralInRange<size_t>(0, STATES)};
            const uint8_t message{provider.ConsumeIntegralInRange<uint8_t>(0, 3)};
            assert(ledger->Note(Verified(beyond, signature, message, provider.ConsumeIntegral<uint8_t>())) == model.Note(beyond, signature, message));
            break;
        }
        default: {
            const size_t signature{provider.ConsumeIntegralInRange<size_t>(0, STATES)};
            const uint8_t message{provider.ConsumeIntegralInRange<uint8_t>(0, 3)};
            assert(ledger->Note(Verified(key, signature, message, provider.ConsumeIntegral<uint8_t>())) == model.Note(key, signature, message));
            break;
        }
        }
        assert(!ledger->FailedToKeep());
        assert(ledger->NamedKeys() == model.named.size());
        assert(ledger->Entries() == model.changes.size());
        // Whoever read up to some change reads from there exactly what came after it
        const auto all{ledger->Since(0)};
        model.Check(all, 0);
        if (!all.empty()) {
            const size_t read{provider.ConsumeIntegralInRange<size_t>(1, all.size())};
            model.Check(ledger->Since(all[read - 1].sequence), read);
        }
    }
    ledger.reset();
    fs::remove(file);
}

FUZZ_TARGET(pq_signature_ledger_file, .init = initialize_pq_ledger)
{
    // Whatever a file holds: it is taken up or refused, and a ledger that took it up keeps
    // what it then records where a second one finds the same
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const fs::path file{g_setup->m_args.GetDataDirBase() / "fuzzed_pq_signature_ledger_file.dat"};
    {
        const std::vector<uint8_t> content{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 4096))};
        FILE* const written{fsbridge::fopen(file, "wb")};
        assert(written != nullptr && fwrite(content.data(), 1, content.size(), written) == content.size());
        fclose(written);
    }
    std::vector<pqsig::LedgerEntry> before;
    size_t keys_before{0};
    {
        pqsig::SignatureLedger ledger{1, 2};
        if (ledger.KeepIn(file)) {
            // Refused: nothing of the file is in it, and nothing it records goes there
            assert(ledger.NamedKeys() == 0 && ledger.Entries() == 0);
            assert(ledger.Name({KeyOf(1)}) && ledger.Note(Verified(1, 0, 1, 1)) && !ledger.FailedToKeep());
            fs::remove(file);
            return;
        }
        assert(ledger.Name({KeyOf(1)}));
        ledger.Note(Verified(1, provider.ConsumeIntegralInRange<size_t>(0, STATES), provider.ConsumeIntegralInRange<uint8_t>(0, 3), 1));
        assert(!ledger.FailedToKeep());
        before = ledger.Since(0);
        keys_before = ledger.NamedKeys();
    }
    pqsig::SignatureLedger again{3, 4};
    assert(!again.KeepIn(file));
    const auto after{again.Since(0)};
    assert(again.NamedKeys() == keys_before && after.size() == before.size());
    for (size_t i = 0; i < after.size(); ++i) {
        assert(after[i].pubkey == before[i].pubkey && after[i].state == before[i].state && after[i].message == before[i].message &&
               after[i].signature_id == before[i].signature_id && after[i].second == before[i].second);
    }
    fs::remove(file);
}

FUZZ_TARGET(pq_signature_channel, .init = initialize_pq_ledger)
{
    // The same through the node's signals, with a listener that is told and can be kept busy:
    // whatever is verified while it is, it reads afterwards, and it is told only of changes
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const auto reader{std::make_shared<Reader>()};
    RegisterSharedValidationInterface(reader);
    Model model;
    bool held{false};
    size_t changes_since_drain{0};
    const auto drain{[&] {
        reader->Hold(false);
        held = false;
        SyncWithPQSignaturesQueue();
        const std::lock_guard lock{reader->mutex};
        assert((reader->notices == 0) == (changes_since_drain == 0));
        assert(static_cast<size_t>(reader->notices) <= changes_since_drain);
        reader->notices = 0;
        changes_since_drain = 0;
        model.Check(GetMainSignals().PQSignatureLedgerSince(0), 0);
    }};
    LIMITED_WHILE(provider.ConsumeBool(), 1000)
    {
        const uint32_t key{provider.ConsumeIntegralInRange<uint32_t>(0, 15)};
        switch (provider.ConsumeIntegralInRange<int>(0, 5)) {
        case 0:
        case 1:
            assert(GetMainSignals().NamePQStatefulKeys({KeyOf(key)}));
            model.Name(key);
            break;
        case 2:
            if (!held) {
                // (the listener is idle: the next notice finds it busy)
                reader->Hold(true);
                held = true;
            }
            break;
        case 3:
            drain();
            break;
        default: {
            std::vector<pqsig::VerifiedStatefulSignature> batch;
            const size_t count{provider.ConsumeIntegralInRange<size_t>(1, 8)};
            for (size_t i = 0; i < count; ++i) {
                const uint32_t of{provider.ConsumeIntegralInRange<uint32_t>(0, 15)};
                const size_t signature{provider.ConsumeIntegralInRange<size_t>(0, STATES)};
                const uint8_t message{provider.ConsumeIntegralInRange<uint8_t>(0, 3)};
                batch.push_back(Verified(of, signature, message, provider.ConsumeIntegral<uint8_t>()));
                changes_since_drain += model.Note(of, signature, message);
            }
            assert(GetMainSignals().PQStatefulSignaturesVerified(batch));
            break;
        }
        }
    }
    drain();
    UnregisterSharedValidationInterface(reader);
    SyncWithValidationInterfaceQueue();
    // (the ledger is the node's, and a name is for good: the next run gets a node that has none)
    GetMainSignals().FlushBackgroundCallbacks();
    GetMainSignals().UnregisterBackgroundSignalScheduler();
    GetMainSignals().RegisterBackgroundSignalScheduler(*g_setup->m_node.scheduler);
    assert(GetMainSignals().PQSignatureLedgerSince(0).empty());
}

FUZZ_TARGET(pq_recently_spent_of_block)
{
    // What is kept of a block's spent outputs: every output of the transactions that spend a
    // post-quantum output and none with a script over 201 bytes, the ones with the fewest
    // bytes first, within the bound
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    CBlock block;
    CBlockUndo undo;
    block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
    size_t long_scripts_left{1'000'000};
    LIMITED_WHILE(provider.ConsumeBool(), 400)
    {
        CMutableTransaction tx;
        CTxUndo spent_by_tx;
        const size_t inputs{provider.ConsumeIntegralInRange<size_t>(1, 40)};
        for (size_t j = 0; j < inputs; ++j) {
            uint256 of_transaction;
            WriteLE32(of_transaction.begin(), static_cast<uint32_t>(block.vtx.size()));
            // (with a signature of some size: the bound is in the bytes of the block itself)
            const std::vector<unsigned char> signature(provider.ConsumeIntegralInRange<size_t>(0, 700), 0x30);
            tx.vin.emplace_back(COutPoint{of_transaction, static_cast<uint32_t>(j)}, CScript(signature.begin(), signature.end()));
            CScript script;
            switch (provider.ConsumeIntegralInRange<int>(0, 2)) {
            case 0:
                script << OP_2 << std::vector<unsigned char>(32, static_cast<unsigned char>(j));
                break;
            case 1:
                script << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 1) << OP_EQUALVERIFY << OP_CHECKSIG;
                break;
            default: {
                // (around the longest script of which anything is kept, and far over it)
                const size_t size{std::min(long_scripts_left, provider.ConsumeBool() ? provider.ConsumeIntegralInRange<size_t>(150, 210) : provider.ConsumeIntegralInRange<size_t>(0, 10'000))};
                long_scripts_left -= size;
                const std::vector<unsigned char> filler(size, OP_NOP);
                script = CScript(filler.begin(), filler.end());
            }
            }
            spent_by_tx.vprevout.emplace_back(CTxOut{1, script}, 1, false);
        }
        // (undo data that does not fit its transaction)
        if (provider.ConsumeIntegralInRange<int>(0, 15) == 0) spent_by_tx.vprevout.pop_back();
        block.vtx.push_back(MakeTransactionRef(std::move(tx)));
        undo.vtxundo.push_back(std::move(spent_by_tx));
    }
    const auto spent{PQRecentlySpent::OfBlock(block, undo)};

    std::vector<std::pair<size_t, size_t>> wanted;
    for (size_t i = 1; i < block.vtx.size(); ++i) {
        const auto& coins{undo.vtxundo[i - 1].vprevout};
        if (coins.size() != block.vtx[i]->vin.size()) continue;
        if (std::none_of(coins.begin(), coins.end(), [](const Coin& coin) { return coin.out.scriptPubKey.IsPayToMerkleRoot(); })) continue;
        if (std::any_of(coins.begin(), coins.end(), [](const Coin& coin) { return coin.out.scriptPubKey.size() > 201; })) continue;
        size_t bytes{0};
        for (const Coin& coin : coins) bytes += PQRecentlySpent::BYTES_OF_AN_OUTPUT_WITHOUT_ITS_SCRIPT + coin.out.scriptPubKey.size();
        wanted.emplace_back(bytes, i);
    }
    std::sort(wanted.begin(), wanted.end());
    const size_t max_bytes{5 * ::GetSerializeSize(block)};
    assert(PQRecentlySpent::MaxBytesOf(block) == max_bytes);
    size_t total{0};
    std::multiset<std::pair<COutPoint, CScript>> expected, kept;
    for (const auto& [bytes, i] : wanted) {
        if (total + bytes > max_bytes) break;
        total += bytes;
        for (size_t j = 0; j < block.vtx[i]->vin.size(); ++j) expected.emplace(block.vtx[i]->vin[j].prevout, undo.vtxundo[i - 1].vprevout[j].out.scriptPubKey);
    }
    size_t counted{0};
    for (const auto& [outpoint, output] : spent) {
        kept.emplace(outpoint, output.scriptPubKey);
        counted += PQRecentlySpent::BYTES_OF_AN_OUTPUT_WITHOUT_ITS_SCRIPT + output.scriptPubKey.size();
    }
    assert(kept == expected);
    assert(counted == total);
    assert(counted <= max_bytes);
}
