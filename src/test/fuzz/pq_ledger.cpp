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
#include <validation.h>
#include <validationinterface.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <condition_variable>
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
    std::map<uint32_t, unsigned int> named;
    //! For a key and state: the first message and, if there is one, the second
    std::map<std::pair<uint32_t, uint64_t>, std::pair<uint8_t, std::optional<uint8_t>>> states;
    std::vector<Change> changes;

    void Name(uint32_t key) { ++named[key]; }
    void Unname(uint32_t key)
    {
        const auto it{named.find(key)};
        if (it == named.end() || --it->second > 0) return;
        named.erase(it);
        states.erase(states.lower_bound({key, 0}), states.upper_bound({key, ~uint64_t{0}}));
        changes.erase(std::remove_if(changes.begin(), changes.end(), [&](const Change& change) { return change.key == key; }), changes.end());
    }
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

void initialize_pq_ledger()
{
    static const auto testing_setup = MakeNoLogFileContext<const ChainTestingSetup>();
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
    pqsig::SignatureLedger ledger{provider.ConsumeIntegral<uint64_t>(), provider.ConsumeIntegral<uint64_t>()};
    Model model;
    //! Keys named in one go, to make the table of tags grow: [10000, 10000 + many)
    uint32_t many{0};
    LIMITED_WHILE(provider.ConsumeBool(), 2000)
    {
        const uint32_t key{provider.ConsumeIntegralInRange<uint32_t>(0, 23)};
        switch (provider.ConsumeIntegralInRange<int>(0, 5)) {
        case 0:
            ledger.Name({KeyOf(key)});
            model.Name(key);
            break;
        case 1:
            ledger.Unname({KeyOf(key)});
            model.Unname(key);
            break;
        case 2: {
            if (many != 0) break;
            many = provider.ConsumeIntegralInRange<uint32_t>(1, 40000);
            std::vector<std::vector<uint8_t>> keys;
            for (uint32_t i = 0; i < many; ++i) {
                keys.push_back(KeyOf(10000 + i));
                model.Name(10000 + i);
            }
            ledger.Name(keys);
            // A table that is at most half full, and no smaller than every node's
            assert(ledger.TagSlots() >= 2 * ledger.NamedKeys() && ledger.TagSlots() >= 4 * 8192);
            break;
        }
        case 3: {
            // Under a key of the many, or just beyond them, which nobody named
            const uint32_t far_height{10000 + provider.ConsumeIntegralInRange<uint32_t>(0, 80000)};
            const size_t signature{provider.ConsumeIntegralInRange<size_t>(0, STATES)};
            const uint8_t message{provider.ConsumeIntegralInRange<uint8_t>(0, 3)};
            assert(ledger.Note(Verified(far_height, signature, message, provider.ConsumeIntegral<uint8_t>())) == model.Note(far_height, signature, message));
            break;
        }
        default: {
            const size_t signature{provider.ConsumeIntegralInRange<size_t>(0, STATES)};
            const uint8_t message{provider.ConsumeIntegralInRange<uint8_t>(0, 3)};
            assert(ledger.Note(Verified(key, signature, message, provider.ConsumeIntegral<uint8_t>())) == model.Note(key, signature, message));
            break;
        }
        }
        assert(ledger.NamedKeys() == model.named.size());
        assert(ledger.Entries() == model.changes.size());
        // Whoever read up to some change reads from there exactly what came after it
        const auto all{ledger.Since(0)};
        model.Check(all, 0);
        if (!all.empty()) {
            const size_t read{provider.ConsumeIntegralInRange<size_t>(1, all.size())};
            model.Check(ledger.Since(all[read - 1].sequence), read);
        }
    }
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
            GetMainSignals().NamePQStatefulKeys({KeyOf(key)});
            model.Name(key);
            break;
        case 1:
            GetMainSignals().UnnamePQStatefulKeys({KeyOf(key)});
            model.Unname(key);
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
            GetMainSignals().PQStatefulSignaturesVerified(batch);
            break;
        }
        }
    }
    drain();
    // (the ledger is the node's: nothing of this run stays in it)
    while (!model.named.empty()) {
        const uint32_t key{model.named.begin()->first};
        GetMainSignals().UnnamePQStatefulKeys({KeyOf(key)});
        model.Unname(key);
    }
    assert(GetMainSignals().PQSignatureLedgerSince(0).empty());
    UnregisterSharedValidationInterface(reader);
    SyncWithValidationInterfaceQueue();
}

FUZZ_TARGET(pq_recently_spent_of_block)
{
    // What is kept of a block's spent outputs: every output of the transactions that spend a
    // post-quantum output, the ones with the fewest bytes first, within the bound
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    CBlock block;
    CBlockUndo undo;
    block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
    size_t long_scripts_left{2 * PQRecentlySpent::MAX_BYTES_OF_A_BLOCK};
    LIMITED_WHILE(provider.ConsumeBool(), 400)
    {
        CMutableTransaction tx;
        CTxUndo spent_by_tx;
        const size_t inputs{provider.ConsumeIntegralInRange<size_t>(1, 40)};
        for (size_t j = 0; j < inputs; ++j) {
            uint256 of_transaction;
            WriteLE32(of_transaction.begin(), static_cast<uint32_t>(block.vtx.size()));
            tx.vin.emplace_back(COutPoint{of_transaction, static_cast<uint32_t>(j)});
            CScript script;
            switch (provider.ConsumeIntegralInRange<int>(0, 2)) {
            case 0:
                script << OP_2 << std::vector<unsigned char>(32, static_cast<unsigned char>(j));
                break;
            case 1:
                script << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 1) << OP_EQUALVERIFY << OP_CHECKSIG;
                break;
            default: {
                const size_t size{std::min(long_scripts_left, provider.ConsumeIntegralInRange<size_t>(0, 600'000))};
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
        size_t bytes{0};
        for (const Coin& coin : coins) bytes += PQRecentlySpent::BYTES_OF_AN_OUTPUT_WITHOUT_ITS_SCRIPT + coin.out.scriptPubKey.size();
        wanted.emplace_back(bytes, i);
    }
    std::sort(wanted.begin(), wanted.end());
    size_t total{0};
    std::multiset<std::pair<COutPoint, CScript>> expected, kept;
    for (const auto& [bytes, i] : wanted) {
        if (total + bytes > PQRecentlySpent::MAX_BYTES_OF_A_BLOCK) break;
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
    assert(counted <= PQRecentlySpent::MAX_BYTES_OF_A_BLOCK);
}
