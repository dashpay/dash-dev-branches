// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <key.h>
#include <policy/policy.h>
#include <pqsig/shrincs.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/fs.h>
#include <util/string.h>
#include <util/translation.h>
#include <wallet/platformkeys.h>
#include <wallet/pqscriptpubkeyman.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace wallet {
namespace {

constexpr unsigned int TEST_KEYPOOL{2};
constexpr size_t FIRST_STATEFUL_SIG{shrincs::STATEFUL_SIG_SIZE_MIN};
constexpr uint64_t CAPACITY{256};

int g_permit_dir_counter{0};

/** A directory of its own for the files a wallet keeps outside its database, as a data directory would hold them. */
fs::path NewPermitDir()
{
    return gArgs.GetDataDirBase() / "pqpermits" / fs::u8path(ToString(g_permit_dir_counter++));
}

/** What copying a whole data directory does to the files a wallet keeps outside its database. */
fs::path CopyOfPermitDir(const fs::path& dir)
{
    const fs::path copy{NewPermitDir()};
    fs::create_directories(copy);
    for (const auto& file : fs::directory_iterator(dir)) fs::copy_file(file.path(), copy / fs::path{file.path().filename()}, fs::copy_options::none);
    return copy;
}

/** A wallet database with a post-quantum key manager on a seed that can be locked away. */
struct TestWallet {
    CWallet wallet;
    bool unlocked{true};
    //! What the wallet's seed is made of. Changing it is what importing other descriptors does.
    uint8_t seed_byte;
    fs::path permit_dir;
    PQScriptPubKeyMan man;

    /**
     * stateful: the wallet has just generated its seed and its user asks for stateful signing.
     * records: what the database holds, which the manager is loaded from the way a wallet that
     * is opened loads it. is_copy: the database carries the mark of a backupwallet copy.
     */
    TestWallet(interfaces::Chain* chain, uint8_t seed_byte_in, bool stateful, MockableData records = {},
               std::optional<fs::path> permit_dir_in = std::nullopt, bool is_copy = false)
        : wallet{chain, "", CreateMockableWalletDatabase(records)},
          seed_byte{seed_byte_in},
          permit_dir{permit_dir_in ? *permit_dir_in : NewPermitDir()},
          man{wallet, wallet.cs_wallet,
              [this](const platformkeys::Path& path, platformkeys::ExtKey256& out) {
                  if (!unlocked) return false;
                  std::array<std::byte, 32> seed;
                  seed.fill(std::byte{seed_byte});
                  CExtKey master;
                  master.SetSeed(seed);
                  return platformkeys::DeriveExtKey(master, path, out);
              },
              /*coin_type=*/1, TEST_KEYPOOL, permit_dir}
    {
        LoadRecords(records);
        man.FinishLoad(is_copy);
        man.VerifyPermit();
        if (stateful) {
            man.SetSeedGeneratedHere(*man.SeedId());
            BOOST_REQUIRE(man.EnableStateful(PQ_STATEFUL_PROMISE));
        }
    }

    void LoadRecords(const MockableData& records)
    {
        for (const auto& [raw_key, raw_value] : records) {
            DataStream key{raw_key};
            DataStream value{raw_value};
            std::string type;
            key >> type;
            if (type == DBKeys::PQ_KEY) {
                uint8_t address_type;
                uint32_t index;
                PQKeyRecord record;
                key >> address_type >> index;
                value >> record;
                man.LoadKey(static_cast<PQAddressType>(address_type), index, record);
            } else if (type == DBKeys::PQ_STATE) {
                uint8_t address_type;
                uint32_t index;
                PQKeyState state;
                key >> address_type >> index;
                value >> state;
                man.LoadState(static_cast<PQAddressType>(address_type), index, state);
            } else if (type == DBKeys::PQ_USED_STATE) {
                uint8_t address_type;
                uint32_t index;
                uint64_t state;
                PQUsedState used;
                key >> address_type >> index >> state;
                value >> used;
                man.LoadUsedState(static_cast<PQAddressType>(address_type), index, state, used);
            } else if (type == DBKeys::PQ_NEXT_INDEX) {
                uint8_t address_type;
                uint32_t next;
                key >> address_type;
                value >> next;
                man.LoadNextIndex(static_cast<PQAddressType>(address_type), next);
            } else if (type == DBKeys::PQ_META) {
                PQMeta meta;
                value >> meta;
                man.LoadMeta(meta);
            } else if (type == DBKeys::PQ_STATEFUL_PERMIT) {
                PQStatefulPermit permit;
                value >> permit;
                man.LoadStatefulPermit(permit);
            } else if (type == DBKeys::PQ_STATEFUL_ENDED) {
                PQStatefulEnded ended;
                value >> ended;
                man.LoadStatefulEnded(ended);
            }
        }
    }

    MockableDatabase& Database() { return dynamic_cast<MockableDatabase&>(wallet.GetDatabase()); }
    MockableData Records() { return Database().m_records; }

    CTxDestination NewAddress(PQAddressType type)
    {
        auto dest{man.GetNewPQDestination(type)};
        BOOST_REQUIRE(dest);
        return *dest;
    }

    template <typename Record, typename Key>
    std::optional<Record> Stored(const Key& key)
    {
        Record record;
        if (!Database().MakeBatch()->Read(key, record)) return std::nullopt;
        return record;
    }

    std::optional<PQKeyState> StoredState(PQAddressType type, uint32_t index)
    {
        return Stored<PQKeyState>(std::make_pair(DBKeys::PQ_STATE, std::make_pair(static_cast<uint8_t>(type), index)));
    }

    std::optional<PQUsedState> StoredUsedState(PQAddressType type, uint32_t index, uint64_t state)
    {
        return Stored<PQUsedState>(std::make_pair(DBKeys::PQ_USED_STATE, std::make_pair(std::make_pair(static_cast<uint8_t>(type), index), state)));
    }

    std::optional<PQStatefulPermit> StoredPermit() { return Stored<PQStatefulPermit>(DBKeys::PQ_STATEFUL_PERMIT); }

    PQScriptPubKeyMan::AddressInfo Info(const CTxDestination& dest)
    {
        const CScript script{GetScriptForDestination(dest)};
        for (const auto& info : man.ListAddresses()) {
            if (info.script == script) return info;
        }
        BOOST_FAIL("address not in the wallet");
        return {};
    }

    void Observe(const CTxDestination& dest, const CMutableTransaction& tx)
    {
        WalletBatch batch{wallet.GetDatabase()};
        man.ObserveSpend(batch, GetScriptForDestination(dest), tx.vin[0].scriptSig);
    }
};

/** A spend of one output of the given address, signed by the wallet if it can. */
struct Spend {
    CMutableTransaction tx;
    std::map<COutPoint, Coin> coins;
    bool complete{false};

    Spend(const PQScriptPubKeyMan& man, const CTxDestination& dest, uint8_t salt = 1)
    {
        const COutPoint outpoint{uint256{salt}, 0};
        coins.emplace(outpoint, Coin{CTxOut{COIN, GetScriptForDestination(dest)}, 1, false});
        tx.nVersion = 2;
        tx.vin.emplace_back(outpoint);
        tx.vout.emplace_back(COIN - 1000, CScript{} << OP_TRUE);
        std::map<int, bilingual_str> errors;
        complete = man.SignTransaction(tx, coins, SIGHASH_ALL, errors);
    }

    bool Verifies() const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {coins.begin()->second.out}, /*force=*/true);
        const MutableTransactionSignatureChecker checker{&tx, 0, COIN, txdata, MissingDataBehavior::FAIL};
        return VerifyScript(tx.vin[0].scriptSig, coins.begin()->second.out.scriptPubKey, STANDARD_PQ_SCRIPT_VERIFY_FLAGS, checker);
    }

    size_t LargestSignature() const
    {
        const std::vector<size_t> sizes{SignatureSizes()};
        return *std::max_element(sizes.begin(), sizes.end());
    }

    /** Sizes of what the scriptSig pushes before the leaf script and the control block. */
    std::vector<size_t> SignatureSizes() const
    {
        std::vector<size_t> sizes;
        CScript::const_iterator pc{tx.vin[0].scriptSig.begin()};
        opcodetype opcode;
        std::vector<unsigned char> data;
        while (tx.vin[0].scriptSig.GetOp(pc, opcode, data)) sizes.push_back(data.size());
        BOOST_REQUIRE_GE(sizes.size(), 3U);
        sizes.resize(sizes.size() - 2);
        return sizes;
    }

    bool IsStateful() const { return complete && LargestSignature() <= shrincs::STATEFUL_SIG_SIZE_MAX + 1; }

    /** The state a stateful signature was made with. */
    uint64_t State() const
    {
        CScript::const_iterator pc{tx.vin[0].scriptSig.begin()};
        opcodetype opcode;
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(tx.vin[0].scriptSig.GetOp(pc, opcode, sig));
        const auto state{shrincs::StateCounterFromSignature(Span{sig}.first(sig.size() - 1), shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH)};
        BOOST_REQUIRE(state);
        return *state;
    }
};

struct PQWalletTestingSetup : TestingSetup {
    PQWalletTestingSetup() { SetPQOutputsKnown(true); }
    ~PQWalletTestingSetup() { SetPQOutputsKnown(false); }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pqscriptpubkeyman_tests, PQWalletTestingSetup)

BOOST_AUTO_TEST_CASE(addresses_derive_from_the_seed_alone)
{
    TestWallet a{m_node.chain.get(), 1, true};
    TestWallet same_seed{m_node.chain.get(), 1, false};
    TestWallet other_seed{m_node.chain.get(), 2, true};
    for (const PQAddressType type : PQ_ADDRESS_TYPES) {
        const CTxDestination first{a.NewAddress(type)};
        const CTxDestination second{a.NewAddress(type)};
        BOOST_CHECK(first != second);
        BOOST_CHECK(std::holds_alternative<PQMerkleRoot>(first));
        BOOST_CHECK(same_seed.NewAddress(type) == first);
        BOOST_CHECK(same_seed.NewAddress(type) == second);
        BOOST_CHECK(other_seed.NewAddress(type) != first);
        BOOST_CHECK_EQUAL(a.man.IsMine(first), ISMINE_SPENDABLE);
        BOOST_CHECK_EQUAL(other_seed.man.IsMine(first), ISMINE_NO);
        BOOST_CHECK(a.Info(first).handed_out);

        Spend spend{a.man, first};
        BOOST_CHECK(spend.complete);
        BOOST_CHECK(spend.Verifies());
        // A wallet that only has the seed spends the same coins, statelessly
        Spend from_seed{same_seed.man, first};
        BOOST_CHECK(from_seed.Verifies());
        // A wallet on another seed has nothing to sign with
        BOOST_CHECK(!Spend(other_seed.man, first).complete);
    }

    // Records that belong to one seed are refused with another
    TestWallet moved{m_node.chain.get(), 2, false};
    PQMeta meta;
    BOOST_REQUIRE(a.Database().MakeBatch()->Read(DBKeys::PQ_META, meta));
    moved.man.LoadMeta(meta);
    BOOST_CHECK(!moved.man.GetNewPQDestination(PQAddressType::SHRINCS));
}

BOOST_AUTO_TEST_CASE(ready_addresses_serve_a_locked_wallet)
{
    TestWallet w{m_node.chain.get(), 3, true};
    w.unlocked = false;
    BOOST_CHECK(!w.man.GetNewPQDestination(PQAddressType::SHRINCS));
    BOOST_CHECK(!w.man.IsInUse());

    w.unlocked = true;
    const CTxDestination first{w.NewAddress(PQAddressType::SHRINCS)};
    w.unlocked = false;
    // The pool was refilled when the first address was handed out
    for (unsigned int i = 0; i < TEST_KEYPOOL; ++i) w.NewAddress(PQAddressType::SHRINCS);
    BOOST_CHECK(!w.man.GetNewPQDestination(PQAddressType::SHRINCS));
    // A type that was never used has nothing ready
    BOOST_CHECK(!w.man.GetNewPQDestination(PQAddressType::SLHDSA));

    // A locked wallet does not sign, and uses no state by trying
    const uint256 token{w.StoredPermit()->token};
    BOOST_CHECK(!Spend(w.man, first).complete);
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, 0)->next, 0U);
    BOOST_CHECK_EQUAL(*w.Info(first).state_next, 0U);
    BOOST_CHECK(w.StoredPermit()->token == token);

    w.unlocked = true;
    BOOST_CHECK(w.man.TopUp());
    w.NewAddress(PQAddressType::SHRINCS);
}

BOOST_AUTO_TEST_CASE(stateless_unless_asked)
{
    // A wallet signs stateless, and writes nothing about states it does not have
    TestWallet plain{m_node.chain.get(), 12, false};
    BOOST_CHECK(!plain.man.IsStatefulAllowed());
    BOOST_CHECK(plain.Records().empty());
    const CTxDestination dest{plain.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK(!plain.StoredPermit());
    BOOST_CHECK_EQUAL(plain.StoredState(PQAddressType::SHRINCS, 0)->next, CAPACITY);
    Spend spend{plain.man, dest};
    BOOST_CHECK(spend.Verifies());
    BOOST_CHECK_EQUAL(spend.SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    BOOST_CHECK(!plain.StoredUsedState(PQAddressType::SHRINCS, 0, 0));

    // It cannot be asked to sign statefully: it does not know where its seed came from
    BOOST_CHECK(!plain.man.EnableStateful(PQ_STATEFUL_PROMISE));
    // Nor can one whose seed is not the one it generated, such as imported descriptors
    plain.man.SetSeedGeneratedHere(uint256::ONE);
    BOOST_CHECK(!plain.man.EnableStateful(PQ_STATEFUL_PROMISE));

    // A wallet that has just generated its seed can, with the promise word for word
    plain.man.SetSeedGeneratedHere(*plain.man.SeedId());
    BOOST_CHECK(!plain.man.EnableStateful(""));
    BOOST_CHECK(!plain.man.EnableStateful("yes"));
    BOOST_CHECK(!plain.man.IsStatefulAllowed());
    BOOST_CHECK(plain.man.EnableStateful(PQ_STATEFUL_PROMISE));
    BOOST_CHECK(plain.man.IsStatefulAllowed());
    BOOST_CHECK(plain.StoredPermit());

    // The keys that existed stay stateless; the ones made from now on have their states
    Spend still{plain.man, dest};
    BOOST_CHECK_EQUAL(still.SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    CTxDestination fresh;
    do {
        fresh = plain.NewAddress(PQAddressType::SHRINCS);
    } while (plain.Info(fresh).stateful_left == 0U);
    BOOST_CHECK_EQUAL(Spend(plain.man, fresh).SignatureSizes().at(0), FIRST_STATEFUL_SIG + 1);

    // Turning it off is for good
    plain.man.DisableStateful();
    BOOST_CHECK(!plain.man.IsStatefulAllowed());
    BOOST_CHECK(!plain.StoredPermit());
    BOOST_CHECK_EQUAL(Spend(plain.man, fresh).SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    BOOST_CHECK(!plain.man.EnableStateful(PQ_STATEFUL_PROMISE));
    BOOST_CHECK(plain.man.GetStatefulEnded());

    // SLH-DSA has no state
    const CTxDestination slhdsa{plain.NewAddress(PQAddressType::SLHDSA)};
    BOOST_CHECK(!plain.Info(slhdsa).state_next);
    Spend slh_spend{plain.man, slhdsa};
    BOOST_CHECK(slh_spend.Verifies());
    BOOST_CHECK_EQUAL(slh_spend.SignatureSizes().at(0), pqsig::SLHDSA_SIG_SIZE + 1);
}

BOOST_AUTO_TEST_CASE(the_permission_is_for_one_seed)
{
    // Importing descriptors can replace the seed of a wallet after it was told to sign
    // statefully. The seed that comes in is somebody else's too: its keys sign stateless here.
    TestWallet giver{m_node.chain.get(), 30, true};
    TestWallet taker{m_node.chain.get(), 31, true};
    BOOST_CHECK(taker.man.IsStatefulAllowed());
    BOOST_CHECK(taker.StoredPermit()->seed_id == *taker.man.SeedId());
    taker.seed_byte = 30;
    const CTxDestination shared{giver.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK(taker.NewAddress(PQAddressType::SHRINCS) == shared);
    BOOST_CHECK(!taker.man.IsStatefulAllowed());
    BOOST_REQUIRE(taker.man.GetStatefulEnded());
    BOOST_CHECK(!taker.man.GetStatefulEnded()->another_signer);
    BOOST_CHECK(!taker.StoredPermit());
    BOOST_CHECK_EQUAL(taker.StoredState(PQAddressType::SHRINCS, 0)->next, CAPACITY);
    BOOST_CHECK_EQUAL(Spend(giver.man, shared).State(), 0U);
    Spend taken{taker.man, shared};
    BOOST_CHECK(taken.Verifies());
    BOOST_CHECK_EQUAL(taken.SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    BOOST_CHECK(giver.man.IsStatefulAllowed());

    // The same after the wallet was closed and opened in between
    TestWallet opted{m_node.chain.get(), 32, true};
    TestWallet reopened{m_node.chain.get(), 30, false, opted.Records(), opted.permit_dir};
    BOOST_CHECK(reopened.man.IsStatefulAllowed());
    BOOST_CHECK(reopened.NewAddress(PQAddressType::SHRINCS) == shared);
    BOOST_CHECK(!reopened.man.IsStatefulAllowed());
    BOOST_CHECK_EQUAL(Spend(reopened.man, shared).SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);

    // A wallet that has addresses of its own seed signs nothing with another, and it cannot be
    // told to sign statefully for a seed its records do not belong to
    TestWallet had{m_node.chain.get(), 33, false};
    const CTxDestination own{had.NewAddress(PQAddressType::SHRINCS)};
    had.seed_byte = 30;
    BOOST_CHECK(!Spend(had.man, own).complete);
    had.man.SetSeedGeneratedHere(*had.man.SeedId());
    BOOST_CHECK(!had.man.EnableStateful(PQ_STATEFUL_PROMISE));
}

BOOST_AUTO_TEST_CASE(state_and_message_are_recorded_before_each_signature)
{
    TestWallet w{m_node.chain.get(), 4, true};
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, 0)->next, 0U);
    BOOST_CHECK_EQUAL(*w.Info(dest).stateful_left, CAPACITY);

    for (uint64_t n = 0; n < 3; ++n) {
        const uint256 token_before{w.StoredPermit()->token};
        Spend spend{w.man, dest, static_cast<uint8_t>(n + 1)};
        BOOST_REQUIRE(spend.complete);
        BOOST_CHECK(spend.Verifies());
        BOOST_CHECK_EQUAL(spend.SignatureSizes().at(0), FIRST_STATEFUL_SIG + 16 * n + 1);
        BOOST_CHECK_EQUAL(spend.State(), n);
        BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, 0)->next, n + 1);
        // What the state signed is on record, and the permit is a new one
        const auto used{w.StoredUsedState(PQAddressType::SHRINCS, 0, n)};
        BOOST_REQUIRE(used);
        BOOST_CHECK_EQUAL(used->kind, PQUsedState::SIGNED_HERE);
        BOOST_CHECK(w.StoredPermit()->token != token_before);
    }

    // If the state cannot be written, nothing is signed
    w.Database().m_pass = false;
    BOOST_CHECK(!Spend(w.man, dest).complete);
    BOOST_CHECK_EQUAL(*w.Info(dest).state_next, 3U);
    w.Database().m_pass = true;
    Spend spend{w.man, dest};
    BOOST_CHECK(spend.complete);
    BOOST_CHECK_EQUAL(spend.SignatureSizes().at(0), FIRST_STATEFUL_SIG + 16 * 3 + 1);

    // The same transaction signed twice uses two states: a state is never signed with again
    Spend again{w.man, dest};
    BOOST_CHECK_EQUAL(again.SignatureSizes().at(0), FIRST_STATEFUL_SIG + 16 * 4 + 1);
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, 0)->next, 5U);
}

BOOST_AUTO_TEST_CASE(signature_size_for_fees)
{
    TestWallet w{m_node.chain.get(), 5, true};
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    const auto provider{w.man.GetSolvingProvider(GetScriptForDestination(dest))};
    BOOST_REQUIRE(provider);
    std::vector<pqsig::LeafSpend> leaves;
    BOOST_REQUIRE(provider->GetPQLeafSpends(uint256{std::get<PQMerkleRoot>(dest)}, leaves));
    const auto keys{pqsig::ParseAllOfLeafScript(leaves.at(0).script)};
    BOOST_REQUIRE(keys);
    const auto size_at{[](std::optional<uint64_t> state) { return shrincs::SignatureSize(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, state); }};

    // One input: the next state, and room for a few signatures made in between
    BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)), size_at(PQ_SIGNATURE_SIZE_STATE_HEADROOM));

    // The inputs of one transaction that spend from one address sign with one state after the other
    for (const uint64_t next : {uint64_t{0}, uint64_t{100}, uint64_t{240}, uint64_t{247}, uint64_t{250}}) {
        w.man.LoadState(PQAddressType::SHRINCS, 0, PQKeyState{next});
        w.man.BeginSizeEstimate();
        size_t estimated{0}, actual{0};
        for (uint64_t input = 0; input < 30; ++input) {
            const size_t size{provider->GetPQSignatureSize(keys->at(0))};
            const uint64_t state{next + input};
            BOOST_CHECK_EQUAL(size, size_at(state + PQ_SIGNATURE_SIZE_STATE_HEADROOM < CAPACITY ? std::optional{state + PQ_SIGNATURE_SIZE_STATE_HEADROOM} : std::nullopt));
            estimated += size;
            actual += size_at(state < CAPACITY ? std::optional{state} : std::nullopt);
            // Never less than what the signatures will take, for any number of inputs
            BOOST_CHECK_GE(estimated, actual);
        }
        // While coins are chosen for a transaction its size is estimated more than once, each
        // time counting its inputs from the first. What was allowed for the coins before is
        // not less, and the outer count goes on afterwards.
        {
            const PQSizeEstimate inner{&w.man};
            BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)), size_at(next + PQ_SIGNATURE_SIZE_STATE_HEADROOM < CAPACITY ? std::optional{next + PQ_SIGNATURE_SIZE_STATE_HEADROOM} : std::nullopt));
        }
        BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)), size_at(next + 30 + PQ_SIGNATURE_SIZE_STATE_HEADROOM < CAPACITY ? std::optional{next + 30 + PQ_SIGNATURE_SIZE_STATE_HEADROOM} : std::nullopt));
        w.man.EndSizeEstimate();
        // Outside an estimate of one transaction, each request stands alone
        BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)), provider->GetPQSignatureSize(keys->at(0)));
    }

    // The last state, and the stateless signatures after it
    w.man.LoadState(PQAddressType::SHRINCS, 0, PQKeyState{CAPACITY - 1});
    Spend last{w.man, dest};
    BOOST_CHECK(last.Verifies());
    BOOST_CHECK_EQUAL(last.SignatureSizes().at(0), shrincs::STATEFUL_SIG_SIZE_MAX + 1);
    Spend after{w.man, dest};
    BOOST_CHECK(after.Verifies());
    BOOST_CHECK_EQUAL(after.SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    BOOST_CHECK_EQUAL(*w.Info(dest).stateful_left, 0U);
    BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)), shrincs::STATELESS_SIG_SIZE);

    // A wallet that does not sign statefully is told the stateless size
    TestWallet plain{m_node.chain.get(), 5, false};
    BOOST_REQUIRE(plain.NewAddress(PQAddressType::SHRINCS) == dest);
    BOOST_CHECK_EQUAL(plain.man.GetSolvingProvider(GetScriptForDestination(dest))->GetPQSignatureSize(keys->at(0)), shrincs::STATELESS_SIG_SIZE);

    // A wallet whose permit was taken over by a copy of its file since it last looked learns
    // of it before it sizes a transaction, not while it signs one for a fee that is too small
    TestWallet held{m_node.chain.get(), 6, true};
    const CTxDestination held_dest{held.NewAddress(PQAddressType::SHRINCS)};
    const auto held_provider{held.man.GetSolvingProvider(GetScriptForDestination(held_dest))};
    std::vector<pqsig::LeafSpend> held_leaves;
    BOOST_REQUIRE(held_provider->GetPQLeafSpends(uint256{std::get<PQMerkleRoot>(held_dest)}, held_leaves));
    const auto held_keys{pqsig::ParseAllOfLeafScript(held_leaves.at(0).script)};
    BOOST_CHECK_EQUAL(held_provider->GetPQSignatureSize(held_keys->at(0)), size_at(PQ_SIGNATURE_SIZE_STATE_HEADROOM));
    TestWallet taker{m_node.chain.get(), 6, false, held.Records(), held.permit_dir};
    BOOST_CHECK(taker.man.IsStatefulAllowed());
    BOOST_CHECK(held.man.IsStatefulAllowed());
    {
        const PQSizeEstimate estimate{&held.man};
        BOOST_CHECK(!held.man.IsStatefulAllowed());
        BOOST_CHECK_EQUAL(held_provider->GetPQSignatureSize(held_keys->at(0)), shrincs::STATELESS_SIG_SIZE);
    }
    BOOST_CHECK_EQUAL(Spend(held.man, held_dest).SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    // The copy that took the permit keeps it
    BOOST_CHECK(taker.man.IsStatefulAllowed());
    BOOST_CHECK_EQUAL(Spend(taker.man, held_dest).State(), 0U);
}

BOOST_AUTO_TEST_CASE(a_copy_of_the_file_does_not_sign_statefully)
{
    // Every way a second wallet file can come to hold the keys and states of a first. In each,
    // at most one of the two signs statefully afterwards, and no state signs twice.
    const auto check{[](TestWallet& original, TestWallet& copy, const CTxDestination& dest, bool copy_goes_on) {
        Spend from_original{original.man, dest, 21};
        Spend from_copy{copy.man, dest, 22};
        BOOST_REQUIRE(from_original.Verifies());
        BOOST_REQUIRE(from_copy.Verifies());
        BOOST_CHECK(!(from_original.IsStateful() && from_copy.IsStateful()));
        BOOST_CHECK_EQUAL(from_copy.IsStateful(), copy_goes_on);
        // Whoever goes on never signs with a state the other one used
        std::set<uint64_t> states;
        for (int round = 0; round < 3; ++round) {
            for (TestWallet* wallet : {&original, &copy}) {
                Spend spend{wallet->man, dest, static_cast<uint8_t>(30 + round)};
                BOOST_REQUIRE(spend.Verifies());
                if (spend.IsStateful()) BOOST_CHECK(states.insert(spend.State()).second);
            }
        }
        BOOST_CHECK_EQUAL(original.man.IsStatefulAllowed(), !copy_goes_on && original.man.IsStatefulAllowed());
    }};

    {
        // A copy of the file that is opened after the original signed: the permit moved on
        TestWallet original{m_node.chain.get(), 6, true};
        const CTxDestination dest{original.NewAddress(PQAddressType::SHRINCS)};
        const MockableData copied{original.Records()};
        BOOST_CHECK(Spend(original.man, dest).IsStateful());
        TestWallet copy{m_node.chain.get(), 6, false, copied, original.permit_dir};
        BOOST_CHECK(!copy.man.IsStatefulAllowed());
        BOOST_CHECK(copy.man.GetStatefulEnded());
        BOOST_CHECK_EQUAL(copy.StoredState(PQAddressType::SHRINCS, 0)->next, CAPACITY);
        BOOST_CHECK(original.man.IsStatefulAllowed());
        check(original, copy, dest, false);
        BOOST_CHECK(original.man.IsStatefulAllowed());
        // The copy cannot be asked to sign statefully again
        copy.man.SetSeedGeneratedHere(*copy.man.SeedId());
        BOOST_CHECK(!copy.man.EnableStateful(PQ_STATEFUL_PROMISE));
    }
    {
        // A copy that is opened next to the original, which has not signed since: opening it
        // replaces the permit, and the original finds out when it signs
        TestWallet original{m_node.chain.get(), 6, true};
        const CTxDestination dest{original.NewAddress(PQAddressType::SHRINCS)};
        TestWallet copy{m_node.chain.get(), 6, false, original.Records(), original.permit_dir};
        BOOST_CHECK(copy.man.IsStatefulAllowed());
        check(original, copy, dest, true);
        BOOST_CHECK(!original.man.IsStatefulAllowed());
        BOOST_CHECK(original.man.GetStatefulEnded());
    }
    {
        // The original restored from an older copy of itself
        TestWallet original{m_node.chain.get(), 6, true};
        const CTxDestination dest{original.NewAddress(PQAddressType::SHRINCS)};
        const MockableData older{original.Records()};
        Spend later{original.man, dest};
        BOOST_CHECK_EQUAL(later.State(), 0U);
        TestWallet restored{m_node.chain.get(), 6, false, older, original.permit_dir};
        BOOST_CHECK(!restored.man.IsStatefulAllowed());
        BOOST_CHECK(!Spend(restored.man, dest, 2).IsStateful());
    }
    {
        // A copy in another data directory: nothing outside the file agrees with it
        TestWallet original{m_node.chain.get(), 6, true};
        const CTxDestination dest{original.NewAddress(PQAddressType::SHRINCS)};
        TestWallet elsewhere{m_node.chain.get(), 6, false, original.Records()};
        BOOST_CHECK(!elsewhere.man.IsStatefulAllowed());
        check(original, elsewhere, dest, false);
        BOOST_CHECK(original.man.IsStatefulAllowed());
    }
    {
        // A copy made by backupwallet carries a mark, wherever it is opened
        TestWallet original{m_node.chain.get(), 6, true};
        const CTxDestination dest{original.NewAddress(PQAddressType::SHRINCS)};
        TestWallet backup{m_node.chain.get(), 6, false, original.Records(), original.permit_dir, /*is_copy=*/true};
        BOOST_CHECK(!backup.man.IsStatefulAllowed());
        BOOST_CHECK(!backup.StoredPermit());
        check(original, backup, dest, false);
        BOOST_CHECK(original.man.IsStatefulAllowed());
    }
    {
        // A dump of the wallet leaves the permit out. What is created from it has the states,
        // and gives them up.
        TestWallet original{m_node.chain.get(), 6, true};
        const CTxDestination dest{original.NewAddress(PQAddressType::SHRINCS)};
        MockableData dumped{original.Records()};
        DataStream permit_key{};
        permit_key << DBKeys::PQ_STATEFUL_PERMIT;
        BOOST_REQUIRE_EQUAL(dumped.erase(SerializeData{permit_key.begin(), permit_key.end()}), 1U);
        TestWallet from_dump{m_node.chain.get(), 6, false, dumped, original.permit_dir};
        BOOST_CHECK(!from_dump.man.IsStatefulAllowed());
        BOOST_CHECK_EQUAL(from_dump.StoredState(PQAddressType::SHRINCS, 0)->next, CAPACITY);
        check(original, from_dump, dest, false);
        BOOST_CHECK(original.man.IsStatefulAllowed());
    }
    {
        // A wallet made from the same seed words has the keys and none of the states
        TestWallet original{m_node.chain.get(), 6, true};
        const CTxDestination dest{original.NewAddress(PQAddressType::SHRINCS)};
        TestWallet from_seed{m_node.chain.get(), 6, false};
        BOOST_REQUIRE(from_seed.NewAddress(PQAddressType::SHRINCS) == dest);
        BOOST_CHECK(!from_seed.man.EnableStateful(PQ_STATEFUL_PROMISE));
        check(original, from_seed, dest, false);
    }
    {
        // A failed write when the permission ends: it has ended for this session, and the
        // file outside the wallet no longer agrees with what is left in the wallet
        TestWallet failing{m_node.chain.get(), 6, true};
        const CTxDestination dest{failing.NewAddress(PQAddressType::SHRINCS)};
        failing.Database().m_pass = false;
        failing.man.DisableStateful();
        failing.Database().m_pass = true;
        BOOST_CHECK(!failing.man.IsStatefulAllowed());
        BOOST_CHECK_EQUAL(*failing.Info(dest).stateful_left, 0U);
        BOOST_CHECK(!Spend(failing.man, dest).IsStateful());
        BOOST_REQUIRE(failing.StoredPermit());
        TestWallet reopened{m_node.chain.get(), 6, false, failing.Records(), failing.permit_dir};
        BOOST_CHECK(!reopened.man.IsStatefulAllowed());
        BOOST_CHECK(!Spend(reopened.man, dest).IsStateful());
    }
}

BOOST_AUTO_TEST_CASE(another_signer_is_detected)
{
    // What nothing in the wallet can prevent: the whole data directory was copied, wallet file
    // and permit, and both copies are used. They have the same keys and the same states and
    // take them in step, each signing its own transaction with state 0.
    TestWallet a{m_node.chain.get(), 9, true};
    const CTxDestination dest{a.NewAddress(PQAddressType::SHRINCS)};
    const CTxDestination other{a.NewAddress(PQAddressType::HYBRID)};
    const fs::path copied_dir{CopyOfPermitDir(a.permit_dir)};
    TestWallet b{m_node.chain.get(), 9, false, a.Records(), copied_dir};
    BOOST_REQUIRE(a.man.IsStatefulAllowed() && b.man.IsStatefulAllowed());

    Spend from_a{a.man, dest, 1};
    Spend from_b{b.man, dest, 2};
    BOOST_REQUIRE(from_a.IsStateful() && from_b.IsStateful());
    BOOST_REQUIRE_EQUAL(from_a.State(), 0U);
    BOOST_REQUIRE_EQUAL(from_b.State(), 0U);

    // Its own signature tells a wallet nothing new, however often it sees it
    a.Observe(dest, from_a.tx);
    a.Observe(dest, from_a.tx);
    BOOST_CHECK(a.man.IsStatefulAllowed());
    BOOST_CHECK(a.man.Warnings().empty());
    BOOST_CHECK(a.man.ReusedScripts().empty());

    // The other one's signature of the same state does: each copy learns it from the other
    for (auto [wallet, foreign] : {std::pair{&a, &from_b}, std::pair{&b, &from_a}}) {
        wallet->Observe(dest, foreign->tx);
        BOOST_CHECK(!wallet->man.IsStatefulAllowed());
        BOOST_REQUIRE(wallet->man.GetStatefulEnded());
        BOOST_CHECK(wallet->man.GetStatefulEnded()->another_signer);
        BOOST_CHECK(wallet->Info(dest).reused);
        BOOST_CHECK(!wallet->Info(other).reused);
        BOOST_REQUIRE_EQUAL(wallet->man.ReusedScripts().size(), 1U);
        BOOST_CHECK(wallet->man.ReusedScripts().at(0) == GetScriptForDestination(dest));
        BOOST_CHECK_EQUAL(wallet->man.Warnings().size(), 2U);
        BOOST_CHECK(!wallet->man.TakeAlerts().empty());
        BOOST_CHECK(wallet->man.TakeAlerts().empty());
        BOOST_CHECK(wallet->StoredState(PQAddressType::SHRINCS, 0)->reused);
        BOOST_CHECK(!wallet->StoredPermit());
        // Every key signs stateless from now on, which is how the coins are moved
        for (const CTxDestination& address : {dest, other}) {
            BOOST_CHECK_EQUAL(*wallet->Info(address).stateful_left, 0U);
            BOOST_CHECK_EQUAL(wallet->StoredState(address == dest ? PQAddressType::SHRINCS : PQAddressType::HYBRID, 0)->next, CAPACITY);
            Spend spend{wallet->man, address, 3};
            BOOST_CHECK(spend.Verifies());
            BOOST_CHECK_EQUAL(spend.LargestSignature(), shrincs::STATELESS_SIG_SIZE + 1);
        }
        // It stays known after the wallet is opened again, and stateful signing stays off
        TestWallet reopened{m_node.chain.get(), 9, false, wallet->Records(), wallet->permit_dir};
        BOOST_CHECK(reopened.Info(dest).reused);
        BOOST_CHECK(!reopened.man.IsStatefulAllowed());
        reopened.man.SetSeedGeneratedHere(*reopened.man.SeedId());
        BOOST_CHECK(!reopened.man.EnableStateful(PQ_STATEFUL_PROMISE));
    }

    // A wallet with the same seed that never signed statefully sees it from the two signatures
    TestWallet watcher{m_node.chain.get(), 9, false};
    BOOST_REQUIRE(watcher.NewAddress(PQAddressType::SHRINCS) == dest);
    watcher.Observe(dest, from_a.tx);
    BOOST_CHECK(!watcher.Info(dest).reused);
    watcher.Observe(dest, from_a.tx);
    BOOST_CHECK(!watcher.Info(dest).reused);
    watcher.Observe(dest, from_b.tx);
    BOOST_CHECK(watcher.Info(dest).reused);

    // A signature with a state this wallet has not come to yet: another signer, no reuse so far
    TestWallet behind{m_node.chain.get(), 10, true};
    const CTxDestination behind_dest{behind.NewAddress(PQAddressType::SHRINCS)};
    const fs::path ahead_dir{CopyOfPermitDir(behind.permit_dir)};
    TestWallet ahead{m_node.chain.get(), 10, false, behind.Records(), ahead_dir};
    Spend unseen{ahead.man, behind_dest, 4};
    Spend seen{ahead.man, behind_dest, 5};
    BOOST_REQUIRE_EQUAL(seen.State(), 1U);
    behind.Observe(behind_dest, seen.tx);
    BOOST_CHECK(!behind.man.IsStatefulAllowed());
    BOOST_CHECK(behind.man.GetStatefulEnded()->another_signer);
    BOOST_CHECK(!behind.Info(behind_dest).reused);
    BOOST_CHECK(!Spend(behind.man, behind_dest, 6).IsStateful());

    // Coins at an address this wallet never handed out show another holder of the seed too
    TestWallet c{m_node.chain.get(), 11, true};
    TestWallet d{m_node.chain.get(), 11, false};
    const CTxDestination first{c.NewAddress(PQAddressType::SHRINCS)};
    BOOST_REQUIRE(d.NewAddress(PQAddressType::SHRINCS) == first);
    const CTxDestination next{d.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK_EQUAL(c.man.IsMine(next), ISMINE_SPENDABLE);
    BOOST_CHECK(!c.Info(next).handed_out);
    {
        // Coins at an address that was handed out are the ordinary case
        WalletBatch batch{c.wallet.GetDatabase()};
        BOOST_CHECK(c.man.MarkUnusedAddresses(batch, GetScriptForDestination(first), std::nullopt).empty());
    }
    BOOST_CHECK(c.man.IsStatefulAllowed());
    {
        WalletBatch batch{c.wallet.GetDatabase()};
        BOOST_CHECK_EQUAL(c.man.MarkUnusedAddresses(batch, GetScriptForDestination(next), std::nullopt).size(), 1U);
    }
    BOOST_CHECK(c.Info(next).handed_out);
    BOOST_CHECK(!c.man.IsStatefulAllowed());
    BOOST_CHECK(c.man.GetStatefulEnded()->another_signer);
}

BOOST_AUTO_TEST_CASE(the_two_leaf_address_follows_the_retirement)
{
    TestWallet w{m_node.chain.get(), 7, true};
    const CTxDestination dest{w.NewAddress(PQAddressType::FALLBACK)};
    Spend ecdsa{w.man, dest};
    BOOST_CHECK(ecdsa.Verifies());
    BOOST_CHECK_LE(ecdsa.SignatureSizes().at(0), 73U);
    BOOST_CHECK_EQUAL(*w.Info(dest).state_next, 0U);

    PQChainState chain_state;
    chain_state.active = true;
    chain_state.retirement_scheduled = true;
    w.man.SetChainState(chain_state);
    Spend shrincs_spend{w.man, dest};
    BOOST_CHECK(shrincs_spend.Verifies());
    BOOST_CHECK_EQUAL(shrincs_spend.SignatureSizes().at(0), FIRST_STATEFUL_SIG + 1);

    const CTxDestination hybrid{w.NewAddress(PQAddressType::HYBRID)};
    Spend both{w.man, hybrid};
    BOOST_CHECK(both.Verifies());
    BOOST_CHECK_EQUAL(both.SignatureSizes().size(), 2U);
}

BOOST_AUTO_TEST_CASE(malformed_records_are_not_loaded)
{
    TestWallet w{m_node.chain.get(), 8, true};
    const CTxDestination dest{w.NewAddress(PQAddressType::HYBRID)};
    PQKeyRecord good;
    BOOST_REQUIRE(w.Database().MakeBatch()->Read(std::make_pair(DBKeys::PQ_KEY, std::make_pair(static_cast<uint8_t>(PQAddressType::HYBRID), uint32_t{0})), good));

    TestWallet loaded{m_node.chain.get(), 8, false};
    PQKeyRecord truncated{good};
    truncated.shrincs.pop_back();
    loaded.man.LoadKey(PQAddressType::HYBRID, 0, truncated);
    PQKeyRecord wrong_type{good};
    wrong_type.ecdsa[0] = 0x04;
    loaded.man.LoadKey(PQAddressType::HYBRID, 1, wrong_type);
    PQKeyRecord missing{good};
    missing.ecdsa.clear();
    loaded.man.LoadKey(PQAddressType::HYBRID, 2, missing);
    loaded.man.LoadKey(static_cast<PQAddressType>(9), 0, good);
    BOOST_CHECK(loaded.man.ListAddresses().empty());
    BOOST_CHECK_EQUAL(loaded.man.IsMine(dest), ISMINE_NO);

    loaded.man.LoadKey(PQAddressType::HYBRID, 0, good);
    BOOST_CHECK_EQUAL(loaded.man.IsMine(dest), ISMINE_SPENDABLE);
    // A key that came without a state record never signs statefully
    Spend spend{loaded.man, dest};
    BOOST_CHECK(spend.Verifies());
    BOOST_CHECK_EQUAL(spend.LargestSignature(), shrincs::STATELESS_SIG_SIZE + 1);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
