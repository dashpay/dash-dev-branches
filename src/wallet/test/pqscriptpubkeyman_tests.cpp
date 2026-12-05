// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <crypto/hmac_sha512.h>
#include <hash.h>
#include <key.h>
#include <policy/policy.h>
#include <pqsig/ledger.h>
#include <pqsig/pqscript.h>
#include <pqsig/pqsig.h>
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
#include <functional>
#include <array>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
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

/**
 * What a node tells wallets of a transaction it refused because another spend of an input is
 * known (CheckRefusedPQSpend in validation.cpp): the SHRINCS signatures made with a state that
 * verify, in the inputs that spend a post-quantum output and may carry one. A script that
 * fails ends it, as it gets the peer scored there.
 */
class RefusedSpendChecker : public MutableTransactionSignatureChecker
{
public:
    RefusedSpendChecker(const CMutableTransaction* tx, unsigned int in, const CAmount& amount, const PrecomputedTransactionData& txdata,
                        std::vector<pqsig::VerifiedStatefulSignature>& verified)
        : MutableTransactionSignatureChecker{tx, in, amount, txdata, MissingDataBehavior::FAIL}, m_verified{verified} {}

protected:
    bool VerifyPQSignature(uint8_t key_type, Span<const unsigned char> sig, Span<const unsigned char> pubkey, const uint256& sighash) const override
    {
        if (!MutableTransactionSignatureChecker::VerifyPQSignature(key_type, sig, pubkey, sighash)) return false;
        if (key_type == pqsig::KEY_TYPE_SHRINCS && sig.size() <= shrincs::STATEFUL_SIG_SIZE_MAX) {
            pqsig::VerifiedStatefulSignature verified;
            verified.pubkey.push_back(key_type);
            verified.pubkey.insert(verified.pubkey.end(), pubkey.begin(), pubkey.end());
            verified.signature.assign(sig.begin(), sig.end());
            verified.id = pqsig::SignatureId(sig);
            verified.message = sighash;
            m_verified.push_back(std::move(verified));
        }
        return true;
    }

private:
    std::vector<pqsig::VerifiedStatefulSignature>& m_verified;
};

/** What a node records of a signature it verified, when it is the first for its key and state (pqsig::SignatureLedger). */
std::optional<pqsig::LedgerEntry> AsRecorded(const pqsig::VerifiedStatefulSignature& verified)
{
    const auto state{shrincs::StateCounterFromSignature(verified.signature, pqsig::SignatureLedger::SHAPE, pqsig::SignatureLedger::DEPTH)};
    if (!state) return std::nullopt;
    return pqsig::LedgerEntry{verified.pubkey, *state, verified.message, verified.id, /*second=*/false, /*sequence=*/0};
}

std::vector<pqsig::VerifiedStatefulSignature> VerifiedByNode(const CMutableTransaction& tx, std::vector<CTxOut> spent)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::move(spent), /*force=*/true);
    std::vector<pqsig::VerifiedStatefulSignature> verified;
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        const CTxOut& output{txdata.m_spent_outputs.at(i)};
        if (!output.scriptPubKey.IsPayToMerkleRoot() || !pqsig::HasPQSpendShape(tx.vin[i]) || !pqsig::MayCarryStatefulSignature(tx.vin[i].scriptSig)) continue;
        const RefusedSpendChecker checker{&tx, i, output.nValue, txdata, verified};
        if (!VerifyScript(tx.vin[i].scriptSig, output.scriptPubKey, STANDARD_PQ_SCRIPT_VERIFY_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ, checker)) break;
    }
    return verified;
}

/** The branch of a master key that the seed of a test wallet makes: all the earlier derivation took of the wallet. */
platformkeys::ExtKey256 TestBranch(uint8_t seed_byte, const platformkeys::Path& path)
{
    platformkeys::ExtKey256 out;
    const uint256 secret{(HashWriter{} << std::string{"test branch"} << seed_byte << static_cast<uint64_t>(path.size())).GetSHA256()};
    out.key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    out.chaincode = (HashWriter{} << std::string{"test chain code"} << seed_byte).GetSHA256();
    return out;
}

/** What a key manager asks its wallet, of a wallet that is locked when the test says so. */
struct LockableStorage final : WalletStorage {
    WalletStorage& wallet;
    const bool& unlocked;
    LockableStorage(WalletStorage& wallet_in, const bool& unlocked_in) : wallet{wallet_in}, unlocked{unlocked_in} {}
    std::string GetDisplayName() const override { return wallet.GetDisplayName(); }
    WalletDatabase& GetDatabase() const override { return wallet.GetDatabase(); }
    bool IsWalletFlagSet(uint64_t flag) const override { return wallet.IsWalletFlagSet(flag); }
    void UnsetBlankWalletFlag(WalletBatch& batch) override { wallet.UnsetBlankWalletFlag(batch); }
    bool CanSupportFeature(enum WalletFeature feature) const override { return wallet.CanSupportFeature(feature); }
    void SetMinVersion(enum WalletFeature feature, WalletBatch* batch) override { wallet.SetMinVersion(feature, batch); }
    bool WithEncryptionKey(std::function<bool(const CKeyingMaterial&)> cb) const override { return wallet.WithEncryptionKey(cb); }
    bool HasEncryptionKeys() const override { return wallet.HasEncryptionKeys(); }
    bool IsLocked(bool) const override { return !unlocked; }
    void UpdateProgress(const std::string& title, int progress) override { wallet.UpdateProgress(title, progress); }
    void NewKeyPoolCallback() override { wallet.NewKeyPoolCallback(); }
    void KeepDestinationCallback(bool erased) override { wallet.KeepDestinationCallback(erased); }
    void TopUpCallback(const std::set<CScript>& scripts, ScriptPubKeyMan* spk_man) override { wallet.TopUpCallback(scripts, spk_man); }
};

/** A wallet database with a post-quantum key manager on a seed that can be locked away. */
struct TestWallet {
    CWallet wallet;
    bool unlocked{true};
    LockableStorage storage{wallet, unlocked};
    //! What the wallet's seed is made of. Changing it is what importing other descriptors does.
    uint8_t seed_byte;
    //! The seeds of the descriptors that are in the wallet and not active: the ones it had before such an import
    std::vector<uint8_t> inactive_seeds;
    fs::path permit_dir;
    //! The block the wallet has gone through last
    std::optional<std::pair<int, uint256>> position{std::pair{100, uint256{100}}};
    PQScriptPubKeyMan man;

    /**
     * stateful: the wallet has just generated its seed and its user asks for stateful signing.
     * records: what the database holds, which the manager is loaded from the way a wallet that
     * is opened loads it. is_copy: the database carries the mark of a backupwallet copy.
     * commit: the load went through and the wallet is going to be used.
     */
    TestWallet(interfaces::Chain* chain, uint8_t seed_byte_in, bool stateful, MockableData records = {},
               std::optional<fs::path> permit_dir_in = std::nullopt, bool is_copy = false, bool commit = true,
               std::function<bool(const std::vector<pqsig::TypedPubKey>&, bool)> namer_from_the_start = {})
        : wallet{chain, "", CreateMockableWalletDatabase(records)},
          seed_byte{seed_byte_in},
          permit_dir{permit_dir_in ? *permit_dir_in : NewPermitDir()},
          man{storage, wallet.cs_wallet,
              [this](SecureVector& seed) {
                  if (!unlocked) return false;
                  seed.assign(64, seed_byte);
                  return true;
              },
              [this](const platformkeys::Path& path, platformkeys::ExtKey256& out) {
                  if (!unlocked) return false;
                  out = TestBranch(seed_byte, path);
                  return out.key.IsValid();
              },
              /*coin_type=*/1, TEST_KEYPOOL, permit_dir}
    {
        man.SetSeedSearch(
            [this](const std::function<bool(const SecureVector&)>& take) {
                if (!unlocked) return false;
                std::vector<uint8_t> seeds{seed_byte};
                seeds.insert(seeds.end(), inactive_seeds.begin(), inactive_seeds.end());
                for (const uint8_t byte : seeds) {
                    SecureVector seed;
                    seed.assign(64, byte);
                    if (take(seed)) return true;
                }
                return false;
            },
            [this](const platformkeys::Path& path, const std::function<bool(const platformkeys::ExtKey256&)>& take) {
                if (!unlocked) return false;
                std::vector<uint8_t> seeds{seed_byte};
                seeds.insert(seeds.end(), inactive_seeds.begin(), inactive_seeds.end());
                for (const uint8_t byte : seeds) {
                    if (take(TestBranch(byte, path))) return true;
                }
                return false;
            });
        man.SetChainPosition([this] { return position; });
        // (a wallet gives its manager the way to the node before it reads its file)
        if (namer_from_the_start) man.SetKeyNamer(std::move(namer_from_the_start));
        LoadRecords(records);
        man.FinishLoad(is_copy);
        if (commit) man.CommitLoad();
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

    /** A transaction that spends one output of the address and that the node refused: what the node tells of it. */
    size_t ObserveRefused(const CTxDestination& dest, const CMutableTransaction& tx)
    {
        const auto verified{VerifiedByNode(tx, {CTxOut{COIN, GetScriptForDestination(dest)}})};
        for (const auto& seen : verified) {
            if (const auto recorded{AsRecorded(seen)}) man.ObserveVerifiedSignature(*recorded);
        }
        return verified.size();
    }

    /** The token in the permit file outside the database, if there is one. */
    std::optional<std::string> PermitFile()
    {
        if (!fs::exists(permit_dir)) return std::nullopt;
        const fs::directory_iterator first{permit_dir};
        if (first == fs::directory_iterator{}) return std::nullopt;
        std::ifstream in{first->path()};
        return std::string{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    }
};

std::string RecordType(const SerializeData& raw_key)
{
    DataStream key{raw_key};
    std::string type;
    key >> type;
    return type;
}

/** A spend of one output of the given address, signed by the wallet if it can. */
struct Spend {
    CMutableTransaction tx;
    std::map<COutPoint, Coin> coins;
    bool complete{false};

    Spend(const PQScriptPubKeyMan& man, const CTxDestination& dest, uint8_t salt = 1, CAmount pays = COIN - 1000)
    {
        const COutPoint outpoint{uint256{salt}, 0};
        coins.emplace(outpoint, Coin{CTxOut{COIN, GetScriptForDestination(dest)}, 1, false});
        tx.nVersion = 2;
        tx.vin.emplace_back(outpoint);
        tx.vout.emplace_back(pays, CScript{} << OP_TRUE);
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

BOOST_AUTO_TEST_CASE(the_wallet_names_its_stateful_keys_to_whoever_watches)
{
    // A node tells a wallet of verified signatures under the keys the wallet has named to it
    // and of no others: the wallet names every SHRINCS key it has, and each one it makes
    TestWallet w{m_node.chain.get(), 3, true};
    w.NewAddress(PQAddressType::SHRINCS);
    w.NewAddress(PQAddressType::SLHDSA);
    std::set<pqsig::TypedPubKey> named;
    w.man.SetKeyNamer([&named](const std::vector<pqsig::TypedPubKey>& keys, bool name) {
        for (const auto& key : keys) BOOST_CHECK_EQUAL(name ? named.insert(key).second : named.erase(key) == 1, true);
        return true;
    });
    // The one handed out and the ones that are ready; no key of the other type
    BOOST_CHECK_EQUAL(named.size(), 1U + TEST_KEYPOOL);
    for (const auto& key : named) BOOST_CHECK_EQUAL(key.front(), pqsig::KEY_TYPE_SHRINCS);
    w.NewAddress(PQAddressType::SHRINCS);
    BOOST_CHECK_EQUAL(named.size(), 2U + TEST_KEYPOOL);

    // A wallet that is opened names the same keys
    TestWallet again{m_node.chain.get(), 3, false, w.Records(), w.permit_dir};
    std::set<pqsig::TypedPubKey> named_again;
    again.man.SetKeyNamer([&named_again](const std::vector<pqsig::TypedPubKey>& keys, bool name) {
        for (const auto& key : keys) BOOST_CHECK_EQUAL(name ? named_again.insert(key).second : named_again.erase(key) == 1, true);
        return true;
    });
    BOOST_CHECK(named_again == named);
    // In the order of a wallet that is loaded, which can name before it reads its file: the
    // keys of the file are named in one call when the load has gone through, whether the
    // wallet then makes a key or not, and not before
    {
        std::vector<size_t> calls;
        std::set<pqsig::TypedPubKey> named_at_load;
        const auto namer{[&](const std::vector<pqsig::TypedPubKey>& keys, bool name) {
            BOOST_CHECK(name);
            calls.push_back(keys.size());
            named_at_load.insert(keys.begin(), keys.end());
            return true;
        }};
        TestWallet refused{m_node.chain.get(), 3, false, w.Records(), w.permit_dir, /*is_copy=*/false, /*commit=*/false, namer};
        BOOST_CHECK(calls.empty());
        TestWallet loaded{m_node.chain.get(), 3, false, w.Records(), w.permit_dir, /*is_copy=*/false, /*commit=*/true, namer};
        BOOST_CHECK((calls == std::vector<size_t>{named.size()}));
        BOOST_CHECK(named_at_load == named);
        // (one that it makes afterwards is named when it is made)
        loaded.NewAddress(PQAddressType::SHRINCS);
        BOOST_CHECK((calls == std::vector<size_t>{named.size(), 1}));
    }
    // While the node does not take the names (it could not write them), no address is handed
    // out and no key signs with a state: a second signer of such a key would not be found out
    {
        bool node_takes_names{true};
        std::vector<size_t> calls;
        TestWallet own{m_node.chain.get(), 49, true, {}, std::nullopt, /*is_copy=*/false, /*commit=*/true,
                       [&](const std::vector<pqsig::TypedPubKey>& keys, bool name) {
                           if (name) calls.push_back(keys.size());
                           return node_takes_names;
                       }};
        const CTxDestination first{own.NewAddress(PQAddressType::SHRINCS)};
        BOOST_CHECK(Spend(own.man, first, 1).IsStateful());
        BOOST_CHECK(own.man.StatefulWaitingReason().empty());
        node_takes_names = false;
        const size_t calls_before{calls.size()};
        // The address that was ready had its name with the node: it is handed out. The key
        // that is made behind it has not, and from there on nothing is.
        BOOST_CHECK(own.man.GetNewPQDestination(PQAddressType::SHRINCS));
        BOOST_CHECK_EQUAL(calls.size(), calls_before + 1);
        BOOST_CHECK(!own.man.GetNewPQDestination(PQAddressType::SHRINCS));
        BOOST_CHECK(own.man.StatefulWaitingReason().find("could not record the keys") != std::string::npos);
        const Spend meanwhile{own.man, first, 2};
        BOOST_CHECK(meanwhile.complete && meanwhile.Verifies() && !meanwhile.IsStateful());
        // (asked again, it tells the node again, and hands out nothing while the node does not take the names)
        const size_t calls_meanwhile{calls.size()};
        BOOST_CHECK(!own.man.GetNewPQDestination(PQAddressType::SHRINCS));
        BOOST_CHECK_GT(calls.size(), calls_meanwhile);
        // When the node takes them, the wallet goes on
        node_takes_names = true;
        BOOST_CHECK(own.man.GetNewPQDestination(PQAddressType::SHRINCS));
        BOOST_CHECK(own.man.StatefulWaitingReason().empty());
        BOOST_CHECK(Spend(own.man, first, 3).IsStateful());
    }
    // And takes every name back when it is unloaded, each once
    again.man.UnnameKeys();
    BOOST_CHECK(named_again.empty());
    again.man.UnnameKeys();
    w.man.UnnameKeys();
    BOOST_CHECK(named.empty());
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

    CScript first_script_sig;
    for (uint64_t n = 0; n < 3; ++n) {
        const uint256 token_before{w.StoredPermit()->token};
        Spend spend{w.man, dest, static_cast<uint8_t>(n + 1)};
        BOOST_REQUIRE(spend.complete);
        if (n == 0) first_script_sig = spend.tx.vin[0].scriptSig;
        BOOST_CHECK(spend.Verifies());
        BOOST_CHECK_EQUAL(spend.SignatureSizes().at(0), FIRST_STATEFUL_SIG + 16 * n + 1);
        BOOST_CHECK_EQUAL(spend.State(), n);
        BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, 0)->next, n + 1);
        // What the state signed is on record, and the permit is a new one
        const auto used{w.StoredUsedState(PQAddressType::SHRINCS, 0, n)};
        BOOST_REQUIRE(used);
        BOOST_CHECK_EQUAL(used->kind, PQUsedState::SIGNED_HERE);
        BOOST_CHECK(w.StoredPermit()->token != token_before);
        // The permit names the states it was written with
        BOOST_CHECK_EQUAL(w.StoredPermit()->states_taken, n + 1);
    }

    // If the state cannot be written, nothing is signed
    w.Database().m_pass = false;
    BOOST_CHECK(!Spend(w.man, dest, 9).complete);
    BOOST_CHECK_EQUAL(*w.Info(dest).state_next, 3U);
    w.Database().m_pass = true;
    Spend spend{w.man, dest, 10};
    BOOST_CHECK(spend.complete);
    BOOST_CHECK_EQUAL(spend.SignatureSizes().at(0), FIRST_STATEFUL_SIG + 16 * 3 + 1);

    // A state is the scarce thing. The same transaction signed again is signed with the state
    // it was signed with before: the signature is the same one, no state is taken for it and
    // nothing is written, however often and in whatever order it is asked for.
    const uint256 token{w.StoredPermit()->token};
    Spend again{w.man, dest, 10};
    BOOST_CHECK(again.tx.vin[0].scriptSig == spend.tx.vin[0].scriptSig);
    Spend first_again{w.man, dest, 1};
    BOOST_CHECK(first_again.tx.vin[0].scriptSig == first_script_sig);
    BOOST_CHECK_EQUAL(first_again.State(), 0U);
    w.Database().m_pass = false;
    BOOST_CHECK(Spend(w.man, dest, 2).tx.vin[0].scriptSig.size() == first_script_sig.size() + 16);
    w.Database().m_pass = true;
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, 0)->next, 4U);
    BOOST_CHECK(w.StoredPermit()->token == token);
    // Another transaction takes the next state
    BOOST_CHECK_EQUAL(Spend(w.man, dest, 11).State(), 4U);

    // A wallet that no longer signs statefully does not return to a state for a message either
    w.man.DisableStateful();
    BOOST_CHECK_EQUAL(Spend(w.man, dest, 10).SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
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
    Spend after{w.man, dest, 2};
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

BOOST_AUTO_TEST_CASE(what_each_sign_of_a_second_signer_does)
{
    // The table of the DIP's "When the promise is broken". A wallet signs statefully with the
    // keys of `signed_a` and `signed_b` and with none of `unsigned_c`. Then it comes by one
    // piece of evidence that it is not the only one with its seed. For each: does stateful
    // signing end, is another signer on record, and which keys are marked as reused, which
    // is what has their coins moved now and whenever more arrive.
    enum class How { VALIDATED, REFUSED, AFTER_RELOAD };
    struct Expected {
        bool ended;
        bool another_signer;
        bool evidence_key_reused;
        bool signed_keys_reused;
    };
    uint8_t seed{40};
    // The wallet, and a copy of its whole data directory made at the given moment
    struct Pair {
        std::unique_ptr<TestWallet> holder, twin;
        CTxDestination signed_a, signed_b, unsigned_c;
    };
    const auto make{[&](bool twin_before_signing, bool holder_signs = true) {
        Pair pair;
        pair.holder = std::make_unique<TestWallet>(m_node.chain.get(), ++seed, true);
        TestWallet& w{*pair.holder};
        pair.signed_a = w.NewAddress(PQAddressType::SHRINCS);
        pair.signed_b = w.NewAddress(PQAddressType::HYBRID);
        pair.unsigned_c = w.NewAddress(PQAddressType::SHRINCS);
        const auto copy{[&] { pair.twin = std::make_unique<TestWallet>(m_node.chain.get(), seed, false, w.Records(), CopyOfPermitDir(w.permit_dir)); }};
        if (twin_before_signing) copy();
        if (holder_signs) {
            BOOST_REQUIRE_EQUAL(Spend(w.man, pair.signed_a, 1).State(), 0U);
            BOOST_REQUIRE_EQUAL(Spend(w.man, pair.signed_b, 2).State(), 0U);
        }
        if (!twin_before_signing) copy();
        BOOST_REQUIRE(pair.twin->man.IsStatefulAllowed());
        return pair;
    }};
    const auto check{[&](const std::string& row, Pair& pair, const CTxDestination& evidence_key, const Expected& expected, TestWallet* reloaded = nullptr) {
        BOOST_TEST_CONTEXT(row)
        {
            TestWallet& w{reloaded ? *reloaded : *pair.holder};
            BOOST_CHECK_EQUAL(!w.man.IsStatefulAllowed(), expected.ended);
            BOOST_CHECK_EQUAL(w.man.GetStatefulEnded().has_value(), expected.ended);
            if (expected.ended) BOOST_CHECK_EQUAL(w.man.GetStatefulEnded()->another_signer, expected.another_signer);
            std::set<CScript> wanted;
            if (expected.evidence_key_reused) wanted.insert(GetScriptForDestination(evidence_key));
            if (expected.signed_keys_reused) {
                wanted.insert(GetScriptForDestination(pair.signed_a));
                wanted.insert(GetScriptForDestination(pair.signed_b));
            }
            const std::vector<CScript> reused{w.man.ReusedScripts()};
            BOOST_CHECK(std::set<CScript>(reused.begin(), reused.end()) == wanted);
            for (const CTxDestination& dest : {pair.signed_a, pair.signed_b, pair.unsigned_c}) {
                BOOST_CHECK_EQUAL(w.Info(dest).reused, wanted.count(GetScriptForDestination(dest)) > 0);
                // No key signs with a state again once stateful signing has ended
                if (expected.ended) BOOST_CHECK(!Spend(w.man, dest, 9).IsStateful());
            }
            // What is known stays known when the wallet is opened again
            TestWallet reopened{m_node.chain.get(), w.seed_byte, false, w.Records(), w.permit_dir};
            const std::vector<CScript> still{reopened.man.ReusedScripts()};
            BOOST_CHECK(std::set<CScript>(still.begin(), still.end()) == wanted);
            BOOST_CHECK_EQUAL(!reopened.man.IsStatefulAllowed(), expected.ended);
        }
    }};
    const auto show{[&](Pair& pair, const CTxDestination& key, const CMutableTransaction& tx, How how) -> std::unique_ptr<TestWallet> {
        TestWallet& w{*pair.holder};
        if (how == How::VALIDATED) {
            w.Observe(key, tx);
        } else if (how == How::REFUSED) {
            w.ObserveRefused(key, tx);
        } else {
            // The wallet was closed, and finds the signature in a block when it rescans
            auto reloaded{std::make_unique<TestWallet>(m_node.chain.get(), w.seed_byte, false, w.Records(), w.permit_dir)};
            BOOST_REQUIRE(reloaded->man.IsStatefulAllowed());
            reloaded->Observe(key, tx);
            return reloaded;
        }
        return nullptr;
    }};

    for (const How how : {How::VALIDATED, How::REFUSED, How::AFTER_RELOAD}) {
        const std::string by{how == How::VALIDATED ? " (in a block or the mempool)" : how == How::REFUSED ? " (in a refused transaction)" : " (in a block, after a reload)"};
        {
            // The copy was made before the wallet signed: both signed with state 0 of the key
            Pair pair{make(/*twin_before_signing=*/true)};
            const Spend theirs{pair.twin->man, pair.signed_a, 1, COIN - 2000};
            BOOST_REQUIRE_EQUAL(theirs.State(), 0U);
            const auto reloaded{show(pair, pair.signed_a, theirs.tx, how)};
            check("a state this wallet signed with, under another message" + by, pair, pair.signed_a,
                  {.ended = true, .another_signer = true, .evidence_key_reused = true, .signed_keys_reused = true}, reloaded.get());
        }
        {
            // The copy signed twice. The wallet is never shown its first signature, which used
            // the state the wallet used: the transaction lost against the wallet's own.
            Pair pair{make(/*twin_before_signing=*/true)};
            BOOST_REQUIRE_EQUAL(Spend(pair.twin->man, pair.signed_a, 1, COIN - 2000).State(), 0U);
            const Spend later{pair.twin->man, pair.signed_a, 3};
            BOOST_REQUIRE_EQUAL(later.State(), 1U);
            const auto reloaded{show(pair, pair.signed_a, later.tx, how)};
            check("a state this wallet did not use, of a key it signed with" + by, pair, pair.signed_a,
                  {.ended = true, .another_signer = true, .evidence_key_reused = true, .signed_keys_reused = true}, reloaded.get());
        }
        {
            // The same, and the signature the wallet is shown is of a key it never signed with.
            // The copy takes the states of the other keys as the wallet does all the same.
            Pair pair{make(/*twin_before_signing=*/true)};
            const Spend other_key{pair.twin->man, pair.unsigned_c, 4};
            BOOST_REQUIRE_EQUAL(other_key.State(), 0U);
            const auto reloaded{show(pair, pair.unsigned_c, other_key.tx, how)};
            check("a state of a key this wallet never signed with" + by, pair, pair.unsigned_c,
                  {.ended = true, .another_signer = true, .evidence_key_reused = false, .signed_keys_reused = true}, reloaded.get());
        }
        {
            // A wallet that signed with no state has none that another signer can have used too
            Pair pair{make(/*twin_before_signing=*/true, /*holder_signs=*/false)};
            const Spend theirs{pair.twin->man, pair.signed_a, 5};
            const auto reloaded{show(pair, pair.signed_a, theirs.tx, how)};
            check("a state of a key, in a wallet that signed with none" + by, pair, pair.signed_a,
                  {.ended = true, .another_signer = true, .evidence_key_reused = false, .signed_keys_reused = false}, reloaded.get());
        }
    }
    {
        // Two signatures of one state that are both someone else's
        Pair pair{make(/*twin_before_signing=*/true)};
        TestWallet third{m_node.chain.get(), pair.holder->seed_byte, false, pair.twin->Records(), CopyOfPermitDir(pair.twin->permit_dir)};
        const Spend one{pair.twin->man, pair.unsigned_c, 6};
        const Spend two{third.man, pair.unsigned_c, 7};
        BOOST_REQUIRE_EQUAL(one.State(), two.State());
        pair.holder->Observe(pair.unsigned_c, one.tx);
        pair.holder->ObserveRefused(pair.unsigned_c, two.tx);
        check("two signatures of one state, neither of them this wallet's", pair, pair.unsigned_c,
              {.ended = true, .another_signer = true, .evidence_key_reused = true, .signed_keys_reused = true});
    }
    {
        // The wallet's own signatures, however it comes by them, are no evidence of anything
        Pair pair{make(/*twin_before_signing=*/false)};
        const Spend own{pair.holder->man, pair.signed_a, 8};
        pair.holder->Observe(pair.signed_a, own.tx);
        pair.holder->ObserveRefused(pair.signed_a, own.tx);
        check("its own signature", pair, pair.signed_a, {.ended = false, .another_signer = false, .evidence_key_reused = false, .signed_keys_reused = false});
    }
    {
        // The permit outside the file is not the file's: another copy of the file took a state.
        // The permit is what makes sure that no two copies of one file take the same state, so
        // no state was used twice, and nothing has to move.
        Pair pair{make(/*twin_before_signing=*/false)};
        const MockableData older{pair.holder->Records()};
        BOOST_REQUIRE(Spend(pair.holder->man, pair.signed_a, 8).IsStateful());
        TestWallet stale{m_node.chain.get(), pair.holder->seed_byte, false, older, pair.holder->permit_dir};
        check("a permit that does not match when the file is loaded", pair, pair.signed_a,
              {.ended = true, .another_signer = false, .evidence_key_reused = false, .signed_keys_reused = false}, &stale);
        // The same file then sees the signature the newer file made, with a state it did not
        // use. That is what it has to expect: the file that holds the permission goes on.
        const Spend newer{pair.holder->man, pair.signed_a, 8};
        BOOST_REQUIRE_EQUAL(newer.State(), 1U);
        stale.Observe(pair.signed_a, newer.tx);
        check("and then a state it did not use", pair, pair.signed_a,
              {.ended = true, .another_signer = false, .evidence_key_reused = false, .signed_keys_reused = false}, &stale);
        // A state it did use, under another message, is what no file of the wallet expects:
        // a copy of the data directory signed as the wallet did
        const Spend theirs{pair.twin->man, pair.signed_a, 1, COIN - 2000};
        BOOST_REQUIRE_EQUAL(theirs.State(), 1U);
        TestWallet stale_again{m_node.chain.get(), pair.holder->seed_byte, false, pair.holder->Records(), CopyOfPermitDir(pair.twin->permit_dir)};
        BOOST_REQUIRE(!stale_again.man.IsStatefulAllowed());
        stale_again.ObserveRefused(pair.signed_a, theirs.tx);
        check("a state it has on record, under another message, in a file that is a copy", pair, pair.signed_a,
              {.ended = true, .another_signer = true, .evidence_key_reused = true, .signed_keys_reused = true}, &stale_again);
    }
    {
        // A wallet that was told to stop signing statefully held the permission until then
        Pair pair{make(/*twin_before_signing=*/true)};
        pair.holder->man.DisableStateful();
        check("stateful signing turned off", pair, pair.signed_a,
              {.ended = true, .another_signer = false, .evidence_key_reused = false, .signed_keys_reused = false});
        BOOST_REQUIRE_EQUAL(Spend(pair.twin->man, pair.signed_a, 1, COIN - 2000).State(), 0U);
        const Spend later{pair.twin->man, pair.signed_a, 3};
        pair.holder->Observe(pair.signed_a, later.tx);
        check("and then a state it did not use", pair, pair.signed_a,
              {.ended = true, .another_signer = true, .evidence_key_reused = true, .signed_keys_reused = true});
    }
    {
        // More states were taken than the permit says: the file was copied while it was written
        Pair pair{make(/*twin_before_signing=*/false)};
        MockableData torn{pair.holder->Records()};
        PQStatefulPermit permit{*pair.holder->StoredPermit()};
        permit.states_taken += 1;
        DataStream key, value;
        key << DBKeys::PQ_STATEFUL_PERMIT;
        value << permit;
        torn[SerializeData{key.begin(), key.end()}] = SerializeData{value.begin(), value.end()};
        TestWallet copy{m_node.chain.get(), pair.holder->seed_byte, false, torn, CopyOfPermitDir(pair.holder->permit_dir)};
        check("a count of states that does not match when the file is loaded", pair, pair.signed_a,
              {.ended = true, .another_signer = false, .evidence_key_reused = false, .signed_keys_reused = false}, &copy);
    }
    {
        // Numbers of states that no version writes, in two keys of a file, which add up around
        // 2^64 to what the permit says: each is taken as "none left", and the sum is not the
        // permit's
        Pair pair{make(/*twin_before_signing=*/false)};
        MockableData damaged{pair.holder->Records()};
        int changed{0};
        for (auto& [record_key, record_value] : damaged) {
            DataStream key{Span{record_key}};
            std::string type;
            key >> type;
            if (type != DBKeys::PQ_STATE || changed == 2) continue;
            DataStream value{Span{record_value}};
            PQKeyState state;
            value >> state;
            state.next += uint64_t{1} << 63;
            DataStream written;
            written << state;
            record_value = SerializeData{written.begin(), written.end()};
            ++changed;
        }
        BOOST_REQUIRE_EQUAL(changed, 2);
        TestWallet copy{m_node.chain.get(), pair.holder->seed_byte, false, damaged, CopyOfPermitDir(pair.holder->permit_dir)};
        check("numbers of states that add up to the permit's only around 2^64", pair, pair.signed_a,
              {.ended = true, .another_signer = false, .evidence_key_reused = false, .signed_keys_reused = false}, &copy);
        BOOST_CHECK(!Spend(copy.man, pair.signed_a, 9).IsStateful());
    }
    {
        // A copy made by backupwallet, wherever it is loaded
        Pair pair{make(/*twin_before_signing=*/false)};
        TestWallet backup{m_node.chain.get(), pair.holder->seed_byte, false, pair.holder->Records(), CopyOfPermitDir(pair.holder->permit_dir), /*is_copy=*/true};
        check("a file that backupwallet made", pair, pair.signed_a,
              {.ended = true, .another_signer = false, .evidence_key_reused = false, .signed_keys_reused = false}, &backup);
        backup.Observe(pair.signed_a, Spend(pair.holder->man, pair.signed_a, 8).tx);
        check("and then a state it did not use", pair, pair.signed_a,
              {.ended = true, .another_signer = false, .evidence_key_reused = false, .signed_keys_reused = false}, &backup);
    }
    {
        // Coins at an address the wallet has not handed out: another wallet holds the seed.
        // One that was restored from the seed signs with no state, so nothing has to move
        // until a signature shows that this one does.
        Pair pair{make(/*twin_before_signing=*/false)};
        const CTxDestination beyond{pair.twin->NewAddress(PQAddressType::SHRINCS)};
        {
            WalletBatch batch{pair.holder->wallet.GetDatabase()};
            pair.holder->man.MarkUnusedAddresses(batch, GetScriptForDestination(beyond), std::nullopt);
        }
        check("coins at an address this wallet did not hand out", pair, beyond,
              {.ended = true, .another_signer = true, .evidence_key_reused = false, .signed_keys_reused = false});
        const Spend theirs{pair.twin->man, beyond, 5};
        BOOST_REQUIRE(theirs.IsStateful());
        pair.holder->Observe(beyond, theirs.tx);
        check("and then a stateful signature that is not this wallet's", pair, beyond,
              {.ended = true, .another_signer = true, .evidence_key_reused = false, .signed_keys_reused = true});
    }
    {
        // A record of why stateful signing ended that an earlier version wrote has no word on
        // whether the file held the permit. Without another signer on record it is read as a
        // file that did not, which does what that version did: nothing more.
        for (const bool another_signer : {false, true}) {
            DataStream old_record;
            old_record << std::string{"as an earlier version wrote it"} << another_signer;
            PQStatefulEnded read;
            old_record >> read;
            BOOST_CHECK_EQUAL(read.another_signer, another_signer);
            BOOST_CHECK_EQUAL(read.superseded, !another_signer);
        }
        for (const bool superseded : {false, true}) {
            DataStream record;
            record << PQStatefulEnded{"as this version writes it", /*another_signer=*/false, superseded};
            PQStatefulEnded read;
            record >> read;
            BOOST_CHECK_EQUAL(read.superseded, superseded);
            // An earlier version reads what it knows and leaves the rest
            DataStream again;
            again << PQStatefulEnded{"as this version writes it", /*another_signer=*/true, superseded};
            std::string reason;
            bool another_signer{false};
            again >> reason >> another_signer;
            BOOST_CHECK(another_signer);
        }
    }
    {
        // A wallet that was restored from the seed signs stateless. That shows nothing.
        Pair pair{make(/*twin_before_signing=*/false)};
        TestWallet restored{m_node.chain.get(), pair.holder->seed_byte, false};
        BOOST_REQUIRE(restored.NewAddress(PQAddressType::SHRINCS) == pair.signed_a);
        const Spend stateless{restored.man, pair.signed_a, 5};
        BOOST_REQUIRE(stateless.complete && !stateless.IsStateful());
        pair.holder->Observe(pair.signed_a, stateless.tx);
        pair.holder->ObserveRefused(pair.signed_a, stateless.tx);
        check("a stateless signature that is not this wallet's", pair, pair.signed_a,
              {.ended = false, .another_signer = false, .evidence_key_reused = false, .signed_keys_reused = false});
    }
}

BOOST_AUTO_TEST_CASE(the_size_is_exact_where_the_state_is_known)
{
    TestWallet w{m_node.chain.get(), 21, true};
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    const auto provider{w.man.GetSolvingProvider(GetScriptForDestination(dest))};
    BOOST_REQUIRE(provider);
    std::vector<pqsig::LeafSpend> leaves;
    BOOST_REQUIRE(provider->GetPQLeafSpends(uint256{std::get<PQMerkleRoot>(dest)}, leaves));
    const auto keys{pqsig::ParseAllOfLeafScript(leaves.at(0).script)};
    BOOST_REQUIRE(keys);
    const auto size_at{[](uint64_t state) {
        return shrincs::SignatureSize(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, state < CAPACITY ? std::optional{state} : std::nullopt);
    }};

    // A transaction that is signed before the wallet does anything else: input j of a key signs
    // with the state j after the next one, and that is the size its fee is worked out for
    for (const uint64_t next : {uint64_t{0}, uint64_t{63}, uint64_t{247}, uint64_t{248}, uint64_t{255}, uint64_t{256}}) {
        w.man.LoadState(PQAddressType::SHRINCS, 0, PQKeyState{next});
        const PQSizeEstimate exact{&w.man, /*exact=*/true};
        size_t estimated{0}, actual{0};
        for (uint64_t input = 0; input < 18; ++input) {
            BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)), size_at(next + input));
            estimated += size_at(next + input);
            actual += size_at(next + input);
        }
        BOOST_CHECK_EQUAL(estimated, actual);
        // Each estimate made on the way counts its inputs from the first, and is exact too:
        // the session it is made in decides
        const PQSizeEstimate inner{&w.man};
        BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)), size_at(next));
        BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)), size_at(next + 1));
    }

    // The last states cost what they cost, not what a stateless signature costs
    w.man.LoadState(PQAddressType::SHRINCS, 0, PQKeyState{CAPACITY - 1});
    {
        const PQSizeEstimate exact{&w.man, /*exact=*/true};
        BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)), shrincs::STATEFUL_SIG_SIZE_MAX);
        BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)), shrincs::STATELESS_SIG_SIZE);
    }
    BOOST_CHECK_EQUAL(Spend(w.man, dest).SignatureSizes().at(0), shrincs::STATEFUL_SIG_SIZE_MAX + 1);

    // Where something else may sign before this transaction is signed, a few states are allowed for
    const CTxDestination second{w.NewAddress(PQAddressType::SHRINCS)};
    const auto second_provider{w.man.GetSolvingProvider(GetScriptForDestination(second))};
    std::vector<pqsig::LeafSpend> second_leaves;
    BOOST_REQUIRE(second_provider->GetPQLeafSpends(uint256{std::get<PQMerkleRoot>(second)}, second_leaves));
    const auto second_keys{pqsig::ParseAllOfLeafScript(second_leaves.at(0).script)};
    const PQSizeEstimate allowance{&w.man};
    BOOST_CHECK_EQUAL(second_provider->GetPQSignatureSize(second_keys->at(0)), size_at(PQ_SIGNATURE_SIZE_STATE_HEADROOM));
    {
        // A session inside one that is not exact is not exact, whatever it asks for
        const PQSizeEstimate inner{&w.man, /*exact=*/true};
        BOOST_CHECK_EQUAL(second_provider->GetPQSignatureSize(second_keys->at(0)), size_at(PQ_SIGNATURE_SIZE_STATE_HEADROOM));
    }
}

BOOST_AUTO_TEST_CASE(a_file_copied_while_a_signature_was_recorded)
{
    // A signature writes the state it takes, what it signs and a new permit in one transaction.
    // A copy of the file made while that transaction was being written can hold the pages of
    // the new permit next to the pages of the old state.
    TestWallet w{m_node.chain.get(), 22, true};
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    BOOST_REQUIRE_EQUAL(Spend(w.man, dest, 1).State(), 0U);
    const MockableData before{w.Records()};
    BOOST_REQUIRE_EQUAL(Spend(w.man, dest, 2).State(), 1U);
    const MockableData after{w.Records()};

    MockableData torn;
    for (const auto& [key, value] : after) {
        const std::string type{RecordType(key)};
        if (type == DBKeys::PQ_STATE || type == DBKeys::PQ_USED_STATE) continue;
        torn[key] = value;
    }
    for (const auto& [key, value] : before) {
        const std::string type{RecordType(key)};
        if (type == DBKeys::PQ_STATE || type == DBKeys::PQ_USED_STATE) torn[key] = value;
    }
    // The permit in the copy is the one the file outside holds, and the state is one behind
    BOOST_REQUIRE_EQUAL(w.StoredPermit()->states_taken, 2U);
    {
        TestWallet copy{m_node.chain.get(), 22, false, torn, w.permit_dir};
        BOOST_CHECK(!copy.StoredPermit());
        BOOST_CHECK(!copy.man.IsStatefulAllowed());
        BOOST_REQUIRE(copy.man.GetStatefulEnded());
        BOOST_CHECK(copy.man.GetStatefulEnded()->reason.find("copied while it was being written") != std::string::npos);
        BOOST_CHECK(!copy.man.GetStatefulEnded()->another_signer);
        // State 1 was signed with by the original. The copy does not sign with it again.
        Spend spend{copy.man, dest, 3};
        BOOST_CHECK(spend.Verifies());
        BOOST_CHECK(!spend.IsStateful());
        BOOST_CHECK_EQUAL(*copy.Info(dest).stateful_left, 0U);
    }
    // The file outside was not touched by the copy that was refused: the original goes on
    BOOST_CHECK(w.man.IsStatefulAllowed());
    BOOST_CHECK_EQUAL(Spend(w.man, dest, 4).State(), 2U);

    // A permit and states that belong together, more than one key among them
    const CTxDestination hybrid{w.NewAddress(PQAddressType::HYBRID)};
    BOOST_REQUIRE(Spend(w.man, hybrid, 5).IsStateful());
    BOOST_CHECK_EQUAL(w.StoredPermit()->states_taken, 4U);
    TestWallet whole{m_node.chain.get(), 22, false, w.Records(), w.permit_dir};
    BOOST_CHECK(whole.man.IsStatefulAllowed());
    BOOST_CHECK_EQUAL(whole.StoredPermit()->states_taken, 4U);
    BOOST_CHECK_EQUAL(Spend(whole.man, dest, 6).State(), 3U);
}

BOOST_AUTO_TEST_CASE(stateless_until_the_wallet_has_caught_up)
{
    // A data directory that is put back from a snapshot comes up behind the chain, which may
    // hold signatures the original made after the snapshot was taken
    TestWallet w{m_node.chain.get(), 23, true};
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    bool caught_up{false};
    w.man.SetCaughtUpCheck([&caught_up] { return caught_up; });
    const MockableData records{w.Records()};

    BOOST_CHECK(w.man.IsStatefulAllowed());
    BOOST_CHECK(w.man.IsStatefulWaiting());
    BOOST_REQUIRE_EQUAL(w.man.Warnings().size(), 1U);
    BOOST_CHECK(w.man.Warnings().at(0).find("until this wallet has caught up with the chain") != std::string::npos);
    Spend behind{w.man, dest, 1};
    BOOST_CHECK(behind.Verifies());
    BOOST_CHECK_EQUAL(behind.SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    const auto provider{w.man.GetSolvingProvider(GetScriptForDestination(dest))};
    std::vector<pqsig::LeafSpend> leaves;
    BOOST_REQUIRE(provider->GetPQLeafSpends(uint256{std::get<PQMerkleRoot>(dest)}, leaves));
    BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(pqsig::ParseAllOfLeafScript(leaves.at(0).script)->at(0)), shrincs::STATELESS_SIG_SIZE);
    // Nothing was taken and nothing ended: the states wait for the wallet
    BOOST_CHECK(w.Records() == records);
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, 0)->next, 0U);

    // What the chain shows while it catches up counts: here, a signature of the original
    TestWallet original{m_node.chain.get(), 23, false, records, CopyOfPermitDir(w.permit_dir)};
    Spend later{original.man, dest, 2};
    BOOST_REQUIRE_EQUAL(later.State(), 0U);
    {
        TestWallet restored{m_node.chain.get(), 23, false, records, CopyOfPermitDir(w.permit_dir)};
        bool restored_caught_up{false};
        restored.man.SetCaughtUpCheck([&restored_caught_up] { return restored_caught_up; });
        BOOST_CHECK(!Spend(restored.man, dest, 3).IsStateful());
        restored.Observe(dest, later.tx);
        restored_caught_up = true;
        BOOST_CHECK(!restored.man.IsStatefulAllowed());
        BOOST_CHECK(restored.man.GetStatefulEnded()->another_signer);
        BOOST_CHECK(!Spend(restored.man, dest, 4).IsStateful());
        BOOST_CHECK(!restored.Info(dest).reused);
    }

    caught_up = true;
    BOOST_CHECK(!w.man.IsStatefulWaiting());
    BOOST_CHECK(w.man.Warnings().empty());
    BOOST_CHECK_EQUAL(*w.Info(dest).stateful_left, CAPACITY);
    Spend spend{w.man, dest, 5};
    BOOST_CHECK(spend.IsStateful());
    BOOST_CHECK_EQUAL(spend.State(), 0U);
}

BOOST_AUTO_TEST_CASE(a_refused_double_spend_shows_the_other_signer)
{
    // Two copies of a whole data directory spend the same coin. Each node takes its own
    // transaction and refuses the other one, which is in no mempool and no block the wallet
    // is shown. The wallet is handed the refused transaction as it came from the network.
    TestWallet a{m_node.chain.get(), 24, true};
    const CTxDestination dest{a.NewAddress(PQAddressType::SHRINCS)};
    const CTxDestination hybrid{a.NewAddress(PQAddressType::HYBRID)};
    const MockableData records{a.Records()};
    const fs::path third_dir{CopyOfPermitDir(a.permit_dir)};
    TestWallet b{m_node.chain.get(), 24, false, records, CopyOfPermitDir(a.permit_dir)};
    BOOST_REQUIRE(a.man.IsStatefulAllowed() && b.man.IsStatefulAllowed());
    Spend from_a{a.man, dest, 1};
    Spend from_b{b.man, dest, 1, COIN - 2000};
    BOOST_REQUIRE_EQUAL(from_a.State(), 0U);
    BOOST_REQUIRE_EQUAL(from_b.State(), 0U);
    BOOST_REQUIRE(from_a.tx.vin[0].prevout == from_b.tx.vin[0].prevout);
    BOOST_REQUIRE(from_b.Verifies());
    // Such a transaction is told apart from others by its shape before anyone looks closer
    BOOST_CHECK(pqsig::HasPQSpendShape(from_b.tx.vin[0]));
    BOOST_CHECK(pqsig::HasPQSpendShape(Spend{a.man, hybrid, 7}.tx.vin[0]));
    {
        CMutableTransaction legacy{from_b.tx};
        legacy.vin[0].scriptSig = CScript{} << std::vector<unsigned char>(72, 0x30) << std::vector<unsigned char>(33, 0x02);
        BOOST_CHECK(!pqsig::HasPQSpendShape(legacy.vin[0]));
        legacy.vin[0].scriptSig.clear();
        BOOST_CHECK(!pqsig::HasPQSpendShape(legacy.vin[0]));
    }

    const auto with_script_sig{[](const CMutableTransaction& tx, const CScript& script_sig) {
        CMutableTransaction changed{tx};
        changed.vin[0].scriptSig = script_sig;
        return changed;
    }};
    const auto elements{[](const CScript& script_sig) {
        std::vector<std::vector<unsigned char>> result;
        CScript::const_iterator pc{script_sig.begin()};
        opcodetype opcode;
        std::vector<unsigned char> data;
        while (script_sig.GetOp(pc, opcode, data)) result.push_back(data);
        return result;
    }};
    const auto script_of{[](const std::vector<std::vector<unsigned char>>& pushes) {
        CScript script;
        for (const auto& push : pushes) script << push;
        return script;
    }};

    // Anyone can have a transaction refused. None of these is a second signature, and all but
    // the first is nothing the node tells a wallet of: no signature in it verifies.
    const MockableData untouched{a.Records()};
    const auto not_a_second_signature{[&a](const CTxDestination& address, const CMutableTransaction& tx, size_t told = 0) {
        BOOST_CHECK_EQUAL(a.ObserveRefused(address, tx), told);
        return a.man.IsStatefulAllowed();
    }};
    // the wallet's own transaction, again, and again in a wallet that was opened anew and
    // knows of its own signature only the message
    BOOST_CHECK(not_a_second_signature(dest, from_a.tx, 1));
    {
        TestWallet reopened{m_node.chain.get(), 24, false, a.Records(), a.permit_dir};
        BOOST_REQUIRE(reopened.man.IsStatefulAllowed());
        const MockableData before{reopened.Records()};
        BOOST_CHECK_EQUAL(reopened.ObserveRefused(dest, from_a.tx), 1U);
        BOOST_CHECK_EQUAL(reopened.ObserveRefused(dest, from_a.tx), 1U);
        BOOST_CHECK(reopened.man.IsStatefulAllowed());
        BOOST_CHECK(reopened.Records() == before);
    }
    // its own signature under another transaction, which it does not sign
    CMutableTransaction replayed{from_a.tx};
    replayed.vout[0].nValue -= 1;
    BOOST_CHECK(not_a_second_signature(dest, replayed));
    // the other copy's signature under another transaction
    CMutableTransaction moved{from_b.tx};
    moved.vout[0].nValue -= 1;
    BOOST_CHECK(not_a_second_signature(dest, moved));
    // a signature with one bit changed
    auto damaged{elements(from_b.tx.vin[0].scriptSig)};
    damaged.at(0).at(40) ^= 1;
    BOOST_CHECK(not_a_second_signature(dest, with_script_sig(from_b.tx, script_of(damaged))));
    // bytes of the right size
    auto made_up{elements(from_b.tx.vin[0].scriptSig)};
    std::fill(made_up.at(0).begin() + 1, made_up.at(0).end() - 1, 0x5a);
    BOOST_CHECK(not_a_second_signature(dest, with_script_sig(from_b.tx, script_of(made_up))));
    // a leaf that is not this address's
    auto other_leaf{elements(from_b.tx.vin[0].scriptSig)};
    other_leaf.at(other_leaf.size() - 2).push_back(OP_NOP);
    BOOST_CHECK(not_a_second_signature(dest, with_script_sig(from_b.tx, script_of(other_leaf))));
    // nothing at all
    BOOST_CHECK(not_a_second_signature(dest, with_script_sig(from_b.tx, CScript{})));
    // the other copy's signature for another address of the wallet
    BOOST_CHECK(not_a_second_signature(hybrid, from_b.tx));
    BOOST_CHECK(!a.Info(dest).reused);
    BOOST_CHECK(a.man.Warnings().empty());
    BOOST_CHECK(a.Records() == untouched);

    // What the node verified under a key that is not this wallet's is nothing to it
    {
        TestWallet other{m_node.chain.get(), 25, true};
        const CTxDestination other_dest{other.NewAddress(PQAddressType::SHRINCS)};
        const Spend from_other{other.man, other_dest, 3};
        const auto verified{VerifiedByNode(from_other.tx, {CTxOut{COIN, GetScriptForDestination(other_dest)}})};
        BOOST_REQUIRE_EQUAL(verified.size(), 1U);
        BOOST_CHECK(!a.man.ObserveVerifiedSignature(AsRecorded(verified[0]).value()));
        BOOST_CHECK(a.Records() == untouched);
    }

    // The transaction the other copy made is one: the same state under another message
    BOOST_CHECK_EQUAL(a.ObserveRefused(dest, from_b.tx), 1U);
    BOOST_CHECK(!a.man.IsStatefulAllowed());
    BOOST_REQUIRE(a.man.GetStatefulEnded());
    BOOST_CHECK(a.man.GetStatefulEnded()->another_signer);
    BOOST_CHECK(a.Info(dest).reused);
    // The wallet signed with the key of its other address as well, for the transaction whose
    // shape was looked at above. The other copy may have used that state too.
    BOOST_CHECK(a.Info(hybrid).reused);
    BOOST_CHECK_EQUAL(a.man.ReusedScripts().size(), 2U);
    BOOST_CHECK(!Spend(a.man, dest, 2).IsStateful());

    // A wallet that has not signed with the state learns of the other signer, not yet of a reuse
    TestWallet c{m_node.chain.get(), 24, false, records, third_dir};
    BOOST_REQUIRE(c.man.IsStatefulAllowed());
    c.ObserveRefused(dest, moved);
    BOOST_CHECK(c.man.IsStatefulAllowed());
    c.ObserveRefused(dest, from_b.tx);
    BOOST_CHECK(!c.man.IsStatefulAllowed());
    BOOST_CHECK(c.man.GetStatefulEnded()->another_signer);
    BOOST_CHECK(!c.Info(dest).reused);
    // and of the reuse from the second transaction it is shown, validated or not
    c.ObserveRefused(dest, from_a.tx);
    BOOST_CHECK(c.Info(dest).reused);
}

BOOST_AUTO_TEST_CASE(a_second_signer_that_spends_what_the_wallet_does_not_have)
{
    // The payment of the other copy spends the coin both have and one that only it knows: a
    // coin at an address beyond the ones this wallet has made. What a post-quantum signature
    // signs commits to both outputs, so this wallet needs the second from whoever has it.
    TestWallet a{m_node.chain.get(), 24, true};
    const CTxDestination dest{a.NewAddress(PQAddressType::SHRINCS)};
    const CScript script{GetScriptForDestination(dest)};
    TestWallet b{m_node.chain.get(), 24, false, a.Records(), CopyOfPermitDir(a.permit_dir)};
    BOOST_REQUIRE(a.man.IsStatefulAllowed() && b.man.IsStatefulAllowed());
    Spend from_a{a.man, dest, 1};
    BOOST_REQUIRE_EQUAL(from_a.State(), 0U);

    const COutPoint shared{uint256{1}, 0};
    const COutPoint elsewhere{uint256{9}, 3};
    const CTxOut shared_output{COIN, script};
    const CTxOut far_output{5 * COIN, CScript{} << OP_2 << std::vector<unsigned char>(32, 0x77)};
    CMutableTransaction payment;
    payment.nVersion = 2;
    payment.vin.emplace_back(elsewhere);
    payment.vin.emplace_back(shared);
    payment.vout.emplace_back(6 * COIN - 3000, CScript{} << OP_TRUE);
    std::map<int, bilingual_str> errors;
    b.man.SignTransaction(payment, {{shared, Coin{shared_output, 1, false}}, {elsewhere, Coin{far_output, 1, false}}}, SIGHASH_ALL, errors);
    BOOST_REQUIRE(!payment.vin[1].scriptSig.empty());

    const auto observe{[&](const CMutableTransaction& tx, const CTxOut& far_as_known) {
        const auto verified{VerifiedByNode(tx, {far_as_known, shared_output})};
        bool of_this_wallet{false};
        for (const auto& seen : verified) of_this_wallet |= a.man.ObserveVerifiedSignature(AsRecorded(seen).value());
        return of_this_wallet;
    }};
    // The input may carry a signature made with a state, so the node runs its script. Against
    // an output that is not the one that was signed for the script fails, and nothing is told.
    BOOST_CHECK(pqsig::MayCarryStatefulSignature(payment.vin[1].scriptSig));
    BOOST_CHECK(!pqsig::MayCarryStatefulSignature(payment.vin[0].scriptSig));
    BOOST_CHECK(!observe(payment, CTxOut{5 * COIN - 1, far_output.scriptPubKey}));
    BOOST_CHECK(!observe(payment, CTxOut{5 * COIN, CScript{} << OP_TRUE}));
    BOOST_CHECK(a.man.IsStatefulAllowed());
    // Neither from the same script in another transaction, which it is not a valid spend of
    CMutableTransaction other_payment{payment};
    other_payment.vout[0].nValue -= 1;
    BOOST_CHECK(!observe(other_payment, far_output));
    BOOST_CHECK(a.man.IsStatefulAllowed());
    // With the output as it is, the signature verifies: a holder of the key made it, and
    // this wallet did not
    BOOST_CHECK(observe(payment, far_output));
    BOOST_CHECK(!a.man.IsStatefulAllowed());
    BOOST_REQUIRE(a.man.GetStatefulEnded());
    BOOST_CHECK(a.man.GetStatefulEnded()->another_signer);
    BOOST_CHECK(a.Info(dest).reused);
    // Shown again, it changes nothing
    const MockableData after{a.Records()};
    BOOST_CHECK(observe(payment, far_output));
    BOOST_CHECK(a.Records() == after);

    // What cannot carry such a signature is not looked at: a stateless one, zeroes
    TestWallet stateless{m_node.chain.get(), 24, false, a.Records()};
    BOOST_REQUIRE(!stateless.man.IsStatefulAllowed());
    const Spend without_state{stateless.man, dest, 2};
    BOOST_REQUIRE(!without_state.IsStateful());
    BOOST_CHECK(!pqsig::MayCarryStatefulSignature(without_state.tx.vin[0].scriptSig));
    CTxIn zeroes{shared};
    zeroes.scriptSig = CScript{} << std::vector<unsigned char>(64, 0) << std::vector<unsigned char>{0x51} << std::vector<unsigned char>{0xd1};
    BOOST_CHECK(pqsig::HasPQSpendShape(zeroes));
    BOOST_CHECK(!pqsig::MayCarryStatefulSignature(zeroes.scriptSig));
}

BOOST_AUTO_TEST_CASE(a_load_that_is_refused_changes_nothing)
{
    // A wallet file is read before the wallet knows whether it will be used: it may belong to
    // another network, or the node may not be able to open it. Until the load has gone through,
    // the file and the permit outside it are as they were, and nothing signs statefully.
    TestWallet w{m_node.chain.get(), 25, true};
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    BOOST_REQUIRE_EQUAL(Spend(w.man, dest, 1).State(), 0U);
    const MockableData records{w.Records()};
    const std::optional<std::string> token{w.PermitFile()};
    BOOST_REQUIRE(token);

    // In a data directory that has no permit for it, as the one of another network
    const fs::path elsewhere{NewPermitDir()};
    {
        TestWallet refused{m_node.chain.get(), 25, false, records, elsewhere, /*is_copy=*/false, /*commit=*/false};
        BOOST_CHECK(refused.Records() == records);
        BOOST_CHECK(!refused.PermitFile());
        BOOST_CHECK(!refused.man.IsStatefulAllowed());
        BOOST_CHECK(!Spend(refused.man, dest, 2).IsStateful());
        // No key is made ready either: what states it would have is not settled yet
        BOOST_CHECK(refused.man.TopUp(TEST_KEYPOOL + 3));
        BOOST_CHECK(!refused.man.GetNewPQDestination(PQAddressType::SLHDSA));
        BOOST_CHECK(refused.Records() == records);
        BOOST_CHECK(refused.StoredPermit().has_value());
        // Once the load has gone through, keys are made as ever
        BOOST_CHECK(refused.man.CommitLoad());
        BOOST_CHECK(refused.man.TopUp(TEST_KEYPOOL + 3));
        BOOST_CHECK(refused.Records().size() > records.size());
    }
    // In its own, where reading it must not take the permit from the file either
    {
        TestWallet refused{m_node.chain.get(), 25, false, records, w.permit_dir, /*is_copy=*/false, /*commit=*/false};
        BOOST_CHECK(refused.Records() == records);
        BOOST_CHECK(refused.PermitFile() == token);
    }
    // A copy made by backupwallet keeps its mark until it is used
    MockableData marked{records};
    {
        TestWallet marker{m_node.chain.get(), 26, false};
        BOOST_REQUIRE(WalletBatch(marker.wallet.GetDatabase()).WritePQBackupMarker());
        for (const auto& [key, value] : marker.Records()) {
            if (RecordType(key) == DBKeys::PQ_BACKUP_MARKER) marked[key] = value;
        }
        BOOST_REQUIRE_EQUAL(marked.size(), records.size() + 1);
    }
    {
        TestWallet refused{m_node.chain.get(), 25, false, marked, w.permit_dir, /*is_copy=*/true, /*commit=*/false};
        BOOST_CHECK(refused.Records() == marked);
        BOOST_CHECK(refused.PermitFile() == token);
        BOOST_CHECK(!Spend(refused.man, dest, 3).IsStateful());
    }
    // The original is none the worse for any of it
    BOOST_CHECK(w.man.IsStatefulAllowed());
    BOOST_CHECK_EQUAL(Spend(w.man, dest, 4).State(), 1U);

    // When the load does go through, the same files end as before: no permit here, a copy there
    const MockableData now{w.Records()};
    TestWallet moved{m_node.chain.get(), 25, false, now, elsewhere};
    BOOST_CHECK(!moved.man.IsStatefulAllowed());
    BOOST_CHECK(moved.Records() != now);
    BOOST_CHECK(moved.man.GetStatefulEnded()->reason.find("no permit for this wallet file") != std::string::npos);

    // Turning off what was never on leaves no trace
    TestWallet plain{m_node.chain.get(), 27, false};
    const MockableData plain_records{plain.Records()};
    plain.man.DisableStateful();
    BOOST_CHECK(plain.Records() == plain_records);
    BOOST_CHECK(!plain.man.GetStatefulEnded());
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

BOOST_AUTO_TEST_CASE(a_record_at_an_index_no_wallet_reaches_is_not_loaded)
{
    // Whoever can write a wallet file can put a copy of a key's record at any index. At the
    // last index a 32-bit number has, the loop that marks the addresses up to one that
    // received coins never ended: it held the wallet's locks on the thread that tells every
    // wallet of blocks, and the node stopped connecting blocks (review 9).
    TestWallet w{m_node.chain.get(), 8, false};
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    const CScript script{GetScriptForDestination(dest)};
    PQKeyRecord record;
    BOOST_REQUIRE(w.Database().MakeBatch()->Read(std::make_pair(DBKeys::PQ_KEY, std::make_pair(static_cast<uint8_t>(PQAddressType::SHRINCS), uint32_t{0})), record));
    const size_t keys{w.man.ListAddresses().size()};

    // Beyond the last index a key can have, a record is left out: the script stays with the
    // record that can sign for it, and the wallet is as it was
    for (const uint32_t index : {std::numeric_limits<uint32_t>::max(), PQ_MAX_KEY_INDEX + 1}) {
        TestWallet loaded{m_node.chain.get(), 8, false, w.Records(), w.permit_dir};
        loaded.man.LoadKey(PQAddressType::SHRINCS, index, record);
        loaded.man.LoadState(PQAddressType::SHRINCS, index, PQKeyState{});
        BOOST_CHECK_EQUAL(loaded.man.ListAddresses().size(), keys);
        BOOST_CHECK_EQUAL(loaded.Info(dest).index, 0U);
        WalletBatch batch{loaded.wallet.GetDatabase()};
        BOOST_CHECK(loaded.man.MarkUnusedAddresses(batch, script, std::nullopt).empty());
        BOOST_CHECK(Spend(loaded.man, dest).Verifies());
        BOOST_CHECK(loaded.NewAddress(PQAddressType::SHRINCS) != dest);
    }

    // A copy of the record at an index that a key can have takes nothing over: the lowest
    // index has the script and the keys, in whatever order the records are read, and a
    // payment to the address does not carry the wallet's next index up to the copy
    for (const uint32_t index : {uint32_t{7}, PQ_MAX_KEY_INDEX}) {
        TestWallet loaded{m_node.chain.get(), 8, false, w.Records(), w.permit_dir};
        loaded.man.LoadKey(PQAddressType::SHRINCS, index, record);
        BOOST_CHECK_EQUAL(loaded.Info(dest).index, 0U);
        WalletBatch batch{loaded.wallet.GetDatabase()};
        BOOST_CHECK(loaded.man.MarkUnusedAddresses(batch, script, std::nullopt).empty());
        BOOST_CHECK(Spend(loaded.man, dest).Verifies());
        BOOST_CHECK(loaded.NewAddress(PQAddressType::SHRINCS) != dest);

        TestWallet copy_first{m_node.chain.get(), 8, false};
        copy_first.man.LoadKey(PQAddressType::SHRINCS, index, record);
        copy_first.man.LoadKey(PQAddressType::SHRINCS, 0, record);
        BOOST_CHECK_EQUAL(copy_first.Info(dest).index, 0U);
    }

    // The record of another key at the last index a key can have is taken, and a payment to
    // its script marks the addresses between: the keys the wallet has are gone through, not
    // the numbers between, of which there are two thousand million
    {
        TestWallet another{m_node.chain.get(), 9, false};
        const CScript far_script{GetScriptForDestination(another.NewAddress(PQAddressType::SHRINCS))};
        PQKeyRecord far_record;
        BOOST_REQUIRE(another.Database().MakeBatch()->Read(std::make_pair(DBKeys::PQ_KEY, std::make_pair(static_cast<uint8_t>(PQAddressType::SHRINCS), uint32_t{0})), far_record));
        TestWallet loaded{m_node.chain.get(), 8, false, w.Records(), w.permit_dir};
        loaded.man.LoadKey(PQAddressType::SHRINCS, PQ_MAX_KEY_INDEX, far_record);
        BOOST_CHECK_EQUAL(loaded.man.ListAddresses().size(), keys + 1);
        WalletBatch batch{loaded.wallet.GetDatabase()};
        BOOST_CHECK_EQUAL(loaded.man.MarkUnusedAddresses(batch, far_script, std::nullopt).size(), keys);
        // No address is left of that type, and the wallet says so
        const auto none_left{loaded.man.GetNewPQDestination(PQAddressType::SHRINCS)};
        BOOST_CHECK(!none_left);
        BOOST_CHECK(util::ErrorString(none_left).original.find("every post-quantum address of this type") != std::string::npos);
    }

    // A count of addresses handed out that is beyond every index says that none is left, and no more
    {
        TestWallet loaded{m_node.chain.get(), 8, false, w.Records(), w.permit_dir};
        loaded.man.LoadNextIndex(PQAddressType::SHRINCS, std::numeric_limits<uint32_t>::max());
        BOOST_CHECK(!loaded.man.GetNewPQDestination(PQAddressType::SHRINCS));
        BOOST_CHECK(loaded.Info(dest).handed_out);
        BOOST_CHECK(Spend(loaded.man, dest).Verifies());
    }
}

BOOST_AUTO_TEST_CASE(a_key_made_after_the_permission_waits_for_a_scan)
{
    // Two copies of a data directory hand out the same addresses, each on its own. One of
    // them is paid at an address the other has not made yet and spends there with a state;
    // the other went through that block without knowing the script. When it makes the address
    // itself, it must not sign with that state.
    TestWallet a{m_node.chain.get(), 31, true};
    const auto birth{a.man.StatefulBirth()};
    BOOST_REQUIRE(birth && birth->first == 100 && birth->second == uint256{100});
    BOOST_CHECK_EQUAL(a.StoredPermit()->birth_height, 100);
    TestWallet b{m_node.chain.get(), 31, false, a.Records(), CopyOfPermitDir(a.permit_dir)};
    BOOST_REQUIRE(a.man.IsStatefulAllowed() && b.man.IsStatefulAllowed());

    // What was made at the block of the permission signs with a state at once: no copy is older
    const CTxDestination first{a.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK(!a.Info(first).waits_for_scan);
    BOOST_CHECK(a.man.KeysWaitingForScan().empty());
    BOOST_CHECK(!a.man.ScanFromHeight());

    // The other copy goes on to an address beyond the ones this wallet has, five blocks later
    b.position = std::pair{105, uint256{105}};
    CTxDestination distant;
    for (unsigned int i = 0; i < TEST_KEYPOOL + 3; ++i) distant = b.NewAddress(PQAddressType::SHRINCS);
    BOOST_REQUIRE_EQUAL(a.man.IsMine(distant), ISMINE_NO);
    // (that copy made it late as well, and the scan it needs finds nothing)
    BOOST_CHECK(b.Info(distant).waits_for_scan);
    b.man.NoteScanned(b.man.KeysWaitingForScan(), 101, 105);
    const Spend theirs{b.man, distant, 4};
    BOOST_REQUIRE(theirs.IsStateful());
    BOOST_REQUIRE_EQUAL(theirs.State(), 0U);

    // This wallet reaches the address at block 110
    a.position = std::pair{110, uint256{110}};
    CTxDestination reached;
    do {
        reached = a.NewAddress(PQAddressType::SHRINCS);
    } while (!(reached == distant));
    BOOST_CHECK(a.Info(distant).waits_for_scan);
    BOOST_CHECK_EQUAL(a.StoredState(PQAddressType::SHRINCS, a.Info(distant).index)->scan_to, 110);
    BOOST_CHECK_EQUAL(*a.man.ScanFromHeight(), 101);
    BOOST_CHECK(!a.man.Warnings().empty());
    // and signs without a state there: no state of the key is used twice
    const Spend ours{a.man, distant, 5};
    BOOST_REQUIRE(ours.complete && ours.Verifies());
    BOOST_CHECK(!ours.IsStateful());
    BOOST_CHECK_EQUAL(*a.Info(distant).state_next, 0U);
    // What was made earlier goes on signing with a state
    BOOST_CHECK(Spend(a.man, first, 6).IsStateful());

    // It stays so when the wallet is opened again
    {
        TestWallet reopened{m_node.chain.get(), 31, false, a.Records(), a.permit_dir};
        reopened.position = a.position;
        BOOST_REQUIRE(reopened.man.IsStatefulAllowed());
        BOOST_CHECK(reopened.Info(distant).waits_for_scan);
        BOOST_CHECK(!Spend(reopened.man, distant, 7).IsStateful());
        a.LoadRecords(reopened.Records());
    }

    // A scan that starts after the block of the permission, or ends before the block the key
    // was made at, has not seen every block the other copy can have signed in
    const auto waiting{a.man.KeysWaitingForScan()};
    BOOST_REQUIRE(!waiting.empty());
    a.man.NoteScanned(waiting, 102, 110);
    BOOST_CHECK(a.Info(distant).waits_for_scan);
    a.man.NoteScanned(waiting, 101, 109);
    BOOST_CHECK(a.Info(distant).waits_for_scan);
    BOOST_CHECK(!Spend(a.man, distant, 8).IsStateful());

    // The scan finds the other copy's spend: a state this wallet did not use
    a.Observe(distant, theirs.tx);
    BOOST_CHECK(!a.man.IsStatefulAllowed());
    BOOST_REQUIRE(a.man.GetStatefulEnded());
    BOOST_CHECK(a.man.GetStatefulEnded()->another_signer);
    BOOST_CHECK(!Spend(a.man, distant, 9).IsStateful());
}

BOOST_AUTO_TEST_CASE(a_scan_for_late_keys_looks_for_them_alone_and_goes_on_where_the_last_one_ended)
{
    TestWallet w{m_node.chain.get(), 47, true};
    const CTxDestination early{w.NewAddress(PQAddressType::SHRINCS)};
    const auto chain_has = [](int height, const uint256& hash) { return hash == uint256{static_cast<uint8_t>(height)}; };
    BOOST_CHECK(w.man.ScanNeeds(101, chain_has).empty());

    w.position = std::pair{120, uint256{120}};
    CTxDestination late;
    for (unsigned int i = 0; i < TEST_KEYPOOL + 2; ++i) late = w.NewAddress(PQAddressType::SHRINCS);
    BOOST_REQUIRE(w.Info(late).waits_for_scan);
    const auto key_of = [&](const CTxDestination& dest) { return PQScriptPubKeyMan::KeyId{PQAddressType::SHRINCS, w.Info(dest).index}; };

    // What a scan has to do names the keys that wait, each with its script, and no other key of the wallet
    auto needs{w.man.ScanNeeds(101, chain_has)};
    BOOST_REQUIRE_EQUAL(needs.size(), w.man.KeysWaitingForScan().size());
    BOOST_CHECK(std::none_of(needs.begin(), needs.end(), [&](const auto& need) { return need.script == GetScriptForDestination(early); }));
    const auto of_late{std::find_if(needs.begin(), needs.end(), [&](const auto& need) { return need.id == key_of(late); })};
    BOOST_REQUIRE(of_late != needs.end());
    BOOST_CHECK(of_late->script == GetScriptForDestination(late));
    BOOST_CHECK_EQUAL(of_late->from, 101);
    BOOST_CHECK_EQUAL(of_late->to, 120);
    std::map<PQScriptPubKeyMan::KeyId, int> begun;
    for (const auto& need : needs) begun.emplace(need.id, need.from);

    // A scan that began above the block after the permission has skipped blocks: it counts for nothing
    std::map<PQScriptPubKeyMan::KeyId, int> skipped;
    for (const auto& need : needs) skipped.emplace(need.id, 102);
    w.man.NoteScannedFor(skipped, 120, uint256{120});
    BOOST_CHECK_EQUAL(w.man.KeysWaitingForScan().size(), needs.size());
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, w.Info(late).index)->scanned_to, -1);

    // One that ended early, at block 110, is kept
    w.man.NoteScannedFor(begun, 110, uint256{110});
    BOOST_CHECK(w.Info(late).waits_for_scan);
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, w.Info(late).index)->scanned_to, 110);
    BOOST_CHECK(w.StoredState(PQAddressType::SHRINCS, w.Info(late).index)->scanned_to_hash == uint256{110});
    BOOST_CHECK(!Spend(w.man, late, 1).IsStateful());
    // The next goes on after it while the chain still has that block, and from the beginning when it has not
    needs = w.man.ScanNeeds(101, chain_has);
    BOOST_CHECK(std::all_of(needs.begin(), needs.end(), [](const auto& need) { return need.from == 111; }));
    const auto other_chain{w.man.ScanNeeds(101, [](int, const uint256&) { return false; })};
    BOOST_CHECK(std::all_of(other_chain.begin(), other_chain.end(), [](const auto& need) { return need.from == 101; }));
    // (a scan that leaves a gap after the last one counts for nothing)
    std::map<PQScriptPubKeyMan::KeyId, int> gap;
    for (const auto& need : needs) gap.emplace(need.id, 112);
    w.man.NoteScannedFor(gap, 120, uint256{120});
    BOOST_CHECK(w.Info(late).waits_for_scan);

    // A block that the node has pruned may pay one of the keys: that key is not looked for again
    // here, and the others are
    BOOST_CHECK(!w.man.ScanLacksBlocks());
    w.man.NoteScanLacksBlock({key_of(late)}, 115);
    const auto lacking{w.man.ScanLacksBlocks()};
    BOOST_REQUIRE(lacking);
    BOOST_CHECK_EQUAL(lacking->first, 1U);
    BOOST_CHECK_EQUAL(lacking->second, 115);
    needs = w.man.ScanNeeds(101, chain_has);
    BOOST_CHECK_EQUAL(needs.size() + 1, w.man.KeysWaitingForScan().size());
    BOOST_CHECK(std::none_of(needs.begin(), needs.end(), [&](const auto& need) { return need.id == key_of(late); }));
    const auto warnings{w.man.Warnings()};
    BOOST_CHECK(std::any_of(warnings.begin(), warnings.end(), [](const std::string& warning) { return warning.find("has pruned block 115") != std::string::npos; }));
    BOOST_CHECK(w.Info(late).waits_for_scan);
    BOOST_CHECK(!Spend(w.man, late, 2).IsStateful());

    // The rest of the scan lets the others sign with a state
    begun.clear();
    for (const auto& need : needs) begun.emplace(need.id, need.from);
    w.man.NoteScannedFor(begun, 120, uint256{120});
    BOOST_CHECK_EQUAL(w.man.KeysWaitingForScan().size(), 1U);
    BOOST_CHECK(w.man.ScanNeeds(101, chain_has).empty());
    for (const auto& [id, from] : begun) {
        const auto state{w.StoredState(id.first, id.second)};
        BOOST_REQUIRE(state);
        BOOST_CHECK_EQUAL(state->scan_to, -1);
        BOOST_CHECK_EQUAL(state->scanned_to, -1);
    }

    // The wallet as it is when it is opened again, in a node which has the blocks: what the scan
    // has looked through is in the file, and that the other node lacked a block is not. It
    // looks for the key again, from where the scan ended.
    {
        TestWallet elsewhere{m_node.chain.get(), 47, false, w.Records(), w.permit_dir};
        elsewhere.position = w.position;
        BOOST_CHECK(!elsewhere.man.ScanLacksBlocks());
        const auto there{elsewhere.man.ScanNeeds(101, chain_has)};
        BOOST_REQUIRE_EQUAL(there.size(), 1U);
        BOOST_CHECK(there.front().id == key_of(late));
        BOOST_CHECK_EQUAL(there.front().from, 111);
        elsewhere.man.NoteScannedFor({{there.front().id, there.front().from}}, 120, uint256{120});
        BOOST_CHECK(elsewhere.man.KeysWaitingForScan().empty());
        BOOST_CHECK(Spend(elsewhere.man, late, 3).IsStateful());
    }
}

BOOST_AUTO_TEST_CASE(a_scan_lets_a_late_key_sign_with_a_state)
{
    TestWallet w{m_node.chain.get(), 32, true};
    std::vector<CTxDestination> late{w.NewAddress(PQAddressType::SHRINCS)};
    w.position = std::pair{120, uint256{120}};
    for (unsigned int i = 0; i < TEST_KEYPOOL + 2; ++i) late.push_back(w.NewAddress(PQAddressType::SHRINCS));
    // The first of them were made at the block of the permission; the ones after that, at block 120
    BOOST_CHECK(!w.Info(late.front()).waits_for_scan);
    BOOST_REQUIRE(w.Info(late.back()).waits_for_scan);
    BOOST_CHECK(!Spend(w.man, late.back(), 1).IsStateful());

    // A payment to such an address in a block after the one it was made at is what an
    // address is for
    w.man.NotePaymentInBlock(GetScriptForDestination(late.back()), 121);
    BOOST_CHECK(w.man.IsStatefulAllowed());

    // A scan from the block after the permission to the block the keys were made at covers them
    const auto waiting{w.man.KeysWaitingForScan()};
    w.man.NoteScanned(waiting, 101, 120);
    BOOST_CHECK(w.man.KeysWaitingForScan().empty());
    BOOST_CHECK(!w.Info(late.back()).waits_for_scan);
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, w.Info(late.back()).index)->scan_to, -1);
    const Spend with_state{w.man, late.back(), 2};
    BOOST_CHECK(with_state.IsStateful());
    BOOST_CHECK(with_state.Verifies());
    // (the permit is written again with every state that is taken, and keeps its block)
    BOOST_CHECK_EQUAL(w.StoredPermit()->birth_height, 100);
    BOOST_CHECK(w.StoredPermit()->birth_hash == uint256{100});
    // and a payment found later in an old block says nothing about a key that is covered
    w.man.NotePaymentInBlock(GetScriptForDestination(late.back()), 110);
    BOOST_CHECK(w.man.IsStatefulAllowed());

    // A key made after that scan waits for the next one
    w.position = std::pair{130, uint256{130}};
    CTxDestination later;
    for (unsigned int i = 0; i < TEST_KEYPOOL + 1; ++i) later = w.NewAddress(PQAddressType::SHRINCS);
    BOOST_REQUIRE(w.Info(later).waits_for_scan);
    // A payment to it in a block at the height the wallet was at, or below, of another branch:
    // that block was connected when the wallet had the address, which it had handed out
    for (const int height : {130, 125}) {
        w.man.NotePaymentInBlock(GetScriptForDestination(later), height, [](const uint256& key_made_at) {
            BOOST_CHECK(key_made_at == uint256{130});
            return false;
        });
    }
    BOOST_CHECK(w.man.IsStatefulAllowed());
    BOOST_CHECK(w.StoredState(PQAddressType::SHRINCS, w.Info(later).index)->scan_to_hash == uint256{130});
    // A payment to it in a block that the wallet went through before it made the address:
    // someone else made that address from this seed
    w.man.NotePaymentInBlock(GetScriptForDestination(later), 125, [](const uint256&) { return true; });
    BOOST_CHECK(!w.man.IsStatefulAllowed());
    BOOST_REQUIRE(w.man.GetStatefulEnded());
    BOOST_CHECK(w.man.GetStatefulEnded()->another_signer);
}

BOOST_AUTO_TEST_CASE(a_permission_without_its_block_is_as_old_as_the_wallet)
{
    // The record of a version that did not write the block of the permission
    TestWallet made{m_node.chain.get(), 33, true};
    made.NewAddress(PQAddressType::SHRINCS);
    MockableData records{made.Records()};
    const PQStatefulPermit permit{*made.StoredPermit()};
    DataStream key, value;
    key << DBKeys::PQ_STATEFUL_PERMIT;
    value << permit.id << permit.token << permit.seed_id << permit.states_taken;
    records[SerializeData{key.begin(), key.end()}] = SerializeData{value.begin(), value.end()};

    TestWallet w{m_node.chain.get(), 33, false, records, made.permit_dir};
    BOOST_REQUIRE(w.man.IsStatefulAllowed());
    BOOST_CHECK_EQUAL(w.man.StatefulBirth()->first, -1);
    // The keys it has sign as before
    const CTxDestination ready{w.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK(Spend(w.man, ready, 1).IsStateful());
    // What it makes from now on waits for a scan of the whole chain
    CTxDestination fresh;
    for (unsigned int i = 0; i < TEST_KEYPOOL + 1; ++i) fresh = w.NewAddress(PQAddressType::SHRINCS);
    BOOST_REQUIRE(w.Info(fresh).waits_for_scan);
    BOOST_CHECK_EQUAL(*w.man.ScanFromHeight(), 0);
    w.man.NoteScanned(w.man.KeysWaitingForScan(), 1, 100);
    BOOST_CHECK(w.Info(fresh).waits_for_scan);
    w.man.NoteScanned(w.man.KeysWaitingForScan(), 0, 100);
    BOOST_CHECK(!w.Info(fresh).waits_for_scan);
    // The permit is written again with every state that is taken, and keeps what it had
    BOOST_REQUIRE(Spend(w.man, fresh, 2).IsStateful());
    BOOST_CHECK_EQUAL(w.StoredPermit()->birth_height, -1);
}

BOOST_AUTO_TEST_CASE(a_key_of_a_version_without_the_scan_rule_waits_for_a_scan)
{
    // The records of a version that wrote neither the block of the permission nor when a key
    // was made: such a key may have been made at any block since
    TestWallet made{m_node.chain.get(), 35, true};
    const CTxDestination had{made.NewAddress(PQAddressType::SHRINCS)};
    const uint32_t index{made.Info(had).index};
    BOOST_CHECK(Spend(made.man, had, 1).IsStateful());
    MockableData records{made.Records()};
    const PQStatefulPermit permit{*made.StoredPermit()};
    const PQKeyState state{*made.StoredState(PQAddressType::SHRINCS, index)};
    DataStream permit_key, permit_value, state_key, state_value;
    permit_key << DBKeys::PQ_STATEFUL_PERMIT;
    permit_value << permit.id << permit.token << permit.seed_id << permit.states_taken;
    records[SerializeData{permit_key.begin(), permit_key.end()}] = SerializeData{permit_value.begin(), permit_value.end()};
    state_key << std::make_pair(DBKeys::PQ_STATE, std::make_pair(static_cast<uint8_t>(PQAddressType::SHRINCS), index));
    state_value << state.next << state.reused;
    records[SerializeData{state_key.begin(), state_key.end()}] = SerializeData{state_value.begin(), state_value.end()};

    TestWallet w{m_node.chain.get(), 35, false, records, made.permit_dir};
    BOOST_REQUIRE(w.man.IsStatefulAllowed());
    BOOST_REQUIRE(w.Info(had).waits_for_scan);
    BOOST_CHECK(!Spend(w.man, had, 2).IsStateful());
    // It is on record now, as for a key that was made at the block the wallet is at
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, index)->scan_to, 100);
    BOOST_CHECK(w.StoredState(PQAddressType::SHRINCS, index)->made_at_unknown);
    BOOST_CHECK_EQUAL(*w.man.ScanFromHeight(), 0);
    // The scan goes through the blocks in which this wallet was paid at the address, which it
    // made long ago: such a payment does not say that another wallet made the address first
    w.man.NotePaymentInBlock(GetScriptForDestination(had), 50);
    w.man.NotePaymentInBlock(GetScriptForDestination(had), 100, [](const uint256&) { return true; });
    BOOST_REQUIRE(w.man.IsStatefulAllowed());
    BOOST_CHECK(!w.man.GetStatefulEnded());
    w.man.NoteScanned(w.man.KeysWaitingForScan(), 0, 100);
    BOOST_CHECK(!w.StoredState(PQAddressType::SHRINCS, index)->made_at_unknown);
    BOOST_CHECK(!w.Info(had).waits_for_scan);
    const Spend with_state{w.man, had, 3};
    BOOST_CHECK(with_state.IsStateful());
    BOOST_CHECK(with_state.Verifies());
    // and stays so when the wallet is loaded again
    TestWallet again{m_node.chain.get(), 35, false, w.Records(), made.permit_dir};
    BOOST_CHECK(!again.Info(had).waits_for_scan);
}

BOOST_AUTO_TEST_CASE(no_address_of_a_seed_that_left_the_wallet)
{
    // The wallet has addresses ready, and its seed is replaced (importdescriptors): what is
    // ready is of the seed that left and cannot be signed for, so it is not handed out
    TestWallet w{m_node.chain.get(), 36, false};
    w.NewAddress(PQAddressType::SHRINCS);
    BOOST_REQUIRE_GT(TEST_KEYPOOL, 0U);
    w.seed_byte = 37;
    const auto refused{w.man.GetNewPQDestination(PQAddressType::SHRINCS)};
    BOOST_REQUIRE(!refused);
    BOOST_CHECK(util::ErrorString(refused).original.find("belong to another seed") != std::string::npos);
    bilingual_str why;
    BOOST_CHECK(!w.man.MayMakeAddresses(why));
    // With its own seed again it hands out what it has ready
    w.seed_byte = 36;
    BOOST_CHECK(w.man.GetNewPQDestination(PQAddressType::SHRINCS));
}

BOOST_AUTO_TEST_CASE(the_seed_of_the_keys_is_found_in_a_descriptor_that_is_not_active)
{
    // The usual import: the descriptors of another seed become the active ones, with their
    // extended private key and without words. The descriptors the wallet was made with, and
    // their words, are still in it.
    TestWallet w{m_node.chain.get(), 46, false};
    const CTxDestination address{w.NewAddress(PQAddressType::SHRINCS)};
    const CTxDestination second{w.NewAddress(PQAddressType::SHRINCS)};
    // What a wallet of that seed makes next
    TestWallet twin{m_node.chain.get(), 46, false};
    twin.NewAddress(PQAddressType::SHRINCS);
    twin.NewAddress(PQAddressType::SHRINCS);
    CTxDestination twin_next;
    for (unsigned int i = 0; i <= TEST_KEYPOOL; ++i) twin_next = twin.NewAddress(PQAddressType::SHRINCS);

    w.inactive_seeds = {46};
    w.seed_byte = 47;
    w.man.SeedSourcesChanged();
    // The coins of the wallet's own seed are signed for
    const Spend spend{w.man, address, 1};
    BOOST_REQUIRE(spend.complete);
    BOOST_CHECK(spend.Verifies());
    BOOST_CHECK(!w.man.CannotSignReason());
    bilingual_str why;
    BOOST_CHECK(w.man.MayMakeAddresses(why));
    BOOST_CHECK(w.man.Warnings().empty());
    BOOST_CHECK(w.man.SeedId() == twin.man.SeedId());
    // and what it makes from here on is of that seed too: a wallet has keys of one seed
    CTxDestination next;
    for (unsigned int i = 0; i <= TEST_KEYPOOL; ++i) next = w.NewAddress(PQAddressType::SHRINCS);
    BOOST_CHECK(next == twin_next);
    BOOST_CHECK(Spend(w.man, next, 1).complete);

    // The seed is not in the wallet at all: no address, nothing signed, and it is said why
    w.inactive_seeds.clear();
    w.man.SeedSourcesChanged();
    BOOST_CHECK(!Spend(w.man, second, 1).complete);
    BOOST_REQUIRE(w.man.CannotSignReason());
    BOOST_CHECK(w.man.CannotSignReason()->find("does not hold the seed") != std::string::npos);
    BOOST_CHECK(!w.man.MayMakeAddresses(why));
    BOOST_CHECK(why.original.find("belong to another seed") != std::string::npos);
    BOOST_CHECK(!w.man.GetNewPQDestination(PQAddressType::SHRINCS));
    BOOST_REQUIRE(!w.man.Warnings().empty());
    BOOST_CHECK(w.man.Warnings().front().find("belong to another seed") != std::string::npos);
    // A locked wallet cannot tell, and says nothing of it
    w.unlocked = false;
    w.man.SeedSourcesChanged();
    BOOST_CHECK(!w.man.CannotSignReason());
    w.unlocked = true;
    BOOST_CHECK(w.man.CannotSignReason());
}

namespace {
/** The records of a wallet whose one SHRINCS address was made by the earlier derivation, written out here as that version had it. */
MockableData RecordsOfEarlierScheme(uint8_t seed_byte, std::optional<uint8_t> scheme, CTxDestination& address)
{
    using platformkeys::PathElement;
    const platformkeys::Path path{PathElement::Hardened(platformkeys::FEATURE_PURPOSE), PathElement::Hardened(1), PathElement::Hardened(64), PathElement::Hardened(0)};
    const platformkeys::ExtKey256 branch{TestBranch(seed_byte, path)};
    const std::string tag{"DashPQ/key"};
    const unsigned char tail[6]{static_cast<uint8_t>(PQAddressType::SHRINCS), 0, 0, 0, 0, /*role=*/1};
    std::array<unsigned char, 64> secret;
    CHMAC_SHA512(UCharCast(branch.key.begin()), branch.key.size())
        .Write(UCharCast(tag.data()), tag.size())
        .Write(branch.chaincode.begin(), branch.chaincode.size())
        .Write(tail, sizeof(tail))
        .Finalize(secret.data());
    shrincs::SecKey sk;
    shrincs::PubKey pk;
    BOOST_REQUIRE(shrincs::KeyGen(Span{secret}.first(shrincs::SEED_SIZE), shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, sk, pk));
    PQKeyRecord record;
    record.shrincs = pqsig::TypedShrincsPubKey(pk);
    record.create_time = 1;
    const auto tree{pqsig::BuildScriptTree({pqsig::AllOfLeafScript({record.shrincs})})};
    BOOST_REQUIRE(tree);
    BOOST_REQUIRE(ExtractDestination(pqsig::ScriptForMerkleRoot(tree->root), address));

    const CPubKey branch_pubkey{branch.key.GetPubKey()};
    const uint256 seed_id{(HashWriter{} << std::string{"DashPQ/seedid"} << Span{branch_pubkey}).GetSHA256()};
    MockableData records;
    const auto put{[&records](const DataStream& key, const DataStream& value) {
        records[SerializeData{key.begin(), key.end()}] = SerializeData{value.begin(), value.end()};
    }};
    const std::pair<uint8_t, uint32_t> id{static_cast<uint8_t>(PQAddressType::SHRINCS), 0};
    {
        DataStream key, value;
        key << std::make_pair(DBKeys::PQ_KEY, id);
        value << record;
        put(key, value);
    }
    {
        // As that version wrote the state of a key that signs without one
        DataStream key, value;
        key << std::make_pair(DBKeys::PQ_STATE, id);
        value << uint64_t{CAPACITY} << false;
        put(key, value);
    }
    {
        DataStream key, value;
        key << std::make_pair(DBKeys::PQ_NEXT_INDEX, id.first);
        value << uint32_t{1};
        put(key, value);
    }
    {
        DataStream key, value;
        key << DBKeys::PQ_META;
        value << seed_id;
        if (scheme) value << *scheme;
        put(key, value);
    }
    return records;
}
} // namespace

BOOST_AUTO_TEST_CASE(an_earlier_derivation_is_signed_for_and_makes_no_address)
{
    // Wallets of the first devnets derived their keys under the BIP 32 master key. Their
    // records say nothing about that: the version that wrote them had one derivation.
    CTxDestination address;
    const MockableData records{RecordsOfEarlierScheme(41, std::nullopt, address)};
    TestWallet w{m_node.chain.get(), 41, false, records};
    BOOST_REQUIRE_EQUAL(w.man.IsMine(address), ISMINE_SPENDABLE);
    BOOST_CHECK(w.man.KeyScheme() == PQKeyScheme::BIP32_BRANCH);
    // It says so, once, and writes down which derivation the records are of
    const auto warnings{w.man.Warnings()};
    BOOST_REQUIRE(!warnings.empty());
    BOOST_CHECK(warnings.front().find("earlier derivation") != std::string::npos);
    BOOST_REQUIRE(w.Stored<PQMeta>(DBKeys::PQ_META));
    BOOST_CHECK_EQUAL(w.Stored<PQMeta>(DBKeys::PQ_META)->scheme, static_cast<uint8_t>(PQKeyScheme::BIP32_BRANCH));

    // The coins at its addresses can be moved
    const Spend spend{w.man, address, 1};
    BOOST_REQUIRE(spend.complete);
    BOOST_CHECK(spend.Verifies());

    // No address is handed out: not a new one, and not one that was ready
    for (const PQAddressType type : PQ_ADDRESS_TYPES) {
        const auto fresh{w.man.GetNewPQDestination(type)};
        BOOST_REQUIRE(!fresh);
        BOOST_CHECK(util::ErrorString(fresh).original.find("earlier derivation") != std::string::npos);
        BOOST_CHECK(!w.man.PeekPQDestination(type));
    }
    BOOST_CHECK(!w.man.TopUp());
    BOOST_CHECK_EQUAL(w.man.ListAddresses().size(), 1U);
    BOOST_CHECK(!w.man.EnableStateful(PQ_STATEFUL_PROMISE));

    // Opened again, locked, the wallet knows its scheme from the record
    TestWallet locked{m_node.chain.get(), 41, false, w.Records(), std::nullopt, /*is_copy=*/false, /*commit=*/false};
    locked.unlocked = false;
    locked.man.CommitLoad();
    BOOST_CHECK(locked.man.KeyScheme() == PQKeyScheme::BIP32_BRANCH);
    BOOST_CHECK(!locked.man.GetNewPQDestination(PQAddressType::SHRINCS));

    // While a wallet with records of that version is locked, the scheme is not known, and
    // nothing is handed out either
    TestWallet unknown{m_node.chain.get(), 41, false, records, std::nullopt, /*is_copy=*/false, /*commit=*/false};
    unknown.unlocked = false;
    unknown.man.CommitLoad();
    BOOST_CHECK(!unknown.man.KeyScheme());
    BOOST_CHECK(!unknown.man.GetNewPQDestination(PQAddressType::SHRINCS));
    unknown.unlocked = true;
    BOOST_CHECK(unknown.man.KeyScheme() == PQKeyScheme::BIP32_BRANCH);

    // The master key of the records is found under a descriptor that is not active any more,
    // and a wallet that is not locked and holds no such key does not ask to be unlocked
    TestWallet moved{m_node.chain.get(), 43, false, records, std::nullopt, /*is_copy=*/false, /*commit=*/false};
    moved.inactive_seeds = {41};
    moved.man.CommitLoad();
    BOOST_CHECK(moved.man.KeyScheme() == PQKeyScheme::BIP32_BRANCH);
    BOOST_CHECK(Spend(moved.man, address, 1).complete);
    BOOST_CHECK(!moved.man.CannotSignReason());
    TestWallet gone{m_node.chain.get(), 43, false, records, std::nullopt, /*is_copy=*/false, /*commit=*/false};
    gone.man.CommitLoad();
    bilingual_str why_gone;
    BOOST_CHECK(!gone.man.MayMakeAddresses(why_gone));
    BOOST_CHECK(why_gone.original.find("unlock") == std::string::npos);
    BOOST_CHECK(why_gone.original.find("belong to another seed") != std::string::npos);
    BOOST_REQUIRE(gone.man.CannotSignReason());

    // A wallet of this version records its scheme with its first key, and one whose records
    // came without a number and are of the current derivation gets the number written
    TestWallet current{m_node.chain.get(), 42, false};
    const CTxDestination made{current.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK_EQUAL(current.Stored<PQMeta>(DBKeys::PQ_META)->scheme, static_cast<uint8_t>(PQ_KEY_SCHEME_CURRENT));
    MockableData unnumbered{current.Records()};
    {
        DataStream key, value;
        key << DBKeys::PQ_META;
        value << current.Stored<PQMeta>(DBKeys::PQ_META)->seed_id;
        unnumbered[SerializeData{key.begin(), key.end()}] = SerializeData{value.begin(), value.end()};
    }
    TestWallet upgraded{m_node.chain.get(), 42, false, unnumbered};
    BOOST_CHECK(upgraded.man.KeyScheme() == PQ_KEY_SCHEME_CURRENT);
    BOOST_CHECK_EQUAL(upgraded.Stored<PQMeta>(DBKeys::PQ_META)->scheme, static_cast<uint8_t>(PQ_KEY_SCHEME_CURRENT));
    BOOST_CHECK(upgraded.man.Warnings().empty());
    BOOST_CHECK(Spend(upgraded.man, made, 2).Verifies());
    BOOST_CHECK(upgraded.man.GetNewPQDestination(PQAddressType::SHRINCS));

    // The records of a later version, whose derivation this one does not know: nothing is
    // handed out and nothing is signed, and the wallet says which version to use
    CTxDestination later_address;
    TestWallet later{m_node.chain.get(), 41, false, RecordsOfEarlierScheme(41, uint8_t{9}, later_address)};
    BOOST_CHECK(later.man.KeyScheme() == PQKeyScheme::UNKNOWN);
    BOOST_CHECK(!later.man.GetNewPQDestination(PQAddressType::SHRINCS));
    BOOST_CHECK(!later.man.TopUp());
    BOOST_CHECK(!Spend(later.man, later_address, 3).complete);
    BOOST_REQUIRE(!later.man.Warnings().empty());
    BOOST_CHECK(later.man.Warnings().front().find("does not know") != std::string::npos);
    BOOST_CHECK_EQUAL(later.Stored<PQMeta>(DBKeys::PQ_META)->scheme, 9);
    // The coins at its addresses are the wallet's, and are not spendable by this version: it
    // says the number it found and why
    BOOST_CHECK_EQUAL(later.man.IsMine(later_address), ISMINE_SPENDABLE);
    BOOST_REQUIRE(later.man.RecordedSchemeNumber());
    BOOST_CHECK_EQUAL(*later.man.RecordedSchemeNumber(), 9);
    BOOST_REQUIRE(later.man.CannotSignReason());
    BOOST_CHECK(later.man.CannotSignReason()->find("(9)") != std::string::npos);
    BOOST_CHECK(!upgraded.man.CannotSignReason());
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
