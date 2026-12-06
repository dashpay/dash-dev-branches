// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <crypto/hmac_sha512.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <policy/policy.h>
#include <pqsig/pqscript.h>
#include <pqsig/pqsig.h>
#include <pqsig/shrincs.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/setup_common.h>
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
    PQScriptPubKeyMan man;

    /**
     * records: what the database holds, which the manager is loaded from the way a wallet that
     * is opened loads it. commit: the load went through and the wallet is going to be used.
     */
    TestWallet(interfaces::Chain* chain, uint8_t seed_byte_in, MockableData records = {}, bool commit = true)
        : wallet{chain, "", CreateMockableWalletDatabase(records)},
          seed_byte{seed_byte_in},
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
              /*coin_type=*/1, TEST_KEYPOOL}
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
        LoadRecords(records);
        man.FinishLoad();
        if (commit) man.CommitLoad();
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

    PQScriptPubKeyMan::AddressInfo Info(const CTxDestination& dest)
    {
        const CScript script{GetScriptForDestination(dest)};
        for (const auto& info : man.ListAddresses()) {
            if (info.script == script) return info;
        }
        BOOST_FAIL("address not in the wallet");
        return {};
    }
};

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
        return VerifyScript(tx.vin[0].scriptSig, coins.begin()->second.out.scriptPubKey, &tx.vin[0].scriptWitness, STANDARD_PQ_SCRIPT_VERIFY_FLAGS, checker);
    }

    size_t LargestSignature() const
    {
        const std::vector<size_t> sizes{SignatureSizes()};
        return *std::max_element(sizes.begin(), sizes.end());
    }

    /** Sizes of the items of the witness before the leaf script and the control block. */
    std::vector<size_t> SignatureSizes() const
    {
        std::vector<size_t> sizes;
        for (const auto& item : tx.vin[0].scriptWitness.stack) sizes.push_back(item.size());
        BOOST_REQUIRE_GE(sizes.size(), 3U);
        sizes.resize(sizes.size() - 2);
        return sizes;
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
    TestWallet a{m_node.chain.get(), 1};
    TestWallet same_seed{m_node.chain.get(), 1};
    TestWallet other_seed{m_node.chain.get(), 2};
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
    TestWallet moved{m_node.chain.get(), 2};
    PQMeta meta;
    BOOST_REQUIRE(a.Database().MakeBatch()->Read(DBKeys::PQ_META, meta));
    moved.man.LoadMeta(meta);
    BOOST_CHECK(!moved.man.GetNewPQDestination(PQAddressType::SHRINCS));
}

BOOST_AUTO_TEST_CASE(ready_addresses_serve_a_locked_wallet)
{
    TestWallet w{m_node.chain.get(), 3};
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

    // A locked wallet does not sign
    BOOST_CHECK(!Spend(w.man, first).complete);

    w.unlocked = true;
    BOOST_CHECK(w.man.TopUp());
    w.NewAddress(PQAddressType::SHRINCS);
}

BOOST_AUTO_TEST_CASE(signatures_are_stateless)
{
    // SHRINCS keys sign on their stateless path: any copy of the wallet may sign with them
    // any number of times, and nothing about a signature is written
    TestWallet w{m_node.chain.get(), 12};
    BOOST_CHECK(w.Records().empty());
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    const MockableData records{w.Records()};
    Spend spend{w.man, dest};
    BOOST_CHECK(spend.Verifies());
    BOOST_CHECK_EQUAL(spend.SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    TestWallet copy{m_node.chain.get(), 12, records};
    BOOST_CHECK(Spend(copy.man, dest, 2).Verifies());
    BOOST_CHECK(Spend(w.man, dest, 3).Verifies());
    BOOST_CHECK(w.Records() == records);

    // SLH-DSA has no state either
    const CTxDestination slhdsa{w.NewAddress(PQAddressType::SLHDSA)};
    Spend slh_spend{w.man, slhdsa};
    BOOST_CHECK(slh_spend.Verifies());
    BOOST_CHECK_EQUAL(slh_spend.SignatureSizes().at(0), pqsig::SLHDSA_SIG_SIZE + 1);
}

BOOST_AUTO_TEST_CASE(signature_size_for_fees)
{
    // The size fees are worked out from is the size of the signature that is made
    TestWallet w{m_node.chain.get(), 5};
    for (const PQAddressType type : {PQAddressType::SHRINCS, PQAddressType::SLHDSA}) {
        const CTxDestination dest{w.NewAddress(type)};
        const auto provider{w.man.GetSolvingProvider(GetScriptForDestination(dest))};
        BOOST_REQUIRE(provider);
        std::vector<pqsig::LeafSpend> leaves;
        BOOST_REQUIRE(provider->GetPQLeafSpends(uint256{std::get<PQMerkleRoot>(dest)}, leaves));
        const auto keys{pqsig::ParseAllOfLeafScript(leaves.at(0).script)};
        BOOST_REQUIRE(keys);
        BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)) + 1, Spend(w.man, dest).SignatureSizes().at(0));
    }
}

BOOST_AUTO_TEST_CASE(a_load_that_is_refused_changes_nothing)
{
    // A wallet file is read before the wallet knows whether it will be used: it may belong to
    // another network, or the node may not be able to open it. Until the load has gone
    // through nothing is written to it.
    TestWallet w{m_node.chain.get(), 25};
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    const MockableData records{w.Records()};
    TestWallet refused{m_node.chain.get(), 25, records, /*commit=*/false};
    BOOST_CHECK(Spend(refused.man, dest, 2).Verifies());
    BOOST_CHECK(refused.man.TopUp(TEST_KEYPOOL + 3));
    BOOST_CHECK(!refused.man.GetNewPQDestination(PQAddressType::SLHDSA));
    BOOST_CHECK(refused.Records() == records);
    // Once the load has gone through, keys are made as ever
    BOOST_CHECK(refused.man.CommitLoad());
    BOOST_CHECK(refused.man.TopUp(TEST_KEYPOOL + 3));
    BOOST_CHECK(refused.Records().size() > records.size());
}

BOOST_AUTO_TEST_CASE(the_two_leaf_address_follows_the_retirement)
{
    TestWallet w{m_node.chain.get(), 7};
    const CTxDestination dest{w.NewAddress(PQAddressType::FALLBACK)};
    Spend ecdsa{w.man, dest};
    BOOST_CHECK(ecdsa.Verifies());
    BOOST_CHECK_LE(ecdsa.SignatureSizes().at(0), 73U);

    PQChainState chain_state;
    chain_state.active = true;
    chain_state.retirement_scheduled = true;
    w.man.SetChainState(chain_state);
    Spend shrincs_spend{w.man, dest};
    BOOST_CHECK(shrincs_spend.Verifies());
    BOOST_CHECK_EQUAL(shrincs_spend.SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);

    const CTxDestination hybrid{w.NewAddress(PQAddressType::HYBRID)};
    Spend both{w.man, hybrid};
    BOOST_CHECK(both.Verifies());
    BOOST_CHECK_EQUAL(both.SignatureSizes().size(), 2U);
}

BOOST_AUTO_TEST_CASE(the_lattice_address_has_a_hash_based_leaf)
{
    TestWallet w{m_node.chain.get(), 7};
    const CTxDestination dest{w.NewAddress(PQAddressType::MLDSA)};
    const auto provider{w.man.GetSolvingProvider(GetScriptForDestination(dest))};
    BOOST_REQUIRE(provider);
    std::vector<pqsig::LeafSpend> leaves;
    BOOST_REQUIRE(provider->GetPQLeafSpends(uint256{std::get<PQMerkleRoot>(dest)}, leaves));
    BOOST_REQUIRE_EQUAL(leaves.size(), 2U);
    const auto lattice_keys{pqsig::ParseAllOfLeafScript(leaves[0].script)};
    const auto hash_keys{pqsig::ParseAllOfLeafScript(leaves[1].script)};
    BOOST_REQUIRE(lattice_keys && hash_keys);
    BOOST_CHECK_EQUAL(lattice_keys->at(0).at(0), pqsig::KEY_TYPE_MLDSA44);
    BOOST_CHECK_EQUAL(hash_keys->at(0).at(0), pqsig::KEY_TYPE_SLHDSA_SHA2_128S);
    // What the fee of a spend is worked out for is what the signature is
    BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(lattice_keys->at(0)), pqsig::MLDSA44_SIG_SIZE);
    BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(hash_keys->at(0)), pqsig::SLHDSA_SIG_SIZE);

    Spend lattice{w.man, dest};
    BOOST_CHECK(lattice.Verifies());
    BOOST_CHECK_EQUAL(lattice.SignatureSizes().size(), 1U);
    BOOST_CHECK_EQUAL(lattice.SignatureSizes().at(0), pqsig::MLDSA44_SIG_SIZE + 1);
    BOOST_CHECK_EQUAL(lattice.tx.vin[0].scriptWitness.stack.back().size(), 1U + 32U);
    BOOST_CHECK(pqsig::HasPQSpendShape(lattice.tx.vin[0]));
    // Signed again it is another signature: the wallet signs with fresh randomness
    Spend again{w.man, dest};
    BOOST_CHECK(again.Verifies());
    BOOST_CHECK(again.tx.vin[0].scriptWitness.stack != lattice.tx.vin[0].scriptWitness.stack);

    // The keys of the address as another wallet derives them from the same words (the DIP's
    // vector: a BIP 39 seed of 64 bytes 0x07, coin type 1, the first address of the type):
    //   root   = HMAC-SHA512(key = "DashPQ/root", seed || coin type as 4 bytes, big endian)
    //   secret = HMAC-SHA512(key = root, "DashPQ/key" || address type 5 || index as 4 bytes, big endian || role)
    // The ML-DSA-44 key is made from the first 32 bytes of the secret of role 4, as the seed of
    // FIPS 204's key generation; the SLH-DSA key from the first 48 bytes of the secret of role 2
    {
        const std::vector<unsigned char> seed(64, 7);
        const unsigned char coin_type[4]{0, 0, 0, 1};
        const std::string root_tag{"DashPQ/root"};
        const std::string key_tag{"DashPQ/key"};
        std::array<unsigned char, 64> root;
        CHMAC_SHA512(reinterpret_cast<const unsigned char*>(root_tag.data()), root_tag.size()).Write(seed.data(), seed.size()).Write(coin_type, 4).Finalize(root.data());
        const auto secret{[&](uint8_t role) {
            const unsigned char tail[6]{5, 0, 0, 0, 0, role};
            std::array<unsigned char, 64> out;
            CHMAC_SHA512(root.data(), root.size()).Write(reinterpret_cast<const unsigned char*>(key_tag.data()), key_tag.size()).Write(tail, 6).Finalize(out.data());
            return out;
        }};
        const auto sha{[](Span<const unsigned char> data) {
            uint256 out;
            CSHA256().Write(data.data(), data.size()).Finalize(out.begin());
            return HexStr(out);
        }};
        BOOST_CHECK_EQUAL(HexStr(root), "90b7ab67fa42ae0453b9a48c660c20d6b063471bfec22af11c0377369acea3df3b41cce0f8a6b90a788f389375e17abbb9710626329ae96c98b9a2928c3359bd");
        BOOST_CHECK_EQUAL(HexStr(Span{secret(4)}.first(32)), "cdffc5b518b2dbef5b847ad26b9c113d380b46cc5b3dff23dd57242a71c71993");
        BOOST_CHECK_EQUAL(HexStr(Span{secret(2)}.first(48)), "5d4c09f63713368581f3efac1bd77dc5908abb4307d825b03b35c7e99eee4041b1553fbd8e6941c9c2230a05107360c9");
        pqsig::MlDsa44SecKey mldsa_sk;
        pqsig::MlDsa44PubKey mldsa_pk;
        BOOST_REQUIRE(pqsig::MlDsa44KeyGen(Span{secret(4)}.first(pqsig::MLDSA44_SEED_SIZE), mldsa_sk, mldsa_pk));
        BOOST_CHECK(pqsig::TypedMlDsa44PubKey(mldsa_pk) == lattice_keys->at(0));
        BOOST_CHECK_EQUAL(sha(mldsa_pk), "dc065d061521bc637161abc0337c55710d91865d5001e90451778257731babb7");
        pqsig::SlhDsaSecKey slh_sk;
        pqsig::SlhDsaPubKey slh_pk;
        BOOST_REQUIRE(pqsig::SlhDsaKeyGen(Span{secret(2)}.first(pqsig::SLHDSA_SEED_SIZE), slh_sk, slh_pk));
        BOOST_CHECK(pqsig::TypedSlhDsaPubKey(slh_pk) == hash_keys->at(0));
        BOOST_CHECK_EQUAL(HexStr(slh_pk), "b1553fbd8e6941c9c2230a05107360c957c82afda4e24d4ecd0d4b0fd1db31c7");
        // The leaves, in this order, and the output
        BOOST_CHECK_EQUAL(leaves[0].script.size(), 1317U);
        BOOST_CHECK_EQUAL(sha(leaves[0].script), "ec446d2b2e4d5021c7bbe6f304fd540ba49404eaf1a0ede7c0a3c5e8c543531e");
        BOOST_CHECK_EQUAL(HexStr(leaves[1].script), "2110b1553fbd8e6941c9c2230a05107360c957c82afda4e24d4ecd0d4b0fd1db31c7ac");
        BOOST_CHECK_EQUAL(HexStr(GetScriptForDestination(dest)), "522029c5fea8996c737b98aa0545f3b6bc07959ee63d4afa619ea97aa8a6890a9cd7");
    }

    // An owner who no longer trusts the lattice scheme spends through the other leaf
    w.man.SetAvoidMlDsa(true);
    Spend hash_based{w.man, dest};
    w.man.SetAvoidMlDsa(false);
    BOOST_CHECK(hash_based.Verifies());
    BOOST_CHECK_EQUAL(hash_based.SignatureSizes().at(0), pqsig::SLHDSA_SIG_SIZE + 1);

    // The record of such an address has its lattice key after what every record has; the
    // record of another address is what it was before there were such addresses
    const auto read_record{[&](PQAddressType type) {
        PQKeyRecord record;
        BOOST_REQUIRE(w.Database().MakeBatch()->Read(std::make_pair(DBKeys::PQ_KEY, std::make_pair(static_cast<uint8_t>(type), uint32_t{0})), record));
        return record;
    }};
    const PQKeyRecord good{read_record(PQAddressType::MLDSA)};
    BOOST_CHECK(good.mldsa == lattice_keys->at(0));
    BOOST_CHECK(good.slhdsa == hash_keys->at(0));
    w.NewAddress(PQAddressType::SLHDSA);
    const PQKeyRecord plain{read_record(PQAddressType::SLHDSA)};
    BOOST_CHECK(plain.mldsa.empty());
    BOOST_CHECK_EQUAL(::GetSerializeSize(plain), ::GetSerializeSize(plain.shrincs) + ::GetSerializeSize(plain.slhdsa) + ::GetSerializeSize(plain.ecdsa) + sizeof(int64_t));

    TestWallet loaded{m_node.chain.get(), 7};
    PQKeyRecord without{good};
    without.mldsa.clear();
    loaded.man.LoadKey(PQAddressType::MLDSA, 0, without);
    PQKeyRecord truncated{good};
    truncated.mldsa.pop_back();
    loaded.man.LoadKey(PQAddressType::MLDSA, 0, truncated);
    PQKeyRecord other_scheme{good};
    other_scheme.mldsa = good.slhdsa;
    loaded.man.LoadKey(PQAddressType::MLDSA, 0, other_scheme);
    PQKeyRecord swapped{good};
    swapped.slhdsa = good.mldsa;
    loaded.man.LoadKey(PQAddressType::MLDSA, 0, swapped);
    // nor is a record of another address type with such a key in it
    PQKeyRecord stray{plain};
    stray.mldsa = good.mldsa;
    loaded.man.LoadKey(PQAddressType::SLHDSA, 0, stray);
    BOOST_CHECK(loaded.man.ListAddresses().empty());
    loaded.man.LoadKey(PQAddressType::MLDSA, 0, good);
    BOOST_CHECK_EQUAL(loaded.man.IsMine(dest), ISMINE_SPENDABLE);
    BOOST_CHECK(Spend(loaded.man, dest).Verifies());
}

BOOST_AUTO_TEST_CASE(malformed_records_are_not_loaded)
{
    TestWallet w{m_node.chain.get(), 8};
    const CTxDestination dest{w.NewAddress(PQAddressType::HYBRID)};
    PQKeyRecord good;
    BOOST_REQUIRE(w.Database().MakeBatch()->Read(std::make_pair(DBKeys::PQ_KEY, std::make_pair(static_cast<uint8_t>(PQAddressType::HYBRID), uint32_t{0})), good));

    TestWallet loaded{m_node.chain.get(), 8};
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
    TestWallet w{m_node.chain.get(), 8};
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    const CScript script{GetScriptForDestination(dest)};
    PQKeyRecord record;
    BOOST_REQUIRE(w.Database().MakeBatch()->Read(std::make_pair(DBKeys::PQ_KEY, std::make_pair(static_cast<uint8_t>(PQAddressType::SHRINCS), uint32_t{0})), record));
    const size_t keys{w.man.ListAddresses().size()};

    // Beyond the last index a key can have, a record is left out: the script stays with the
    // record that can sign for it, and the wallet is as it was
    for (const uint32_t index : {std::numeric_limits<uint32_t>::max(), PQ_MAX_KEY_INDEX + 1}) {
        TestWallet loaded{m_node.chain.get(), 8, w.Records()};
        loaded.man.LoadKey(PQAddressType::SHRINCS, index, record);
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
        TestWallet loaded{m_node.chain.get(), 8, w.Records()};
        loaded.man.LoadKey(PQAddressType::SHRINCS, index, record);
        BOOST_CHECK_EQUAL(loaded.Info(dest).index, 0U);
        WalletBatch batch{loaded.wallet.GetDatabase()};
        BOOST_CHECK(loaded.man.MarkUnusedAddresses(batch, script, std::nullopt).empty());
        BOOST_CHECK(Spend(loaded.man, dest).Verifies());
        BOOST_CHECK(loaded.NewAddress(PQAddressType::SHRINCS) != dest);

        TestWallet copy_first{m_node.chain.get(), 8};
        copy_first.man.LoadKey(PQAddressType::SHRINCS, index, record);
        copy_first.man.LoadKey(PQAddressType::SHRINCS, 0, record);
        BOOST_CHECK_EQUAL(copy_first.Info(dest).index, 0U);
    }

    // The record of another key at the last index a key can have is taken, and a payment to
    // its script marks the addresses between: the keys the wallet has are gone through, not
    // the numbers between, of which there are two thousand million
    {
        TestWallet another{m_node.chain.get(), 9};
        const CScript far_script{GetScriptForDestination(another.NewAddress(PQAddressType::SHRINCS))};
        PQKeyRecord far_record;
        BOOST_REQUIRE(another.Database().MakeBatch()->Read(std::make_pair(DBKeys::PQ_KEY, std::make_pair(static_cast<uint8_t>(PQAddressType::SHRINCS), uint32_t{0})), far_record));
        TestWallet loaded{m_node.chain.get(), 8, w.Records()};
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
        TestWallet loaded{m_node.chain.get(), 8, w.Records()};
        loaded.man.LoadNextIndex(PQAddressType::SHRINCS, std::numeric_limits<uint32_t>::max());
        BOOST_CHECK(!loaded.man.GetNewPQDestination(PQAddressType::SHRINCS));
        BOOST_CHECK(loaded.Info(dest).handed_out);
        BOOST_CHECK(Spend(loaded.man, dest).Verifies());
    }
}

BOOST_AUTO_TEST_CASE(no_address_of_a_seed_that_left_the_wallet)
{
    // The wallet has addresses ready, and its seed is replaced (importdescriptors): what is
    // ready is of the seed that left and cannot be signed for, so it is not handed out
    TestWallet w{m_node.chain.get(), 36};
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
    TestWallet w{m_node.chain.get(), 46};
    const CTxDestination address{w.NewAddress(PQAddressType::SHRINCS)};
    const CTxDestination second{w.NewAddress(PQAddressType::SHRINCS)};
    // What a wallet of that seed makes next
    TestWallet twin{m_node.chain.get(), 46};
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
    TestWallet w{m_node.chain.get(), 41, records};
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

    // Opened again, locked, the wallet knows its scheme from the record
    TestWallet locked{m_node.chain.get(), 41, w.Records(), /*commit=*/false};
    locked.unlocked = false;
    locked.man.CommitLoad();
    BOOST_CHECK(locked.man.KeyScheme() == PQKeyScheme::BIP32_BRANCH);
    BOOST_CHECK(!locked.man.GetNewPQDestination(PQAddressType::SHRINCS));

    // While a wallet with records of that version is locked, the scheme is not known, and
    // nothing is handed out either
    TestWallet unknown{m_node.chain.get(), 41, records, /*commit=*/false};
    unknown.unlocked = false;
    unknown.man.CommitLoad();
    BOOST_CHECK(!unknown.man.KeyScheme());
    BOOST_CHECK(!unknown.man.GetNewPQDestination(PQAddressType::SHRINCS));
    unknown.unlocked = true;
    BOOST_CHECK(unknown.man.KeyScheme() == PQKeyScheme::BIP32_BRANCH);

    // The master key of the records is found under a descriptor that is not active any more,
    // and a wallet that is not locked and holds no such key does not ask to be unlocked
    TestWallet moved{m_node.chain.get(), 43, records, /*commit=*/false};
    moved.inactive_seeds = {41};
    moved.man.CommitLoad();
    BOOST_CHECK(moved.man.KeyScheme() == PQKeyScheme::BIP32_BRANCH);
    BOOST_CHECK(Spend(moved.man, address, 1).complete);
    BOOST_CHECK(!moved.man.CannotSignReason());
    TestWallet gone{m_node.chain.get(), 43, records, /*commit=*/false};
    gone.man.CommitLoad();
    bilingual_str why_gone;
    BOOST_CHECK(!gone.man.MayMakeAddresses(why_gone));
    BOOST_CHECK(why_gone.original.find("unlock") == std::string::npos);
    BOOST_CHECK(why_gone.original.find("belong to another seed") != std::string::npos);
    BOOST_REQUIRE(gone.man.CannotSignReason());

    // A wallet of this version records its scheme with its first key, and one whose records
    // came without a number and are of the current derivation gets the number written
    TestWallet current{m_node.chain.get(), 42};
    const CTxDestination made{current.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK_EQUAL(current.Stored<PQMeta>(DBKeys::PQ_META)->scheme, static_cast<uint8_t>(PQ_KEY_SCHEME_CURRENT));
    MockableData unnumbered{current.Records()};
    {
        DataStream key, value;
        key << DBKeys::PQ_META;
        value << current.Stored<PQMeta>(DBKeys::PQ_META)->seed_id;
        unnumbered[SerializeData{key.begin(), key.end()}] = SerializeData{value.begin(), value.end()};
    }
    TestWallet upgraded{m_node.chain.get(), 42, unnumbered};
    BOOST_CHECK(upgraded.man.KeyScheme() == PQ_KEY_SCHEME_CURRENT);
    BOOST_CHECK_EQUAL(upgraded.Stored<PQMeta>(DBKeys::PQ_META)->scheme, static_cast<uint8_t>(PQ_KEY_SCHEME_CURRENT));
    BOOST_CHECK(upgraded.man.Warnings().empty());
    BOOST_CHECK(Spend(upgraded.man, made, 2).Verifies());
    BOOST_CHECK(upgraded.man.GetNewPQDestination(PQAddressType::SHRINCS));

    // The records of a later version, whose derivation this one does not know: nothing is
    // handed out and nothing is signed, and the wallet says which version to use
    CTxDestination later_address;
    TestWallet later{m_node.chain.get(), 41, RecordsOfEarlierScheme(41, uint8_t{9}, later_address)};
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
