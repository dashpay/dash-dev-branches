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
#include <test/util/setup_common.h>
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
#include <vector>

namespace wallet {
namespace {

constexpr unsigned int TEST_KEYPOOL{2};
constexpr size_t FIRST_STATEFUL_SIG{shrincs::STATEFUL_SIG_SIZE_MIN};
constexpr uint64_t CAPACITY{256};

/** A wallet database with a post-quantum key manager on a seed that can be locked away. */
struct TestWallet {
    CWallet wallet;
    bool unlocked{true};
    PQScriptPubKeyMan man;

    TestWallet(interfaces::Chain* chain, uint8_t seed_byte, bool stateful, MockableData records = {})
        : wallet{chain, "", CreateMockableWalletDatabase(std::move(records))},
          man{wallet, wallet.cs_wallet,
              [this, seed_byte](const platformkeys::Path& path, platformkeys::ExtKey256& out) {
                  if (!unlocked) return false;
                  std::array<std::byte, 32> seed;
                  seed.fill(std::byte{seed_byte});
                  CExtKey master;
                  master.SetSeed(seed);
                  return platformkeys::DeriveExtKey(master, path, out);
              },
              /*coin_type=*/1, TEST_KEYPOOL}
    {
        man.FinishLoad(stateful ? man.SeedId() : std::nullopt);
    }

    MockableDatabase& Database() { return dynamic_cast<MockableDatabase&>(wallet.GetDatabase()); }

    CTxDestination NewAddress(PQAddressType type)
    {
        auto dest{man.GetNewPQDestination(type)};
        BOOST_REQUIRE(dest);
        return *dest;
    }

    std::optional<PQKeyState> StoredState(PQAddressType type, uint32_t index)
    {
        PQKeyState state;
        if (!Database().MakeBatch()->Read(std::make_pair(DBKeys::PQ_STATE, std::make_pair(static_cast<uint8_t>(type), index)), state)) return std::nullopt;
        return state;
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
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pqscriptpubkeyman_tests, TestingSetup)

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
        // A wallet on another seed has nothing to sign with
        BOOST_CHECK(!Spend(other_seed.man, first).complete);
    }
    BOOST_CHECK(a.man.IsStatefulAllowed());
    BOOST_CHECK(!same_seed.man.IsStatefulAllowed());

    // Records that belong to one seed are refused with another
    TestWallet moved{m_node.chain.get(), 2, true, a.Database().m_records};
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
    BOOST_CHECK(!Spend(w.man, first).complete);
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, 0)->next, 0U);
    BOOST_CHECK_EQUAL(*w.Info(first).state_next, 0U);

    w.unlocked = true;
    BOOST_CHECK(w.man.TopUp());
    w.NewAddress(PQAddressType::SHRINCS);
}

BOOST_AUTO_TEST_CASE(state_is_recorded_before_each_signature)
{
    TestWallet w{m_node.chain.get(), 4, true};
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, 0)->next, 0U);
    BOOST_CHECK_EQUAL(*w.Info(dest).stateful_left, CAPACITY);

    for (uint64_t n = 0; n < 3; ++n) {
        Spend spend{w.man, dest, static_cast<uint8_t>(n + 1)};
        BOOST_REQUIRE(spend.complete);
        BOOST_CHECK(spend.Verifies());
        BOOST_CHECK_EQUAL(spend.SignatureSizes().at(0), FIRST_STATEFUL_SIG + 16 * n + 1);
        BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, 0)->next, n + 1);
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

    // The size fees are worked out from is never less than the size of the signature made next
    const auto provider{w.man.GetSolvingProvider(GetScriptForDestination(dest))};
    BOOST_REQUIRE(provider);
    std::vector<pqsig::LeafSpend> leaves;
    BOOST_REQUIRE(provider->GetPQLeafSpends(uint256{std::get<PQMerkleRoot>(dest)}, leaves));
    const auto keys{pqsig::ParseAllOfLeafScript(leaves.at(0).script)};
    BOOST_REQUIRE(keys);
    BOOST_CHECK_EQUAL(provider->GetPQSignatureSize(keys->at(0)), shrincs::SignatureSize(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, 5 + PQ_SIGNATURE_SIZE_STATE_HEADROOM));
    BOOST_CHECK_GT(provider->GetPQSignatureSize(keys->at(0)), again.SignatureSizes().at(0));
}

BOOST_AUTO_TEST_CASE(a_used_up_or_forbidden_key_signs_stateless)
{
    TestWallet w{m_node.chain.get(), 5, true};
    const CTxDestination dest{w.NewAddress(PQAddressType::SHRINCS)};
    w.man.LoadState(PQAddressType::SHRINCS, 0, PQKeyState{CAPACITY - 1});
    Spend last{w.man, dest};
    BOOST_CHECK(last.Verifies());
    BOOST_CHECK_EQUAL(last.SignatureSizes().at(0), shrincs::STATEFUL_SIG_SIZE_MAX + 1);
    Spend after{w.man, dest};
    BOOST_CHECK(after.Verifies());
    BOOST_CHECK_EQUAL(after.SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    BOOST_CHECK_EQUAL(*w.Info(dest).stateful_left, 0U);

    const CTxDestination second{w.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK_EQUAL(Spend(w.man, second).SignatureSizes().at(0), FIRST_STATEFUL_SIG + 1);
    BOOST_CHECK(w.man.SetStatefulAllowed(false));
    BOOST_CHECK(!w.man.IsStatefulAllowed());
    BOOST_CHECK_EQUAL(Spend(w.man, second).SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    BOOST_CHECK_EQUAL(w.StoredState(PQAddressType::SHRINCS, 1)->next, CAPACITY);

    // Allowing it again gives the keys that exist nothing back
    BOOST_CHECK(w.man.SetStatefulAllowed(true));
    Spend stateless{w.man, second};
    BOOST_CHECK(stateless.Verifies());
    BOOST_CHECK_EQUAL(stateless.SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    CTxDestination fresh;
    do {
        fresh = w.NewAddress(PQAddressType::SHRINCS);
    } while (w.Info(fresh).stateful_left == 0U);
    BOOST_CHECK_EQUAL(Spend(w.man, fresh).SignatureSizes().at(0), FIRST_STATEFUL_SIG + 1);

    // SLH-DSA has no state
    const CTxDestination slhdsa{w.NewAddress(PQAddressType::SLHDSA)};
    BOOST_CHECK(!w.Info(slhdsa).state_next);
    Spend slh_spend{w.man, slhdsa};
    BOOST_CHECK(slh_spend.Verifies());
    BOOST_CHECK_EQUAL(slh_spend.SignatureSizes().at(0), pqsig::SLHDSA_SIG_SIZE + 1);
}

BOOST_AUTO_TEST_CASE(who_may_sign_statefully)
{
    // The record of a seed generated in this file does not speak for another seed that
    // became the wallet's later, for example by importing descriptors
    TestWallet generated{m_node.chain.get(), 12, true};
    TestWallet imported{m_node.chain.get(), 13, false};
    imported.man.FinishLoad(generated.man.SeedId());
    const CTxDestination from_imported{imported.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK(!imported.man.IsStatefulAllowed());
    BOOST_CHECK_EQUAL(Spend(imported.man, from_imported).SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);

    // A key made while the stateful path is forbidden stays stateless when the path is allowed:
    // another holder of the seed has the same key
    TestWallet restored{m_node.chain.get(), 14, false};
    const CTxDestination before{restored.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK_EQUAL(restored.StoredState(PQAddressType::SHRINCS, 0)->next, CAPACITY);
    BOOST_CHECK(restored.man.SetStatefulAllowed(true));
    BOOST_CHECK(restored.man.IsStatefulAllowed());
    BOOST_CHECK_EQUAL(Spend(restored.man, before).SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
    CTxDestination later;
    do {
        later = restored.NewAddress(PQAddressType::SHRINCS);
    } while (restored.Info(later).stateful_left == 0U);
    BOOST_CHECK_EQUAL(Spend(restored.man, later).SignatureSizes().at(0), FIRST_STATEFUL_SIG + 1);

    // Asked for before the first key exists, it holds for every key
    TestWallet chosen{m_node.chain.get(), 15, false};
    BOOST_CHECK(chosen.man.SetStatefulAllowed(true));
    BOOST_CHECK_EQUAL(Spend(chosen.man, chosen.NewAddress(PQAddressType::SHRINCS)).SignatureSizes().at(0), FIRST_STATEFUL_SIG + 1);

    // Forbidding takes effect in this session even if it cannot be written down
    TestWallet failing{m_node.chain.get(), 16, true};
    const CTxDestination dest{failing.NewAddress(PQAddressType::SHRINCS)};
    failing.Database().m_pass = false;
    BOOST_CHECK(!failing.man.SetStatefulAllowed(false));
    BOOST_CHECK(!failing.man.IsStatefulAllowed());
    BOOST_CHECK_EQUAL(*failing.Info(dest).stateful_left, 0U);
    failing.Database().m_pass = true;
    BOOST_CHECK_EQUAL(Spend(failing.man, dest).SignatureSizes().at(0), shrincs::STATELESS_SIG_SIZE + 1);
}

BOOST_AUTO_TEST_CASE(another_signer_ends_the_stateful_path)
{
    // Two copies of one wallet, each believing it is the only one
    TestWallet a{m_node.chain.get(), 6, true};
    TestWallet b{m_node.chain.get(), 6, true};
    const CTxDestination dest{a.NewAddress(PQAddressType::SHRINCS)};
    const CTxDestination other{a.NewAddress(PQAddressType::HYBRID)};
    BOOST_REQUIRE(b.NewAddress(PQAddressType::SHRINCS) == dest);

    // Its own signatures tell a wallet nothing new
    Spend own{a.man, dest};
    {
        WalletBatch batch{a.wallet.GetDatabase()};
        a.man.ObserveSpend(batch, GetScriptForDestination(dest), own.tx.vin[0].scriptSig);
    }
    BOOST_CHECK(a.man.IsStatefulAllowed());
    BOOST_CHECK_EQUAL(*a.Info(dest).state_next, 1U);

    // The other copy signs twice; this one sees the second signature only
    Spend unseen{b.man, dest, 2};
    Spend seen{b.man, dest, 3};
    BOOST_REQUIRE(seen.complete);
    {
        WalletBatch batch{a.wallet.GetDatabase()};
        a.man.ObserveSpend(batch, GetScriptForDestination(dest), seen.tx.vin[0].scriptSig);
    }
    BOOST_CHECK(!a.man.IsStatefulAllowed());
    for (const CTxDestination& address : {dest, other}) {
        BOOST_CHECK_EQUAL(*a.Info(address).stateful_left, 0U);
        Spend spend{a.man, address};
        BOOST_CHECK(spend.Verifies());
        BOOST_CHECK_EQUAL(spend.LargestSignature(), shrincs::STATELESS_SIG_SIZE + 1);
    }
    BOOST_CHECK_EQUAL(a.StoredState(PQAddressType::SHRINCS, 0)->next, CAPACITY);
    BOOST_CHECK_EQUAL(a.StoredState(PQAddressType::HYBRID, 0)->next, CAPACITY);
    PQMeta meta;
    BOOST_REQUIRE(a.Database().MakeBatch()->Read(DBKeys::PQ_META, meta));
    BOOST_CHECK(!meta.stateful_allowed);

    // Coins at an address this copy never handed out show the same thing
    TestWallet c{m_node.chain.get(), 6, true};
    BOOST_REQUIRE(c.NewAddress(PQAddressType::SHRINCS) == dest);
    const CTxDestination ahead{b.NewAddress(PQAddressType::SHRINCS)};
    BOOST_CHECK_EQUAL(c.man.IsMine(ahead), ISMINE_SPENDABLE);
    BOOST_CHECK(!c.Info(ahead).handed_out);
    {
        WalletBatch batch{c.wallet.GetDatabase()};
        BOOST_CHECK_EQUAL(c.man.MarkUnusedAddresses(batch, GetScriptForDestination(ahead), std::nullopt).size(), 1U);
    }
    BOOST_CHECK(c.Info(ahead).handed_out);
    BOOST_CHECK(!c.man.IsStatefulAllowed());
    {
        // Coins at an address that was handed out are the ordinary case
        WalletBatch batch{b.wallet.GetDatabase()};
        BOOST_CHECK(b.man.MarkUnusedAddresses(batch, GetScriptForDestination(dest), std::nullopt).empty());
    }
    BOOST_CHECK(b.man.IsStatefulAllowed());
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

    TestWallet loaded{m_node.chain.get(), 8, true};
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
