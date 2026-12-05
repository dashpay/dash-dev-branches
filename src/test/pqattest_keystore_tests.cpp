// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hash.h>
#include <net_processing.h>
#include <pqattest/attkey.h>
#include <pqattest/keystore.h>
#include <pqattest/signer.h>
#include <test/util/setup_common.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#ifndef WIN32
#include <csignal>
#include <sys/resource.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

using namespace pqattest;

namespace {
constexpr int HEIGHT{10};
constexpr int START{5000};
constexpr int LAST{START + (1 << HEIGHT) - 1};
const uint256 CHAIN_ID{uint256S("c0ffee")};
const uint256 OTHER_CHAIN_ID{uint256S("decaf")};
//! Bytes of one journal record and of the journal header (magic and key id)
constexpr size_t RECORD_SIZE{41};
constexpr size_t HEADER_SIZE{36};

uint256 BlockHash(uint32_t n) { return (HashWriter{} << std::string{"pqattest_keystore_tests"} << n).GetHash(); }

SigningKey::Binding Binding(Scheme scheme, int32_t start = START)
{
    return {CHAIN_ID, scheme == Scheme::XMSS ? start : 0};
}

std::unique_ptr<SigningKey> NewKey(const fs::path& dir, Scheme scheme, uint8_t seed_byte = 1)
{
    const SecureVector seed(SigningKey::SeedSize(scheme), seed_byte);
    std::string error;
    auto key{SigningKey::GenerateFromSeed(dir, scheme, HEIGHT, Binding(scheme), seed, /*threads=*/2, error)};
    BOOST_REQUIRE_MESSAGE(key, error);
    return key;
}

std::unique_ptr<SigningKey> LoadKey(const fs::path& dir)
{
    std::string error;
    auto key{SigningKey::Load(dir, CHAIN_ID, /*threads=*/2, error)};
    BOOST_REQUIRE_MESSAGE(key, error);
    return key;
}

//! The key as a registration with another start height would name it
CAttestationKey Shifted(const SigningKey& key, int32_t start)
{
    return {static_cast<uint8_t>(key.GetScheme()), start, key.PubKey()};
}

std::string Sign(SigningKey& key, const CAttestationKey& registered, int32_t height, uint32_t block,
                 std::vector<uint8_t>* out = nullptr)
{
    std::vector<uint8_t> sig;
    const SignError error{key.SignAttestation(registered, height, BlockHash(block), sig)};
    if (error == SignError::OK) {
        BOOST_CHECK(VerifyAttestation(registered, CHAIN_ID, height, BlockHash(block), sig));
    } else {
        BOOST_CHECK(sig.empty());
    }
    if (out != nullptr) *out = sig;
    return SignErrorString(error);
}

uintmax_t JournalSize(const fs::path& dir) { return fs::file_size(dir / "journal.dat"); }
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqattest_keystore_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(one_message_per_height)
{
    for (const Scheme scheme : {Scheme::MLDSA65, Scheme::XMSS}) {
        const fs::path dir{m_args.GetDataDirBase() / fs::u8path(strprintf("one-per-height-%d", static_cast<int>(scheme)))};
        auto key{NewKey(dir, scheme)};
        const CAttestationKey registered{key->Registered()};
        BOOST_CHECK_EQUAL(*key->Floor(), 0);
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE);

        std::vector<uint8_t> first, again;
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 7, 1, &first), "ok");
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + RECORD_SIZE);
        // The same block again: a signature, and no second record.
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 7, 1, &again), "ok");
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + RECORD_SIZE);
        if (scheme == Scheme::XMSS) BOOST_CHECK(first == again);
        // Another block at that height: refused, whatever the order of arrival.
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 7, 2), "already signed a different message");
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + RECORD_SIZE);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 8, 2), "ok");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 6, 3), "ok");

        // A key that is not the registered one signs nothing.
        const CAttestationKey foreign{static_cast<uint8_t>(scheme), registered.StartHeight(),
                                      std::vector<uint8_t>(registered.PubKey().size(), 0x42)};
        BOOST_CHECK_EQUAL(Sign(*key, foreign, START + 9, 1), "key does not cover this height");

        const auto info{key->GetInfo()};
        BOOST_CHECK_EQUAL(info.attested_heights, 3U);
        BOOST_CHECK_EQUAL(*info.highest_attested_height, START + 8);
        BOOST_CHECK(!info.journal_lost);

        // After a restart the journal still refuses, and what it holds can be signed again.
        key.reset();
        key = LoadKey(dir);
        BOOST_CHECK(!key->Floor());
        BOOST_CHECK_EQUAL(key->GetInfo().attested_heights, 3U);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 7, 2), "already signed a different message");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 7, 1, &again), "ok");
        if (scheme == Scheme::XMSS) BOOST_CHECK(first == again);
        // Nothing new is attested until the caller has said from where on it is safe.
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 20, 1), "height is below the restart floor");
        key->SetFloor(START + 15);
        key->SetFloor(START + 12);
        BOOST_CHECK_EQUAL(*key->Floor(), START + 15);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 14, 1), "height is below the restart floor");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 15, 1), "ok");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 20, 1), "ok");
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + 5 * RECORD_SIZE);
    }
}

BOOST_AUTO_TEST_CASE(every_xmss_leaf_stands_for_one_height)
{
    const fs::path dir{m_args.GetDataDirBase() / "xmss-leaves"};
    auto key{NewKey(dir, Scheme::XMSS)};
    const CAttestationKey registered{key->Registered()};
    BOOST_CHECK_EQUAL(*key->XmssHeight(), HEIGHT);
    BOOST_CHECK_EQUAL(registered.StartHeight(), START);
    BOOST_CHECK_EQUAL(registered.LastHeight(), LAST);
    BOOST_CHECK_EQUAL(registered.PubKey().size(), XMSS_SCHEME_PUBKEY_SIZE);

    // The key's range: nothing before its start height, the first leaf at it, the last leaf at
    // its last height, nothing after. No leaf is set aside for anything else.
    BOOST_CHECK_EQUAL(Sign(*key, registered, START - 1, 1), "key does not cover this height");
    std::vector<uint8_t> sig;
    BOOST_CHECK_EQUAL(Sign(*key, registered, START, 1, &sig), "ok");
    BOOST_CHECK_EQUAL(*xmss::LeafIndex(sig), 0U);
    BOOST_CHECK_EQUAL(Sign(*key, registered, LAST, 1, &sig), "ok");
    BOOST_CHECK_EQUAL(*xmss::LeafIndex(sig), (uint32_t{1} << HEIGHT) - 1);
    BOOST_CHECK_EQUAL(Sign(*key, registered, LAST + 1, 1), "key does not cover this height");

    // The start height is the key's own. The public key commits to it and to the chain: the
    // same bytes under another start height or on another chain are not a key anyone may
    // register, and the signer does not know them as its own.
    BOOST_CHECK(registered.IsBoundTo(CHAIN_ID));
    BOOST_CHECK(!registered.IsBoundTo(OTHER_CHAIN_ID));
    const CAttestationKey shifted{Shifted(*key, START - 3)};
    BOOST_CHECK(shifted.IsWellFormed() && shifted.GetId() == registered.GetId());
    BOOST_CHECK(!shifted.IsBoundTo(CHAIN_ID));
    BOOST_CHECK_EQUAL(*shifted.LeafForHeight(START - 3), *registered.LeafForHeight(START));
    BOOST_CHECK_EQUAL(Sign(*key, shifted, START - 3, 1), "key does not cover this height");
    BOOST_CHECK_EQUAL(Sign(*key, shifted, START + 5, 1), "key does not cover this height");
    // Nor is the key with another management key in its place.
    std::vector<uint8_t> other_management{registered.PubKey()};
    other_management.back() ^= 1;
    const CAttestationKey rebound{static_cast<uint8_t>(Scheme::XMSS), START, other_management};
    BOOST_CHECK(rebound.IsWellFormed() && !rebound.IsBoundTo(CHAIN_ID));
    BOOST_CHECK_EQUAL(Sign(*key, rebound, START + 5, 1), "key does not cover this height");

    // An attestation is valid for its own height only: the leaf says which.
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 1, &sig), "ok");
    BOOST_CHECK(VerifyAttestation(registered, CHAIN_ID, START + 1, BlockHash(1), sig));
    BOOST_CHECK(!VerifyAttestation(registered, CHAIN_ID, START + 2, BlockHash(1), sig));
    BOOST_CHECK(!VerifyAttestation(shifted, CHAIN_ID, START + 1, BlockHash(1), sig));
    BOOST_CHECK(!VerifyAttestation(registered, OTHER_CHAIN_ID, START + 1, BlockHash(1), sig));
    // And it is nothing but an attestation: no XMSS signature is a key-management signature.
    BOOST_CHECK(!VerifyManagement(registered, AttestationHash(CHAIN_ID, START + 1, BlockHash(1)), sig));

    // All of it holds after a restart.
    key.reset();
    key = LoadKey(dir);
    key->SetFloor(START);
    BOOST_CHECK(key->Registered() == registered);
    BOOST_CHECK_EQUAL(Sign(*key, shifted, START + 6, 1), "key does not cover this height");
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 2), "already signed a different message");
    BOOST_CHECK_EQUAL(Sign(*key, registered, LAST, 2), "already signed a different message");
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 2, 1), "ok");

    // A key generated for another start height is another key.
    std::string error;
    const SecureVector seed(SigningKey::SeedSize(Scheme::XMSS), 1);
    const auto later{SigningKey::GenerateFromSeed(m_args.GetDataDirBase() / "xmss-leaves-later", Scheme::XMSS, HEIGHT,
                                                  {CHAIN_ID, START + 1}, seed, 2, error)};
    BOOST_REQUIRE_MESSAGE(later, error);
    BOOST_CHECK(later->GetId() != key->GetId());
    BOOST_CHECK(later->Registered().IsBoundTo(CHAIN_ID));
}

BOOST_AUTO_TEST_CASE(management_signatures_need_no_record)
{
    // What made a restored journal dangerous: a key-management message signed with a one-time
    // key that the journal no longer showed as used. Management messages are signed by a
    // stateless key now, so there is nothing a journal could forget.
    for (const Scheme scheme : {Scheme::XMSS, Scheme::MLDSA65}) {
        const fs::path dir{m_args.GetDataDirBase() / fs::u8path(strprintf("management-%d", static_cast<int>(scheme)))};
        auto key{NewKey(dir, scheme)};
        const CAttestationKey registered{key->Registered()};
        const fs::path journal_backup{dir / "journal.backup"};
        fs::copy_file(dir / "journal.dat", journal_backup, fs::copy_options::none);

        // More messages than an XMSS key ever had management leaves, and no trace of them
        std::vector<std::vector<uint8_t>> sigs;
        for (uint32_t i = 0; i < 20; ++i) {
            std::vector<uint8_t> sig;
            BOOST_REQUIRE(key->SignManagement(BlockHash(100 + i), sig) == SignError::OK);
            BOOST_CHECK_EQUAL(sig.size(), ManagementSignatureSize(scheme));
            BOOST_CHECK(VerifyManagement(registered, BlockHash(100 + i), sig));
            BOOST_CHECK(!VerifyManagement(registered, BlockHash(99), sig));
            sigs.push_back(std::move(sig));
        }
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE);

        // The journal as it was before any of them, and no journal at all: the key signs the
        // same messages and others, and every signature made before and after stays valid.
        for (const bool remove_journal : {false, true}) {
            key.reset();
            fs::remove(dir / "journal.dat");
            if (!remove_journal) fs::copy_file(journal_backup, dir / "journal.dat", fs::copy_options::none);
            key = LoadKey(dir);
            BOOST_CHECK_EQUAL(key->GetInfo().journal_lost, remove_journal);
            for (uint32_t i : {100U, 119U, 500U}) {
                std::vector<uint8_t> sig;
                BOOST_REQUIRE(key->SignManagement(BlockHash(i), sig) == SignError::OK);
                BOOST_CHECK(VerifyManagement(registered, BlockHash(i), sig));
            }
        }
        for (uint32_t i = 0; i < 20; ++i)
            BOOST_CHECK(VerifyManagement(registered, BlockHash(100 + i), sigs[i]));

        // A second copy of the key, loaded while the first is: both sign, different messages.
        const fs::path twin_dir{dir + "-twin"};
        fs::copy(dir, twin_dir, fs::copy_options::recursive);
        const auto twin{LoadKey(twin_dir)};
        std::vector<uint8_t> a;
        std::vector<uint8_t> b;
        BOOST_REQUIRE(key->SignManagement(BlockHash(700), a) == SignError::OK);
        BOOST_REQUIRE(twin->SignManagement(BlockHash(701), b) == SignError::OK);
        BOOST_CHECK(VerifyManagement(registered, BlockHash(700), a) && VerifyManagement(registered, BlockHash(701), b));

        if (scheme == Scheme::XMSS) {
            // The management key is the one the public key names, and no other key signs for it.
            const auto other{NewKey(m_args.GetDataDirBase() / "management-other", Scheme::XMSS, /*seed_byte=*/2)};
            BOOST_REQUIRE(other->SignManagement(BlockHash(100), b) == SignError::OK);
            BOOST_CHECK(!VerifyManagement(registered, BlockHash(100), b));
            BOOST_CHECK(slhdsa::Verify(XmssManagementPart(other->PubKey()), Span{BlockHash(100)},
                                       MakeUCharSpan(MLDSA_CONTEXT), b));
        }
    }
}

BOOST_AUTO_TEST_CASE(damaged_files)
{
    const fs::path dir{m_args.GetDataDirBase() / "damaged"};
    auto key{NewKey(dir, Scheme::XMSS)};
    const CAttestationKey registered{key->Registered()};
    std::vector<uint8_t> sig_before;
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 1, &sig_before), "ok");
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 2, 1), "ok");
    key.reset();
    BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + 2 * RECORD_SIZE);

    // A record cut short by a crash was never followed by a signature: it is dropped.
    {
        std::ofstream journal{dir / "journal.dat", std::ios::binary | std::ios::app};
        journal << std::string(RECORD_SIZE - 7, '\x01');
    }
    key = LoadKey(dir);
    BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + 2 * RECORD_SIZE);
    BOOST_CHECK(!key->GetInfo().journal_lost);
    BOOST_CHECK_EQUAL(key->GetInfo().attested_heights, 2U);
    key->SetFloor(START + 3);
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 3, 1), "ok");
    key.reset();

    // So is a whole last record of zeros, which a file system can leave behind.
    {
        std::ofstream journal{dir / "journal.dat", std::ios::binary | std::ios::app};
        journal << std::string(RECORD_SIZE, '\0');
    }
    const uintmax_t intact_size{HEADER_SIZE + 3 * RECORD_SIZE};
    BOOST_CHECK_EQUAL(JournalSize(dir), intact_size + RECORD_SIZE);
    key = LoadKey(dir);
    BOOST_CHECK_EQUAL(JournalSize(dir), intact_size);
    BOOST_CHECK_EQUAL(key->GetInfo().attested_heights, 3U);
    key.reset();
    // A whole last record that is neither is a record that may have signed something:
    // dropping it would free its height, so the key refuses to load until the file is put right.
    {
        std::ofstream journal{dir / "journal.dat", std::ios::binary | std::ios::app};
        journal << std::string(RECORD_SIZE, '\x01');
    }
    {
        std::string load_error;
        BOOST_CHECK(SigningKey::Load(dir, CHAIN_ID, 2, load_error) == nullptr);
        BOOST_CHECK(!load_error.empty());
    }
    fs::resize_file(dir / "journal.dat", intact_size);

    // A tree cache that does not belong to the key is recomputed, not trusted.
    {
        std::fstream tree{dir / "tree.dat", std::ios::binary | std::ios::in | std::ios::out};
        tree.seekp(40);
        tree << "garbage";
    }
    key = LoadKey(dir);
    std::vector<uint8_t> sig_after;
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 1, &sig_after), "ok");
    BOOST_CHECK(sig_after == sig_before);
    key.reset();
    fs::remove(dir / "tree.dat");
    key = LoadKey(dir);
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 1, &sig_after), "ok");
    BOOST_CHECK(sig_after == sig_before);
    key.reset();

    // A record damaged in the middle makes everything the journal says doubtful: the key refuses to load.
    {
        std::fstream journal{dir / "journal.dat", std::ios::binary | std::ios::in | std::ios::out};
        journal.seekp(HEADER_SIZE + RECORD_SIZE + 10);
        journal << "x";
    }
    std::string error;
    BOOST_CHECK(SigningKey::Load(dir, CHAIN_ID, 2, error) == nullptr);
    BOOST_CHECK(!error.empty());

    // Without a journal the key works again, with what cannot be known switched off:
    // no height below the floor its user sets.
    fs::remove(dir / "journal.dat");
    key = LoadKey(dir);
    BOOST_CHECK(key->GetInfo().journal_lost);
    BOOST_CHECK(!key->Floor());
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 1), "height is below the restart floor");
    key->SetFloor(START + 10);
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 2, 2), "height is below the restart floor");
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 10, 1), "ok");
    key.reset();
    // The loss is on record: it is still known after the next restart.
    key = LoadKey(dir);
    BOOST_CHECK(key->GetInfo().journal_lost);
    BOOST_CHECK_EQUAL(key->GetInfo().attested_heights, 1U);
    key.reset();

    // The journal of another key is not this key's record.
    const fs::path other_dir{m_args.GetDataDirBase() / "damaged-other"};
    NewKey(other_dir, Scheme::XMSS, /*seed_byte=*/2).reset();
    fs::remove(dir / "journal.dat");
    fs::copy_file(other_dir / "journal.dat", dir / "journal.dat", fs::copy_options::none);
    key = LoadKey(dir);
    BOOST_CHECK(key->GetInfo().journal_lost);
    BOOST_CHECK(fs::exists(dir / "journal.dat.unusable"));
    key.reset();

    // A damaged key file is refused.
    {
        std::fstream key_file{dir / "key.dat", std::ios::binary | std::ios::in | std::ios::out};
        key_file.seekp(20);
        key_file << "x";
    }
    BOOST_CHECK(SigningKey::Load(dir, CHAIN_ID, 2, error) == nullptr);
    BOOST_CHECK(SigningKey::Load(m_args.GetDataDirBase() / "no-such-key", CHAIN_ID, 2, error) == nullptr);
    // A key is never generated over an existing one.
    const SecureVector seed(SigningKey::SeedSize(Scheme::XMSS), 9);
    const auto generate = [&](const char* name, Scheme scheme, int height, const SigningKey::Binding& binding) {
        return SigningKey::GenerateFromSeed(m_args.GetDataDirBase() / name, scheme, height, binding, seed, 2, error);
    };
    BOOST_CHECK(generate("damaged-other", Scheme::XMSS, HEIGHT, Binding(Scheme::XMSS)) == nullptr);
    BOOST_CHECK(generate("bad-height", Scheme::XMSS, 11, Binding(Scheme::XMSS)) == nullptr);
    BOOST_CHECK(generate("bad-seed", Scheme::MLDSA65, 0, Binding(Scheme::MLDSA65)) == nullptr);
    BOOST_CHECK(generate("bad-start", Scheme::XMSS, HEIGHT, {CHAIN_ID, -1}) == nullptr);
    BOOST_CHECK(generate("bad-mldsa-start", Scheme::MLDSA65, 0, {CHAIN_ID, 5}) == nullptr);
}

BOOST_AUTO_TEST_CASE(a_key_belongs_to_one_chain)
{
    // The chain is written into the key file when the key is made, and an XMSS public key
    // commits to it. A key directory moved to a node of another network is not loaded there,
    // with or without its journal.
    for (const Scheme scheme : {Scheme::XMSS, Scheme::MLDSA65}) {
        const fs::path dir{m_args.GetDataDirBase() / fs::u8path(strprintf("one-chain-%d", static_cast<int>(scheme)))};
        const uint256 id{NewKey(dir, scheme)->GetId()};
        std::string error;
        BOOST_CHECK(SigningKey::Load(dir, OTHER_CHAIN_ID, 2, error) == nullptr);
        BOOST_CHECK(error.find("another network") != std::string::npos);
        fs::remove(dir / "journal.dat");
        BOOST_CHECK(SigningKey::Load(dir, OTHER_CHAIN_ID, 2, error) == nullptr);
        const auto key{LoadKey(dir)};
        BOOST_CHECK(key->GetId() == id && key->ChainId() == CHAIN_ID);
    }
    // A store of another chain does not take the key in either.
    const fs::path store_dir{m_args.GetDataDirBase() / "pqcl" / "one-chain"};
    uint256 id;
    {
        KeyStore store{store_dir, CHAIN_ID};
        std::string error;
        const auto key{store.Generate(Scheme::MLDSA65, 0, 0, 2, error)};
        BOOST_REQUIRE_MESSAGE(key, error);
        id = key->GetId();
    }
    KeyStore other{store_dir, OTHER_CHAIN_ID};
    BOOST_CHECK_EQUAL(other.LoadAll(2).size(), 1U);
    BOOST_CHECK(other.Get(id) == nullptr);
    KeyStore same{store_dir, CHAIN_ID};
    BOOST_CHECK(same.LoadAll(2).empty());
    BOOST_CHECK(same.Get(id) != nullptr);
}

BOOST_AUTO_TEST_CASE(key_store_directory)
{
    const fs::path dir{m_args.GetDataDirBase() / "pqcl" / "keys"};
    uint256 mldsa_id, xmss_id;
    {
        KeyStore store{dir, CHAIN_ID};
        BOOST_CHECK(store.LoadAll(2).empty());
        BOOST_CHECK(store.All().empty());
        std::string error;
        const auto mldsa{store.Generate(Scheme::MLDSA65, 0, 0, 2, error)};
        BOOST_REQUIRE_MESSAGE(mldsa, error);
        const auto xmss_key{store.Generate(Scheme::XMSS, HEIGHT, START, 2, error)};
        BOOST_REQUIRE_MESSAGE(xmss_key, error);
        BOOST_CHECK(xmss_key->Registered().IsBoundTo(CHAIN_ID));
        BOOST_CHECK_EQUAL(xmss_key->Registered().StartHeight(), START);
        mldsa_id = mldsa->GetId();
        xmss_id = xmss_key->GetId();
        BOOST_CHECK(mldsa_id != xmss_id);
        BOOST_CHECK(store.Get(mldsa_id) == mldsa);
        BOOST_CHECK_EQUAL(store.All().size(), 2U);
        // A key made in this process cannot have signed anything in an earlier one
        BOOST_CHECK_EQUAL(*mldsa->Floor(), 0);
        BOOST_CHECK(fs::is_directory(dir / fs::u8path(xmss_id.ToString())));
        BOOST_CHECK(store.Generate(Scheme::XMSS, 12, START, 2, error) == nullptr);
        // An interrupted generation leaves nothing behind that would load.
        BOOST_CHECK(store.Generate(Scheme::XMSS, HEIGHT, START, 2, error, [] { return true; }) == nullptr);
    }
    fs::create_directories(dir / "tmp-leftover");
    fs::create_directories(dir / "not-a-key");
    // A copy of a key's directory would be a second journal for the same key.
    fs::copy(dir / fs::u8path(xmss_id.ToString()), dir / "copy-of-a-key", fs::copy_options::recursive);
    KeyStore store{dir, CHAIN_ID};
    const auto errors{store.LoadAll(2)};
    BOOST_CHECK_EQUAL(errors.size(), 2U);
    BOOST_CHECK_EQUAL(store.All().size(), 2U);
    BOOST_REQUIRE(store.Get(xmss_id));
    // A key that has been through a restart has no floor: its user sets one.
    BOOST_CHECK(!store.Get(xmss_id)->Floor());
    BOOST_CHECK_EQUAL(*store.Get(xmss_id)->XmssHeight(), HEIGHT);
    BOOST_CHECK(store.Get(BlockHash(1)) == nullptr);
}

BOOST_AUTO_TEST_CASE(one_block_per_height_across_the_keys_of_a_node)
{
    // A masternode's key is replaced on one of two branches. Each key's journal is clean for a
    // height the other key attested: the rule is kept by the store they are both in.
    KeyStore store{m_args.GetDataDirBase() / "pqcl" / "two-keys", CHAIN_ID};
    std::string error;
    const auto old_key{store.Generate(Scheme::MLDSA65, 0, 0, 2, error)};
    BOOST_REQUIRE_MESSAGE(old_key, error);
    const auto new_key{store.Generate(Scheme::XMSS, HEIGHT, START, 2, error)};
    BOOST_REQUIRE_MESSAGE(new_key, error);
    for (const auto& key : {old_key, new_key})
        key->SetFloor(0);
    const auto sign = [&](const std::shared_ptr<SigningKey>& key, int32_t height, uint32_t block) {
        std::vector<uint8_t> sig;
        const SignError result{store.SignAttestation(*key, key->Registered(), height, BlockHash(block), sig)};
        BOOST_CHECK_EQUAL(sig.empty(), result != SignError::OK);
        return SignErrorString(result);
    };
    BOOST_CHECK_EQUAL(sign(old_key, START + 5, 1), "ok");
    BOOST_CHECK_EQUAL(sign(new_key, START + 5, 2), "already signed a different message");
    BOOST_CHECK(!new_key->AttestedMessage(START + 5));
    // The same block with the other key is the same vote, and other heights are free
    BOOST_CHECK_EQUAL(sign(new_key, START + 5, 1), "ok");
    BOOST_CHECK_EQUAL(sign(new_key, START + 6, 2), "ok");
    BOOST_CHECK_EQUAL(sign(old_key, START + 6, 3), "already signed a different message");
    BOOST_CHECK_EQUAL(sign(old_key, START + 6, 2), "ok");
}

BOOST_AUTO_TEST_CASE(a_damaged_tree_file_costs_no_leaf)
{
    const fs::path dir{m_args.GetDataDirBase() / "damaged-tree"};
    uint256 id;
    {
        const auto key{NewKey(dir, Scheme::XMSS)};
        id = key->GetId();
    }
    const auto flip = [&](long offset) {
        std::FILE* file{fsbridge::fopen(dir / "tree.dat", "rb+")};
        BOOST_REQUIRE(file != nullptr);
        BOOST_REQUIRE_EQUAL(std::fseek(file, offset, SEEK_SET), 0);
        const int byte{std::fgetc(file)};
        BOOST_REQUIRE_EQUAL(std::fseek(file, offset, SEEK_SET), 0);
        std::fputc(byte ^ 0x01, file);
        std::fclose(file);
    };
    // A leaf, and an inner node on no path that the root check sees: both are found when the
    // key is loaded, before any leaf is put on record for a signature that cannot be made.
    const long leaves{long{1} << HEIGHT};
    for (const long node : {long{5}, leaves + 3, 2 * leaves - 4}) {
        flip(node * 32 + 7);
        auto key{LoadKey(dir)};
        BOOST_CHECK(key->GetId() == id);
        key->SetFloor(0);
        const CAttestationKey registered{key->Registered()};
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + static_cast<int32_t>(node % 64), 1), "ok");
    }
    // Damage while the key is in use: the signature fails its self-check and the tree is computed
    // again, on a thread of its own. The caller is told so at once and nothing else waits. When
    // the tree is back the same leaf signs the same message.
    const auto wait_for_tree = [](SigningKey& key) {
        for (int i = 0; i < 1200 && key.GetInfo().tree == "rebuilding"; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds{50});
        return key.GetInfo().tree;
    };
    {
        auto key{LoadKey(dir)};
        key->SetFloor(0);
        const CAttestationKey registered{key->Registered()};
        BOOST_CHECK_EQUAL(key->GetInfo().tree, "ok");
        flip((leaves + 40) * 32);
        flip(80 * 32);
        flip(81 * 32);
        const auto journal_before{JournalSize(dir)};
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 80, 7), "the XMSS tree cache is being computed again");
        // The height is on record for that block, and stays so
        BOOST_CHECK(key->AttestedMessage(START + 80) == AttestationHash(CHAIN_ID, START + 80, BlockHash(7)));
        BOOST_CHECK_EQUAL(JournalSize(dir), journal_before + RECORD_SIZE);
        // A management signature does not need the tree
        std::vector<uint8_t> sig;
        BOOST_CHECK(key->SignManagement(BlockHash(901), sig) == SignError::OK);
        BOOST_CHECK_EQUAL(wait_for_tree(*key), "ok");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 80, 8), "already signed a different message");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 80, 7, &sig), "ok");
        BOOST_CHECK_EQUAL(*xmss::LeafIndex(sig), 80U);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 81, 7), "ok");
        BOOST_CHECK_EQUAL(JournalSize(dir), journal_before + 2 * RECORD_SIZE);

        // Once per process. A tree that fails again after it was computed anew is not what is
        // wrong, and computing it for every attempt would be all the node does.
        // (the node next to a leaf is on the leaf's path to the root)
        flip(91 * 32);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 90, 7),
                          "the XMSS tree cache could not be computed again; restart the node");
        BOOST_CHECK_EQUAL(key->GetInfo().tree, "failed");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 91, 7),
                          "the XMSS tree cache could not be computed again; restart the node");
        // The restart finds the damage when it loads the key, and the height on record signs
        key.reset();
        key = LoadKey(dir);
        key->SetFloor(START + 200);
        BOOST_CHECK_EQUAL(key->GetInfo().tree, "ok");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 90, 7, &sig), "ok");
        BOOST_CHECK_EQUAL(*xmss::LeafIndex(sig), 90U);
    }
#ifndef WIN32
    // A tree that cannot be written again: one attempt, then nothing until restart
    if (geteuid() != 0) {
        auto key{LoadKey(dir)};
        key->SetFloor(0);
        const CAttestationKey registered{key->Registered()};
        flip(101 * 32);
        fs::permissions(dir, fs::perms::owner_read | fs::perms::owner_exec);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 100, 7), "the XMSS tree cache is being computed again");
        BOOST_CHECK_EQUAL(wait_for_tree(*key), "failed");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 100, 7),
                          "the XMSS tree cache could not be computed again; restart the node");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 101, 7),
                          "the XMSS tree cache could not be computed again; restart the node");
        fs::permissions(dir, fs::perms::owner_all);
    }
#endif
}

BOOST_AUTO_TEST_CASE(a_tree_that_cannot_be_computed_fails_its_caller_and_nothing_else)
{
    // Computing a tree starts threads, and a process can be out of threads, or of memory for
    // one. Wherever that happens, to the first thread, one in the middle or the last, or inside
    // a worker, the threads that run are joined and the caller is told: a key is not generated,
    // a key is not loaded, a tree is not put right. The process goes on.
    struct Fault {
        uint32_t worker;
        bool in_worker;
        bool memory;
        const char* error;
    };
    const auto arm = [](const Fault& fault) {
        xmss::g_build_tree_fault = [fault](uint32_t worker, bool in_worker) {
            if (worker != fault.worker || in_worker != fault.in_worker) return;
            if (fault.memory) throw std::bad_alloc();
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
        };
    };
    struct Disarm {
        ~Disarm() { xmss::g_build_tree_fault = nullptr; }
    } disarm;
    constexpr int THREADS{4};
    const std::vector<Fault> faults{
        {0, false, false, "a worker thread could not be started"},
        {1, false, false, "a worker thread could not be started"},
        {THREADS - 1, false, false, "a worker thread could not be started"},
        {2, false, true, "no memory for a worker"},
        {0, true, true, "no memory for a worker"},
        {THREADS - 1, true, true, "no memory for a worker"},
        {1, true, false, "a worker failed"},
    };

    const std::vector<uint8_t> seed(xmss::SEED_SIZE, 7);
    std::vector<uint8_t> good;
    BOOST_REQUIRE(xmss::BuildTree(HEIGHT, seed, THREADS, good));
    for (const Fault& fault : faults) {
        arm(fault);
        std::vector<uint8_t> nodes(3, 1);
        std::string error;
        BOOST_CHECK(!xmss::BuildTree(HEIGHT, seed, THREADS, nodes, {}, &error));
        BOOST_CHECK(nodes.empty());
        BOOST_CHECK_EQUAL(error, fault.error);
    }
    {
        // One thread is the caller's own
        arm({0, true, true, ""});
        std::vector<uint8_t> nodes;
        std::string error;
        BOOST_CHECK(!xmss::BuildTree(HEIGHT, seed, /*threads=*/1, nodes, {}, &error));
        BOOST_CHECK_EQUAL(error, "no memory for a worker");
        xmss::g_build_tree_fault = nullptr;
        BOOST_CHECK(xmss::BuildTree(HEIGHT, seed, THREADS, nodes) && nodes == good);
    }

    // A key that is being generated: nothing is left behind
    const fs::path root{m_args.GetDataDirBase() / "thread-faults"};
    const SecureVector key_seed(SigningKey::SeedSize(Scheme::XMSS), 3);
    for (const Fault& fault : faults) {
        arm(fault);
        std::string error;
        BOOST_CHECK(!SigningKey::GenerateFromSeed(root / "new", Scheme::XMSS, HEIGHT, Binding(Scheme::XMSS), key_seed,
                                                  THREADS, error));
        BOOST_CHECK_EQUAL(error, std::string{"XMSS tree not computed: "} + fault.error);
        BOOST_CHECK(!fs::exists(root / "new"));
    }
    xmss::g_build_tree_fault = nullptr;

    // A key that is being loaded and whose tree file is gone: the key's files are as good as
    // they were, and the failure says that it is not of them
    KeyStore store{root / "keys", CHAIN_ID};
    uint256 id;
    {
        std::string error;
        const auto key{store.Generate(Scheme::XMSS, HEIGHT, START, THREADS, error)};
        BOOST_REQUIRE_MESSAGE(key, error);
        id = key->GetId();
    }
    const fs::path key_dir{root / "keys" / fs::u8path(id.ToString())};
    for (const Fault& fault : faults) {
        fs::remove(key_dir / "tree.dat");
        arm(fault);
        std::string error;
        bool environment{false};
        BOOST_CHECK(!SigningKey::Load(key_dir, CHAIN_ID, THREADS, error, &environment));
        BOOST_CHECK(environment);
        BOOST_CHECK(error.find(fault.error) != std::string::npos);
        KeyStore reopened{root / "keys", CHAIN_ID};
        std::vector<std::string> environment_failures;
        BOOST_CHECK(reopened.LoadAll(THREADS, &environment_failures).empty());
        BOOST_CHECK_EQUAL(environment_failures.size(), 1U);
        BOOST_CHECK(reopened.All().empty());
    }
    xmss::g_build_tree_fault = nullptr;
    {
        // What is wrong with a key's files is not a failure of that kind
        const fs::path copy{root / "keys" / "not-its-name"};
        fs::create_directories(copy);
        fs::copy_file(key_dir / "key.dat", copy / "key.dat", fs::copy_options::none);
        KeyStore reopened{root / "keys", CHAIN_ID};
        std::vector<std::string> environment_failures;
        BOOST_CHECK_EQUAL(reopened.LoadAll(THREADS, &environment_failures).size(), 1U);
        BOOST_CHECK(environment_failures.empty());
        BOOST_CHECK_EQUAL(reopened.All().size(), 1U);
        fs::remove_all(copy);
    }

    // A tree that is computed again while the key is in use: the rebuild fails, the key is
    // off until restart, and the height that was put on record signs after it
    const uint32_t rebuild_threads{static_cast<uint32_t>(DefaultKeyThreads())};
    std::vector<Fault> rebuild_faults{{0, true, true, ""}};
    if (rebuild_threads > 1) {
        rebuild_faults.push_back({0, false, false, ""});
        rebuild_faults.push_back({rebuild_threads / 2, false, false, ""});
        rebuild_faults.push_back({rebuild_threads - 1, false, false, ""});
        rebuild_faults.push_back({rebuild_threads - 1, true, true, ""});
    }
    int32_t height{START + 10};
    for (const Fault& fault : rebuild_faults) {
        auto key{LoadKey(key_dir)};
        key->SetFloor(0);
        const CAttestationKey registered{key->Registered()};
        {
            // The node next to the leaf is on the leaf's path to the root
            std::FILE* file{fsbridge::fopen(key_dir / "tree.dat", "rb+")};
            BOOST_REQUIRE(file != nullptr);
            const long offset{long{(height - START) ^ 1} * 32};
            BOOST_REQUIRE_EQUAL(std::fseek(file, offset, SEEK_SET), 0);
            const int byte{std::fgetc(file)};
            BOOST_REQUIRE_EQUAL(std::fseek(file, offset, SEEK_SET), 0);
            std::fputc(byte ^ 0x01, file);
            std::fclose(file);
        }
        arm(fault);
        BOOST_CHECK_EQUAL(Sign(*key, registered, height, 7), "the XMSS tree cache is being computed again");
        for (int i = 0; i < 1200 && key->GetInfo().tree == "rebuilding"; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds{50});
        BOOST_CHECK_EQUAL(key->GetInfo().tree, "failed");
        BOOST_CHECK_EQUAL(Sign(*key, registered, height, 7),
                          "the XMSS tree cache could not be computed again; restart the node");
        xmss::g_build_tree_fault = nullptr;
        key.reset();
        key = LoadKey(key_dir);
        key->SetFloor(START + 500);
        std::vector<uint8_t> sig;
        BOOST_CHECK_EQUAL(Sign(*key, registered, height, 7, &sig), "ok");
        BOOST_CHECK_EQUAL(*xmss::LeafIndex(sig), static_cast<uint32_t>(height - START));
        height += 10;
    }
}

BOOST_AUTO_TEST_CASE(a_peers_clock_offset_follows_this_nodes_clock)
{
    using namespace std::chrono_literals;
    const auto now{&PeerManager::ClockOffsetNow};
    // Both clocks ran on: what the handshake found still holds
    BOOST_CHECK(now(0s, 600s, 600s) == 0s);
    BOOST_CHECK(now(3600s, 50s, 50s) == 3600s);
    BOOST_CHECK(now(-90s, 50s, 50s) == -90s);
    // An hour behind at the handshake, as a snapshot that is resumed. Stepped forward by the hour:
    BOOST_CHECK(now(3600s, 50s, 3650s) == 0s);
    // Set forward a little at a time instead: five minutes in an hour
    BOOST_CHECK(now(3600s, 3600s, 3900s) == 3300s);
    // Right at the handshake, then set back by twenty minutes, and set forward by ten
    BOOST_CHECK(now(0s, 100s, -1100s) == 1200s);
    BOOST_CHECK(now(0s, 100s, 700s) == -600s);
}

BOOST_AUTO_TEST_CASE(a_connection_recorded_after_now_is_no_witness)
{
    using namespace std::chrono_literals;
    const auto live{&PeerManager::IsLiveWitness};
    const SteadyClock::time_point now{1000h};
    const SteadyClock::time_point never{};
    // A peer that sent its version an hour ago, something a second ago, and answered a ping
    BOOST_CHECK(live(now, now, now - 1h, now - 1s, now - 2s));
    BOOST_CHECK(live(now, now, now - 1h, now - 15s, never));
    BOOST_CHECK(!live(now, now, now - 1h, now - 16s, now - 20s));
    BOOST_CHECK(!live(now, now, never, now - 1s, never));
    // The moment that is asked about lies a little before now: what came in between counts
    BOOST_CHECK(live(now - 50ms, now, now - 1h, now - 10ms, now - 20ms));
    // A process restored from a checkpoint on a host whose clock counts from an earlier point
    // has the connections of its earlier self, and everything recorded of them lies ahead. They
    // would look alive for as long as that clock takes to get there, and as having answered
    // every ping there ever will be.
    for (const std::chrono::milliseconds ahead : {std::chrono::milliseconds{1}, std::chrono::milliseconds{1s}, std::chrono::milliseconds{20min}, std::chrono::milliseconds{300h}}) {
        BOOST_CHECK(!live(now, now, now - 1h, now + ahead, never));
        BOOST_CHECK(!live(now, now, now - 1h, now - 1s, now + ahead));
        BOOST_CHECK(!live(now, now, now + ahead, now + ahead, now + ahead));
        BOOST_CHECK(!live(now - 50ms, now, now + ahead, now - 1s, never));
    }
}

BOOST_AUTO_TEST_CASE(floors_are_kept_or_given_up_by_what_the_clock_and_the_peers_say)
{
    using namespace std::chrono_literals;
    using pqattest::ClockLook;
    using pqattest::ClockState;
    using pqattest::ClockVerdict;
    const auto cycle{3600s};
    const auto tolerance{300s};
    ClockState state;
    SteadyClock::time_point steady{1000h};
    // A look five seconds after the one before it, by the clock that cannot be set
    const auto judge = [&](std::chrono::seconds gap, bool witnessed, std::chrono::seconds unwitnessed,
                           std::optional<std::chrono::seconds> behind,
                           std::optional<std::chrono::seconds> behind_upper = std::nullopt) {
        steady += 5s;
        ClockLook look;
        look.gap = gap;
        look.at = steady;
        look.ran = 5s;
        look.witnessed = witnessed;
        look.unwitnessed = unwitnessed;
        look.behind = behind;
        look.behind_upper = behind_upper ? behind_upper : behind;
        return pqattest::JudgeClock(look, cycle, tolerance, state);
    };
    const auto seen = [&](std::chrono::seconds behind) { return judge(5s, true, 5s, behind); };

    // A node that runs, with peers and a clock that is right, or wrong within the tolerance
    BOOST_CHECK(seen(2s) == ClockVerdict::KEEP);
    BOOST_CHECK(seen(tolerance) == ClockVerdict::KEEP);
    BOOST_CHECK(state.allowed == 0s);

    // One peer of two has a clock of its own that is slow, or says so: the allowance stays, and
    // a third peer that is right is not found ahead of it
    BOOST_CHECK(judge(5s, true, 5s, -400s, 0s) == ClockVerdict::KEEP);
    BOOST_CHECK(state.allowed == 0s);
    BOOST_CHECK(seen(0s) == ClockVerdict::KEEP);
    // Nor do floors go for one of two that says the clock is behind
    BOOST_CHECK(judge(5s, true, 5s, 0s, 400s) == ClockVerdict::KEEP);
    BOOST_CHECK(state.allowed == 0s);

    // A gap of more than a cycle between two looks of a node that asks no peer
    BOOST_CHECK(judge(cycle, true, cycle, 0s) == ClockVerdict::KEEP);
    BOOST_CHECK(judge(cycle + 1s, true, cycle + 1s, 0s) == ClockVerdict::GAP);
    BOOST_CHECK(judge(cycle + 1s, false, 0s, std::nullopt) == ClockVerdict::GAP);

    // No witness: floors stay, whatever the clock did in steps too small to show
    for (int look{0}; look < 1000; ++look) {
        BOOST_CHECK(judge(5s, false, 0s, std::nullopt) == ClockVerdict::HOLD);
    }
    // The witness is back, and for more than a cycle the node had its own word alone
    BOOST_CHECK(judge(5s, true, cycle, std::nullopt) == ClockVerdict::KEEP);
    BOOST_CHECK(judge(5s, true, cycle + 1s, std::nullopt) == ClockVerdict::UNWITNESSED);
    BOOST_CHECK(state.allowed == 0s);

    // The peers find the clock behind by more than the tolerance: once
    BOOST_CHECK(seen(tolerance + 1s) == ClockVerdict::BEHIND);
    BOOST_CHECK(state.allowed == tolerance + 1s);
    // A clock that stays as wrong as it was says nothing new, whoever is asked
    for (int look{0}; look < 100; ++look) {
        BOOST_CHECK(seen(tolerance + 1s) == ClockVerdict::KEEP);
        BOOST_CHECK(seen(2 * tolerance) == ClockVerdict::KEEP);
    }
    // Further behind by more than the tolerance: a snapshot on top of a wrong clock
    BOOST_CHECK(seen(2 * tolerance + 2s) == ClockVerdict::BEHIND);
    BOOST_CHECK(state.allowed == 2 * tolerance + 2s);

    // The clock is slewed right, a little at a time. What it was allowed goes with it:
    for (auto behind{2 * tolerance}; behind >= 0s; behind -= 30s) {
        BOOST_CHECK(seen(behind) == ClockVerdict::KEEP);
        BOOST_CHECK(state.allowed == behind);
    }
    // and below nothing for a clock that runs ahead,
    BOOST_CHECK(seen(-500s) == ClockVerdict::KEEP);
    BOOST_CHECK(state.allowed == -500s);
    // so that a snapshot of ten minutes that is resumed on that machine is found out all the
    // same: its clock is still ahead of the peers', by less
    BOOST_CHECK(seen(-200s) == ClockVerdict::KEEP);
    BOOST_CHECK(seen(100s) == ClockVerdict::BEHIND);
    BOOST_CHECK(state.allowed == 100s);
    // A snapshot of ten minutes on a node whose clock is right
    state.allowed = 0s;
    BOOST_CHECK(seen(600s) == ClockVerdict::BEHIND);
    BOOST_CHECK(state.allowed == 600s);

    // Floors given up for a gap are given up for what the peers say at that look as well
    state.allowed = 0s;
    BOOST_CHECK(judge(cycle + 1s, true, cycle + 1s, 900s) == ClockVerdict::GAP);
    BOOST_CHECK(state.allowed == 900s);
    BOOST_CHECK(seen(900s) == ClockVerdict::KEEP);
    BOOST_CHECK(judge(5s, true, cycle + 1s, 2000s) == ClockVerdict::UNWITNESSED);
    BOOST_CHECK(state.allowed == 2000s);
    // A look without a witness leaves it as it is
    BOOST_CHECK(judge(5s, false, 0s, std::nullopt) == ClockVerdict::HOLD);
    BOOST_CHECK(state.allowed == 2000s);
}

BOOST_AUTO_TEST_CASE(a_clock_that_is_set_is_told_from_a_process_that_was_resumed)
{
    using namespace std::chrono_literals;
    using pqattest::ClockLook;
    using pqattest::ClockState;
    using pqattest::ClockVerdict;
    const auto cycle{3600s};
    const auto tolerance{300s};
    ClockState state;
    SteadyClock::time_point steady{1000h};
    // What the peers that are there read: nothing at first. A clock that is set moves every
    // reading with it, also the reading of a connection that nobody is at the other end of
    // any more (`dead`: what a process resumed from a snapshot has of its earlier self).
    std::chrono::seconds reading{0};
    std::chrono::seconds dead{0};
    enum class Peers {
        NONE,   //!< no peer is heard from
        DEAD,   //!< the connections look alive, and nobody has answered a ping since the setting
        ANSWER, //!< enough peers have
    };
    struct Look {
        std::chrono::milliseconds set{0};
        std::chrono::seconds ran{5};
        Peers peers{Peers::ANSWER};
        //! What one of two peers that answer reads less, if they do not agree
        std::chrono::seconds one_reads_less{0};
        bool sees{true};
    };
    const auto judge = [&](const Look& with) {
        steady += with.ran;
        const auto set{std::chrono::duration_cast<std::chrono::seconds>(with.set)};
        reading -= set;
        dead -= set;
        ClockLook look;
        look.gap = with.ran + set;
        look.set = with.set;
        look.at = steady;
        look.ran = with.ran;
        look.sees = with.sees;
        look.witnessed = with.peers != Peers::NONE;
        look.unwitnessed = with.ran;
        if (with.peers == Peers::DEAD) look.behind = look.behind_upper = dead;
        if (with.peers == Peers::ANSWER) {
            look.behind = look.answered = reading - with.one_reads_less;
            look.behind_upper = look.answered_upper = reading;
        }
        return pqattest::JudgeClock(look, cycle, tolerance, state);
    };
    const auto runs_on = [&] { return judge({}); };
    BOOST_CHECK(runs_on() == ClockVerdict::KEEP);

    // Whoever gives a member the time sets its clock back six minutes and right again, over
    // and over. Its peers answer after each and find the clock where the setting left it.
    for (int round{0}; round < 50; ++round) {
        for (const auto set : {-360s, 360s}) {
            // The answers of this look are to pings of before the setting
            BOOST_CHECK(judge({.set = set}) == ClockVerdict::PENDING);
            BOOST_CHECK(state.unseen.has_value());
            BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
            BOOST_CHECK(!state.unseen);
            BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
        }
        BOOST_CHECK(state.allowed == 0s);
    }
    // The same in steps below the tolerance, which wait for nobody
    for (int round{0}; round < 50; ++round) {
        for (int step{0}; step < 10; ++step) BOOST_CHECK(judge({.set = -299s}) == ClockVerdict::KEEP);
        BOOST_CHECK(state.allowed == 2990s);
        for (int step{0}; step < 10; ++step) BOOST_CHECK(judge({.set = 299s}) == ClockVerdict::KEEP);
        BOOST_CHECK(state.allowed == 0s);
    }
    // A second setting before anybody has answered the first: answers count from the last one
    BOOST_CHECK(judge({.set = -400s}) == ClockVerdict::PENDING);
    const auto first_setting{state.unseen->since};
    BOOST_CHECK(judge({.set = -400s}) == ClockVerdict::PENDING);
    BOOST_CHECK(state.unseen->since > first_setting);
    BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
    BOOST_CHECK(state.allowed == 800s);
    BOOST_CHECK(judge({.set = 800s}) == ClockVerdict::PENDING);
    BOOST_CHECK(runs_on() == ClockVerdict::KEEP);

    // Set forward two hours. A node drops its connections itself then (they look timed out
    // to it): the peers it connects to next find its clock two hours ahead of theirs, which is
    // where the setting left it.
    BOOST_CHECK(judge({.set = 7200s, .peers = Peers::NONE}) == ClockVerdict::PENDING);
    for (int look{0}; look < 100; ++look) BOOST_CHECK(judge({.peers = Peers::NONE}) == ClockVerdict::PENDING);
    BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
    BOOST_CHECK(!state.unseen);
    BOOST_CHECK(state.allowed == -7200s);
    // A clock that is two hours fast and stays so says nothing, whoever is asked
    for (int look{0}; look < 100; ++look) BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
    BOOST_CHECK(judge({.set = -7200s}) == ClockVerdict::PENDING);
    BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
    BOOST_CHECK(state.allowed == 0s);
    // Forward and back every few seconds for an hour: nothing is given up
    for (int round{0}; round < 300; ++round) {
        BOOST_CHECK(judge({.set = 7200s, .peers = Peers::NONE}) == ClockVerdict::PENDING);
        BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
        BOOST_CHECK(judge({.set = -7200s}) == ClockVerdict::PENDING);
        BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
    }
    BOOST_CHECK(state.allowed == 0s);

    // A snapshot of two hours whose clock is set right when it is resumed. The connections it
    // has are its earlier self's: they look alive for a while, and no ping is answered on
    // them. The peers that do answer find its clock right, which is two hours behind where a
    // setting of two hours would have left a clock that was right before.
    reading = 7200s; // what the clock is behind while it is the snapshot's
    BOOST_CHECK(judge({.set = 7200s, .peers = Peers::DEAD}) == ClockVerdict::PENDING);
    for (int look{0}; look < 10; ++look) BOOST_CHECK(judge({.peers = Peers::DEAD}) == ClockVerdict::PENDING);
    BOOST_CHECK(judge({.peers = Peers::NONE}) == ClockVerdict::PENDING);
    BOOST_CHECK(runs_on() == ClockVerdict::BEHIND);
    BOOST_CHECK(!state.unseen);
    BOOST_CHECK(state.allowed == 0s);
    BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
    // The same, with its clock set right some seconds after it is resumed, when it has
    // connected to new peers already. They were there before the setting and answer after it:
    // that says where the clock is, not that the process ran on.
    reading = 7200s;
    dead = 0s;
    BOOST_CHECK(judge({.peers = Peers::DEAD}) == ClockVerdict::KEEP);
    BOOST_CHECK(judge({.set = 7200s, .peers = Peers::DEAD}) == ClockVerdict::PENDING);
    BOOST_CHECK(runs_on() == ClockVerdict::BEHIND);
    BOOST_CHECK(state.allowed == 0s);
    dead = 0s;
    // A snapshot of ten minutes, clock set right: less than a cycle, more than the tolerance
    reading = 600s;
    BOOST_CHECK(judge({.set = 600s, .peers = Peers::DEAD}) == ClockVerdict::PENDING);
    BOOST_CHECK(runs_on() == ClockVerdict::BEHIND);
    BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
    // One of the first two peers that answer says that its clock is where it should be: one
    // of two is not more than half, either way
    reading = 600s;
    BOOST_CHECK(judge({.set = 600s, .peers = Peers::NONE}) == ClockVerdict::PENDING);
    for (int look{0}; look < 10; ++look) {
        BOOST_CHECK(judge({.one_reads_less = 600s}) == ClockVerdict::PENDING);
    }
    BOOST_CHECK(runs_on() == ClockVerdict::BEHIND);
    // A snapshot of four minutes, clock set right: within the tolerance, as a clock that is
    // four minutes behind is
    reading = 240s;
    BOOST_CHECK(judge({.set = 240s}) == ClockVerdict::KEEP);
    state.allowed = 0s;
    // A snapshot of two hours whose clock is left as it is: the peers it connects to say so
    reading = 7200s;
    BOOST_CHECK(judge({.peers = Peers::NONE}) == ClockVerdict::HOLD);
    BOOST_CHECK(runs_on() == ClockVerdict::BEHIND);
    BOOST_CHECK(state.allowed == 7200s);
    // and its clock is then set right, which the peers it has by now find it to be
    BOOST_CHECK(judge({.set = 7200s}) == ClockVerdict::PENDING);
    BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
    BOOST_CHECK(state.allowed == 0s);
    // The same snapshot with its clock set half the way: an hour behind where that leaves it
    reading = 7200s;
    BOOST_CHECK(judge({.set = 3600s, .peers = Peers::NONE}) == ClockVerdict::PENDING);
    BOOST_CHECK(runs_on() == ClockVerdict::BEHIND);
    BOOST_CHECK(state.allowed == 3600s);
    reading = 0s;
    state.allowed = 0s;

    // A process that did not run for two hours, by the clock that cannot be set: held up
    // while its machine ran on, or resumed on a machine that brings both clocks forward. The
    // peers' clocks do not tell the two apart, and no connection of an honest peer outlives
    // such a time: the floors go, whoever answers.
    for (const Peers peers : {Peers::NONE, Peers::DEAD, Peers::ANSWER}) {
        BOOST_CHECK(judge({.ran = 7200s, .peers = peers}) == ClockVerdict::GAP);
        BOOST_CHECK(!state.unseen);
    }
    // Also in the middle of a wait
    BOOST_CHECK(judge({.set = 400s}) == ClockVerdict::PENDING);
    BOOST_CHECK(judge({.ran = cycle + 1s}) == ClockVerdict::GAP);
    BOOST_CHECK(!state.unseen);
    BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
    BOOST_CHECK(judge({.set = -400s}) == ClockVerdict::PENDING);
    BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
    BOOST_CHECK(state.allowed == 0s);

    // Opposite settings that nobody answered and that leave the clock where it was
    BOOST_CHECK(judge({.set = -400s, .peers = Peers::NONE}) == ClockVerdict::PENDING);
    BOOST_CHECK(judge({.set = 400s, .peers = Peers::NONE}) == ClockVerdict::PENDING);
    BOOST_CHECK(runs_on() == ClockVerdict::KEEP);
    BOOST_CHECK(!state.unseen);
    BOOST_CHECK(state.allowed == 0s);

    // A node that asks no peer (-pqclfloorpeers=0) has nobody to say what a setting was. A
    // clock that was set forward by more than a cycle is what a snapshot of that age looks
    // like that was resumed with its clock set right, and is taken for one.
    const auto unasked = [&](std::chrono::milliseconds set, std::chrono::seconds ran = 5s) {
        return judge({.set = set, .ran = ran, .sees = false});
    };
    BOOST_CHECK(unasked(0s, cycle) == ClockVerdict::KEEP);
    BOOST_CHECK(unasked(0s, cycle + 1s) == ClockVerdict::GAP);
    BOOST_CHECK(unasked(cycle - 5s) == ClockVerdict::KEEP);
    BOOST_CHECK(unasked(cycle) == ClockVerdict::GAP);
    BOOST_CHECK(unasked(3 * cycle) == ClockVerdict::GAP);
    BOOST_CHECK(unasked(-3 * cycle) == ClockVerdict::KEEP);
    BOOST_CHECK(!state.unseen);
    // A wait for peers ends where they are no longer asked
    BOOST_CHECK(judge({.set = 400s}) == ClockVerdict::PENDING);
    BOOST_CHECK(unasked(0s) == ClockVerdict::KEEP);
    BOOST_CHECK(!state.unseen);

    // The clock that cannot be set went back between two looks. No clock of one running
    // process does: the look before was an earlier self's, which ran on after a checkpoint
    // was taken. By how long the process "ran" it did not stop at all, and its wall clock
    // was merely set. The floors go, whoever answers and whatever the peers read,
    for (const Peers peers : {Peers::NONE, Peers::DEAD, Peers::ANSWER}) {
        for (const auto back : {-1s, -3600s, -100000s}) {
            BOOST_CHECK(judge({.set = 7200s - back, .ran = back, .peers = peers}) == ClockVerdict::GAP);
            BOOST_CHECK(!state.unseen);
            BOOST_CHECK(judge({.ran = back, .peers = peers}) == ClockVerdict::GAP);
        }
    }
    // in the middle of a wait as well, and where nobody is asked
    BOOST_CHECK(judge({.set = 400s}) == ClockVerdict::PENDING);
    BOOST_CHECK(judge({.ran = -1s}) == ClockVerdict::GAP);
    BOOST_CHECK(!state.unseen);
    BOOST_CHECK(judge({.ran = -1s, .sees = false}) == ClockVerdict::GAP);
    // A look that comes a moment after the one before is no such thing
    BOOST_CHECK(judge({.ran = 0s}) == ClockVerdict::KEEP);
}

BOOST_AUTO_TEST_CASE(what_a_clock_was_set_by_adds_up_over_any_number_of_looks)
{
    using namespace std::chrono_literals;
    pqattest::ClockSettings settings;
    const std::chrono::microseconds started{1700000000s};
    std::chrono::microseconds wall{started};
    const SteadyClock::time_point first{1000h};
    SteadyClock::time_point steady{first};
    std::chrono::milliseconds sum{0};
    std::chrono::milliseconds was_set{0};
    // Three weeks of looks about five seconds apart, none of them on a millisecond, and the
    // clock set back six minutes and right again once a day
    for (int n{0}; n < 21 * 17280; ++n) {
        const std::chrono::nanoseconds passed{5s + std::chrono::nanoseconds{(int64_t{n} * 7919) % 999983 + 400000}};
        steady += passed;
        std::chrono::milliseconds expected{0};
        if (n % 17280 == 100) expected = -360s;
        if (n % 17280 == 200) expected = 360s;
        was_set += expected;
        // Both clocks run alike, and each is read in its own unit
        wall = started + std::chrono::duration_cast<std::chrono::microseconds>(steady - first) + was_set;
        const auto set{settings.Look(wall, steady)};
        BOOST_REQUIRE_MESSAGE(set >= expected - 1ms && set <= expected + 1ms,
                              strprintf("look %d: set by %d ms, found %d ms", n, expected.count(), set.count()));
        sum += set;
        BOOST_REQUIRE(sum >= was_set - 1ms && sum <= was_set + 1ms);
    }
    BOOST_CHECK(was_set == 0ms);
    // After a time in which the clock was a mock time, the next look is a first one
    settings.Reset();
    BOOST_CHECK(settings.Look(wall + 1h, steady + 5s) == 0ms);
    BOOST_CHECK(settings.Look(wall + 1h + 5s, steady + 10s) == 0ms);
    BOOST_CHECK(settings.Look(wall + 2h + 10s, steady + 15s) == 1h);
}

BOOST_AUTO_TEST_CASE(a_store_keeps_to_the_keys_its_chain_registers)
{
    // A chain says which schemes it registers and how small an XMSS tree may be
    // (PQCLParams::registrationSchemes, minXmssHeight). A store makes no other key: the operator
    // hears it before a tree is computed, not when the registration is refused.
    const fs::path dir{m_args.GetDataDirBase() / "pqcl" / "policy"};
    const KeyPolicy mldsa_only{.schemes = 0x01, .min_xmss_height = 16};
    const KeyPolicy both{.schemes = 0x03, .min_xmss_height = HEIGHT};
    const KeyPolicy tall_trees{.schemes = 0x03, .min_xmss_height = 16};
    BOOST_CHECK(mldsa_only.Takes(Scheme::MLDSA65, 0) && !mldsa_only.Takes(Scheme::XMSS, 20));
    BOOST_CHECK(tall_trees.Takes(Scheme::XMSS, 16) && !tall_trees.Takes(Scheme::XMSS, HEIGHT));
    uint256 xmss_id, mldsa_id;
    CAttestationKey xmss_registered;
    {
        KeyStore store{dir, CHAIN_ID, both};
        std::string error;
        const auto xmss_key{store.Generate(Scheme::XMSS, HEIGHT, START, 2, error)};
        BOOST_REQUIRE_MESSAGE(xmss_key, error);
        xmss_id = xmss_key->GetId();
        xmss_registered = xmss_key->Registered();
        const auto mldsa{store.Generate(Scheme::MLDSA65, 0, 0, 2, error)};
        BOOST_REQUIRE_MESSAGE(mldsa, error);
        mldsa_id = mldsa->GetId();
        BOOST_CHECK(xmss_key->GetInfo().registrable && mldsa->GetInfo().registrable);
    }
    for (const KeyPolicy& policy : {mldsa_only, tall_trees}) {
        KeyStore store{dir, CHAIN_ID, policy};
        std::string error;
        BOOST_CHECK(store.Generate(Scheme::XMSS, HEIGHT, START, 2, error) == nullptr);
        BOOST_CHECK_MESSAGE(error.find("this chain registers no") != std::string::npos, error);
        BOOST_CHECK(!fs::exists(dir / "tmp-leftover") && fs::is_directory(dir));
        // A key that is in the directory already is loaded without its tree: with the tree
        // file gone it would otherwise be computed again at every start
        fs::remove(dir / fs::u8path(xmss_id.ToString()) / "tree.dat");
        std::vector<std::string> environment, not_registrable;
        BOOST_CHECK(store.LoadAll(2, &environment, &not_registrable).empty());
        BOOST_CHECK(environment.empty());
        BOOST_REQUIRE_EQUAL(not_registrable.size(), 1U);
        BOOST_CHECK_EQUAL(not_registrable.front(), xmss_id.ToString());
        BOOST_CHECK(!fs::exists(dir / fs::u8path(xmss_id.ToString()) / "tree.dat"));
        const auto xmss_key{store.Get(xmss_id)};
        BOOST_REQUIRE(xmss_key);
        BOOST_CHECK(!xmss_key->GetInfo().registrable);
        BOOST_CHECK_EQUAL(xmss_key->GetInfo().tree, "none");
        // It attests nothing, with a floor or without
        xmss_key->SetFloor(0);
        std::vector<uint8_t> sig;
        BOOST_CHECK(store.SignAttestation(*xmss_key, xmss_registered, START, BlockHash(1), sig) ==
                    SignError::NOT_REGISTRABLE);
        BOOST_CHECK(sig.empty());
        BOOST_CHECK(!xmss_key->AttestedMessage(START));
        // What it can still sign is what takes it out of a slot: its management key has no state
        BOOST_CHECK(xmss_key->SignManagement(BlockHash(2), sig) == SignError::OK);
        BOOST_CHECK(VerifyManagement(xmss_registered, BlockHash(2), sig));
        // The key the chain does register is as it was
        const auto mldsa{store.Get(mldsa_id)};
        BOOST_REQUIRE(mldsa);
        BOOST_CHECK(mldsa->GetInfo().registrable);
    }
    // Under a chain that takes it the same directory gives the key back, tree and all
    KeyStore store{dir, CHAIN_ID, both};
    BOOST_CHECK(store.LoadAll(2).empty());
    BOOST_REQUIRE(store.Get(xmss_id));
    BOOST_CHECK_EQUAL(store.Get(xmss_id)->GetInfo().tree, "ok");
    BOOST_CHECK(fs::exists(dir / fs::u8path(xmss_id.ToString()) / "tree.dat"));
}

BOOST_AUTO_TEST_CASE(an_attestation_verifies_only_under_a_bound_key)
{
    // Consensus hands VerifyAttestation keys that were checked when they were registered.
    // Whoever takes a key from a peer has only its id to check it by, and the id does not
    // cover the start height: the same public key with another start height moves every leaf
    // to another block height. A leaf that was used twice can be forged with; under such a
    // key the forgery would be a vote at a height of the forger's choosing.
    const fs::path dir{m_args.GetDataDirBase() / "unbound"};
    const SecureVector seed(SigningKey::SeedSize(Scheme::XMSS), 9);
    std::string error;
    const auto key{SigningKey::GenerateFromSeed(dir, Scheme::XMSS, HEIGHT, Binding(Scheme::XMSS), seed, 2, error)};
    BOOST_REQUIRE_MESSAGE(key, error);
    const CAttestationKey registered{key->Registered()};

    // What a forger with leaf 40 can make: a signature by that leaf of any message. Here it is
    // made with the seed.
    std::vector<uint8_t> xmss_seed(seed.begin(), seed.begin() + 2 * xmss::HASH_SIZE);
    const auto pub_seed{XmssAttestationPart(key->PubKey()).subspan(xmss::OID_SIZE + xmss::HASH_SIZE)};
    xmss_seed.insert(xmss_seed.end(), pub_seed.begin(), pub_seed.end());
    std::vector<uint8_t> nodes;
    BOOST_REQUIRE(xmss::BuildTree(HEIGHT, xmss_seed, 2, nodes));
    const xmss::NodeReader reader{[&](int level, uint32_t index, Span<uint8_t> out) {
        const uint8_t* const node{nodes.data() + xmss::NodeOffset(HEIGHT, level, index) * xmss::HASH_SIZE};
        std::copy(node, node + xmss::HASH_SIZE, out.begin());
        return true;
    }};
    const auto forge = [&](uint32_t leaf, int32_t height) {
        const uint256 msg{AttestationHash(CHAIN_ID, height, BlockHash(1))};
        std::vector<uint8_t> sig;
        BOOST_REQUIRE(xmss::Sign(HEIGHT, xmss_seed, reader, leaf, Span<const uint8_t>{msg.begin(), msg.size()}, sig));
        return sig;
    };
    // Under the key as it is registered, leaf 40 is height START + 40 and no other
    BOOST_CHECK(VerifyAttestation(registered, CHAIN_ID, START + 40, BlockHash(1), forge(40, START + 40)));
    BOOST_CHECK(!VerifyAttestation(registered, CHAIN_ID, START + 41, BlockHash(1), forge(40, START + 41)));
    // The same public key and id, said to start a thousand blocks later
    const CAttestationKey shifted{Shifted(*key, START + 1000)};
    BOOST_CHECK(shifted.GetId() == registered.GetId());
    BOOST_CHECK(shifted.IsWellFormed() && !shifted.IsBoundTo(CHAIN_ID));
    BOOST_CHECK(!VerifyAttestation(shifted, CHAIN_ID, START + 1040, BlockHash(1), forge(40, START + 1040)));
    // Nor under the key as it is, on another chain
    BOOST_CHECK(!VerifyAttestation(registered, OTHER_CHAIN_ID, START + 40, BlockHash(1), [&] {
        const uint256 msg{AttestationHash(OTHER_CHAIN_ID, START + 40, BlockHash(1))};
        std::vector<uint8_t> sig;
        BOOST_REQUIRE(xmss::Sign(HEIGHT, xmss_seed, reader, 40, Span<const uint8_t>{msg.begin(), msg.size()}, sig));
        return sig;
    }()));
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(a_failed_journal_write_is_undone)
{
    // The file system takes the first 20 bytes of a record and refuses the rest. The key signs
    // nothing for that height, the torn bytes are taken out of the file again, and the next
    // record is written where a record belongs: the journal loads at the next start.
    for (const Scheme scheme : {Scheme::MLDSA65, Scheme::XMSS}) {
        const fs::path dir{m_args.GetDataDirBase() / fs::u8path(strprintf("journal-write-%d", static_cast<int>(scheme)))};
        auto key{NewKey(dir, scheme)};
        const CAttestationKey registered{key->Registered()};
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 1), "ok");
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + RECORD_SIZE);

        struct rlimit old_limit;
        BOOST_REQUIRE_EQUAL(getrlimit(RLIMIT_FSIZE, &old_limit), 0);
        const auto old_handler{std::signal(SIGXFSZ, SIG_IGN)};
        struct rlimit limit{old_limit};
        limit.rlim_cur = HEADER_SIZE + RECORD_SIZE + 20;
        BOOST_REQUIRE_EQUAL(setrlimit(RLIMIT_FSIZE, &limit), 0);
        std::vector<uint8_t> sig;
        const SignError failed{key->SignAttestation(registered, START + 2, BlockHash(1), sig)};
        const auto size_after_failure{JournalSize(dir)};
        BOOST_REQUIRE_EQUAL(setrlimit(RLIMIT_FSIZE, &old_limit), 0);
        std::signal(SIGXFSZ, old_handler);

        BOOST_CHECK(failed == SignError::IO_ERROR);
        BOOST_CHECK(sig.empty());
        BOOST_CHECK_EQUAL(size_after_failure, HEADER_SIZE + RECORD_SIZE);
        BOOST_CHECK(!key->AttestedMessage(START + 2));
        BOOST_CHECK(!key->GetInfo().journal_failed);

        // Nothing was signed for the height, so another block may still be
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 2, 2), "ok");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 3, 1), "ok");
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + 3 * RECORD_SIZE);
        key.reset();
        key = LoadKey(dir);
        BOOST_CHECK_EQUAL(key->GetInfo().attested_heights, 3U);
        BOOST_CHECK(!key->GetInfo().journal_lost);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 2, 1), "already signed a different message");
    }
}
#endif

BOOST_AUTO_TEST_CASE(a_second_signer_is_noticed)
{
    for (const Scheme scheme : {Scheme::MLDSA65, Scheme::XMSS}) {
        const fs::path dir{m_args.GetDataDirBase() / fs::u8path(strprintf("twin-%d", static_cast<int>(scheme)))};
        auto key{NewKey(dir, scheme)};
        const CAttestationKey registered{key->Registered()};
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 5, 1), "ok");
        // What this key attested comes back from the network: that is no second signer
        BOOST_CHECK(!key->ObserveAttestation(START + 5, BlockHash(1)));
        BOOST_CHECK(!key->GetInfo().twin_detected);

        // After a restart, below the floor: an attestation the journal does not have may be
        // this key's own from before the journal was lost. Nothing new is signed down there.
        key.reset();
        fs::remove(dir / "journal.dat");
        key = LoadKey(dir);
        BOOST_CHECK(!key->ObserveAttestation(START + 5, BlockHash(1)));
        key->SetFloor(START + 20);
        BOOST_CHECK(!key->ObserveAttestation(START + 5, BlockHash(1)));
        BOOST_CHECK(!key->ObserveAttestation(START + 19, BlockHash(3)));
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 20, 1), "ok");
        BOOST_CHECK(!key->ObserveAttestation(START + 20, BlockHash(1)));

        // At or above the floor every attestation of this key is in its journal first. One
        // that is not was made elsewhere: the key stops, and says so once.
        BOOST_CHECK(key->ObserveAttestation(START + 21, BlockHash(1)));
        BOOST_CHECK(!key->ObserveAttestation(START + 22, BlockHash(1)));
        BOOST_CHECK(key->GetInfo().twin_detected);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 23, 1), "another signer is using this key");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 20, 1), "another signer is using this key");
        BOOST_CHECK(!key->AttestedMessage(START + 23));
        // Management signatures have no state that a second signer could hurt
        std::vector<uint8_t> sig;
        BOOST_CHECK(key->SignManagement(BlockHash(100), sig) == SignError::OK);

        // Until the node is restarted. If the other signer is still there it is noticed again:
        // here by another block at a height this key has on record.
        key.reset();
        key = LoadKey(dir);
        key->SetFloor(START + 30);
        BOOST_CHECK(!key->GetInfo().twin_detected);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 30, 1), "ok");
        BOOST_CHECK(key->ObserveAttestation(START + 20, BlockHash(2)));
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 31, 1), "another signer is using this key");
    }
    // A store passes it on to the key it is about, and knows nothing of other keys
    KeyStore store{m_args.GetDataDirBase() / "pqcl" / "twin-store", CHAIN_ID};
    std::string error;
    const auto key{store.Generate(Scheme::MLDSA65, 0, 0, 2, error)};
    BOOST_REQUIRE_MESSAGE(key, error);
    BOOST_CHECK(!store.ObserveAttestation(BlockHash(77), 10, BlockHash(1)));
    BOOST_CHECK(store.ObserveAttestation(key->GetId(), 10, BlockHash(1)));
    BOOST_CHECK(key->GetInfo().twin_detected);
}

BOOST_AUTO_TEST_SUITE_END()
