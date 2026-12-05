// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <crypto/sha256.h>
#include <key_io.h>
#include <script/descriptor.h>
#include <script/solver.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

namespace wallet {

BOOST_AUTO_TEST_SUITE(walletload_tests)

class DummyDescriptor final : public Descriptor {
private:
    std::string desc;
public:
    explicit DummyDescriptor(const std::string& descriptor) : desc(descriptor) {};
    ~DummyDescriptor() = default;

    std::string ToString() const override { return desc; }
    std::optional<OutputType> GetOutputType() const override { return OutputType::UNKNOWN; }

    bool IsRange() const override { return false; }
    bool IsSolvable() const override { return false; }
    bool IsSingleType() const override { return true; }
    bool ToPrivateString(const SigningProvider& provider, std::string& out) const override { return false; }
    bool ToNormalizedString(const SigningProvider& provider, std::string& out, const DescriptorCache* cache = nullptr) const override { return false; }
    bool Expand(int pos, const SigningProvider& provider, std::vector<CScript>& output_scripts, FlatSigningProvider& out, DescriptorCache* write_cache = nullptr) const override { return false; };
    bool ExpandFromCache(int pos, const DescriptorCache& read_cache, std::vector<CScript>& output_scripts, FlatSigningProvider& out) const override { return false; }
    void ExpandPrivate(int pos, const SigningProvider& provider, FlatSigningProvider& out) const override {}
};

BOOST_FIXTURE_TEST_CASE(wallet_load_unknown_descriptor, TestingSetup)
{
    std::unique_ptr<WalletDatabase> database = CreateMockableWalletDatabase();
    {
        // Write unknown active descriptor
        WalletBatch batch(*database, false);
        std::string unknown_desc = "trx(tpubD6NzVbkrYhZ4Y4S7m6Y5s9GD8FqEMBy56AGphZXuagajudVZEnYyBahZMgHNCTJc2at82YX6s8JiL1Lohu5A3v1Ur76qguNH4QVQ7qYrBQx/86'/1'/0'/0/*)#8pn8tzdt";
        WalletDescriptor wallet_descriptor(std::make_shared<DummyDescriptor>(unknown_desc), 0, 0, 0, 0);
        BOOST_CHECK(batch.WriteDescriptor(uint256(), wallet_descriptor));
        BOOST_CHECK(batch.WriteActiveScriptPubKeyMan(uint256(), false));
    }

    {
        // Now try to load the wallet and verify the error.
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::UNKNOWN_DESCRIPTOR);
    }
}

bool HasAnyRecordOfType(WalletDatabase& db, const std::string& key)
{
    std::unique_ptr<DatabaseBatch> batch = db.MakeBatch(false);
    BOOST_CHECK(batch);
    std::unique_ptr<DatabaseCursor> cursor = batch->GetNewCursor();
    BOOST_CHECK(cursor);
    while (true) {
        DataStream ssKey{};
        DataStream ssValue{};
        DatabaseCursor::Status status = cursor->Next(ssKey, ssValue);
        assert(status != DatabaseCursor::Status::FAIL);
        if (status == DatabaseCursor::Status::DONE) break;
        std::string type;
        ssKey >> type;
        if (type == key) return true;
    }
    return false;
}

template<typename... Args>
SerializeData MakeSerializeData(const Args&... args)
{
    DataStream s{};
    SerializeMany(s, args...);
    return {s.begin(), s.end()};
}


BOOST_FIXTURE_TEST_CASE(wallet_load_ckey, TestingSetup)
{
    SerializeData ckey_record_key;
    SerializeData ckey_record_value;
    MockableData records;

    {
        // Context setup.
        // Create and encrypt legacy wallet
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase()));
        LOCK(wallet->cs_wallet);
        auto legacy_spkm = wallet->GetOrCreateLegacyScriptPubKeyMan();
        BOOST_CHECK(legacy_spkm->CanGenerateKeys() && legacy_spkm->TopUp());

        // Retrieve a key
        CTxDestination dest = *Assert(legacy_spkm->GetNewDestination());
        CKeyID key_id = GetKeyForDestination(*legacy_spkm, dest);
        CKey first_key;
        BOOST_CHECK(legacy_spkm->GetKey(key_id, first_key));

        // Encrypt the wallet
        BOOST_CHECK(wallet->EncryptWallet("encrypt"));
        wallet->Flush();

        // Store a copy of all the records
        records = GetMockableDatabase(*wallet).m_records;

        // Get the record for the retrieved key
        ckey_record_key = MakeSerializeData(DBKeys::CRYPTED_KEY, first_key.GetPubKey());
        ckey_record_value = records.at(ckey_record_key);
    }

    {
        // First test case:
        // Erase all the crypted keys from db and unlock the wallet.
        // The wallet will only re-write the crypted keys to db if any checksum is missing at load time.
        // So, if any 'ckey' record re-appears on db, then the checksums were not properly calculated, and we are re-writing
        // the records every time that 'CWallet::Unlock' gets called, which is not good.

        // Load the wallet and check that is encrypted
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK(wallet->IsCrypted());
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));

        // Now delete all records and check that the 'Unlock' function doesn't re-write them
        BOOST_CHECK(wallet->GetLegacyScriptPubKeyMan()->DeleteRecords());
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
        BOOST_CHECK(wallet->Unlock("encrypt"));
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
    }

    {
        // Second test case:
        // Verify that loading up a 'ckey' with no checksum triggers a complete re-write of the crypted keys.

        // Cut off the 32 byte checksum from a ckey record
        records[ckey_record_key].resize(ckey_record_value.size() - 32);

        // Load the wallet and check that is encrypted
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK(wallet->IsCrypted());
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));

        // Now delete all ckey records and check that the 'Unlock' function re-writes them
        // (this is because the wallet, at load time, found a ckey record with no checksum)
        BOOST_CHECK(wallet->GetLegacyScriptPubKeyMan()->DeleteRecords());
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
        BOOST_CHECK(wallet->Unlock("encrypt"));
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
    }

    {
        // Third test case:
        // Verify that loading up a 'ckey' with an invalid checksum throws an error.

        // Cut off the 32 byte checksum from a ckey record
        records[ckey_record_key].resize(ckey_record_value.size() - 32);
        // Fill in the checksum space with 0s
        records[ckey_record_key].resize(ckey_record_value.size());

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
    }

    {
        // Fourth test case:
        // Verify that loading up a 'ckey' with an invalid pubkey throws an error
        CPubKey invalid_key;
        BOOST_CHECK(!invalid_key.IsValid());
        SerializeData key = MakeSerializeData(DBKeys::CRYPTED_KEY, invalid_key);
        records[key] = ckey_record_value;

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
    }
}

struct PQRegTestingSetup : TestingSetup {
    PQRegTestingSetup() : TestingSetup{ChainType::REGTEST} { SetPQOutputsKnown(true); }
    ~PQRegTestingSetup() { SetPQOutputsKnown(false); }
};

// Test builds before the Bech32m form wrote a post-quantum address in a Base58 form, which is no
// address any more. A wallet they wrote has its records rewritten when it is loaded.
BOOST_FIXTURE_TEST_CASE(wallet_load_pq_addresses_in_base58_form, PQRegTestingSetup)
{
    const std::string base58_form{"Tq12EN9xqstnGC1yERpToDnNVamYYA1maGDR9RdcNHb5EyHrR88U"};
    const std::string address{"dsrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sc02u38"};
    const std::string other_address{"yjQ5gLvGRtmq1cwc4kePLCrzQ8GVCh9Gaz"};
    // Base58Check of 34 bytes under another prefix: never an address of a test network
    const std::string not_an_address{"Xq2RrfSBvQJw4eQ6vSrQHQs7jPSvyc5fbr4iSNdjV99N7LVahLSd"};
    const CTxDestination dest{DecodeDestination(address)};
    BOOST_REQUIRE(std::holds_alternative<PQMerkleRoot>(dest));
    BOOST_CHECK(!IsValidDestination(DecodeDestination(base58_form)));

    const auto with_checksum = [](const std::string& descriptor) { return descriptor + "#" + GetDescriptorChecksum(descriptor); };
    const auto id_of = [](const std::string& text) {
        uint256 id;
        CSHA256().Write(UCharCast(text.data()), text.size()).Finalize(id.begin());
        return id;
    };
    const std::string old_descriptor{with_checksum("addr(" + base58_form + ")")};
    const std::string descriptor{with_checksum("addr(" + address + ")")};
    const uint64_t creation_time{1700000000};

    MockableData book, all;
    {
        std::unique_ptr<WalletDatabase> database{CreateMockableWalletDatabase()};
        std::unique_ptr<DatabaseBatch> batch{database->MakeBatch(false)};
        BOOST_REQUIRE(batch->Write(DBKeys::FLAGS, uint64_t{WALLET_FLAG_DESCRIPTORS}));
        BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::NAME, base58_form), std::string{"label"}));
        BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::PURPOSE, base58_form), std::string{"receive"}));
        BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::DESTDATA, std::make_pair(base58_form, std::string{"used"})), std::string{"1"}));
        BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::DESTDATA, std::make_pair(base58_form, std::string{"rr7"})), std::string{"request"}));
        BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::NAME, other_address), std::string{"other"}));
        BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::NAME, not_an_address), std::string{"nothing"}));
        book = static_cast<MockableDatabase&>(*database).m_records;
        // creation_time, next_index, range_start, range_end: as the wallet writes them for a descriptor without a range
        BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::WALLETDESCRIPTOR, id_of(old_descriptor)),
                                   std::make_pair(old_descriptor, std::make_pair(creation_time, std::make_pair(int32_t{0}, std::make_pair(int32_t{0}, int32_t{1}))))));
        all = static_cast<MockableDatabase&>(*database).m_records;
    }

    // On a chain whose rules do not schedule post-quantum outputs nothing is an address of
    // theirs, and nothing is rewritten
    {
        SetPQOutputsKnown(false);
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(book)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        std::unique_ptr<DatabaseBatch> batch{GetMockableDatabase(*wallet).MakeBatch(false)};
        BOOST_CHECK(batch->Exists(std::make_pair(DBKeys::NAME, base58_form)));
        BOOST_CHECK(batch->Exists(std::make_pair(DBKeys::PURPOSE, base58_form)));
        BOOST_CHECK(batch->Exists(std::make_pair(DBKeys::DESTDATA, std::make_pair(base58_form, std::string{"used"}))));
        BOOST_CHECK(!batch->Exists(std::make_pair(DBKeys::NAME, address)));
        SetPQOutputsKnown(true);
    }

    const auto check_loaded = [&](CWallet& wallet) {
        LOCK(wallet.cs_wallet);
        const CAddressBookData* entry{wallet.FindAddressBookEntry(dest)};
        BOOST_REQUIRE(entry);
        BOOST_CHECK_EQUAL(entry->GetLabel(), "label");
        BOOST_CHECK(entry->purpose == AddressPurpose::RECEIVE);
        BOOST_CHECK(wallet.IsAddressPreviouslySpent(dest));
        const std::vector<std::string> requests{wallet.GetAddressReceiveRequests()};
        BOOST_CHECK(requests == std::vector<std::string>{"request"});
        BOOST_CHECK(wallet.GetScriptPubKeyMan(id_of(descriptor)));
        BOOST_CHECK(!wallet.GetScriptPubKeyMan(id_of(old_descriptor)));
        // What is no address of either form is left as it was
        const CAddressBookData* nothing{wallet.FindAddressBookEntry(CNoDestination{})};
        BOOST_REQUIRE(nothing);
        BOOST_CHECK_EQUAL(nothing->GetLabel(), "nothing");
        const CAddressBookData* other{wallet.FindAddressBookEntry(DecodeDestination(other_address))};
        BOOST_REQUIRE(other);
        BOOST_CHECK_EQUAL(other->GetLabel(), "other");

        std::unique_ptr<DatabaseBatch> batch{GetMockableDatabase(wallet).MakeBatch(false)};
        std::string value;
        BOOST_CHECK(batch->Read(std::make_pair(DBKeys::NAME, not_an_address), value) && value == "nothing");
        BOOST_CHECK(batch->Read(std::make_pair(DBKeys::NAME, address), value) && value == "label");
        BOOST_CHECK(batch->Read(std::make_pair(DBKeys::PURPOSE, address), value) && value == "receive");
        BOOST_CHECK(batch->Read(std::make_pair(DBKeys::DESTDATA, std::make_pair(address, std::string{"used"})), value) && value == "1");
        BOOST_CHECK(batch->Read(std::make_pair(DBKeys::DESTDATA, std::make_pair(address, std::string{"rr7"})), value) && value == "request");
        WalletDescriptor stored;
        BOOST_REQUIRE(batch->Read(std::make_pair(DBKeys::WALLETDESCRIPTOR, id_of(descriptor)), stored));
        BOOST_CHECK_EQUAL(stored.descriptor->ToString(), descriptor);
        BOOST_CHECK_EQUAL(stored.creation_time, creation_time);
        BOOST_CHECK_EQUAL(stored.next_index, 0);
        BOOST_CHECK_EQUAL(stored.range_start, 0);
        BOOST_CHECK_EQUAL(stored.range_end, 1);
        BOOST_CHECK(!batch->Exists(std::make_pair(DBKeys::WALLETDESCRIPTOR, id_of(old_descriptor))));
        for (const auto& type : {DBKeys::NAME, DBKeys::PURPOSE}) {
            BOOST_CHECK(!batch->Exists(std::make_pair(type, base58_form)));
        }
        for (const std::string datum : {"used", "rr7"}) {
            BOOST_CHECK(!batch->Exists(std::make_pair(DBKeys::DESTDATA, std::make_pair(base58_form, datum))));
        }
    };

    MockableData rewritten;
    {
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(all)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        check_loaded(*wallet);
        rewritten = GetMockableDatabase(*wallet).m_records;
    }
    // A wallet that already has a label under the Bech32m text keeps it: it was written later
    {
        MockableData both{all};
        {
            std::unique_ptr<WalletDatabase> database{CreateMockableWalletDatabase(both)};
            BOOST_REQUIRE(database->MakeBatch(false)->Write(std::make_pair(DBKeys::NAME, address), std::string{"newer"}));
            both = static_cast<MockableDatabase&>(*database).m_records;
        }
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(both)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        LOCK(wallet->cs_wallet);
        const CAddressBookData* entry{wallet->FindAddressBookEntry(dest)};
        BOOST_REQUIRE(entry);
        BOOST_CHECK_EQUAL(entry->GetLabel(), "newer");
        BOOST_CHECK(entry->purpose == AddressPurpose::RECEIVE);
        BOOST_CHECK(!GetMockableDatabase(*wallet).MakeBatch(false)->Exists(std::make_pair(DBKeys::NAME, base58_form)));
    }
    // The wallet as rewritten loads to the same, and is not written again
    {
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(rewritten)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        check_loaded(*wallet);
        BOOST_CHECK(GetMockableDatabase(*wallet).m_records == rewritten);
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
