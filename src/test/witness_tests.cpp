// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <node/blockstorage.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {
using valtype = std::vector<unsigned char>;

struct WitnessKnownSetup : BasicTestingSetup {
    WitnessKnownSetup() { SetPQOutputsKnown(true); }
    ~WitnessKnownSetup() { SetPQOutputsKnown(false); }
};

uint256 Sha(const std::string& data)
{
    uint256 out;
    CSHA256().Write(reinterpret_cast<const unsigned char*>(data.data()), data.size()).Finalize(out.begin());
    return out;
}

template <typename T>
valtype Ser(const T& obj)
{
    DataStream ss;
    ss << obj;
    return valtype{UCharCast(ss.data()), UCharCast(ss.data()) + ss.size()};
}

void SetWitness(CTxIn& in, const std::vector<valtype>& stack)
{
    in.scriptWitness.stack = stack;
    in.scriptSig = WitnessCommitmentScript(in.scriptWitness);
}

const CScript P2PKH{CScript{} << OP_DUP << OP_HASH160 << valtype{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19} << OP_EQUALVERIFY << OP_CHECKSIG};

/** One input of another kind and one that has a witness: the second of the vectors that the libraries of other projects were given. */
CMutableTransaction LegacyAndWitnessInput()
{
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_NORMAL;
    tx.vin.emplace_back(COutPoint{Sha("b"), 0}, CScript{} << valtype(71, 0x30) << valtype(33, 0x02), 0xfffffffe);
    tx.vin.emplace_back(COutPoint{Sha("c"), 5}, CScript{}, 0xfffffffe);
    valtype leaf{0x31, 0x01};
    leaf.insert(leaf.end(), 48, 0x55);
    leaf.push_back(0xac);
    valtype control{0xd1};
    control.insert(control.end(), 32, 0x66);
    SetWitness(tx.vin[1], {valtype(549, 0x44), leaf, control});
    tx.vout.emplace_back(1, P2PKH);
    const uint256 root{Sha("root")};
    tx.vout.emplace_back(2, CScript{} << OP_2 << valtype{root.begin(), root.end()});
    return tx;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(witness_tests, WitnessKnownSetup)

BOOST_AUTO_TEST_CASE(a_transaction_without_witnesses_is_serialized_as_before)
{
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_PROVIDER_REGISTER;
    tx.vin.emplace_back(COutPoint{uint256::ONE, 7}, CScript{} << valtype(72, 1) << valtype(33, 2));
    tx.vout.emplace_back(5 * COIN, P2PKH);
    tx.nLockTime = 99;
    tx.vExtraPayload = {1, 2, 3};

    // What every version before this one writes
    DataStream expected;
    expected << int32_t{3 | (1 << 16)} << tx.vin << tx.vout << tx.nLockTime << tx.vExtraPayload;
    const valtype expected_bytes{UCharCast(expected.data()), UCharCast(expected.data()) + expected.size()};

    BOOST_CHECK(Ser(tx) == expected_bytes);
    BOOST_CHECK(Ser(TX_WITH_WITNESS(tx)) == expected_bytes);
    BOOST_CHECK(Ser(TX_NO_WITNESS(tx)) == expected_bytes);
    const CTransaction ctx{tx};
    BOOST_CHECK(Ser(ctx) == expected_bytes);
    BOOST_CHECK(!ctx.HasWitness());
    BOOST_CHECK_EQUAL(ctx.GetTotalSize(), expected_bytes.size());
    BOOST_CHECK_EQUAL(ctx.GetBaseSize(), expected_bytes.size());
    BOOST_CHECK_EQUAL(GetTransactionWeight(ctx), 4 * static_cast<int32_t>(expected_bytes.size()));
    BOOST_CHECK_EQUAL(GetVirtualTransactionSize(ctx), static_cast<int64_t>(expected_bytes.size()));
    BOOST_CHECK(ctx.GetHash().ToUint256() == Hash(expected_bytes));
    BOOST_CHECK(GetWitnessForm(ctx) == WitnessForm::COMPLETE);
    BOOST_CHECK(!CommitsToWitness(ctx));

    // With or without witnesses known, it is read as it was written
    for (const bool known : {true, false}) {
        SetTxWitnessKnown(known);
        DataStream ss{expected_bytes};
        const CTransaction read{deserialize, ss};
        BOOST_CHECK(ss.empty());
        BOOST_CHECK(read == ctx);
        BOOST_CHECK(Ser(read) == expected_bytes);
    }
    SetTxWitnessKnown(true);
}

BOOST_AUTO_TEST_CASE(the_extended_serialization_is_bip_144_with_the_payload_behind_it)
{
    const CMutableTransaction mtx{LegacyAndWitnessInput()};
    const CTransaction tx{mtx};
    BOOST_CHECK(tx.HasWitness());

    // The id is the hash of the transaction without its witnesses, and is the one that three
    // libraries of other projects compute for the same bytes (the DIP's vectors)
    const valtype base{Ser(TX_NO_WITNESS(tx))};
    BOOST_CHECK(tx.GetHash().ToUint256() == Hash(base));
    BOOST_CHECK_EQUAL(tx.GetHash().ToString(), "6d7f81842497695d8059e2e155336a7a75345f54ba08e419f83220c1be06e4c5");
    BOOST_CHECK_EQUAL(tx.GetBaseSize(), 309U);
    BOOST_CHECK_EQUAL(tx.GetTotalSize(), 951U);
    BOOST_CHECK_EQUAL(GetTransactionWeight(tx), 1878);
    BOOST_CHECK_EQUAL(GetVirtualTransactionSize(tx), 470);
    BOOST_CHECK(mtx.GetHash() == tx.GetHash());

    // version and type, marker and flag, inputs, outputs, a witness for each input, lock time
    DataStream expected;
    expected << int32_t{3} << uint8_t{0} << uint8_t{1} << tx.vin << tx.vout;
    for (const CTxIn& in : tx.vin) expected << in.scriptWitness.stack;
    expected << tx.nLockTime;
    const valtype extended{UCharCast(expected.data()), UCharCast(expected.data()) + expected.size()};
    BOOST_CHECK(Ser(tx) == extended);
    BOOST_CHECK(Ser(TX_WITH_WITNESS(tx)) == extended);
    BOOST_CHECK(Ser(mtx) == extended);
    BOOST_CHECK(base != extended);
    BOOST_CHECK_EQUAL(extended.size(), 951U);

    // Read back whole
    {
        DataStream ss{extended};
        const CTransaction read{deserialize, ss};
        BOOST_CHECK(ss.empty());
        BOOST_CHECK(read.GetHash() == tx.GetHash());
        BOOST_CHECK(read.vin[0].scriptWitness.IsNull());
        BOOST_CHECK(read.vin[1].scriptWitness.stack == tx.vin[1].scriptWitness.stack);
        BOOST_CHECK(GetWitnessForm(read) == WitnessForm::COMPLETE);
    }
    // The form without witnesses is a transaction of the old format with the same id
    {
        DataStream ss{base};
        const CTransaction read{deserialize, ss};
        BOOST_CHECK(ss.empty());
        BOOST_CHECK(read.GetHash() == tx.GetHash());
        BOOST_CHECK(!read.HasWitness());
        BOOST_CHECK(CommitsToWitness(read));
        BOOST_CHECK(GetWitnessForm(read) == WitnessForm::STRIPPED);
        // and a reader that knows no witnesses reads it the same
        SetTxWitnessKnown(false);
        DataStream again{base};
        BOOST_CHECK(CTransaction(deserialize, again).GetHash() == tx.GetHash());
        SetTxWitnessKnown(true);
    }
    // Asked for without witnesses, the extended form is not read as the transaction it is
    {
        DataStream ss{extended};
        CMutableTransaction read;
        bool whole{false};
        try {
            ss >> TX_NO_WITNESS(read);
            whole = ss.empty() && read.GetHash() == tx.GetHash();
        } catch (const std::ios_base::failure&) {
        }
        BOOST_CHECK(!whole);
    }

    // A special transaction keeps its payload behind the lock time
    CMutableTransaction special{mtx};
    special.nType = TRANSACTION_PROVIDER_UPDATE_SERVICE;
    special.vExtraPayload = {9, 8, 7, 6};
    DataStream expected_special;
    expected_special << int32_t{3 | (2 << 16)} << uint8_t{0} << uint8_t{1} << special.vin << special.vout;
    for (const CTxIn& in : special.vin) expected_special << in.scriptWitness.stack;
    expected_special << special.nLockTime << special.vExtraPayload;
    BOOST_CHECK(Ser(special) == valtype(UCharCast(expected_special.data()), UCharCast(expected_special.data()) + expected_special.size()));
    {
        const valtype bytes{Ser(special)};
        DataStream ss{bytes};
        const CMutableTransaction read{deserialize, ss};
        BOOST_CHECK(ss.empty());
        BOOST_CHECK(read.vExtraPayload == special.vExtraPayload);
        BOOST_CHECK(read.vin[1].scriptWitness.stack == special.vin[1].scriptWitness.stack);
        BOOST_CHECK(read.GetHash() == special.GetHash());
    }
}

BOOST_AUTO_TEST_CASE(malformed_extended_serializations_are_refused)
{
    const CMutableTransaction tx{LegacyAndWitnessInput()};
    const auto read{[](const DataStream& bytes) {
        DataStream ss{bytes};
        CMutableTransaction out;
        ss >> out;
        return ss.empty();
    }};

    // The flag is 1 and nothing else
    for (const uint8_t flag : {uint8_t{2}, uint8_t{3}, uint8_t{0x80}}) {
        DataStream ss;
        ss << int32_t{3} << uint8_t{0} << flag << tx.vin << tx.vout;
        for (const CTxIn& in : tx.vin) ss << in.scriptWitness.stack;
        ss << tx.nLockTime;
        BOOST_CHECK_THROW(read(ss), std::ios_base::failure);
    }
    // The extended form with no witness in it
    {
        DataStream ss;
        ss << int32_t{3} << uint8_t{0} << uint8_t{1} << tx.vin << tx.vout;
        for (size_t i = 0; i < tx.vin.size(); ++i) ss << std::vector<valtype>{};
        ss << tx.nLockTime;
        BOOST_CHECK_THROW(read(ss), std::ios_base::failure);
    }
    // Fewer witnesses than inputs
    {
        DataStream ss;
        ss << int32_t{3} << uint8_t{0} << uint8_t{1} << tx.vin << tx.vout << tx.vin[1].scriptWitness.stack << tx.nLockTime;
        BOOST_CHECK_THROW(read(ss), std::ios_base::failure);
    }
}

BOOST_AUTO_TEST_CASE(transactions_without_inputs)
{
    // An asset unlock has no inputs and, with one output, begins with the two bytes that mark
    // the extended serialization. It is never in that serialization.
    CMutableTransaction unlock;
    unlock.nVersion = 3;
    unlock.nType = TRANSACTION_ASSET_UNLOCK;
    unlock.vout.emplace_back(COIN, P2PKH);
    unlock.vExtraPayload = valtype(ASSET_UNLOCK_PAYLOAD_SIZE, 1);
    const valtype bytes{Ser(unlock)};
    BOOST_CHECK(bytes[4] == 0 && bytes[5] == 1);
    for (const bool known : {true, false}) {
        SetTxWitnessKnown(known);
        DataStream ss{bytes};
        const CMutableTransaction read{deserialize, ss};
        BOOST_CHECK(ss.empty());
        BOOST_CHECK(read.vin.empty());
        BOOST_CHECK_EQUAL(read.vout.size(), 1U);
        BOOST_CHECK(read.vExtraPayload == unlock.vExtraPayload);
        BOOST_CHECK(read.GetHash() == unlock.GetHash());
    }
    SetTxWitnessKnown(true);
    // Nor is a transaction of another type that cannot have a witness, whatever its inputs
    // are given: the two bytes are never read as a marker in one, and never written
    for (const uint16_t type : {uint16_t{TRANSACTION_COINBASE}, uint16_t{TRANSACTION_QUORUM_COMMITMENT}, uint16_t{TRANSACTION_MNHF_SIGNAL}, uint16_t{TRANSACTION_ASSET_UNLOCK}}) {
        CMutableTransaction odd{unlock};
        odd.nType = type;
        {
            const valtype odd_bytes{Ser(odd)};
            DataStream ss{odd_bytes};
            const CMutableTransaction read{deserialize, ss};
            BOOST_CHECK(ss.empty());
            BOOST_CHECK(read.vin.empty());
            BOOST_CHECK_EQUAL(read.vout.size(), 1U);
        }
        odd.vin.emplace_back(COutPoint{uint256::ONE, 0});
        SetWitness(odd.vin[0], {valtype{1}});
        BOOST_CHECK(Ser(odd) == Ser(TX_NO_WITNESS(odd)));
    }
    // Below version 3 the type is not a type
    {
        CMutableTransaction old{LegacyAndWitnessInput()};
        old.nVersion = 2;
        old.nType = TRANSACTION_ASSET_UNLOCK;
        BOOST_CHECK(Ser(old) != Ser(TX_NO_WITNESS(old)));
    }

    // A quorum commitment and an EHF signal have neither inputs nor outputs: the flag is 0
    for (const uint16_t type : {uint16_t{TRANSACTION_QUORUM_COMMITMENT}, uint16_t{TRANSACTION_MNHF_SIGNAL}}) {
        CMutableTransaction empty;
        empty.nVersion = 3;
        empty.nType = type;
        empty.vExtraPayload = {4, 5, 6};
        const valtype empty_bytes{Ser(empty)};
        DataStream ss{empty_bytes};
        const CMutableTransaction read{deserialize, ss};
        BOOST_CHECK(ss.empty());
        BOOST_CHECK(read.vin.empty() && read.vout.empty());
        BOOST_CHECK(read.vExtraPayload == empty.vExtraPayload);
    }

    // On a chain without witnesses the two bytes are what they always were: no inputs, one output
    CMutableTransaction no_inputs;
    no_inputs.nVersion = 2;
    no_inputs.vout.emplace_back(COIN, P2PKH);
    const valtype no_inputs_bytes{Ser(no_inputs)};
    SetTxWitnessKnown(false);
    {
        DataStream ss{no_inputs_bytes};
        const CMutableTransaction read{deserialize, ss};
        BOOST_CHECK(ss.empty());
        BOOST_CHECK(read.vin.empty());
        BOOST_CHECK_EQUAL(read.vout.size(), 1U);
        // and the extended form is not read at all
        const valtype extended{Ser(LegacyAndWitnessInput())};
        DataStream ext{extended};
        CMutableTransaction out;
        bool whole{false};
        try {
            ext >> out;
            whole = ext.empty();
        } catch (const std::ios_base::failure&) {
        }
        BOOST_CHECK(!whole);
        // except from a wallet file, which has a transaction with witnesses only if it was valid with them
        DataStream stored{extended};
        const CMutableTransaction from_wallet{deserialize, TX_WITH_WITNESS_STORED, stored};
        BOOST_CHECK(stored.empty());
        BOOST_CHECK(Ser(from_wallet) == extended);
        // Hex from an RPC is decoded the same way
        CMutableTransaction decoded;
        BOOST_CHECK(DecodeHexTx(decoded, HexStr(no_inputs_bytes)));
        BOOST_CHECK(decoded.vin.empty() && decoded.vout.size() == 1);
        BOOST_CHECK(!DecodeHexTx(decoded, HexStr(extended)));
    }
    SetTxWitnessKnown(true);
    // Where witnesses are known, hex that reads both ways is taken for what makes sense
    {
        CMutableTransaction decoded;
        BOOST_CHECK(DecodeHexTx(decoded, HexStr(no_inputs_bytes)));
        BOOST_CHECK(decoded.vin.empty());
        BOOST_CHECK_EQUAL(decoded.vout.size(), 1U);
        BOOST_CHECK(decoded.GetHash() == no_inputs.GetHash());
        const CMutableTransaction with_witness{LegacyAndWitnessInput()};
        BOOST_CHECK(DecodeHexTx(decoded, EncodeHexTx(CTransaction{with_witness})));
        BOOST_CHECK(decoded.GetHash() == with_witness.GetHash());
        BOOST_CHECK(decoded.vin[1].scriptWitness.stack == with_witness.vin[1].scriptWitness.stack);
        // and written without witnesses on request
        BOOST_CHECK(DecodeHexTx(decoded, EncodeHexTx(CTransaction{with_witness}, /*without_witness=*/true)));
        BOOST_CHECK(decoded.GetHash() == with_witness.GetHash());
        BOOST_CHECK(!decoded.HasWitness());
    }
}

BOOST_AUTO_TEST_CASE(the_commitment_to_a_witness)
{
    const std::vector<valtype> stack{valtype(549, 0x44), valtype{1, 2, 3}, valtype{}, valtype{0xd1}};
    CScriptWitness witness;
    witness.stack = stack;

    // SHA256(SHA256(tag) || SHA256(tag) || the witness as a transaction serializes it)
    const uint256 tag{Sha("Dash/witness")};
    DataStream preimage;
    preimage << tag << tag << stack;
    uint256 expected;
    CSHA256().Write(UCharCast(preimage.data()), preimage.size()).Finalize(expected.begin());
    BOOST_CHECK(ComputeWitnessHash(witness) == expected);

    const CScript commitment{WitnessCommitmentScript(witness)};
    BOOST_CHECK_EQUAL(commitment.size(), WITNESS_COMMITMENT_SIZE);
    BOOST_CHECK(commitment[0] == OP_RETURN && commitment[1] == 32);
    BOOST_CHECK(std::equal(commitment.begin() + 2, commitment.end(), expected.begin()));
    BOOST_CHECK(commitment.IsWitnessCommitment());
    BOOST_CHECK(commitment == WitnessCommitmentScript(expected));

    // Every byte and every boundary of the witness is in it
    for (const std::vector<valtype>& other : std::vector<std::vector<valtype>>{
             {valtype(549, 0x44), valtype{1, 2, 3}, valtype{}},
             {valtype(549, 0x44), valtype{1, 2}, valtype{3}, valtype{0xd1}},
             {valtype(549, 0x44), valtype{1, 2, 3}, valtype{0xd1}},
             {valtype(548, 0x44), valtype{0x44, 1, 2, 3}, valtype{}, valtype{0xd1}},
             {},
         }) {
        CScriptWitness changed;
        changed.stack = other;
        BOOST_CHECK(ComputeWitnessHash(changed) != expected);
    }

    // Nothing else is a commitment
    BOOST_CHECK(!CScript{}.IsWitnessCommitment());
    BOOST_CHECK(!(CScript{} << ToByteVector(expected)).IsWitnessCommitment());
    BOOST_CHECK(!(CScript{} << OP_RETURN << valtype(31, 1)).IsWitnessCommitment());
    BOOST_CHECK(!(CScript{} << OP_RETURN << valtype(33, 1)).IsWitnessCommitment());
    BOOST_CHECK(!(CScript{commitment} << OP_NOP).IsWitnessCommitment());
    BOOST_CHECK(!(CScript{} << OP_2 << ToByteVector(expected)).IsWitnessCommitment());
}

BOOST_AUTO_TEST_CASE(what_the_inputs_say_about_the_witnesses)
{
    const CMutableTransaction whole{LegacyAndWitnessInput()};
    BOOST_CHECK(GetWitnessForm(CTransaction{whole}) == WitnessForm::COMPLETE);
    BOOST_CHECK(CommitsToWitness(CTransaction{whole}));

    CMutableTransaction stripped{whole};
    stripped.vin[1].scriptWitness.SetNull();
    BOOST_CHECK(GetWitnessForm(CTransaction{stripped}) == WitnessForm::STRIPPED);
    BOOST_CHECK(stripped.GetHash() == whole.GetHash());

    // Another witness, one byte of it, one item more or fewer
    CMutableTransaction other{whole};
    other.vin[1].scriptWitness.stack[0][10] ^= 1;
    BOOST_CHECK(GetWitnessForm(CTransaction{other}) == WitnessForm::MALFORMED);
    BOOST_CHECK(other.GetHash() == whole.GetHash());
    other = whole;
    other.vin[1].scriptWitness.stack.emplace_back();
    BOOST_CHECK(GetWitnessForm(CTransaction{other}) == WitnessForm::MALFORMED);
    other = whole;
    other.vin[1].scriptWitness.stack.pop_back();
    BOOST_CHECK(GetWitnessForm(CTransaction{other}) == WitnessForm::MALFORMED);

    // A witness where no input commits to one
    other = whole;
    other.vin[0].scriptWitness.stack = {valtype{1}};
    BOOST_CHECK(GetWitnessForm(CTransaction{other}) == WitnessForm::MALFORMED);
    other = whole;
    other.vin[1].scriptSig = CScript{} << ToByteVector(ComputeWitnessHash(whole.vin[1].scriptWitness));
    BOOST_CHECK(GetWitnessForm(CTransaction{other}) == WitnessForm::MALFORMED);

    // What is wrong outweighs what is missing
    CMutableTransaction two{whole};
    two.vin.emplace_back(COutPoint{uint256::ONE, 1});
    SetWitness(two.vin[2], {valtype{7}});
    BOOST_CHECK(GetWitnessForm(CTransaction{two}) == WitnessForm::COMPLETE);
    two.vin[1].scriptWitness.SetNull();
    BOOST_CHECK(GetWitnessForm(CTransaction{two}) == WitnessForm::STRIPPED);
    two.vin[2].scriptWitness.stack = {valtype{8}};
    BOOST_CHECK(GetWitnessForm(CTransaction{two}) == WitnessForm::MALFORMED);

    // A coinbase commits to nothing, whatever its scriptSig is, and has no witness
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{}, WitnessCommitmentScript(uint256::ONE));
    coinbase.vout.emplace_back(COIN, P2PKH);
    BOOST_CHECK(CTransaction{coinbase}.IsCoinBase());
    BOOST_CHECK(GetWitnessForm(CTransaction{coinbase}) == WitnessForm::COMPLETE);
    BOOST_CHECK(!CommitsToWitness(CTransaction{coinbase}));
    coinbase.vin[0].scriptWitness.stack = {valtype{1}};
    BOOST_CHECK(GetWitnessForm(CTransaction{coinbase}) == WitnessForm::MALFORMED);

    // A commitment to a witness without items can never be met. It is not a transaction whose
    // witness is missing but an invalid one, on a chain that has witnesses; a coinbase may
    // have those bytes, and a chain without witnesses says what it always said of them.
    CMutableTransaction never{whole};
    never.vin[1].scriptWitness.SetNull();
    never.vin[1].scriptSig = WitnessCommitmentScript(CScriptWitness{});
    TxValidationState state;
    BOOST_CHECK(!CheckTransaction(CTransaction{never}, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-witness-commitment-empty");
    CScriptWitness one_empty_item;
    one_empty_item.stack = {valtype{}};
    never.vin[1].scriptSig = WitnessCommitmentScript(one_empty_item);
    TxValidationState other_state;
    BOOST_CHECK(CheckTransaction(CTransaction{never}, other_state));
    coinbase.vin[0].scriptWitness.SetNull();
    coinbase.vin[0].scriptSig = WitnessCommitmentScript(CScriptWitness{});
    BOOST_CHECK(CheckTransaction(CTransaction{coinbase}, other_state));
    never.vin[1].scriptSig = WitnessCommitmentScript(CScriptWitness{});
    SetTxWitnessKnown(false);
    BOOST_CHECK(CheckTransaction(CTransaction{never}, other_state));
    SetTxWitnessKnown(true);
}

BOOST_AUTO_TEST_CASE(weight_and_the_cost_of_a_block)
{
    const CTransaction tx{LegacyAndWitnessInput()};
    // weight = 3 x the size without witnesses + the size with them = 4 x base + witness bytes
    const int32_t witness_bytes{static_cast<int32_t>(tx.GetTotalSize() - tx.GetBaseSize())};
    BOOST_CHECK_EQUAL(witness_bytes, 642);
    BOOST_CHECK_EQUAL(GetTransactionWeight(tx), 4 * 309 + witness_bytes);
    // The two bytes of marker and flag are witness bytes, as in BIP 141
    BOOST_CHECK_EQUAL(witness_bytes, 2 + static_cast<int32_t>(::GetSerializeSize(tx.vin[0].scriptWitness.stack) + ::GetSerializeSize(tx.vin[1].scriptWitness.stack)));
    BOOST_CHECK_EQUAL(GetVirtualTransactionSize(tx), (GetTransactionWeight(tx) + 3) / 4);
    // The weight of an input: what it adds outside the witnesses four times, and its witness once
    BOOST_CHECK_EQUAL(GetTransactionInputWeight(tx.vin[1]), 4 * (36 + 1 + 34 + 4) + static_cast<int64_t>(::GetSerializeSize(tx.vin[1].scriptWitness.stack)));
    BOOST_CHECK_EQUAL(GetTransactionInputWeight(tx.vin[0]), 4 * static_cast<int64_t>(::GetSerializeSize(tx.vin[0])) + 1);
    // Signature operations can make a transaction count for more, as before
    BOOST_CHECK_EQUAL(GetVirtualTransactionSize(tx, 100, 20), 2000);
    BOOST_CHECK_EQUAL(GetVirtualTransactionSize(tx, 10, 20), 470);

    CBlock block;
    block.vtx.push_back(MakeTransactionRef(tx));
    block.vtx.push_back(MakeTransactionRef(tx));
    const int64_t base{static_cast<int64_t>(::GetSerializeSize(TX_NO_WITNESS(block)))};
    const int64_t total{static_cast<int64_t>(::GetSerializeSize(TX_WITH_WITNESS(block)))};
    BOOST_CHECK_EQUAL(::GetSerializeSize(block), static_cast<size_t>(total));
    BOOST_CHECK_EQUAL(base, 80 + 1 + 2 * 309);
    BOOST_CHECK_EQUAL(total, 80 + 1 + 2 * 951);
    BOOST_CHECK_EQUAL(GetBlockWeight(block), 3 * base + total);
    BOOST_CHECK_EQUAL(GetBlockWitnessSize(block), 2 * witness_bytes);
    BOOST_CHECK(HasAllWitnesses(block));

    // The limits follow the block size limit: the weight of a block that is all base bytes
    // at that size, and twice the size for the witnesses
    const BlockCostLimits limits{BlockCostLimitsForSize(MaxBlockSize())};
    BOOST_CHECK_EQUAL(limits.max_weight, 8'000'000U);
    BOOST_CHECK_EQUAL(limits.max_witness_size, 4'000'000U);
    BOOST_CHECK_EQUAL(MaxBlockTotalSize(MaxBlockSize()), 5'000'000U);
    BOOST_CHECK_EQUAL(BlockCostLimitsForSize(MAX_LEGACY_BLOCK_SIZE).max_weight, 4'000'000U);
    BOOST_CHECK_EQUAL(MAX_TX_WEIGHT, 400'000U);
    BOOST_CHECK_EQUAL(MAX_STANDARD_TX_WEIGHT, 400'000);
}

BOOST_AUTO_TEST_CASE(the_witnesses_of_a_block_as_they_are_stored)
{
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{}, CScript{} << 5 << OP_0);
    coinbase.vout.emplace_back(COIN, P2PKH);
    CMutableTransaction plain;
    plain.vin.emplace_back(COutPoint{uint256::ONE, 0}, CScript{} << valtype(72, 1));
    plain.vout.emplace_back(COIN, P2PKH);
    CMutableTransaction second{LegacyAndWitnessInput()};
    second.vin[1].prevout.n = 6;
    SetWitness(second.vin[1], {valtype(7000, 9), valtype{0xd1}});

    CBlock block;
    for (const CMutableTransaction& tx : {coinbase, CMutableTransaction{LegacyAndWitnessInput()}, plain, second}) {
        block.vtx.push_back(MakeTransactionRef(tx));
    }
    const uint256 hash{block.GetHash()};
    const node::BlockWitnesses witnesses{block, hash};
    BOOST_CHECK(witnesses.block_hash == hash);
    // The bit that says a block has such a record is no other bit of the block's status
    BOOST_CHECK_EQUAL(BLOCK_HAVE_WITNESS & (BLOCK_VALID_MASK | BLOCK_HAVE_MASK | BLOCK_FAILED_MASK | BLOCK_CONFLICT_CHAINLOCK |
                                            BLOCK_ASSUMED_VALID | BLOCK_PQ_TRIPWIRE | BLOCK_PQ_CHECKED), 0);
    BOOST_REQUIRE_EQUAL(witnesses.txs.size(), 2U);
    BOOST_CHECK_EQUAL(witnesses.txs[0].first, 1U);
    BOOST_CHECK_EQUAL(witnesses.txs[1].first, 3U);

    // A block file has the block without them
    DataStream stored;
    stored << TX_NO_WITNESS(block);
    CBlock read;
    stored >> TX_NO_WITNESS(read);
    BOOST_CHECK(!HasAllWitnesses(read));
    BOOST_CHECK(read.GetHash() == hash);

    // and the record gives them back, through its own serialization
    DataStream record;
    record << witnesses;
    node::BlockWitnesses record_read;
    record >> record_read;
    BOOST_CHECK(record.empty());
    BOOST_CHECK(record_read.AttachTo(read));
    BOOST_CHECK(HasAllWitnesses(read));
    DataStream whole, whole_again;
    whole << TX_WITH_WITNESS(block);
    whole_again << TX_WITH_WITNESS(read);
    BOOST_CHECK(whole.str() == whole_again.str());

    // A record that does not fit the block changes nothing
    CBlock shorter;
    shorter.vtx = {block.vtx[0], block.vtx[1]};
    BOOST_CHECK(!record_read.AttachTo(shorter));
    BOOST_CHECK(!shorter.vtx[1]->vin.empty() && shorter.vtx[1] == block.vtx[1]);
    CBlock other_order;
    other_order.vtx = {block.vtx[0], block.vtx[2], block.vtx[1], block.vtx[3]};
    BOOST_CHECK(!record_read.AttachTo(other_order));
    // A block none of whose transactions has a witness has no record
    CBlock none;
    none.vtx = {block.vtx[0], block.vtx[2]};
    BOOST_CHECK(node::BlockWitnesses(none, none.GetHash()).txs.empty());
    BOOST_CHECK(HasAllWitnesses(none));
}

BOOST_AUTO_TEST_CASE(a_psbt_carries_the_final_witness)
{
    const CMutableTransaction signed_tx{LegacyAndWitnessInput()};
    CMutableTransaction unsigned_tx{signed_tx};
    for (CTxIn& in : unsigned_tx.vin) {
        in.scriptSig.clear();
        in.scriptWitness.SetNull();
    }
    PartiallySignedTransaction psbt{unsigned_tx};
    BOOST_CHECK(!PSBTInputSigned(psbt.inputs[1]));
    psbt.inputs[0].final_script_sig = signed_tx.vin[0].scriptSig;
    psbt.inputs[1].final_script_sig = signed_tx.vin[1].scriptSig;
    psbt.inputs[1].final_script_witness = signed_tx.vin[1].scriptWitness;
    BOOST_CHECK(PSBTInputSigned(psbt.inputs[1]));

    DataStream ss;
    ss << psbt;
    PartiallySignedTransaction read;
    ss >> read;
    BOOST_CHECK(read.inputs[0].final_script_witness.IsNull());
    BOOST_CHECK(read.inputs[1].final_script_witness.stack == signed_tx.vin[1].scriptWitness.stack);
    BOOST_CHECK(read.inputs[1].final_script_sig == signed_tx.vin[1].scriptSig);

    // A combiner takes the witness of whichever copy has it
    PartiallySignedTransaction blank{unsigned_tx};
    BOOST_CHECK(blank.Merge(read));
    BOOST_CHECK(blank.inputs[1].final_script_witness.stack == signed_tx.vin[1].scriptWitness.stack);

    // The transaction a PSBT is about has neither scriptSigs nor witnesses
    DataStream bad;
    bad << PSBT_MAGIC_BYTES;
    SerializeToVector(bad, CompactSizeWriter(PSBT_GLOBAL_UNSIGNED_TX));
    CMutableTransaction with_witness{unsigned_tx};
    with_witness.vin[1].scriptWitness = signed_tx.vin[1].scriptWitness;
    SerializeToVector(bad, TX_WITH_WITNESS(with_witness));
    bad << PSBT_SEPARATOR;
    PartiallySignedTransaction refused;
    BOOST_CHECK_THROW(bad >> refused, std::ios_base::failure);

    // On a chain without witnesses the field is one that this software does not know, as it
    // was: it is kept as it came, and written back
    DataStream stored;
    stored << psbt;
    const std::vector<std::byte> bytes{stored.begin(), stored.end()};
    SetTxWitnessKnown(false);
    PartiallySignedTransaction unaware;
    stored >> unaware;
    BOOST_CHECK(unaware.inputs[1].final_script_witness.IsNull());
    BOOST_CHECK_EQUAL(unaware.inputs[1].unknown.size(), 1U);
    DataStream again;
    again << unaware;
    BOOST_CHECK(std::vector<std::byte>(again.begin(), again.end()) == bytes);
    SetTxWitnessKnown(true);
}

BOOST_AUTO_TEST_SUITE_END()
