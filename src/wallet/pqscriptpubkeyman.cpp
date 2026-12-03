// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/pqscriptpubkeyman.h>

#include <addresstype.h>
#include <crypto/common.h>
#include <crypto/hmac_sha512.h>
#include <hash.h>
#include <key.h>
#include <logging.h>
#include <psbt.h>
#include <random.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <support/cleanse.h>
#include <util/time.h>
#include <util/translation.h>
#include <wallet/walletdb.h>

#include <algorithm>

namespace wallet {
namespace {
constexpr uint8_t ROLE_SHRINCS{1};
constexpr uint8_t ROLE_SLHDSA{2};
constexpr uint8_t ROLE_ECDSA{3};

const std::string KEY_DERIVATION_TAG{"DashPQ/key"};

bool HasShrincs(PQAddressType type) { return type != PQAddressType::SLHDSA; }
bool HasSlhDsa(PQAddressType type) { return type == PQAddressType::SLHDSA; }
bool HasEcdsa(PQAddressType type) { return type == PQAddressType::HYBRID || type == PQAddressType::FALLBACK; }

/** The stack elements of a scriptSig that is nothing but pushes. Empty if it is anything else. */
std::vector<std::vector<unsigned char>> PushedElements(const CScript& script)
{
    std::vector<std::vector<unsigned char>> out;
    CScript::const_iterator pc{script.begin()};
    while (pc < script.end()) {
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (!script.GetOp(pc, opcode, data) || opcode > OP_16) return {};
        out.push_back(std::move(data));
    }
    return out;
}
} // namespace

std::optional<PQAddressType> ParsePQAddressType(const std::string& name)
{
    for (const PQAddressType type : PQ_ADDRESS_TYPES) {
        if (name == FormatPQAddressType(type)) return type;
    }
    return std::nullopt;
}

std::string FormatPQAddressType(PQAddressType type)
{
    switch (type) {
    case PQAddressType::SHRINCS: return "shrincs";
    case PQAddressType::SLHDSA: return "slhdsa";
    case PQAddressType::HYBRID: return "hybrid";
    case PQAddressType::FALLBACK: return "fallback";
    }
    return "unknown";
}

/** Hands the manager's scripts and, when asked, its signing ability to the signing code. */
class PQSigningProvider final : public SigningProvider
{
    const PQScriptPubKeyMan& m_man;
    const bool m_with_secrets;

public:
    PQSigningProvider(const PQScriptPubKeyMan& man, bool with_secrets) : m_man{man}, m_with_secrets{with_secrets} {}

    bool GetPQLeafSpends(const uint256& merkle_root, std::vector<pqsig::LeafSpend>& leaves) const override
    {
        LOCK(m_man.m_wallet_mutex);
        const auto it = m_man.m_scripts.find(pqsig::ScriptForMerkleRoot(merkle_root));
        if (it == m_man.m_scripts.end()) return false;
        leaves = m_man.SpendableLeaves(it->second);
        return !leaves.empty();
    }
    bool SignPQ(Span<const unsigned char> typed_pubkey, const uint256& sighash, std::vector<unsigned char>& sig) const override
    {
        return m_with_secrets && m_man.SignPQ(typed_pubkey, sighash, sig);
    }
    size_t GetPQSignatureSize(Span<const unsigned char> typed_pubkey) const override { return m_man.SignatureSize(typed_pubkey); }
    bool GetPubKey(const CKeyID& keyid, CPubKey& pubkey) const override { return m_man.GetEcdsaPubKey(keyid, pubkey); }
    bool HaveKey(const CKeyID& keyid) const override
    {
        CPubKey pubkey;
        return m_man.GetEcdsaPubKey(keyid, pubkey);
    }
    bool GetKey(const CKeyID& keyid, CKey& key) const override { return m_with_secrets && m_man.GetEcdsaKey(keyid, key); }
};

PQScriptPubKeyMan::PQScriptPubKeyMan(WalletStorage& storage, RecursiveMutex& wallet_mutex, DeriveFn derive, uint32_t coin_type, unsigned int keypool_size)
    : ScriptPubKeyMan{storage}, m_wallet_mutex{wallet_mutex}, m_derive{std::move(derive)}, m_coin_type{coin_type}, m_keypool_size{keypool_size}
{
}

uint256 PQScriptPubKeyMan::GetID() const
{
    return (HashWriter{} << std::string{"DashPQ/scriptpubkeyman"}).GetSHA256();
}

namespace {
platformkeys::Path BranchPath(uint32_t coin_type)
{
    using platformkeys::PathElement;
    return {PathElement::Hardened(platformkeys::FEATURE_PURPOSE), PathElement::Hardened(coin_type),
            PathElement::Hardened(PQ_DERIVATION_FEATURE), PathElement::Hardened(0)};
}

uint256 SeedIdOfBranch(const platformkeys::ExtKey256& branch)
{
    const CPubKey pubkey{branch.key.GetPubKey()};
    return (HashWriter{} << std::string{"DashPQ/seedid"} << Span{pubkey}).GetSHA256();
}
} // namespace

std::optional<uint256> PQScriptPubKeyMan::ComputeSeedId(const DeriveFn& derive, uint32_t coin_type)
{
    platformkeys::ExtKey256 branch;
    if (!derive(BranchPath(coin_type), branch) || !branch.key.IsValid()) return std::nullopt;
    return SeedIdOfBranch(branch);
}

std::optional<uint256> PQScriptPubKeyMan::SeedId() const
{
    return ComputeSeedId(m_derive, m_coin_type);
}

std::optional<std::array<unsigned char, 64>> PQScriptPubKeyMan::DeriveSecret(PQAddressType type, uint32_t index, uint8_t role, uint256* seed_id) const
{
    platformkeys::ExtKey256 branch;
    if (!m_derive(BranchPath(m_coin_type), branch) || !branch.key.IsValid()) return std::nullopt;

    if (seed_id) *seed_id = SeedIdOfBranch(branch);

    // HMAC-SHA512(branch key, tag | branch chain code | address type | index | role)
    unsigned char message_tail[6];
    message_tail[0] = static_cast<uint8_t>(type);
    WriteBE32(message_tail + 1, index);
    message_tail[5] = role;
    std::array<unsigned char, 64> out;
    CHMAC_SHA512(UCharCast(branch.key.begin()), branch.key.size())
        .Write(reinterpret_cast<const unsigned char*>(KEY_DERIVATION_TAG.data()), KEY_DERIVATION_TAG.size())
        .Write(branch.chaincode.begin(), branch.chaincode.size())
        .Write(message_tail, sizeof(message_tail))
        .Finalize(out.data());
    return out;
}

bool PQScriptPubKeyMan::EnsureMeta(bilingual_str& error)
{
    uint256 seed_id;
    auto secret = DeriveSecret(PQAddressType::SHRINCS, 0, ROLE_SHRINCS, &seed_id);
    if (!secret) {
        error = _("Post-quantum addresses derive from the wallet seed: the wallet must be unlocked, and must be a descriptor wallet with private keys");
        return false;
    }
    memory_cleanse(secret->data(), secret->size());
    if (m_meta) {
        if (m_meta->seed_id != seed_id) {
            error = _("The post-quantum addresses of this wallet belong to another seed");
            return false;
        }
        return true;
    }
    return false;
}

bool PQScriptPubKeyMan::BuildEntry(Entry& entry, PQAddressType type) const
{
    const PQKeyRecord& r{entry.record};
    std::vector<CScript> leaf_scripts;
    switch (type) {
    case PQAddressType::SHRINCS:
        leaf_scripts = {pqsig::AllOfLeafScript({r.shrincs})};
        break;
    case PQAddressType::SLHDSA:
        leaf_scripts = {pqsig::AllOfLeafScript({r.slhdsa})};
        break;
    case PQAddressType::HYBRID:
        leaf_scripts = {pqsig::AllOfLeafScript({r.ecdsa, r.shrincs})};
        break;
    case PQAddressType::FALLBACK:
        leaf_scripts = {pqsig::AllOfLeafScript({r.ecdsa}), pqsig::AllOfLeafScript({r.shrincs})};
        break;
    }
    if ((HasShrincs(type) && !pqsig::IsValidTypedPubKey(r.shrincs)) || (HasSlhDsa(type) && !pqsig::IsValidTypedPubKey(r.slhdsa)) ||
        (HasEcdsa(type) && !pqsig::IsValidTypedPubKey(r.ecdsa))) {
        return false;
    }
    const auto tree = pqsig::BuildScriptTree(leaf_scripts);
    if (!tree) return false;
    entry.leaves = tree->leaves;
    entry.script = pqsig::ScriptForMerkleRoot(tree->root);
    return true;
}

void PQScriptPubKeyMan::IndexEntry(const KeyId& id, const Entry& entry)
{
    m_scripts[entry.script] = id;
    if (!entry.record.shrincs.empty()) m_typed_keys[entry.record.shrincs] = id;
    if (!entry.record.slhdsa.empty()) m_typed_keys[entry.record.slhdsa] = id;
    if (!entry.record.ecdsa.empty()) m_ecdsa_keys[CPubKey{entry.record.ecdsa}.GetID()] = id;
}

void PQScriptPubKeyMan::LoadKey(PQAddressType type, uint32_t index, const PQKeyRecord& record)
{
    LOCK(m_wallet_mutex);
    Entry entry;
    entry.record = record;
    if (!BuildEntry(entry, type)) {
        LogPrintf("PQScriptPubKeyMan: ignoring a malformed key record for %s address %u\n", FormatPQAddressType(type), index);
        return;
    }
    const KeyId id{type, index};
    IndexEntry(id, entry);
    m_entries[id] = std::move(entry);
}

void PQScriptPubKeyMan::LoadState(PQAddressType type, uint32_t index, const PQKeyState& state)
{
    LOCK(m_wallet_mutex);
    m_states[{type, index}] = state;
}

void PQScriptPubKeyMan::LoadNextIndex(PQAddressType type, uint32_t next)
{
    LOCK(m_wallet_mutex);
    m_next_index[type] = next;
}

void PQScriptPubKeyMan::LoadMeta(const PQMeta& meta)
{
    LOCK(m_wallet_mutex);
    m_meta = meta;
}

void PQScriptPubKeyMan::FinishLoad(const std::optional<uint256>& fresh_seed_id)
{
    LOCK(m_wallet_mutex);
    m_fresh_seed_id = fresh_seed_id;
    if (!m_meta && !m_entries.empty()) {
        // Keys without metadata: nothing says the stateful path is safe.
        m_fresh_seed_id.reset();
    }
    std::set<CScript> scripts;
    for (const auto& [id, entry] : m_entries) scripts.insert(entry.script);
    if (!scripts.empty()) m_storage.TopUpCallback(scripts, this);
}

uint32_t PQScriptPubKeyMan::ReadyCount(PQAddressType type) const
{
    const auto next_it = m_next_index.find(type);
    const uint32_t next{next_it == m_next_index.end() ? 0 : next_it->second};
    uint32_t ready{0};
    while (m_entries.count({type, next + ready})) ++ready;
    return ready;
}

bool PQScriptPubKeyMan::GenerateKey(WalletBatch& batch, PQAddressType type, uint32_t index, bilingual_str& error)
{
    Entry entry;
    entry.record.create_time = GetTime();
    if (HasShrincs(type)) {
        auto secret = DeriveSecret(type, index, ROLE_SHRINCS);
        if (!secret) return false;
        shrincs::SecKey sk;
        shrincs::PubKey pk;
        const bool ok{shrincs::KeyGen(Span{*secret}.first(shrincs::SEED_SIZE), shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, sk, pk)};
        memory_cleanse(secret->data(), secret->size());
        memory_cleanse(sk.data(), sk.size());
        if (!ok) return false;
        entry.record.shrincs = pqsig::TypedShrincsPubKey(pk);
    }
    if (HasSlhDsa(type)) {
        auto secret = DeriveSecret(type, index, ROLE_SLHDSA);
        if (!secret) return false;
        pqsig::SlhDsaSecKey sk;
        pqsig::SlhDsaPubKey pk;
        const bool ok{pqsig::SlhDsaKeyGen(Span{*secret}.first(pqsig::SLHDSA_SEED_SIZE), sk, pk)};
        memory_cleanse(secret->data(), secret->size());
        memory_cleanse(sk.data(), sk.size());
        if (!ok) return false;
        entry.record.slhdsa = pqsig::TypedSlhDsaPubKey(pk);
    }
    if (HasEcdsa(type)) {
        auto secret = DeriveSecret(type, index, ROLE_ECDSA);
        if (!secret) return false;
        CKey key;
        key.Set(secret->begin(), secret->begin() + 32, /*fCompressedIn=*/true);
        memory_cleanse(secret->data(), secret->size());
        if (!key.IsValid()) {
            error = _("Derived an invalid secp256k1 key");
            return false;
        }
        entry.record.ecdsa = pqsig::TypedEcdsaPubKey(key.GetPubKey());
    }
    if (!BuildEntry(entry, type)) return false;

    // The state record is written with the key, so a key this wallet generated always has one.
    // A key made while the stateful path is forbidden starts used up: allowing the path later
    // is a statement about keys made from then on, not about this one.
    const KeyId id{type, index};
    PQKeyState initial;
    if (!IsStatefulAllowed()) initial.next = shrincs::StatefulCapacity(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH);
    if (!batch.WritePQKey(static_cast<uint8_t>(type), index, entry.record)) return false;
    if (HasShrincs(type) && !batch.WritePQState(static_cast<uint8_t>(type), index, initial)) return false;
    if (HasShrincs(type)) m_states[id] = initial;
    IndexEntry(id, entry);
    m_storage.TopUpCallback({entry.script}, this);
    m_entries[id] = std::move(entry);
    return true;
}

bool PQScriptPubKeyMan::TopUpType(PQAddressType type, unsigned int count, bilingual_str& error)
{
    LOCK(m_wallet_mutex);
    if (ReadyCount(type) >= count) return true;
    if (!EnsureMeta(error)) {
        if (!error.empty()) return false;
        // First use: bind the records to the seed and settle whether SHRINCS may keep state.
        uint256 seed_id;
        auto secret = DeriveSecret(PQAddressType::SHRINCS, 0, ROLE_SHRINCS, &seed_id);
        if (!secret) return false;
        memory_cleanse(secret->data(), secret->size());
        PQMeta meta;
        meta.seed_id = seed_id;
        // Without being told otherwise, only the seed that was generated in this file may keep
        // state: any other seed came from somewhere, and may be in use there.
        meta.stateful_allowed = m_stateful_choice ? *m_stateful_choice : (m_fresh_seed_id && *m_fresh_seed_id == seed_id);
        if (!WalletBatch(m_storage.GetDatabase()).WritePQMeta(meta)) {
            error = _("Failed to write to the wallet database");
            return false;
        }
        m_meta = meta;
    }
    WalletBatch batch(m_storage.GetDatabase());
    const uint32_t next{m_next_index.count(type) ? m_next_index[type] : 0};
    for (uint32_t index = next; ReadyCount(type) < count; ++index) {
        if (m_entries.count({type, index})) continue;
        if (!GenerateKey(batch, type, index, error)) {
            if (error.empty()) error = _("Failed to generate a post-quantum key");
            return false;
        }
    }
    return true;
}

bool PQScriptPubKeyMan::TopUp(unsigned int size)
{
    LOCK(m_wallet_mutex);
    bool ok{true};
    for (const PQAddressType type : PQ_ADDRESS_TYPES) {
        // Only types that are in use: generating keys nobody asked for costs time at every unlock.
        const bool in_use{m_next_index.count(type) > 0 ||
                          std::any_of(m_entries.begin(), m_entries.end(), [type](const auto& e) { return e.first.first == type; })};
        if (!in_use) continue;
        bilingual_str error;
        ok &= TopUpType(type, size > 0 ? size : m_keypool_size, error);
    }
    return ok;
}

util::Result<CTxDestination> PQScriptPubKeyMan::PeekPQDestination(PQAddressType type)
{
    LOCK(m_wallet_mutex);
    bilingual_str error;
    if (ReadyCount(type) == 0 && !TopUpType(type, 1, error)) {
        return util::Error{error.empty() ? _("Failed to generate a post-quantum key") : error};
    }
    const uint32_t index{m_next_index.count(type) ? m_next_index[type] : 0};
    const auto it = m_entries.find({type, index});
    if (it == m_entries.end()) return util::Error{_("No post-quantum address is ready")};
    CTxDestination dest;
    ExtractDestination(it->second.script, dest);
    return dest;
}

bool PQScriptPubKeyMan::KeepPQDestination(PQAddressType type, const CTxDestination& dest)
{
    LOCK(m_wallet_mutex);
    const uint32_t index{m_next_index.count(type) ? m_next_index[type] : 0};
    const auto it = m_entries.find({type, index});
    if (it == m_entries.end() || it->second.script != GetScriptForDestination(dest)) return false;
    if (!WalletBatch(m_storage.GetDatabase()).WritePQNextIndex(static_cast<uint8_t>(type), index + 1)) return false;
    m_next_index[type] = index + 1;
    // Refill while the seed is at hand. Failing to is not an error: the address is valid.
    bilingual_str error;
    TopUpType(type, m_keypool_size, error);
    return true;
}

util::Result<CTxDestination> PQScriptPubKeyMan::GetNewPQDestination(PQAddressType type)
{
    LOCK(m_wallet_mutex);
    auto dest = PeekPQDestination(type);
    if (!dest) return dest;
    if (!KeepPQDestination(type, *dest)) return util::Error{_("Failed to write to the wallet database")};
    return dest;
}

isminetype PQScriptPubKeyMan::IsMine(const CScript& script) const
{
    LOCK(m_wallet_mutex);
    return m_scripts.count(script) ? ISMINE_SPENDABLE : ISMINE_NO;
}

isminetype PQScriptPubKeyMan::IsMine(const CTxDestination& dest) const
{
    return IsMine(GetScriptForDestination(dest));
}

bool PQScriptPubKeyMan::CanProvide(const CScript& script, SignatureData& sigdata)
{
    return IsMine(script) == ISMINE_SPENDABLE;
}

std::unordered_set<CScript, SaltedSipHasher> PQScriptPubKeyMan::GetScriptPubKeys() const
{
    LOCK(m_wallet_mutex);
    std::unordered_set<CScript, SaltedSipHasher> out;
    for (const auto& [script, id] : m_scripts) out.insert(script);
    return out;
}

std::vector<WalletDestination> PQScriptPubKeyMan::MarkUnusedAddresses(WalletBatch& batch, const CScript& script, const std::optional<int64_t>& block_time)
{
    LOCK(m_wallet_mutex);
    std::vector<WalletDestination> result;
    const auto it = m_scripts.find(script);
    if (it == m_scripts.end()) return result;
    const auto [type, index] = it->second;
    const uint32_t next{m_next_index.count(type) ? m_next_index[type] : 0};
    if (index < next) return result;

    // An address beyond those handed out received coins: this wallet was restored from its seed,
    // or another copy of it is in use.
    LogPrintf("PQScriptPubKeyMan: %s address %u is in use, marking the addresses up to it as used\n", FormatPQAddressType(type), index);
    DistrustStates();
    for (uint32_t i = next; i <= index; ++i) {
        const auto entry_it = m_entries.find({type, i});
        if (entry_it == m_entries.end()) continue;
        CTxDestination dest;
        ExtractDestination(entry_it->second.script, dest);
        result.push_back({dest, std::nullopt});
    }
    if (batch.WritePQNextIndex(static_cast<uint8_t>(type), index + 1)) m_next_index[type] = index + 1;
    bilingual_str error;
    if (!TopUpType(type, m_keypool_size, error)) {
        LogPrintf("PQScriptPubKeyMan: could not make more %s addresses ready (locked wallet?)\n", FormatPQAddressType(type));
    }
    return result;
}

std::vector<pqsig::LeafSpend> PQScriptPubKeyMan::SpendableLeaves(const KeyId& id) const
{
    const auto it = m_entries.find(id);
    if (it == m_entries.end()) return {};
    if (id.first == PQAddressType::FALLBACK && m_chain_state.retirement_scheduled) {
        // The ECDSA leaf stops working at the end of the grace period, and a transaction signed
        // through it now may not confirm before then.
        return {it->second.leaves[1]};
    }
    return it->second.leaves;
}

std::optional<uint64_t> PQScriptPubKeyMan::NextStatefulCounter(const KeyId& id) const
{
    if (!m_meta || !m_meta->stateful_allowed) return std::nullopt;
    const auto it = m_states.find(id);
    if (it == m_states.end()) return std::nullopt;
    if (it->second.next >= shrincs::StatefulCapacity(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH)) return std::nullopt;
    return it->second.next;
}

size_t PQScriptPubKeyMan::SignatureSize(Span<const unsigned char> typed_pubkey) const
{
    LOCK(m_wallet_mutex);
    const auto it = m_typed_keys.find(pqsig::TypedPubKey{typed_pubkey.begin(), typed_pubkey.end()});
    if (it == m_typed_keys.end()) return 0;
    if (typed_pubkey[0] == pqsig::KEY_TYPE_SLHDSA_SHA2_128S) return pqsig::SLHDSA_SIG_SIZE;
    // A stateful signature grows with the state it uses, and the state may move before the
    // signature is made: a transaction built in steps is signed more than once, and each
    // attempt uses a state. Fees are worked out from this size, so it must not be too small.
    std::optional<uint64_t> state{NextStatefulCounter(it->second)};
    if (state) {
        *state += PQ_SIGNATURE_SIZE_STATE_HEADROOM;
        if (*state >= shrincs::StatefulCapacity(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH)) state.reset();
    }
    return shrincs::SignatureSize(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, state);
}

bool PQScriptPubKeyMan::SignPQ(Span<const unsigned char> typed_pubkey, const uint256& sighash, std::vector<unsigned char>& sig) const
{
    LOCK(m_wallet_mutex);
    const pqsig::TypedPubKey typed{typed_pubkey.begin(), typed_pubkey.end()};
    const auto it = m_typed_keys.find(typed);
    if (it == m_typed_keys.end()) return false;
    const KeyId id{it->second};
    const uint8_t key_type{typed[0]};

    // The secret first: a locked wallet must fail here, before any state is used up.
    auto secret = DeriveSecret(id.first, id.second, key_type == pqsig::KEY_TYPE_SHRINCS ? ROLE_SHRINCS : ROLE_SLHDSA);
    if (!secret) return false;
    std::vector<unsigned char, secure_allocator<unsigned char>> seckey;
    bool matches{false};
    if (key_type == pqsig::KEY_TYPE_SHRINCS) {
        shrincs::SecKey sk;
        shrincs::PubKey pk;
        matches = shrincs::KeyGen(Span{*secret}.first(shrincs::SEED_SIZE), shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, sk, pk) &&
                  pqsig::TypedShrincsPubKey(pk) == typed;
        seckey.assign(sk.begin(), sk.end());
        memory_cleanse(sk.data(), sk.size());
    } else {
        pqsig::SlhDsaSecKey sk;
        pqsig::SlhDsaPubKey pk;
        matches = pqsig::SlhDsaKeyGen(Span{*secret}.first(pqsig::SLHDSA_SEED_SIZE), sk, pk) && pqsig::TypedSlhDsaPubKey(pk) == typed;
        seckey.assign(sk.begin(), sk.end());
        memory_cleanse(sk.data(), sk.size());
    }
    memory_cleanse(secret->data(), secret->size());
    if (!matches) {
        LogPrintf("PQScriptPubKeyMan: the wallet seed does not derive the key of %s address %u\n", FormatPQAddressType(id.first), id.second);
        return false;
    }

    // Then the state, on disk before the signature exists. If the write fails nothing is signed;
    // if anything fails after it, that state is never used, which is safe.
    std::optional<uint64_t> state;
    if (key_type == pqsig::KEY_TYPE_SHRINCS) {
        state = NextStatefulCounter(id);
        if (state) {
            PQKeyState updated;
            updated.next = *state + 1;
            if (!WalletBatch(m_storage.GetDatabase()).WritePQState(static_cast<uint8_t>(id.first), id.second, updated)) {
                LogPrintf("PQScriptPubKeyMan: could not record the SHRINCS state of %s address %u, not signing\n", FormatPQAddressType(id.first), id.second);
                return false;
            }
            m_states[id] = updated;
        }
    }

    unsigned char random[16];
    GetStrongRandBytes(random);
    return pqsig::SignTyped(key_type, seckey, state, random, sighash, sig);
}

bool PQScriptPubKeyMan::GetEcdsaPubKey(const CKeyID& keyid, CPubKey& pubkey) const
{
    LOCK(m_wallet_mutex);
    const auto it = m_ecdsa_keys.find(keyid);
    if (it == m_ecdsa_keys.end()) return false;
    pubkey = CPubKey{m_entries.at(it->second).record.ecdsa};
    return true;
}

bool PQScriptPubKeyMan::GetEcdsaKey(const CKeyID& keyid, CKey& key) const
{
    LOCK(m_wallet_mutex);
    const auto it = m_ecdsa_keys.find(keyid);
    if (it == m_ecdsa_keys.end()) return false;
    auto secret = DeriveSecret(it->second.first, it->second.second, ROLE_ECDSA);
    if (!secret) return false;
    key.Set(secret->begin(), secret->begin() + 32, /*fCompressedIn=*/true);
    memory_cleanse(secret->data(), secret->size());
    return key.IsValid() && key.GetPubKey().GetID() == keyid;
}

std::unique_ptr<SigningProvider> PQScriptPubKeyMan::GetSolvingProvider(const CScript& script) const
{
    if (IsMine(script) != ISMINE_SPENDABLE) return nullptr;
    return std::make_unique<PQSigningProvider>(*this, /*with_secrets=*/false);
}

bool PQScriptPubKeyMan::SignTransaction(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors) const
{
    LOCK(m_wallet_mutex);
    const PQSigningProvider provider{*this, /*with_secrets=*/true};
    return ::SignTransaction(tx, &provider, coins, sighash, input_errors);
}

TransactionError PQScriptPubKeyMan::FillPSBT(PartiallySignedTransaction& psbtx, const PrecomputedTransactionData& txdata, int sighash_type, bool sign, bool bip32derivs, int* n_signed, bool finalize) const
{
    LOCK(m_wallet_mutex);
    if (n_signed) *n_signed = 0;
    const PQSigningProvider provider{*this, /*with_secrets=*/sign};
    for (unsigned int i = 0; i < psbtx.tx->vin.size(); ++i) {
        const CTxIn& txin = psbtx.tx->vin[i];
        PSBTInput& input = psbtx.inputs.at(i);
        if (PSBTInputSigned(input)) continue;
        if (!input.non_witness_utxo || txin.prevout.n >= input.non_witness_utxo->vout.size()) continue;
        if (IsMine(input.non_witness_utxo->vout[txin.prevout.n].scriptPubKey) != ISMINE_SPENDABLE) continue;
        if (sign && input.sighash_type != std::nullopt && *input.sighash_type != sighash_type) {
            return TransactionError::SIGHASH_MISMATCH;
        }
        // A post-quantum input is signed whole or not at all, so there is nothing to do
        // unless the result will be final.
        if (!sign || !finalize) {
            if (n_signed && !sign) (*n_signed)++;
            continue;
        }
        SignPSBTInput(provider, psbtx, i, &txdata, sighash_type, nullptr, finalize);
        if (n_signed && PSBTInputSigned(input)) (*n_signed)++;
    }
    return TransactionError::OK;
}

void PQScriptPubKeyMan::ObserveSpend(WalletBatch& batch, const CScript& spent_script, const CScript& script_sig)
{
    LOCK(m_wallet_mutex);
    const auto it = m_scripts.find(spent_script);
    if (it == m_scripts.end()) return;
    const KeyId id{it->second};
    const auto state_it = m_states.find(id);
    if (state_it == m_states.end()) return;

    bool foreign_signer{false};
    for (const auto& element : PushedElements(script_sig)) {
        if (element.size() < shrincs::STATEFUL_SIG_SIZE_MIN + 1) continue;
        const auto used = shrincs::StateCounterFromSignature(Span{element}.first(element.size() - 1), shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH);
        if (!used || *used < state_it->second.next) continue;
        // Every state this wallet signs with is recorded before the signature is made, so a
        // state it has no record of was used by another copy of the wallet, or this file is
        // older than the wallet it belongs to.
        LogPrintf("PQScriptPubKeyMan: a spend of %s address %u used SHRINCS state %u, unknown to this wallet\n",
                  FormatPQAddressType(id.first), id.second, *used);
        foreign_signer = true;
    }
    if (foreign_signer) DistrustStates();
}

void PQScriptPubKeyMan::DistrustStates()
{
    LOCK(m_wallet_mutex);
    if (!IsStatefulAllowed()) return;
    LogPrintf("PQScriptPubKeyMan: another copy of this wallet is in use, or this file is out of date: SHRINCS keys sign on the stateless path from now on\n");
    if (!SetStatefulAllowed(false)) {
        LogPrintf("PQScriptPubKeyMan: could not record that in the wallet database; it holds for this session\n");
    }
}

bool PQScriptPubKeyMan::IsStatefulAllowed() const
{
    LOCK(m_wallet_mutex);
    if (m_meta) return m_meta->stateful_allowed;
    if (m_stateful_choice) return *m_stateful_choice;
    return m_fresh_seed_id.has_value();
}

bool PQScriptPubKeyMan::SetStatefulAllowed(bool allowed)
{
    LOCK(m_wallet_mutex);
    if (!allowed) {
        // In memory first: whatever happens to the writes, this session does not sign statefully
        // again. The states are used up too, so that allowing the path later cannot reuse one.
        m_stateful_choice = false;
        m_fresh_seed_id.reset();
        const uint64_t capacity{shrincs::StatefulCapacity(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH)};
        for (auto& [id, state] : m_states) state.next = capacity;
        if (!m_meta) return true;
        m_meta->stateful_allowed = false;
        WalletBatch batch(m_storage.GetDatabase());
        bool written{true};
        for (const auto& [id, state] : m_states) {
            written &= batch.WritePQState(static_cast<uint8_t>(id.first), id.second, state);
        }
        written &= batch.WritePQMeta(*m_meta);
        return written;
    }
    if (!m_meta) {
        m_stateful_choice = true;
        return true;
    }
    if (m_meta->stateful_allowed) return true;
    PQMeta meta{*m_meta};
    meta.stateful_allowed = true;
    if (!WalletBatch(m_storage.GetDatabase()).WritePQMeta(meta)) return false;
    m_meta = meta;
    return true;
}

void PQScriptPubKeyMan::SetChainState(const PQChainState& state)
{
    LOCK(m_wallet_mutex);
    m_chain_state = state;
}

PQChainState PQScriptPubKeyMan::GetChainState() const
{
    LOCK(m_wallet_mutex);
    return m_chain_state;
}

bool PQScriptPubKeyMan::IsInUse() const
{
    LOCK(m_wallet_mutex);
    return !m_entries.empty();
}

std::vector<PQScriptPubKeyMan::AddressInfo> PQScriptPubKeyMan::ListAddresses() const
{
    LOCK(m_wallet_mutex);
    std::vector<AddressInfo> out;
    const uint64_t capacity{shrincs::StatefulCapacity(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH)};
    for (const auto& [id, entry] : m_entries) {
        AddressInfo info;
        info.type = id.first;
        info.index = id.second;
        info.script = entry.script;
        const auto next_it = m_next_index.find(id.first);
        info.handed_out = next_it != m_next_index.end() && id.second < next_it->second;
        if (const auto state_it = m_states.find(id); state_it != m_states.end()) {
            info.state_next = state_it->second.next;
            const auto counter = NextStatefulCounter(id);
            info.stateful_left = counter ? capacity - *counter : 0;
        }
        out.push_back(std::move(info));
    }
    return out;
}

} // namespace wallet
