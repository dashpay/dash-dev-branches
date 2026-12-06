// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/pqscriptpubkeyman.h>

#include <addresstype.h>
#include <crypto/common.h>
#include <crypto/hmac_sha512.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <logging.h>
#include <psbt.h>
#include <random.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <support/cleanse.h>
#include <sync.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <util/translation.h>
#include <wallet/walletdb.h>

#include <algorithm>
#include <limits>
#include <set>
#include <utility>

namespace wallet {
namespace {
constexpr uint8_t ROLE_SHRINCS{1};
constexpr uint8_t ROLE_SLHDSA{2};
constexpr uint8_t ROLE_ECDSA{3};
constexpr uint8_t ROLE_MLDSA{4};

const std::string KEY_DERIVATION_TAG{"DashPQ/key"};
const std::string ROOT_DERIVATION_TAG{"DashPQ/root"};
const std::string SEED_ID_TAG{"DashPQ/seedid"};

bool HasShrincs(PQAddressType type) { return type != PQAddressType::SLHDSA && type != PQAddressType::MLDSA; }
bool HasSlhDsa(PQAddressType type) { return type == PQAddressType::SLHDSA || type == PQAddressType::MLDSA; }
bool HasMlDsa(PQAddressType type) { return type == PQAddressType::MLDSA; }
bool HasEcdsa(PQAddressType type) { return type == PQAddressType::HYBRID || type == PQAddressType::FALLBACK; }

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
    case PQAddressType::MLDSA: return "mldsa";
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

PQScriptPubKeyMan::PQScriptPubKeyMan(WalletStorage& storage, RecursiveMutex& wallet_mutex, SeedFn seed, LegacyBranchFn legacy_branch, uint32_t coin_type,
                                     unsigned int keypool_size)
    : ScriptPubKeyMan{storage}, m_wallet_mutex{wallet_mutex}, m_seed{std::move(seed)}, m_legacy_branch{std::move(legacy_branch)}, m_coin_type{coin_type},
      m_keypool_size{keypool_size}
{
}

uint256 PQScriptPubKeyMan::GetID() const
{
    return (HashWriter{} << std::string{"DashPQ/scriptpubkeyman"}).GetSHA256();
}

namespace {
constexpr size_t BIP39_SEED_SIZE{64};
using Root = std::array<unsigned char, CHMAC_SHA512::OUTPUT_SIZE>;

/**
 * The 64 bytes every post-quantum secret of a wallet on one network derives from:
 * HMAC-SHA512(key = "DashPQ/root", BIP39 seed | coin type). The BIP32 master key is another
 * HMAC of the same seed, under another key, so neither gives the other.
 */
bool RootOfSeed(const SecureVector& seed, uint32_t coin_type, Root& root)
{
    if (seed.size() != BIP39_SEED_SIZE) return false;
    unsigned char coin[4];
    WriteBE32(coin, coin_type);
    CHMAC_SHA512(reinterpret_cast<const unsigned char*>(ROOT_DERIVATION_TAG.data()), ROOT_DERIVATION_TAG.size())
        .Write(seed.data(), seed.size())
        .Write(coin, sizeof(coin))
        .Finalize(root.data());
    return true;
}

bool RootOf(const PQScriptPubKeyMan::SeedFn& seed_fn, uint32_t coin_type, Root& root)
{
    SecureVector seed;
    return seed_fn(seed) && RootOfSeed(seed, coin_type, root);
}

uint256 SeedIdOfRoot(const Root& root)
{
    Root id;
    CHMAC_SHA512(root.data(), root.size())
        .Write(reinterpret_cast<const unsigned char*>(SEED_ID_TAG.data()), SEED_ID_TAG.size())
        .Finalize(id.data());
    const uint256 seed_id{(HashWriter{} << SEED_ID_TAG << Span{id}).GetSHA256()};
    memory_cleanse(id.data(), id.size());
    return seed_id;
}

//! DIP-9 feature index of the branch the keys of PQKeyScheme::BIP32_BRANCH derive from: m/9'/coin'/64'/0'
constexpr uint32_t LEGACY_DERIVATION_FEATURE{64};

platformkeys::Path LegacyBranchPath(uint32_t coin_type)
{
    using platformkeys::PathElement;
    return {PathElement::Hardened(platformkeys::FEATURE_PURPOSE), PathElement::Hardened(coin_type),
            PathElement::Hardened(LEGACY_DERIVATION_FEATURE), PathElement::Hardened(0)};
}

bool LegacyBranchOf(const PQScriptPubKeyMan::LegacyBranchFn& branch_fn, uint32_t coin_type, platformkeys::ExtKey256& branch)
{
    return branch_fn && branch_fn(LegacyBranchPath(coin_type), branch) && branch.key.IsValid();
}

uint256 SeedIdOfLegacyBranch(const platformkeys::ExtKey256& branch)
{
    const CPubKey pubkey{branch.key.GetPubKey()};
    return (HashWriter{} << SEED_ID_TAG << Span{pubkey}).GetSHA256();
}
} // namespace

void PQScriptPubKeyMan::SetSeedSearch(SeedSearchFn seeds, LegacyBranchSearchFn legacy_branches)
{
    LOCK(m_wallet_mutex);
    m_seed_search = std::move(seeds);
    m_legacy_branch_search = std::move(legacy_branches);
    m_cannot_sign.reset();
}

bool PQScriptPubKeyMan::OwnRoot(Root& root) const
{
    // A wallet without records makes its first key from the seed it uses for everything else
    if (!m_meta) return RootOf(m_seed, m_coin_type, root);
    if (RootOf(m_seed, m_coin_type, root) && SeedIdOfRoot(root) == m_meta->seed_id) return true;
    // The records name another seed than the active one: it is looked for in every descriptor
    const bool found{m_seed_search && m_seed_search([&](const SecureVector& seed) {
        return RootOfSeed(seed, m_coin_type, root) && SeedIdOfRoot(root) == m_meta->seed_id;
    })};
    if (!found) memory_cleanse(root.data(), root.size());
    return found;
}

bool PQScriptPubKeyMan::OwnLegacyBranch(platformkeys::ExtKey256& branch) const
{
    if (!m_meta) return false;
    if (LegacyBranchOf(m_legacy_branch, m_coin_type, branch) && SeedIdOfLegacyBranch(branch) == m_meta->seed_id) return true;
    return m_legacy_branch_search && m_legacy_branch_search(LegacyBranchPath(m_coin_type), [&](const platformkeys::ExtKey256& candidate) {
        if (!candidate.key.IsValid() || SeedIdOfLegacyBranch(candidate) != m_meta->seed_id) return false;
        branch = candidate;
        return true;
    });
}

std::optional<PQKeyScheme> PQScriptPubKeyMan::KeyScheme() const
{
    LOCK(m_wallet_mutex);
    if (!m_meta) return PQ_KEY_SCHEME_CURRENT;
    if (m_scheme) return m_scheme;
    switch (m_meta->scheme) {
    case static_cast<uint8_t>(PQKeyScheme::BIP32_BRANCH):
        m_scheme = PQKeyScheme::BIP32_BRANCH;
        return m_scheme;
    case static_cast<uint8_t>(PQKeyScheme::BIP39_SEED):
        m_scheme = PQKeyScheme::BIP39_SEED;
        return m_scheme;
    case static_cast<uint8_t>(PQKeyScheme::UNKNOWN):
        break;
    default:
        // Of a later version
        m_scheme = PQKeyScheme::UNKNOWN;
        return m_scheme;
    }
    // Written by a version that had one scheme and no number for it. Which of the two it was
    // shows in the identifier of the seed, which each of them made its own way.
    if (Root root; OwnRoot(root)) {
        memory_cleanse(root.data(), root.size());
        m_scheme = PQKeyScheme::BIP39_SEED;
    } else if (platformkeys::ExtKey256 branch; OwnLegacyBranch(branch)) {
        m_scheme = PQKeyScheme::BIP32_BRANCH;
    } else if (m_storage.IsLocked(/*fForMixing=*/false)) {
        // No seed can be read: it shows when the wallet is unlocked
        return std::nullopt;
    } else {
        // Neither, in a wallet whose seeds can be read: the records are of a seed that the
        // wallet does not hold, which EnsureMeta and MayMakeAddresses say
        return PQ_KEY_SCHEME_CURRENT;
    }
    return m_scheme;
}

namespace {
std::array<unsigned char, 6> DerivationTail(PQAddressType type, uint32_t index, uint8_t role)
{
    std::array<unsigned char, 6> tail;
    tail[0] = static_cast<uint8_t>(type);
    WriteBE32(tail.data() + 1, index);
    tail[5] = role;
    return tail;
}
} // namespace

std::optional<uint256> PQScriptPubKeyMan::ComputeSeedId(const SeedFn& seed, uint32_t coin_type)
{
    Root root;
    if (!RootOf(seed, coin_type, root)) return std::nullopt;
    const uint256 id{SeedIdOfRoot(root)};
    memory_cleanse(root.data(), root.size());
    return id;
}

std::optional<uint256> PQScriptPubKeyMan::SeedId() const
{
    LOCK(m_wallet_mutex);
    Root root;
    if (!OwnRoot(root)) return std::nullopt;
    const uint256 id{SeedIdOfRoot(root)};
    memory_cleanse(root.data(), root.size());
    return id;
}

std::optional<uint8_t> PQScriptPubKeyMan::RecordedSchemeNumber() const
{
    LOCK(m_wallet_mutex);
    if (!m_meta) return std::nullopt;
    return m_meta->scheme;
}

void PQScriptPubKeyMan::SeedSourcesChanged()
{
    LOCK(m_wallet_mutex);
    m_cannot_sign.reset();
}

std::optional<std::string> PQScriptPubKeyMan::CannotSignReason() const
{
    LOCK(m_wallet_mutex);
    if (!m_meta) return std::nullopt;
    // What was found holds until the wallet has other descriptors, or is locked or unlocked
    const bool locked{m_storage.IsLocked(/*fForMixing=*/false)};
    if (m_cannot_sign && m_cannot_sign->locked == locked) return m_cannot_sign->reason;
    const auto found{[&](std::optional<std::string> reason) {
        m_cannot_sign = CannotSign{locked, reason};
        return reason;
    }};
    const auto scheme{KeyScheme()};
    if (scheme == PQKeyScheme::UNKNOWN) return found(strprintf("its derivation scheme (%u) is of a later version than this one", m_meta->scheme));
    bool own_seed{false};
    if (scheme == PQKeyScheme::BIP32_BRANCH) {
        platformkeys::ExtKey256 branch;
        own_seed = OwnLegacyBranch(branch);
    } else if (scheme) {
        Root root;
        own_seed = OwnRoot(root);
        memory_cleanse(root.data(), root.size());
    }
    // Not told apart while the wallet is locked: no seed can be read then, and the coins of a
    // locked wallet are spendable once it is unlocked
    if (own_seed || locked) return found(std::nullopt);
    return found(std::string{"the wallet does not hold the seed it was made from"});
}

std::optional<std::array<unsigned char, 64>> PQScriptPubKeyMan::DeriveSecret(PQAddressType type, uint32_t index, uint8_t role, uint256* seed_id) const
{
    const auto scheme{KeyScheme()};
    if (!scheme || *scheme == PQKeyScheme::UNKNOWN) return std::nullopt;
    const auto tail{DerivationTail(type, index, role)};
    std::array<unsigned char, 64> out;

    if (*scheme == PQKeyScheme::BIP32_BRANCH) {
        // HMAC-SHA512(branch key, tag | branch chain code | address type | index | role)
        platformkeys::ExtKey256 branch;
        if (!OwnLegacyBranch(branch)) return std::nullopt;
        if (seed_id) *seed_id = SeedIdOfLegacyBranch(branch);
        CHMAC_SHA512(UCharCast(branch.key.begin()), branch.key.size())
            .Write(reinterpret_cast<const unsigned char*>(KEY_DERIVATION_TAG.data()), KEY_DERIVATION_TAG.size())
            .Write(branch.chaincode.begin(), branch.chaincode.size())
            .Write(tail.data(), tail.size())
            .Finalize(out.data());
        return out;
    }

    Root root;
    if (!OwnRoot(root)) return std::nullopt;

    if (seed_id) *seed_id = SeedIdOfRoot(root);

    // HMAC-SHA512(root, tag | address type | index | role)
    CHMAC_SHA512(root.data(), root.size())
        .Write(reinterpret_cast<const unsigned char*>(KEY_DERIVATION_TAG.data()), KEY_DERIVATION_TAG.size())
        .Write(tail.data(), tail.size())
        .Finalize(out.data());
    memory_cleanse(root.data(), root.size());
    return out;
}

bool PQScriptPubKeyMan::EnsureMeta(bilingual_str& error)
{
    if (m_meta && KeyScheme() == PQKeyScheme::UNKNOWN) {
        error = strprintf(_("The post-quantum addresses of this wallet were made by a derivation scheme (%u) that this version does not know: use the version that made them"), m_meta->scheme);
        return false;
    }
    uint256 seed_id;
    auto secret = DeriveSecret(PQAddressType::SHRINCS, 0, ROLE_SHRINCS, &seed_id);
    if (!secret) {
        // With records, the seed they name was looked for in every descriptor of the wallet
        error = m_meta && !m_storage.IsLocked(/*fForMixing=*/false)
                    ? _("The post-quantum addresses of this wallet belong to another seed: the wallet does not hold the seed they were made from")
                    : _("Post-quantum addresses derive from the wallet's mnemonic: the wallet must be unlocked, and must be a descriptor wallet that holds its mnemonic");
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

bool PQScriptPubKeyMan::MayMakeAddresses(bilingual_str& error) const
{
    const auto scheme{KeyScheme()};
    if (!scheme) {
        error = _("This wallet's post-quantum addresses were made by an earlier version, and which derivation they are of shows only once the wallet has been unlocked: unlock it once");
        return false;
    }
    switch (*scheme) {
    case PQ_KEY_SCHEME_CURRENT:
        // Not when the wallet does not hold the seed its records name: what is ready cannot
        // be signed for. The seed is looked for in every descriptor, so a wallet whose
        // active descriptors were replaced (importdescriptors) still finds it. One that
        // cannot be read in a wallet that is not locked is not there. A locked wallet
        // cannot tell, and hands out what it has ready as any locked wallet does.
        if (m_meta) {
            Root root;
            const bool own_seed{OwnRoot(root)};
            memory_cleanse(root.data(), root.size());
            if (!own_seed && !m_storage.IsLocked(/*fForMixing=*/false)) {
                error = _("The post-quantum addresses of this wallet belong to another seed: the wallet does not hold the seed they were made from, cannot sign for coins at them, and hands out none");
                return false;
            }
        }
        return true;
    case PQKeyScheme::BIP32_BRANCH:
        error = _("The post-quantum addresses of this wallet were made by an earlier derivation, under the wallet's BIP 32 master key, whose public half is in the wallet file unencrypted. This version signs for them, so that the coins can be moved, and makes no address in this wallet: make a new wallet and send the coins there");
        return false;
    default:
        error = strprintf(_("The post-quantum addresses of this wallet were made by a derivation scheme (%u) that this version does not know: use the version that made them"), m_meta->scheme);
        return false;
    }
}

void PQScriptPubKeyMan::RecordScheme()
{
    if (!m_meta || !m_load_committed) return;
    const auto scheme{KeyScheme()};
    if (!scheme) return;
    if (*scheme != PQKeyScheme::UNKNOWN && m_meta->scheme == static_cast<uint8_t>(PQKeyScheme::UNKNOWN)) {
        // Only for records that are of this seed: for any other the scheme is not known
        uint256 seed_id;
        if (auto secret = DeriveSecret(PQAddressType::SHRINCS, 0, ROLE_SHRINCS, &seed_id); secret) {
            memory_cleanse(secret->data(), secret->size());
            if (seed_id == m_meta->seed_id) {
                PQMeta meta{*m_meta};
                meta.scheme = static_cast<uint8_t>(*scheme);
                if (WalletBatch(m_storage.GetDatabase()).WritePQMeta(meta)) m_meta = meta;
            }
        }
    }
    // Logged once in a session (the wallet's warnings say it while it holds): an earlier or
    // unknown scheme, and records of a seed the wallet does not hold
    if (bilingual_str why; !MayMakeAddresses(why) && !std::exchange(m_scheme_warned, true)) {
        LogPrintf("PQScriptPubKeyMan: %s\n", why.original);
    }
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
    case PQAddressType::MLDSA:
        leaf_scripts = {pqsig::AllOfLeafScript({r.mldsa}), pqsig::AllOfLeafScript({r.slhdsa})};
        break;
    }
    // Each key the address type has is a key of its scheme, and a record has an ML-DSA key
    // only if its address type has one
    const auto is_key{[](const pqsig::TypedPubKey& key, std::initializer_list<uint8_t> schemes) {
        return pqsig::IsValidTypedPubKey(key) && std::find(schemes.begin(), schemes.end(), key[0]) != schemes.end();
    }};
    if ((HasShrincs(type) && !is_key(r.shrincs, {pqsig::KEY_TYPE_SHRINCS})) || (HasSlhDsa(type) && !is_key(r.slhdsa, {pqsig::KEY_TYPE_SLHDSA_SHA2_128S})) ||
        (HasEcdsa(type) && !is_key(r.ecdsa, {pqsig::KEY_TYPE_ECDSA_EVEN, pqsig::KEY_TYPE_ECDSA_ODD})) ||
        (HasMlDsa(type) ? !is_key(r.mldsa, {pqsig::KEY_TYPE_MLDSA44}) : !r.mldsa.empty())) {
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
    // A wallet makes each key once, so each of these is new. Where a file holds a record a
    // second time under another index, the lowest index has the script and the keys, in
    // whatever order the records are read: a copy further up takes nothing over, and a
    // payment to the address does not carry the wallet's next index up to it.
    const auto lowest_has{[&id](auto& map, const auto& key) {
        const auto [it, is_new]{map.try_emplace(key, id)};
        if (!is_new && id < it->second) it->second = id;
    }};
    lowest_has(m_scripts, entry.script);
    if (!entry.record.shrincs.empty()) lowest_has(m_typed_keys, entry.record.shrincs);
    if (!entry.record.slhdsa.empty()) lowest_has(m_typed_keys, entry.record.slhdsa);
    if (!entry.record.mldsa.empty()) lowest_has(m_typed_keys, entry.record.mldsa);
    if (!entry.record.ecdsa.empty()) lowest_has(m_ecdsa_keys, CPubKey{entry.record.ecdsa}.GetID());
}

void PQScriptPubKeyMan::LoadKey(PQAddressType type, uint32_t index, const PQKeyRecord& record)
{
    LOCK(m_wallet_mutex);
    if (index > PQ_MAX_KEY_INDEX) {
        // A script that is this wallet's has its record at the index its keys were made for.
        // A copy of that record at an index no wallet reaches would take the script from it,
        // and nothing could be signed for it there: left out, the coins stay with the record
        // that can sign.
        LogPrintf("PQScriptPubKeyMan: ignoring a key record for %s address %u: no wallet has that many addresses\n", FormatPQAddressType(type), index);
        return;
    }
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

void PQScriptPubKeyMan::LoadNextIndex(PQAddressType type, uint32_t next)
{
    LOCK(m_wallet_mutex);
    // (one past the last index says that none is left)
    m_next_index[type] = std::min(next, PQ_MAX_KEY_INDEX + 1);
}

void PQScriptPubKeyMan::LoadMeta(const PQMeta& meta)
{
    LOCK(m_wallet_mutex);
    m_meta = meta;
}

void PQScriptPubKeyMan::FinishLoad()
{
    LOCK(m_wallet_mutex);
    std::set<CScript> scripts;
    for (const auto& [id, entry] : m_entries) scripts.insert(entry.script);
    if (!scripts.empty()) m_storage.TopUpCallback(scripts, this);
}

bool PQScriptPubKeyMan::CommitLoad()
{
    LOCK(m_wallet_mutex);
    if (std::exchange(m_load_committed, true)) return true;
    // (every descriptor of the wallet is loaded now)
    m_cannot_sign.reset();
    RecordScheme();
    return true;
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
    if (HasMlDsa(type)) {
        auto secret = DeriveSecret(type, index, ROLE_MLDSA);
        if (!secret) return false;
        pqsig::MlDsa44SecKey sk;
        pqsig::MlDsa44PubKey pk;
        const bool ok{pqsig::MlDsa44KeyGen(Span{*secret}.first(pqsig::MLDSA44_SEED_SIZE), sk, pk)};
        memory_cleanse(secret->data(), secret->size());
        memory_cleanse(sk.data(), sk.size());
        if (!ok) return false;
        entry.record.mldsa = pqsig::TypedMlDsa44PubKey(pk);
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
    if (!batch.WritePQKey(static_cast<uint8_t>(type), index, entry.record)) return false;
    const KeyId id{type, index};
    IndexEntry(id, entry);
    m_storage.TopUpCallback({entry.script}, this);
    m_entries[id] = std::move(entry);
    return true;
}

bool PQScriptPubKeyMan::TopUpType(PQAddressType type, unsigned int count, bilingual_str& error)
{
    LOCK(m_wallet_mutex);
    if (ReadyCount(type) >= count) return true;
    // While a wallet file is being loaded nothing is written for it. The wallet tops up when
    // the load has gone through.
    if (!m_load_committed) return false;
    RecordScheme();
    if (!EnsureMeta(error)) {
        if (!error.empty()) return false;
        // First use: bind the records to the seed
        uint256 seed_id;
        auto secret = DeriveSecret(PQAddressType::SHRINCS, 0, ROLE_SHRINCS, &seed_id);
        if (!secret) return false;
        memory_cleanse(secret->data(), secret->size());
        PQMeta meta;
        meta.seed_id = seed_id;
        meta.scheme = static_cast<uint8_t>(PQ_KEY_SCHEME_CURRENT);
        if (!WalletBatch(m_storage.GetDatabase()).WritePQMeta(meta)) {
            error = _("Failed to write to the wallet database");
            return false;
        }
        m_meta = meta;
    }
    // No key is made by a scheme other than the current one, and none in a wallet that has keys of another
    if (!MayMakeAddresses(error)) return false;
    WalletBatch batch(m_storage.GetDatabase());
    const uint32_t next{m_next_index.count(type) ? m_next_index[type] : 0};
    for (uint32_t index = next; ReadyCount(type) < count; ++index) {
        if (index > PQ_MAX_KEY_INDEX) {
            error = _("This wallet has made every post-quantum address of this type that it can");
            return false;
        }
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
    // Not while the wallet file is being loaded: see TopUpType()
    if (!m_load_committed) return true;
    // This is called when the wallet is unlocked: the scheme of old records can be told now,
    // and whether the wallet holds the seed of its keys
    m_cannot_sign.reset();
    RecordScheme();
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
    // Also not an address that is ready: this version may not be able to sign for it, or may
    // sign for it only so that coins can leave it
    if (m_meta && !MayMakeAddresses(error)) return util::Error{error};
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
    // (the keys this wallet has between the two, however far apart they are)
    for (auto entry_it = m_entries.lower_bound({type, next}); entry_it != m_entries.end() && entry_it->first.first == type && entry_it->first.second <= index; ++entry_it) {
        CTxDestination dest;
        ExtractDestination(entry_it->second.script, dest);
        result.push_back({dest, std::nullopt});
    }
    if (batch.WritePQNextIndex(static_cast<uint8_t>(type), index + 1)) m_next_index[type] = index + 1;
    bilingual_str error;
    if (!TopUpType(type, m_keypool_size, error) && m_load_committed) {
        LogPrintf("PQScriptPubKeyMan: could not make more %s addresses ready: %s\n", FormatPQAddressType(type), error.original);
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
    if (id.first == PQAddressType::MLDSA && m_avoid_mldsa) {
        // The hash-based leaf is why the address has two
        return {it->second.leaves[1]};
    }
    return it->second.leaves;
}

size_t PQScriptPubKeyMan::SignatureSize(Span<const unsigned char> typed_pubkey) const
{
    LOCK(m_wallet_mutex);
    const auto it = m_typed_keys.find(pqsig::TypedPubKey{typed_pubkey.begin(), typed_pubkey.end()});
    if (it == m_typed_keys.end()) return 0;
    if (typed_pubkey[0] == pqsig::KEY_TYPE_SLHDSA_SHA2_128S) return pqsig::SLHDSA_SIG_SIZE;
    if (typed_pubkey[0] == pqsig::KEY_TYPE_MLDSA44) return pqsig::MLDSA44_SIG_SIZE;
    return shrincs::SignatureSize(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, /*state=*/std::nullopt);
}

bool PQScriptPubKeyMan::SignPQ(Span<const unsigned char> typed_pubkey, const uint256& sighash, std::vector<unsigned char>& sig) const
{
    LOCK(m_wallet_mutex);
    const pqsig::TypedPubKey typed{typed_pubkey.begin(), typed_pubkey.end()};
    const auto it = m_typed_keys.find(typed);
    if (it == m_typed_keys.end()) return false;
    const KeyId id{it->second};
    const uint8_t key_type{typed[0]};

    const uint8_t role{key_type == pqsig::KEY_TYPE_SHRINCS ? ROLE_SHRINCS : key_type == pqsig::KEY_TYPE_MLDSA44 ? ROLE_MLDSA : ROLE_SLHDSA};
    auto secret = DeriveSecret(id.first, id.second, role);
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
    } else if (key_type == pqsig::KEY_TYPE_MLDSA44) {
        pqsig::MlDsa44SecKey sk;
        pqsig::MlDsa44PubKey pk;
        matches = pqsig::MlDsa44KeyGen(Span{*secret}.first(pqsig::MLDSA44_SEED_SIZE), sk, pk) && pqsig::TypedMlDsa44PubKey(pk) == typed;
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

    unsigned char random[pqsig::SIGN_RANDOM_SIZE];
    GetStrongRandBytes(random);
    const bool ok{pqsig::SignTyped(key_type, seckey, /*state=*/std::nullopt, random, sighash, sig)};
    memory_cleanse(random, sizeof(random));
    return ok;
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

std::optional<PQAddressType> PQScriptPubKeyMan::TypeOfScript(const CScript& script) const
{
    LOCK(m_wallet_mutex);
    const auto it = m_scripts.find(script);
    if (it == m_scripts.end()) return std::nullopt;
    return it->second.first;
}

std::vector<std::string> PQScriptPubKeyMan::Warnings() const
{
    LOCK(m_wallet_mutex);
    std::vector<std::string> out;
    if (m_meta) {
        if (bilingual_str why; !MayMakeAddresses(why)) out.push_back(why.original);
    }
    return out;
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

void PQScriptPubKeyMan::SetAvoidMlDsa(bool avoid)
{
    LOCK(m_wallet_mutex);
    m_avoid_mldsa = avoid;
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
    for (const auto& [id, entry] : m_entries) {
        AddressInfo info;
        info.type = id.first;
        info.index = id.second;
        info.script = entry.script;
        const auto next_it = m_next_index.find(id.first);
        info.handed_out = next_it != m_next_index.end() && id.second < next_it->second;
        out.push_back(std::move(info));
    }
    return out;
}

} // namespace wallet
