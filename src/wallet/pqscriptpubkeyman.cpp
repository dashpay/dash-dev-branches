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
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <util/translation.h>
#include <wallet/walletdb.h>

#include <algorithm>
#include <cstdio>
#include <limits>
#include <utility>

namespace wallet {
namespace {
constexpr uint8_t ROLE_SHRINCS{1};
constexpr uint8_t ROLE_SLHDSA{2};
constexpr uint8_t ROLE_ECDSA{3};

const std::string KEY_DERIVATION_TAG{"DashPQ/key"};
const std::string ROOT_DERIVATION_TAG{"DashPQ/root"};
const std::string SEED_ID_TAG{"DashPQ/seedid"};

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

constexpr uint64_t SHRINCS_CAPACITY{uint64_t{PQ_WALLET_SHRINCS_DEPTH} + 1};

/**
 * The counterpart of a wallet's permit outside the wallet file: one small file per permit,
 * named after the permit and holding its token. Wallets of one process may share a
 * directory, and two of them may be copies of each other, so reading, comparing and
 * replacing a token happens under one lock.
 */
GlobalMutex g_permit_file_mutex;

fs::path PermitFilePath(const fs::path& dir, const uint256& id)
{
    return dir / fs::u8path(id.GetHex() + ".permit");
}

std::optional<uint256> ReadPermitFile(const fs::path& dir, const uint256& id) EXCLUSIVE_LOCKS_REQUIRED(g_permit_file_mutex)
{
    FILE* file{fsbridge::fopen(PermitFilePath(dir, id), "rb")};
    if (!file) return std::nullopt;
    char hex[65]{};
    const size_t read{std::fread(hex, 1, 64, file)};
    std::fclose(file);
    if (read != 64 || !IsHex(std::string{hex, 64})) return std::nullopt;
    return uint256S(std::string{hex, 64});
}

bool WritePermitFile(const fs::path& dir, const uint256& id, const uint256& token) EXCLUSIVE_LOCKS_REQUIRED(g_permit_file_mutex)
{
    // On disk before it is relied on, and whole or not at all
    try {
        if (!TryCreateDirectories(dir) && !fs::is_directory(dir)) return false;
    } catch (const fs::filesystem_error&) {
        return false;
    }
    const fs::path path{PermitFilePath(dir, id)};
    const fs::path tmp{path + ".new"};
    FILE* file{fsbridge::fopen(tmp, "wb")};
    if (!file) return false;
    const std::string hex{token.GetHex()};
    bool ok{std::fwrite(hex.data(), 1, hex.size(), file) == hex.size()};
    ok = ok && FileCommit(file);
    std::fclose(file);
    if (!ok || !RenameOver(tmp, path)) {
        std::error_code ignored;
        fs::remove(tmp, ignored);
        return false;
    }
    DirectoryCommit(dir);
    return true;
}

uint256 RandomToken()
{
    uint256 token;
    GetStrongRandBytes(token);
    return token;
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

PQScriptPubKeyMan::PQScriptPubKeyMan(WalletStorage& storage, RecursiveMutex& wallet_mutex, SeedFn seed, LegacyBranchFn legacy_branch, uint32_t coin_type,
                                     unsigned int keypool_size, fs::path permit_dir)
    : ScriptPubKeyMan{storage}, m_wallet_mutex{wallet_mutex}, m_seed{std::move(seed)}, m_legacy_branch{std::move(legacy_branch)}, m_coin_type{coin_type},
      m_keypool_size{keypool_size}, m_permit_dir{std::move(permit_dir)}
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
    // Told once in a session: an earlier or unknown scheme, and records of a seed the wallet does not hold
    if (bilingual_str why; !MayMakeAddresses(why) && !std::exchange(m_scheme_warned, true)) {
        LogPrintf("PQScriptPubKeyMan: %s\n", why.original);
        m_alerts.push_back(why.original);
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
    if (!entry.record.shrincs.empty()) NameKey(id, entry.record.shrincs);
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

void PQScriptPubKeyMan::LoadState(PQAddressType type, uint32_t index, const PQKeyState& state)
{
    LOCK(m_wallet_mutex);
    if (index > PQ_MAX_KEY_INDEX) return;
    PQKeyState& loaded{m_states[{type, index}]};
    loaded = state;
    // No version writes more than a key has states. A larger number says "none left" and no
    // more, and is taken as that: the key signs without a state, the numbers of all keys add
    // up without wrapping around, and a permit that was written for another sum does not
    // match. A file that is damaged so stays one its coins can be moved from.
    loaded.next = std::min(loaded.next, SHRINCS_CAPACITY);
}

void PQScriptPubKeyMan::LoadNextIndex(PQAddressType type, uint32_t next)
{
    LOCK(m_wallet_mutex);
    // (one past the last index says that none is left)
    m_next_index[type] = std::min(next, PQ_MAX_KEY_INDEX + 1);
}

void PQScriptPubKeyMan::LoadUsedState(PQAddressType type, uint32_t index, uint64_t state, const PQUsedState& used)
{
    LOCK(m_wallet_mutex);
    if (index > PQ_MAX_KEY_INDEX) return;
    m_used[{type, index}][state] = used;
}

void PQScriptPubKeyMan::LoadMeta(const PQMeta& meta)
{
    LOCK(m_wallet_mutex);
    m_meta = meta;
}

void PQScriptPubKeyMan::LoadStatefulPermit(const PQStatefulPermit& permit)
{
    LOCK(m_wallet_mutex);
    m_permit = permit;
}

void PQScriptPubKeyMan::LoadStatefulEnded(const PQStatefulEnded& ended)
{
    LOCK(m_wallet_mutex);
    m_ended = ended;
}

void PQScriptPubKeyMan::FinishLoad(bool is_copy)
{
    LOCK(m_wallet_mutex);
    // Nothing is written here: the load may still be refused. Nothing signs statefully before
    // CommitLoad() has compared the permit either.
    m_load_is_copy = is_copy;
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
    // The keys that the file held are named to the node now, in one call: until here the
    // load could still be refused, and a wallet that is not loaded names nothing
    bool recorded{SendNames()};
    if (m_load_is_copy) {
        // This file is a copy made by backupwallet, or the wallet stopped while making one. The
        // original may have signed since, or may sign with keys this copy has not made yet.
        LogPrintf("PQScriptPubKeyMan: this wallet file is a backup copy\n");
        recorded &= EndStateful("this wallet file is a copy made by backupwallet", /*another_signer=*/false, /*superseded=*/true);
        // The mark goes last: if a write failed, this session is stateless all the same, and
        // the next load finds the mark and tries again.
        recorded = recorded && WalletBatch(m_storage.GetDatabase()).ErasePQBackupMarker();
    } else if (m_ended && m_permit) {
        // A write failed when the permission ended. It ended.
        recorded &= EndStateful(m_ended->reason, m_ended->another_signer, m_ended->superseded);
    } else if (!m_permit) {
        // No permission: whatever states are left were given to another file. They are used up,
        // so that nothing in this file ever takes one.
        WalletBatch batch(m_storage.GetDatabase());
        for (auto& [id, state] : m_states) {
            if (state.next >= SHRINCS_CAPACITY) continue;
            state.next = SHRINCS_CAPACITY;
            recorded &= batch.WritePQState(static_cast<uint8_t>(id.first), id.second, state);
        }
    }
    VerifyPermit();
    RecordScheme();
    if (m_permit) {
        // Keys with states left whose records a version without the scan rule wrote: when
        // they were made is not on record, so they wait like keys that were made late, for a
        // scan from the block of the permission (which such a version did not record either:
        // from the first block) to the block the wallet is at now.
        const auto position{m_chain_position ? m_chain_position() : std::nullopt};
        WalletBatch batch(m_storage.GetDatabase());
        for (auto& [id, state] : m_states) {
            if (!std::exchange(state.before_scan_rule, false) || state.next >= SHRINCS_CAPACITY || state.scan_to >= 0) continue;
            state.scan_to = position ? std::max(position->first, 0) : 0;
            state.scan_to_hash = position ? position->second : uint256{};
            state.made_at_unknown = true;
            recorded &= batch.WritePQState(static_cast<uint8_t>(id.first), id.second, state);
        }
    }
    return recorded;
}

void PQScriptPubKeyMan::SetCaughtUpCheck(std::function<bool()> caught_up)
{
    LOCK(m_wallet_mutex);
    m_caught_up = std::move(caught_up);
}

void PQScriptPubKeyMan::SetWaitingReason(std::function<std::string()> waiting_reason)
{
    LOCK(m_wallet_mutex);
    m_waiting_reason = std::move(waiting_reason);
}

std::string PQScriptPubKeyMan::StatefulWaitingReason() const
{
    LOCK(m_wallet_mutex);
    if (!IsStatefulAllowed()) return {};
    if (m_names_not_recorded) return "the node could not record the keys of this wallet";
    if (CaughtUp()) return {};
    std::string reason{m_waiting_reason ? m_waiting_reason() : std::string{}};
    return reason.empty() ? "the wallet has not caught up with the chain" : reason;
}

bool PQScriptPubKeyMan::CaughtUp() const
{
    // One answer for a transaction that is sized and then signed: a header that arrives in
    // between must not make the signature larger than the size its fee was worked out for
    if (m_caught_up_in_estimate) return *m_caught_up_in_estimate;
    return !m_caught_up || m_caught_up();
}

uint64_t PQScriptPubKeyMan::StatesTaken() const
{
    uint64_t taken{0};
    for (const auto& [id, state] : m_states) taken += state.next;
    return taken;
}

void PQScriptPubKeyMan::SetSeedGeneratedHere(const uint256& seed_id)
{
    LOCK(m_wallet_mutex);
    m_seed_generated_here = seed_id;
}

void PQScriptPubKeyMan::VerifyPermit()
{
    LOCK(m_wallet_mutex);
    if (!m_permit || m_permit_verified) return;
    std::optional<std::string> failure;
    bool superseded{true};
    {
        LOCK(g_permit_file_mutex);
        const auto outside{ReadPermitFile(m_permit_dir, m_permit->id)};
        // Loading replaces the token as a signature does. Of several copies of one file, the
        // first to be loaded is the one that goes on; the others no longer match.
        PQStatefulPermit replaced{*m_permit};
        replaced.token = RandomToken();
        replaced.states_taken = StatesTaken();
        if (!outside) {
            failure = "there is no permit for this wallet file outside it: the file was copied or moved here from elsewhere";
        } else if (*outside != m_permit->token) {
            failure = "the permit outside the wallet file does not match: this file is a copy, or was restored from one, or another copy of it was used";
        } else if (m_permit->states_taken != StatesTaken()) {
            // The newest permit with states that are not the newest: a copy of the file made
            // while a signature was being recorded. Its states may have been signed with.
            failure = "the states in the wallet file are not the ones its permit was written with: the file was copied while it was being written";
        } else if (!WalletBatch(m_storage.GetDatabase()).WritePQStatefulPermit(replaced) ||
                   !WritePermitFile(m_permit_dir, replaced.id, replaced.token)) {
            failure = "the permit could not be replaced when the wallet was loaded";
            superseded = false;
        } else {
            m_permit = replaced;
            m_permit_verified = true;
        }
    }
    if (failure) EndStateful(*failure, /*another_signer=*/false, superseded);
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
    // A key made without the permission to sign statefully starts used up, and stays so.
    const KeyId id{type, index};
    PQKeyState initial;
    if (!IsStatefulAllowed()) {
        initial.next = SHRINCS_CAPACITY;
    } else if (m_chain_position) {
        // Another copy of this wallet, which the permission exists to find, may have made this
        // key before and signed with it in a block this wallet went through without knowing the
        // script. That cannot be so only while the wallet is still at the block of the
        // permission. Otherwise the key signs stateless until a scan from that block on has
        // covered its script (NoteScanned).
        const auto position{m_chain_position()};
        if (!position || position->first != m_permit->birth_height || position->second != m_permit->birth_hash) {
            initial.scan_to = position ? std::max(position->first, 0) : 0;
            if (position) initial.scan_to_hash = position->second;
        }
    }
    if (!batch.WritePQKey(static_cast<uint8_t>(type), index, entry.record)) return false;
    if (HasShrincs(type) && !batch.WritePQState(static_cast<uint8_t>(type), index, initial)) return false;
    if (HasShrincs(type)) m_states[id] = initial;
    if (HasShrincs(type) && m_permit && initial.next != 0) {
        // The permit names the sum of the states. A failure between the two writes leaves
        // them apart, which ends stateful signing at the next load.
        PQStatefulPermit updated{*m_permit};
        updated.states_taken = StatesTaken();
        if (!batch.WritePQStatefulPermit(updated)) return false;
        m_permit = updated;
    }
    IndexEntry(id, entry);
    m_storage.TopUpCallback({entry.script}, this);
    m_entries[id] = std::move(entry);
    return true;
}

bool PQScriptPubKeyMan::TopUpType(PQAddressType type, unsigned int count, bilingual_str& error)
{
    LOCK(m_wallet_mutex);
    if (ReadyCount(type) >= count) {
        // (the keys are there. If the node has not taken their names yet, it is told again,
        // and nothing is handed out while it has not)
        if (m_load_committed && !SendNames()) {
            error = _("The node could not record the keys of this wallet: no post-quantum address is handed out");
            return false;
        }
        return true;
    }
    // While a wallet file is being loaded nothing is written for it, and whether the keys it
    // makes may sign statefully is not settled. The wallet tops up when the load has gone through.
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
    if (m_permit && m_permit->seed_id != m_meta->seed_id) {
        // The wallet's seed was replaced after the permission was given (importdescriptors).
        // Whoever has that seed elsewhere may be signing with it.
        EndStateful("the wallet's seed is not the one stateful signing was turned on for", /*another_signer=*/false);
    }
    // No key is made by a scheme other than the current one, and none in a wallet that has keys of another
    if (!MayMakeAddresses(error)) return false;
    WalletBatch batch(m_storage.GetDatabase());
    const uint32_t next{m_next_index.count(type) ? m_next_index[type] : 0};
    m_names_held_back = true;
    for (uint32_t index = next; ReadyCount(type) < count; ++index) {
        if (index > PQ_MAX_KEY_INDEX) {
            error = _("This wallet has made every post-quantum address of this type that it can");
            (void)SendNames();
            return false;
        }
        if (m_entries.count({type, index})) continue;
        if (!GenerateKey(batch, type, index, error)) {
            if (error.empty()) error = _("Failed to generate a post-quantum key");
            (void)SendNames();
            return false;
        }
    }
    if (!SendNames()) {
        error = _("The node could not record the keys of this wallet: no post-quantum address is handed out");
        return false;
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
    // No address while the node has not got every key of the wallet by name: the one that
    // is ready may be among those it did not take. (It is told again here.)
    if (m_load_committed && !SendNames()) {
        return util::Error{_("The node could not record the keys of this wallet: no post-quantum address is handed out")};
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
    if (m_permit) {
        EndStateful(strprintf("%s address %u received coins before this wallet handed it out: another wallet holds this seed", FormatPQAddressType(type), index),
                    /*another_signer=*/true);
    }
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
    return it->second.leaves;
}

std::optional<uint64_t> PQScriptPubKeyMan::NextStatefulCounter(const KeyId& id) const
{
    if (!IsStatefulAllowed()) return std::nullopt;
    // The keys are those of the seed the records are bound to, and the permission is for one seed
    if (!m_meta || m_meta->seed_id != m_permit->seed_id) return std::nullopt;
    // A wallet that has not seen the whole chain may not have seen its own signatures
    if (!CaughtUp()) return std::nullopt;
    // A node that has not got the wallet's keys by name records nothing under them
    if (m_names_not_recorded) return std::nullopt;
    const auto it = m_states.find(id);
    if (it == m_states.end() || it->second.reused) return std::nullopt;
    if (it->second.next >= SHRINCS_CAPACITY) return std::nullopt;
    // Made after the permission, and the chain since then was not looked at for its script yet
    if (it->second.scan_to >= 0) return std::nullopt;
    return it->second.next;
}

size_t PQScriptPubKeyMan::SignatureSize(Span<const unsigned char> typed_pubkey) const
{
    LOCK(m_wallet_mutex);
    const auto it = m_typed_keys.find(pqsig::TypedPubKey{typed_pubkey.begin(), typed_pubkey.end()});
    if (it == m_typed_keys.end()) return 0;
    if (typed_pubkey[0] == pqsig::KEY_TYPE_SLHDSA_SHA2_128S) return pqsig::SLHDSA_SIG_SIZE;
    // A stateful signature grows with the state it uses. Each input of a transaction that
    // spends from this key signs with the next state, and a signature made past the last
    // state is stateless. Fees are worked out from this size, so it must not be too small.
    std::optional<uint64_t> state{NextStatefulCounter(it->second)};
    if (state) {
        // Where the transaction is signed before anything else can take a state, the state of
        // each input is known. Elsewhere a few states are allowed for what may sign in between.
        if (m_size_estimates.empty() || !m_size_estimate_exact) *state += PQ_SIGNATURE_SIZE_STATE_HEADROOM;
        if (!m_size_estimates.empty()) *state += m_size_estimates.back()[it->second]++;
        if (*state >= SHRINCS_CAPACITY) state.reset();
    }
    return shrincs::SignatureSize(shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH, state);
}

void PQScriptPubKeyMan::BeginSizeEstimate(bool exact)
{
    LOCK(m_wallet_mutex);
    if (m_size_estimates.empty()) {
        m_size_estimate_exact = exact;
        m_caught_up_in_estimate = !m_caught_up || m_caught_up();
    }
    if (m_size_estimates.empty() && IsStatefulAllowed()) {
        // Sizes are worked out for stateful signatures only while the permit outside the
        // wallet file still matches. If it does not, signing would find out and sign stateless,
        // ten times the size, for a fee worked out for the small one.
        const bool matches{WITH_LOCK(g_permit_file_mutex, return ReadPermitFile(m_permit_dir, m_permit->id) == m_permit->token)};
        if (!matches) {
            EndStateful("the permit outside the wallet file no longer matches: another copy of this wallet file was used", /*another_signer=*/false,
                        /*superseded=*/true);
        }
    }
    m_size_estimates.emplace_back();
}

bool PQScriptPubKeyMan::NoteSweepFailure(const std::string& reason)
{
    LOCK(m_wallet_mutex);
    m_sweep_retry_after = GetTime<std::chrono::seconds>() + PQ_SWEEP_RETRY_INTERVAL;
    if (m_sweep_failure == reason) return false;
    m_sweep_failure = reason;
    return true;
}

bool PQScriptPubKeyMan::SweepIsWaiting() const
{
    LOCK(m_wallet_mutex);
    return GetTime<std::chrono::seconds>() < m_sweep_retry_after;
}

void PQScriptPubKeyMan::EndSizeEstimate()
{
    LOCK(m_wallet_mutex);
    if (!m_size_estimates.empty()) m_size_estimates.pop_back();
    if (m_size_estimates.empty()) m_caught_up_in_estimate.reset();
}

std::optional<uint64_t> PQScriptPubKeyMan::TakeState(const KeyId& id, const uint256& message, bool& failed) const
{
    failed = false;
    // A message this wallet signed before is signed again with the state it was signed with:
    // the signature is the same one, and no state is spent on it.
    if (IsStatefulAllowed()) {
        if (const auto used_it = m_used.find(id); used_it != m_used.end()) {
            for (const auto& [used_state, used] : used_it->second) {
                if (used.kind == PQUsedState::SIGNED_HERE && used.hash == message) return used_state;
            }
        }
    }
    const std::optional<uint64_t> state{NextStatefulCounter(id)};
    if (!state) return std::nullopt;

    std::optional<std::string> ended;
    bool superseded{false};
    {
        LOCK(g_permit_file_mutex);
        // The file outside the wallet has the last word. It is read each time: a copy of this
        // wallet file that is loaded elsewhere in this node replaces it.
        const auto outside{ReadPermitFile(m_permit_dir, m_permit->id)};
        if (!outside || *outside != m_permit->token) {
            ended = "the permit outside the wallet file no longer matches: another copy of this wallet file was used";
            superseded = true;
        } else {
            // The state, the message it signs and the next token go to disk together, before
            // the signature exists. If that fails nothing is signed. If anything fails after
            // it, the state is never used, which is safe.
            PQKeyState updated{m_states.at(id)};
            updated.next = *state + 1;
            const PQUsedState used{PQUsedState::SIGNED_HERE, message};
            PQStatefulPermit replaced{*m_permit};
            replaced.token = RandomToken();
            replaced.states_taken = StatesTaken() + 1;
            const bool written{RunWithinTxn(m_storage.GetDatabase(), "post-quantum signature state", [&](WalletBatch& batch) {
                return batch.WritePQState(static_cast<uint8_t>(id.first), id.second, updated) &&
                       batch.WritePQUsedState(static_cast<uint8_t>(id.first), id.second, *state, used) &&
                       batch.WritePQStatefulPermit(replaced);
            })};
            if (!written) {
                LogPrintf("PQScriptPubKeyMan: could not record the SHRINCS state of %s address %u, not signing\n", FormatPQAddressType(id.first), id.second);
                failed = true;
                return std::nullopt;
            }
            m_states[id] = updated;
            m_used[id][*state] = used;
            m_permit = replaced;
            if (!WritePermitFile(m_permit_dir, replaced.id, replaced.token)) {
                ended = "the permit outside the wallet file could not be replaced";
            }
        }
    }
    if (ended) {
        EndStateful(*ended, /*another_signer=*/false, superseded);
        return std::nullopt;
    }
    return state;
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

    std::optional<uint64_t> state;
    if (key_type == pqsig::KEY_TYPE_SHRINCS) {
        bool failed;
        state = TakeState(id, sighash, failed);
        if (failed) return false;
    }

    unsigned char random[16];
    GetStrongRandBytes(random);
    if (!pqsig::SignTyped(key_type, seckey, state, random, sighash, sig)) return false;
    if (state) m_own_signature_ids[{id, *state}] = pqsig::SignatureId(sig);
    return true;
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
    const pqsig::TypedPubKey& pubkey{m_entries.at(id).record.shrincs};
    if (pubkey.empty()) return;

    // The spend is valid, so a script element of the size of a stateful SHRINCS signature is
    // one, made with this address's key: the leaf scripts of our addresses check nothing else
    // of that size.
    for (const auto& element : PushedElements(script_sig)) {
        if (element.size() < shrincs::STATEFUL_SIG_SIZE_MIN + 1 || element.size() > shrincs::STATEFUL_SIG_SIZE_MAX + 1) continue;
        const Span<const unsigned char> signature{Span{element}.first(element.size() - 1)};
        const auto state = shrincs::StateCounterFromSignature(signature, shrincs::SHAPE_UNBALANCED, PQ_WALLET_SHRINCS_DEPTH);
        if (!state) continue;
        NoteSignature(batch, id, *state, signature, pqsig::SignatureId(signature));
    }
}

bool PQScriptPubKeyMan::ObserveVerifiedSignature(const pqsig::LedgerEntry& seen)
{
    LOCK(m_wallet_mutex);
    if (!m_load_committed) return false;
    const auto it = m_typed_keys.find(seen.pubkey);
    if (it == m_typed_keys.end()) return false;
    const KeyId id{it->second};
    if (m_entries.at(id).record.shrincs != seen.pubkey) return false;
    // Of a key that is known to have signed twice there is nothing more to learn
    if (const auto state_it = m_states.find(id); state_it != m_states.end() && state_it->second.reused) return true;
    // What this wallet signed, or has seen before, costs a comparison and nothing is written
    if (const auto used_it = m_used.find(id); used_it != m_used.end()) {
        const auto state_it = used_it->second.find(seen.state);
        if (state_it != used_it->second.end()) {
            const PQUsedState& used{state_it->second};
            if (used.kind == PQUsedState::SIGNED_HERE && used.hash == seen.message) return true;
            if (used.kind == PQUsedState::SEEN && used.hash == seen.signature_id) return true;
        }
    }
    WalletBatch batch(m_storage.GetDatabase());
    NoteSignature(batch, id, seen.state, {}, seen.signature_id, &seen.message);
    return true;
}

void PQScriptPubKeyMan::NoteSignature(WalletBatch& batch, const KeyId& id, uint64_t state, Span<const unsigned char> signature, const uint256& signature_id,
                                      const uint256* verified_message)
{
    const pqsig::TypedPubKey& pubkey{m_entries.at(id).record.shrincs};
    auto& known{m_used[id]};
    const auto used_it = known.find(state);
    if (used_it == known.end()) {
        // Not ours: every state this wallet signs with is recorded first.
        const PQUsedState seen{PQUsedState::SEEN, signature_id};
        known[state] = seen;
        batch.WritePQUsedState(static_cast<uint8_t>(id.first), id.second, state, seen);
        LogPrintf("PQScriptPubKeyMan: a spend of %s address %u is signed with SHRINCS state %u, which this wallet did not use\n",
                  FormatPQAddressType(id.first), id.second, state);
        // For a file that holds the permission, or held it until stateful signing ended in it,
        // nobody else should be signing with a state. For any other this is what is expected:
        // a wallet restored from the seed sees the signatures of the wallet it was restored
        // from, and a copy of a wallet file those of the file that went on.
        if (HeldPermission()) {
            if (m_permit || !m_ended->another_signer) {
                EndStateful(strprintf("a spend of %s address %u is signed with SHRINCS state %u, which this wallet did not use: another wallet signs with this seed",
                                      FormatPQAddressType(id.first), id.second, state), /*another_signer=*/true);
            }
            MarkSignedKeysReused(batch);
        }
        return;
    }
    bool same;
    if (used_it->second.kind == PQUsedState::SIGNED_HERE && verified_message != nullptr) {
        // On record is the message this wallet signed with the state, and a node has verified
        // the signature for the message it gives: the two are compared.
        same = used_it->second.hash == *verified_message;
    } else if (used_it->second.kind == PQUsedState::SIGNED_HERE) {
        // The signature is of a spend that a block or the mempool holds, and the wallet made
        // it or not. The one it made is known by its name from the signing, or from the first
        // time it was seen: a signature with another name is verified for the message, once.
        const auto own_it = m_own_signature_ids.find({id, state});
        same = own_it != m_own_signature_ids.end() && own_it->second == signature_id;
        if (!same) {
            same = pqsig::ShrincsVerify(used_it->second.hash, signature, Span{pubkey}.subspan(1));
            if (same) m_own_signature_ids[{id, state}] = signature_id;
        }
    } else {
        same = used_it->second.hash == signature_id;
    }
    if (!same) {
        MarkReused(batch, id, state);
        MarkSignedKeysReused(batch);
    }
}

bool PQScriptPubKeyMan::SetReused(WalletBatch& batch, const KeyId& id, const std::string& message)
{
    PQKeyState& key_state{m_states[id]};
    if (key_state.reused) return false;
    key_state.reused = true;
    key_state.next = SHRINCS_CAPACITY;
    batch.WritePQState(static_cast<uint8_t>(id.first), id.second, key_state);
    LogPrintf("PQScriptPubKeyMan: %s\n", message);
    m_alerts.push_back(message);
    // There is nothing more to learn of this key
    if (const auto entry_it = m_entries.find(id); entry_it != m_entries.end() && m_key_namer && m_named_keys.erase(entry_it->second.record.shrincs) > 0) {
        m_key_namer({entry_it->second.record.shrincs}, /*name=*/false);
    }
    return true;
}

void PQScriptPubKeyMan::MarkReused(WalletBatch& batch, const KeyId& id, uint64_t state)
{
    CTxDestination dest;
    ExtractDestination(m_entries.at(id).script, dest);
    SetReused(batch, id, strprintf("Two different messages were signed with SHRINCS state %u of %s: whoever saw both signatures can forge more and take the coins at that address. They have to move to another address now.",
                                   state, EncodeDestination(dest)));
    EndStateful(strprintf("SHRINCS state %u of %s address %u signed two different messages: another wallet signs with this seed and these states",
                          state, FormatPQAddressType(id.first), id.second), /*another_signer=*/true);
}

void PQScriptPubKeyMan::MarkSignedKeysReused(WalletBatch& batch)
{
    // A stateful signature that this wallet did not make shows a second signer that takes
    // states as this wallet does: a copy of it. Which of this wallet's signatures the copy was
    // made before is not known, so every state this wallet signed with may have signed another
    // message there, whichever key the signature that was seen belongs to. Once is enough:
    // stateful signing has ended by now, and no state is taken after that.
    if (std::exchange(m_signed_keys_marked, true)) return;
    for (const auto& [id, states] : m_used) {
        const bool signed_here{std::any_of(states.begin(), states.end(), [](const auto& used) { return used.second.kind == PQUsedState::SIGNED_HERE; })};
        const auto entry_it = m_entries.find(id);
        if (!signed_here || entry_it == m_entries.end()) continue;
        CTxDestination dest;
        ExtractDestination(entry_it->second.script, dest);
        SetReused(batch, id, strprintf("Another wallet signs with this wallet's seed and states, and this wallet signed with the SHRINCS key of %s: one of its states may have signed two different messages, and whoever saw both signatures can forge more and take the coins at that address. They have to move to another address now.",
                                       EncodeDestination(dest)));
    }
}

bool PQScriptPubKeyMan::HeldPermission() const
{
    return m_ended ? !m_ended->superseded : m_permit.has_value();
}

bool PQScriptPubKeyMan::EndStateful(const std::string& reason, bool another_signer, bool superseded) const
{
    LOCK(m_wallet_mutex);
    const bool was_allowed{m_permit.has_value()};
    const bool was_holder{m_permit_verified};
    const std::optional<PQStatefulPermit> permit{m_permit};
    // In memory first: whatever happens to the writes, this session does not sign statefully
    // again. The states are used up too, so that nothing that goes wrong later can reuse one.
    m_permit.reset();
    m_permit_verified = false;
    if (!m_ended) {
        m_ended = PQStatefulEnded{reason, another_signer, superseded};
    } else if (another_signer) {
        m_ended->another_signer = true;
    }
    for (auto& [id, state] : m_states) state.next = SHRINCS_CAPACITY;
    if (was_allowed) {
        const std::string message{strprintf("SHRINCS keys of this wallet sign on the stateless path from now on: %s", reason)};
        LogPrintf("PQScriptPubKeyMan: %s\n", message);
        m_alerts.push_back(message);
    }

    // Outside the wallet file first: once the token there is gone, the permit in the file is
    // worth nothing, whether or not the file can be written. Only the wallet that holds the
    // permission does this. A copy of its file that gives up must leave it alone.
    if (permit && was_holder) {
        LOCK(g_permit_file_mutex);
        if (const auto outside{ReadPermitFile(m_permit_dir, permit->id)}; outside && *outside == permit->token) {
            WritePermitFile(m_permit_dir, permit->id, RandomToken());
        }
    }
    const bool recorded{RunWithinTxn(m_storage.GetDatabase(), "end of stateful post-quantum signing", [&](WalletBatch& batch) {
        bool ok{batch.WritePQStatefulEnded(*m_ended) && batch.ErasePQStatefulPermit()};
        for (const auto& [id, state] : m_states) {
            ok = ok && batch.WritePQState(static_cast<uint8_t>(id.first), id.second, state);
        }
        return ok;
    })};
    if (!recorded) LogPrintf("PQScriptPubKeyMan: could not record that in the wallet database; it holds for this session\n");
    return recorded;
}

bool PQScriptPubKeyMan::IsStatefulAllowed() const
{
    LOCK(m_wallet_mutex);
    return m_permit.has_value() && m_permit_verified && !m_ended;
}

bool PQScriptPubKeyMan::HasStatefulPermit() const
{
    LOCK(m_wallet_mutex);
    return m_permit.has_value();
}

std::optional<PQStatefulEnded> PQScriptPubKeyMan::GetStatefulEnded() const
{
    LOCK(m_wallet_mutex);
    return m_ended;
}

util::Result<void> PQScriptPubKeyMan::EnableStateful(const std::string& promise)
{
    LOCK(m_wallet_mutex);
    if (IsStatefulAllowed()) return {};
    if (m_ended) {
        return util::Error{strprintf(_("Stateful signing ended in this wallet and cannot start again (%s). To sign statefully, make a new wallet and move the coins."), m_ended->reason)};
    }
    if (m_permit) {
        return util::Error{_("This wallet's permit to sign statefully has not been checked against the one outside the wallet file")};
    }
    // The states of a key are safe only if nobody else can derive the key. That is known of a
    // seed at one moment: when this wallet has just made it.
    const auto seed_id{SeedId()};
    if (!seed_id) {
        return util::Error{_("Post-quantum addresses derive from the wallet's mnemonic: the wallet must be unlocked, and must be a descriptor wallet that holds its mnemonic")};
    }
    if (!m_seed_generated_here || *m_seed_generated_here != *seed_id) {
        return util::Error{_("Stateful signing can only be turned on for a wallet in the session that created it with a new seed: a wallet that was loaded from a file, restored, or created from an existing seed cannot know that it is the only one")};
    }
    if (m_meta && m_meta->seed_id != *seed_id) {
        return util::Error{_("The post-quantum addresses of this wallet belong to another seed")};
    }
    if (promise != PQ_STATEFUL_PROMISE) {
        return util::Error{strprintf(_("To turn stateful signing on, confirm with these words: \"%s\""), PQ_STATEFUL_PROMISE)};
    }
    LOCK(g_permit_file_mutex);
    PQStatefulPermit permit;
    permit.id = RandomToken();
    permit.token = RandomToken();
    permit.seed_id = *seed_id;
    permit.states_taken = StatesTaken();
    // No copy of the permission is older than this block (KeysWaitingForScan)
    if (const auto position{m_chain_position ? m_chain_position() : std::nullopt}) {
        permit.birth_height = position->first;
        permit.birth_hash = position->second;
    }
    if (!WalletBatch(m_storage.GetDatabase()).WritePQStatefulPermit(permit)) {
        return util::Error{_("Failed to write to the wallet database")};
    }
    if (!WritePermitFile(m_permit_dir, permit.id, permit.token)) {
        WalletBatch(m_storage.GetDatabase()).ErasePQStatefulPermit();
        return util::Error{strprintf(_("Failed to write to %s"), fs::PathToString(m_permit_dir))};
    }
    m_permit = permit;
    m_permit_verified = true;
    LogPrintf("PQScriptPubKeyMan: stateful SHRINCS signing is on for the keys this wallet makes from now on\n");
    return {};
}

void PQScriptPubKeyMan::DisableStateful()
{
    LOCK(m_wallet_mutex);
    // A wallet that was never told to sign statefully has nothing to end, and nothing to record
    if (!m_permit) return;
    EndStateful("turned off with pqsetstateful", /*another_signer=*/false);
}

bool PQScriptPubKeyMan::IsStatefulWaiting() const
{
    LOCK(m_wallet_mutex);
    return IsStatefulAllowed() && (!CaughtUp() || m_names_not_recorded);
}

std::vector<CScript> PQScriptPubKeyMan::ReusedScripts() const
{
    LOCK(m_wallet_mutex);
    std::vector<CScript> out;
    for (const auto& [id, state] : m_states) {
        if (!state.reused) continue;
        if (const auto it = m_entries.find(id); it != m_entries.end()) out.push_back(it->second.script);
    }
    return out;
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
    for (const CScript& script : ReusedScripts()) {
        CTxDestination dest;
        ExtractDestination(script, dest);
        out.push_back(strprintf("The SHRINCS key of %s signed two different messages with one state, or another wallet signs with it and may have made it do so. Coins at that address can be taken by whoever saw both signatures: do not use the address, and move what is there (pqsweepreused).", EncodeDestination(dest)));
    }
    if (m_ended && m_ended->another_signer) {
        out.push_back(strprintf("Another wallet signs with this wallet's seed (%s).", m_ended->reason));
    }
    if (m_meta) {
        if (bilingual_str why; !MayMakeAddresses(why)) out.push_back(why.original);
    }
    const auto lacking{ScanLacksBlocks()};
    if (lacking) {
        out.push_back(strprintf("%u post-quantum addresses were made after stateful signing was turned on and sign on the stateless path, which is safe and costs larger signatures: the wallet has to look through the chain since then for them, and this node has pruned block %d, which may pay one of them. Load the wallet in a node that has the blocks from %d on, or keep to the stateless path.",
                                lacking->first, lacking->second, ScanStart()));
    }
    if (const size_t waiting{KeysWaitingForScan().size() - (lacking ? lacking->first : 0)}; waiting > 0) {
        out.push_back(strprintf("%zu post-quantum addresses were made after stateful signing was turned on and sign on the stateless path until the wallet has looked through the chain since then for them: another copy of this wallet could have used them first. With -blockfilterindex the wallet does that when it is loaded; otherwise run rescanblockchain from the height that pqgetwalletinfo gives as stateful_scan_from.",
                                waiting));
    }
    if (const std::string waiting{StatefulWaitingReason()}; !waiting.empty()) {
        out.push_back(strprintf("SHRINCS keys sign on the stateless path until this wallet has caught up with the chain (%s): it may not have seen every signature made with its keys.", waiting));
    }
    return out;
}

std::vector<std::string> PQScriptPubKeyMan::TakeAlerts()
{
    LOCK(m_wallet_mutex);
    return std::exchange(m_alerts, {});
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
    for (const auto& [id, entry] : m_entries) {
        AddressInfo info;
        info.type = id.first;
        info.index = id.second;
        info.script = entry.script;
        const auto next_it = m_next_index.find(id.first);
        info.handed_out = next_it != m_next_index.end() && id.second < next_it->second;
        if (const auto state_it = m_states.find(id); state_it != m_states.end()) {
            info.state_next = state_it->second.next;
            info.reused = state_it->second.reused;
            info.waits_for_scan = state_it->second.scan_to >= 0 && state_it->second.next < SHRINCS_CAPACITY && IsStatefulAllowed();
            const auto counter = NextStatefulCounter(id);
            info.stateful_left = counter ? SHRINCS_CAPACITY - *counter : 0;
        }
        out.push_back(std::move(info));
    }
    return out;
}

void PQScriptPubKeyMan::SetKeyNamer(std::function<bool(const std::vector<pqsig::TypedPubKey>&, bool)> namer)
{
    LOCK(m_wallet_mutex);
    m_key_namer = std::move(namer);
    for (const auto& [id, entry] : m_entries) {
        if (!entry.record.shrincs.empty()) NameKey(id, entry.record.shrincs);
    }
    // (a wallet gives the namer before it reads its file, and has nothing to name yet)
    if (m_load_committed) (void)SendNames();
}

void PQScriptPubKeyMan::NameKey(const KeyId& id, const pqsig::TypedPubKey& pubkey)
{
    if (!m_key_namer) return;
    if (const auto state_it = m_states.find(id); state_it != m_states.end() && state_it->second.reused) return;
    if (!m_named_keys.insert(pubkey).second) return;
    m_names_to_send.push_back(pubkey);
    // The keys of a load and those of a top-up go to the node in one call (CommitLoad,
    // TopUpType): it writes the names of a call to its disk together. Any other at once.
    if (m_load_committed && !m_names_held_back) (void)SendNames();
}

bool PQScriptPubKeyMan::SendNames()
{
    // When the call returns true the node has the names on its disk: before a key that was
    // made is handed out, and before a key that was loaded signs with a state
    m_names_held_back = false;
    if (!m_key_namer || m_names_to_send.empty()) return !m_names_not_recorded;
    m_names_not_recorded = !m_key_namer(m_names_to_send, /*name=*/true);
    // (the ones the node did not take are sent again with the next)
    if (!m_names_not_recorded) m_names_to_send.clear();
    return !m_names_not_recorded;
}

void PQScriptPubKeyMan::UnnameKeys()
{
    LOCK(m_wallet_mutex);
    if (m_key_namer && !m_named_keys.empty()) m_key_namer({m_named_keys.begin(), m_named_keys.end()}, /*name=*/false);
    m_named_keys.clear();
    m_names_to_send.clear();
    m_key_namer = nullptr;
}

bool PQScriptPubKeyMan::IsLoadCommitted() const
{
    LOCK(m_wallet_mutex);
    return m_load_committed;
}

void PQScriptPubKeyMan::SetChainPosition(std::function<std::optional<std::pair<int, uint256>>()> position)
{
    LOCK(m_wallet_mutex);
    m_chain_position = std::move(position);
}

std::set<PQScriptPubKeyMan::KeyId> PQScriptPubKeyMan::KeysWaitingForScan() const
{
    LOCK(m_wallet_mutex);
    std::set<KeyId> out;
    if (!IsStatefulAllowed()) return out;
    for (const auto& [id, state] : m_states) {
        if (state.scan_to >= 0 && state.next < SHRINCS_CAPACITY) out.insert(id);
    }
    return out;
}

std::optional<int> PQScriptPubKeyMan::ScanFromHeight() const
{
    LOCK(m_wallet_mutex);
    if (KeysWaitingForScan().empty()) return std::nullopt;
    return ScanStart();
}

int PQScriptPubKeyMan::ScanStart() const
{
    // The block of the permission itself holds nothing of another signer. A permission of a
    // version that did not record its block may be as old as the wallet.
    if (!m_permit || m_permit->birth_height < 0) return 0;
    return m_permit->birth_height == std::numeric_limits<int32_t>::max() ? m_permit->birth_height : m_permit->birth_height + 1;
}

std::optional<std::pair<int, uint256>> PQScriptPubKeyMan::StatefulBirth() const
{
    LOCK(m_wallet_mutex);
    if (!m_permit) return std::nullopt;
    return std::pair{m_permit->birth_height, m_permit->birth_hash};
}

void PQScriptPubKeyMan::NoteScanned(const std::set<KeyId>& keys, int start_height, int end_height)
{
    LOCK(m_wallet_mutex);
    if (!IsStatefulAllowed() || keys.empty() || start_height > ScanStart()) return;
    WalletBatch batch(m_storage.GetDatabase());
    unsigned int covered{0};
    for (const KeyId& id : keys) {
        const auto it = m_states.find(id);
        // From the block after the one the key was made at, the wallet has looked for its script in every block
        if (it == m_states.end() || it->second.scan_to < 0 || end_height < it->second.scan_to) continue;
        PQKeyState updated{it->second};
        updated.scan_to = -1;
        updated.scan_to_hash.SetNull();
        updated.made_at_unknown = false;
        updated.scanned_to = -1;
        updated.scanned_to_hash.SetNull();
        updated.scan_lacks_block = -1;
        if (!batch.WritePQState(static_cast<uint8_t>(id.first), id.second, updated)) continue;
        it->second = updated;
        ++covered;
    }
    if (covered > 0) LogPrintf("PQScriptPubKeyMan: the chain from block %d on was looked through for %u addresses made after stateful signing was turned on: they sign with a state now\n", start_height, covered);
}

std::vector<PQScriptPubKeyMan::ScanNeed> PQScriptPubKeyMan::ScanNeeds(int lower, const std::function<bool(int, const uint256&)>& is_in_chain) const
{
    LOCK(m_wallet_mutex);
    std::vector<ScanNeed> out;
    if (!IsStatefulAllowed()) return out;
    // Keys made in one batch were looked for up to the same block: the chain is asked once
    std::map<std::pair<int32_t, uint256>, bool> asked;
    for (const auto& [id, state] : m_states) {
        if (state.scan_to < 0 || state.next >= SHRINCS_CAPACITY || state.scan_lacks_block >= 0) continue;
        const auto entry = m_entries.find(id);
        if (entry == m_entries.end()) continue;
        int from{lower};
        if (state.scanned_to >= 0 && state.scanned_to < std::numeric_limits<int32_t>::max()) {
            const auto [it, is_new] = asked.try_emplace({state.scanned_to, state.scanned_to_hash}, false);
            if (is_new) it->second = is_in_chain(state.scanned_to, state.scanned_to_hash);
            if (it->second) from = std::max(from, state.scanned_to + 1);
        }
        out.push_back({id, entry->second.script, from, state.scan_to});
    }
    return out;
}

void PQScriptPubKeyMan::NoteScannedFor(const std::map<KeyId, int>& from, int end_height, const uint256& end_hash)
{
    LOCK(m_wallet_mutex);
    if (!IsStatefulAllowed() || from.empty()) return;
    WalletBatch batch(m_storage.GetDatabase());
    unsigned int covered{0};
    for (const auto& [id, start_height] : from) {
        const auto it = m_states.find(id);
        if (it == m_states.end() || it->second.scan_to < 0) continue;
        // Nothing is skipped: the scan began where the one before ended or below, or, if there was none before, at the first block that counts or below
        const int64_t may_begin_at{it->second.scanned_to >= 0 ? int64_t{it->second.scanned_to} + 1 : int64_t{ScanStart()}};
        if (start_height > may_begin_at) continue;
        PQKeyState updated{it->second};
        if (end_height >= updated.scan_to) {
            updated.scan_to = -1;
            updated.scan_to_hash.SetNull();
            updated.made_at_unknown = false;
            updated.scanned_to = -1;
            updated.scanned_to_hash.SetNull();
            updated.scan_lacks_block = -1;
            ++covered;
        } else if (end_height >= start_height && (end_height > updated.scanned_to || start_height <= ScanStart())) {
            updated.scanned_to = end_height;
            updated.scanned_to_hash = end_hash;
        } else {
            continue;
        }
        if (!batch.WritePQState(static_cast<uint8_t>(id.first), id.second, updated)) {
            if (updated.scan_to < 0) --covered;
            continue;
        }
        it->second = updated;
    }
    if (covered > 0) LogPrintf("PQScriptPubKeyMan: the chain up to block %d was looked through for %u addresses made after stateful signing was turned on: they sign with a state now\n", end_height, covered);
}

void PQScriptPubKeyMan::NoteScanLacksBlock(const std::set<KeyId>& keys, int height)
{
    LOCK(m_wallet_mutex);
    unsigned int stopped{0};
    for (const KeyId& id : keys) {
        const auto it = m_states.find(id);
        if (it == m_states.end() || it->second.scan_to < 0 || it->second.scan_lacks_block >= 0) continue;
        it->second.scan_lacks_block = height;
        ++stopped;
    }
    if (stopped > 0) {
        LogPrintf("PQScriptPubKeyMan: block %d may pay %u addresses made after stateful signing was turned on, and this node has pruned it. They sign on the stateless path, and the wallet does not look again while it is loaded here. A node that has the blocks from %d on can look through them (rescanblockchain)\n",
                  height, stopped, ScanStart());
    }
}

std::optional<std::pair<unsigned int, int>> PQScriptPubKeyMan::ScanLacksBlocks() const
{
    LOCK(m_wallet_mutex);
    if (!IsStatefulAllowed()) return std::nullopt;
    unsigned int count{0};
    int lowest{std::numeric_limits<int>::max()};
    for (const auto& [id, state] : m_states) {
        if (state.scan_to < 0 || state.next >= SHRINCS_CAPACITY || state.scan_lacks_block < 0) continue;
        ++count;
        lowest = std::min(lowest, state.scan_lacks_block);
    }
    if (count == 0) return std::nullopt;
    return std::pair{count, lowest};
}

void PQScriptPubKeyMan::NotePaymentInBlock(const CScript& script, int height, const std::function<bool(const uint256&)>& is_at_or_below)
{
    LOCK(m_wallet_mutex);
    if (!m_permit) return;
    const auto it = m_scripts.find(script);
    if (it == m_scripts.end()) return;
    const auto state_it = m_states.find(it->second);
    if (state_it == m_states.end() || state_it->second.scan_to < 0 || height > state_it->second.scan_to) return;
    // Of a key that a version without the rule made, the block it was made at is not known:
    // an old payment at its address may be one this wallet asked for. Another signer's use
    // of such a key shows in a signature that the scan passes, as for any key.
    if (state_it->second.made_at_unknown) return;
    // A block of another branch at such a height was connected after the key was made (a
    // reorganisation at the wallet's tip): whoever it pays was given the address by this wallet
    if (is_at_or_below && !state_it->second.scan_to_hash.IsNull() && !is_at_or_below(state_it->second.scan_to_hash)) return;
    EndStateful(strprintf("%s address %u was paid in block %d, and this wallet made the address only at block %d: another wallet holds this seed",
                          FormatPQAddressType(it->second.first), it->second.second, height, state_it->second.scan_to), /*another_signer=*/true);
}

} // namespace wallet
