// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqmn/keys.h>

#include <addresstype.h>
#include <consensus/params.h>
#include <hash.h>
#include <key_io.h>
#include <random.h>
#include <script/solver.h>
#include <tinyformat.h>
#include <util/strencodings.h>

#include <univalue.h>

namespace pqmn {
namespace {
constexpr std::string_view CONTEXT_OWNER{"DashPQMN/owner/v1"};
constexpr std::string_view CONTEXT_VOTING{"DashPQMN/voting/v1"};
constexpr std::string_view CONTEXT_OPERATOR{"DashPQMN/operator/v1"};

constexpr std::string_view PURPOSE_POP{"DashPQMN/pop/v1"};
constexpr std::string_view PURPOSE_PROTX{"DashPQMN/protx/v1"};
constexpr std::string_view PURPOSE_VOTE{"DashPQMN/vote/v1"};
constexpr std::string_view PURPOSE_GOBJECT{"DashPQMN/gobject/v1"};
constexpr std::string_view PURPOSE_MNAUTH{"DashPQMN/mnauth/v1"};

Span<const uint8_t> TextBytes(std::string_view text)
{
    return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
}

HashWriter Tagged(std::string_view purpose, const uint256& chain_id, Role role)
{
    HashWriter hw{};
    hw << purpose << chain_id << static_cast<uint8_t>(role);
    return hw;
}
} // namespace

std::string_view RoleName(Role role)
{
    switch (role) {
    case Role::OWNER:
        return "owner";
    case Role::VOTING:
        return "voting";
    case Role::OPERATOR:
        return "operator";
    }
    return "unknown";
}

std::optional<Role> RoleFromName(std::string_view name)
{
    if (name == "owner") return Role::OWNER;
    if (name == "voting") return Role::VOTING;
    if (name == "operator") return Role::OPERATOR;
    return std::nullopt;
}

Span<const uint8_t> RoleContext(Role role)
{
    switch (role) {
    case Role::OWNER:
        return TextBytes(CONTEXT_OWNER);
    case Role::VOTING:
        return TextBytes(CONTEXT_VOTING);
    case Role::OPERATOR:
        return TextBytes(CONTEXT_OPERATOR);
    }
    return {};
}

uint256 KeyId(MlDsa algorithm, Span<const uint8_t> pubkey)
{
    HashWriter hw{};
    hw << static_cast<uint8_t>(algorithm);
    WriteCompactSize(hw, pubkey.size());
    hw.write(AsBytes(pubkey));
    return hw.GetHash();
}

uint256 ChainId(const Consensus::Params& params)
{
    return params.hashDevnetGenesisBlock.IsNull() ? params.hashGenesisBlock : params.hashDevnetGenesisBlock;
}

uint256 RegistrationAnchor(const uint160& key_id_owner, Span<const uint8_t> bls_operator_key, const uint160& key_id_voting)
{
    HashWriter hw{};
    hw << key_id_owner;
    hw.write(AsBytes(bls_operator_key));
    hw << key_id_voting;
    return hw.GetHash();
}

uint256 PopMessage(const uint256& chain_id, Role role, Anchor anchor_type, const uint256& anchor, const uint256& key_id)
{
    return (Tagged(PURPOSE_POP, chain_id, role) << static_cast<uint8_t>(anchor_type) << anchor << key_id).GetHash();
}

uint256 ProTxMessage(const uint256& chain_id, Role role, uint16_t tx_type, const uint256& pro_tx_hash,
                     const uint256& sig_hash)
{
    return (Tagged(PURPOSE_PROTX, chain_id, role) << tx_type << pro_tx_hash << sig_hash).GetHash();
}

uint256 VoteMessage(const uint256& chain_id, Role role, const uint256& pro_tx_hash, const uint256& vote_sig_hash)
{
    return (Tagged(PURPOSE_VOTE, chain_id, role) << pro_tx_hash << vote_sig_hash).GetHash();
}

uint256 GovernanceObjectMessage(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& object_sig_hash)
{
    return (Tagged(PURPOSE_GOBJECT, chain_id, Role::OPERATOR) << pro_tx_hash << object_sig_hash).GetHash();
}

uint256 MnAuthMessage(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& sign_hash)
{
    return (Tagged(PURPOSE_MNAUTH, chain_id, Role::OPERATOR) << pro_tx_hash << sign_hash).GetHash();
}

bool Verify(Role role, Span<const uint8_t> pubkey, const uint256& message, Span<const uint8_t> sig)
{
    return MlDsaVerify(RoleAlgorithm(role), pubkey, message, RoleContext(role), sig);
}

std::optional<CSecretKey> CSecretKey::FromSeed(Role role, Span<const uint8_t> seed)
{
    CSecretKey key;
    key.m_role = role;
    if (!MlDsaKeyGen(RoleAlgorithm(role), seed, key.m_pubkey, key.m_seckey)) return std::nullopt;
    key.m_seed.assign(seed.begin(), seed.end());
    key.m_key_id = KeyId(role, key.m_pubkey);
    return key;
}

CSecretKey CSecretKey::Generate(Role role)
{
    std::vector<uint8_t, secure_allocator<uint8_t>> seed(MLDSA_SEED_SIZE);
    GetStrongRandBytes(seed);
    return *FromSeed(role, seed);
}

bool CSecretKey::Sign(const uint256& message, std::vector<uint8_t>& sig) const
{
    if (!IsValid()) return false;
    return MlDsaSignHedged(RoleAlgorithm(m_role), m_seckey, message, RoleContext(m_role), sig);
}

bool CKeyEntry::IsWellFormed() const
{
    if (!IsValidRole(role)) return false;
    return pubKey.size() == RolePubKeySize(GetRole()) && pop.size() == RoleSigSize(GetRole());
}

bool CKeyEntry::VerifyPop(const uint256& chain_id, Anchor anchor_type, const uint256& anchor) const
{
    if (!IsWellFormed()) return false;
    return Verify(GetRole(), pubKey, PopMessage(chain_id, GetRole(), anchor_type, anchor, GetKeyId()), pop);
}

bool AreKeyEntriesWellFormed(const std::vector<CKeyEntry>& keys)
{
    uint8_t last_role{0};
    for (const auto& entry : keys) {
        if (!entry.IsWellFormed() || entry.role <= last_role) return false;
        last_role = entry.role;
    }
    return true;
}

const CKeyEntry* FindKeyEntry(const std::vector<CKeyEntry>& keys, Role role)
{
    for (const auto& entry : keys) {
        if (entry.role == static_cast<uint8_t>(role)) return &entry;
    }
    return nullptr;
}

CKeyEntry MakeKeyEntry(const CSecretKey& key, const uint256& chain_id, Anchor anchor_type, const uint256& anchor)
{
    CKeyEntry entry;
    entry.role = static_cast<uint8_t>(key.GetRole());
    entry.pubKey = key.PubKey();
    if (!key.Sign(PopMessage(chain_id, key.GetRole(), anchor_type, anchor, key.GetKeyId()), entry.pop)) {
        entry.pop.clear();
    }
    return entry;
}

bool CAuth::Verify(Role role, const uint256& key_id, const uint256& message) const
{
    if (key_id.IsNull() || pubKey.size() != RolePubKeySize(role) || sig.size() != RoleSigSize(role)) return false;
    if (KeyId(role, pubKey) != key_id) return false;
    return pqmn::Verify(role, pubKey, message, sig);
}

CAuth MakeAuth(const CSecretKey& key, const uint256& message)
{
    CAuth auth;
    auth.pubKey = key.PubKey();
    if (!key.Sign(message, auth.sig)) auth.sig.clear();
    return auth;
}

const uint256& CMnState::KeyIdOf(Role role) const
{
    switch (role) {
    case Role::OWNER:
        return ownerKeyId;
    case Role::VOTING:
        return votingKeyId;
    case Role::OPERATOR:
        return operatorKeyId;
    }
    return ownerKeyId;
}

void CMnState::SetKeyId(Role role, const uint256& key_id)
{
    switch (role) {
    case Role::OWNER:
        ownerKeyId = key_id;
        return;
    case Role::VOTING:
        votingKeyId = key_id;
        return;
    case Role::OPERATOR:
        operatorKeyId = key_id;
        return;
    }
}

std::string CMnState::ToString() const
{
    return strprintf("pq(ownerKeyId=%s, votingKeyId=%s, operatorKeyId=%s, withdrawalScript=%s, classicalAuthHeight=%d)",
                     ownerKeyId.ToString(), votingKeyId.ToString(), operatorKeyId.ToString(), HexStr(scriptLock),
                     classicalAuthHeight);
}

UniValue CMnState::ToJson() const
{
    UniValue obj(UniValue::VOBJ);
    if (HasOwnerKey()) obj.pushKV("ownerKeyId", ownerKeyId.ToString());
    if (HasVotingKey()) obj.pushKV("votingKeyId", votingKeyId.ToString());
    if (HasOperatorKey()) obj.pushKV("operatorKeyId", operatorKeyId.ToString());
    obj.pushKV("classicalAuthHeight", classicalAuthHeight);
    obj.pushKV("withdrawalAddressSet", IsLocked());
    if (IsLocked()) {
        obj.pushKV("withdrawalScript", HexStr(scriptLock));
        if (CTxDestination dest; ExtractDestination(scriptLock, dest)) {
            obj.pushKV("withdrawalAddress", EncodeDestination(dest));
        }
    }
    return obj;
}

bool IsLockDestination(const CScript& script)
{
    std::vector<std::vector<unsigned char>> solutions;
    switch (Solver(script, solutions)) {
    case TxoutType::PUBKEYHASH:
    case TxoutType::SCRIPTHASH:
        return true;
    default:
        return false;
    }
}

} // namespace pqmn
