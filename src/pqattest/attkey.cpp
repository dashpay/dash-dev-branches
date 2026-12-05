// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/attkey.h>

#include <consensus/params.h>
#include <hash.h>
#include <tinyformat.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <algorithm>

namespace pqattest {
namespace {
Span<const uint8_t> ContextBytes()
{
    return {reinterpret_cast<const uint8_t*>(MLDSA_CONTEXT.data()), MLDSA_CONTEXT.size()};
}

Span<const uint8_t> HashBytes(const uint256& hash) { return {hash.begin(), hash.size()}; }
} // namespace

CAttestationKey::CAttestationKey(uint8_t scheme, int32_t start_height, std::vector<uint8_t> pubkey) :
    m_scheme{scheme},
    m_start_height{start_height},
    m_pubkey{std::move(pubkey)}
{
    UpdateId();
}

void CAttestationKey::UpdateId() { m_id = (HashWriter{} << m_scheme << m_pubkey).GetHash(); }

bool CAttestationKey::IsWellFormed() const
{
    if (!IsValidScheme(m_scheme) || !IsWellFormedPubKey(GetScheme(), m_pubkey)) return false;
    switch (GetScheme()) {
    case Scheme::MLDSA65:
        return m_start_height == 0;
    case Scheme::XMSS:
        return m_start_height >= 0;
    }
    return false;
}

bool CAttestationKey::IsBoundTo(const uint256& chain_id) const
{
    if (!IsWellFormed()) return false;
    if (GetScheme() != Scheme::XMSS) return true;
    const uint256 seed{XmssPublicSeed(chain_id, m_start_height, XmssManagementPart(m_pubkey))};
    return std::ranges::equal(seed, XmssAttestationPart(m_pubkey).subspan(xmss::OID_SIZE + xmss::HASH_SIZE));
}

std::optional<int> CAttestationKey::XmssHeight() const
{
    if (m_scheme != static_cast<uint8_t>(Scheme::XMSS)) return std::nullopt;
    return xmss::HeightFromPubKey(XmssAttestationPart(m_pubkey));
}

size_t CAttestationKey::SignatureSize() const
{
    if (!IsValidScheme(m_scheme)) return 0;
    return pqattest::SignatureSize(GetScheme(), m_pubkey);
}

int64_t CAttestationKey::LastHeight() const
{
    if (const auto height{XmssHeight()}) {
        return int64_t{m_start_height} + xmss::LeafCount(*height) - 1;
    }
    return std::numeric_limits<int64_t>::max();
}

bool CAttestationKey::CoversHeights(int first, int last) const
{
    return IsWellFormed() && first <= last && first >= m_start_height && int64_t{last} <= LastHeight();
}

std::optional<uint32_t> CAttestationKey::LeafForHeight(int height) const
{
    if (!XmssHeight() || !CoversHeights(height, height)) return std::nullopt;
    return static_cast<uint32_t>(height - m_start_height);
}

std::string CAttestationKey::ToString() const
{
    return strprintf("CAttestationKey(scheme=%d, startHeight=%d, id=%s)", m_scheme, m_start_height, m_id.ToString());
}

UniValue CAttestationKey::ToJson() const
{
    UniValue obj{UniValue::VOBJ};
    obj.pushKV("scheme",
               IsValidScheme(m_scheme) ? std::string{SchemeName(GetScheme())} : strprintf("unknown-%d", m_scheme));
    obj.pushKV("schemeId", m_scheme);
    obj.pushKV("keyId", m_id.ToString());
    obj.pushKV("startHeight", m_start_height);
    if (const auto height{XmssHeight()}) {
        obj.pushKV("xmssHeight", *height);
        obj.pushKV("lastHeight", LastHeight());
    }
    obj.pushKV("pubKey", HexStr(m_pubkey));
    return obj;
}

const CAttestationKey* CAttestationKeySet::Get(uint8_t scheme) const
{
    for (const auto& key : m_keys) {
        if (key->SchemeByte() == scheme) return key.get();
    }
    return nullptr;
}

int32_t CAttestationKeySet::SinceHeight(uint8_t scheme) const
{
    for (size_t i = 0; i < m_keys.size(); ++i) {
        if (m_keys[i]->SchemeByte() == scheme) return m_since[i];
    }
    return -1;
}

void CAttestationKeySet::Set(CAttestationKey key, int32_t since_height)
{
    auto shared{std::make_shared<const CAttestationKey>(std::move(key))};
    const auto pos{std::ranges::lower_bound(m_keys, shared->SchemeByte(), {},
                                            [](const auto& existing) { return existing->SchemeByte(); })};
    const auto index{pos - m_keys.begin()};
    if (pos != m_keys.end() && (*pos)->SchemeByte() == shared->SchemeByte()) {
        *pos = std::move(shared);
        m_since[index] = since_height;
    } else {
        m_keys.insert(pos, std::move(shared));
        m_since.insert(m_since.begin() + index, since_height);
    }
}

void CAttestationKeySet::Remove(uint8_t scheme)
{
    for (size_t i = 0; i < m_keys.size(); ++i) {
        if (m_keys[i]->SchemeByte() != scheme) continue;
        m_keys.erase(m_keys.begin() + i);
        m_since.erase(m_since.begin() + i);
        return;
    }
}

bool CAttestationKeySet::HasId(const uint256& key_id) const
{
    return std::ranges::any_of(m_keys, [&](const auto& key) { return key->GetId() == key_id; });
}

std::vector<CAttestationKeyRef> CAttestationKeySet::Refs() const
{
    std::vector<CAttestationKeyRef> refs;
    refs.reserve(m_keys.size());
    for (size_t i = 0; i < m_keys.size(); ++i) {
        refs.push_back({m_keys[i]->SchemeByte(), m_keys[i]->StartHeight(), m_keys[i]->GetId(), m_since[i]});
    }
    return refs;
}

UniValue CAttestationKeyRef::ToJson() const
{
    UniValue obj{UniValue::VOBJ};
    obj.pushKV("scheme", IsValidScheme(scheme) ? std::string{SchemeName(static_cast<Scheme>(scheme))}
                                               : strprintf("unknown-%d", scheme));
    obj.pushKV("schemeId", scheme);
    obj.pushKV("keyId", keyId.ToString());
    obj.pushKV("startHeight", startHeight);
    obj.pushKV("registeredHeight", sinceHeight);
    return obj;
}

bool operator==(const CAttestationKeySet& a, const CAttestationKeySet& b)
{
    return a.m_since == b.m_since &&
           std::ranges::equal(a.m_keys, b.m_keys, [](const auto& x, const auto& y) { return x == y || *x == *y; });
}

std::string CAttestationKeySet::ToString() const
{
    std::string out{"["};
    for (const auto& key : m_keys) {
        if (out.size() > 1) out += ", ";
        out += key->ToString();
    }
    return out + "]";
}

UniValue CAttestationKeySet::ToJson() const
{
    UniValue arr{UniValue::VARR};
    for (size_t i = 0; i < m_keys.size(); ++i) {
        UniValue obj{m_keys[i]->ToJson()};
        obj.pushKV("registeredHeight", m_since[i]);
        arr.push_back(obj);
    }
    return arr;
}

uint256 ChainId(const Consensus::Params& params)
{
    return params.hashDevnetGenesisBlock.IsNull() ? params.hashGenesisBlock : params.hashDevnetGenesisBlock;
}

uint256 XmssPublicSeed(const uint256& chain_id, int32_t start_height, Span<const uint8_t> management_pubkey)
{
    return (HashWriter{} << std::string_view{"DashPQCL/xmss-seed/v1"} << chain_id << start_height << management_pubkey).GetHash();
}

uint256 AttestationHash(const uint256& chain_id, int32_t height, const uint256& block_hash)
{
    return (HashWriter{} << std::string_view{"DashPQCL/attest/v1"} << chain_id << height << block_hash).GetHash();
}

uint256 PopHash(const uint256& chain_id, const uint256& pro_tx_hash, const CAttestationKey& key)
{
    return (HashWriter{} << std::string_view{"DashPQCL/pop/v1"} << chain_id << pro_tx_hash << key).GetHash();
}

uint256 RotateHash(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& old_key_id, int32_t since_height,
                   const CAttestationKey& new_key, int32_t expiry_height, const uint256& inputs_hash)
{
    return (HashWriter{} << std::string_view{"DashPQCL/rotate/v2"} << chain_id << pro_tx_hash << old_key_id
                         << since_height << new_key.GetId() << new_key.StartHeight() << expiry_height << inputs_hash)
        .GetHash();
}

uint256 ExitHash(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& key_id, int32_t since_height,
                 int32_t expiry_height, const uint256& inputs_hash)
{
    return (HashWriter{} << std::string_view{"DashPQCL/exit/v2"} << chain_id << pro_tx_hash << key_id << since_height
                         << expiry_height << inputs_hash)
        .GetHash();
}

uint256 DomainSignHash(const uint256& chain_id, std::string_view domain, const uint256& request_id, const uint256& msg_hash)
{
    return (HashWriter{} << std::string_view{"DashPQCL/sign/v1"} << chain_id << domain << request_id << msg_hash).GetHash();
}

bool VerifyAttestation(const CAttestationKey& key, const uint256& chain_id, int32_t height, const uint256& block_hash,
                       Span<const uint8_t> sig)
{
    if (!key.CoversHeights(height, height) || !key.IsBoundTo(chain_id)) return false;
    const uint256 msg{AttestationHash(chain_id, height, block_hash)};
    switch (key.GetScheme()) {
    case Scheme::MLDSA65:
        return mldsa65::Verify(key.PubKey(), HashBytes(msg), ContextBytes(), sig);
    case Scheme::XMSS: {
        const auto leaf{key.LeafForHeight(height)};
        return leaf && xmss::LeafIndex(sig) == *leaf &&
               xmss::Verify(XmssAttestationPart(key.PubKey()), HashBytes(msg), sig);
    }
    }
    return false;
}

bool VerifyManagement(const CAttestationKey& key, const uint256& msg_hash, Span<const uint8_t> sig)
{
    if (!key.IsWellFormed()) return false;
    switch (key.GetScheme()) {
    case Scheme::MLDSA65:
        return mldsa65::Verify(key.PubKey(), HashBytes(msg_hash), ContextBytes(), sig);
    case Scheme::XMSS:
        return slhdsa::Verify(XmssManagementPart(key.PubKey()), HashBytes(msg_hash), ContextBytes(), sig);
    }
    return false;
}

bool VerifyDomainSignature(const CAttestationKey& key, const uint256& sign_hash, Span<const uint8_t> sig)
{
    if (!key.IsWellFormed() || key.GetScheme() != Scheme::MLDSA65) return false;
    return mldsa65::Verify(key.PubKey(), HashBytes(sign_hash), ContextBytes(), sig);
}

} // namespace pqattest
