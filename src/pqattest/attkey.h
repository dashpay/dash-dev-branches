// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_ATTKEY_H
#define BITCOIN_PQATTEST_ATTKEY_H

#include <pqattest/pqsig.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

#include <cstdint>
#include <ios>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

class UniValue;
namespace Consensus {
struct Params;
} // namespace Consensus

namespace pqattest {

/** FIPS 204 and FIPS 205 context string of every ML-DSA and SLH-DSA signature made with an
 *  attestation key or its management key. */
inline constexpr std::string_view MLDSA_CONTEXT{"DashPQCL"};

/** A masternode's post-quantum attestation public key as registered on chain.
 *  Immutable once constructed, so its id is computed once. */
class CAttestationKey
{
    uint8_t m_scheme{0};
    int32_t m_start_height{0};
    std::vector<uint8_t> m_pubkey;
    uint256 m_id;

    void UpdateId();

public:
    CAttestationKey() = default;
    CAttestationKey(uint8_t scheme, int32_t start_height, std::vector<uint8_t> pubkey);

    [[nodiscard]] uint8_t SchemeByte() const { return m_scheme; }
    //! Only meaningful when IsWellFormed()
    [[nodiscard]] Scheme GetScheme() const { return static_cast<Scheme>(m_scheme); }
    [[nodiscard]] int32_t StartHeight() const { return m_start_height; }
    [[nodiscard]] const std::vector<uint8_t>& PubKey() const { return m_pubkey; }
    /** SHA256d(scheme || compactsize(len) || pubkey). The start height is not part of it. */
    [[nodiscard]] const uint256& GetId() const { return m_id; }
    [[nodiscard]] bool IsNull() const { return m_scheme == 0 && m_pubkey.empty(); }

    /** Known scheme, well-formed public key, and a start height that fits the scheme
     *  (0 for ML-DSA-65, not negative for XMSS). */
    [[nodiscard]] bool IsWellFormed() const;
    /** Whether the key was made for this chain and, XMSS, for its start height and its
     *  management key: an XMSS public key's SEED is XmssPublicSeed() of the three. One XMSS
     *  key therefore has one start height, on one chain, under one management key, and no
     *  registration can say otherwise. ML-DSA-65 keys carry no such binding and always pass. */
    [[nodiscard]] bool IsBoundTo(const uint256& chain_id) const;
    /** XMSS tree height, nullopt for other schemes or malformed keys. */
    [[nodiscard]] std::optional<int> XmssHeight() const;
    /** Exact length of a signature by this key, 0 if malformed. */
    [[nodiscard]] size_t SignatureSize() const;
    /** Last block height this key can attest: unlimited for ML-DSA-65,
     *  startHeight + 2^h - 1 for XMSS. Only for well-formed keys. */
    [[nodiscard]] int64_t LastHeight() const;
    /** Whether the key can attest every height in [first, last]. */
    [[nodiscard]] bool CoversHeights(int first, int last) const;
    /** The XMSS leaf bound to a height: height - startHeight. Every leaf of an XMSS key stands
     *  for one block height and signs nothing but an attestation of a block at that height.
     *  nullopt if the key does not cover the height or is not XMSS. */
    [[nodiscard]] std::optional<uint32_t> LeafForHeight(int height) const;

    friend bool operator==(const CAttestationKey& a, const CAttestationKey& b)
    {
        return a.m_scheme == b.m_scheme && a.m_start_height == b.m_start_height && a.m_pubkey == b.m_pubkey;
    }
    friend bool operator!=(const CAttestationKey& a, const CAttestationKey& b) { return !(a == b); }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << m_scheme << m_start_height << m_pubkey;
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> m_scheme >> m_start_height;
        const uint64_t size{ReadCompactSize(s)};
        if (size > MAX_PUBKEY_SIZE) throw std::ios_base::failure("attestation key too large");
        m_pubkey.resize(size);
        s.read(MakeWritableByteSpan(m_pubkey));
        UpdateId();
    }

    [[nodiscard]] std::string ToString() const;
    [[nodiscard]] UniValue ToJson() const;
};

/** What a simplified masternode list says about an attestation key: enough to select quorums and
 *  to check a key fetched separately, without carrying kilobytes of key in every list entry.
 *  The height since which the key holds its slot is part of it: authorisations name it, and
 *  the freeze goes by it, so the list root has to cover it like the rest of consensus state. */
struct CAttestationKeyRef {
    uint8_t scheme{0};
    int32_t startHeight{0};
    uint256 keyId;
    int32_t sinceHeight{0};

    SERIALIZE_METHODS(CAttestationKeyRef, obj) { READWRITE(obj.scheme, obj.startHeight, obj.keyId, obj.sinceHeight); }

    friend bool operator==(const CAttestationKeyRef& a, const CAttestationKeyRef& b) = default;
    [[nodiscard]] UniValue ToJson() const;
};

/** The attestation keys of one masternode: at most one per scheme, ordered by
 *  scheme, a slot each. Keys are shared between copies of the set, so copying
 *  masternode state does not copy kilobytes of key material.
 *
 *  A slot also knows the block height at which its key entered it. What a key
 *  signs to hand its slot on, or to give it up, names that height: a key that
 *  comes back to a slot it once left does not answer for what it signed then. */
class CAttestationKeySet
{
    std::vector<std::shared_ptr<const CAttestationKey>> m_keys;
    //! For each key, the height of the block that put it into its slot
    std::vector<int32_t> m_since;

public:
    //! One slot per scheme byte that can ever be defined for registration
    static constexpr size_t MAX_KEYS{8};

    [[nodiscard]] bool empty() const { return m_keys.empty(); }
    [[nodiscard]] size_t size() const { return m_keys.size(); }
    [[nodiscard]] const std::vector<std::shared_ptr<const CAttestationKey>>& Keys() const { return m_keys; }
    [[nodiscard]] const CAttestationKey* Get(uint8_t scheme) const;
    //! The height of the block that put the key of a scheme into its slot, -1 for an empty slot
    [[nodiscard]] int32_t SinceHeight(uint8_t scheme) const;
    //! Inserts the key or replaces the key of the same scheme
    void Set(CAttestationKey key, int32_t since_height);
    //! Empties the slot of a scheme
    void Remove(uint8_t scheme);
    void Clear()
    {
        m_keys.clear();
        m_since.clear();
    }
    [[nodiscard]] bool HasId(const uint256& key_id) const;
    [[nodiscard]] std::vector<CAttestationKeyRef> Refs() const;

    friend bool operator==(const CAttestationKeySet& a, const CAttestationKeySet& b);
    friend bool operator!=(const CAttestationKeySet& a, const CAttestationKeySet& b) { return !(a == b); }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        WriteCompactSize(s, m_keys.size());
        for (size_t i = 0; i < m_keys.size(); ++i)
            s << *m_keys[i] << m_since[i];
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        Clear();
        const uint64_t count{ReadCompactSize(s)};
        if (count > MAX_KEYS) throw std::ios_base::failure("too many attestation keys");
        for (uint64_t i = 0; i < count; ++i) {
            auto key{std::make_shared<CAttestationKey>()};
            int32_t since{0};
            s >> *key >> since;
            if (since < 0) throw std::ios_base::failure("attestation key registered at a negative height");
            m_since.push_back(since);
            // One encoding per set: ordered by scheme without repeats
            if (!m_keys.empty() && key->SchemeByte() <= m_keys.back()->SchemeByte()) {
                throw std::ios_base::failure("attestation keys out of order");
            }
            m_keys.push_back(std::move(key));
        }
    }

    [[nodiscard]] std::string ToString() const;
    [[nodiscard]] UniValue ToJson() const;
};

/** Identifies the network in every signed message, so a key registered on two
 *  networks cannot have its signatures moved between them. The devnet genesis
 *  block where there is one, the genesis block otherwise. */
[[nodiscard]] uint256 ChainId(const Consensus::Params& params);

/** The SEED an XMSS attestation key must have (RFC 8391's public seed, which the standard asks
 *  to be random and public): a hash of the chain, the block height of the key's first leaf and
 *  the key's management public key. */
[[nodiscard]] uint256 XmssPublicSeed(const uint256& chain_id, int32_t start_height, Span<const uint8_t> management_pubkey);

/** What a masternode signs to attest a block: the ChainLock message. */
[[nodiscard]] uint256 AttestationHash(const uint256& chain_id, int32_t height, const uint256& block_hash);
/** What a new key signs to prove possession when it is registered for a masternode. */
[[nodiscard]] uint256 PopHash(const uint256& chain_id, const uint256& pro_tx_hash, const CAttestationKey& key);
/** What the key in a slot signs to authorise its successor. The authorisation is for one
 *  transaction: it names the inputs that pay for it (the transaction's inputsHash), as every
 *  provider transaction's signature does, so that nobody can put it on a transaction of their
 *  own. It also names the height since which the key holds the slot, so that it is good for
 *  this tenure of the key and no later one, and the last block height it is good for. */
[[nodiscard]] uint256 RotateHash(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& old_key_id,
                                 int32_t since_height, const CAttestationKey& new_key, int32_t expiry_height,
                                 const uint256& inputs_hash);
/** What the key in a slot signs to leave the slot empty, in the transaction with these inputs. */
[[nodiscard]] uint256 ExitHash(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& key_id,
                               int32_t since_height, int32_t expiry_height, const uint256& inputs_hash);
/** What the general signing interface signs: a request in a caller-named domain. */
[[nodiscard]] uint256 DomainSignHash(const uint256& chain_id, std::string_view domain, const uint256& request_id,
                                     const uint256& msg_hash);

/** Verifies an attestation of the block at `height`. For XMSS the signature
 *  must use exactly the leaf bound to that height, and the key must be bound
 *  to this chain and its start height (IsBoundTo): consensus only hands keys
 *  that were checked at registration, a caller that got a key from a peer
 *  would not, and a start height that is not the key's own moves every leaf
 *  to another height. */
[[nodiscard]] bool VerifyAttestation(const CAttestationKey& key, const uint256& chain_id, int32_t height,
                                     const uint256& block_hash, Span<const uint8_t> sig);
/** Verifies a key-management signature (PopHash, RotateHash or ExitHash). An ML-DSA-65 key
 *  signs these itself. For an XMSS key its management key does, with SLH-DSA: a stateless
 *  signature, so that no number of management messages, signed by whatever copies of the key
 *  with whatever record of earlier ones, can use a one-time key twice. */
[[nodiscard]] bool VerifyManagement(const CAttestationKey& key, const uint256& msg_hash, Span<const uint8_t> sig);
/** Verifies a DomainSignHash signature. Stateful schemes have no leaves for
 *  such messages, so only ML-DSA-65 keys can verify. */
[[nodiscard]] bool VerifyDomainSignature(const CAttestationKey& key, const uint256& sign_hash, Span<const uint8_t> sig);

} // namespace pqattest

#endif // BITCOIN_PQATTEST_ATTKEY_H
