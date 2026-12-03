// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_PQSCRIPTPUBKEYMAN_H
#define BITCOIN_WALLET_PQSCRIPTPUBKEYMAN_H

#include <pqsig/pqscript.h>
#include <pubkey.h>
#include <script/script.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>
#include <wallet/platformkeys.h>
#include <wallet/scriptpubkeyman.h>

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace wallet {

/** The kinds of post-quantum address the wallet can make. Stored in the wallet database. */
enum class PQAddressType : uint8_t {
    SHRINCS = 1,  //!< one leaf: a SHRINCS key
    SLHDSA = 2,   //!< one leaf: an SLH-DSA-SHA2-128s key
    HYBRID = 3,   //!< one leaf: an ECDSA key and a SHRINCS key, both of which must sign
    FALLBACK = 4, //!< two leaves: an ECDSA key alone, or a SHRINCS key alone
};
inline constexpr std::array<PQAddressType, 4> PQ_ADDRESS_TYPES{PQAddressType::SHRINCS, PQAddressType::SLHDSA,
                                                                PQAddressType::HYBRID, PQAddressType::FALLBACK};

std::optional<PQAddressType> ParsePQAddressType(const std::string& name);
std::string FormatPQAddressType(PQAddressType type);

/** How many unused addresses of a type in use are kept ready, as a locked wallet cannot derive more. */
inline constexpr unsigned int DEFAULT_PQ_KEYPOOL_SIZE{5};
/** The unbalanced tree depth of the wallet's SHRINCS keys: 256 stateful signatures per key. */
inline constexpr uint8_t PQ_WALLET_SHRINCS_DEPTH{255};
/** How many states past the next one the size estimate of a SHRINCS signature allows for. */
inline constexpr uint64_t PQ_SIGNATURE_SIZE_STATE_HEADROOM{8};
/** DIP-9 feature index of the branch the post-quantum keys derive from: m/9'/coin'/64'/0'. */
inline constexpr uint32_t PQ_DERIVATION_FEATURE{64};

/** The public half of one address: its typed public keys. Absent keys are empty. */
struct PQKeyRecord {
    pqsig::TypedPubKey shrincs;
    pqsig::TypedPubKey slhdsa;
    pqsig::TypedPubKey ecdsa;
    int64_t create_time{0};

    SERIALIZE_METHODS(PQKeyRecord, obj) { READWRITE(obj.shrincs, obj.slhdsa, obj.ecdsa, obj.create_time); }
};

/**
 * The state of the SHRINCS key of one address. next is the number of stateful
 * signatures the key has issued or may have issued. It is written to disk
 * before each signature is made.
 */
struct PQKeyState {
    uint64_t next{0};

    SERIALIZE_METHODS(PQKeyState, obj) { READWRITE(obj.next); }
};

struct PQMeta {
    //! Identifies the seed branch the records belong to.
    uint256 seed_id;
    //! Whether SHRINCS keys may sign on their stateful path at all. Off for a wallet that
    //! cannot rule out that another copy of its seed or of its file has signed.
    bool stateful_allowed{false};

    SERIALIZE_METHODS(PQMeta, obj) { READWRITE(obj.seed_id, obj.stateful_allowed); }
};

/** What the chain says about post-quantum outputs, as the wallet last heard it. */
struct PQChainState {
    bool active{false};
    //! A tripwire proof or a miner lockdown has started the retirement of ECDSA.
    bool retirement_scheduled{false};
    //! The next block rejects spends that rest on ECDSA alone.
    bool ecdsa_retired{false};
};

/**
 * Keys and scripts of the wallet's post-quantum addresses.
 *
 * Every secret is derived from the wallet's seed when it is needed, so nothing
 * secret is stored here and a wallet restored from its seed has the same
 * addresses. There is no public derivation: making a new address needs the
 * seed, which is why unused addresses are kept ready.
 *
 * All methods take the wallet's own lock.
 */
class PQScriptPubKeyMan : public ScriptPubKeyMan
{
public:
    using DeriveFn = std::function<bool(const platformkeys::Path&, platformkeys::ExtKey256&)>;
    using KeyId = std::pair<PQAddressType, uint32_t>;

    PQScriptPubKeyMan(WalletStorage& storage, RecursiveMutex& wallet_mutex, DeriveFn derive, uint32_t coin_type, unsigned int keypool_size);

    //! Loading from the wallet database
    void LoadKey(PQAddressType type, uint32_t index, const PQKeyRecord& record);
    void LoadState(PQAddressType type, uint32_t index, const PQKeyState& state);
    void LoadNextIndex(PQAddressType type, uint32_t next);
    void LoadMeta(const PQMeta& meta);
    /**
     * Hand the loaded scripts to the wallet. fresh_seed_id identifies the seed that was generated
     * in this wallet file, if one was and the file is not a copy: only keys of that seed may
     * sign statefully without being told to.
     */
    void FinishLoad(const std::optional<uint256>& fresh_seed_id);
    /** Identifies the seed the keys derive from now, or nullopt without the seed. */
    std::optional<uint256> SeedId() const;
    static std::optional<uint256> ComputeSeedId(const DeriveFn& derive, uint32_t coin_type);

    /** A new address of the given type. Needs the seed unless an unused address is ready. */
    util::Result<CTxDestination> GetNewPQDestination(PQAddressType type);
    /** The address GetNewPQDestination() would return next, without handing it out. */
    util::Result<CTxDestination> PeekPQDestination(PQAddressType type);
    /** Hand out the address PeekPQDestination() returned, if it is still the next one. */
    bool KeepPQDestination(PQAddressType type, const CTxDestination& dest);
    /** Make addresses of the given type ready, at least count of them. */
    bool TopUpType(PQAddressType type, unsigned int count, bilingual_str& error);

    isminetype IsMine(const CScript& script) const override;
    isminetype IsMine(const CTxDestination& dest) const override;
    bool TopUp(unsigned int size = 0) override;
    std::vector<WalletDestination> MarkUnusedAddresses(WalletBatch& batch, const CScript& script, const std::optional<int64_t>& block_time) override;
    bool HavePrivateKeys() const override { return true; }
    bool CanProvide(const CScript& script, SignatureData& sigdata) override;
    std::unique_ptr<SigningProvider> GetSolvingProvider(const CScript& script) const override;
    bool SignTransaction(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors) const override;
    TransactionError FillPSBT(PartiallySignedTransaction& psbt, const PrecomputedTransactionData& txdata, int sighash_type = 1 /* SIGHASH_ALL */, bool sign = true, bool bip32derivs = false, int* n_signed = nullptr, bool finalize = true) const override;
    uint256 GetID() const override;
    std::unordered_set<CScript, SaltedSipHasher> GetScriptPubKeys() const override;

    /**
     * Learn from a spend of one of our outputs that was seen in the mempool or
     * in a block. A SHRINCS signature in it that used a state this wallet has
     * no record of was made by another copy of the wallet, so no state in
     * here can be trusted and the stateful path is given up for good.
     */
    void ObserveSpend(WalletBatch& batch, const CScript& spent_script, const CScript& script_sig);

    bool IsStatefulAllowed() const;
    /** Allow or forbid the stateful path. Forbidding is permanent for the keys that exist. */
    bool SetStatefulAllowed(bool allowed);

    void SetChainState(const PQChainState& state);
    PQChainState GetChainState() const;

    struct AddressInfo {
        PQAddressType type;
        uint32_t index;
        CScript script;
        bool handed_out;
        //! Stateful signatures left, if the address has a SHRINCS key that may still sign statefully
        std::optional<uint64_t> stateful_left;
        std::optional<uint64_t> state_next;
    };
    std::vector<AddressInfo> ListAddresses() const;
    bool IsInUse() const;

private:
    friend class PQSigningProvider;

    struct Entry {
        PQKeyRecord record;
        CScript script;
        std::vector<pqsig::LeafSpend> leaves;
    };

    RecursiveMutex& m_wallet_mutex;
    const DeriveFn m_derive;
    const uint32_t m_coin_type;
    const unsigned int m_keypool_size;

    std::map<KeyId, Entry> m_entries;
    mutable std::map<KeyId, PQKeyState> m_states;
    std::map<PQAddressType, uint32_t> m_next_index;
    std::map<CScript, KeyId> m_scripts;
    std::map<pqsig::TypedPubKey, KeyId> m_typed_keys;
    std::map<CKeyID, KeyId> m_ecdsa_keys;
    std::optional<PQMeta> m_meta;
    //! The seed that was generated in this wallet file, unless the file is a copy.
    std::optional<uint256> m_fresh_seed_id;
    //! What the user asked for before the metadata existed.
    std::optional<bool> m_stateful_choice;
    PQChainState m_chain_state;

    /** The 64 bytes all keys of one address derive from for the given role, or nullopt without the seed. */
    std::optional<std::array<unsigned char, 64>> DeriveSecret(PQAddressType type, uint32_t index, uint8_t role, uint256* seed_id = nullptr) const;
    bool EnsureMeta(bilingual_str& error);
    bool GenerateKey(WalletBatch& batch, PQAddressType type, uint32_t index, bilingual_str& error);
    bool BuildEntry(Entry& entry, PQAddressType type) const;
    void IndexEntry(const KeyId& id, const Entry& entry);
    uint32_t ReadyCount(PQAddressType type) const;

    /** Stop signing statefully: something shows that this wallet's record of used states is incomplete. */
    void DistrustStates();

    /** The leaves a spend may use now, the preferred one first. */
    std::vector<pqsig::LeafSpend> SpendableLeaves(const KeyId& id) const;
    /** The state counter the next signature of this key would use, or nullopt for the stateless path. */
    std::optional<uint64_t> NextStatefulCounter(const KeyId& id) const;
    bool SignPQ(Span<const unsigned char> typed_pubkey, const uint256& sighash, std::vector<unsigned char>& sig) const;
    size_t SignatureSize(Span<const unsigned char> typed_pubkey) const;
    bool GetEcdsaKey(const CKeyID& keyid, CKey& key) const;
    bool GetEcdsaPubKey(const CKeyID& keyid, CPubKey& pubkey) const;
};

} // namespace wallet

#endif // BITCOIN_WALLET_PQSCRIPTPUBKEYMAN_H
