// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_PQSCRIPTPUBKEYMAN_H
#define BITCOIN_WALLET_PQSCRIPTPUBKEYMAN_H

#include <pqsig/pqscript.h>
#include <pubkey.h>
#include <script/script.h>
#include <serialize.h>
#include <support/allocators/secure.h>
#include <sync.h>
#include <uint256.h>
#include <util/fs.h>
#include <wallet/scriptpubkeyman.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <set>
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
/**
 * How many states past the one a signature is expected to use its size estimate allows for:
 * another spend from the same address may be signed between the estimate and the signature.
 */
inline constexpr uint64_t PQ_SIGNATURE_SIZE_STATE_HEADROOM{8};
//! How long the automatic move of coins from a reused key waits after it failed.
inline constexpr std::chrono::seconds PQ_SWEEP_RETRY_INTERVAL{600};
/** What pqsetstateful must be told, word for word, before a wallet signs statefully. */
inline const std::string PQ_STATEFUL_PROMISE{"this is the only copy and it will never be restored from a copy"};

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
    //! Two different messages are known to have been signed with one state of this key.
    //! Whoever saw both signatures can forge more, so coins at the address have to move.
    bool reused{false};

    SERIALIZE_METHODS(PQKeyState, obj) { READWRITE(obj.next, obj.reused); }
};

struct PQMeta {
    //! Identifies the seed branch the records belong to.
    uint256 seed_id;

    SERIALIZE_METHODS(PQMeta, obj) { READWRITE(obj.seed_id); }
};

/**
 * The permission to sign statefully, which only the user gives. token is replaced with every
 * stateful signature and every time the wallet is loaded, here and in a file outside the
 * wallet file, and a signature is stateful only if the two agree. A copy of the wallet file
 * therefore stops agreeing as soon as the original, or another copy, is used.
 */
struct PQStatefulPermit {
    uint256 id;
    uint256 token;
    //! The seed the permission was given for. Keys of any other seed sign stateless.
    uint256 seed_id;
    //! The sum of PQKeyState::next over every key when the permit was last written. A file whose
    //! state records give another sum was copied while it was being written, and its states are
    //! not the ones this token belongs to.
    uint64_t states_taken{0};

    SERIALIZE_METHODS(PQStatefulPermit, obj) { READWRITE(obj.id, obj.token, obj.seed_id, obj.states_taken); }
};

/** Why a wallet no longer signs statefully. It never does again. */
struct PQStatefulEnded {
    std::string reason;
    //! A signature this wallet did not make was seen for one of its keys.
    bool another_signer{false};
    //! It ended because the permission is with another file: this one is a copy, or was put back
    //! from one, or was left behind by one. What such a file has not seen signed, the file that
    //! holds the permission signed, and the permit kept the two from taking the same state.
    bool superseded{false};

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << reason << another_signer << superseded;
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> reason >> another_signer;
        // A record of a version that did not tell the two apart ends here. Such a version
        // recorded another signer only in a file that held the permit, and did nothing more
        // about a state it had not used: without that on record the file goes on as it did.
        if (s.empty()) {
            superseded = !another_signer;
        } else {
            s >> superseded;
        }
    }
};

/** What is known of one state of a SHRINCS key. */
struct PQUsedState {
    //! hash is the message this wallet signed with the state.
    static constexpr uint8_t SIGNED_HERE{1};
    //! hash is the SHA256 of a signature of that state that this wallet did not make.
    static constexpr uint8_t SEEN{2};

    uint8_t kind{0};
    uint256 hash;

    SERIALIZE_METHODS(PQUsedState, obj) { READWRITE(obj.kind, obj.hash); }
};

/** What the chain says about post-quantum outputs, as the wallet last heard it. */
struct PQChainState {
    bool active{false};
    //! A tripwire proof or a miner lockdown has started the retirement of ECDSA.
    bool retirement_scheduled{false};
    //! The next block rejects spends that rest on ECDSA alone.
    bool ecdsa_retired{false};
    //! That is so close that an InstantSend lock no longer stands for a spend that rests on ECDSA alone.
    bool instantsend_cutoff{false};
};

/**
 * Keys and scripts of the wallet's post-quantum addresses.
 *
 * Every secret is derived from the BIP39 seed of the wallet's mnemonic when it is
 * needed, so nothing secret is stored here and a wallet restored from its words
 * has the same addresses. Not from the BIP32 master key that the same seed
 * gives: a descriptor wallet keeps the public half of that key and its chain
 * code unencrypted, so whoever can compute a secp256k1 private key from its
 * public key has the master private key from a copy of the wallet file, and
 * with it every key below it. The seed has no public form. There is no public
 * derivation: making a new address needs the seed, which is why unused
 * addresses are kept ready.
 *
 * All methods take the wallet's own lock.
 */
class PQScriptPubKeyMan : public ScriptPubKeyMan
{
public:
    /** Gives the 64 bytes of the BIP39 seed, or false while the wallet is locked or if it holds no mnemonic. */
    using SeedFn = std::function<bool(SecureVector&)>;
    using KeyId = std::pair<PQAddressType, uint32_t>;

    /** permit_dir is where the files that stateful signing needs outside the wallet file are kept. */
    PQScriptPubKeyMan(WalletStorage& storage, RecursiveMutex& wallet_mutex, SeedFn seed, uint32_t coin_type, unsigned int keypool_size, fs::path permit_dir);

    //! Loading from the wallet database
    void LoadKey(PQAddressType type, uint32_t index, const PQKeyRecord& record);
    void LoadState(PQAddressType type, uint32_t index, const PQKeyState& state);
    void LoadUsedState(PQAddressType type, uint32_t index, uint64_t state, const PQUsedState& used);
    void LoadNextIndex(PQAddressType type, uint32_t next);
    void LoadMeta(const PQMeta& meta);
    void LoadStatefulPermit(const PQStatefulPermit& permit);
    void LoadStatefulEnded(const PQStatefulEnded& ended);
    /**
     * Hand the loaded scripts to the wallet. A file that is a copy, or that holds no permission,
     * gives up every state it has left, in memory: nothing is written until the load is known
     * to go through, which is when CommitLoad() is called.
     */
    void FinishLoad(bool is_copy);
    /**
     * The wallet is loaded and will be used. Record what FinishLoad() decided, then compare the
     * permission with its counterpart outside the wallet file, and replace both. A node does
     * this once for each wallet it loads, after everything that can still refuse the wallet.
     * Until it is done nothing is signed statefully, and a tool that only reads the file never
     * does it. Returns false if something could not be recorded; the session is stateless then.
     */
    bool CommitLoad();
    /**
     * Whether the wallet has seen everything the chain holds, asked each time a stateful
     * signature is considered. A wallet that is behind may not have seen its own later
     * signatures, which is the state a restored snapshot of the machine is in.
     */
    void SetCaughtUpCheck(std::function<bool()> caught_up);
    /** Why the wallet does not count as caught up, for the user. Empty if it does. */
    void SetWaitingReason(std::function<std::string()> waiting_reason);
    /** Why stateful signing waits although it is allowed, or empty. */
    std::string StatefulWaitingReason() const;
    /**
     * Whether a signature by one of this wallet's keys that the wallet did not make means
     * something to it: it signs with a state, or did. Such a wallet asks the node for the
     * transactions its mempool refuses.
     */
    bool WatchesForSecondSigner() const;
    /** Called, with the wallet's lock held, when WatchesForSecondSigner() may have changed. */
    void SetWatchChanged(std::function<void()> watch_changed);
    /**
     * The seed of this wallet was generated in this session, by this wallet, which is the only
     * time it is known not to exist anywhere else. Not recorded: a wallet loaded from a file
     * cannot be given the permission to sign statefully.
     */
    void SetSeedGeneratedHere(const uint256& seed_id);
    /** Identifies the seed the keys derive from now, or nullopt without the seed. */
    std::optional<uint256> SeedId() const;
    static std::optional<uint256> ComputeSeedId(const SeedFn& seed, uint32_t coin_type);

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
     * Learn from a spend of one of our outputs that was seen in the mempool or in a block.
     * Every stateful signature this wallet makes is recorded with the message it signs before
     * it is made. A stateful signature of one of our keys that is not one of those was made
     * by another signer, which ends stateful signing here for good. The key is marked as
     * reused if it used a state for which another signature is known, and so is every key this
     * wallet signed statefully with: the other signer may have used the same states.
     */
    void ObserveSpend(WalletBatch& batch, const CScript& spent_script, const CScript& script_sig);
    /**
     * The same for a spend that no node validated: a transaction that was refused because it
     * conflicts with another spend of the same output, which is what the transaction of a
     * second signer looks like when ours came first. Nothing is taken from it but a SHRINCS
     * signature that this wallet verifies itself, against the message the transaction commits
     * to. txdata must hold every output the transaction spends, as whoever made the
     * transaction knew them: the wallet need not have them, and need not trust who names
     * them, since a signature that verifies over any set of outputs was made with the key.
     * Returns whether the input carries such a signature.
     */
    bool ObserveUnvalidatedSpend(WalletBatch& batch, const CScript& spent_script, const CTransaction& tx, unsigned int input,
                                 const PrecomputedTransactionData& txdata);
    /**
     * Whether ObserveUnvalidatedSpend could learn anything from this input: it spends one of
     * this wallet's addresses that has a SHRINCS key, through one of that address's leaves,
     * with something of the size of a signature made with a state, and it is not a spend
     * that was found signed with the key before. Costs no signature check and no hash but the
     * one that names the spend.
     */
    bool WantsUnvalidatedSpend(const CScript& spent_script, const CTxIn& txin) const;

    /** Whether the next SHRINCS signature of a key that has states left would be stateful. */
    bool IsStatefulAllowed() const;
    /** Whether stateful signing is allowed and only waits for the wallet to catch up with the chain. */
    bool IsStatefulWaiting() const;
    bool HasStatefulPermit() const;
    std::optional<PQStatefulEnded> GetStatefulEnded() const;
    /** Give the permission to sign statefully. promise must be PQ_STATEFUL_PROMISE. */
    util::Result<void> EnableStateful(const std::string& promise);
    /** Take the permission away, for good. */
    void DisableStateful();

    /** Scripts of the keys marked as reused. */
    std::vector<CScript> ReusedScripts() const;
    std::optional<PQAddressType> TypeOfScript(const CScript& script) const;
    /** What the user has to be told, as it stands now. */
    std::vector<std::string> Warnings() const;
    /** What the user has to be told once: events since the last call. */
    std::vector<std::string> TakeAlerts();

    /**
     * Between these two calls, each request for the size of a signature of one key counts as
     * one more input that signs with one more state. An estimate can be made inside another:
     * the size of one transaction while coins are still being chosen for it. The coins that
     * are looked at then are at least as many as the ones chosen, so what was allowed for
     * each of them is never less than what the transaction needs.
     *
     * exact: the transaction is signed before the wallet's lock is released, so no other
     * signature can take a state in between and each input is sized at the state it will use.
     * Otherwise each is allowed PQ_SIGNATURE_SIZE_STATE_HEADROOM states more. The outermost
     * estimate decides.
     */
    void BeginSizeEstimate(bool exact = false);
    void EndSizeEstimate();

    //! Remembers why moving the coins of a reused key failed. False if it failed for this reason before.
    bool NoteSweepFailure(const std::string& reason);
    //! Whether the automatic move should wait after a failure: each attempt takes a new address.
    bool SweepIsWaiting() const;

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
        bool reused{false};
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
    const SeedFn m_seed;
    const uint32_t m_coin_type;
    const unsigned int m_keypool_size;
    const fs::path m_permit_dir;

    std::map<KeyId, Entry> m_entries;
    mutable std::map<KeyId, PQKeyState> m_states;
    std::map<PQAddressType, uint32_t> m_next_index;
    std::map<CScript, KeyId> m_scripts;
    std::map<pqsig::TypedPubKey, KeyId> m_typed_keys;
    std::map<CKeyID, KeyId> m_ecdsa_keys;
    mutable std::map<KeyId, std::map<uint64_t, PQUsedState>> m_used;
    std::optional<PQMeta> m_meta;
    std::string m_sweep_failure;
    std::chrono::seconds m_sweep_retry_after{0};
    mutable std::optional<PQStatefulPermit> m_permit;
    //! The permit was compared with its counterpart outside the wallet file and agreed.
    mutable bool m_permit_verified{false};
    mutable std::optional<PQStatefulEnded> m_ended;
    std::optional<uint256> m_seed_generated_here;
    mutable std::vector<std::string> m_alerts;
    //! Inputs counted per key in each size estimate that is going on, the innermost last.
    mutable std::vector<std::map<KeyId, uint64_t>> m_size_estimates;
    bool m_size_estimate_exact{false};
    //! Whether the wallet had caught up with the chain when the outermost size estimate began.
    std::optional<bool> m_caught_up_in_estimate;
    PQChainState m_chain_state;
    std::function<bool()> m_caught_up;
    std::function<std::string()> m_waiting_reason;
    std::function<void()> m_watch_changed;
    //! What ObserveUnvalidatedSpend found signed with a key of this wallet and has nothing more
    //! to learn from: an input by its outpoint and script, and a signature by its message.
    //! The last MAX_UNVALIDATED_KNOWN of them; what was forgotten is looked at again.
    std::set<uint256> m_unvalidated_known;
    std::deque<uint256> m_unvalidated_known_in_order;
    void NoteUnvalidatedKnown(const uint256& id);
    //! What FinishLoad() decided and CommitLoad() has yet to record.
    bool m_load_is_copy{false};
    //! The keys this wallet signed statefully with are marked as reused. None is added after that.
    bool m_signed_keys_marked{false};
    bool m_load_committed{false};

    /** The 64 bytes all keys of one address derive from for the given role, or nullopt without the seed. */
    std::optional<std::array<unsigned char, 64>> DeriveSecret(PQAddressType type, uint32_t index, uint8_t role, uint256* seed_id = nullptr) const;
    bool EnsureMeta(bilingual_str& error);
    bool GenerateKey(WalletBatch& batch, PQAddressType type, uint32_t index, bilingual_str& error);
    bool BuildEntry(Entry& entry, PQAddressType type) const;
    void IndexEntry(const KeyId& id, const Entry& entry);
    uint32_t ReadyCount(PQAddressType type) const;

    /**
     * Stop signing statefully, for good. In memory first, so that it holds for this session
     * whatever happens to the writes. Returns whether it is recorded.
     */
    bool EndStateful(const std::string& reason, bool another_signer, bool superseded = false) const;
    /** Whether the states this file recorded as signed with could have been used by a copy too: it held the permission. */
    bool HeldPermission() const;
    bool SetReused(WalletBatch& batch, const KeyId& id, const std::string& message);
    void MarkReused(WalletBatch& batch, const KeyId& id, uint64_t state);
    void MarkSignedKeysReused(WalletBatch& batch);
    /** A stateful signature of one of our keys that is known to be valid, at the state it names. */
    void NoteSignature(WalletBatch& batch, const KeyId& id, uint64_t state, Span<const unsigned char> signature);
    /** The sum the permit is bound to. */
    uint64_t StatesTaken() const;
    void VerifyPermit();
    bool CaughtUp() const;
    /** The state to sign message with, recorded as used for it, or nullopt for the stateless path. */
    std::optional<uint64_t> TakeState(const KeyId& id, const uint256& message, bool& failed) const;

    /** The leaves a spend may use now, the preferred one first. */
    std::vector<pqsig::LeafSpend> SpendableLeaves(const KeyId& id) const;
    /** The state counter the next signature of this key would use, or nullopt for the stateless path. */
    std::optional<uint64_t> NextStatefulCounter(const KeyId& id) const;
    bool SignPQ(Span<const unsigned char> typed_pubkey, const uint256& sighash, std::vector<unsigned char>& sig) const;
    size_t SignatureSize(Span<const unsigned char> typed_pubkey) const;
    bool GetEcdsaKey(const CKeyID& keyid, CKey& key) const;
    bool GetEcdsaPubKey(const CKeyID& keyid, CPubKey& pubkey) const;
};

/** A size estimate that ends with its scope. man may be null. */
class PQSizeEstimate
{
    PQScriptPubKeyMan* const m_man;

public:
    explicit PQSizeEstimate(PQScriptPubKeyMan* man, bool exact = false) : m_man{man}
    {
        if (m_man) m_man->BeginSizeEstimate(exact);
    }
    ~PQSizeEstimate()
    {
        if (m_man) m_man->EndSizeEstimate();
    }
    PQSizeEstimate(const PQSizeEstimate&) = delete;
    PQSizeEstimate& operator=(const PQSizeEstimate&) = delete;
};

} // namespace wallet

#endif // BITCOIN_WALLET_PQSCRIPTPUBKEYMAN_H
