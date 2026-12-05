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
#include <wallet/platformkeys.h>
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
//! The last index a key of an address type can have. No wallet comes near it: a record beyond
//! it in a wallet file was not written by this software, and is not taken.
inline constexpr uint32_t PQ_MAX_KEY_INDEX{0x7fffffff};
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
    //! -1, or the height of the wallet's last block when the key was made, if that was after
    //! the wallet was given the permission to sign statefully. Another copy of the wallet may
    //! have made the key earlier and signed with it in a block this wallet went through
    //! without knowing the script. Until a scan from the block of the permission has covered
    //! the script, the key signs stateless.
    int32_t scan_to{-1};
    //! The block at that height then, or null if the wallet had no block. A payment at the
    //! address shows that another wallet made it first only in that block or below it: a
    //! block of another branch was connected when this wallet had the script.
    uint256 scan_to_hash{};
    //! When the key was made is not known: a version without the rule made it, and the key
    //! waits for a scan up to the block at which this version first loaded it. A payment at
    //! its address in a block before that says nothing: it may be one this wallet asked for.
    bool made_at_unknown{false};
    //! Not stored: the record was written by a version without the rule (CommitLoad has
    //! such a key wait for a scan).
    bool before_scan_rule{false};
    //! While the key waits (scan_to is not -1): -1, or the height up to which a scan that ended
    //! early has looked for the script, and the block there. The next scan goes on after it
    //! if that block is still in the chain.
    int32_t scanned_to{-1};
    uint256 scanned_to_hash{};
    //! Not stored: -1, or the height of a block that may pay the key and that this node has
    //! pruned. No scan on this node gets the key past it.
    int32_t scan_lacks_block{-1};

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << next << reused << scan_to << scan_to_hash << made_at_unknown;
        if (scan_to >= 0 && scanned_to >= 0) s << scanned_to << scanned_to_hash;
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> next >> reused;
        scan_to = -1;
        scan_to_hash.SetNull();
        made_at_unknown = false;
        before_scan_rule = s.empty();
        if (!s.empty()) s >> scan_to;
        if (!s.empty()) s >> scan_to_hash;
        if (!s.empty()) s >> made_at_unknown;
        scanned_to = -1;
        scanned_to_hash.SetNull();
        scan_lacks_block = -1;
        if (!s.empty()) s >> scanned_to;
        if (!s.empty()) s >> scanned_to_hash;
        if (scan_to < 0 || scanned_to < 0) {
            scanned_to = -1;
            scanned_to_hash.SetNull();
        }
    }
};

/**
 * How the keys of a wallet derive from its seed. A scheme that was in a version that others
 * ran is never removed from here: its keys can be signed with for as long as coins may be at
 * their addresses. New addresses are made by the current scheme only, and only in a wallet
 * whose addresses are all of that scheme.
 */
enum class PQKeyScheme : uint8_t {
    //! A record of a version that wrote no number: one of the two below, told apart by the
    //! identifier of the seed once the seed can be read.
    UNKNOWN = 0,
    //! HMAC-SHA512 under the BIP 32 key at m/9'/coin'/64'/0'. A wallet file holds the public
    //! half of the BIP 32 master key unencrypted, so these keys are no safer than that key.
    //! For signing only.
    BIP32_BRANCH = 1,
    //! HMAC-SHA512 under a root that is itself an HMAC-SHA512 of the BIP 39 seed and the coin type.
    BIP39_SEED = 2,
};
inline constexpr PQKeyScheme PQ_KEY_SCHEME_CURRENT{PQKeyScheme::BIP39_SEED};

struct PQMeta {
    //! Identifies the seed the records belong to, as the scheme names it.
    uint256 seed_id;
    uint8_t scheme{static_cast<uint8_t>(PQKeyScheme::UNKNOWN)};

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << seed_id << scheme;
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> seed_id;
        scheme = static_cast<uint8_t>(PQKeyScheme::UNKNOWN);
        if (!s.empty()) s >> scheme;
    }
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
    //! The wallet's last block when the permission was given, or -1 and null if it had none or
    //! the record is of a version that did not write it. No copy of the permission can be
    //! older, so no other signer can have signed with a state in that block or before it.
    int32_t birth_height{-1};
    uint256 birth_hash;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << id << token << seed_id << states_taken << birth_height << birth_hash;
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> id >> token >> seed_id >> states_taken;
        birth_height = -1;
        birth_hash.SetNull();
        if (!s.empty()) s >> birth_height >> birth_hash;
    }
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
    /** Gives the BIP 32 key at a hardened path under the wallet's master key, for the keys of PQKeyScheme::BIP32_BRANCH. */
    using LegacyBranchFn = std::function<bool(const platformkeys::Path&, platformkeys::ExtKey256&)>;
    /**
     * Shows take the BIP39 seed of each descriptor of the wallet that holds its words, whether
     * the descriptor is active or not, until take says that it is the one. False if none was.
     */
    using SeedSearchFn = std::function<bool(const std::function<bool(const SecureVector&)>& take)>;
    /** The same for the BIP 32 key at a hardened path under each master key in the wallet. */
    using LegacyBranchSearchFn = std::function<bool(const platformkeys::Path&, const std::function<bool(const platformkeys::ExtKey256&)>& take)>;
    using KeyId = std::pair<PQAddressType, uint32_t>;

    /** permit_dir is where the files that stateful signing needs outside the wallet file are kept. */
    PQScriptPubKeyMan(WalletStorage& storage, RecursiveMutex& wallet_mutex, SeedFn seed, LegacyBranchFn legacy_branch, uint32_t coin_type,
                      unsigned int keypool_size, fs::path permit_dir);

    /**
     * The seed of the keys this wallet has is the one its records name, wherever in the wallet
     * it is: a wallet whose active descriptors were replaced by those of another seed
     * (importdescriptors) still holds the words its post-quantum keys were made from. seed and
     * legacy_branch of the constructor give the active seed, which is where the keys of a
     * wallet without records come from; these go through every descriptor.
     */
    void SetSeedSearch(SeedSearchFn seeds, LegacyBranchSearchFn legacy_branches);
    /**
     * Why this version cannot sign for the coins at this wallet's post-quantum addresses, or
     * nullopt if it can, or cannot tell (a locked wallet whose seed has not been read yet):
     * their derivation scheme is of a later version, or the wallet does not hold their seed.
     * Such coins are not spendable, and are not chosen for a payment.
     */
    std::optional<std::string> CannotSignReason() const;
    /** The descriptors of the wallet have changed, or it was unlocked: what CannotSignReason() found is asked again. */
    void SeedSourcesChanged();
    /** The scheme number in the wallet's records, also one this version does not know. Nullopt without records. */
    std::optional<uint8_t> RecordedSchemeNumber() const;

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
     * The seed of this wallet was generated in this session, by this wallet, which is the only
     * time it is known not to exist anywhere else. Not recorded: a wallet loaded from a file
     * cannot be given the permission to sign statefully.
     */
    void SetSeedGeneratedHere(const uint256& seed_id);
    /**
     * Identifies the seed the keys of this wallet derive from by the current scheme: the one
     * its records name, if the wallet holds it, and the active one for a wallet without
     * records. Nullopt if that seed cannot be read.
     */
    std::optional<uint256> SeedId() const;
    static std::optional<uint256> ComputeSeedId(const SeedFn& seed, uint32_t coin_type);
    /**
     * The scheme the records of this wallet were made by: the current one for a wallet without
     * records, nullopt for records of a version that wrote no number while the seed cannot be
     * read (a locked wallet), UNKNOWN for a number this version does not know.
     */
    std::optional<PQKeyScheme> KeyScheme() const;
    /** Whether this wallet may make and hand out addresses: its records are of the current scheme. Says why not. */
    bool MayMakeAddresses(bilingual_str& error) const;
    /**
     * The block the wallet has gone through last, for the rule that a key made after the
     * permission to sign statefully signs stateless until a scan has covered its script.
     */
    void SetChainPosition(std::function<std::optional<std::pair<int, uint256>>()> position);
    /**
     * Where the SHRINCS keys of this wallet are named, the ones it has and each one it makes,
     * and where a name is taken back (the second argument false): a node records what it
     * verifies of signatures made with a state under keys that were named to it, and of no
     * others (ObserveVerifiedSignature). A key that is known to have signed twice is no
     * longer named: there is nothing more to learn of it. The namer returns whether the node
     * has the names for good. While it has not, no address is handed out and no key signs
     * with a state: a second signer of such a key would not be found out.
     */
    void SetKeyNamer(std::function<bool(const std::vector<pqsig::TypedPubKey>&, bool)> namer);
    /** Takes back every name this wallet gave: it is being unloaded. */
    void UnnameKeys();
    /** Whether the wallet is loaded as far as it has to be to compare what a node recorded. */
    bool IsLoadCommitted() const;
    /** The keys that wait for such a scan. */
    std::set<KeyId> KeysWaitingForScan() const;
    /** The height such a scan has to start at or before, or nullopt if nothing waits. */
    std::optional<int> ScanFromHeight() const;
    /**
     * A scan of the chain from start_height to end_height is done, and looked in every block
     * for the scripts of keys, which is what KeysWaitingForScan() returned when it started.
     * Those of them that were made at or before end_height sign with a state from now on.
     */
    void NoteScanned(const std::set<KeyId>& keys, int start_height, int end_height);
    /** What a scan for one key that waits has to do: look for the script in every block of the chain from one height to another. */
    struct ScanNeed {
        KeyId id;
        CScript script;
        int from;
        int to;
    };
    /**
     * That, for every key that waits and that a scan on this node can still do something for.
     * lower is the first block that may hold something of another signer
     * (CWallet::PQStatefulScanStart). A key that an earlier scan has looked for up to a block
     * which is_in_chain says the chain still has at that height begins after it.
     */
    std::vector<ScanNeed> ScanNeeds(int lower, const std::function<bool(int, const uint256&)>& is_in_chain) const;
    /**
     * A scan has looked for the script of each of these keys in every block from the height
     * given with the key to end_height, where the block is end_hash. A key made at or before
     * end_height signs with a state from now on; for another, the next scan goes on from there.
     */
    void NoteScannedFor(const std::map<KeyId, int>& from, int end_height, const uint256& end_hash);
    /** The block at this height may pay these keys, and the node has pruned it: no scan on this node gets them further. */
    void NoteScanLacksBlock(const std::set<KeyId>& keys, int height);
    /** How many keys wait for a scan that this node cannot do, and the lowest block that it lacks for one of them. */
    std::optional<std::pair<unsigned int, int>> ScanLacksBlocks() const;
    /** The block the wallet was at when it was allowed to sign with a state; height -1 if a version that did not record it gave the permission. */
    std::optional<std::pair<int, uint256>> StatefulBirth() const;
    /**
     * A block at this height pays one of our scripts. If the key waits for a scan and the block
     * is the wallet's block when the key was made, or one below it, whoever was paid made the
     * address before this wallet did: another wallet holds the seed. is_at_or_below says
     * whether the paying block is the block with the given hash or an ancestor of it; without
     * it, and for a key whose block is not on record, the height decides.
     */
    void NotePaymentInBlock(const CScript& script, int height, const std::function<bool(const uint256&)>& is_at_or_below = {});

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
     * The same for what a node recorded of a signature that it verified under the key in a
     * transaction it then refused, which is what the transaction of a second signer is when
     * ours came first. The node verifies such signatures for every transaction alike,
     * whatever wallets it has, and records the message each verified for: for a state this
     * wallet signed with, that message is compared with the one on record, and nothing is
     * verified here. Returns whether the key is one of this wallet's.
     */
    bool ObserveVerifiedSignature(const pqsig::LedgerEntry& seen);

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
        //! The key was made after the permission to sign statefully and no scan has covered it yet
        bool waits_for_scan{false};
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
    const LegacyBranchFn m_legacy_branch;
    SeedSearchFn m_seed_search;
    LegacyBranchSearchFn m_legacy_branch_search;
    //! The 64 bytes the keys of PQKeyScheme::BIP39_SEED derive from: of the seed the records
    //! name, or of the active seed for a wallet without records
    bool OwnRoot(std::array<unsigned char, 64>& root) const;
    //! The branch the keys of PQKeyScheme::BIP32_BRANCH derive from, under the master key the records name
    bool OwnLegacyBranch(platformkeys::ExtKey256& branch) const;
    //! What CannotSignReason() found last: nullopt if it has not been asked since the sources changed
    struct CannotSign {
        bool locked;
        std::optional<std::string> reason;
    };
    mutable std::optional<CannotSign> m_cannot_sign;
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
    //! The name of the signature this wallet made with a state of a key, where it is known: from
    //! the signing, or from the first time it was seen and verified for the message on record.
    //! The same signature seen again costs a comparison.
    mutable std::map<std::pair<KeyId, uint64_t>, uint256> m_own_signature_ids;
    std::function<std::optional<std::pair<int, uint256>>()> m_chain_position;
    std::function<bool(const std::vector<pqsig::TypedPubKey>&, bool)> m_key_namer;
    //! The keys this wallet has named and not taken back
    std::set<pqsig::TypedPubKey> m_named_keys;
    void NameKey(const KeyId& id, const pqsig::TypedPubKey& pubkey);
    //! The keys that NameKey has taken up since the node was last told: those of a wallet
    //! file while it is loaded (CommitLoad tells the node), and those of a top-up while it
    //! makes them (m_names_held_back)
    std::vector<pqsig::TypedPubKey> m_names_to_send;
    bool m_names_held_back{false};
    //! The node was told and did not take them: they are still in m_names_to_send
    bool m_names_not_recorded{false};
    bool SendNames();
    //! The scheme of the records, once it is known (KeyScheme)
    mutable std::optional<PQKeyScheme> m_scheme;
    //! Whether the user was told that this wallet's addresses are of an earlier scheme
    bool m_scheme_warned{false};
    //! What FinishLoad() decided and CommitLoad() has yet to record.
    bool m_load_is_copy{false};
    //! The keys this wallet signed statefully with are marked as reused. None is added after that.
    bool m_signed_keys_marked{false};
    bool m_load_committed{false};

    /** The 64 bytes all keys of one address derive from for the given role, or nullopt without the seed. */
    std::optional<std::array<unsigned char, 64>> DeriveSecret(PQAddressType type, uint32_t index, uint8_t role, uint256* seed_id = nullptr) const;
    bool EnsureMeta(bilingual_str& error);
    //! The height a scan for keys made after the permission has to start at or before
    int ScanStart() const;
    /** Write down the scheme of records that have no number, once it is known, and tell the user if it is an earlier one. */
    void RecordScheme();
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
    /** A stateful signature of one of our keys that is known to be valid, at the state it names. signature_id is pqsig::SignatureId(signature). */
    //! verified_message: the message that a node verified the signature for, where one did
    void NoteSignature(WalletBatch& batch, const KeyId& id, uint64_t state, Span<const unsigned char> signature, const uint256& signature_id,
                       const uint256* verified_message = nullptr);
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
