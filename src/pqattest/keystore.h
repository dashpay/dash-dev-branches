// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_KEYSTORE_H
#define BITCOIN_PQATTEST_KEYSTORE_H

#include <pqattest/attkey.h>
#include <pqattest/pqsig.h>
#include <support/allocators/secure.h>
#include <sync.h>
#include <uint256.h>
#include <util/fs.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace pqattest {

enum class SignError {
    OK,
    //! The registered key is not this key, or does not cover the height
    NOT_COVERED,
    //! This height has already signed a different message
    CONFLICT,
    //! A height this process may have attested before it lost track (see SetFloor)
    BELOW_FLOOR,
    //! The scheme cannot sign this kind of message
    UNSUPPORTED,
    //! The journal could not be written: nothing was signed
    IO_ERROR,
    //! The signature did not verify against the public key: the tree cache or the key is damaged
    SELF_CHECK_FAILED,
    //! The XMSS tree cache failed and is being computed again in the background
    TREE_REBUILDING,
    //! The XMSS tree cache failed and could not be put right: the key signs nothing until restart
    TREE_FAILED,
    //! A journal write failed and what it left in the file could not be taken out again: the
    //! key signs nothing until restart
    JOURNAL_FAILED,
    //! Something else signs with this key: an attestation by it that this process did not make
    TWIN,
    //! The chain registers no key of this scheme or XMSS height: the key attests nothing
    NOT_REGISTRABLE,
};
[[nodiscard]] std::string SignErrorString(SignError error);

/** Which keys a chain registers (Consensus::PQCLParams). A key store generates no other. One
 *  that it finds in its directory is loaded without its tree and attests nothing: all it can
 *  still do is sign for leaving a slot it may hold. */
struct KeyPolicy {
    //! Bit (scheme - 1) for every scheme that can be registered
    uint8_t schemes{0xff};
    //! Smallest XMSS tree height that can be registered
    int min_xmss_height{0};
    [[nodiscard]] bool Takes(Scheme scheme, int xmss_height) const
    {
        const uint8_t value{static_cast<uint8_t>(scheme)};
        return value >= 1 && value <= 8 && ((schemes >> (value - 1)) & 1) != 0 &&
               (scheme != Scheme::XMSS || xmss_height >= min_xmss_height);
    }
};

/** A secret attestation key together with the durable record of the blocks it
 *  has attested. It lives in its own directory:
 *
 *    key.dat      scheme, chain, start height, seeds and public key; written once
 *    journal.dat  append-only: one checksummed record per attested height
 *    tree.dat     XMSS only: every node of the Merkle tree (public data)
 *
 *  What a key may sign twice and what not is decided by what the key is, not by
 *  what its journal remembers:
 *
 *  - An XMSS key is made for one chain and one start height, and its public key
 *    commits to both (CAttestationKey::IsBoundTo). Leaf i signs an attestation
 *    of a block at height start + i and nothing else, in this class and in
 *    consensus.
 *  - Everything that is not an attestation (proof of possession, authorisation
 *    of a successor, exit) is signed by the key's management key with SLH-DSA,
 *    which has no state. A copy of the key with an old journal, with no
 *    journal, or running a second time can sign any number of them.
 *
 *  The journal guards the one thing left: one block per height. A record is
 *  written and synced to disk before the signature it describes is computed,
 *  and a height whose record names a different block is refused. A floor below
 *  which nothing new is attested after a restart covers a journal that was
 *  restored from an older copy. Two processes with one key defeat both; what
 *  they can then get out of the key is two blocks attested at one height. A
 *  key that sees an attestation of its own that it did not make stops
 *  attesting (ObserveAttestation). */
class SigningKey
{
public:
    /** What a key is made for. An XMSS key's first leaf stands for `start_height`; for
     *  ML-DSA-65 the start height is 0. */
    struct Binding {
        uint256 chain_id;
        int32_t start_height{0};
    };

    /** Creates a new key in `dir`, which must not exist. For XMSS this computes
     *  the whole tree: about 2^h * 0.8 ms of CPU time, spread over `threads`. */
    static std::unique_ptr<SigningKey> Generate(const fs::path& dir, Scheme scheme, int xmss_height,
                                                const Binding& binding, int threads, std::string& error,
                                                const std::function<bool()>& interrupt = {});
    /** For tests and benchmarks: as Generate() with a given seed instead of fresh randomness.
     *  The seed is SeedSize(scheme) bytes: the scheme's own seed, for XMSS without its SEED
     *  and followed by the three seeds of the management key. */
    static std::unique_ptr<SigningKey> GenerateFromSeed(const fs::path& dir, Scheme scheme, int xmss_height,
                                                        const Binding& binding, Span<const uint8_t> seed, int threads,
                                                        std::string& error, const std::function<bool()>& interrupt = {});
    [[nodiscard]] static size_t SeedSize(Scheme scheme);
    /** Loads a key and replays its journal. A key made for another chain is refused. A missing
     *  or foreign journal is replaced by a new one that records the loss; a damaged tree cache
     *  is rebuilt. `*environment` is set if the failure is not of the key's files but of what
     *  this process had to work with (no thread or no memory to compute the tree again, the
     *  tree not written): nothing is wrong with the key, and the same start may succeed later. */
    static std::unique_ptr<SigningKey> Load(const fs::path& dir, const uint256& chain_id, int threads,
                                            std::string& error, bool* environment = nullptr,
                                            const KeyPolicy& policy = {}) NO_THREAD_SAFETY_ANALYSIS;

    ~SigningKey();
    SigningKey(const SigningKey&) = delete;
    SigningKey& operator=(const SigningKey&) = delete;

    [[nodiscard]] Scheme GetScheme() const { return m_scheme; }
    [[nodiscard]] const std::vector<uint8_t>& PubKey() const { return m_pubkey; }
    [[nodiscard]] const uint256& GetId() const { return m_id; }
    //! The key as it is registered: there is one registration this key can have
    [[nodiscard]] const CAttestationKey& Registered() const { return m_registered; }
    [[nodiscard]] const uint256& ChainId() const { return m_binding.chain_id; }
    [[nodiscard]] std::optional<int> XmssHeight() const;
    [[nodiscard]] const fs::path& Directory() const { return m_dir; }

    /** Heights below `height` that have no journal record are not attested from
     *  now on. The floor only rises. A key that was loaded from disk refuses
     *  new heights until a floor has been set; a key generated by this process
     *  starts with floor 0. */
    void SetFloor(int height) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** The key refuses new heights until SetFloor() is called again: this process cannot vouch
     *  any more for what the key attested (Signer::Heartbeat). */
    void ForgetFloor() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] std::optional<int> Floor() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Attests a block of this key's chain. `registered` is the key as the masternode list holds
     *  it, which must be Registered(). Signing the same block again returns a signature without
     *  a new record; another block at the same height is CONFLICT. */
    [[nodiscard]] SignError SignAttestation(const CAttestationKey& registered, int32_t height, const uint256& block_hash,
                                            std::vector<uint8_t>& sig) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Signs a key-management message (PopHash, RotateHash, ExitHash): ML-DSA-65 with the key
     *  itself, XMSS with its SLH-DSA management key. No record is kept and none is needed. */
    [[nodiscard]] SignError SignManagement(const uint256& msg_hash, std::vector<uint8_t>& sig)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Signs a DomainSignHash. Only stateless schemes can. */
    [[nodiscard]] SignError SignDomain(const uint256& sign_hash, std::vector<uint8_t>& sig)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** The message this key attested at a height, if any */
    [[nodiscard]] std::optional<uint256> AttestedMessage(int32_t height) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** A valid attestation by this key of `block_hash` at `height` arrived from somewhere else.
     *  If this process cannot have made it, a second signer has the key (a copy of the node, a
     *  standby): the key stops attesting until the node is restarted, and true is returned the
     *  first time. Not made here means: another block at a height on record, or a height
     *  without a record that this process would have recorded (at or above its floor). Below
     *  the floor an unknown attestation may be this key's own from before a lost journal. */
    bool ObserveAttestation(int32_t height, const uint256& block_hash) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    struct Info {
        size_t attested_heights{0};
        std::optional<int> highest_attested_height;
        //! The journal was missing or belonged to another key when this key was last loaded
        bool journal_lost{false};
        std::optional<int> floor;
        //! Another signer was seen using this key: it does not attest until restart
        bool twin_detected{false};
        //! A journal write failed beyond repair: it does not attest until restart
        bool journal_failed{false};
        //! XMSS: "ok", "rebuilding", "failed", or "none" for a key the chain does not register
        std::string tree{"ok"};
        //! Whether the chain registers keys of this scheme and height (KeyPolicy)
        bool registrable{true};
    };
    [[nodiscard]] Info GetInfo() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    SigningKey() = default;

public:
    enum RecordType : uint8_t {
        RECORD_ATTESTATION = 1,  //!< height, message
        RECORD_JOURNAL_LOST = 2, //!< -1, zero: the journal before this record is gone
        RECORD_TYPE_LAST = RECORD_JOURNAL_LOST
    };

private:
    // Load() and Create() lock the mutex of a key nobody else has yet. A static function has
    // no way to state that it does not hold it, so the analysis is off for the two of them.
    static std::unique_ptr<SigningKey> Create(const fs::path& dir, Scheme scheme, int xmss_height, const Binding& binding,
                                              Span<const uint8_t> seed, int threads, std::string& error,
                                              const std::function<bool()>& interrupt) NO_THREAD_SAFETY_ANALYSIS;
    bool DeriveKeys(std::string& error);
    bool WriteKeyFile(std::string& error) const;
    bool BuildTreeFile(int threads, std::string& error, const std::function<bool()>& interrupt) const;
    bool OpenTreeFile(std::string& error) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool OpenTreeFileLocked(std::string& error) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool CreateJournal(bool lost, std::string& error) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool ReplayJournal(bool& usable, std::string& error) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool AppendRecord(RecordType type, int32_t height, const uint256& msg) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void ApplyRecord(RecordType type, int32_t height, const uint256& msg) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool ReadNode(int level, uint32_t index, Span<uint8_t> out) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    SignError SignRaw(std::optional<uint32_t> leaf, const uint256& msg, std::vector<uint8_t>& sig)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! Computes the tree file again and reopens it; runs on m_rebuild_thread
    void RebuildTree() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    enum class TreeState {
        OK,
        REBUILDING,
        FAILED,
        //! A key the chain does not register: never read, never computed
        NONE
    };

    fs::path m_dir;
    Scheme m_scheme{Scheme::MLDSA65};
    int m_xmss_height{0};
    Binding m_binding;
    //! ML-DSA-65: the seed. XMSS: SK_SEED || SK_PRF || SEED, the last being XmssPublicSeed().
    SecureVector m_seed;
    //! XMSS only: SK.seed || SK.prf || PK.seed of the management key
    SecureVector m_management_seed;
    //! ML-DSA-65 only: the expanded secret key
    SecureVector m_mldsa_seckey;
    //! XMSS only: the secret key of the management key
    SecureVector m_management_seckey;
    std::vector<uint8_t> m_pubkey;
    uint256 m_id;
    CAttestationKey m_registered;
    //! KeyPolicy::Takes() when the key was loaded
    bool m_registrable{true};

    mutable Mutex m_mutex;
    std::FILE* m_journal GUARDED_BY(m_mutex){nullptr};
    std::FILE* m_tree GUARDED_BY(m_mutex){nullptr};
    //! What each attested height signed
    std::map<int32_t, uint256> m_height_msgs GUARDED_BY(m_mutex);
    bool m_journal_lost GUARDED_BY(m_mutex){false};
    bool m_journal_failed GUARDED_BY(m_mutex){false};
    bool m_twin_detected GUARDED_BY(m_mutex){false};
    std::optional<int> m_floor GUARDED_BY(m_mutex);
    TreeState m_tree_state GUARDED_BY(m_mutex){TreeState::OK};
    //! One rebuild per process: a tree that fails again after it was computed anew is not the problem
    bool m_tree_rebuilt GUARDED_BY(m_mutex){false};
    std::thread m_rebuild_thread GUARDED_BY(m_mutex);
    std::atomic<bool> m_stop{false};
};

/** The two file formats, apart from the files: what Load() makes of the bytes it reads. */
namespace keyfile {
//! First four bytes of SHA-256, after the key file and after every journal record
[[nodiscard]] std::array<uint8_t, 4> Checksum(Span<const uint8_t> data);

struct KeyFile {
    Scheme scheme{Scheme::MLDSA65};
    int xmss_height{0};
    uint256 chain_id;
    int32_t start_height{0};
    SecureVector seed;
    SecureVector management_seed;
    std::vector<uint8_t> pubkey;
};
/** key.dat: "PQK2" | scheme | XMSS height | chain id (32) | start height (4, LE) | seed length |
 *  seed | management seed length | management seed | public key length (2, LE) | public key |
 *  checksum. Checks the format and that the lengths fit the scheme, not that the public key
 *  belongs to the seeds. */
[[nodiscard]] std::optional<KeyFile> ParseKeyFile(Span<const uint8_t> data, std::string& error);

inline constexpr size_t JOURNAL_HEADER_SIZE{4 + uint256::size()};
inline constexpr size_t JOURNAL_RECORD_SIZE{1 + 4 + uint256::size() + 4};
struct JournalRecord {
    uint8_t type{0};
    int32_t height{0};
    uint256 msg;
};
[[nodiscard]] std::array<uint8_t, JOURNAL_RECORD_SIZE> EncodeJournalRecord(const JournalRecord& record);

enum class JournalState {
    //! Every record up to `valid_size` is intact; what follows is at most one record that was
    //! being written: a partial one, or a whole one of zero bytes
    USABLE,
    //! No journal header, or the header of another key
    NOT_OURS,
    //! A record that fails its checksum, or of an unknown type, that is not such a tail
    DAMAGED,
};
struct Journal {
    JournalState state{JournalState::NOT_OURS};
    std::vector<JournalRecord> records;
    size_t valid_size{0};
};
/** journal.dat: "PQJ2" | key id | records of type (1) | height (4, LE) | message (32) |
 *  checksum. */
[[nodiscard]] Journal ParseJournal(Span<const uint8_t> data, const uint256& key_id);
} // namespace keyfile

/** Threads used to compute an XMSS tree when nothing else is asked for: at most four. */
[[nodiscard]] int DefaultKeyThreads();

/** The signing keys of one chain in `<datadir>/pqcl/keys`, one directory per key named by its id. */
class KeyStore
{
    const fs::path m_dir;
    const uint256 m_chain_id;
    const KeyPolicy m_policy;
    mutable Mutex m_mutex;
    std::map<uint256, std::shared_ptr<SigningKey>> m_keys GUARDED_BY(m_mutex);

public:
    KeyStore(fs::path dir, const uint256& chain_id, const KeyPolicy& policy = {}) :
        m_dir{std::move(dir)},
        m_chain_id{chain_id},
        m_policy{policy}
    {
    }

    /** Loads every key directory. Returns descriptions of the ones that failed because of
     *  what is in them; those that failed for want of a thread, memory or disk (see
     *  SigningKey::Load) go to `environment_failures`. A key the chain does not register is
     *  loaded without its tree and named in `not_registrable`. */
    std::vector<std::string> LoadAll(int threads, std::vector<std::string>* environment_failures = nullptr,
                                     std::vector<std::string>* not_registrable = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Generates a key for this store's chain, if the chain registers such keys. `start_height`
     *  is the block height of an XMSS key's first leaf and 0 for ML-DSA-65. */
    std::shared_ptr<SigningKey> Generate(Scheme scheme, int xmss_height, int32_t start_height, int threads,
                                         std::string& error, const std::function<bool()>& interrupt = {})
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] std::shared_ptr<SigningKey> Get(const uint256& key_id) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** SigningKey::ObserveAttestation for the key with this id, if this store has it. */
    bool ObserveAttestation(const uint256& key_id, int32_t height, const uint256& block_hash)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Attests a block with one of this store's keys. The rule is the node's, not the key's: no
     *  key of this store signs a block at a height at which another of them signed a different
     *  one. A masternode whose key was replaced on one of two branches would otherwise attest
     *  both branches, each key seeing a clean journal. */
    SignError SignAttestation(SigningKey& key, const CAttestationKey& registered, int32_t height,
                              const uint256& block_hash, std::vector<uint8_t>& sig) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] std::vector<std::shared_ptr<SigningKey>> All() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    [[nodiscard]] const fs::path& Directory() const { return m_dir; }
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_KEYSTORE_H
