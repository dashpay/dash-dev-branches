// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_LEDGER_H
#define BITCOIN_PQSIG_LEDGER_H

#include <pqsig/pqsig.h>
#include <pqsig/shrincs.h>
#include <span.h>
#include <sync.h>
#include <uint256.h>
#include <util/fs.h>

#include <array>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace pqsig {

/**
 * What a node has verified of the signatures that the holders of named keys made with a state:
 * for a key and a state, the first message that a signature verified for, and a second one if a
 * signature for another message with the same state verified later. A wallet that signs with a
 * state reads it and compares it with what it signed.
 *
 * Wallets name their SHRINCS keys. A signature under a key that nobody named changes nothing
 * here, whoever made it and however many there are: every signature is asked against a table of
 * tags in the same way, on every node, and only a key that was named is looked at further. The
 * names are exact. Nothing that is recorded under a named key is dropped for lack of room: a key
 * of the structure read here has LedgerCapacity() states, and a state holds two messages.
 *
 * A name is for good. A wallet that is unloaded, or that is not loaded when the node starts, is
 * still told what was verified under its keys meanwhile: it reads the ledger from its beginning
 * when it is loaded. With KeepIn() the names and the record are in a file and taken up from
 * it when the node starts: what was recorded is not lost with the process. Whatever is added
 * is written to the file before Name() or Note() returns, so that it outlives the process
 * from then on, and is committed to the disk by a thread of the ledger's own, outside the
 * ledger's lock. Name() returns when its names are committed: a wallet waits for that.
 * Note() does not wait: it runs where a peer's message is handled, and waiting for a disk
 * there would be milliseconds that only the node of the key's wallet spends. For the same
 * reason nothing commits to a disk while it holds the lock, which Note() takes for every
 * signature on every node. (A write to the file is made under the lock. On a file system
 * that lets no write into a file while that file is committed, btrfs for one, a write that
 * meets a commit waits for it there; only the node of a named key writes.) After each
 * commit the thread writes how far the file is
 * committed; a node that starts drops what a write that was cut short left behind that
 * point, and refuses a file that is damaged before it. The only way to add a name is to load
 * a wallet on this node, and the only way to add to the record is a signature that verifies
 * under a named key, so no peer makes either grow.
 */
class SignatureLedger
{
public:
    //! The structure of the keys that wallets of this software make and name: the state of a
    //! signature is read as that structure encodes it.
    static constexpr uint8_t SHAPE{shrincs::SHAPE_UNBALANCED};
    static constexpr uint8_t DEPTH{shrincs::FXMSS_HEIGHT};

    //! A typed key is shorter than this
    static constexpr size_t MAX_KEY_SIZE{255};

    SignatureLedger(uint64_t k0, uint64_t k1);
    ~SignatureLedger();

    /**
     * Keeps the names and the record in this file from now on, and takes up what an earlier
     * run kept there. The file is made when the first key is named. What stands behind the
     * last point up to which the file is known to be committed, and is no whole record, is
     * what a write that was cut short left: it is dropped. A file that is damaged before
     * that point, or is no such file, is an error, which is returned, and nothing is kept in
     * the file then. failed_to_commit is called, from the ledger's thread, if a commit to
     * the disk fails.
     */
    std::optional<std::string> KeepIn(const fs::path& path, std::function<void()> failed_to_commit = {}) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Whether a name or a change could not be written to the file, or committed. It is in memory then, and no further. */
    bool FailedToKeep() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Returns when every change so far is committed to the disk, or could not be. */
    void WaitUntilCommitted() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * A wallet names these typed keys. Returns when a new name is committed to the disk, and
     * false if it could not be: the caller does not use the keys then.
     */
    [[nodiscard]] bool Name(const std::vector<std::vector<uint8_t>>& pubkeys) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** A signature that verified under its key for its message. Returns whether the ledger changed. */
    bool Note(const VerifiedStatefulSignature& verified) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** The changes after this sequence number, in their order. */
    std::vector<LedgerEntry> Since(uint64_t sequence) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Tests only: forgets every name and change, of a ledger that keeps nothing in a file. */
    void ForgetEverythingForTesting() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    size_t NamedKeys() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    size_t Entries() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    size_t TagSlots() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    static constexpr size_t SLOTS_IN_A_BUCKET{4};
    //! The table every node has from its start, with or without a wallet: 256 KiB
    static constexpr size_t MIN_BUCKETS{size_t{1} << 13};
    using Bucket = std::array<uint64_t, SLOTS_IN_A_BUCKET>;

    struct Message {
        uint256 message;
        uint256 signature_id;
        uint64_t sequence;
    };
    struct State {
        Message first;
        std::optional<Message> second;
    };
    struct Key {
        std::map<uint64_t, State> states;
    };
    using Keys = std::map<std::vector<uint8_t>, Key>;

    const uint64_t m_k0;
    const uint64_t m_k1;
    mutable Mutex m_mutex;
    //! A tag for each named key, in one of the two buckets that the tag itself gives. 0 is an empty slot.
    std::vector<Bucket> m_tags GUARDED_BY(m_mutex);
    size_t m_tag_count GUARDED_BY(m_mutex){0};
    Keys m_keys GUARDED_BY(m_mutex);
    //! Every change by its sequence number: the key and the state it is under
    std::map<uint64_t, std::pair<Keys::const_iterator, uint64_t>> m_changes GUARDED_BY(m_mutex);
    uint64_t m_sequence GUARDED_BY(m_mutex){0};
    //! Where the names and the record are kept, if anywhere
    fs::path m_path GUARDED_BY(m_mutex);
    FILE* m_file GUARDED_BY(m_mutex){nullptr};
    bool m_failed_to_keep GUARDED_BY(m_mutex){false};
    //! How many bytes the file has, where its last record that is no mark of a commit ends,
    //! and up to where it is committed to the disk
    uint64_t m_file_end GUARDED_BY(m_mutex){0};
    uint64_t m_content_end GUARDED_BY(m_mutex){0};
    uint64_t m_committed_through GUARDED_BY(m_mutex){0};
    //! The directory has a new entry for the file, which is not committed yet
    bool m_directory_uncommitted GUARDED_BY(m_mutex){false};
    bool m_stop_committing GUARDED_BY(m_mutex){false};
    mutable std::condition_variable m_commit_wanted;
    mutable std::condition_variable m_commit_done;
    std::function<void()> m_failed_to_commit GUARDED_BY(m_mutex);
    //! Commits what was written; runs from when there is a file to the end of the ledger.
    //! Once it runs, m_file is not replaced and not closed before it has ended.
    std::thread m_commit_thread;
    void CommitChanges() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    uint64_t Tag(Span<const uint8_t> pubkey) const;
    bool TagMatches(uint64_t tag) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    static bool PutTag(std::vector<Bucket>& tags, uint64_t tag);
    void AddTag(uint64_t tag) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! Returns the key if it is new
    std::optional<Keys::iterator> AddKey(const std::vector<uint8_t>& pubkey) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! Returns whether it is the first message for the key and state, or a second, different one
    bool Record(Keys::iterator key, uint64_t state, const uint256& message, const uint256& signature_id) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! Written to the file before it returns, and the thread is told to commit it. Nothing
    //! to do without a file.
    bool Keep(Span<const uint8_t> records) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void Forget() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    //! Takes up the records of a file; returns how many of the bytes were whole records
    size_t TakeUp(Span<const uint8_t> records) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
};

} // namespace pqsig

#endif // BITCOIN_PQSIG_LEDGER_H
