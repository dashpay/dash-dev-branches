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

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <utility>
#include <vector>

namespace pqsig {

/**
 * What a node has verified of the signatures that the holders of named keys made with a state:
 * for a key and a state, the first message that a signature verified for, and a second one if a
 * signature for another message with the same state verified later. A wallet that signs with a
 * state reads it and compares it with what it signed.
 *
 * Wallets name their SHRINCS keys and take the names back. A signature under a key that nobody
 * names changes nothing here, whoever made it and however many there are: every signature is
 * asked against a table of tags in the same way, on every node, and only a key that is named is
 * looked at further. The names are exact. Nothing that is recorded under a named key is dropped
 * for lack of room: a key of the structure read here has LedgerCapacity() states, and a state
 * holds two messages.
 */
class SignatureLedger
{
public:
    //! The structure of the keys that wallets of this software make and name: the state of a
    //! signature is read as that structure encodes it.
    static constexpr uint8_t SHAPE{shrincs::SHAPE_UNBALANCED};
    static constexpr uint8_t DEPTH{shrincs::FXMSS_HEIGHT};

    SignatureLedger(uint64_t k0, uint64_t k1);

    /** A wallet names these typed keys, each once. */
    void Name(const std::vector<std::vector<uint8_t>>& pubkeys) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** A wallet takes back names it gave. What is recorded under a key goes with its last name. */
    void Unname(const std::vector<std::vector<uint8_t>>& pubkeys) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** A signature that verified under its key for its message. Returns whether the ledger changed. */
    bool Note(const VerifiedStatefulSignature& verified) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** The changes after this sequence number, in their order. */
    std::vector<LedgerEntry> Since(uint64_t sequence) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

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
        unsigned int named{0};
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

    uint64_t Tag(Span<const uint8_t> pubkey) const;
    bool TagMatches(uint64_t tag) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    static bool PutTag(std::vector<Bucket>& tags, uint64_t tag);
    void AddTag(uint64_t tag) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void RemoveTag(uint64_t tag) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
};

} // namespace pqsig

#endif // BITCOIN_PQSIG_LEDGER_H
