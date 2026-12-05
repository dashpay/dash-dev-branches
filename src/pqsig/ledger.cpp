// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/ledger.h>

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <crypto/siphash.h>
#include <logging.h>
#include <tinyformat.h>
#include <util/check.h>
#include <util/fs_helpers.h>
#include <util/threadnames.h>

#include <algorithm>

namespace pqsig {
namespace {
//! The file begins with this. Then records: a kind, the length of what follows it in two
//! bytes, that, and the first four bytes of the SHA256 of all three.
constexpr std::array<uint8_t, 8> FILE_MAGIC{'D', 'P', 'Q', 'L', 'D', 'G', 1, '\n'};
constexpr uint8_t RECORD_NAME{1}; //!< a typed public key
constexpr uint8_t RECORD_NOTE{2}; //!< the key's length in one byte, the key, the state in eight, the message, the signature's name
constexpr size_t RECORD_OVERHEAD{1 + 2 + 4};
constexpr size_t MAX_RECORD_SIZE{RECORD_OVERHEAD + 1 + SignatureLedger::MAX_KEY_SIZE + 8 + 32 + 32};

void AppendRecord(std::vector<uint8_t>& to, uint8_t kind, Span<const uint8_t> payload)
{
    const size_t start{to.size()};
    to.push_back(kind);
    to.push_back(static_cast<uint8_t>(payload.size() & 0xff));
    to.push_back(static_cast<uint8_t>(payload.size() >> 8));
    to.insert(to.end(), payload.begin(), payload.end());
    std::array<uint8_t, CSHA256::OUTPUT_SIZE> hash;
    CSHA256().Write(to.data() + start, to.size() - start).Finalize(hash.data());
    to.insert(to.end(), hash.begin(), hash.begin() + 4);
}

void AppendNote(std::vector<uint8_t>& to, const std::vector<uint8_t>& pubkey, uint64_t state, const uint256& message, const uint256& signature_id)
{
    std::vector<uint8_t> payload;
    payload.reserve(1 + pubkey.size() + 8 + 32 + 32);
    payload.push_back(static_cast<uint8_t>(pubkey.size()));
    payload.insert(payload.end(), pubkey.begin(), pubkey.end());
    uint8_t state_le[8];
    WriteLE64(state_le, state);
    payload.insert(payload.end(), state_le, state_le + 8);
    payload.insert(payload.end(), message.begin(), message.end());
    payload.insert(payload.end(), signature_id.begin(), signature_id.end());
    AppendRecord(to, RECORD_NOTE, payload);
}
} // namespace

SignatureLedger::SignatureLedger(uint64_t k0, uint64_t k1) : m_k0{k0}, m_k1{k1}, m_tags(MIN_BUCKETS, Bucket{}) {}

SignatureLedger::~SignatureLedger()
{
    {
        LOCK(m_mutex);
        m_stop_committing = true;
    }
    m_commit_wanted.notify_all();
    // (it commits what is left first)
    if (m_commit_thread.joinable()) m_commit_thread.join();
    if (m_file != nullptr) fclose(m_file);
}

void SignatureLedger::CommitChanges()
{
    util::ThreadRename("pqledger");
    WAIT_LOCK(m_mutex, lock);
    while (true) {
        m_commit_wanted.wait(lock, [this]() EXCLUSIVE_LOCKS_REQUIRED(m_mutex) { return m_uncommitted || m_stop_committing; });
        if (!m_uncommitted) return;
        m_uncommitted = false;
        m_committing = true;
        FILE* const file{m_file};
        bool committed;
        {
            // Not under the lock: whoever asks the table of tags meanwhile does not wait for a disk
            REVERSE_LOCK(lock);
            committed = file != nullptr && FileCommit(file);
        }
        m_committing = false;
        if (!committed && !m_failed_to_keep) {
            LogPrintf("ERROR: %s: cannot commit %s to the disk: what this node verifies of signatures under the keys of its wallets is not kept from here on\n", __func__, fs::PathToString(m_path));
            m_failed_to_keep = true;
        }
        m_commit_done.notify_all();
    }
}

void SignatureLedger::WaitUntilCommitted() const
{
    WAIT_LOCK(m_mutex, lock);
    m_commit_done.wait(lock, [this]() EXCLUSIVE_LOCKS_REQUIRED(m_mutex) { return (!m_uncommitted && !m_committing) || !m_commit_thread.joinable(); });
}

uint64_t SignatureLedger::Tag(Span<const uint8_t> pubkey) const
{
    const uint64_t tag{CSipHasher{m_k0, m_k1}.Write(pubkey).Finalize()};
    // 0 is an empty slot
    return tag | static_cast<uint64_t>(tag == 0);
}

//! 1 for zero and 0 for anything else, without a branch and without arithmetic that wraps around
static constexpr uint64_t IsZero(uint64_t value)
{
    const uint64_t folded{(value | (value >> 32)) & 0xffffffff};
    return ((folded + 0xffffffff) >> 32) ^ 1;
}
static_assert(IsZero(0) == 1 && IsZero(1) == 0 && IsZero(uint64_t{1} << 32) == 0 && IsZero(uint64_t{1} << 63) == 0 && IsZero(~uint64_t{0}) == 0);

bool SignatureLedger::TagMatches(uint64_t tag) const
{
    // The same work whatever the table holds and whatever the answer: both buckets, every slot
    const size_t mask{m_tags.size() - 1};
    const Bucket& first{m_tags[tag & mask]};
    const Bucket& second{m_tags[(tag >> 32) & mask]};
    uint64_t match{0};
    for (size_t i = 0; i < SLOTS_IN_A_BUCKET; ++i) {
        const uint64_t a{first[i] ^ tag};
        const uint64_t b{second[i] ^ tag};
        match |= IsZero(a) | IsZero(b);
    }
    return match != 0;
}

bool SignatureLedger::PutTag(std::vector<Bucket>& tags, uint64_t tag)
{
    const size_t mask{tags.size() - 1};
    Bucket& first{tags[tag & mask]};
    Bucket& second{tags[(tag >> 32) & mask]};
    const auto empty_slots{[](const Bucket& bucket) { return std::count(bucket.begin(), bucket.end(), uint64_t{0}); }};
    Bucket& into{empty_slots(second) > empty_slots(first) ? second : first};
    const auto slot{std::find(into.begin(), into.end(), uint64_t{0})};
    if (slot == into.end()) return false;
    *slot = tag;
    return true;
}

void SignatureLedger::AddTag(uint64_t tag)
{
    ++m_tag_count;
    // At most half full, so that two buckets of four have room; and larger when they do not
    bool grow{m_tag_count * 2 > m_tags.size() * SLOTS_IN_A_BUCKET};
    if (!grow && PutTag(m_tags, tag)) return;
    std::vector<uint64_t> all;
    all.reserve(m_tag_count);
    for (const Bucket& bucket : m_tags) {
        for (const uint64_t held : bucket) {
            if (held != 0) all.push_back(held);
        }
    }
    all.push_back(tag);
    for (size_t buckets{m_tags.size() * 2};; buckets *= 2) {
        std::vector<Bucket> larger(buckets, Bucket{});
        if (std::all_of(all.begin(), all.end(), [&](uint64_t held) { return PutTag(larger, held); })) {
            m_tags = std::move(larger);
            return;
        }
    }
}

std::optional<SignatureLedger::Keys::iterator> SignatureLedger::AddKey(const std::vector<uint8_t>& pubkey)
{
    if (pubkey.empty() || pubkey.size() > MAX_KEY_SIZE) return std::nullopt;
    const auto [key, is_new]{m_keys.try_emplace(pubkey)};
    if (!is_new) return std::nullopt;
    AddTag(Tag(pubkey));
    return key;
}

bool SignatureLedger::Name(const std::vector<std::vector<uint8_t>>& pubkeys)
{
    LOCK(m_mutex);
    std::vector<uint8_t> records;
    for (const auto& pubkey : pubkeys) {
        if (AddKey(pubkey)) AppendRecord(records, RECORD_NAME, pubkey);
    }
    // A wallet waits for this, and no peer: on the disk before the key is used
    return records.empty() || Keep(records, /*commit_now=*/true);
}

bool SignatureLedger::Record(Keys::iterator key, uint64_t state, const uint256& message, const uint256& signature_id)
{
    const auto [it, is_new]{key->second.states.try_emplace(state)};
    State& known{it->second};
    if (is_new) {
        known.first = Message{message, signature_id, ++m_sequence};
    } else if (known.first.message != message && !known.second) {
        // Two messages under one state are the whole fact: a third adds nothing
        known.second = Message{message, signature_id, ++m_sequence};
    } else {
        return false;
    }
    m_changes.emplace(m_sequence, std::pair{Keys::const_iterator{key}, state});
    return true;
}

bool SignatureLedger::Note(const VerifiedStatefulSignature& verified)
{
    const uint64_t tag{Tag(verified.pubkey)};
    LOCK(m_mutex);
    // Up to here every node does the same for every signature
    if (!TagMatches(tag)) return false;
    const auto key{m_keys.find(verified.pubkey)};
    if (key == m_keys.end()) return false;
    const auto state{shrincs::StateCounterFromSignature(verified.signature, SHAPE, DEPTH)};
    if (!state) return false;
    if (!Record(key, *state, verified.message, verified.id)) return false;
    // It is in the file before anyone hears that the signature verified, and so outlives
    // this process; the thread commits it to the disk
    std::vector<uint8_t> record;
    AppendNote(record, verified.pubkey, *state, verified.message, verified.id);
    Keep(record, /*commit_now=*/false);
    return true;
}

bool SignatureLedger::Keep(Span<const uint8_t> records, bool commit_now)
{
    if (m_path.empty()) return true;
    if (m_failed_to_keep) return false;
    // The file is made for the first name, which is committed here: the thread never sees it change
    const bool made_now{m_file == nullptr};
    if (made_now) {
        if (!Assume(commit_now && !m_committing)) return false;
        m_file = fsbridge::fopen(m_path, "wb+");
        if (m_file != nullptr && fwrite(FILE_MAGIC.data(), 1, FILE_MAGIC.size(), m_file) != FILE_MAGIC.size()) {
            fclose(m_file);
            m_file = nullptr;
        }
    }
    if (m_file == nullptr || fwrite(records.data(), 1, records.size(), m_file) != records.size() || fflush(m_file) != 0 || (commit_now && !FileCommit(m_file))) {
        LogPrintf("ERROR: %s: cannot write %s: what this node verifies of signatures under the keys of its wallets is not kept from here on\n", __func__, fs::PathToString(m_path));
        m_failed_to_keep = true;
        return false;
    }
    if (made_now) {
        DirectoryCommit(m_path.parent_path());
        m_commit_thread = std::thread{[this] { CommitChanges(); }};
    }
    if (!commit_now) {
        m_uncommitted = true;
        m_commit_wanted.notify_one();
    }
    return true;
}

bool SignatureLedger::FailedToKeep() const
{
    LOCK(m_mutex);
    return m_failed_to_keep;
}

size_t SignatureLedger::TakeUp(Span<const uint8_t> records)
{
    size_t taken{0};
    while (records.size() - taken >= RECORD_OVERHEAD) {
        const uint8_t* const record{records.data() + taken};
        const size_t payload_size{size_t{record[1]} | size_t{record[2]} << 8};
        const size_t size{RECORD_OVERHEAD + payload_size};
        if (size > MAX_RECORD_SIZE || records.size() - taken < size) break;
        std::array<uint8_t, CSHA256::OUTPUT_SIZE> hash;
        CSHA256().Write(record, 3 + payload_size).Finalize(hash.data());
        if (!std::equal(hash.begin(), hash.begin() + 4, record + 3 + payload_size)) break;
        const Span<const uint8_t> payload{record + 3, payload_size};
        if (record[0] == RECORD_NAME) {
            AddKey({payload.begin(), payload.end()});
        } else if (record[0] == RECORD_NOTE && payload_size >= 1 && payload_size == 1 + size_t{payload[0]} + 8 + 32 + 32 && payload[0] > 0) {
            const std::vector<uint8_t> pubkey{payload.begin() + 1, payload.begin() + 1 + payload[0]};
            const uint8_t* const rest{payload.data() + 1 + payload[0]};
            AddKey(pubkey);
            Record(m_keys.find(pubkey), ReadLE64(rest), uint256{Span{rest + 8, 32}}, uint256{Span{rest + 40, 32}});
        } else {
            break;
        }
        taken += size;
    }
    return taken;
}

std::optional<std::string> SignatureLedger::KeepIn(const fs::path& path)
{
    LOCK(m_mutex);
    if (!Assume(m_path.empty() && m_keys.empty())) return "The ledger of post-quantum signatures is already in use";
    const std::string name{fs::PathToString(path)};
    if (!fs::exists(path)) {
        // (the file, and the thread that commits it, are there from the first name on)
        m_path = path;
        return std::nullopt;
    }
    FILE* const file{fsbridge::fopen(path, "rb+")};
    if (file == nullptr) return strprintf("Cannot open %s", name);
    std::vector<uint8_t> content;
    std::array<uint8_t, 1 << 16> buffer;
    for (size_t read; (read = fread(buffer.data(), 1, buffer.size(), file)) > 0;) content.insert(content.end(), buffer.begin(), buffer.begin() + read);
    const bool read_whole{ferror(file) == 0};
    if (!read_whole || content.size() < FILE_MAGIC.size() || !std::equal(FILE_MAGIC.begin(), FILE_MAGIC.end(), content.begin())) {
        fclose(file);
        return strprintf("%s is not a ledger of post-quantum signatures that this version reads. It holds what this node verified under the keys of its "
                         "wallets while they were not loaded; if it is moved away, the wallets that are loaded name their keys again and what was recorded is lost", name);
    }
    const size_t whole{FILE_MAGIC.size() + TakeUp(Span{content}.subspan(FILE_MAGIC.size()))};
    // What a machine that stopped left of changes which were written and not committed: a
    // record cut short, or a length that the file was given for bytes that never arrived
    const bool never_written{std::all_of(content.begin() + whole, content.end(), [](uint8_t byte) { return byte == 0; })};
    if (content.size() - whole >= MAX_RECORD_SIZE && !never_written) {
        // More than one record that a crash cut short can be
        fclose(file);
        m_changes.clear();
        m_keys.clear();
        m_tags.assign(MIN_BUCKETS, Bucket{});
        m_tag_count = 0;
        m_sequence = 0;
        return strprintf("%s is damaged %u bytes from its beginning. It holds what this node verified under the keys of its wallets while they were not "
                         "loaded; if it is moved away, the wallets that are loaded name their keys again and what was recorded is lost", name, whole);
    }
    if (whole < content.size()) {
        LogPrintf("%s: %s ends with %u bytes that are no whole record, as a write that was cut short leaves them: dropped\n", __func__, name, content.size() - whole);
        if (!TruncateFile(file, whole) || !FileCommit(file)) {
            fclose(file);
            return strprintf("Cannot write %s", name);
        }
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return strprintf("Cannot write %s", name);
    }
    LogPrintf("%s: %u keys that wallets of this node named and %u records under them, from %s\n", __func__, m_keys.size(), m_changes.size(), name);
    m_path = path;
    m_file = file;
    m_commit_thread = std::thread{[this] { CommitChanges(); }};
    return std::nullopt;
}

std::vector<LedgerEntry> SignatureLedger::Since(uint64_t sequence) const
{
    LOCK(m_mutex);
    std::vector<LedgerEntry> entries;
    for (auto it{m_changes.upper_bound(sequence)}; it != m_changes.end(); ++it) {
        const auto& [key, state]{it->second};
        const State& known{key->second.states.at(state)};
        const bool second{known.second && known.second->sequence == it->first};
        const Message& message{second ? *known.second : known.first};
        entries.push_back(LedgerEntry{key->first, state, message.message, message.signature_id, second, it->first});
    }
    return entries;
}

size_t SignatureLedger::NamedKeys() const
{
    LOCK(m_mutex);
    return m_keys.size();
}

size_t SignatureLedger::Entries() const
{
    LOCK(m_mutex);
    return m_changes.size();
}

size_t SignatureLedger::TagSlots() const
{
    LOCK(m_mutex);
    return m_tags.size() * SLOTS_IN_A_BUCKET;
}

} // namespace pqsig
