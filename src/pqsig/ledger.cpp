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
#include <optional>
#include <utility>

namespace pqsig {
namespace {
//! The file begins with this. Then records: a kind, the length of what follows it in two
//! bytes, that, and the first four bytes of the SHA256 of all three.
constexpr std::array<uint8_t, 8> FILE_MAGIC{'D', 'P', 'Q', 'L', 'D', 'G', 1, '\n'};
constexpr uint8_t RECORD_NAME{1}; //!< a typed public key
constexpr uint8_t RECORD_NOTE{2}; //!< the key's length in one byte, the key, the state in eight, the message, the signature's name
//! A number of bytes, in eight: when this was written, the file was committed to the disk up
//! to there. Written after a commit and not itself committed before the next: it says
//! nothing of what follows it, and need not be there.
constexpr uint8_t RECORD_COMMITTED{3};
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
void AppendCommitted(std::vector<uint8_t>& to, uint64_t through)
{
    uint8_t through_le[8];
    WriteLE64(through_le, through);
    AppendRecord(to, RECORD_COMMITTED, through_le);
}

//! A whole record at the beginning of these bytes: its size, or nothing
std::optional<size_t> WholeRecord(Span<const uint8_t> bytes)
{
    if (bytes.size() < RECORD_OVERHEAD) return std::nullopt;
    const size_t payload_size{size_t{bytes[1]} | size_t{bytes[2]} << 8};
    const size_t size{RECORD_OVERHEAD + payload_size};
    if (size > MAX_RECORD_SIZE || bytes.size() < size) return std::nullopt;
    std::array<uint8_t, CSHA256::OUTPUT_SIZE> hash;
    CSHA256().Write(bytes.data(), 3 + payload_size).Finalize(hash.data());
    if (!std::equal(hash.begin(), hash.begin() + 4, bytes.data() + 3 + payload_size)) return std::nullopt;
    return size;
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
        m_commit_wanted.wait(lock, [this]() EXCLUSIVE_LOCKS_REQUIRED(m_mutex) { return m_content_end > m_committed_through || m_stop_committing; });
        if (m_content_end <= m_committed_through || m_failed_to_keep) return;
        const uint64_t through{m_file_end};
        const bool directory{std::exchange(m_directory_uncommitted, false)};
        FILE* const file{m_file};
        const fs::path parent{m_path.parent_path()};
        bool committed;
        {
            // Not under the lock: whoever asks the table of tags meanwhile does not wait for the commit
            REVERSE_LOCK(lock);
            committed = FileCommit(file);
            if (committed && directory) DirectoryCommit(parent);
        }
        if (committed) {
            m_committed_through = through;
            // (not committed itself until the next commit, and not waited for by anyone. One
            // that cannot be written whole leaves the file with an end that this ledger does
            // not know, behind which nothing more is written)
            std::vector<uint8_t> mark;
            AppendCommitted(mark, through);
            committed = fwrite(mark.data(), 1, mark.size(), file) == mark.size() && fflush(file) == 0;
            if (committed) m_file_end += mark.size();
            m_commit_done.notify_all();
            if (committed) continue;
        }
        LogPrintf("ERROR: %s: cannot commit %s to the disk: what this node verifies of signatures under the keys of its wallets is not kept from here on\n", __func__, fs::PathToString(m_path));
        m_failed_to_keep = true;
        m_commit_done.notify_all();
        const auto failed{m_failed_to_commit};
        REVERSE_LOCK(lock);
        if (failed) failed();
        return;
    }
}

void SignatureLedger::WaitUntilCommitted() const
{
    WAIT_LOCK(m_mutex, lock);
    m_commit_done.wait(lock, [this]() EXCLUSIVE_LOCKS_REQUIRED(m_mutex) { return m_committed_through >= m_content_end || m_failed_to_keep; });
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
    WAIT_LOCK(m_mutex, lock);
    std::vector<uint8_t> records;
    for (const auto& pubkey : pubkeys) {
        if (AddKey(pubkey)) AppendRecord(records, RECORD_NAME, pubkey);
    }
    if (!records.empty() && !Keep(records)) return false;
    // On the disk before the key is used, also a name that another caller added a moment
    // ago. A wallet waits for this, and nobody else does: the lock is not held meanwhile
    const uint64_t mine{m_content_end};
    m_commit_done.wait(lock, [&]() EXCLUSIVE_LOCKS_REQUIRED(m_mutex) { return m_committed_through >= mine || m_failed_to_keep; });
    return !m_failed_to_keep;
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
    Keep(record);
    return true;
}

bool SignatureLedger::Keep(Span<const uint8_t> records)
{
    if (m_path.empty()) return true;
    if (m_failed_to_keep) return false;
    const bool made_now{m_file == nullptr};
    if (made_now) {
        m_file = fsbridge::fopen(m_path, "wb+");
        if (m_file != nullptr && fwrite(FILE_MAGIC.data(), 1, FILE_MAGIC.size(), m_file) != FILE_MAGIC.size()) {
            fclose(m_file);
            m_file = nullptr;
        }
    }
    if (m_file == nullptr || fwrite(records.data(), 1, records.size(), m_file) != records.size() || fflush(m_file) != 0) {
        LogPrintf("ERROR: %s: cannot write %s: what this node verifies of signatures under the keys of its wallets is not kept from here on\n", __func__, fs::PathToString(m_path));
        m_failed_to_keep = true;
        m_commit_done.notify_all();
        return false;
    }
    if (made_now) {
        m_file_end = FILE_MAGIC.size();
        m_directory_uncommitted = true;
        m_commit_thread = std::thread{[this] { CommitChanges(); }};
    }
    m_file_end += records.size();
    m_content_end = m_file_end;
    m_commit_wanted.notify_one();
    return true;
}

void SignatureLedger::Forget()
{
    m_changes.clear();
    m_keys.clear();
    m_tags.assign(MIN_BUCKETS, Bucket{});
    m_tag_count = 0;
    m_sequence = 0;
}

void SignatureLedger::ForgetEverythingForTesting()
{
    LOCK(m_mutex);
    if (!Assume(m_file == nullptr && m_path.empty())) return;
    Forget();
}

bool SignatureLedger::FailedToKeep() const
{
    LOCK(m_mutex);
    return m_failed_to_keep;
}

size_t SignatureLedger::TakeUp(Span<const uint8_t> records)
{
    size_t taken{0};
    while (const auto size{WholeRecord(records.subspan(taken))}) {
        const uint8_t kind{records[taken]};
        const Span<const uint8_t> payload{records.subspan(taken + 3, *size - RECORD_OVERHEAD)};
        if (kind == RECORD_NAME) {
            AddKey({payload.begin(), payload.end()});
        } else if (kind == RECORD_NOTE && payload.size() >= 1 && payload.size() == 1 + size_t{payload[0]} + 8 + 32 + 32 && payload[0] > 0) {
            const std::vector<uint8_t> pubkey{payload.begin() + 1, payload.begin() + 1 + payload[0]};
            const uint8_t* const rest{payload.data() + 1 + payload[0]};
            AddKey(pubkey);
            Record(m_keys.find(pubkey), ReadLE64(rest), uint256{Span{rest + 8, 32}}, uint256{Span{rest + 40, 32}});
        } else if (kind != RECORD_COMMITTED || payload.size() != 8) {
            break;
        }
        taken += *size;
    }
    return taken;
}

std::optional<std::string> SignatureLedger::KeepIn(const fs::path& path, std::function<void()> failed_to_commit)
{
    LOCK(m_mutex);
    if (!Assume(m_path.empty() && m_keys.empty())) return "The ledger of post-quantum signatures is already in use";
    m_failed_to_commit = std::move(failed_to_commit);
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
    // What follows is no whole record. A write that was cut short leaves such bytes, of any
    // number and kind, and nobody was told that they were written: they are dropped. But if
    // a mark behind them says that the file was committed to beyond where they begin, they
    // were whole once and the file is damaged.
    bool damaged{false};
    for (size_t at{whole}; at + RECORD_OVERHEAD + 8 <= content.size() && !damaged; ++at) {
        if (content[at] != RECORD_COMMITTED || content[at + 1] != 8 || content[at + 2] != 0 || !WholeRecord(Span{content}.subspan(at))) continue;
        const uint64_t through{ReadLE64(content.data() + at + 3)};
        damaged = through > whole && through <= at;
    }
    if (damaged) {
        fclose(file);
        Forget();
        return strprintf("%s is damaged %u bytes from its beginning. It holds what this node verified under the keys of its wallets while they were not "
                         "loaded; if it is moved away, the wallets that are loaded name their keys again and what was recorded is lost", name, whole);
    }
    if (whole < content.size()) {
        LogPrintf("%s: %s ends with %u bytes that are no whole record, as a write that was cut short leaves them: dropped\n", __func__, name, content.size() - whole);
        if (!TruncateFile(file, whole)) {
            fclose(file);
            return strprintf("Cannot write %s", name);
        }
    }
    // That a record was read back says nothing of the disk: a process that died between a
    // write and its commit leaves records that the operating system alone has, and a wallet
    // that names such a key again is told that the name is committed.
    if (!FileCommit(file) || fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return strprintf("Cannot write %s", name);
    }
    LogPrintf("%s: %u keys that wallets of this node named and %u records under them, from %s\n", __func__, m_keys.size(), m_changes.size(), name);
    m_path = path;
    m_file = file;
    m_file_end = m_content_end = m_committed_through = whole;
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
