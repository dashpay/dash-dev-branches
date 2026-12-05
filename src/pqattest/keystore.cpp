// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/keystore.h>

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <logging.h>
#include <random.h>
#include <tinyformat.h>
#include <util/fs_helpers.h>
#include <util/strencodings.h>
#include <util/threadnames.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <exception>
#include <system_error>
#include <thread>

namespace pqattest {
namespace {

constexpr std::array<uint8_t, 4> KEY_MAGIC{'P', 'Q', 'K', '2'};
constexpr std::array<uint8_t, 4> JOURNAL_MAGIC{'P', 'Q', 'J', '2'};
//! SK_SEED || SK_PRF of an XMSS key: what is random in its seed
constexpr size_t XMSS_SECRET_SEED_SIZE{2 * xmss::HASH_SIZE};
using keyfile::Checksum;
using keyfile::JOURNAL_HEADER_SIZE;
constexpr size_t RECORD_SIZE{keyfile::JOURNAL_RECORD_SIZE};
constexpr size_t RECORD_BODY_SIZE{RECORD_SIZE - 4};

const char* const KEY_FILE{"key.dat"};
const char* const JOURNAL_FILE{"journal.dat"};
const char* const TREE_FILE{"tree.dat"};

Span<const uint8_t> HashBytes(const uint256& hash) { return {hash.begin(), hash.size()}; }

Span<const uint8_t> ContextBytes()
{
    return {reinterpret_cast<const uint8_t*>(MLDSA_CONTEXT.data()), MLDSA_CONTEXT.size()};
}

/** Writes a whole file and makes it durable before it takes its final name. */
bool WriteFileDurably(const fs::path& path, Span<const uint8_t> data, bool secret, std::string& error)
{
    const fs::path tmp{path + ".tmp"};
    std::FILE* file{fsbridge::fopen(tmp, "wb")};
    if (file == nullptr) {
        error = strprintf("cannot create %s", fs::PathToString(tmp));
        return false;
    }
    if (secret) {
        std::error_code ec;
        fs::permissions(tmp, fs::perms::owner_read | fs::perms::owner_write, ec);
    }
    const bool written{std::fwrite(data.data(), 1, data.size(), file) == data.size() && FileCommit(file)};
    std::fclose(file);
    if (!written || !RenameOver(tmp, path)) {
        error = strprintf("cannot write %s", fs::PathToString(path));
        std::error_code ec;
        fs::remove(tmp, ec);
        return false;
    }
    DirectoryCommit(path.parent_path());
    return true;
}

bool ReadWholeFile(const fs::path& path, size_t max_size, std::vector<uint8_t>& data)
{
    std::FILE* file{fsbridge::fopen(path, "rb")};
    if (file == nullptr) return false;
    data.clear();
    std::array<uint8_t, 4096> buffer;
    size_t n;
    while ((n = std::fread(buffer.data(), 1, buffer.size(), file)) > 0) {
        if (data.size() + n > max_size) {
            std::fclose(file);
            return false;
        }
        data.insert(data.end(), buffer.begin(), buffer.begin() + n);
    }
    const bool ok{std::ferror(file) == 0};
    std::fclose(file);
    return ok;
}

} // namespace

namespace keyfile {
std::array<uint8_t, 4> Checksum(Span<const uint8_t> data)
{
    std::array<uint8_t, CSHA256::OUTPUT_SIZE> hash;
    CSHA256().Write(data.data(), data.size()).Finalize(hash.data());
    return {hash[0], hash[1], hash[2], hash[3]};
}

std::optional<KeyFile> ParseKeyFile(Span<const uint8_t> data, std::string& error)
{
    const auto fail = [&](const char* why) {
        error = why;
        return std::nullopt;
    };
    constexpr size_t FIXED_SIZE{KEY_MAGIC.size() + 2 + uint256::size() + 4};
    if (data.size() < FIXED_SIZE + 1 + 1 + 2 + 4 || !std::equal(KEY_MAGIC.begin(), KEY_MAGIC.end(), data.begin())) {
        return fail("not an attestation key file of this version");
    }
    const auto check{Checksum(data.first(data.size() - 4))};
    if (!std::equal(check.begin(), check.end(), data.end() - 4)) return fail("checksum mismatch");
    if (!IsValidScheme(data[4])) return fail("unknown scheme");
    const Span<const uint8_t> body{data.first(data.size() - 4)};

    KeyFile key;
    key.scheme = static_cast<Scheme>(body[4]);
    key.xmss_height = body[5];
    std::copy(body.begin() + 6, body.begin() + 6 + uint256::size(), key.chain_id.begin());
    key.start_height = static_cast<int32_t>(ReadLE32(body.data() + 6 + uint256::size()));
    size_t pos{FIXED_SIZE};
    for (SecureVector* const seed : {&key.seed, &key.management_seed}) {
        if (pos + 1 > body.size() || pos + 1 + body[pos] > body.size()) return fail("truncated");
        seed->assign(body.begin() + pos + 1, body.begin() + pos + 1 + body[pos]);
        pos += 1 + body[pos];
    }
    if (pos + 2 > body.size()) return fail("truncated");
    const size_t pubkey_size{size_t{body[pos]} | (size_t{body[pos + 1]} << 8)};
    pos += 2;
    if (pos + pubkey_size != body.size()) return fail("truncated");
    key.pubkey.assign(body.begin() + pos, body.end());
    const bool consistent{key.scheme == Scheme::XMSS
                              ? xmss::IsSupportedHeight(key.xmss_height) && key.seed.size() == xmss::SEED_SIZE &&
                                    key.management_seed.size() == slhdsa::SEED_SIZE && key.start_height >= 0 &&
                                    xmss::HeightFromPubKey(XmssAttestationPart(key.pubkey)) == key.xmss_height
                              : key.xmss_height == 0 && key.seed.size() == mldsa65::SEED_SIZE &&
                                    key.management_seed.empty() && key.start_height == 0 &&
                                    key.pubkey.size() == mldsa65::PUBKEY_SIZE};
    if (!consistent) return fail("inconsistent parameters");
    return key;
}

std::array<uint8_t, JOURNAL_RECORD_SIZE> EncodeJournalRecord(const JournalRecord& record)
{
    std::array<uint8_t, JOURNAL_RECORD_SIZE> bytes;
    bytes[0] = record.type;
    WriteLE32(bytes.data() + 1, static_cast<uint32_t>(record.height));
    std::copy(record.msg.begin(), record.msg.end(), bytes.begin() + 5);
    const auto check{Checksum(Span<const uint8_t>{bytes}.first(RECORD_BODY_SIZE))};
    std::copy(check.begin(), check.end(), bytes.begin() + RECORD_BODY_SIZE);
    return bytes;
}

Journal ParseJournal(Span<const uint8_t> data, const uint256& key_id)
{
    Journal journal;
    if (data.size() < JOURNAL_HEADER_SIZE || !std::equal(JOURNAL_MAGIC.begin(), JOURNAL_MAGIC.end(), data.begin()) ||
        !std::equal(key_id.begin(), key_id.end(), data.begin() + JOURNAL_MAGIC.size())) {
        return journal;
    }
    journal.state = JournalState::USABLE;
    size_t offset{JOURNAL_HEADER_SIZE};
    while (offset + RECORD_SIZE <= data.size()) {
        const Span<const uint8_t> record{data.subspan(offset, RECORD_SIZE)};
        const auto check{Checksum(record.first(RECORD_BODY_SIZE))};
        const uint8_t type{record[0]};
        if (!std::equal(check.begin(), check.end(), record.begin() + RECORD_BODY_SIZE) ||
            type < SigningKey::RECORD_ATTESTATION || type > SigningKey::RECORD_TYPE_LAST) {
            // A record is synced before its signature exists, so a record that was being
            // written never had one: that is a partial tail, or a whole last record that a
            // file system extended and did not fill. Anything else is damage to a record
            // that may have signed something, and dropping it would free its height.
            const bool is_last{offset + RECORD_SIZE == data.size()};
            const bool is_zero{std::ranges::all_of(record, [](uint8_t byte) { return byte == 0; })};
            if (!is_last || !is_zero) journal.state = JournalState::DAMAGED;
            break;
        }
        JournalRecord parsed;
        parsed.type = type;
        parsed.height = static_cast<int32_t>(ReadLE32(record.data() + 1));
        std::copy(record.begin() + 5, record.begin() + RECORD_BODY_SIZE, parsed.msg.begin());
        journal.records.push_back(parsed);
        offset += RECORD_SIZE;
    }
    journal.valid_size = offset;
    return journal;
}
} // namespace keyfile

std::string SignErrorString(SignError error)
{
    switch (error) {
    case SignError::OK:
        return "ok";
    case SignError::NOT_COVERED:
        return "key does not cover this height";
    case SignError::CONFLICT:
        return "already signed a different message";
    case SignError::BELOW_FLOOR:
        return "height is below the restart floor";
    case SignError::UNSUPPORTED:
        return "not supported by this scheme";
    case SignError::IO_ERROR:
        return "journal write failed";
    case SignError::SELF_CHECK_FAILED:
        return "signature self-check failed";
    case SignError::TREE_REBUILDING:
        return "the XMSS tree cache is being computed again";
    case SignError::TREE_FAILED:
        return "the XMSS tree cache could not be computed again; restart the node";
    case SignError::NOT_REGISTRABLE:
        return "this chain registers no key of this scheme or tree height";
    case SignError::JOURNAL_FAILED:
        return "a journal write failed and could not be undone; restart the node";
    case SignError::TWIN:
        return "another signer is using this key";
    }
    return "unknown";
}

SigningKey::~SigningKey()
{
    m_stop = true;
    std::thread rebuild;
    {
        LOCK(m_mutex);
        rebuild = std::move(m_rebuild_thread);
    }
    if (rebuild.joinable()) rebuild.join();
    LOCK(m_mutex);
    if (m_journal != nullptr) std::fclose(m_journal);
    if (m_tree != nullptr) std::fclose(m_tree);
}

std::optional<int> SigningKey::XmssHeight() const
{
    return m_scheme == Scheme::XMSS ? std::optional<int>{m_xmss_height} : std::nullopt;
}

size_t SigningKey::SeedSize(Scheme scheme)
{
    return scheme == Scheme::XMSS ? XMSS_SECRET_SEED_SIZE + slhdsa::SEED_SIZE : mldsa65::SEED_SIZE;
}

std::unique_ptr<SigningKey> SigningKey::Generate(const fs::path& dir, Scheme scheme, int xmss_height,
                                                 const Binding& binding, int threads, std::string& error,
                                                 const std::function<bool()>& interrupt)
{
    SecureVector seed(SeedSize(scheme));
    for (size_t offset = 0; offset < seed.size(); offset += 32) {
        GetStrongRandBytes(Span<unsigned char>{seed.data() + offset, std::min<size_t>(32, seed.size() - offset)});
    }
    return Create(dir, scheme, xmss_height, binding, seed, threads, error, interrupt);
}

std::unique_ptr<SigningKey> SigningKey::GenerateFromSeed(const fs::path& dir, Scheme scheme, int xmss_height,
                                                         const Binding& binding, Span<const uint8_t> seed, int threads,
                                                         std::string& error, const std::function<bool()>& interrupt)
{
    return Create(dir, scheme, xmss_height, binding, seed, threads, error, interrupt);
}

std::unique_ptr<SigningKey> SigningKey::Create(const fs::path& dir, Scheme scheme, int xmss_height,
                                               const Binding& binding, Span<const uint8_t> seed, int threads,
                                               std::string& error, const std::function<bool()>& interrupt)
{
    if (seed.size() != SeedSize(scheme) ||
        (scheme == Scheme::XMSS ? !xmss::IsSupportedHeight(xmss_height) || binding.start_height < 0
                                : binding.start_height != 0)) {
        error = "invalid key parameters";
        return nullptr;
    }
    if (fs::exists(dir)) {
        error = strprintf("%s already exists", fs::PathToString(dir));
        return nullptr;
    }
    std::error_code ec;
    try {
        TryCreateDirectories(dir);
    } catch (const fs::filesystem_error&) {
        error = strprintf("cannot create %s", fs::PathToString(dir));
        return nullptr;
    }
    fs::permissions(dir, fs::perms::owner_all, ec);

    std::unique_ptr<SigningKey> key{new SigningKey()};
    key->m_dir = dir;
    key->m_scheme = scheme;
    key->m_xmss_height = scheme == Scheme::XMSS ? xmss_height : 0;
    key->m_binding = binding;

    bool ok{true};
    if (scheme == Scheme::XMSS) {
        // The management key comes first: the tree is computed under a SEED that names it.
        key->m_management_seed.assign(seed.begin() + XMSS_SECRET_SEED_SIZE, seed.end());
        std::vector<uint8_t> management_pubkey;
        ok = slhdsa::KeyGen(key->m_management_seed, management_pubkey, key->m_management_seckey);
        if (ok) {
            const uint256 public_seed{XmssPublicSeed(binding.chain_id, binding.start_height, management_pubkey)};
            key->m_seed.assign(seed.begin(), seed.begin() + XMSS_SECRET_SEED_SIZE);
            key->m_seed.insert(key->m_seed.end(), public_seed.begin(), public_seed.end());
            ok = key->BuildTreeFile(threads, error, interrupt) && key->OpenTreeFile(error);
        }
        if (ok) {
            std::array<uint8_t, xmss::HASH_SIZE> root;
            LOCK(key->m_mutex);
            ok = key->ReadNode(xmss_height, 0, root);
            if (ok) {
                key->m_pubkey = xmss::MakePubKey(xmss_height, key->m_seed, root);
                key->m_pubkey.insert(key->m_pubkey.end(), management_pubkey.begin(), management_pubkey.end());
            }
        }
    } else {
        key->m_seed.assign(seed.begin(), seed.end());
    }
    ok = ok && key->DeriveKeys(error) && key->WriteKeyFile(error);
    if (ok) {
        LOCK(key->m_mutex);
        ok = key->CreateJournal(/*lost=*/false, error);
        key->m_floor = 0;
    }
    if (!ok) {
        if (error.empty()) error = "key generation failed";
        key.reset();
        fs::remove_all(dir, ec);
        return nullptr;
    }
    return key;
}

bool SigningKey::DeriveKeys(std::string& error)
{
    switch (m_scheme) {
    case Scheme::MLDSA65: {
        std::vector<uint8_t> pubkey;
        if (!mldsa65::KeyGen(m_seed, pubkey, m_mldsa_seckey)) {
            error = "ML-DSA key derivation failed";
            return false;
        }
        if (!m_pubkey.empty() && m_pubkey != pubkey) {
            error = "key file does not match its seed";
            return false;
        }
        m_pubkey = std::move(pubkey);
        break;
    }
    case Scheme::XMSS: {
        std::vector<uint8_t> management_pubkey;
        if (!slhdsa::KeyGen(m_management_seed, management_pubkey, m_management_seckey)) {
            error = "SLH-DSA key derivation failed";
            return false;
        }
        if (!std::ranges::equal(management_pubkey, XmssManagementPart(m_pubkey)) || m_seed.size() != xmss::SEED_SIZE ||
            !std::equal(m_seed.begin() + XMSS_SECRET_SEED_SIZE, m_seed.end(),
                        XmssAttestationPart(m_pubkey).begin() + xmss::OID_SIZE + xmss::HASH_SIZE)) {
            error = "key file does not match its seeds";
            return false;
        }
        break;
    }
    }
    m_registered = CAttestationKey{static_cast<uint8_t>(m_scheme), m_binding.start_height, m_pubkey};
    // For an XMSS key this is the check that its SEED names this chain, this start height and
    // this management key.
    if (!m_registered.IsBoundTo(m_binding.chain_id)) {
        error = "key file does not match its chain or start height";
        return false;
    }
    m_id = m_registered.GetId();
    return true;
}

bool SigningKey::WriteKeyFile(std::string& error) const
{
    SecureVector data;
    data.insert(data.end(), KEY_MAGIC.begin(), KEY_MAGIC.end());
    data.push_back(static_cast<uint8_t>(m_scheme));
    data.push_back(static_cast<uint8_t>(m_xmss_height));
    data.insert(data.end(), m_binding.chain_id.begin(), m_binding.chain_id.end());
    std::array<uint8_t, 4> start_height;
    WriteLE32(start_height.data(), static_cast<uint32_t>(m_binding.start_height));
    data.insert(data.end(), start_height.begin(), start_height.end());
    for (const SecureVector* const seed : {&m_seed, &m_management_seed}) {
        data.push_back(static_cast<uint8_t>(seed->size()));
        data.insert(data.end(), seed->begin(), seed->end());
    }
    data.push_back(static_cast<uint8_t>(m_pubkey.size() & 0xff));
    data.push_back(static_cast<uint8_t>(m_pubkey.size() >> 8));
    data.insert(data.end(), m_pubkey.begin(), m_pubkey.end());
    const auto check{Checksum(data)};
    data.insert(data.end(), check.begin(), check.end());
    return WriteFileDurably(m_dir / KEY_FILE, data, /*secret=*/true, error);
}

bool SigningKey::BuildTreeFile(int threads, std::string& error, const std::function<bool()>& interrupt) const
{
    std::vector<uint8_t> nodes;
    std::string why;
    if (!xmss::BuildTree(m_xmss_height, m_seed, threads, nodes, interrupt, &why)) {
        error = "XMSS tree not computed: " + why;
        return false;
    }
    return WriteFileDurably(m_dir / TREE_FILE, nodes, /*secret=*/false, error);
}

bool SigningKey::OpenTreeFile(std::string& error)
{
    LOCK(m_mutex);
    return OpenTreeFileLocked(error);
}

bool SigningKey::OpenTreeFileLocked(std::string& error)
{
    if (m_tree != nullptr) {
        std::fclose(m_tree);
        m_tree = nullptr;
    }
    const fs::path path{m_dir / TREE_FILE};
    std::error_code ec;
    const auto size{fs::file_size(path, ec)};
    if (ec || size != xmss::NodeCount(m_xmss_height) * xmss::HASH_SIZE) {
        error = "XMSS tree cache missing or of the wrong size";
        return false;
    }
    if (!m_pubkey.empty()) {
        // A node that is wrong anywhere in the file would make every signature whose path runs
        // through it fail after its leaf was already put on record. The root is the public
        // key's and every node hashes to its parent, or the file is computed again.
        std::vector<uint8_t> nodes;
        const Span<const uint8_t> xmss_pubkey{XmssAttestationPart(m_pubkey)};
        if (!ReadWholeFile(path, size, nodes) || nodes.size() != size ||
            !std::equal(nodes.end() - xmss::HASH_SIZE, nodes.end(), xmss_pubkey.begin() + xmss::OID_SIZE) ||
            !xmss::CheckTree(m_xmss_height, xmss_pubkey.subspan(xmss::OID_SIZE + xmss::HASH_SIZE), nodes)) {
            error = "XMSS tree cache is damaged or does not belong to this key";
            return false;
        }
    }
    m_tree = fsbridge::fopen(path, "rb");
    if (m_tree == nullptr) {
        error = "cannot open XMSS tree cache";
        return false;
    }
    return true;
}

bool SigningKey::ReadNode(int level, uint32_t index, Span<uint8_t> out) const
{
    if (m_tree == nullptr || out.size() != xmss::HASH_SIZE || level < 0 || level > m_xmss_height ||
        index >= (xmss::LeafCount(m_xmss_height) >> level)) {
        return false;
    }
    const uint64_t offset{xmss::NodeOffset(m_xmss_height, level, index) * xmss::HASH_SIZE};
    return std::fseek(m_tree, static_cast<long>(offset), SEEK_SET) == 0 &&
           std::fread(out.data(), 1, out.size(), m_tree) == out.size();
}

bool SigningKey::CreateJournal(bool lost, std::string& error)
{
    if (m_journal != nullptr) {
        std::fclose(m_journal);
        m_journal = nullptr;
    }
    std::vector<uint8_t> header(JOURNAL_MAGIC.begin(), JOURNAL_MAGIC.end());
    header.insert(header.end(), m_id.begin(), m_id.end());
    if (!WriteFileDurably(m_dir / JOURNAL_FILE, header, /*secret=*/false, error)) return false;
    m_journal = fsbridge::fopen(m_dir / JOURNAL_FILE, "rb+");
    // Unbuffered: what a failed write did or did not put into the file is then known
    if (m_journal == nullptr || std::setvbuf(m_journal, nullptr, _IONBF, 0) != 0 ||
        std::fseek(m_journal, 0, SEEK_END) != 0) {
        error = "cannot open journal";
        return false;
    }
    m_height_msgs.clear();
    m_journal_lost = false;
    if (lost && !AppendRecord(RECORD_JOURNAL_LOST, -1, uint256{})) {
        error = "cannot write journal";
        return false;
    }
    return true;
}

void SigningKey::ApplyRecord(RecordType type, int32_t height, const uint256& msg)
{
    switch (type) {
    case RECORD_ATTESTATION:
        m_height_msgs.emplace(height, msg);
        break;
    case RECORD_JOURNAL_LOST:
        m_journal_lost = true;
        break;
    }
}

bool SigningKey::AppendRecord(RecordType type, int32_t height, const uint256& msg)
{
    if (m_journal == nullptr || m_journal_failed) return false;
    const auto record{keyfile::EncodeJournalRecord({type, height, msg})};
    // The record must be on disk before anything is signed under it.
    const long size_before{std::fseek(m_journal, 0, SEEK_END) == 0 ? std::ftell(m_journal) : -1};
    if (size_before >= 0 && std::fwrite(record.data(), 1, record.size(), m_journal) == record.size() &&
        FileCommit(m_journal)) {
        ApplyRecord(type, height, msg);
        return true;
    }
    // Nothing is signed. A write that failed part way has left bytes in the file that are no
    // record, and the next record written behind them would make the whole file unreadable at
    // the next start: they are taken out again, or nothing more is written by this process.
    std::clearerr(m_journal);
    if (size_before < 0 || !TruncateFile(m_journal, static_cast<uint64_t>(size_before)) || !FileCommit(m_journal)) {
        m_journal_failed = true;
        LogPrintf("pqattest: a write to the journal of key %s failed and could not be undone. The key signs nothing "
                  "until the node is restarted.\n",
                  m_id.ToString());
    }
    return false;
}

bool SigningKey::ReplayJournal(bool& usable, std::string& error)
{
    usable = false;
    std::vector<uint8_t> data;
    // 2^20 heights at 41 bytes each, with room to spare
    if (!ReadWholeFile(m_dir / JOURNAL_FILE, size_t{64} << 20, data)) return true;
    const keyfile::Journal journal{keyfile::ParseJournal(data, m_id)};
    if (journal.state == keyfile::JournalState::NOT_OURS) return true;
    if (journal.state == keyfile::JournalState::DAMAGED) {
        error = strprintf("journal.dat of key %s is damaged %u bytes in, and the key is not loaded. Do not cut the "
                          "file there or edit it: the records behind the damage are of blocks that were attested, "
                          "and without them the key would attest those heights again. To use the key, move "
                          "journal.dat out of its directory: the key then starts a new journal and attests nothing "
                          "below its restart floor.",
                          m_id.ToString(), static_cast<unsigned int>(journal.valid_size));
        return false;
    }
    m_height_msgs.clear();
    m_journal_lost = false;
    for (const auto& record : journal.records) {
        ApplyRecord(static_cast<RecordType>(record.type), record.height, record.msg);
    }
    const size_t offset{journal.valid_size};
    m_journal = fsbridge::fopen(m_dir / JOURNAL_FILE, "rb+");
    if (m_journal == nullptr || std::setvbuf(m_journal, nullptr, _IONBF, 0) != 0) {
        error = "cannot open journal";
        return false;
    }
    if (offset != data.size() && (!TruncateFile(m_journal, offset) || !FileCommit(m_journal))) {
        error = "cannot repair journal";
        return false;
    }
    usable = true;
    return true;
}

std::unique_ptr<SigningKey> SigningKey::Load(const fs::path& dir, const uint256& chain_id, int threads,
                                             std::string& error, bool* environment, const KeyPolicy& policy)
{
    std::vector<uint8_t> raw;
    if (!ReadWholeFile(dir / KEY_FILE, 4096, raw)) {
        error = strprintf("cannot read %s", fs::PathToString(dir / KEY_FILE));
        return nullptr;
    }
    const SecureVector data(raw.begin(), raw.end());
    memory_cleanse(raw.data(), raw.size());
    std::string why;
    auto parsed{keyfile::ParseKeyFile(data, why)};
    if (!parsed) {
        error = strprintf("%s: %s", fs::PathToString(dir / KEY_FILE), why);
        return nullptr;
    }
    std::unique_ptr<SigningKey> key{new SigningKey()};
    key->m_dir = dir;
    key->m_scheme = parsed->scheme;
    key->m_xmss_height = parsed->xmss_height;
    key->m_binding = {parsed->chain_id, parsed->start_height};
    key->m_seed = std::move(parsed->seed);
    key->m_management_seed = std::move(parsed->management_seed);
    key->m_pubkey = std::move(parsed->pubkey);
    if (key->m_binding.chain_id != chain_id) {
        // Whatever this key signs names its chain, and an XMSS key's leaves stand for the block
        // heights of that chain only.
        error = strprintf("%s: the key was generated for another network", fs::PathToString(dir / KEY_FILE));
        return nullptr;
    }
    if (!key->DeriveKeys(error)) {
        error = strprintf("%s: %s", fs::PathToString(dir / KEY_FILE), error);
        return nullptr;
    }

    // A key that can hold no seat needs no tree: minutes of work at every start otherwise
    key->m_registrable = policy.Takes(key->m_scheme, key->m_xmss_height);
    if (!key->m_registrable) key->m_tree_state = TreeState::NONE;
    if (key->m_scheme == Scheme::XMSS && key->m_registrable && !key->OpenTreeFile(error)) {
        LogPrintf("pqattest: %s for key %s, recomputing it\n", error, key->m_id.ToString());
        error.clear();
        // That the tree could not be computed or written is the machine's doing. A tree that
        // was computed and is not this key's is the key file's.
        const bool built{key->BuildTreeFile(threads, error, {})};
        if (!built || !key->OpenTreeFile(error)) {
            error = strprintf("key %s: %s", key->m_id.ToString(), error);
            if (!built && environment != nullptr) *environment = true;
            return nullptr;
        }
    }

    LOCK(key->m_mutex);
    bool usable{false};
    if (!key->ReplayJournal(usable, error)) return nullptr;
    if (!usable) {
        // No record of what this key signed. Keep whatever file is there for inspection.
        std::error_code ec;
        if (fs::exists(dir / JOURNAL_FILE)) fs::rename(dir / JOURNAL_FILE, dir / "journal.dat.unusable", ec);
        LogPrintf("pqattest: journal of key %s is missing or not its own; starting a new one. No height below the "
                  "restart floor will be attested.\n",
                  key->m_id.ToString());
        if (!key->CreateJournal(/*lost=*/true, error)) return nullptr;
    }
    return key;
}

void SigningKey::SetFloor(int height)
{
    LOCK(m_mutex);
    if (!m_floor || height > *m_floor) m_floor = height;
}

void SigningKey::ForgetFloor()
{
    LOCK(m_mutex);
    m_floor.reset();
}

std::optional<int> SigningKey::Floor() const
{
    LOCK(m_mutex);
    return m_floor;
}

SignError SigningKey::SignRaw(std::optional<uint32_t> leaf, const uint256& msg, std::vector<uint8_t>& sig)
{
    bool ok{false};
    switch (m_scheme) {
    case Scheme::MLDSA65: {
        std::array<uint8_t, mldsa65::RND_SIZE> rnd;
        GetStrongRandBytes(rnd);
        ok = mldsa65::Sign(m_mldsa_seckey, HashBytes(msg), ContextBytes(), rnd, sig) &&
             mldsa65::Verify(m_pubkey, HashBytes(msg), ContextBytes(), sig);
        break;
    }
    case Scheme::XMSS: {
        if (!leaf) return SignError::UNSUPPORTED;
        const xmss::NodeReader reader{[this](int level, uint32_t index, Span<uint8_t> out)
                                          EXCLUSIVE_LOCKS_REQUIRED(m_mutex) { return ReadNode(level, index, out); }};
        const auto sign = [&]() EXCLUSIVE_LOCKS_REQUIRED(m_mutex) {
            return xmss::Sign(m_xmss_height, m_seed, reader, *leaf, HashBytes(msg), sig) &&
                   xmss::LeafIndex(sig) == *leaf && xmss::Verify(XmssAttestationPart(m_pubkey), HashBytes(msg), sig);
        };
        if (m_tree_state == TreeState::REBUILDING) return SignError::TREE_REBUILDING;
        if (m_tree_state == TreeState::FAILED) return SignError::TREE_FAILED;
        ok = sign();
        if (!ok) {
            // The height is on record for this message and stays so. What went wrong since the
            // file was checked at load is the file. Computing it again takes minutes for a
            // large tree, and this is the thread that also signs for every other key and
            // hears of every new block: it is done on a thread of its own, once, and the same
            // message is signed with the same leaf when the caller comes back.
            if (m_tree != nullptr) {
                std::fclose(m_tree);
                m_tree = nullptr;
            }
            sig.clear();
            if (m_tree_rebuilt) {
                m_tree_state = TreeState::FAILED;
                LogPrintf("pqattest: signature of key %s failed its self-check with a tree that was computed anew. "
                          "The key signs nothing until the node is restarted.\n",
                          m_id.ToString());
                return SignError::TREE_FAILED;
            }
            LogPrintf("pqattest: signature of key %s failed its self-check; recomputing the XMSS tree\n", m_id.ToString());
            m_tree_rebuilt = true;
            try {
                m_rebuild_thread = std::thread{[this] { RebuildTree(); }};
            } catch (const std::system_error& e) {
                m_tree_state = TreeState::FAILED;
                LogPrintf("pqattest: no thread to recompute the XMSS tree of key %s (%s). The key signs nothing "
                          "until the node is restarted.\n",
                          m_id.ToString(), e.what());
                return SignError::TREE_FAILED;
            }
            m_tree_state = TreeState::REBUILDING;
            return SignError::TREE_REBUILDING;
        }
        break;
    }
    }
    if (!ok) {
        sig.clear();
        return SignError::SELF_CHECK_FAILED;
    }
    return SignError::OK;
}

void SigningKey::RebuildTree()
{
    util::ThreadRename("pqcl-xmsstree");
    std::string error;
    bool usable{false};
    try {
        const bool built{BuildTreeFile(DefaultKeyThreads(), error, [this] { return m_stop.load(); })};
        LOCK(m_mutex);
        usable = built && OpenTreeFileLocked(error);
    } catch (const std::exception& e) {
        // The tree of a large key is tens of megabytes: no memory for it must not end the node
        error = e.what();
    }
    LOCK(m_mutex);
    if (usable) {
        m_tree_state = TreeState::OK;
        LogPrintf("pqattest: XMSS tree of key %s recomputed\n", m_id.ToString());
    } else {
        m_tree_state = TreeState::FAILED;
        LogPrintf("pqattest: XMSS tree of key %s could not be recomputed (%s). The key signs nothing until the node "
                  "is restarted.\n",
                  m_id.ToString(), error);
    }
}

bool SigningKey::ObserveAttestation(int32_t height, const uint256& block_hash)
{
    const uint256 msg{AttestationHash(m_binding.chain_id, height, block_hash)};
    LOCK(m_mutex);
    const auto on_record{m_height_msgs.find(height)};
    const bool foreign{on_record != m_height_msgs.end() ? on_record->second != msg : m_floor && height >= *m_floor};
    if (!foreign || m_twin_detected) return false;
    m_twin_detected = true;
    LogPrintf("pqattest: ANOTHER SIGNER IS USING KEY %s: an attestation of block %s at height %d by this key was not "
              "made by this node. Two nodes with one key attest two blocks at one height sooner or later, which for "
              "an XMSS key gives away a one-time key. This node stops attesting with the key until it is restarted. "
              "Find the other node and stop it for good.\n",
              m_id.ToString(), block_hash.ToString(), height);
    return true;
}

SignError SigningKey::SignAttestation(const CAttestationKey& registered, int32_t height, const uint256& block_hash,
                                      std::vector<uint8_t>& sig)
{
    sig.clear();
    if (!m_registrable) return SignError::NOT_REGISTRABLE;
    // The whole key, with its start height: the leaf of a height follows from it.
    if (registered != m_registered || !registered.CoversHeights(height, height)) return SignError::NOT_COVERED;
    const uint256 msg{AttestationHash(m_binding.chain_id, height, block_hash)};
    const std::optional<uint32_t> leaf{registered.LeafForHeight(height)};
    if (m_scheme == Scheme::XMSS && !leaf) return SignError::NOT_COVERED;

    LOCK(m_mutex);
    if (m_twin_detected) return SignError::TWIN;
    const auto by_height{m_height_msgs.find(height)};
    if (by_height != m_height_msgs.end() && by_height->second != msg) return SignError::CONFLICT;
    if (by_height == m_height_msgs.end()) {
        // Nothing on record for this height: it is new, unless the record was lost.
        if (!m_floor || height < *m_floor) return SignError::BELOW_FLOOR;
        if (m_journal_failed) return SignError::JOURNAL_FAILED;
        if (!AppendRecord(RECORD_ATTESTATION, height, msg)) {
            return m_journal_failed ? SignError::JOURNAL_FAILED : SignError::IO_ERROR;
        }
    }
    return SignRaw(leaf, msg, sig);
}

std::optional<uint256> SigningKey::AttestedMessage(int32_t height) const
{
    LOCK(m_mutex);
    const auto it{m_height_msgs.find(height)};
    return it == m_height_msgs.end() ? std::nullopt : std::make_optional(it->second);
}

SignError SigningKey::SignManagement(const uint256& msg_hash, std::vector<uint8_t>& sig)
{
    sig.clear();
    if (m_scheme != Scheme::XMSS) {
        LOCK(m_mutex);
        return SignRaw(std::nullopt, msg_hash, sig);
    }
    std::array<uint8_t, slhdsa::RND_SIZE> rnd;
    GetStrongRandBytes(rnd);
    if (!slhdsa::Sign(m_management_seckey, HashBytes(msg_hash), ContextBytes(), rnd, sig) ||
        !slhdsa::Verify(XmssManagementPart(m_pubkey), HashBytes(msg_hash), ContextBytes(), sig)) {
        sig.clear();
        return SignError::SELF_CHECK_FAILED;
    }
    return SignError::OK;
}

SignError SigningKey::SignDomain(const uint256& sign_hash, std::vector<uint8_t>& sig)
{
    sig.clear();
    if (m_scheme != Scheme::MLDSA65) return SignError::UNSUPPORTED;
    LOCK(m_mutex);
    return SignRaw(std::nullopt, sign_hash, sig);
}

SigningKey::Info SigningKey::GetInfo() const
{
    LOCK(m_mutex);
    Info info;
    info.attested_heights = m_height_msgs.size();
    if (!m_height_msgs.empty()) info.highest_attested_height = m_height_msgs.rbegin()->first;
    info.journal_lost = m_journal_lost;
    info.floor = m_floor;
    info.twin_detected = m_twin_detected;
    info.journal_failed = m_journal_failed;
    info.tree = m_tree_state == TreeState::OK           ? "ok"
                : m_tree_state == TreeState::REBUILDING ? "rebuilding"
                : m_tree_state == TreeState::NONE       ? "none"
                                                        : "failed";
    info.registrable = m_registrable;
    return info;
}

int DefaultKeyThreads() { return std::clamp<int>(static_cast<int>(std::thread::hardware_concurrency()), 1, 4); }

std::vector<std::string> KeyStore::LoadAll(int threads, std::vector<std::string>* environment_failures,
                                           std::vector<std::string>* not_registrable)
{
    std::vector<std::string> errors;
    std::error_code ec;
    if (!fs::is_directory(m_dir, ec)) return errors;
    LOCK(m_mutex);
    for (const auto& entry : fs::directory_iterator(m_dir, ec)) {
        if (!entry.is_directory(ec) || fs::PathToString(entry.path().filename()).starts_with("tmp-")) continue;
        std::string error;
        bool environment{false};
        std::shared_ptr<SigningKey> key{
            SigningKey::Load(entry.path(), m_chain_id, threads, error, &environment, m_policy)};
        if (!key) {
            (environment && environment_failures != nullptr ? *environment_failures : errors).push_back(error);
            continue;
        }
        // A copy of a key's directory under another name is a second journal for one key.
        if (fs::PathToString(entry.path().filename()) != key->GetId().ToString() || m_keys.count(key->GetId()) != 0) {
            errors.push_back(
                strprintf("%s: not the directory of key %s", fs::PathToString(entry.path()), key->GetId().ToString()));
            continue;
        }
        if (!key->GetInfo().registrable && not_registrable != nullptr) {
            not_registrable->push_back(key->GetId().ToString());
        }
        m_keys.emplace(key->GetId(), std::move(key));
    }
    return errors;
}

std::shared_ptr<SigningKey> KeyStore::Generate(Scheme scheme, int xmss_height, int32_t start_height, int threads,
                                               std::string& error, const std::function<bool()>& interrupt)
{
    // Before anything is computed: an XMSS tree takes minutes, and a key the chain does not
    // register would be found out only when its registration is refused
    if (!m_policy.Takes(scheme, xmss_height)) {
        error = ((m_policy.schemes >> (static_cast<uint8_t>(scheme) - 1)) & 1) == 0
                    ? strprintf("this chain registers no %s key", std::string{SchemeName(scheme)})
                    : strprintf("this chain registers no XMSS key of a tree height below %d", m_policy.min_xmss_height);
        return nullptr;
    }
    std::error_code ec;
    try {
        TryCreateDirectories(m_dir);
    } catch (const fs::filesystem_error&) {
        error = strprintf("cannot create %s", fs::PathToString(m_dir));
        return nullptr;
    }
    fs::permissions(m_dir, fs::perms::owner_all, ec);
    const fs::path tmp{m_dir / fs::u8path("tmp-" + GetRandHash().ToString().substr(0, 16))};
    uint256 id;
    {
        // The directory is named after the key, which is known once it exists.
        const auto generated{
            SigningKey::Generate(tmp, scheme, xmss_height, {m_chain_id, start_height}, threads, error, interrupt)};
        if (!generated) return nullptr;
        id = generated->GetId();
    }
    const fs::path final_dir{m_dir / fs::u8path(id.ToString())};
    fs::rename(tmp, final_dir, ec);
    if (ec) {
        error = strprintf("cannot move key into %s", fs::PathToString(final_dir));
        fs::remove_all(tmp, ec);
        return nullptr;
    }
    DirectoryCommit(m_dir);
    std::shared_ptr<SigningKey> key{SigningKey::Load(final_dir, m_chain_id, threads, error, nullptr, m_policy)};
    if (!key) return nullptr;
    // Made in this process: there is no earlier life in which it could have signed anything.
    key->SetFloor(0);
    LOCK(m_mutex);
    m_keys.emplace(id, key);
    return key;
}

SignError KeyStore::SignAttestation(SigningKey& key, const CAttestationKey& registered, int32_t height,
                                    const uint256& block_hash, std::vector<uint8_t>& sig)
{
    const uint256 msg{AttestationHash(m_chain_id, height, block_hash)};
    // Held across the signature, so that two keys cannot pass each other
    LOCK(m_mutex);
    for (const auto& [_, other] : m_keys) {
        if (const auto attested{other->AttestedMessage(height)}; attested && *attested != msg) {
            sig.clear();
            return SignError::CONFLICT;
        }
    }
    return key.SignAttestation(registered, height, block_hash, sig);
}

bool KeyStore::ObserveAttestation(const uint256& key_id, int32_t height, const uint256& block_hash)
{
    const auto key{Get(key_id)};
    return key && key->ObserveAttestation(height, block_hash);
}

std::shared_ptr<SigningKey> KeyStore::Get(const uint256& key_id) const
{
    LOCK(m_mutex);
    const auto it{m_keys.find(key_id)};
    return it == m_keys.end() ? nullptr : it->second;
}

std::vector<std::shared_ptr<SigningKey>> KeyStore::All() const
{
    LOCK(m_mutex);
    std::vector<std::shared_ptr<SigningKey>> keys;
    keys.reserve(m_keys.size());
    for (const auto& [_, key] : m_keys)
        keys.push_back(key);
    return keys;
}

} // namespace pqattest
