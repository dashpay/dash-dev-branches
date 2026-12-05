// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/db.h>

#include <chain.h>
#include <common/system.h>
#include <dbwrapper.h>
#include <primitives/block.h>

static constexpr std::string_view DB_ARCHIVED_BY_HASH{"is_a2"};
static constexpr std::string_view DB_ARCHIVED_BY_HEIGHT_AND_HASH{"is_a1"};
static constexpr std::string_view DB_BLS12_HASH_BY_OUTPOINT{"is_in1"};
static constexpr std::string_view DB_BLS12_HASH_BY_TXID{"is_tx1"};
static constexpr std::string_view DB_HASH_BY_OUTPOINT{"is_in"};
static constexpr std::string_view DB_HASH_BY_TXID{"is_tx"};
static constexpr std::string_view DB_ISLOCK_BY_HASH{"is_i"};
static constexpr std::string_view DB_MINED_BY_HEIGHT_AND_HASH{"is_m"};
static constexpr std::string_view DB_HOLDS_AT_ECDSA_RETIREMENT_BY_HASH{"is_ph"};
static constexpr std::string_view DB_VERSION{"is_v"};

namespace instantsend {
namespace {
static std::tuple<std::string, uint32_t, uint256> BuildInversedISLockKey(std::string_view k, int nHeight,
                                                                         const uint256& islockHash)
{
    return std::make_tuple(std::string{k}, htobe32_internal(std::numeric_limits<uint32_t>::max() - nHeight), islockHash);
}

/** Reads the iterator's key as an inversed-height key of kind `k`. Keys of other kinds have a
 *  different layout, so the kind is compared before the rest is deserialized: letting the tuple
 *  deserializer fail on them instead costs an exception on every loop exit. */
static bool ReadInversedISLockKey(CDBIterator& it, std::string_view k, std::tuple<std::string, uint32_t, uint256>& key)
{
    try {
        DataStream ss{it.GetKey()};
        ss >> std::get<0>(key);
        if (std::get<0>(key) != k) {
            return false;
        }
        ss >> std::get<1>(key) >> std::get<2>(key);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}
} // anonymous namespace

CInstantSendDb::CInstantSendDb(const util::DbWrapperParams& db_params) :
    db{util::MakeDbWrapper({db_params.path / "llmq" / "isdb", db_params.memory, db_params.wipe, /*cache_size=*/32 << 20, db_params.options})}
{
    Upgrade({db_params.path / "llmq" / "isdb", db_params.memory, /*wipe=*/true, /*cache_size=*/32 << 20});

    LOCK(cs_db);
    const auto it{std::unique_ptr<CDBIterator>(db->NewIterator())};
    auto first_key{std::make_tuple(std::string{DB_BLS12_HASH_BY_TXID}, uint256())};
    it->Seek(first_key);
    m_has_kept = it->Valid() && it->GetKey(first_key) && std::get<0>(first_key) == DB_BLS12_HASH_BY_TXID;
}

CInstantSendDb::~CInstantSendDb() = default;

void CInstantSendDb::Upgrade(const util::DbWrapperParams& db_params)
{
    LOCK(cs_db);
    int v{0};
    if (!db->Read(DB_VERSION, v) || v < CInstantSendDb::CURRENT_VERSION) {
        // Wipe db
        db.reset();
        db = util::MakeDbWrapper(db_params);
        CDBBatch batch(*db);
        batch.Write(DB_VERSION, CInstantSendDb::CURRENT_VERSION);
        // Sync DB changes to disk
        db->WriteBatch(batch, /*fSync=*/true);
        batch.Clear();
    }
}

std::vector<uint256> CInstantSendDb::WriteNewInstantSendLock(const uint256& hash, const InstantSendLockPtr& islock,
                                                             std::optional<int> mined_height,
                                                             bool holds_at_ecdsa_retirement, bool kept)
{
    LOCK(cs_db);
    CDBBatch batch(*db);
    batch.Write(std::make_tuple(DB_ISLOCK_BY_HASH, hash), *islock);
    islockCache.insert(hash, islock);
    if (holds_at_ecdsa_retirement) batch.Write(std::make_tuple(DB_HOLDS_AT_ECDSA_RETIREMENT_BY_HASH, hash), true);
    if (kept) {
        // No record of a height for a kept lock: it goes when the lock it is kept beside goes
        WriteKeptIndexEntries(batch, hash, *islock);
        db->WriteBatch(batch);
        return {};
    }

    std::vector<uint256> superseded;
    if (islock->nVersion == InstantSendLock::BLS24_VERSION) {
        const auto consider = [&](const uint256& other) {
            if (!other.IsNull() && other != hash && std::ranges::find(superseded, other) == superseded.end()) {
                superseded.push_back(other);
            }
        };
        consider(GetInstantSendLockHashByTxidInternal(islock->txid));
        for (const auto& in : islock->inputs) {
            uint256 other;
            if (outpointCache.get(in, other) || db->Read(std::make_tuple(DB_HASH_BY_OUTPOINT, in), other))
                consider(other);
        }
        std::erase_if(superseded, [&](const uint256& other) EXCLUSIVE_LOCKS_REQUIRED(cs_db) {
            const auto lock{GetInstantSendLockByHashInternal(other, /*use_cache=*/false)};
            if (lock == nullptr || lock->nVersion == InstantSendLock::BLS24_VERSION) return true;
            EraseIndexEntries(batch, other, *lock);
            EraseInstantSendLockCache(other, *lock);
            islockCache.insert(other, lock);
            WriteKeptIndexEntries(batch, other, *lock);
            return false;
        });
    }
    // After the entries of the locks it takes the place of were erased: it shares them
    batch.Write(std::make_tuple(DB_HASH_BY_TXID, islock->txid), hash);
    for (const auto& in : islock->inputs) {
        batch.Write(std::make_tuple(DB_HASH_BY_OUTPOINT, in), hash);
    }
    if (mined_height) WriteInstantSendLockMined(batch, hash, *mined_height);
    db->WriteBatch(batch);

    txidCache.insert(islock->txid, hash);
    for (const auto& in : islock->inputs) {
        outpointCache.insert(in, hash);
    }
    return superseded;
}

void CInstantSendDb::WriteKeptIndexEntries(CDBBatch& batch, const uint256& hash, const InstantSendLock& islock)
{
    AssertLockHeld(cs_db);
    batch.Write(std::make_tuple(DB_BLS12_HASH_BY_TXID, islock.txid), hash);
    for (const auto& in : islock.inputs) {
        batch.Write(std::make_tuple(DB_BLS12_HASH_BY_OUTPOINT, in), hash);
    }
    m_has_kept = true;
}

void CInstantSendDb::EraseIndexEntries(CDBBatch& batch, const uint256& hash, const InstantSendLock& islock)
{
    AssertLockHeld(cs_db);
    const auto erase_if_names = [&](std::string_view index, const auto& key) EXCLUSIVE_LOCKS_REQUIRED(cs_db) {
        uint256 named;
        if (db->Read(std::make_tuple(index, key), named) && named == hash) batch.Erase(std::make_tuple(index, key));
    };
    erase_if_names(DB_HASH_BY_TXID, islock.txid);
    if (m_has_kept) erase_if_names(DB_BLS12_HASH_BY_TXID, islock.txid);
    for (const auto& in : islock.inputs) {
        erase_if_names(DB_HASH_BY_OUTPOINT, in);
        if (m_has_kept) erase_if_names(DB_BLS12_HASH_BY_OUTPOINT, in);
    }
}

std::vector<uint256> CInstantSendDb::GetKeptLocksBeside(const uint256& hash, const InstantSendLock& islock) const
{
    AssertLockHeld(cs_db);
    std::vector<uint256> kept;
    if (!m_has_kept) return kept;
    const auto consider = [&](std::string_view index, const auto& key) EXCLUSIVE_LOCKS_REQUIRED(cs_db) {
        uint256 named;
        if (db->Read(std::make_tuple(index, key), named) && named != hash && std::ranges::find(kept, named) == kept.end()) {
            kept.push_back(named);
        }
    };
    consider(DB_BLS12_HASH_BY_TXID, islock.txid);
    for (const auto& in : islock.inputs) {
        consider(DB_BLS12_HASH_BY_OUTPOINT, in);
    }
    return kept;
}

bool CInstantSendDb::HasBls24LockBeside(const InstantSendLock& islock) const
{
    LOCK(cs_db);
    const auto names_bls24_lock = [&](std::string_view index, const auto& key) EXCLUSIVE_LOCKS_REQUIRED(cs_db) {
        uint256 named;
        if (!db->Read(std::make_tuple(index, key), named)) return false;
        const auto lock{GetInstantSendLockByHashInternal(named, /*use_cache=*/false)};
        return lock != nullptr && lock->nVersion == InstantSendLock::BLS24_VERSION;
    };
    if (names_bls24_lock(DB_HASH_BY_TXID, islock.txid)) return true;
    return std::ranges::any_of(islock.inputs, [&](const COutPoint& in) EXCLUSIVE_LOCKS_REQUIRED(cs_db) {
        return names_bls24_lock(DB_HASH_BY_OUTPOINT, in);
    });
}

bool CInstantSendDb::IsKeptLock(const uint256& hash, const InstantSendLock& islock) const
{
    AssertLockHeld(cs_db);
    uint256 named;
    return m_has_kept && db->Read(std::make_tuple(DB_BLS12_HASH_BY_TXID, islock.txid), named) && named == hash;
}

void CInstantSendDb::RemoveInstantSendLock(CDBBatch& batch, const uint256& hash, const InstantSendLock& islock,
                                           int nHeight, bool keep_cache)
{
    AssertLockHeld(cs_db);

    batch.Erase(std::make_tuple(DB_ISLOCK_BY_HASH, hash));
    if (!m_has_kept) {
        batch.Erase(std::make_tuple(DB_HASH_BY_TXID, islock.txid));
        for (auto& in : islock.inputs) {
            batch.Erase(std::make_tuple(DB_HASH_BY_OUTPOINT, in));
        }
    } else {
        EraseIndexEntries(batch, hash, islock);
        if (islock.nVersion == InstantSendLock::BLS24_VERSION) {
            // The locks of BLS12-381 it took the place of were kept for as long as it is: they go with it
            for (const uint256& kept_hash : GetKeptLocksBeside(hash, islock)) {
                const auto kept{GetInstantSendLockByHashInternal(kept_hash, /*use_cache=*/false)};
                if (kept == nullptr) continue;
                batch.Erase(std::make_tuple(DB_ISLOCK_BY_HASH, kept_hash));
                batch.Erase(std::make_tuple(DB_HOLDS_AT_ECDSA_RETIREMENT_BY_HASH, kept_hash));
                EraseIndexEntries(batch, kept_hash, *kept);
                islockCache.erase(kept_hash);
                WriteInstantSendLockArchived(batch, kept_hash, nHeight);
            }
        }
    }
    batch.Erase(std::make_tuple(DB_HOLDS_AT_ECDSA_RETIREMENT_BY_HASH, hash));

    if (!keep_cache) {
        EraseInstantSendLockCache(hash, islock);
    }
}

void CInstantSendDb::WriteHoldsAtEcdsaRetirement(const uint256& islock_hash, bool holds)
{
    LOCK(cs_db);
    if (!holds) {
        db->Erase(std::make_tuple(DB_HOLDS_AT_ECDSA_RETIREMENT_BY_HASH, islock_hash));
    } else if (GetInstantSendLockByHashInternal(islock_hash) != nullptr) {
        db->Write(std::make_tuple(DB_HOLDS_AT_ECDSA_RETIREMENT_BY_HASH, islock_hash), true);
    }
}

bool CInstantSendDb::HoldsAtEcdsaRetirement(const uint256& islock_hash) const
{
    LOCK(cs_db);
    return db->Exists(std::make_tuple(DB_HOLDS_AT_ECDSA_RETIREMENT_BY_HASH, islock_hash));
}

std::vector<InstantSendLockPtr> CInstantSendDb::UnminedLocks() const
{
    LOCK(cs_db);
    Uint256HashSet mined;
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    auto mined_key = BuildInversedISLockKey(DB_MINED_BY_HEIGHT_AND_HASH, std::numeric_limits<int>::max(), uint256());
    for (it->Seek(mined_key); it->Valid(); it->Next()) {
        decltype(mined_key) key;
        if (!ReadInversedISLockKey(*it, DB_MINED_BY_HEIGHT_AND_HASH, key)) break;
        mined.insert(std::get<2>(key));
    }

    std::vector<InstantSendLockPtr> found;
    auto lock_key = std::make_tuple(std::string{DB_ISLOCK_BY_HASH}, uint256());
    for (it->Seek(lock_key); it->Valid(); it->Next()) {
        decltype(lock_key) key;
        if (!it->GetKey(key) || std::get<0>(key) != DB_ISLOCK_BY_HASH) break;
        const uint256& hash{std::get<1>(key)};
        if (mined.count(hash) > 0) continue;
        if (auto islock = GetInstantSendLockByHashInternal(hash, false)) found.push_back(std::move(islock));
    }
    return found;
}

void CInstantSendDb::EraseInstantSendLockCache(const uint256& hash, const InstantSendLock& islock)
{
    AssertLockHeld(cs_db);

    // Another lock on the same txid or input may have replaced this lock's index entries
    const auto erase_owned = [&](auto& cache, const auto& key) {
        uint256 cached_hash;
        if (cache.get(key, cached_hash) && cached_hash == hash) cache.erase(key);
    };
    islockCache.erase(hash);
    erase_owned(txidCache, islock.txid);
    for (const auto& in : islock.inputs) {
        erase_owned(outpointCache, in);
    }
}

void CInstantSendDb::WriteInstantSendLockMined(const uint256& hash, int nHeight)
{
    LOCK(cs_db);
    CDBBatch batch(*db);
    WriteInstantSendLockMined(batch, hash, nHeight);
    db->WriteBatch(batch);
}

void CInstantSendDb::WriteInstantSendLockMined(CDBBatch& batch, const uint256& hash, int nHeight)
{
    AssertLockHeld(cs_db);
    batch.Write(BuildInversedISLockKey(DB_MINED_BY_HEIGHT_AND_HASH, nHeight, hash), true);
}

void CInstantSendDb::RemoveInstantSendLockMined(CDBBatch& batch, const uint256& hash, int nHeight)
{
    AssertLockHeld(cs_db);
    batch.Erase(BuildInversedISLockKey(DB_MINED_BY_HEIGHT_AND_HASH, nHeight, hash));
}

void CInstantSendDb::WriteInstantSendLockArchived(CDBBatch& batch, const uint256& hash, int nHeight)
{
    AssertLockHeld(cs_db);
    batch.Write(BuildInversedISLockKey(DB_ARCHIVED_BY_HEIGHT_AND_HASH, nHeight, hash), true);
    batch.Write(std::make_tuple(DB_ARCHIVED_BY_HASH, hash), true);
}

Uint256HashMap<InstantSendLockPtr> CInstantSendDb::RemoveConfirmedInstantSendLocks(int nUntilHeight)
{
    LOCK(cs_db);
    if (nUntilHeight <= best_confirmed_height) {
        LogPrint(BCLog::ALL, "CInstantSendDb::%s -- Attempting to confirm height %d, however we've already confirmed height %d. This should never happen.\n", __func__,
                 nUntilHeight, best_confirmed_height);
        return {};
    }
    best_confirmed_height = nUntilHeight;

    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());

    auto firstKey = BuildInversedISLockKey(DB_MINED_BY_HEIGHT_AND_HASH, nUntilHeight, uint256());

    it->Seek(firstKey);

    CDBBatch batch(*db);
    Uint256HashMap<InstantSendLockPtr> ret;
    while (it->Valid()) {
        decltype(firstKey) curKey;
        if (!ReadInversedISLockKey(*it, DB_MINED_BY_HEIGHT_AND_HASH, curKey)) {
            break;
        }
        uint32_t nHeight = std::numeric_limits<uint32_t>::max() - be32toh_internal(std::get<1>(curKey));
        if (nHeight > static_cast<uint32_t>(nUntilHeight)) {
            break;
        }

        auto& islockHash = std::get<2>(curKey);

        // A lock that is kept beside the one that took its place stays for as long as that one does
        if (auto islock = GetInstantSendLockByHashInternal(islockHash, false); islock && !IsKeptLock(islockHash, *islock)) {
            RemoveInstantSendLock(batch, islockHash, *islock, nHeight);
            ret.try_emplace(islockHash, std::move(islock));
        }

        // archive the islock hash, so that we're still able to check if we've seen the islock in the past
        WriteInstantSendLockArchived(batch, islockHash, nHeight);

        batch.Erase(curKey);

        it->Next();
    }

    if (batch.SizeEstimate() > 0) {
        db->WriteBatch(batch);
    }

    return ret;
}

void CInstantSendDb::RemoveArchivedInstantSendLocks(int nUntilHeight)
{
    LOCK(cs_db);
    if (nUntilHeight <= 0) {
        return;
    }

    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());

    auto firstKey = BuildInversedISLockKey(DB_ARCHIVED_BY_HEIGHT_AND_HASH, nUntilHeight, uint256());

    it->Seek(firstKey);

    CDBBatch batch(*db);
    while (it->Valid()) {
        decltype(firstKey) curKey;
        if (!ReadInversedISLockKey(*it, DB_ARCHIVED_BY_HEIGHT_AND_HASH, curKey)) {
            break;
        }
        uint32_t nHeight = std::numeric_limits<uint32_t>::max() - be32toh_internal(std::get<1>(curKey));
        if (nHeight > static_cast<uint32_t>(nUntilHeight)) {
            break;
        }

        auto& islockHash = std::get<2>(curKey);
        batch.Erase(std::make_tuple(DB_ARCHIVED_BY_HASH, islockHash));
        batch.Erase(curKey);

        it->Next();
    }

    if (batch.SizeEstimate() > 0) {
        db->WriteBatch(batch);
    }
}

void CInstantSendDb::WriteBlockInstantSendLocks(const gsl::not_null<std::shared_ptr<const CBlock>>& pblock,
                                                gsl::not_null<const CBlockIndex*> pindexConnected)
{
    LOCK(cs_db);
    CDBBatch batch(*db);
    for (const auto& tx : pblock->vtx) {
        if (!HasLockInputs(*tx)) {
            continue;
        }
        uint256 islockHash = GetInstantSendLockHashByTxidInternal(tx->GetHash());
        // update DB about when an IS lock was mined
        if (!islockHash.IsNull()) {
            WriteInstantSendLockMined(batch, islockHash, pindexConnected->nHeight);
        }
    }
    if (batch.SizeEstimate() > 0) {
        db->WriteBatch(batch);
    }
}

void CInstantSendDb::RemoveBlockInstantSendLocks(const gsl::not_null<std::shared_ptr<const CBlock>>& pblock,
                                                 gsl::not_null<const CBlockIndex*> pindexDisconnected)
{
    LOCK(cs_db);
    CDBBatch batch(*db);
    for (const auto& tx : pblock->vtx) {
        if (!HasLockInputs(*tx)) {
            continue;
        }
        uint256 islockHash = GetInstantSendLockHashByTxidInternal(tx->GetHash());
        if (!islockHash.IsNull()) {
            RemoveInstantSendLockMined(batch, islockHash, pindexDisconnected->nHeight);
        }
    }
    if (batch.SizeEstimate() > 0) {
        db->WriteBatch(batch);
    }
}

bool CInstantSendDb::KnownInstantSendLock(const uint256& islockHash) const
{
    LOCK(cs_db);
    return GetInstantSendLockByHashInternal(islockHash) != nullptr ||
           db->Exists(std::make_tuple(DB_ARCHIVED_BY_HASH, islockHash));
}

size_t CInstantSendDb::GetInstantSendLockCount() const
{
    LOCK(cs_db);
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    auto firstKey = std::make_tuple(std::string{DB_ISLOCK_BY_HASH}, uint256());

    it->Seek(firstKey);

    size_t cnt = 0;
    while (it->Valid()) {
        decltype(firstKey) curKey;
        if (!it->GetKey(curKey) || std::get<0>(curKey) != DB_ISLOCK_BY_HASH) {
            break;
        }

        cnt++;

        it->Next();
    }

    return cnt;
}

std::vector<InstantSendLockPtr> CInstantSendDb::GetBls12LocksAfter(const uint256& after, size_t max_read,
                                                                   uint256& last_read) const
{
    LOCK(cs_db);
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    auto key = std::make_tuple(std::string{DB_ISLOCK_BY_HASH}, after);
    std::vector<InstantSendLockPtr> locks;
    size_t read{0};
    last_read.SetNull();
    for (it->Seek(key); it->Valid(); it->Next()) {
        decltype(key) current;
        if (!it->GetKey(current) || std::get<0>(current) != DB_ISLOCK_BY_HASH) break;
        const uint256& hash{std::get<1>(current)};
        if (hash == after) continue;
        if (read == max_read) return locks;
        ++read;
        last_read = hash;
        // From the iterator: one read for each, and nothing of it in the cache, which is for the locks that are
        // asked for
        auto islock{std::make_shared<InstantSendLock>()};
        if (!it->GetValue(*islock) || ::SerializeHash(*islock) != hash) continue;
        if (islock->nVersion != InstantSendLock::BLS24_VERSION) locks.push_back(std::move(islock));
    }
    last_read.SetNull();
    return locks;
}

InstantSendLockPtr CInstantSendDb::GetInstantSendLockByHashInternal(const uint256& hash, bool use_cache) const
{
    AssertLockHeld(cs_db);
    if (hash.IsNull()) {
        return nullptr;
    }

    InstantSendLockPtr ret;
    if (use_cache && islockCache.get(hash, ret)) {
        return ret;
    }

    ret = std::make_shared<InstantSendLock>();
    bool exists = db->Read(std::make_tuple(DB_ISLOCK_BY_HASH, hash), *ret);
    if (!exists || (::SerializeHash(*ret) != hash)) {
        ret = nullptr;
    }
    islockCache.insert(hash, ret);
    return ret;
}

uint256 CInstantSendDb::GetInstantSendLockHashByTxidInternal(const uint256& txid) const
{
    AssertLockHeld(cs_db);
    uint256 islockHash;
    if (!txidCache.get(txid, islockHash)) {
        if (!db->Read(std::make_tuple(DB_HASH_BY_TXID, txid), islockHash)) {
            return {};
        }
        txidCache.insert(txid, islockHash);
    }
    return islockHash;
}

InstantSendLockPtr CInstantSendDb::GetInstantSendLockByTxid(const uint256& txid) const
{
    LOCK(cs_db);
    return GetInstantSendLockByHashInternal(GetInstantSendLockHashByTxidInternal(txid));
}

InstantSendLockPtr CInstantSendDb::GetInstantSendLockByInput(const COutPoint& outpoint) const
{
    LOCK(cs_db);
    uint256 islockHash;
    if (!outpointCache.get(outpoint, islockHash)) {
        if (!db->Read(std::make_tuple(DB_HASH_BY_OUTPOINT, outpoint), islockHash)) {
            return nullptr;
        }
        outpointCache.insert(outpoint, islockHash);
    }
    return GetInstantSendLockByHashInternal(islockHash);
}

InstantSendLockPtr CInstantSendDb::GetKeptLockByTxid(const uint256& txid) const
{
    LOCK(cs_db);
    uint256 hash;
    if (!m_has_kept || !db->Read(std::make_tuple(DB_BLS12_HASH_BY_TXID, txid), hash)) return nullptr;
    return GetInstantSendLockByHashInternal(hash);
}

InstantSendLockPtr CInstantSendDb::GetKeptLockByInput(const COutPoint& outpoint) const
{
    LOCK(cs_db);
    uint256 hash;
    if (!m_has_kept || !db->Read(std::make_tuple(DB_BLS12_HASH_BY_OUTPOINT, outpoint), hash)) return nullptr;
    return GetInstantSendLockByHashInternal(hash);
}

std::vector<uint256> CInstantSendDb::GetInstantSendLocksByParent(const uint256& parent) const
{
    AssertLockHeld(cs_db);
    std::vector<uint256> result;
    AppendLocksByParent(DB_HASH_BY_OUTPOINT, parent, result);
    if (m_has_kept) AppendLocksByParent(DB_BLS12_HASH_BY_OUTPOINT, parent, result);
    return result;
}

void CInstantSendDb::AppendLocksByParent(std::string_view index, const uint256& parent, std::vector<uint256>& result) const
{
    AssertLockHeld(cs_db);
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    auto firstKey = std::make_tuple(std::string{index}, COutPoint(parent, 0));
    it->Seek(firstKey);

    while (it->Valid()) {
        decltype(firstKey) curKey;
        if (!it->GetKey(curKey) || std::get<0>(curKey) != index) {
            break;
        }
        const auto& outpoint = std::get<1>(curKey);
        if (outpoint.hash != parent) {
            break;
        }

        uint256 islockHash;
        if (!it->GetValue(islockHash)) {
            break;
        }
        result.emplace_back(islockHash);
        it->Next();
    }
}

std::vector<uint256> CInstantSendDb::RemoveChainedInstantSendLocks(const uint256& islockHash,
                                                                   const InstantSendLock& islock, int nHeight)
{
    LOCK(cs_db);
    std::vector<uint256> result;

    std::vector<uint256> stack;
    Uint256HashSet added;
    stack.emplace_back(islock.txid);

    CDBBatch batch(*db);
    while (!stack.empty()) {
        auto children = GetInstantSendLocksByParent(stack.back());
        stack.pop_back();

        for (auto& childIslockHash : children) {
            auto childIsLock = GetInstantSendLockByHashInternal(childIslockHash, false);
            if (!childIsLock) {
                continue;
            }

            RemoveInstantSendLock(batch, childIslockHash, *childIsLock, nHeight, false);
            WriteInstantSendLockArchived(batch, childIslockHash, nHeight);
            result.emplace_back(childIslockHash);

            if (added.emplace(childIsLock->txid).second) {
                stack.emplace_back(childIsLock->txid);
            }
        }
    }

    if (GetInstantSendLockByHashInternal(islockHash, /*use_cache=*/false)) {
        RemoveInstantSendLock(batch, islockHash, islock, nHeight);
    }
    // Also needed when the lock was already confirmed: that removed it from the db but kept it cached
    EraseInstantSendLockCache(islockHash, islock);
    WriteInstantSendLockArchived(batch, islockHash, nHeight);
    result.emplace_back(islockHash);

    db->WriteBatch(batch);

    return result;
}
} // namespace instantsend
