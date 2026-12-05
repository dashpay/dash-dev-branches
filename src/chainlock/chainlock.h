// Copyright (c) 2019-2026 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINLOCK_CHAINLOCK_H
#define BITCOIN_CHAINLOCK_CHAINLOCK_H

#include <bls/bls.h>
#include <gsl/pointers.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>

#include <atomic>

class CBlockIndex;
class CSporkManager;
class uint256;

namespace chainlock {

//! Depth of block including transactions before it's considered safe
static constexpr int32_t TX_CONFIRM_THRESHOLD{5};

struct ChainLockSig {
private:
    int32_t nHeight{-1};
    uint256 blockHash;
    CBLSSignature sig;

public:
    ChainLockSig();
    ~ChainLockSig();

    ChainLockSig(int32_t nHeight, const uint256& blockHash, const CBLSSignature& sig);

    [[nodiscard]] int32_t getHeight() const { return nHeight; }
    [[nodiscard]] const uint256& getBlockHash() const { return blockHash; }
    [[nodiscard]] const CBLSSignature& getSig() const { return sig; }
    [[nodiscard]] bool IsNull() const { return nHeight == -1 && blockHash == uint256(); }
    [[nodiscard]] std::string ToString() const;

    //! What signed a ChainLock, as named on the wire and in RPC next to the proof
    static constexpr uint8_t SCHEME_BLS12_381{0};
    static constexpr uint8_t SCHEME_BLS24_509{1};
    [[nodiscard]] uint8_t GetScheme() const { return sig.IsBls24() ? SCHEME_BLS24_509 : SCHEME_BLS12_381; }

    //! Whether a node of a network with quorums on BLS24-509 leaves this ChainLock aside: one of BLS12-381 for a
    //! height at or below the last checkpoint of the release. There the chain is given by the release, and such a
    //! ChainLock is one that a forger of that curve can make for a block of another chain.
    [[nodiscard]] bool IsSupersededByCheckpoint(int checkpoint_height) const
    {
        return !sig.IsBls24() && nHeight <= checkpoint_height;
    }

    /**
     * A ChainLock of BLS12-381 is written as it always was: height, block hash and the 96 bytes of
     * the signature, which is what the "clsig" message carries. One of another scheme is written
     * with the scheme named: height, block hash, a scheme id and the proof as a byte string, which
     * is what the "clsigbls24" message carries. The hash of a ChainLock is over what is written.
     */
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << nHeight << blockHash;
        if (sig.IsBls24()) {
            s << SCHEME_BLS24_509 << sig.ToByteVector();
        } else {
            s << sig;
        }
    }
    //! Reads the form of BLS12-381
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> nHeight >> blockHash >> sig;
    }
    //! Reads the form that names its scheme. Fails on a scheme or a proof that is not known here.
    template <typename Stream>
    void UnserializeWithScheme(Stream& s)
    {
        uint8_t scheme;
        std::vector<uint8_t> proof;
        s >> nHeight >> blockHash >> scheme >> LIMITED_VECTOR(proof, MAX_PROOF_SIZE);
        if (scheme != SCHEME_BLS24_509 || proof.size() != CBLSSignature::SizeFor(BLSScheme::Bls24)) {
            throw std::ios_base::failure("unknown ChainLock scheme or proof size");
        }
        SpanReader reader{proof};
        sig.Unserialize(reader, BLSScheme::Bls24);
        if (!sig.IsValid()) throw std::ios_base::failure("invalid ChainLock proof");
    }
    //! No scheme known here has a proof longer than a signature of BLS12-381
    static constexpr size_t MAX_PROOF_SIZE{96};
};

class Chainlocks
{
private:
    const CSporkManager& m_sporks;

    mutable Mutex cs;
    const CBlockIndex* bestChainLockBlockIndex GUARDED_BY(cs){nullptr};

    uint256 bestChainLockHash GUARDED_BY(cs);
    chainlock::ChainLockSig bestChainLock GUARDED_BY(cs);

    chainlock::ChainLockSig bestChainLockWithKnownBlock GUARDED_BY(cs);
    //! The best lock is a certificate (DEPLOYMENT_PQCL) for a block this node does not have
    bool m_awaits_certified_block GUARDED_BY(cs){false};

    //! ChainLocks at the tip are certificates of masternode attestations (DEPLOYMENT_PQCL).
    //! A spork is a message signed with a key certificates exist to do without, so it
    //! cannot switch them off.
    std::atomic<bool> m_certificates_enforced{false};
    //! The best lock, and the best lock with a known block, are certificates. A lock is what it
    //! was when it was taken: neither the tip this node has at a later moment nor a spork
    //! makes a certificate a BLS lock, or no lock. Written under cs.
    std::atomic<bool> m_best_is_certificate{false};
    bool m_best_known_is_certificate GUARDED_BY(cs){false};

    //! Whether the best lock with a known block is enforced. A certificate is. A BLS lock is
    //! while locks are switched on: that a higher certificate is held, whose block is not
    //! here yet, does not switch a BLS lock on that the spork switched off.
    [[nodiscard]] bool KnownLockCounts() const EXCLUSIVE_LOCKS_REQUIRED(cs);
    void Reset() EXCLUSIVE_LOCKS_REQUIRED(cs);

public:
    explicit Chainlocks(const CSporkManager& sporkman);

    void SetCertificatesEnforced(bool enforced) { m_certificates_enforced = enforced; }
    [[nodiscard]] bool CertificatesEnforced() const { return m_certificates_enforced; }

    //! Whether locks of either kind are switched on: by the spork, or because the tip's
    //! ChainLocks are certificates.
    [[nodiscard]] bool IsSwitchedOn() const;
    //! Whether locks are enforced: they are switched on, or this node holds a certificate as
    //! its lock.
    [[nodiscard]] bool IsEnabled() const;
    [[nodiscard]] bool IsSigningEnabled() const;
    [[nodiscard]] bool BestIsCertificate() const { return m_best_is_certificate; }

    [[nodiscard]] chainlock::ChainLockSig GetBestChainLock() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] int32_t GetBestChainLockHeight() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] bool HasChainLock(int nHeight, const uint256& blockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] bool HasConflictingChainLock(int nHeight, const uint256& blockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Whether a new block on top of `tip` would be consistent with the best ChainLock.
    [[nodiscard]] bool CanBuildOn(const CBlockIndex& tip) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Takes a lock that is above the best one. A BLS signature is never above a certificate:
    //! certificates lock the heights from the enforcement height on, where a BLS signature
    //! locks nothing.
    bool UpdateBestChainlock(const uint256& hash, const chainlock::ChainLockSig& clsig, const CBlockIndex* pindex,
                             bool certificate = false) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /** A certificate can lock a block on a branch that the lock before it ruled out. Until the
     *  block's header is here, the headers on the way to it cannot be told from others, so none
     *  is refused for conflicting with the lock that was replaced. Blocks are still not
     *  connected against it. */
    [[nodiscard]] bool AwaitsCertifiedBlock() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    std::pair<chainlock::ChainLockSig, const CBlockIndex*> GetBestChainlockWithPindex() const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    struct LockToEnforce {
        chainlock::ChainLockSig lock;
        const CBlockIndex* pindex{nullptr};
        bool certificate{false};
    };
    //! The best lock with a known block, and whether it is a certificate. A BLS lock only if
    //! the caller has found locks switched on (IsSwitchedOn), and has dropped what was held
    //! from before (DropLocksSwitchedOff).
    [[nodiscard]] LockToEnforce GetLockToEnforce(bool switched_on) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    bool GetChainLockByHash(const uint256& hash, chainlock::ChainLockSig& ret) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void AcceptedBlockHeader(gsl::not_null<const CBlockIndex*> pindexNew) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void ResetChainlock() EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Locks have just been switched on. A BLS lock that this node holds from before is not
    //! enforced any more: there probably was a good reason to switch them off. A certificate
    //! is kept: nothing switched it off. Returns whether a lock was dropped.
    bool DropLocksSwitchedOff() EXCLUSIVE_LOCKS_REQUIRED(!cs);
};

} // namespace chainlock

#endif // BITCOIN_CHAINLOCK_CHAINLOCK_H
