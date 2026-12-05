// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_LOCK_H
#define BITCOIN_INSTANTSEND_LOCK_H

#include <bls/bls.h>
#include <consensus/consensus.h>
#include <llmq/params.h>
#include <serialize.h>
#include <uint256.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

class CBlockIndex;
class CCoinsView;
class COutPoint;
class CTransaction;

namespace instantsend {
struct InstantSendLock {
    static constexpr uint8_t CURRENT_VERSION{1};
    //! The lock is signed by a quorum on BLS24-509 and its signature is 64 bytes long. This is the
    //! version of every lock once the quorums on BLS24-509 sign.
    static constexpr uint8_t BLS24_VERSION{2};
    // An islock pins the same outpoints as the locked transaction's inputs, so it can
    // never carry more inputs than a consensus-valid transaction. Such a transaction must
    // fit in a block (MaxBlockSize()) and each transaction input (CTxIn) serializes to at
    // least 41 bytes (COutPoint 36 + scriptSig length 1 + nSequence 4), bounding it at
    // MaxBlockSize() / 41 inputs; the islock stores those inputs as 36-byte COutPoints.
    // Deriving from MaxBlockSize() keeps this cap in lockstep with any future block-size
    // change. The ceiling can never reject a valid islock, but it lets us drop oversized
    // locks before the O(n) hashing/dedup work and bounds each retained pending entry.
    static constexpr size_t MAX_INPUTS{MaxBlockSize() / 41};

    uint8_t nVersion{CURRENT_VERSION};
    std::vector<COutPoint> inputs;
    uint256 txid;
    uint256 cycleHash;
    CBLSLazySignature sig;

    InstantSendLock() = default;

    SERIALIZE_METHODS(InstantSendLock, obj)
    {
        READWRITE(obj.nVersion);
        READWRITE(obj.inputs);
        READWRITE(obj.txid);
        READWRITE(obj.cycleHash);
        READWRITE(BLSEncoded(const_cast<CBLSLazySignature&>(obj.sig), obj.GetBLSScheme()));
    }

    [[nodiscard]] BLSScheme GetBLSScheme() const
    {
        // On a network without BLS24-509 a version other than the first is read as it always was
        return bls24::Enabled() && nVersion == BLS24_VERSION ? BLSScheme::Bls24 : BLSScheme::Basic;
    }
    //! The version of a lock signed by a quorum of this type
    [[nodiscard]] static uint8_t VersionFor(Consensus::LLMQType type)
    {
        return Consensus::IsBls24LLMQ(type) ? BLS24_VERSION : CURRENT_VERSION;
    }

    /** Whether a lock of this version binds a block at block_height: whether a transaction that
     *  conflicts with the lock makes that block invalid, and whether the locked transaction
     *  counts as locked for whoever builds on or waits for that block. switch_height is the
     *  switch that the chain below the block has decided (0: none, or InstantSend has no quorums
     *  on BLS24-509).
     *
     *  It is a rule of the block and its chain alone, so that every node gives one answer for one
     *  block whenever the lock reached it. A lock of BLS12-381 binds the blocks below the switch
     *  and none from it: from there a forger of that curve can make one for any transaction. A
     *  lock of BLS24-509 binds the blocks above the one that decides the switch, from which the
     *  quorums on BLS24-509 sign. Between the two heights both bind. */
    [[nodiscard]] static bool Binds(uint8_t version, int switch_height, int block_height)
    {
        if (version == BLS24_VERSION) return switch_height != 0;
        return version == CURRENT_VERSION && (switch_height == 0 || block_height < switch_height);
    }

    /** Whether, on a network with quorums on BLS24-509, a lock of this version binds nothing in a block at this
     *  height because the release gives the block: a lock of BLS12-381, in a block at or below the last checkpoint
     *  of the release. No lock changes a block of that chain, and a lock of that curve is one that a forger can
     *  make against one. A rule of the block's height like Binds, whatever the tip of the node that asks; the
     *  counterpart of chainlock::ChainLockSig::IsSupersededByCheckpoint. A checkpoint_height of -1 is no
     *  checkpoint. */
    [[nodiscard]] static bool IsSupersededByCheckpoint(uint8_t version, int block_height, int checkpoint_height)
    {
        return version != BLS24_VERSION && block_height <= checkpoint_height;
    }

    /** Whether no block is left that a lock of BLS12-381 binds, on a chain that decided switch_height (0 for none)
     *  in a release with this last checkpoint: such a lock binds the blocks below the switch, and the release
     *  gives every one of them. A node need not take one then. */
    [[nodiscard]] static bool Bls12LocksBindNothing(int switch_height, int checkpoint_height)
    {
        return switch_height != 0 && switch_height - 1 <= checkpoint_height;
    }

    uint256 GetRequestId() const;
    bool TriviallyValid() const;
};

uint256 GenInputLockRequestId(const COutPoint& outpoint);

/** The cycleHash of a lock signed by the quorum with this base block: the hash of the first block of its DKG cycle. */
uint256 GetCycleHash(const CBlockIndex& quorum_base, int dkg_interval);

/** The outpoints an InstantSend lock on this transaction pins. These are the transaction's
 *  prevouts, except for asset unlock transactions, which have no inputs: an unlock's lock pins
 *  the synthetic outpoint {DIP-27 signing request id of its withdrawal index, 0}. Every
 *  instance of one withdrawal, whatever its version or txid, maps to that same outpoint, so a
 *  lock binds the withdrawal index to one txid and any other transaction claiming the index
 *  conflicts with it through the ordinary outpoint conflict handling. */
std::vector<COutPoint> GetLockInputs(const CTransaction& tx);

/** Whether GetLockInputs() is non-empty: the transaction spends outputs or is an asset unlock.
 *  Coinbase, quorum commitment and other input-less special transactions cannot be locked or
 *  conflict with a lock. */
bool HasLockInputs(const CTransaction& tx);

/** The coin age that a transaction which waits without a lock spends, by signing session: its place in the order
 *  in which quorum members lock such transactions again (RelockWalk::Weight). `coins` are the unspent outputs of
 *  a chain that has the block at basis_height, with the outputs of the transactions that wait in the mempool
 *  (CCoinsViewMemPool). A transaction that waits spends only such outputs. One that is in a block below the
 *  basis is at the same height on every chain that has the basis, and every other counts as one block old
 *  wherever it is, so the number is the same at every tip above the basis, with no index and no block read.
 *  No value if a coin is not found: the transaction no longer waits. An asset unlock spends no output: a
 *  quorum signed it and nobody can make one at will, and it has the most. */
std::optional<uint64_t> RelockWeight(const CTransaction& tx, const CCoinsView& coins, int basis_height);

using InstantSendLockPtr = std::shared_ptr<InstantSendLock>;
} // namespace instantsend

#endif // BITCOIN_INSTANTSEND_LOCK_H
