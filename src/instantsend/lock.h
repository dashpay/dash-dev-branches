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
#include <vector>

class CBlockIndex;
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

    /** Blocks past the switch to BLS24-509 during which a lock of the quorums of BLS12-381 is
     *  still taken: one signed just below the switch reaches nodes whose tip is already past it.
     *  No longer than that: from the switch on such a lock is one a forger of BLS12-381 can make. */
    static constexpr int SWITCH_GRACE_BLOCKS{8};

    /** Whether a lock of this version can be one of the cycle it names, on a chain that has
     *  decided the switch at switch_height (0: not decided, or InstantSend has no quorums on
     *  BLS24-509). The quorums on BLS24-509 sign from the switch height, so their locks name a
     *  cycle that reaches it; those of BLS12-381 name a cycle that began below it. The answer
     *  comes from the cycle and from a height the chain fixed a window of blocks ahead, and not
     *  from whether this node's tip is a block ahead of the signers' or behind. */
    [[nodiscard]] static bool VersionFitsCycle(uint8_t version, int cycle_height, int dkg_interval, int switch_height,
                                               int tip_height)
    {
        if (version == BLS24_VERSION) return switch_height != 0 && cycle_height + dkg_interval > switch_height;
        if (version != CURRENT_VERSION) return false;
        return switch_height == 0 || (cycle_height < switch_height && tip_height < switch_height + SWITCH_GRACE_BLOCKS);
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

using InstantSendLockPtr = std::shared_ptr<InstantSendLock>;
} // namespace instantsend

#endif // BITCOIN_INSTANTSEND_LOCK_H
