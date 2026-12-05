// Copyright (c) 2017-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_CBTX_H
#define BITCOIN_EVO_CBTX_H

#include <bls/bls.h>

#include <chainparams.h>
#include <primitives/transaction.h>

#include <univalue.h>

#include <ios>
#include <optional>
#include <string>

class BlockValidationState;
class CBlock;
class CBlockIndex;
class CDeterministicMNList;
class TxValidationState;
struct RPCResult;

namespace node {
class BlockManager;
} // namespace node

namespace llmq {
class CQuorumBlockProcessor;
}// namespace llmq

// coinbase transaction
class CCbTx
{
public:
    enum class Version : uint16_t {
        INVALID = 0,
        MERKLE_ROOT_MNLIST = 1,
        MERKLE_ROOT_QUORUMS = 2,
        CLSIG_AND_BALANCE = 3,
        MERKLE_ROOT_ASSETUNLOCKS = 4,
        EXTENSIONS = 5,
        UNKNOWN,
    };

    static constexpr auto SPECIALTX_TYPE = TRANSACTION_COINBASE;
    Version nVersion{Version::MERKLE_ROOT_QUORUMS};
    int32_t nHeight{0};
    uint256 merkleRootMNList;
    uint256 merkleRootQuorums;
    uint32_t bestCLHeightDiff{0};
    CBLSLazySignature bestCLSignature;
    CAmount creditPoolBalance{0};
    /** Merkle root over the instance hashes of the block's version 2+ asset unlock transactions
     *  (block order; null when there are none). Their txids exclude the quorum signing info, so
     *  the block's merkle root does not commit to it; this root restores that commitment. */
    uint256 merkleRootAssetUnlocks;
    /** Extensions of a version EXTENSIONS payload. After the version 4 fields comes one byte, a
     *  mask with one bit for each extension the payload carries, and then the fields of those
     *  extensions in ascending order of their bits. A deployment owns a bit; the mask of a block
     *  has to be exactly the set of extensions in force for it, and the version is EXTENSIONS
     *  exactly when that set is not empty. A payload with a bit this build does not know cannot
     *  be parsed: the length of what follows the mask is unknown. */
    static constexpr uint8_t EXT_CLSIG_SCHEME{1 << 0};     //!< reserved: the scheme of the ChainLock signature
    static constexpr uint8_t EXT_P384_CHAINLOCK{1 << 1};   //!< reserved: a P-384 ChainLock
    static constexpr uint8_t EXT_BLOCK_SIZE_STATE{1 << 2}; //!< the adaptive block size state
    static constexpr uint8_t KNOWN_EXTENSIONS{EXT_BLOCK_SIZE_STATE};
    uint8_t extensions{0};
    /** EXT_BLOCK_SIZE_STATE: the Consensus::BlockSizeState the block is mined under, and the
     *  serialized size of its transactions other than the coinbase: what the state of the next
     *  block follows from. */
    uint64_t blockSizeControl{0};
    uint64_t blockSizeBuffer{0};
    uint32_t blockSizeCounted{0};

    /** Whether version EXTENSIONS exists on the selected chain: whether any extension can come
     *  into force on it. Where none can, the version is unknown and a payload of it is read as
     *  one of the last known version, as it always was. */
    [[nodiscard]] static bool ExtensionsExist();
    [[nodiscard]] bool HasBlockSizeState() const
    {
        return nVersion >= Version::EXTENSIONS && (extensions & EXT_BLOCK_SIZE_STATE) != 0;
    }

    SERIALIZE_METHODS(CCbTx, obj)
    {
        READWRITE(obj.nVersion, obj.nHeight, obj.merkleRootMNList);

        if (obj.nVersion >= Version::MERKLE_ROOT_QUORUMS) {
            READWRITE(obj.merkleRootQuorums);
            if (obj.nVersion >= Version::CLSIG_AND_BALANCE) {
                READWRITE(COMPACTSIZE(obj.bestCLHeightDiff));
                READWRITE(obj.bestCLSignature);
                READWRITE(obj.creditPoolBalance);
                if (obj.nVersion >= Version::MERKLE_ROOT_ASSETUNLOCKS) {
                    READWRITE(obj.merkleRootAssetUnlocks);
                    if (obj.nVersion >= Version::EXTENSIONS && ExtensionsExist()) {
                        READWRITE(obj.extensions);
                        if ((obj.extensions & ~KNOWN_EXTENSIONS) != 0) {
                            throw std::ios_base::failure("unknown coinbase payload extension");
                        }
                        if ((obj.extensions & EXT_BLOCK_SIZE_STATE) != 0) {
                            READWRITE(obj.blockSizeControl, obj.blockSizeBuffer, obj.blockSizeCounted);
                        }
                    }
                }
            }
        }

    }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    std::string ToString() const;

    [[nodiscard]] UniValue ToJson() const;
};
template<> struct is_serializable_enum<CCbTx::Version> : std::true_type {};

inline bool CCbTx::ExtensionsExist() { return Params().GetConsensus().AdaptiveBlockSizeCanActivate(); }

/** `extensions_in_force` is the set of CCbTx extensions the block after pindexPrev has to carry. */
bool CheckCbTx(const CCbTx& cbTx, const CBlockIndex* pindexPrev, bool is_v24_active, uint8_t extensions_in_force,
               TxValidationState& state);

bool CalcCbTxMerkleRootQuorums(const CBlock& block, const CBlockIndex* pindexPrev,
                               const llmq::CQuorumBlockProcessor& quorum_block_processor, uint256& merkleRootRet,
                               BlockValidationState& state);
uint256 CalcCbTxMerkleRootAssetUnlocks(const CBlock& block);
/** What CCbTx::blockSizeCounted of the block's coinbase has to be */
uint64_t CalcBlockSizeCounted(const CBlock& block);

/** Decode a coinbase's CbTx payload; nothing may follow it. The ChainLock
 *  signature is decoded on first use, as in block validation. */
std::optional<CCbTx> DecodeCbTxPayload(const CTransaction& tx);
std::optional<std::pair<CBLSSignature, uint32_t>> GetNonNullCoinbaseChainlock(const node::BlockManager& blockman, const CBlockIndex* pindex);
std::optional<std::pair<CBLSSignature, uint32_t>> GetNonNullCoinbaseChainlock(const CBlock& block, int32_t height);

#endif // BITCOIN_EVO_CBTX_H
