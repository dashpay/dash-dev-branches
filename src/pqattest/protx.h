// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_PROTX_H
#define BITCOIN_PQATTEST_PROTX_H

#include <hash.h>
#include <pqattest/attkey.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>

#include <cstdint>
#include <ios>
#include <string>
#include <type_traits>
#include <vector>

class TxValidationState;
class UniValue;
struct RPCResult;

namespace pqattest {
/** RPC help for CAttestationKey::ToJson() */
[[nodiscard]] RPCResult AttestationKeyJsonHelp(const std::string& key);
} // namespace pqattest

/** Registers or replaces a masternode's attestation key of one scheme, or
 *  empties the slot (special transaction type 13). */
class CProUpAttTx
{
public:
    static constexpr auto SPECIALTX_TYPE = TRANSACTION_PROVIDER_UPDATE_ATTESTATION;
    static constexpr uint16_t CURRENT_VERSION = 1;

    enum AuthType : uint8_t {
        //! Signed by the masternode's operator BLS key. Valid until the freeze.
        AUTH_OPERATOR = 0,
        //! Signed by the attestation key currently in the slot. Valid from the freeze on.
        AUTH_ATTESTATION_KEY = 1,
        //! The key in the slot gives the slot up: `key` is that key, and it signs pqattest::ExitHash.
        AUTH_EXIT = 2,
    };

    //! How far ahead an authorisation by an attestation key may be good for: one week of blocks
    static constexpr int MAX_AUTH_VALIDITY{4032};

    uint16_t nVersion{CURRENT_VERSION};
    uint256 proTxHash;
    pqattest::CAttestationKey key;
    uint256 inputsHash; // replay protection
    //! Proof of possession: `key` signs pqattest::PopHash (an XMSS key through its management key)
    std::vector<uint8_t> vchPopSig;
    uint8_t authType{AUTH_OPERATOR};
    //! Last block height an authorisation by an attestation key is good for. 0 for
    //! AUTH_OPERATOR. Every authorisation covers inputsHash: it is good for this transaction
    //! and no other.
    int32_t nAuthExpiry{0};
    //! AUTH_ATTESTATION_KEY and AUTH_EXIT: the tenure the authorisation was signed in. The id
    //! of the key that signs (for an exit, the id of `key`) and the height at which that key
    //! entered its slot. Both are in the signed hash; they are in the transaction so that a
    //! node knows before it verifies anything whether the authorisation is for the key its
    //! slot holds now. Absent for AUTH_OPERATOR.
    uint256 authKeyId;
    int32_t nAuthSince{0};
    //! AUTH_OPERATOR: basic-scheme BLS signature over SerializeSigHash(*this).
    //! AUTH_ATTESTATION_KEY: signature by the replaced key over pqattest::RotateHash.
    //! AUTH_EXIT: signature by the key over pqattest::ExitHash.
    std::vector<uint8_t> vchAuthSig;

    /** AUTH_ATTESTATION_KEY and AUTH_EXIT: what the key named by authKeyId signs (RotateHash
     *  or ExitHash of this payload). */
    [[nodiscard]] uint256 KeyAuthHash(const uint256& chain_id) const
    {
        return authType == AUTH_EXIT
                   ? pqattest::ExitHash(chain_id, proTxHash, authKeyId, nAuthSince, nAuthExpiry, inputsHash)
                   : pqattest::RotateHash(chain_id, proTxHash, authKeyId, nAuthSince, key, nAuthExpiry, inputsHash);
    }

    SERIALIZE_METHODS(CProUpAttTx, obj)
    {
        READWRITE(obj.nVersion);
        if (obj.nVersion != CURRENT_VERSION) {
            // unknown version, bail out early
            return;
        }
        READWRITE(obj.proTxHash, obj.key, obj.inputsHash);
        ReadWriteSig(s, obj.vchPopSig);
        READWRITE(obj.authType, obj.nAuthExpiry);
        if (obj.authType != AUTH_OPERATOR) READWRITE(obj.authKeyId, obj.nAuthSince);
        if (!std::is_same_v<Stream, SigHashWriter>) {
            ReadWriteSig(s, obj.vchAuthSig);
        }
    }

    std::string ToString() const;

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;

    /** Context-free checks. CheckProUpAttTx() does the rest. */
    bool IsTriviallyValid(TxValidationState& state) const;

private:
    template <typename Stream>
    static void ReadWriteSig(Stream& s, const std::vector<uint8_t>& sig)
    {
        s << sig;
    }
    template <typename Stream>
    static void ReadWriteSig(Stream& s, std::vector<uint8_t>& sig)
    {
        const uint64_t size{ReadCompactSize(s)};
        if (size > pqattest::MAX_MANAGEMENT_SIGNATURE_SIZE)
            throw std::ios_base::failure("management signature too large");
        sig.resize(size);
        s.read(MakeWritableByteSpan(sig));
    }
};

#endif // BITCOIN_PQATTEST_PROTX_H
