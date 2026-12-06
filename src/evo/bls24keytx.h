// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// type17: this file goes with type 17 (lane 10 removes it at the merge of type 19, role 4)

#ifndef BITCOIN_EVO_BLS24KEYTX_H
#define BITCOIN_EVO_BLS24KEYTX_H

#include <bls/bls.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <serialize.h>
#include <uint256.h>

#include <gsl/pointers.h>

#include <string>
#include <vector>

class CBlockIndex;
class CDeterministicMNManager;
class TxValidationState;
class UniValue;
struct RPCResult;
struct SpecialTxRules;

/**
 * Sets the operator key on BLS24-509 of a masternode (special transaction type 17).
 *
 * A masternode has such a key next to its operator key on BLS12-381 and needs one to be a member
 * of a quorum on BLS24-509: the key signs the messages of those quorums' DKGs, is the key their
 * secret shares are encrypted to, and signs in the members' aggregate of their commitments.
 *
 * Who may set it:
 *   - the operator, with its key on BLS12-381, if the masternode has no key on BLS24-509 yet and
 *     the quorums on BLS24-509 have not taken over signing. From then on BLS12-381 is not relied
 *     on, so that key authorises nothing; and it never replaces a key on BLS24-509;
 *   - the operator, with the key on BLS24-509 it replaces;
 *   - the owner: a first key at any time, a replacement only until the quorums on BLS24-509
 *     have taken over signing. The owner key is of secp256k1, as forgeable as BLS12-381 to the
 *     adversary this curve is for: from the switch on a registered key is replaced or removed
 *     by itself alone.
 * The transaction proves possession of the new secret key, for this masternode on this chain,
 * so that no key can be registered that was derived from the keys of others. No two masternodes
 * have the same key.
 */
class CProUpBls24Tx
{
public:
    static constexpr auto SPECIALTX_TYPE = TRANSACTION_PROVIDER_UPDATE_BLS24_KEY;
    static constexpr uint16_t CURRENT_VERSION = 1;

    enum class Auth : uint8_t {
        OPERATOR_BLS12_381 = 0,
        OPERATOR_BLS24 = 1,
        OWNER = 2,
    };
    //! A compact ECDSA signature is 65 bytes, a signature of BLS12-381 the longest at 96
    static constexpr size_t MAX_SIG_SIZE{96};

    uint16_t nVersion{CURRENT_VERSION};
    uint256 proTxHash;
    Auth auth{Auth::OPERATOR_BLS12_381};
    CBLSPublicKey pubKeyOperatorBls24;
    //! CBLSSecretKey::ProvePossession() of the new key for this masternode on this chain
    CBLSSignature possession;
    //! The m_pop of the wire-format freeze (4.3, anchor type 1): the key named for this masternode on this chain,
    //! so that the proof made for one registration is not one for another
    [[nodiscard]] static uint256 PossessionMessage(const uint256& chain, const uint256& proTxHash,
                                                   const CBLSPublicKey& key);
    [[nodiscard]] static uint256 PossessionMessage(const uint256& proTxHash, const CBLSPublicKey& key);
    uint256 inputsHash; // replay protection
    //! The signature of whoever authorises the key over the fields above, in its own encoding
    std::vector<unsigned char> vchSig;

    SERIALIZE_METHODS(CProUpBls24Tx, obj)
    {
        READWRITE(obj.nVersion);
        if (obj.nVersion != CURRENT_VERSION) {
            // unknown version, bail out early
            return;
        }
        READWRITE(obj.proTxHash, obj.auth,
                  BLSEncoded(const_cast<CBLSPublicKey&>(obj.pubKeyOperatorBls24), BLSScheme::Bls24),
                  BLSEncoded(const_cast<CBLSSignature&>(obj.possession), BLSScheme::Bls24), obj.inputsHash);
        if (!std::is_same_v<Stream, SigHashWriter>) {
            READWRITE(LIMITED_VECTOR(obj.vchSig, MAX_SIG_SIZE));
        }
    }

    std::string ToString() const;

    //! What tells the key apart from every other: the hash of its encoding
    [[nodiscard]] uint256 KeyHash() const { return ::SerializeHash(BLSEncoded(pubKeyOperatorBls24, BLSScheme::Bls24)); }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;

    /** What can be checked without the masternode list: the version, the way of authorisation,
     *  that the key is one and that the sender holds its secret */
    bool IsTriviallyValid(TxValidationState& state, bool check_sigs) const;
};

template<> struct is_serializable_enum<CProUpBls24Tx::Auth> : std::true_type {};

bool CheckProUpBls24Tx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                       const SpecialTxRules& rules, TxValidationState& state, bool check_sigs);

#endif // BITCOIN_EVO_BLS24KEYTX_H
