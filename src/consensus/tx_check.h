// Copyright (c) 2017-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_TX_CHECK_H
#define BITCOIN_CONSENSUS_TX_CHECK_H

/**
 * Context-independent transaction checking code that can be called outside the
 * bitcoin server and doesn't depend on chain or mempool state. Transaction
 * verification code that does call server functions or depend on server state
 * belongs in tx_verify.h/cpp instead.
 */

class CTransaction;
class TxValidationState;

/** Context-independent validity checks */
/** Which special transaction types may carry more payload than MAX_TX_EXTRA_PAYLOAD. A struct,
 *  so that no call can give one flag in the place of the other. */
struct TxPayloadLimits {
    //! Whether an attestation key update (special transaction type 13) may carry up to
    //! MAX_TX_EXTRA_PAYLOAD_ATTESTATION bytes of payload. False where the caller knows that the
    //! deployment of that type is not active for the transaction: it is then checked as every
    //! release from before the deployment checks it.
    bool attestation{true};
    //! Whether a lattice key update (special transaction type 19) may carry up to
    //! MAX_TX_EXTRA_PAYLOAD_PQMN bytes of payload, and a masternode registration (type 1)
    //! MAX_PROREG_PQMN_SECTION bytes more than it always could. True only where the caller knows
    //! that the pqmn deployment is active for the transaction, or cannot know and checks again
    //! where it can.
    bool pqmn{false};
};
/** The most bytes the payload of this special transaction may have */
unsigned int MaxTxExtraPayload(const CTransaction& tx, const TxPayloadLimits& payload);
bool CheckTransaction(const CTransaction& tx, TxValidationState& state, const TxPayloadLimits& payload = {});

/** What the inputs of a transaction say about its witnesses. */
enum class WitnessForm {
    COMPLETE,  //!< every input that commits to a witness has it, and no other input has one
    STRIPPED,  //!< an input commits to a witness that is not there; nothing else is wrong
    MALFORMED, //!< a witness does not match its commitment, or stands where none is committed to
};

/**
 * Compare the witnesses of a transaction with the commitments in its inputs. Needs no context:
 * an input commits to a witness if and only if its scriptSig is OP_RETURN <32 bytes>, which
 * no input can spend anything through when it is executed.
 */
WitnessForm GetWitnessForm(const CTransaction& tx);

/**
 * Whether an input of the transaction commits to a witness. A coinbase does not: its
 * scriptSig is arbitrary data.
 */
bool CommitsToWitness(const CTransaction& tx);

#endif // BITCOIN_CONSENSUS_TX_CHECK_H
