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
bool CheckTransaction(const CTransaction& tx, TxValidationState& state);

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
