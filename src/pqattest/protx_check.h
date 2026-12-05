// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_PROTX_CHECK_H
#define BITCOIN_PQATTEST_PROTX_CHECK_H

#include <evo/types.h>
#include <uint256.h>

#include <gsl/pointers.h>

#include <map>

class BlockValidationState;
class CBlockIndex;
class CDeterministicMNList;
class CDeterministicMNManager;
class CTransaction;
class TxValidationState;
namespace Consensus {
struct Params;
} // namespace Consensus

namespace pqattest {

//! How far above the including block an XMSS key's first height may lie: one week of blocks
inline constexpr int MAX_START_HEIGHT_AHEAD{4032};

/** What CheckProUpAttTx needs to know about the block the transaction would be in. */
struct AttestationTxRules {
    //! The deployment is active
    bool active{false};
    //! Operator-key authorisation has ended
    bool frozen{false};
};

/** The masternode or departed attester holding the attestation key with this id in any slot, or null. */
[[nodiscard]] CDeterministicMNCPtr FindAttestationKeyHolder(const CDeterministicMNList& mn_list, const uint256& key_id);

/** Every key that sits in a slot of a list, by id, with its holder: one walk of the list where
 *  many transactions are checked against it. */
using AttestationKeyHolders = std::map<uint256, uint256>;
[[nodiscard]] AttestationKeyHolders IndexAttestationKeyHolders(const CDeterministicMNList& mn_list);

/** Validates a ProUpAttTx for the block after pindexPrev against the masternode list of pindexPrev.
 *
 *  What a failure costs its sender: nothing (TX_BAD_SPECIAL) where the answer depends on this
 *  node's tip, which another honest node's may differ from; the score of invalid data
 *  (TX_CONSENSUS) where it cannot, which is every signature. No signature is verified before
 *  the checks that are cheap have passed. */
bool CheckProUpAttTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                     CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params,
                     const AttestationTxRules& rules, TxValidationState& state, bool check_sigs);
/** The same against a list the caller holds, for the block at `height`. `holders`, if given, is
 *  IndexAttestationKeyHolders() of that list. */
bool CheckProUpAttTx(const CTransaction& tx, const CDeterministicMNList& mn_list, int height,
                     const Consensus::Params& consensus_params, const AttestationTxRules& rules,
                     TxValidationState& state, bool check_sigs, const AttestationKeyHolders* holders = nullptr);

/** Whether a key-signed update names a slot that the freeze block empties before the update
 *  could take effect: the slot's key entered it at or after `void_since`, the start of the
 *  contest window. Such a transaction is valid in the freeze block and does nothing in it, so
 *  no mempool keeps it for that block. `mn_list` is the list of the block before. */
[[nodiscard]] bool NamesSlotVoidedAtFreeze(const CTransaction& tx, const CDeterministicMNList& mn_list, int void_since);

/** What a mempool asks of its pending attestation key updates when the tip has moved: whether
 *  any block on the new tip can still include one with effect. Built once for a tip, with one
 *  walk of the list, and asked for each pending update without a signature being verified:
 *  none of them depends on the tip but the operator's, and that one stands exactly as long as
 *  the operator key it was verified under. */
class PendingUpdateCheck
{
    const CDeterministicMNList& m_list;
    const AttestationKeyHolders m_holders;
    const int m_height;
    const Consensus::Params& m_consensus_params;
    const AttestationTxRules m_rules;
    const int m_void_since;

public:
    /** `mn_list` is the list of the tip and must outlive this object, `height` the height of
     *  the next block, `void_since` the start of the contest window if that block is the
     *  freeze block and a height no key has otherwise. */
    PendingUpdateCheck(const CDeterministicMNList& mn_list, int height, const Consensus::Params& consensus_params,
                       const AttestationTxRules& rules, int void_since);
    /** `operator_key_hash`, if given, is the hash of the operator key an operator-authorised
     *  update was verified under when it entered the mempool. */
    [[nodiscard]] bool IsStale(const CTransaction& tx, const uint256* operator_key_hash = nullptr) const;
};

/** Applies a validated ProUpAttTx to the list being built for the block after
 *  pindexPrev. An update that an earlier transaction of the same block overtook
 *  (operator key changed, its slot changed, key registered, masternode
 *  left the list) is ignored. */
bool ApplyProUpAttTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                     CDeterministicMNList& new_list, bool debug_logs, BlockValidationState& state);

} // namespace pqattest

#endif // BITCOIN_PQATTEST_PROTX_CHECK_H
