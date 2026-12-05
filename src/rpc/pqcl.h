// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RPC_PQCL_H
#define BITCOIN_RPC_PQCL_H

#include <llmq/params.h>
#include <uint256.h>

#include <optional>
#include <string>
#include <vector>

class CBlockIndex;
namespace Consensus {
struct Params;
} // namespace Consensus
class UniValue;
struct RPCResult;
namespace chainlock {
struct ChainLockSig;
} // namespace chainlock
namespace node {
struct NodeContext;
} // namespace node

/** Hooks that let the existing ChainLock and quorum RPCs speak about ChainLock
 *  certificates and attestation quorums (DEPLOYMENT_PQCL) by adding to what
 *  they accept and return, without changing what they did before. */
namespace pqattest {

/** Fields `getbestchainlock` adds when the lock is a certificate. */
[[nodiscard]] std::vector<RPCResult> ChainLockProofHelp();
void AddChainLockProofFields(const node::NodeContext& node, const chainlock::ChainLockSig& lock, UniValue& result);

/** `verifychainlock` / `submitchainlock` take, in place of the 96-byte BLS
 *  signature, either a serialized certificate or the 32-byte hash of one this
 *  node holds. Returns nullopt when `proof_hex` is neither, so the caller goes
 *  on with BLS. `height` is -1 when the caller did not give one. */
[[nodiscard]] std::optional<bool> VerifyChainLockProof(const node::NodeContext& node, const uint256& block_hash,
                                                       int height, const std::string& proof_hex);
/** Returns the best ChainLock height after submitting, or nullopt as above. Throws JSONRPCError. */
[[nodiscard]] std::optional<int> SubmitChainLockProof(const node::NodeContext& node, const uint256& block_hash,
                                                      int height, const std::string& proof_hex);

/** Whether `type` is an attestation quorum type of this chain. */
[[nodiscard]] bool IsAttestationQuorumType(Consensus::LLMQType type);
/** `quorum info` for an attestation quorum type; `quorum_hash` is the first block of the cycle. */
[[nodiscard]] UniValue AttestationQuorumInfo(const node::NodeContext& node, Consensus::LLMQType type,
                                             const uint256& quorum_hash);
/** `quorum listextended`: adds the recent quorums of each attestation quorum type, once the deployment is active. */
void AppendAttestationQuorums(const node::NodeContext& node, const CBlockIndex* pindex, UniValue& result);

/** `getdeploymentinfo`: where a startup parameter fixes the activation height (devnet,
 *  regtest), adds the deployment in the shape of a buried one and returns true. */
bool PushFixedActivation(const CBlockIndex* blockindex, const Consensus::Params& params, UniValue& softforks);

} // namespace pqattest

#endif // BITCOIN_RPC_PQCL_H
