// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_DEPLOYMENT_H
#define BITCOIN_PQATTEST_DEPLOYMENT_H

#include <limits>

class CBlockIndex;
class ChainstateManager;
class VersionBitsCache;
namespace Consensus {
struct Params;
} // namespace Consensus

namespace pqattest {

/** The three stages of DEPLOYMENT_PQCL as block heights on one chain.
 *
 *  activation:  attestation keys can be registered; certificates are produced
 *               and relayed but nothing depends on them. By version bit, or
 *               on a devnet or regtest at a configured height.
 *  enforcement: a ChainLock of a block at or above this height is a
 *               certificate; the coinbase carries no ChainLock.
 *  freeze:      attestation keys are no longer authorised by the operator BLS
 *               key, only by the key they replace.
 *
 *  Enforcement and freeze are heights of the chain parameters, known in
 *  advance whatever miners signal. A stage that is not reached on the chain,
 *  or never will be, is NEVER: enforcement if the activation came after it,
 *  the freeze if the activation left less than the registration lead before
 *  it and its contest window (PQCLParams::FreezeReachedFrom). */
struct Stages {
    static constexpr int NEVER{std::numeric_limits<int>::max()};
    int activation{NEVER};
    int enforcement{NEVER};
    int freeze{NEVER};

    [[nodiscard]] bool Active(int height) const { return height >= activation; }
    [[nodiscard]] bool Enforced(int height) const { return height >= enforcement; }
    [[nodiscard]] bool Frozen(int height) const { return height >= freeze; }
};

/** Whether the chain parameters let the deployment become active at all: by a configured height
 *  or by a version bit that is scheduled. */
[[nodiscard]] bool CanActivate(const Consensus::Params& params);

/** Stage heights as seen by the block after pindexPrev. All NEVER until that
 *  block is one for which the deployment is active. */
[[nodiscard]] Stages GetStages(const CBlockIndex* pindexPrev, const Consensus::Params& params, VersionBitsCache& cache);
/** Defined with ChainstateManager in validation.cpp, so that this module does not depend on it. */
[[nodiscard]] Stages GetStages(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

} // namespace pqattest

#endif // BITCOIN_PQATTEST_DEPLOYMENT_H
