// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/deployment.h>

#include <chain.h>
#include <consensus/params.h>
#include <versionbits.h>

namespace pqattest {

bool CanActivate(const Consensus::Params& params)
{
    return params.pqcl.activationHeight != Consensus::PQCLParams::NEVER ||
           params.vDeployments[Consensus::DEPLOYMENT_PQCL].nStartTime != Consensus::BIP9Deployment::NEVER_ACTIVE;
}

Stages GetStages(const CBlockIndex* pindexPrev, const Consensus::Params& params, VersionBitsCache& cache)
{
    Stages stages;
    if (params.pqcl.activationHeight != Consensus::PQCLParams::NEVER) {
        stages.activation = params.pqcl.activationHeight;
    } else {
        if (cache.State(pindexPrev, params, Consensus::DEPLOYMENT_PQCL) != ThresholdState::ACTIVE) return stages;
        stages.activation = cache.StateSinceHeight(pindexPrev, params, Consensus::DEPLOYMENT_PQCL);
    }
    // The two later stages are heights of the chain parameters. A chain on which the deployment
    // became active only after one of them does not reach that stage: certificates cannot be
    // enforced from before there were any. The freeze needs more than to come after the
    // activation: operators must have had time to register before it, and before its contest
    // window, or it fixes for good a set that is empty, or void.
    if (params.pqcl.enforceHeight != Consensus::PQCLParams::NEVER && stages.activation <= params.pqcl.enforceHeight) {
        stages.enforcement = params.pqcl.enforceHeight;
    }
    if (params.pqcl.FreezeReachedFrom(stages.activation)) stages.freeze = params.pqcl.freezeHeight;
    return stages;
}

} // namespace pqattest
