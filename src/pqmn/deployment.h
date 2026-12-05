// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_DEPLOYMENT_H
#define BITCOIN_PQMN_DEPLOYMENT_H

class CBlockIndex;
class ChainstateManager;

/** Whether DEPLOYMENT_PQMN (lattice masternode keys and the collateral lock) is active for the
 *  block after pindexPrev: by its version bit, or from the height a devnet or regtest was
 *  started with. Defined in validation.cpp, next to the other deployment queries that need the
 *  chainstate manager. */
bool IsPqmnActiveAfter(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

#endif // BITCOIN_PQMN_DEPLOYMENT_H
