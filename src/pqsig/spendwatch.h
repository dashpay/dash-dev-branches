// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_SPENDWATCH_H
#define BITCOIN_PQSIG_SPENDWATCH_H

#include <primitives/transaction.h>
#include <script/script.h>
#include <sync.h>
#include <uint256.h>

#include <atomic>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace pqsig {

/**
 * What wallets that sign with a state have asked the node to watch.
 *
 * A second signer with such a wallet's keys shows itself by a signature the wallet did not
 * make. Its transaction may be one this node refuses, because the wallet's own came first:
 * it is then in no mempool and no block the wallet is shown. So the node looks at what it
 * refuses, and it has to tell such a transaction from what anyone can send it for nothing.
 * It can: a wallet gives it the scripts of its post-quantum addresses and the outputs of its
 * transactions, also the spent ones, and with those the node checks the spend itself. Only a
 * holder of the key can make a spend that passes.
 *
 * Nothing is here unless a wallet that signs with a state, or did, is loaded.
 */
class SpendWatch
{
public:
    //! A wallet starts watching. The value names it in the other calls.
    uint64_t Open() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void Close(uint64_t watcher) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Scripts of the wallet's post-quantum addresses, and outputs that are the wallet's own.
    void Add(uint64_t watcher, const std::vector<CScript>& scripts, const std::vector<std::pair<COutPoint, CTxOut>>& outputs)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    bool Empty() const { return m_watchers_open == 0; }
    bool IsWatched(const CScript& script) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! An output a wallet has told of, which the chain may have spent since
    std::optional<CTxOut> Output(const COutPoint& outpoint) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Valid spends of watched outputs that the wallets watching now were shown: an input, by its outpoint and script
    bool WasShown(const uint256& spend) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void NoteShown(const uint256& spend) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    struct Watcher {
        std::set<CScript> scripts;
        std::map<COutPoint, CTxOut> outputs;
    };
    mutable Mutex m_mutex;
    std::map<uint64_t, Watcher> m_watchers GUARDED_BY(m_mutex);
    uint64_t m_last_watcher GUARDED_BY(m_mutex){0};
    //! Only a holder of a key adds to these: each entry is a signature that verified
    std::set<uint256> m_shown GUARDED_BY(m_mutex);
    std::deque<uint256> m_shown_in_order GUARDED_BY(m_mutex);
    std::atomic<unsigned int> m_watchers_open{0};
};

} // namespace pqsig

#endif // BITCOIN_PQSIG_SPENDWATCH_H
