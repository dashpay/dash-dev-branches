// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_REGISTRATION_H
#define BITCOIN_PQATTEST_REGISTRATION_H

#include <pqattest/attkey.h>
#include <serialize.h>
#include <uint256.h>

#include <ios>
#include <vector>

namespace pqattest {

/** What the node holding an attestation key hands to the wallet that pays for
 *  its ProUpAttTx: the masternode, the key, and the key's proof of possession
 *  for that masternode. It contains nothing secret. */
struct Registration {
    uint256 proTxHash;
    CAttestationKey key;
    std::vector<uint8_t> vchPopSig;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << proTxHash << key << vchPopSig;
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> proTxHash >> key;
        const uint64_t size{ReadCompactSize(s)};
        if (size > MAX_MANAGEMENT_SIGNATURE_SIZE) throw std::ios_base::failure("proof of possession too large");
        vchPopSig.resize(size);
        s.read(MakeWritableByteSpan(vchPopSig));
    }
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_REGISTRATION_H
