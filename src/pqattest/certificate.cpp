// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/certificate.h>

#include <hash.h>
#include <pqattest/attkey.h>
#include <pqattest/quorum.h>
#include <streams.h>
#include <tinyformat.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <algorithm>

namespace pqattest {

uint256 AttestationInvId(int32_t height, const uint256& block_hash, const uint256& pro_tx_hash)
{
    return (HashWriter{} << std::string_view{"DashPQCL/attid/v1"} << height << block_hash << pro_tx_hash).GetHash();
}

uint256 CertificateInvId(int32_t height, const uint256& block_hash)
{
    return (HashWriter{} << std::string_view{"DashPQCL/certid/v1"} << height << block_hash).GetHash();
}

uint256 CAttestation::GetHash() const { return ::SerializeHash(*this); }

std::string CAttestation::ToString() const
{
    return strprintf("CAttestation(nHeight=%d, blockHash=%s, proTxHash=%s, scheme=%d)", nHeight, blockHash.ToString(),
                     proTxHash.ToString(), scheme);
}

size_t CChainLockCert::CountSigners() const { return std::ranges::count(signers, true); }

uint256 CChainLockCert::GetHash() const { return ::SerializeHash(*this); }

std::string CChainLockCert::ToString() const
{
    return strprintf("CChainLockCert(nHeight=%d, blockHash=%s, scheme=%d, signers=%d/%d)", nHeight,
                     blockHash.ToString(), scheme, CountSigners(), signers.size());
}

UniValue CChainLockCert::ToJson() const
{
    UniValue obj{UniValue::VOBJ};
    obj.pushKV("version", nVersion);
    obj.pushKV("scheme", IsValidScheme(scheme) ? std::string{SchemeName(static_cast<Scheme>(scheme))}
                                               : strprintf("unknown-%d", scheme));
    obj.pushKV("schemeId", scheme);
    obj.pushKV("height", nHeight);
    obj.pushKV("blockHash", blockHash.ToString());
    std::string bits;
    bits.reserve(signers.size());
    for (const bool signer : signers)
        bits.push_back(signer ? '1' : '0');
    obj.pushKV("signers", bits);
    obj.pushKV("signerCount", static_cast<uint64_t>(CountSigners()));
    obj.pushKV("hash", GetHash().ToString());
    obj.pushKV("size", static_cast<uint64_t>(::GetSerializeSize(*this)));
    return obj;
}

std::string CertErrorString(CertError error)
{
    switch (error) {
    case CertError::OK:
        return "ok";
    case CertError::WRONG_SCHEME:
        return "wrong-scheme";
    case CertError::WRONG_CYCLE:
        return "wrong-cycle";
    case CertError::MALFORMED:
        return "malformed";
    case CertError::BELOW_THRESHOLD:
        return "below-threshold";
    case CertError::BAD_SIGNATURE:
        return "bad-signature";
    }
    return "unknown";
}

CertError VerifyAttestationMessage(const CAttestation& attestation, const Quorum& quorum, const uint256& chain_id,
                                   int& member_index)
{
    member_index = -1;
    if (attestation.scheme != quorum.scheme) return CertError::WRONG_SCHEME;
    if (attestation.nHeight < quorum.cycleHeight || attestation.nHeight > quorum.LastHeight()) {
        return CertError::WRONG_CYCLE;
    }
    const int index{quorum.MemberIndex(attestation.proTxHash)};
    if (index < 0) return CertError::MALFORMED;
    const CAttestationKey& key{*quorum.members[index].key};
    if (attestation.vchSig.size() != key.SignatureSize() ||
        !VerifyAttestation(key, chain_id, attestation.nHeight, attestation.blockHash, attestation.vchSig)) {
        return CertError::BAD_SIGNATURE;
    }
    member_index = index;
    return CertError::OK;
}

CertError VerifyCertificate(const CChainLockCert& cert, const Quorum& quorum, const uint256& chain_id)
{
    if (cert.scheme != quorum.scheme) return CertError::WRONG_SCHEME;
    if (cert.nHeight < quorum.cycleHeight || cert.nHeight > quorum.LastHeight()) return CertError::WRONG_CYCLE;
    if (!quorum.IsValid() || cert.signers.size() != quorum.members.size()) return CertError::MALFORMED;
    const size_t signer_count{cert.CountSigners()};
    if (cert.sigs.size() != signer_count) return CertError::MALFORMED;
    if (signer_count < static_cast<size_t>(quorum.params.threshold)) return CertError::BELOW_THRESHOLD;

    // Lengths first: they cost nothing and a wrong one is as invalid as a wrong signature.
    size_t sig_index{0};
    for (size_t i = 0; i < cert.signers.size(); ++i) {
        if (!cert.signers[i]) continue;
        if (cert.sigs[sig_index++].size() != quorum.members[i].key->SignatureSize()) return CertError::BAD_SIGNATURE;
    }
    sig_index = 0;
    for (size_t i = 0; i < cert.signers.size(); ++i) {
        if (!cert.signers[i]) continue;
        if (!VerifyAttestation(*quorum.members[i].key, chain_id, cert.nHeight, cert.blockHash, cert.sigs[sig_index++])) {
            return CertError::BAD_SIGNATURE;
        }
    }
    return CertError::OK;
}

} // namespace pqattest
