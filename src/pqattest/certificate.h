// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_CERTIFICATE_H
#define BITCOIN_PQATTEST_CERTIFICATE_H

#include <pqattest/params.h>
#include <pqattest/pqsig.h>
#include <serialize.h>
#include <uint256.h>

#include <cstdint>
#include <ios>
#include <string>
#include <vector>

class UniValue;

namespace pqattest {
struct Quorum;

/** What announces an attestation: one id per block and member, whatever the signature bytes.
 *  ML-DSA signatures are randomized, so by the hash of the message one member could make any
 *  number of distinct valid objects for peers to fetch. */
[[nodiscard]] uint256 AttestationInvId(int32_t height, const uint256& block_hash, const uint256& pro_tx_hash);
/** What announces a certificate: one id per block. A certificate is not unique, and a node
 *  that holds one for a block has no use for another. */
[[nodiscard]] uint256 CertificateInvId(int32_t height, const uint256& block_hash);

/** One masternode's signature on a block: P2P message `pqclatt`. */
class CAttestation
{
public:
    int32_t nHeight{-1};
    uint256 blockHash;
    uint256 proTxHash;
    uint8_t scheme{0};
    std::vector<uint8_t> vchSig;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << nHeight << blockHash << proTxHash << scheme << vchSig;
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> nHeight >> blockHash >> proTxHash >> scheme;
        const uint64_t size{ReadCompactSize(s)};
        if (size > MAX_SIGNATURE_SIZE) throw std::ios_base::failure("attestation signature too large");
        vchSig.resize(size);
        s.read(MakeWritableByteSpan(vchSig));
    }

    [[nodiscard]] uint256 GetHash() const;
    [[nodiscard]] uint256 GetInvId() const { return AttestationInvId(nHeight, blockHash, proTxHash); }
    [[nodiscard]] std::string ToString() const;
};

/** A ChainLock as a certificate: threshold-many attestations of one block by
 *  the members of its height's quorum. P2P message `pqclcert`.
 *
 *  Layout: version (1) | scheme (1) | height (4) | block hash (32) |
 *  compact size n | ceil(n/8) bytes of signer bits, bit i of byte i/8 for
 *  member i | for each set bit, in order: compact size and signature.
 *
 *  A certificate is not unique: any sufficient subset of the quorum makes one. */
class CChainLockCert
{
public:
    static constexpr uint8_t CURRENT_VERSION{1};

    uint8_t nVersion{CURRENT_VERSION};
    uint8_t scheme{0};
    int32_t nHeight{-1};
    uint256 blockHash;
    //! One bit per quorum member, in member order
    std::vector<bool> signers;
    //! One signature per set bit of `signers`, in member order
    std::vector<std::vector<uint8_t>> sigs;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << nVersion << scheme << nHeight << blockHash;
        WriteCompactSize(s, signers.size());
        std::vector<uint8_t> bits((signers.size() + 7) / 8);
        for (size_t i = 0; i < signers.size(); ++i) {
            if (signers[i]) bits[i / 8] |= uint8_t(1 << (i % 8));
        }
        s.write(MakeByteSpan(bits));
        for (const auto& sig : sigs)
            s << sig;
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> nVersion;
        if (nVersion != CURRENT_VERSION) throw std::ios_base::failure("unknown certificate version");
        s >> scheme >> nHeight >> blockHash;
        const uint64_t member_count{ReadCompactSize(s)};
        if (member_count > static_cast<uint64_t>(Consensus::MAX_PQ_QUORUM_SIZE)) {
            throw std::ios_base::failure("certificate quorum too large");
        }
        std::vector<uint8_t> bits((member_count + 7) / 8);
        s.read(MakeWritableByteSpan(bits));
        signers.assign(member_count, false);
        size_t signer_count{0};
        for (size_t i = 0; i < bits.size() * 8; ++i) {
            if ((bits[i / 8] & (1 << (i % 8))) == 0) continue;
            // One encoding per certificate: no bits beyond the member count
            if (i >= member_count) throw std::ios_base::failure("certificate signer bits out of range");
            signers[i] = true;
            ++signer_count;
        }
        sigs.assign(signer_count, {});
        for (auto& sig : sigs) {
            const uint64_t size{ReadCompactSize(s)};
            if (size > MAX_SIGNATURE_SIZE) throw std::ios_base::failure("certificate signature too large");
            sig.resize(size);
            s.read(MakeWritableByteSpan(sig));
        }
    }

    [[nodiscard]] bool IsNull() const { return nHeight == -1 && blockHash.IsNull(); }
    [[nodiscard]] size_t CountSigners() const;
    //! Hash of the serialized certificate: names these exact signatures
    [[nodiscard]] uint256 GetHash() const;
    [[nodiscard]] uint256 GetInvId() const { return CertificateInvId(nHeight, blockHash); }
    [[nodiscard]] std::string ToString() const;
    [[nodiscard]] UniValue ToJson() const;
};

enum class CertError {
    OK,
    //! Not the scheme of the quorum
    WRONG_SCHEME,
    //! The height is outside the quorum's cycle
    WRONG_CYCLE,
    //! Signer bitmap of the wrong length, or signature count not matching it
    MALFORMED,
    //! Fewer signers than the threshold
    BELOW_THRESHOLD,
    //! A signature of the wrong length for its member's key, or one that does not verify
    BAD_SIGNATURE,
};
[[nodiscard]] std::string CertErrorString(CertError error);

/** Verifies an attestation by a member of `quorum`. `member_index` receives the signer's position. */
[[nodiscard]] CertError VerifyAttestationMessage(const CAttestation& attestation, const Quorum& quorum,
                                                 const uint256& chain_id, int& member_index);

/** Verifies a certificate against the quorum of its height. Every signature it
 *  carries must be valid, not only threshold-many. The caller establishes that
 *  `quorum` is the quorum of the certificate's block. */
[[nodiscard]] CertError VerifyCertificate(const CChainLockCert& cert, const Quorum& quorum, const uint256& chain_id);

/** Upper bound of a serialized certificate for a quorum size, used to bound messages. */
[[nodiscard]] constexpr size_t MaxCertificateSize(int quorum_size)
{
    return 1 + 1 + 4 + 32 + 3 + (static_cast<size_t>(quorum_size) + 7) / 8 +
           static_cast<size_t>(quorum_size) * (3 + MAX_SIGNATURE_SIZE);
}

} // namespace pqattest

#endif // BITCOIN_PQATTEST_CERTIFICATE_H
