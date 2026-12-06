// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// type17: this file goes with type 17 (lane 10 removes it at the merge of type 19, role 4)

#include <evo/bls24keytx.h>

#include <chainparams.h>
#include <consensus/validation.h>
#include <tinyformat.h>

uint256 CProUpBls24Tx::PossessionMessage(const uint256& chain, const uint256& proTxHash, const CBLSPublicKey& key)
{
    constexpr uint8_t ALGORITHM_BLS24{0x05};
    constexpr uint8_t ROLE_OPERATOR{0x04};
    constexpr uint8_t ANCHOR_PROTX{0x01};
    const uint256 key_id{(HashWriter{} << ALGORITHM_BLS24 << key.ToByteVector(BLSScheme::Bls24)).GetHash()};
    return (HashWriter{} << std::string{"DashPQMN/pop/v1"} << chain << ROLE_OPERATOR << ANCHOR_PROTX << proTxHash
                         << key_id)
        .GetHash();
}

uint256 CProUpBls24Tx::PossessionMessage(const uint256& proTxHash, const CBLSPublicKey& key)
{
    const auto& consensus{Params().GetConsensus()};
    // A devnet is named by the block after the genesis block that all devnets share
    const uint256& chain{consensus.hashDevnetGenesisBlock.IsNull() ? consensus.hashGenesisBlock
                                                                   : consensus.hashDevnetGenesisBlock};
    return PossessionMessage(chain, proTxHash, key);
}

std::string CProUpBls24Tx::ToString() const
{
    return strprintf("CProUpBls24Tx(nVersion=%d, proTxHash=%s, auth=%d, pubKeyOperatorBls24=%s)", nVersion,
                     proTxHash.ToString(), static_cast<int>(auth), pubKeyOperatorBls24.ToString(BLSScheme::Bls24));
}

bool CProUpBls24Tx::IsTriviallyValid(TxValidationState& state, bool check_sigs) const
{
    if (nVersion != CURRENT_VERSION) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-version");
    }
    size_t sig_size{0};
    switch (auth) {
    case Auth::OPERATOR_BLS12_381:
        sig_size = CBLSSignature::SizeFor(BLSScheme::Basic);
        break;
    case Auth::OPERATOR_BLS24:
        sig_size = CBLSSignature::SizeFor(BLSScheme::Bls24);
        break;
    case Auth::OWNER:
        sig_size = CPubKey::COMPACT_SIGNATURE_SIZE;
        break;
    }
    if (sig_size == 0 || vchSig.size() != sig_size) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-bls24-auth");
    }
    if (!pubKeyOperatorBls24.IsValid() || !pubKeyOperatorBls24.IsBls24()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-bls24-key");
    }
    if (check_sigs && !possession.VerifyPossession(pubKeyOperatorBls24, PossessionMessage(proTxHash, pubKeyOperatorBls24))) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-bls24-possession");
    }
    return true;
}
