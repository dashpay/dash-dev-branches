// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/bls24keytx.h>

#include <consensus/validation.h>
#include <tinyformat.h>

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
    if (check_sigs && !possession.VerifyPossession(pubKeyOperatorBls24)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-bls24-possession");
    }
    return true;
}
