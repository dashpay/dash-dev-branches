// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/protx.h>

#include <bls/bls.h>
#include <consensus/validation.h>
#include <tinyformat.h>
#include <util/strencodings.h>

#include <univalue.h>

bool CProUpAttTx::IsTriviallyValid(TxValidationState& state) const
{
    if (nVersion != CURRENT_VERSION) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-proupatt-version");
    }
    if (!key.IsWellFormed()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-key");
    }
    if (authType != AUTH_OPERATOR && authType != AUTH_ATTESTATION_KEY && authType != AUTH_EXIT) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-auth-type");
    }
    // A key that leaves has nothing to prove possession for
    if (vchPopSig.size() != (authType == AUTH_EXIT ? 0 : pqattest::ManagementSignatureSize(key.GetScheme()))) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-pop-size");
    }
    // A key is replaced by a key of its scheme, and gives up its own slot
    if (vchAuthSig.size() !=
        (authType == AUTH_OPERATOR ? CBLSSignature::SerSize : pqattest::ManagementSignatureSize(key.GetScheme()))) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-auth-size");
    }
    if (authType == AUTH_OPERATOR ? nAuthExpiry != 0 : nAuthExpiry <= 0) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-auth-expiry");
    }
    // A key that leaves names itself
    if (authType != AUTH_OPERATOR && (nAuthSince < 0 || (authType == AUTH_EXIT && authKeyId != key.GetId()))) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-auth-tenure");
    }
    return true;
}

std::string CProUpAttTx::ToString() const
{
    return strprintf("CProUpAttTx(nVersion=%d, proTxHash=%s, key=%s, authType=%d)", nVersion, proTxHash.ToString(),
                     key.ToString(), authType);
}

UniValue CProUpAttTx::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("proTxHash", proTxHash.ToString());
    ret.pushKV("attestationKey", key.ToJson());
    ret.pushKV("inputsHash", inputsHash.ToString());
    ret.pushKV("authType", authType);
    ret.pushKV("authExpiry", nAuthExpiry);
    if (authType != AUTH_OPERATOR) {
        ret.pushKV("authKeyId", authKeyId.ToString());
        ret.pushKV("authSince", nAuthSince);
    }
    return ret;
}
