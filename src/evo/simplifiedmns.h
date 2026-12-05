// Copyright (c) 2017-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_SIMPLIFIEDMNS_H
#define BITCOIN_EVO_SIMPLIFIEDMNS_H

#include <bls/bls.h>
#include <evo/dmn_types.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <pqattest/attkey.h>
#include <util/helpers.h>

#include <merkleblock.h>
#include <netaddress.h>
#include <node/protocol_version.h>
#include <protocol_ser_params.h>
#include <pubkey.h>

#include <gsl/pointers.h>

#include <memory>
#include <vector>

struct RPCResult;

class UniValue;

class CSimplifiedMNListEntry
{
public:
    uint256 proRegTxHash;
    uint256 confirmedHash;
    std::shared_ptr<NetInfoInterface> netInfo{nullptr};
    CBLSLazyPublicKey pubKeyOperator;
    [[nodiscard]] BLSScheme OperatorKeyScheme() const { return ProTxVersion::GetBLSScheme(nVersion); }
    [[nodiscard]] BLSEncoded<const CBLSLazyPublicKey> OperatorKey() const
    {
        return {pubKeyOperator, OperatorKeyScheme()};
    }
    CKeyID keyIDVoting;
    bool isValid{false};
    uint16_t platformHTTPPort{0};
    uint160 platformNodeID{};
    CScript scriptPayout; // mem-only
    MasternodePayoutShares payouts; // mem-only
    CollateralShares shares; // mem-only
    CScript scriptOperatorPayout; // mem-only
    uint16_t nVersion{ProTxVersion::LegacyBLS};
    MnType nType{MnType::Regular};
    //! Post-quantum attestation keys, each named by scheme, start height and id. The entry hash
    //! and the network encoding carry the same bytes; a client that needs a key asks for it by
    //! id (getattkeys) and checks it against the id.
    std::vector<pqattest::CAttestationKeyRef> attKeys;

    //! Set in the network-encoded nVersion when attestation keys follow the other fields
    static constexpr uint16_t NET_ATTESTATION_KEYS_FLAG{0x8000};

    CSimplifiedMNListEntry() = default;
    CSimplifiedMNListEntry(const uint256& proreg_tx_hash, const uint256& confirmed_hash,
                           const std::shared_ptr<NetInfoInterface>& net_info, const CBLSLazyPublicKey& pubkey_operator,
                           const CKeyID& keyid_voting, bool is_valid, uint16_t platform_http_port,
                           const uint160& platform_node_id, const CScript& script_payout,
                           const MasternodePayoutShares& payouts, const CollateralShares& shares,
                           const CScript& script_operator_payout, uint16_t version, MnType type);

    bool operator==(const CSimplifiedMNListEntry& rhs) const
    {
        return proRegTxHash == rhs.proRegTxHash && confirmedHash == rhs.confirmedHash &&
               util::shared_ptr_equal(netInfo, rhs.netInfo) && pubKeyOperator == rhs.pubKeyOperator &&
               keyIDVoting == rhs.keyIDVoting && isValid == rhs.isValid && nVersion == rhs.nVersion &&
               nType == rhs.nType && platformHTTPPort == rhs.platformHTTPPort && platformNodeID == rhs.platformNodeID &&
               attKeys == rhs.attKeys;
    }

    bool operator!=(const CSimplifiedMNListEntry& rhs) const
    {
        return !(rhs == *this);
    }

    SERIALIZE_METHODS(CSimplifiedMNListEntry, obj)
    {
        const ProtocolSerParams& params = s.template GetParams<ProtocolSerParams>();
        const bool network{params.fmt == ProtocolSerParams::Format::Network};
        bool net_attestation_keys{false};
        if (network && params.nVersion >= SMNLE_VERSIONED_PROTO_VERSION) {
            uint16_t net_version{0};
            // Only a peer that knows the flag gets it. To any other the version would read as
            // a very high one, and the bytes behind the entry as something they are not.
            const bool with_keys{params.nVersion >= SMNLE_ATTESTATION_KEYS_PROTO_VERSION && !obj.attKeys.empty()};
            SER_WRITE(obj, net_version = obj.nVersion | (with_keys ? NET_ATTESTATION_KEYS_FLAG : 0));
            READWRITE(net_version);
            SER_READ(obj, obj.nVersion = net_version & ~NET_ATTESTATION_KEYS_FLAG);
            net_attestation_keys = (net_version & NET_ATTESTATION_KEYS_FLAG) != 0;
        }
        READWRITE(obj.proRegTxHash, obj.confirmedHash,
                  NetInfoSerWrapper(const_cast<std::shared_ptr<NetInfoInterface>&>(obj.netInfo),
                                    obj.nVersion >= ProTxVersion::ExtAddr),
                  BLSEncoded(const_cast<CBLSLazyPublicKey&>(obj.pubKeyOperator), obj.OperatorKeyScheme()),
                  obj.keyIDVoting, obj.isValid);
        if (network && params.nVersion < DMN_TYPE_PROTO_VERSION) {
            return;
        }
        if (obj.nVersion >= ProTxVersion::BasicBLS) {
            READWRITE(
                obj.nType);
            if (obj.nType == MnType::Evo) {
                if (obj.nVersion < ProTxVersion::ExtAddr) {
                READWRITE(
                obj.platformHTTPPort);
                }
                READWRITE(
                obj.platformNodeID);
            }
        }
        // An entry without keys is written and hashed as it was before attestation keys existed.
        // On the network a bit of the version says that keys follow; the hashed form has no
        // version field and is never read back.
        if (network ? net_attestation_keys : !obj.attKeys.empty()) {
            READWRITE(obj.attKeys);
            if (obj.attKeys.empty() || obj.attKeys.size() > pqattest::CAttestationKeySet::MAX_KEYS) {
                throw std::ios_base::failure("invalid attestation key list");
            }
        }
    }

    uint256 CalcHash() const;

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    std::string ToString() const;
    [[nodiscard]] UniValue ToJson(bool extended = false) const;
};

class CSimplifiedMNList
{
public:
    std::vector<std::unique_ptr<CSimplifiedMNListEntry>> mnList;

    CSimplifiedMNList() = default;

    // This constructor from std::vector is used in unit-tests
    explicit CSimplifiedMNList(std::vector<std::unique_ptr<CSimplifiedMNListEntry>>&& smlEntries);

    uint256 CalcMerkleRoot(bool* pmutated = nullptr) const;
    bool operator==(const CSimplifiedMNList& rhs) const;
};

bool CalcCbTxMerkleRootMNList(uint256& merkleRootRet, gsl::not_null<std::shared_ptr<const CSimplifiedMNList>> sml,
                              BlockValidationState& state);

#endif // BITCOIN_EVO_SIMPLIFIEDMNS_H
