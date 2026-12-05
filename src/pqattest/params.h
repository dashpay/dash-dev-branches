// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_PARAMS_H
#define BITCOIN_PQATTEST_PARAMS_H

#include <llmq/params.h>

#include <cstdint>
#include <optional>
#include <string_view>

namespace Consensus {

/** A quorum of masternode attestation keys. Its members are computed from the
 *  masternode list; there is no DKG and no quorum commitment. */
struct PQQuorumParams {
    LLMQType type{LLMQType::LLMQ_NONE};
    std::string_view name;
    //! Number of members. A cycle with fewer eligible masternodes has no quorum.
    int size{0};
    //! Signatures a certificate needs
    int threshold{0};
    //! Blocks one quorum serves. The quorum of height h is that of h - (h % cycleLength).
    int cycleLength{0};
    //! How many recent cycles RPC reports as active
    int activeCount{0};
    //! Only EvoNodes are eligible
    bool evoOnly{false};
};

/** Parameters of ChainLock certificates (DEPLOYMENT_PQCL). */
struct PQCLParams {
    //! No height configured: the stage is never reached.
    static constexpr int NEVER{-1};

    //! Scheme byte of ChainLock certificates. Masternodes need a key of this scheme to be eligible.
    //! Must be one of registrationSchemes (SchemesConsistent).
    uint8_t scheme{2};
    //! Schemes a ProUpAttTx may register, as a bitmask with bit (scheme - 1). Consensus, and
    //! fixed for the life of a chain: a block that registered a key of a scheme is valid only
    //! while the scheme is in the set.
    uint8_t registrationSchemes{0x03};
    //! Smallest XMSS tree height a ProUpAttTx may register
    int minXmssHeight{16};
    //! Devnet and regtest only: the height at which the deployment is active whatever the
    //! version bit says, or NEVER. A devnet evaluates no version bit below MinBIP9WarningHeight.
    int activationHeight{NEVER};
    //! The block height from which ChainLocks are certificates, or NEVER. A height of the chain
    //! parameters and not a distance from activation: when the version bit locks in is up to
    //! miners, and when certificates take over must not be. Reached only if the deployment is
    //! active by then.
    int enforceHeight{NEVER};
    //! The block height from which the operator BLS key no longer authorises attestation keys
    //! and the holders of keys keep their seats, or NEVER. Absolute for the same reason, and
    //! reached only if the deployment was active before it: a freeze of no keys ends ChainLocks.
    int freezeHeight{NEVER};
    //! A slot whose key entered it in the last this many blocks before the freeze is frozen
    //! empty (0: none is). Whoever changes a key that late, with whatever key, takes the seat
    //! from everybody.
    int freezeContestWindow{0};
    //! Blocks there must be between the activation and the start of the contest window (the
    //! freeze height, without one) for the freeze to be reached: the time operators have to
    //! register. Activation by version bit comes when miners let it. If it came later than
    //! this, the freeze would fix an empty or half-filled set for good, and with a contest
    //! window it would void every slot.
    int freezeRegistrationLead{576};
    PQQuorumParams chainlocks;
    PQQuorumParams platform;

    //! How many blocks above its tip a node is handed a ChainLock for: a BLS signature is
    //! checked against the quorum of the block this far below its height.
    static constexpr int LOCK_LOOKAHEAD{8};
    //! Where the deployment becomes active by version bit, a node knows the stages only from
    //! the block below the activation on, and it decides by the stages of its tip whether a
    //! height takes a BLS signature or a certificate. With certificates enforced fewer than
    //! LOCK_LOOKAHEAD blocks above the activation, a node that is still below the activation
    //! would take a BLS signature for a height that is a certificate's. The bit becomes active
    //! at a multiple of its period that is not below its minimum activation height: returns the
    //! one that lies that close below enforceHeight, if the parameters allow one.
    [[nodiscard]] std::optional<int> ActivationNearEnforcement(int64_t period, int min_activation_height) const
    {
        if (enforceHeight == NEVER || period <= 0) return std::nullopt;
        const int64_t last{enforceHeight - enforceHeight % period};
        if (last < min_activation_height || enforceHeight - last >= LOCK_LOOKAHEAD) return std::nullopt;
        return static_cast<int>(last);
    }
    //! Whether a deployment that became active at `activation` reaches the freeze
    [[nodiscard]] bool FreezeReachedFrom(int activation) const
    {
        return freezeHeight != NEVER &&
               int64_t{activation} <= int64_t{freezeHeight} - freezeContestWindow - freezeRegistrationLead;
    }
    [[nodiscard]] bool IsRegistrationScheme(uint8_t value) const
    {
        return value >= 1 && value <= 8 && ((registrationSchemes >> (value - 1)) & 1) != 0;
    }
    //! Whether a key of this scheme and, for XMSS, this tree height can be registered
    [[nodiscard]] bool IsRegistrationKey(uint8_t key_scheme, int xmss_height) const
    {
        return IsRegistrationScheme(key_scheme) && (key_scheme != 2 || xmss_height >= minXmssHeight);
    }
    //! Certificates are signed with keys that can be registered. Otherwise no quorum ever has
    //! a member, and from the enforcement height there is no ChainLock.
    [[nodiscard]] bool SchemesConsistent() const { return IsRegistrationScheme(scheme); }
    [[nodiscard]] const PQQuorumParams* GetQuorum(LLMQType type) const
    {
        if (type == LLMQType::LLMQ_NONE) return nullptr;
        if (type == chainlocks.type) return &chainlocks;
        if (type == platform.type) return &platform;
        return nullptr;
    }
};

inline constexpr PQQuorumParams PQ_100_75{LLMQType::LLMQ_PQ_100_75, "pq_100_75", 100, 75, 24, 24, false};
inline constexpr PQQuorumParams PQ_100_67_EVO{LLMQType::LLMQ_PQ_100_67_EVO, "pq_100_67_evo", 100, 67, 24, 24, true};
inline constexpr PQQuorumParams PQ_50_38{LLMQType::LLMQ_PQ_50_38, "pq_50_38", 50, 38, 24, 24, false};
inline constexpr PQQuorumParams PQ_25_17_EVO{LLMQType::LLMQ_PQ_25_17_EVO, "pq_25_17_evo", 25, 17, 24, 24, true};
inline constexpr PQQuorumParams PQ_TEST{LLMQType::LLMQ_PQ_TEST, "pq_test", 4, 3, 8, 4, false};
inline constexpr PQQuorumParams PQ_TEST_EVO{LLMQType::LLMQ_PQ_TEST_EVO, "pq_test_evo", 4, 3, 8, 4, true};
inline constexpr PQQuorumParams PQ_DEVNET{LLMQType::LLMQ_PQ_DEVNET, "pq_devnet", 12, 9, 24, 24, false};
inline constexpr PQQuorumParams PQ_DEVNET_EVO{LLMQType::LLMQ_PQ_DEVNET_EVO, "pq_devnet_evo", 12, 8, 24, 24, true};

//! Largest quorum a chain may configure; bounds certificate sizes on the wire.
inline constexpr int MAX_PQ_QUORUM_SIZE{400};

} // namespace Consensus

#endif // BITCOIN_PQATTEST_PARAMS_H
