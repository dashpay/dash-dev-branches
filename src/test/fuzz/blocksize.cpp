// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/blocksize.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <cassert>
#include <cstdint>

FUZZ_TARGET(blocksize)
{
    using Consensus::AdaptiveBlockSizeParams;
    using Consensus::BlockSizeLimit;
    using Consensus::BlockSizeState;
    using Consensus::NextBlockSizeState;

    FuzzedDataProvider provider(buffer.data(), buffer.size());
    AdaptiveBlockSizeParams params;
    params.ceiling = provider.ConsumeIntegralInRange<uint64_t>(params.FloorBytes(), AdaptiveBlockSizeParams::MAX_CEILING_BYTES)
                     << AdaptiveBlockSizeParams::FRAC_BITS;
    params.zeta = provider.ConsumeIntegralInRange<uint64_t>(AdaptiveBlockSizeParams::ZETA_DENOMINATOR + 1,
                                                            2 * AdaptiveBlockSizeParams::ZETA_DENOMINATOR);
    params.gamma_reciprocal = provider.ConsumeIntegralInRange<uint64_t>(1, 1'000'000);
    params.theta_reciprocal = provider.ConsumeIntegralInRange<uint64_t>(1, 1'000'000);
    params.delta = provider.ConsumeIntegralInRange<uint64_t>(0, 32);
    assert(params.IsValid());

    BlockSizeState state{Consensus::InitialBlockSizeState(params)};
    LIMITED_WHILE(provider.remaining_bytes() > 0, 10'000)
    {
        const uint64_t limit{BlockSizeLimit(state)};
        const uint64_t counted{provider.ConsumeBool() ? provider.ConsumeIntegralInRange<uint64_t>(0, limit)
                                                      : provider.ConsumeIntegral<uint64_t>()};
        const BlockSizeState next{NextBlockSizeState(params, state, counted)};

        assert(next.control >= params.control_floor);
        assert(next.control <= params.ceiling - params.buffer_floor);
        assert(next.buffer >= params.buffer_floor);
        assert(next.control + next.buffer <= params.ceiling);
        assert(BlockSizeLimit(next) >= params.FloorBytes());
        assert(BlockSizeLimit(next) <= params.CeilingBytes());

        // A larger block never leaves a smaller limit, and every size above the limit counts the same
        const BlockSizeState smaller{NextBlockSizeState(params, state, provider.ConsumeIntegralInRange<uint64_t>(0, counted))};
        assert(smaller.control <= next.control);
        assert(BlockSizeLimit(smaller) <= BlockSizeLimit(next));
        if (counted > limit) assert(next == NextBlockSizeState(params, state, limit + 1));

        state = next;
    }
}
