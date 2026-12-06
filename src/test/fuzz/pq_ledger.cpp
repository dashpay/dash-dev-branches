// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/common.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>
#include <undo.h>
#include <validation.h>

#include <algorithm>
#include <cassert>
#include <set>
#include <utility>
#include <vector>

FUZZ_TARGET(pq_recently_spent_of_block)
{
    // What is kept of a block's spent outputs: every output of the transactions that spend a
    // post-quantum output and none with a script over 201 bytes, the ones with the fewest
    // bytes first, within the bound
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    CBlock block;
    CBlockUndo undo;
    block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
    size_t long_scripts_left{1'000'000};
    LIMITED_WHILE(provider.ConsumeBool(), 400)
    {
        CMutableTransaction tx;
        CTxUndo spent_by_tx;
        const size_t inputs{provider.ConsumeIntegralInRange<size_t>(1, 40)};
        for (size_t j = 0; j < inputs; ++j) {
            uint256 of_transaction;
            WriteLE32(of_transaction.begin(), static_cast<uint32_t>(block.vtx.size()));
            // (with a signature of some size: the bound is in the bytes of the block itself)
            const std::vector<unsigned char> signature(provider.ConsumeIntegralInRange<size_t>(0, 700), 0x30);
            tx.vin.emplace_back(COutPoint{of_transaction, static_cast<uint32_t>(j)}, CScript(signature.begin(), signature.end()));
            CScript script;
            switch (provider.ConsumeIntegralInRange<int>(0, 2)) {
            case 0:
                script << OP_2 << std::vector<unsigned char>(32, static_cast<unsigned char>(j));
                break;
            case 1:
                script << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 1) << OP_EQUALVERIFY << OP_CHECKSIG;
                break;
            default: {
                // (around the longest script of which anything is kept, and far over it)
                const size_t size{std::min(long_scripts_left, provider.ConsumeBool() ? provider.ConsumeIntegralInRange<size_t>(150, 210) : provider.ConsumeIntegralInRange<size_t>(0, 10'000))};
                long_scripts_left -= size;
                const std::vector<unsigned char> filler(size, OP_NOP);
                script = CScript(filler.begin(), filler.end());
            }
            }
            spent_by_tx.vprevout.emplace_back(CTxOut{1, script}, 1, false);
        }
        // (undo data that does not fit its transaction)
        if (provider.ConsumeIntegralInRange<int>(0, 15) == 0) spent_by_tx.vprevout.pop_back();
        block.vtx.push_back(MakeTransactionRef(std::move(tx)));
        undo.vtxundo.push_back(std::move(spent_by_tx));
    }
    const auto spent{PQRecentlySpent::OfBlock(block, undo)};

    std::vector<std::pair<size_t, size_t>> wanted;
    for (size_t i = 1; i < block.vtx.size(); ++i) {
        const auto& coins{undo.vtxundo[i - 1].vprevout};
        if (coins.size() != block.vtx[i]->vin.size()) continue;
        if (std::none_of(coins.begin(), coins.end(), [](const Coin& coin) { return coin.out.scriptPubKey.IsPayToMerkleRoot(); })) continue;
        if (std::any_of(coins.begin(), coins.end(), [](const Coin& coin) { return coin.out.scriptPubKey.size() > 201; })) continue;
        size_t bytes{0};
        for (const Coin& coin : coins) bytes += PQRecentlySpent::BYTES_OF_AN_OUTPUT_WITHOUT_ITS_SCRIPT + coin.out.scriptPubKey.size();
        wanted.emplace_back(bytes, i);
    }
    std::sort(wanted.begin(), wanted.end());
    const size_t max_bytes{5 * ::GetSerializeSize(block)};
    assert(PQRecentlySpent::MaxBytesOf(block) == max_bytes);
    size_t total{0};
    std::multiset<std::pair<COutPoint, CScript>> expected, kept;
    for (const auto& [bytes, i] : wanted) {
        if (total + bytes > max_bytes) break;
        total += bytes;
        for (size_t j = 0; j < block.vtx[i]->vin.size(); ++j) expected.emplace(block.vtx[i]->vin[j].prevout, undo.vtxundo[i - 1].vprevout[j].out.scriptPubKey);
    }
    size_t counted{0};
    for (const auto& [outpoint, output] : spent) {
        kept.emplace(outpoint, output.scriptPubKey);
        counted += PQRecentlySpent::BYTES_OF_AN_OUTPUT_WITHOUT_ITS_SCRIPT + output.scriptPubKey.size();
    }
    assert(kept == expected);
    assert(counted == total);
    assert(counted <= max_bytes);
}
