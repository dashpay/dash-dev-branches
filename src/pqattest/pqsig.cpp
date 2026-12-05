// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/pqsig.h>

#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <new>
#include <thread>

// xmss_core.h and xmss_commons.h both declare the verification functions.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"
extern "C" {
#define MLD_CONFIG_FILE "pqattest/mldsa65_config.h"
#include <pqattest/mldsa-native/mldsa/mldsa_native.h>

#include <pqattest/slhdsa_shim/slhdsa_namespace.h>
#include <pqattest/xmss_shim/xmss_namespace.h>

#include <pqattest/slhdsa-c/slh_dsa.h>

#include <pqattest/xmss-reference/hash.h>
#include <pqattest/xmss-reference/hash_address.h>
#include <pqattest/xmss-reference/params.h>
#include <pqattest/xmss-reference/utils.h>
#include <pqattest/xmss-reference/wots.h>
#include <pqattest/xmss-reference/xmss_commons.h>
#include <pqattest/xmss-reference/xmss_core.h>
}
#pragma GCC diagnostic pop

namespace pqattest {

static_assert(mldsa65::PUBKEY_SIZE == MLDSA65_PUBLICKEYBYTES);
static_assert(mldsa65::SECKEY_SIZE == MLDSA65_SECRETKEYBYTES);
static_assert(mldsa65::SIG_SIZE == MLDSA65_BYTES);
static_assert(mldsa65::SEED_SIZE == MLDSA_SEEDBYTES);
static_assert(mldsa65::RND_SIZE == MLDSA_RNDBYTES);

bool IsValidScheme(uint8_t value)
{
    return value == static_cast<uint8_t>(Scheme::MLDSA65) || value == static_cast<uint8_t>(Scheme::XMSS);
}

std::string_view SchemeName(Scheme scheme)
{
    switch (scheme) {
    case Scheme::MLDSA65:
        return "mldsa65";
    case Scheme::XMSS:
        return "xmss";
    }
    return "unknown";
}

std::optional<Scheme> SchemeFromName(std::string_view name)
{
    if (name == "mldsa65") return Scheme::MLDSA65;
    if (name == "xmss") return Scheme::XMSS;
    return std::nullopt;
}

namespace mldsa65 {

bool KeyGen(Span<const uint8_t> seed, std::vector<uint8_t>& pubkey, SecureVector& seckey)
{
    if (seed.size() != SEED_SIZE) return false;
    pubkey.assign(PUBKEY_SIZE, 0);
    seckey.assign(SECKEY_SIZE, 0);
    return dash_mldsa65_keypair_internal(pubkey.data(), seckey.data(), seed.data()) == 0;
}

bool Sign(Span<const uint8_t> seckey, Span<const uint8_t> msg, Span<const uint8_t> context, Span<const uint8_t> rnd,
          std::vector<uint8_t>& sig)
{
    if (seckey.size() != SECKEY_SIZE || rnd.size() != RND_SIZE || context.size() > MAX_CONTEXT_SIZE) return false;
    std::array<uint8_t, MLD_DOMAIN_SEPARATION_MAX_BYTES> prefix;
    const size_t prefix_len{dash_mldsa65_prepare_domain_separation_prefix(prefix.data(), nullptr, 0, context.data(),
                                                                          context.size(), MLD_PREHASH_NONE)};
    if (prefix_len == 0) return false;
    sig.assign(SIG_SIZE, 0);
    if (dash_mldsa65_signature_internal(sig.data(), msg.data(), msg.size(), prefix.data(), prefix_len, rnd.data(),
                                        seckey.data(), /*externalmu=*/0) != 0) {
        sig.clear();
        return false;
    }
    return true;
}

bool Verify(Span<const uint8_t> pubkey, Span<const uint8_t> msg, Span<const uint8_t> context, Span<const uint8_t> sig)
{
    if (pubkey.size() != PUBKEY_SIZE || sig.size() != SIG_SIZE || context.size() > MAX_CONTEXT_SIZE) return false;
    return dash_mldsa65_verify(sig.data(), msg.data(), msg.size(), context.data(), context.size(), pubkey.data()) == 0;
}

} // namespace mldsa65

namespace slhdsa {

bool KeyGen(Span<const uint8_t> seed, std::vector<uint8_t>& pubkey, SecureVector& seckey)
{
    if (seed.size() != SEED_SIZE) return false;
    pubkey.assign(PUBKEY_SIZE, 0);
    seckey.assign(SECKEY_SIZE, 0);
    return slh_keygen_internal(seckey.data(), pubkey.data(), seed.data(), seed.data() + N, seed.data() + 2 * N,
                               &slh_dsa_sha2_192s) == 0;
}

bool Sign(Span<const uint8_t> seckey, Span<const uint8_t> msg, Span<const uint8_t> context, Span<const uint8_t> rnd,
          std::vector<uint8_t>& sig)
{
    if (seckey.size() != SECKEY_SIZE || (!rnd.empty() && rnd.size() != RND_SIZE) || context.size() > MAX_CONTEXT_SIZE) {
        return false;
    }
    sig.assign(SIG_SIZE, 0);
    if (slh_sign(sig.data(), msg.data(), msg.size(), context.data(), context.size(), seckey.data(),
                 rnd.empty() ? nullptr : rnd.data(), &slh_dsa_sha2_192s) != SIG_SIZE) {
        sig.clear();
        return false;
    }
    return true;
}

bool Verify(Span<const uint8_t> pubkey, Span<const uint8_t> msg, Span<const uint8_t> context, Span<const uint8_t> sig)
{
    if (pubkey.size() != PUBKEY_SIZE || sig.size() != SIG_SIZE || context.size() > MAX_CONTEXT_SIZE) return false;
    return slh_verify(msg.data(), msg.size(), sig.data(), sig.size(), context.data(), context.size(), pubkey.data(),
                      &slh_dsa_sha2_192s) == 1;
}

} // namespace slhdsa

namespace xmss {
namespace {

bool GetParams(int height, xmss_params& params)
{
    const auto oid{OidForHeight(height)};
    if (!oid || xmss_parse_oid(&params, *oid) != 0) return false;
    // Everything below relies on the RFC 8391 SHA2/n=32/w=16 layout.
    return params.n == HASH_SIZE && params.index_bytes == INDEX_SIZE && params.wots_len == WOTS_LEN && params.d == 1 &&
           params.tree_height == static_cast<unsigned int>(height) && params.sig_bytes == SigSize(height) &&
           params.pk_bytes == 2 * HASH_SIZE;
}

uint32_t ReadBE32(const uint8_t* p)
{
    return (uint32_t{p[0]} << 24) | (uint32_t{p[1]} << 16) | (uint32_t{p[2]} << 8) | uint32_t{p[3]};
}

} // namespace

std::optional<uint32_t> OidForHeight(int height)
{
    switch (height) {
    case 10:
        return 0x00000001;
    case 16:
        return 0x00000002;
    case 20:
        return 0x00000003;
    }
    return std::nullopt;
}

std::optional<int> HeightFromOid(uint32_t oid)
{
    switch (oid) {
    case 0x00000001:
        return 10;
    case 0x00000002:
        return 16;
    case 0x00000003:
        return 20;
    }
    return std::nullopt;
}

std::optional<int> HeightFromPubKey(Span<const uint8_t> pubkey)
{
    if (pubkey.size() != PUBKEY_SIZE) return std::nullopt;
    return HeightFromOid(ReadBE32(pubkey.data()));
}

std::optional<uint32_t> LeafIndex(Span<const uint8_t> sig)
{
    if (sig.size() < INDEX_SIZE) return std::nullopt;
    return ReadBE32(sig.data());
}

bool Verify(Span<const uint8_t> pubkey, Span<const uint8_t> msg, Span<const uint8_t> sig)
{
    const auto height{HeightFromPubKey(pubkey)};
    xmss_params params;
    if (!height || !GetParams(*height, params)) return false;
    if (sig.size() != SigSize(*height)) return false;
    if (ReadBE32(sig.data()) >= LeafCount(*height)) return false;

    // The reference API takes signature || message and a scratch buffer of the same size.
    std::vector<uint8_t> signed_msg(sig.size() + msg.size());
    std::copy(sig.begin(), sig.end(), signed_msg.begin());
    std::copy(msg.begin(), msg.end(), signed_msg.begin() + sig.size());
    std::vector<uint8_t> scratch(signed_msg.size());
    unsigned long long msg_len{0};
    return xmss_core_sign_open(&params, scratch.data(), &msg_len, signed_msg.data(), signed_msg.size(),
                               pubkey.data() + OID_SIZE) == 0;
}

bool BuildTree(int height, Span<const uint8_t> seed, int threads, std::vector<uint8_t>& nodes,
               const std::function<bool()>& interrupt, std::string* error)
{
    const auto fail = [&](const char* why) {
        nodes.clear();
        if (error != nullptr) *error = why;
        return false;
    };
    xmss_params params;
    if (seed.size() != SEED_SIZE || !GetParams(height, params))
        return fail("malformed seed or unsupported tree height");
    const uint32_t leaves{LeafCount(height)};
    try {
        nodes.assign(NodeCount(height) * HASH_SIZE, 0);
    } catch (const std::bad_alloc&) {
        return fail("no memory for the tree");
    }
    const uint8_t* sk_seed{seed.data()};
    const uint8_t* pub_seed{seed.data() + 2 * HASH_SIZE};

    // Leaves, exactly as the reference treehash() addresses them.
    std::atomic<bool> stop{false};
    const auto leaf_worker = [&](uint32_t begin, uint32_t end) {
        uint32_t ots_addr[8] = {0};
        uint32_t ltree_addr[8] = {0};
        set_type(ots_addr, XMSS_ADDR_TYPE_OTS);
        set_type(ltree_addr, XMSS_ADDR_TYPE_LTREE);
        for (uint32_t i = begin; i < end; ++i) {
            if ((i & 0x1f) == 0 && (stop.load() || (interrupt && interrupt()))) {
                stop.store(true);
                return;
            }
            set_ltree_addr(ltree_addr, i);
            set_ots_addr(ots_addr, i);
            gen_leaf_wots(&params, nodes.data() + size_t{i} * HASH_SIZE, sk_seed, pub_seed, ltree_addr, ots_addr);
        }
    };
    // Whatever goes wrong on a worker, or in starting one, ends here as a flag: the threads that
    // run are told to stop and are joined before anything else happens. A std::thread that is
    // destroyed while it runs ends the process, and so does an exception that leaves a thread.
    enum Failure : int {
        NONE,
        NO_THREAD,
        NO_MEMORY,
        OTHER
    };
    std::atomic<int> failure{NONE};
    const auto failed = [&](Failure what) {
        int none{NONE};
        failure.compare_exchange_strong(none, what);
        stop.store(true);
    };
    const auto run_worker = [&](uint32_t worker, uint32_t begin, uint32_t end) noexcept {
        try {
            if (g_build_tree_fault) g_build_tree_fault(worker, /*in_worker=*/true);
            leaf_worker(begin, end);
        } catch (const std::bad_alloc&) {
            failed(NO_MEMORY);
        } catch (...) {
            failed(OTHER);
        }
    };
    const uint32_t worker_count{std::clamp<uint32_t>(threads < 1 ? 1 : threads, 1, std::min<uint32_t>(leaves, 64))};
    if (worker_count == 1) {
        run_worker(0, 0, leaves);
    } else {
        std::vector<std::thread> workers;
        try {
            workers.reserve(worker_count);
            const uint32_t chunk{leaves / worker_count};
            for (uint32_t w = 0; w < worker_count; ++w) {
                const uint32_t begin{w * chunk};
                const uint32_t end{w + 1 == worker_count ? leaves : begin + chunk};
                if (g_build_tree_fault) g_build_tree_fault(w, /*in_worker=*/false);
                workers.emplace_back(run_worker, w, begin, end);
            }
        } catch (const std::bad_alloc&) {
            failed(NO_MEMORY);
        } catch (...) {
            // std::system_error: the process may start no more threads
            failed(NO_THREAD);
        }
        for (auto& worker : workers)
            worker.join();
    }
    switch (failure.load()) {
    case NO_THREAD:
        return fail("a worker thread could not be started");
    case NO_MEMORY:
        return fail("no memory for a worker");
    case OTHER:
        return fail("a worker failed");
    }
    if (stop.load()) return fail("interrupted");

    // Inner nodes. The address holds the height of the children and the index of the parent.
    uint32_t node_addr[8] = {0};
    set_type(node_addr, XMSS_ADDR_TYPE_HASHTREE);
    for (int level = 0; level < height; ++level) {
        const uint32_t parents{leaves >> (level + 1)};
        const uint8_t* children{nodes.data() + NodeOffset(height, level, 0) * HASH_SIZE};
        uint8_t* out{nodes.data() + NodeOffset(height, level + 1, 0) * HASH_SIZE};
        set_tree_height(node_addr, level);
        for (uint32_t i = 0; i < parents; ++i) {
            set_tree_index(node_addr, i);
            thash_h(&params, out + size_t{i} * HASH_SIZE, children + size_t{2} * i * HASH_SIZE, pub_seed, node_addr);
        }
    }
    return true;
}

bool CheckTree(int height, Span<const uint8_t> pub_seed, Span<const uint8_t> nodes)
{
    xmss_params params;
    if (pub_seed.size() != HASH_SIZE || !GetParams(height, params) || nodes.size() != NodeCount(height) * HASH_SIZE) {
        return false;
    }
    const uint32_t leaves{LeafCount(height)};
    uint32_t node_addr[8] = {0};
    set_type(node_addr, XMSS_ADDR_TYPE_HASHTREE);
    std::array<uint8_t, HASH_SIZE> parent;
    for (int level = 0; level < height; ++level) {
        const uint32_t parents{leaves >> (level + 1)};
        const uint8_t* children{nodes.data() + NodeOffset(height, level, 0) * HASH_SIZE};
        const uint8_t* expected{nodes.data() + NodeOffset(height, level + 1, 0) * HASH_SIZE};
        set_tree_height(node_addr, level);
        for (uint32_t i = 0; i < parents; ++i) {
            set_tree_index(node_addr, i);
            thash_h(&params, parent.data(), children + size_t{2} * i * HASH_SIZE, pub_seed.data(), node_addr);
            if (!std::equal(parent.begin(), parent.end(), expected + size_t{i} * HASH_SIZE)) return false;
        }
    }
    return true;
}

std::vector<uint8_t> MakePubKey(int height, Span<const uint8_t> seed, Span<const uint8_t> root)
{
    const auto oid{OidForHeight(height)};
    if (!oid || seed.size() != SEED_SIZE || root.size() != HASH_SIZE) return {};
    std::vector<uint8_t> pubkey(PUBKEY_SIZE);
    pubkey[0] = static_cast<uint8_t>(*oid >> 24);
    pubkey[1] = static_cast<uint8_t>(*oid >> 16);
    pubkey[2] = static_cast<uint8_t>(*oid >> 8);
    pubkey[3] = static_cast<uint8_t>(*oid);
    std::copy(root.begin(), root.end(), pubkey.begin() + OID_SIZE);
    std::copy(seed.begin() + 2 * HASH_SIZE, seed.end(), pubkey.begin() + OID_SIZE + HASH_SIZE);
    return pubkey;
}

bool Sign(int height, Span<const uint8_t> seed, const NodeReader& nodes, uint32_t leaf, Span<const uint8_t> msg,
          std::vector<uint8_t>& sig)
{
    xmss_params params;
    if (seed.size() != SEED_SIZE || !GetParams(height, params) || leaf >= LeafCount(height) || !nodes) return false;
    const uint8_t* sk_seed{seed.data()};
    const uint8_t* sk_prf{seed.data() + HASH_SIZE};
    const uint8_t* pub_seed{seed.data() + 2 * HASH_SIZE};

    std::array<uint8_t, HASH_SIZE> root;
    if (!nodes(height, 0, root)) return false;

    sig.assign(SigSize(height), 0);
    uint8_t* const index_out{sig.data()};
    uint8_t* const randomizer_out{index_out + INDEX_SIZE};
    uint8_t* const wots_out{randomizer_out + HASH_SIZE};
    uint8_t* const auth_out{wots_out + WOTS_LEN * HASH_SIZE};

    ull_to_bytes(index_out, INDEX_SIZE, leaf);

    // r = PRF(SK_PRF, toByte(idx, 32))
    std::array<uint8_t, 32> index_bytes;
    ull_to_bytes(index_bytes.data(), index_bytes.size(), leaf);
    prf(&params, randomizer_out, index_bytes.data(), sk_prf);

    // M' = H_msg(r || root || toByte(idx, n), M). The reference wants the message preceded by room for that prefix.
    const size_t prefix_len{params.padding_len + 3 * params.n};
    std::vector<uint8_t> prefixed_msg(prefix_len + msg.size());
    std::copy(msg.begin(), msg.end(), prefixed_msg.begin() + prefix_len);
    std::array<uint8_t, HASH_SIZE> msg_hash;
    hash_message(&params, msg_hash.data(), randomizer_out, root.data(), leaf, prefixed_msg.data(), msg.size());

    uint32_t ots_addr[8] = {0};
    set_type(ots_addr, XMSS_ADDR_TYPE_OTS);
    set_layer_addr(ots_addr, 0);
    set_tree_addr(ots_addr, 0);
    set_ots_addr(ots_addr, leaf);
    wots_sign(&params, wots_out, msg_hash.data(), sk_seed, pub_seed, ots_addr);

    for (int level = 0; level < height; ++level) {
        if (!nodes(level, (leaf >> level) ^ 1, Span<uint8_t>{auth_out + size_t(level) * HASH_SIZE, HASH_SIZE})) {
            sig.clear();
            return false;
        }
    }
    return true;
}

bool SignReference(int height, Span<const uint8_t> seed, Span<const uint8_t> root, uint32_t leaf,
                   Span<const uint8_t> msg, std::vector<uint8_t>& sig)
{
    xmss_params params;
    if (seed.size() != SEED_SIZE || root.size() != HASH_SIZE || !GetParams(height, params) || leaf >= LeafCount(height)) {
        return false;
    }
    // Reference secret key: index || SK_SEED || SK_PRF || root || SEED
    SecureVector seckey(params.sk_bytes);
    ull_to_bytes(seckey.data(), INDEX_SIZE, leaf);
    std::copy(seed.begin(), seed.begin() + 2 * HASH_SIZE, seckey.begin() + INDEX_SIZE);
    std::copy(root.begin(), root.end(), seckey.begin() + INDEX_SIZE + 2 * HASH_SIZE);
    std::copy(seed.begin() + 2 * HASH_SIZE, seed.end(), seckey.begin() + INDEX_SIZE + 3 * HASH_SIZE);

    std::vector<uint8_t> signed_msg(params.sig_bytes + msg.size());
    unsigned long long signed_len{0};
    if (xmss_core_sign(&params, seckey.data(), signed_msg.data(), &signed_len, msg.data(), msg.size()) != 0) {
        return false;
    }
    sig.assign(signed_msg.begin(), signed_msg.begin() + params.sig_bytes);
    return true;
}

} // namespace xmss

Span<const uint8_t> XmssAttestationPart(Span<const uint8_t> pubkey)
{
    return pubkey.size() == XMSS_SCHEME_PUBKEY_SIZE ? pubkey.first(xmss::PUBKEY_SIZE) : Span<const uint8_t>{};
}

Span<const uint8_t> XmssManagementPart(Span<const uint8_t> pubkey)
{
    return pubkey.size() == XMSS_SCHEME_PUBKEY_SIZE ? pubkey.last(slhdsa::PUBKEY_SIZE) : Span<const uint8_t>{};
}

bool IsWellFormedPubKey(Scheme scheme, Span<const uint8_t> pubkey)
{
    switch (scheme) {
    case Scheme::MLDSA65:
        return pubkey.size() == mldsa65::PUBKEY_SIZE;
    case Scheme::XMSS:
        return xmss::HeightFromPubKey(XmssAttestationPart(pubkey)).has_value();
    }
    return false;
}

size_t SignatureSize(Scheme scheme, Span<const uint8_t> pubkey)
{
    switch (scheme) {
    case Scheme::MLDSA65:
        return pubkey.size() == mldsa65::PUBKEY_SIZE ? mldsa65::SIG_SIZE : 0;
    case Scheme::XMSS:
        if (const auto height{xmss::HeightFromPubKey(XmssAttestationPart(pubkey))}) return xmss::SigSize(*height);
        return 0;
    }
    return 0;
}

size_t ManagementSignatureSize(Scheme scheme)
{
    switch (scheme) {
    case Scheme::MLDSA65:
        return mldsa65::SIG_SIZE;
    case Scheme::XMSS:
        return slhdsa::SIG_SIZE;
    }
    return 0;
}

} // namespace pqattest
