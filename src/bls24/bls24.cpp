// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/bls24.h>

#include <bls24/fr.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <support/cleanse.h>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <utility>
#include <vector>

#include <relic.h>

namespace bls24 {
namespace {
static_assert(FP_PRIME == 509, "RELIC is not configured for BLS24-509");
static_assert(RLC_FP_BYTES == G1_SIZE);
static_assert(sizeof(ep_st) <= G1::STORAGE_SIZE && alignof(ep_st) <= 8);
static_assert(sizeof(ep4_st) <= G2::STORAGE_SIZE && alignof(ep4_st) <= 8);
static_assert(std::is_trivially_copyable_v<ep_st> && std::is_trivially_copyable_v<ep4_st>);

constexpr uint8_t FLAG_COMPRESSED{0x80};
constexpr uint8_t FLAG_INFINITY{0x40};
constexpr uint8_t FLAG_SIGN{0x20};
constexpr uint8_t FLAG_MASK{FLAG_COMPRESSED | FLAG_INFINITY | FLAG_SIGN};

//! RELIC allocates on the stack in proportion to the number of points of a simultaneous
//! multiplication or pairing, so both are run on a bounded number of points at a time.
constexpr size_t SIM_CHUNK{8};

/**
 * RELIC keeps its curve parameters and its error state in a context, of about 258 kB, that a thread points at
 * while it uses the library. A thread has one for as long as it is inside an entry point of this file and no
 * longer: every entry point begins with a Scope, which takes a context that no thread holds, or makes one, and
 * gives it back when the outermost of the thread's scopes ends.
 *
 * So nothing has to run when a thread ends. A context that belonged to its thread would have to be released
 * there by the destructor of a thread-local object, which this project does not have (clang-tidy's
 * bitcoin-nontrivial-threadlocal; util/threadnames.cpp names the platform defect behind the rule). What a thread
 * keeps is a count, which has no destructor. A thread that never gets here has no context, and there are as many contexts as threads were in
 * here at one time. They are never released: a thread may be inside a call when the process ends.
 */
struct Contexts {
    std::mutex mutex;
    std::vector<ctx_t*> free;
    //! How many there are, held or not: `free` has room for all of them, so giving one back allocates nothing
    size_t made{0};
};

Contexts& AllContexts()
{
    static Contexts* const contexts{new Contexts};
    return *contexts;
}

//! The scopes of this thread that are open. The outermost holds the thread's context.
thread_local unsigned t_scopes{0};

class Scope
{
public:
    Scope()
    {
        if (t_scopes == 0) {
            ctx_t* ctx{nullptr};
            {
                Contexts& contexts{AllContexts()};
                const std::lock_guard lock{contexts.mutex};
                if (!contexts.free.empty()) {
                    ctx = contexts.free.back();
                    contexts.free.pop_back();
                } else {
                    contexts.free.reserve(contexts.made + 1);
                    ++contexts.made;
                }
            }
            if (ctx != nullptr) {
                core_set(ctx);
            } else {
                auto made{std::make_unique<ctx_t>()};
                core_set(made.get());
                const bool ok{core_init() == RLC_OK && ep_param_set_any_pairf() == RLC_OK &&
                              ep_param_get() == B24_P509 && ep_curve_embed() == 24};
                // Without the curve nothing below is defined
                assert(ok);
                (void)made.release();
            }
        }
        // Counted once the thread has its context: what throws above leaves the thread without a scope
        ++t_scopes;
        // An error that an earlier call left is not this one's
        (void)err_get_code();
    }
    ~Scope()
    {
        if (--t_scopes != 0) return;
        ctx_t* const ctx{core_get()};
        core_set(nullptr);
        Contexts& contexts{AllContexts()};
        const std::lock_guard lock{contexts.mutex};
        contexts.free.push_back(ctx);
    }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
};

//! Whether RELIC reported no error since the scope began or since this was last asked. Clears the error.
bool Ok() { return err_get_code() == RLC_OK; }

ep_st* P(G1& point) { return std::launder(reinterpret_cast<ep_st*>(point.Data())); }
const ep_st* P(const G1& point) { return std::launder(reinterpret_cast<const ep_st*>(point.Data())); }
ep4_st* P(G2& point) { return std::launder(reinterpret_cast<ep4_st*>(point.Data())); }
const ep4_st* P(const G2& point) { return std::launder(reinterpret_cast<const ep4_st*>(point.Data())); }

//! A number of RELIC that is wiped when it goes out of scope, as it may hold a secret
class Number
{
    bn_t m_value;

public:
    Number()
    {
        bn_null(m_value);
        bn_new(m_value);
    }
    explicit Number(const uint8_t* scalar) : Number() { bn_read_bin(m_value, scalar, SCALAR_SIZE); }
    explicit Number(const uint256& id) : Number() { bn_read_bin(m_value, id.begin(), id.size()); }
    ~Number() { memory_cleanse(m_value, sizeof(m_value)); }
    Number(const Number&) = delete;
    Number& operator=(const Number&) = delete;

    bn_st* get() { return m_value; }
    const bn_st* get() const { return m_value; }
    void Write(uint8_t* out) const { bn_write_bin(out, SCALAR_SIZE, m_value); }
};

void Order(bn_t order) { ep_curve_get_ord(order); }

//! out = a * b modulo the group order
void MulMod(Number& out, const Number& a, const Number& b, const Number& order)
{
    bn_mul(out.get(), a.get(), b.get());
    bn_mod(out.get(), out.get(), order.get());
}

void AddMod(Number& out, const Number& a, const Number& b, const Number& order)
{
    bn_add(out.get(), a.get(), b.get());
    bn_mod(out.get(), out.get(), order.get());
}

void SubMod(Number& out, const Number& a, const Number& b, const Number& order)
{
    bn_sub(out.get(), a.get(), b.get());
    bn_mod(out.get(), out.get(), order.get());
}

static_assert(fr::BYTES == SCALAR_SIZE);

//! The three flag bits of an encoding, or no value when they are no valid combination
bool ReadFlags(Span<const uint8_t> bytes, bool& infinity, bool& sign)
{
    const uint8_t flags{static_cast<uint8_t>(bytes[0] & FLAG_MASK)};
    if (!(flags & FLAG_COMPRESSED)) return false;
    infinity = flags & FLAG_INFINITY;
    sign = flags & FLAG_SIGN;
    if (infinity) {
        if (sign || (bytes[0] & ~FLAG_MASK) != 0) return false;
        return std::all_of(bytes.begin() + 1, bytes.end(), [](uint8_t b) { return b == 0; });
    }
    return true;
}

template <size_t SIZE>
std::array<uint8_t, SIZE + 1> ToRelic(Span<const uint8_t> bytes, bool sign)
{
    // RELIC's compressed form: a byte that is 2 or 3 with the sign, then the abscissa
    std::array<uint8_t, SIZE + 1> relic;
    relic[0] = sign ? 3 : 2;
    std::memcpy(relic.data() + 1, bytes.data(), SIZE);
    relic[1] &= ~FLAG_MASK;
    return relic;
}

bool DecodeCurvePoint(G1& out, Span<const uint8_t> bytes, bool& infinity)
{
    out = G1{};
    bool sign;
    if (bytes.size() != G1_SIZE || !ReadFlags(bytes, infinity, sign)) return false;
    if (infinity) return true;
    const auto relic{ToRelic<G1_SIZE>(bytes, sign)};
    // RELIC rejects an abscissa that is not below the modulus or is that of no point
    if (ep_read_bin(P(out), relic.data(), relic.size()) != RLC_OK || !Ok() || ep_is_infty(P(out))) {
        out = G1{};
        return false;
    }
    return true;
}

bool DecodeCurvePoint(G2& out, Span<const uint8_t> bytes, bool& infinity)
{
    out = G2{};
    bool sign;
    if (bytes.size() != G2_SIZE || !ReadFlags(bytes, infinity, sign)) return false;
    if (infinity) return true;
    const auto relic{ToRelic<G2_SIZE>(bytes, sign)};
    if (ep4_read_bin(P(out), relic.data(), relic.size()) != RLC_OK || !Ok() || ep4_is_infty(P(out))) {
        out = G2{};
        return false;
    }
    return true;
}

G2 NegativeGenerator()
{
    G2 generator;
    ep4_curve_get_gen(P(generator));
    ep4_neg(P(generator), P(generator));
    return generator;
}

//! The lines of the pairing's loop at one point of G2, with which a pairing does no arithmetic in G2
struct PairingLines {
    fp4_t lines[RLC_PP_TABLE_K24];
};

//! The lines at the negated generator of G2, the second point of every verification
const PairingLines& NegativeGeneratorLines()
{
    static const std::unique_ptr<const PairingLines> table{[] {
        auto lines{std::make_unique<PairingLines>()};
        pp_map_pre_k24(lines->lines, P(NegativeGenerator()));
        assert(Ok());
        return lines;
    }()};
    return *table;
}

/**
 * Whether e(g1[0], -g2) times the product of the pairings e(g1[i + 1], g2[i]) is one, for the
 * generator g2. Runs the pairs a few at a time and multiplies the results, at the price of one
 * final exponentiation per run.
 */
bool PairingProductIsOne(const std::vector<ep_st>& g1, const std::vector<ep4_st>& g2)
{
    assert(g1.size() == g2.size() + 1);
    const fp4_t* generator_lines[]{NegativeGeneratorLines().lines};
    fp24_t product, part;
    fp24_null(product);
    fp24_null(part);
    fp24_new(product);
    fp24_new(part);
    fp24_set_dig(product, 1);
    for (size_t done{0}; done < g2.size(); done += SIM_CHUNK) {
        const size_t count{std::min(SIM_CHUNK, g2.size() - done)};
        // An array of one-element arrays, which is what RELIC's point types are
        const auto points_g1{reinterpret_cast<const ep_t*>(g1.data() + 1 + done)};
        const auto points_g2{reinterpret_cast<const ep4_t*>(g2.data() + done)};
        if (done == 0) {
            pp_map_sim_fix_k24(part, points_g1, points_g2, static_cast<int>(count),
                               reinterpret_cast<const ep_t*>(g1.data()), generator_lines, 1);
        } else {
            pp_map_sim_oatep_k24(part, points_g1, points_g2, static_cast<int>(count));
        }
        fp24_mul(product, product, part);
    }
    const bool one{fp24_cmp_dig(product, 1) == RLC_EQ};
    return Ok() && one;
}

//! Bytes of RELIC numbers, one per factor, as its simultaneous multiplications take them
std::vector<bn_st> Numbers(Span<const Scalar> factors)
{
    std::vector<bn_st> numbers(factors.size());
    for (size_t i{0}; i < factors.size(); i++) {
        bn_null(&numbers[i]);
        bn_new(&numbers[i]);
        bn_read_bin(&numbers[i], factors[i].data(), factors[i].size());
    }
    return numbers;
}

/**
 * The sum of more than a handful of points of G2, each times its factor, in variable time.
 *
 * This is the method of RELIC's ep4_mul_sim_lot for many points, step for step: every factor is
 * split along the endomorphism into eight short ones, every point goes with its seven images,
 * and the short factors are summed by the bucket method, most significant digit first. RELIC
 * takes the digits and the images from the stack, about ten kilobytes per point, which the stack
 * of a worker thread does not have for the verification vector of a large quorum. Here they are
 * on the heap, so the whole vector is summed at once: split into small groups, as it would have
 * to be for the stack, the same sum costs more than twice the additions.
 */
G2 BucketSum(Span<const G2* const> points, const std::vector<bn_st>& factors)
{
    constexpr int SUBSCALARS{8};
    const size_t n{points.size()};
    const size_t len{RLC_FP_BITS + 1};
    // The digits of bn_rec_naf fit in int8_t only up to a width of 8
    const int width{std::clamp(static_cast<int>(util_bits_dig(n)) - 2, 2, 8)};
    std::vector<int8_t> digits(SUBSCALARS * n * len);
    std::vector<ep4_st> images(SUBSCALARS * n);
    std::vector<ep4_st> buckets(size_t{1} << (width - 2));

    Number order, base;
    Order(order.get());
    ep_curve_frbase(base.get());
    bn_t parts[SUBSCALARS];
    for (auto& part : parts) {
        bn_null(part);
        bn_new(part);
    }
    size_t longest{0};
    for (size_t i{0}; i < n; i++) {
        ep4_st* image{&images[SUBSCALARS * i]};
        ep4_norm(image, P(*points[i]));
        for (int j{1}; j < SUBSCALARS; j++) {
            ep4_psi(image + j, image + j - 1);
        }
        bn_mod(parts[0], &factors[i], order.get());
        bn_rec_frb(parts, SUBSCALARS, parts[0], base.get(), order.get(), ep_curve_get_rec(), ep_curve_is_pairf() == EP_BN);
        for (int j{0}; j < SUBSCALARS; j++) {
            int8_t* naf{&digits[(SUBSCALARS * i + j) * len]};
            size_t length{len};
            bn_rec_naf(naf, &length, parts[j], width);
            if (bn_sign(parts[j]) == RLC_NEG) {
                for (size_t digit{0}; digit < length; digit++) {
                    naf[digit] = -naf[digit];
                }
            }
            longest = std::max(longest, length);
        }
    }
    // The endomorphism may return projective points
    ep4_norm_sim(reinterpret_cast<ep4_t*>(images.data()), reinterpret_cast<const ep4_t*>(images.data()),
                 static_cast<int>(images.size()));

    ep4_st sum, term, running, total;
    ep4_set_infty(&sum);
    for (ep4_st& bucket : buckets) {
        ep4_set_infty(&bucket);
    }
    for (size_t bits_left{longest}; bits_left > 0; bits_left--) {
        const size_t bit{bits_left - 1};
        for (size_t i{0}; i < images.size(); i++) {
            int8_t digit{digits[i * len + bit]};
            if (digit == 0) continue;
            ep4_copy(&term, &images[i]);
            if (digit < 0) {
                digit = -digit;
                ep4_neg(&term, &term);
            }
            ep4_add(&buckets[digit / 2], &buckets[digit / 2], &term);
        }
        // Bucket d holds what goes times 2d + 1
        ep4_set_infty(&running);
        ep4_set_infty(&total);
        for (size_t buckets_left{buckets.size()}; buckets_left > 0; buckets_left--) {
            const size_t d{buckets_left - 1};
            ep4_add(&running, &running, &buckets[d]);
            if (d == 0) ep4_dbl(&total, &total);
            ep4_add(&total, &total, &running);
            ep4_set_infty(&buckets[d]);
        }
        ep4_dbl(&sum, &sum);
        ep4_add(&sum, &sum, &total);
    }
    G2 result;
    ep4_norm(P(result), &sum);
    return result;
}

Scalar ToScalar(const Number& number)
{
    Scalar scalar;
    number.Write(scalar.data());
    return scalar;
}
} // namespace

static std::atomic<bool> g_enabled{false};
static thread_local int t_without_curve{0};
bool Enabled() { return t_without_curve == 0 && g_enabled.load(std::memory_order_relaxed); }
void SetEnabled(bool enabled) { g_enabled.store(enabled, std::memory_order_relaxed); }
WithoutCurve::WithoutCurve() { ++t_without_curve; }
WithoutCurve::~WithoutCurve() { --t_without_curve; }

G1::G1()
{
    const Scope scope;
    m_data.fill(0);
    ep_set_infty(P(*this));
}

bool G1::IsInfinity() const
{
    const Scope scope;
    return ep_is_infty(P(*this));
}

bool G1::operator==(const G1& other) const
{
    const Scope scope;
    return ep_cmp(P(*this), P(other)) == RLC_EQ;
}

bool G1::Decode(Span<const uint8_t> bytes)
{
    if (!Enabled()) return false;
    const Scope scope;
    bool infinity;
    if (!DecodeCurvePoint(*this, bytes, infinity)) return false;
    if (infinity) return true;
    if (!g1_is_valid(P(*this)) || !Ok()) {
        *this = G1{};
        return false;
    }
    return true;
}

void G1::Encode(uint8_t* out) const
{
    const Scope scope;
    std::memset(out, 0, G1_SIZE);
    if (IsInfinity()) {
        out[0] = FLAG_COMPRESSED | FLAG_INFINITY;
        return;
    }
    std::array<uint8_t, G1_SIZE + 1> relic;
    ep_write_bin(relic.data(), relic.size(), P(*this), 1);
    std::memcpy(out, relic.data() + 1, G1_SIZE);
    out[0] |= FLAG_COMPRESSED | (relic[0] == 3 ? FLAG_SIGN : 0);
}

void G1::Add(const G1& other)
{
    const Scope scope;
    ep_add(P(*this), P(*this), P(other));
}

void G1::Sub(const G1& other)
{
    const Scope scope;
    ep_sub(P(*this), P(*this), P(other));
}

void G1::Mul(const uint8_t* scalar)
{
    const Scope scope;
    const Number k{scalar};
    ep_mul(P(*this), P(*this), k.get());
}

G2::G2()
{
    const Scope scope;
    m_data.fill(0);
    ep4_set_infty(P(*this));
}

bool G2::IsInfinity() const
{
    const Scope scope;
    return ep4_is_infty(P(*this));
}

bool G2::operator==(const G2& other) const
{
    const Scope scope;
    return ep4_cmp(P(*this), P(other)) == RLC_EQ;
}

bool G2::Decode(Span<const uint8_t> bytes)
{
    if (!Enabled()) return false;
    const Scope scope;
    bool infinity;
    if (!DecodeCurvePoint(*this, bytes, infinity)) return false;
    if (infinity) return true;
    if (!g2_is_valid(P(*this)) || !Ok()) {
        *this = G2{};
        return false;
    }
    return true;
}

void G2::Encode(uint8_t* out) const
{
    const Scope scope;
    std::memset(out, 0, G2_SIZE);
    if (IsInfinity()) {
        out[0] = FLAG_COMPRESSED | FLAG_INFINITY;
        return;
    }
    std::array<uint8_t, G2_SIZE + 1> relic;
    ep4_write_bin(relic.data(), relic.size(), P(*this), 1);
    std::memcpy(out, relic.data() + 1, G2_SIZE);
    out[0] |= FLAG_COMPRESSED | (relic[0] == 3 ? FLAG_SIGN : 0);
}

void G2::Add(const G2& other)
{
    const Scope scope;
    ep4_add(P(*this), P(*this), P(other));
}

void G2::Mul(const uint8_t* scalar)
{
    const Scope scope;
    const Number k{scalar};
    ep4_mul(P(*this), P(*this), k.get());
}

void G2::MulSecret(const uint8_t* scalar)
{
    const Scope scope;
    const Number k{scalar};
    ep4_mul_lwreg(P(*this), P(*this), k.get());
}

bool IsSecretScalar(const uint8_t* scalar)
{
    const Scope scope;
    const Number k{scalar};
    Number order;
    Order(order.get());
    return !bn_is_zero(k.get()) && bn_cmp(k.get(), order.get()) == RLC_LT;
}

void ScalarAdd(uint8_t* out, const uint8_t* a, const uint8_t* b) { fr::Native::AddBytes(out, a, b); }

bool SecretKeyShare(uint8_t* out, Span<const uint8_t* const> coefficients, const uint256& id)
{
    // The share of id zero is the secret itself
    if (coefficients.empty() || id.IsNull()) return false;
    fr::Native::Evaluate(out, coefficients.data(), coefficients.size(), id.begin(), id.size());
    return true;
}

G2 PublicKeyOf(const uint8_t* secret)
{
    const Scope scope;
    G2 pk;
    ep4_curve_get_gen(P(pk));
    pk.MulSecret(secret);
    return pk;
}

G1 HashToG1(Span<const uint8_t> message, std::string_view dst)
{
    const Scope scope;
    G1 point;
    ep_map_dst(P(point), message.data(), message.size(), reinterpret_cast<const uint8_t*>(dst.data()), dst.size());
    // The mapping has no failing input
    assert(Ok());
    return point;
}

G1 Sign(const uint8_t* secret, const uint256& hash)
{
    const Scope scope;
    G1 sig{HashToG1(hash, SIG_DST)};
    const Number k{secret};
    ep_mul_lwreg(P(sig), P(sig), k.get());
    return sig;
}

//! What a proof of possession signs: the encoding of the key, then the context
static std::vector<uint8_t> PossessionMessage(const G2& pk, Span<const uint8_t> context)
{
    std::vector<uint8_t> message(G2_SIZE + context.size());
    pk.Encode(message.data());
    std::copy(context.begin(), context.end(), message.begin() + G2_SIZE);
    return message;
}

G1 ProvePossession(const uint8_t* secret, Span<const uint8_t> context)
{
    const Scope scope;
    G1 proof{HashToG1(PossessionMessage(PublicKeyOf(secret), context), POP_DST)};
    const Number k{secret};
    ep_mul_lwreg(P(proof), P(proof), k.get());
    return proof;
}

bool Verify(const G2& pk, const uint256& hash, const G1& sig)
{
    const G2* const pks[]{&pk};
    return VerifyAggregated(pks, Span{&hash, 1}, sig);
}

bool VerifyAggregated(Span<const G2* const> pks, Span<const uint256> hashes, const G1& sig)
{
    const Scope scope;
    if (pks.empty() || pks.size() != hashes.size() || sig.IsInfinity()) return false;

    // 1 == e(sig, -g2) * prod e(H(hash_i), pk_i)
    std::vector<ep_st> g1(pks.size() + 1);
    std::vector<ep4_st> g2(pks.size());
    g1[0] = *P(sig);
    for (size_t i{0}; i < pks.size(); i++) {
        if (pks[i]->IsInfinity()) return false;
        g1[i + 1] = *P(HashToG1(hashes[i], SIG_DST));
        g2[i] = *P(*pks[i]);
    }
    return PairingProductIsOne(g1, g2);
}

bool VerifyPossession(const G2& pk, const G1& proof, Span<const uint8_t> context)
{
    const Scope scope;
    if (pk.IsInfinity() || proof.IsInfinity()) return false;
    return PairingProductIsOne({*P(proof), *P(HashToG1(PossessionMessage(pk, context), POP_DST))}, {*P(pk)});
}

G1 WeightedSum(Span<const G1* const> points, Span<const Scalar> factors)
{
    const Scope scope;
    assert(points.size() == factors.size());
    std::vector<bn_st> numbers{Numbers(factors)};
    G1 sum;
    for (size_t done{0}; done < points.size(); done += SIM_CHUNK) {
        const size_t count{std::min(SIM_CHUNK, points.size() - done)};
        std::array<ep_st, SIM_CHUNK> chunk;
        for (size_t i{0}; i < count; i++) {
            chunk[i] = *P(*points[done + i]);
        }
        G1 part;
        ep_mul_sim_lot(P(part), reinterpret_cast<const ep_t*>(chunk.data()),
                       reinterpret_cast<const bn_t*>(numbers.data() + done), static_cast<int>(count));
        ep_add(P(sum), P(sum), P(part));
    }
    return sum;
}

G2 WeightedSum(Span<const G2* const> points, Span<const Scalar> factors)
{
    const Scope scope;
    assert(points.size() == factors.size());
    std::vector<bn_st> numbers{Numbers(factors)};
    // RELIC changes its method at this number of points, to the one that BucketSum is
    if (points.size() > 10) return BucketSum(points, numbers);
    G2 sum;
    for (size_t done{0}; done < points.size(); done += SIM_CHUNK) {
        const size_t count{std::min(SIM_CHUNK, points.size() - done)};
        std::array<ep4_st, SIM_CHUNK> chunk;
        for (size_t i{0}; i < count; i++) {
            chunk[i] = *P(*points[done + i]);
        }
        G2 part;
        ep4_mul_sim_lot(P(part), reinterpret_cast<const ep4_t*>(chunk.data()),
                        reinterpret_cast<const bn_t*>(numbers.data() + done), count);
        ep4_add(P(sum), P(sum), P(part));
    }
    return sum;
}

bool PublicKeyShare(G2& out, Span<const G2* const> coefficients, const uint256& id)
{
    const Scope scope;
    // No member has id zero: its share would be the quorum key
    if (coefficients.empty() || id.IsNull()) return false;
    // Every coefficient times a power of the id
    const Number x{id};
    Number order, power;
    Order(order.get());
    bn_set_dig(power.get(), 1);
    std::vector<Scalar> powers;
    powers.reserve(coefficients.size());
    for (size_t i{0}; i < coefficients.size(); i++) {
        powers.push_back(ToScalar(power));
        MulMod(power, power, x, order);
    }
    if (!Ok()) return false;
    out = WeightedSum(coefficients, powers);
    return Ok();
}

bool Recover(G1& out, Span<const G1* const> shares, Span<const uint256> ids)
{
    const Scope scope;
    if (shares.empty() || shares.size() != ids.size()) return false;

    Number order;
    Order(order.get());

    // Lagrange interpolation at zero. The share of x_i is weighted by
    //   prod_{j != i} x_j / (x_j - x_i) = (prod_j x_j) / (x_i * prod_{j != i} (x_j - x_i))
    Number numerator;
    bn_set_dig(numerator.get(), 1);
    for (const uint256& id : ids) {
        MulMod(numerator, numerator, Number{id}, order);
    }
    if (bn_is_zero(numerator.get())) return false;

    std::vector<Scalar> weights;
    weights.reserve(ids.size());
    for (size_t i{0}; i < ids.size(); i++) {
        const Number xi{ids[i]};
        Number denominator;
        bn_copy(denominator.get(), xi.get());
        for (size_t j{0}; j < ids.size(); j++) {
            if (j == i) continue;
            Number difference;
            SubMod(difference, Number{ids[j]}, xi, order);
            // two shares of the same id
            if (bn_is_zero(difference.get())) return false;
            MulMod(denominator, denominator, difference, order);
        }
        Number weight;
        bn_mod_inv(weight.get(), denominator.get(), order.get());
        MulMod(weight, weight, numerator, order);
        weights.push_back(ToScalar(weight));
    }
    if (!Ok()) return false;
    out = WeightedSum(shares, weights);
    return Ok();
}

bool RevealedSharesFactors(std::vector<Scalar>& out, size_t coefficients, Span<const uint256> ids,
                           Span<const Scalar> shares, Span<const Scalar> weights)
{
    const Scope scope;
    out.clear();
    if (coefficients == 0 || ids.empty() || ids.size() != shares.size() || ids.size() != weights.size()) return false;
    Number order;
    Order(order.get());

    std::vector<Number> factors(coefficients);
    for (Number& factor : factors) {
        bn_zero(factor.get());
    }
    Number share_sum, product;
    bn_zero(share_sum.get());
    for (size_t i{0}; i < ids.size(); i++) {
        if (ids[i].IsNull() || !IsSecretScalar(shares[i].data())) return false;
        const Number x{ids[i]};
        const Number weight{weights[i].data()};
        MulMod(product, weight, Number{shares[i].data()}, order);
        AddMod(share_sum, share_sum, product, order);
        // The weight times the powers of the id
        Number term;
        bn_mod(term.get(), weight.get(), order.get());
        for (size_t j{0}; j < coefficients; j++) {
            AddMod(factors[j], factors[j], term, order);
            if (j + 1 < coefficients) MulMod(term, term, x, order);
        }
    }
    SubMod(share_sum, order, share_sum, order);
    if (!Ok()) return false;
    out.reserve(coefficients + 1);
    for (const Number& factor : factors) {
        out.push_back(ToScalar(factor));
    }
    out.push_back(ToScalar(share_sum));
    return true;
}

G2 GeneratorOfG2()
{
    const Scope scope;
    G2 generator;
    ep4_curve_get_gen(P(generator));
    return generator;
}

Scalar ScalarFromId(const uint256& id)
{
    Scalar scalar{};
    std::memcpy(scalar.data() + SCALAR_SIZE - id.size(), id.begin(), id.size());
    return scalar;
}

bool InSubgroupByOrder(const G1& point)
{
    const Scope scope;
    if (point.IsInfinity() || !ep_on_curve(P(point))) return false;
    Number order;
    Order(order.get());
    G1 product;
    ep_mul_basic(P(product), P(point), order.get());
    return Ok() && product.IsInfinity();
}

bool InSubgroupByOrder(const G2& point)
{
    const Scope scope;
    if (point.IsInfinity() || !ep4_on_curve(P(point))) return false;
    Number order;
    Order(order.get());
    G2 product;
    ep4_mul_basic(P(product), P(point), order.get());
    return Ok() && product.IsInfinity();
}

bool DecodeAnyCurvePoint(G1& out, Span<const uint8_t> bytes)
{
    const Scope scope;
    bool infinity;
    return DecodeCurvePoint(out, bytes, infinity);
}

bool DecodeAnyCurvePoint(G2& out, Span<const uint8_t> bytes)
{
    const Scope scope;
    bool infinity;
    return DecodeCurvePoint(out, bytes, infinity);
}

Scalar GroupOrder()
{
    const Scope scope;
    Number order;
    Order(order.get());
    return ToScalar(order);
}
} // namespace bls24
