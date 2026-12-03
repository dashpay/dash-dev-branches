// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/bls24.h>

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <support/cleanse.h>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <utility>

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

//! The context of one thread, released when the thread ends
struct ThreadContext {
    std::unique_ptr<ctx_t> ctx;
    ~ThreadContext()
    {
        if (ctx) core_clean();
    }
};

/**
 * RELIC keeps its curve parameters and its error state in a context of the thread, of about
 * 258 kB. Every entry point of this file goes through here first, which gives the thread a
 * context when it has none and clears a stale error. A thread that never gets here has none.
 */
void Enter()
{
    thread_local ThreadContext context;
    if (!context.ctx) {
        auto ctx{std::make_unique<ctx_t>()};
        core_set(ctx.get());
        const bool ok{core_init() == RLC_OK && ep_param_set_any_pairf() == RLC_OK && ep_param_get() == B24_P509 &&
                      ep_curve_embed() == 24};
        // Without the curve nothing below is defined
        assert(ok);
        context.ctx = std::move(ctx);
    }
    (void)err_get_code();
}

//! Whether RELIC reported no error since Enter(). Clears the error.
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

void SubMod(Number& out, const Number& a, const Number& b, const Number& order)
{
    bn_sub(out.get(), a.get(), b.get());
    bn_mod(out.get(), out.get(), order.get());
}

/**
 * Numbers modulo the group order in seven 64-bit words, least significant first, for the
 * arithmetic on secrets: the polynomial a secret share is a value of, and the sum of secret
 * keys. Every operation runs the same instructions on the same number of words whatever the
 * values are. RELIC's multiple precision numbers do not: they shorten themselves to the value
 * they hold, and its multiplication and reduction take time by it.
 */
namespace fr {
constexpr size_t WORDS{7};
using Element = std::array<uint64_t, WORDS>;
__extension__ using uint128 = unsigned __int128;

//! The group order
constexpr Element ORDER{0x7c943998457fe001ULL, 0xbc647746ae3ecb62ULL, 0x07ff7c311a80d7caULL, 0xc9e193b724ed58b9ULL, 0xb5b6f3ebd1e08c94ULL, 0xfff870ff91ce195dULL, 0x000000000100000fULL};
//! -1 / ORDER modulo 2^64
constexpr uint64_t NEGATIVE_INVERSE{0xbb4e0a78417fdfffULL};
//! 2^896 modulo ORDER: a number times this, in Montgomery's sense, is the number times 2^448
constexpr Element R_SQUARED{0x6e76e5452cb7044fULL, 0x507b8d4a5770d26aULL, 0x4bde25cb8fe30cdbULL, 0x89888fa46a70f530ULL, 0x4a98eb9c5c148436ULL, 0x539b779ac0ecae42ULL, 0x00000000006c226eULL};

//! a - ORDER if that is not negative or carry is set, else a
Element Reduced(const Element& a, uint64_t carry)
{
    Element difference;
    uint64_t borrow{0};
    for (size_t i{0}; i < WORDS; i++) {
        // 2^64 more than the difference, so that it is never below zero
        const uint128 d{(uint128{1} << 64) + a[i] - ORDER[i] - borrow};
        difference[i] = static_cast<uint64_t>(d);
        borrow = 1 - static_cast<uint64_t>(d >> 64);
    }
    // All ones to take the difference, all zeros to keep a
    const uint64_t take{((carry | (borrow ^ 1)) & 1) * std::numeric_limits<uint64_t>::max()};
    Element out;
    for (size_t i{0}; i < WORDS; i++) {
        out[i] = (difference[i] & take) | (a[i] & ~take);
    }
    return out;
}

//! a + b modulo ORDER, for a and b below ORDER
Element Add(const Element& a, const Element& b)
{
    Element sum;
    uint64_t carry{0};
    for (size_t i{0}; i < WORDS; i++) {
        const uint128 s{uint128{a[i]} + b[i] + carry};
        sum[i] = static_cast<uint64_t>(s);
        carry = static_cast<uint64_t>(s >> 64);
    }
    return Reduced(sum, carry);
}

//! a * b / 2^448 modulo ORDER (Montgomery's multiplication, word by word), for a * b below
//! ORDER * 2^448
Element MontgomeryMul(const Element& a, const Element& b)
{
    std::array<uint64_t, WORDS + 2> t{};
    for (size_t i{0}; i < WORDS; i++) {
        uint64_t carry{0};
        for (size_t j{0}; j < WORDS; j++) {
            const uint128 p{uint128{a[j]} * b[i] + t[j] + carry};
            t[j] = static_cast<uint64_t>(p);
            carry = static_cast<uint64_t>(p >> 64);
        }
        uint128 top{uint128{t[WORDS]} + carry};
        t[WORDS] = static_cast<uint64_t>(top);
        t[WORDS + 1] = static_cast<uint64_t>(top >> 64);

        const uint64_t m{static_cast<uint64_t>(uint128{t[0]} * NEGATIVE_INVERSE)};
        uint128 p{uint128{m} * ORDER[0] + t[0]};
        carry = static_cast<uint64_t>(p >> 64);
        for (size_t j{1}; j < WORDS; j++) {
            p = uint128{m} * ORDER[j] + t[j] + carry;
            t[j - 1] = static_cast<uint64_t>(p);
            carry = static_cast<uint64_t>(p >> 64);
        }
        top = uint128{t[WORDS]} + carry;
        t[WORDS - 1] = static_cast<uint64_t>(top);
        t[WORDS] = t[WORDS + 1] + static_cast<uint64_t>(top >> 64);
    }
    Element out;
    std::copy(t.begin(), t.begin() + WORDS, out.begin());
    out = Reduced(out, t[WORDS]);
    memory_cleanse(t.data(), sizeof(t));
    return out;
}

//! The number times 2^448: the form in which one factor of MontgomeryMul gives a plain product
Element ToMontgomery(const Element& a) { return MontgomeryMul(a, R_SQUARED); }

//! The number of the bytes, big-endian, modulo ORDER. `size` is public; the value need not be
//! below ORDER.
Element Load(const uint8_t* bytes, size_t size)
{
    Element raw{};
    for (size_t i{0}; i < size; i++) {
        const size_t bit{8 * (size - 1 - i)};
        raw[bit / 64] |= uint64_t{bytes[i]} << (bit % 64);
    }
    // Times 2^448 and then by one: reduced on the way, whatever the value
    Element one{};
    one[0] = 1;
    const Element out{MontgomeryMul(ToMontgomery(raw), one)};
    memory_cleanse(raw.data(), sizeof(raw));
    return out;
}

void Store(uint8_t* out, const Element& a)
{
    for (size_t i{0}; i < SCALAR_SIZE; i++) {
        const size_t bit{8 * (SCALAR_SIZE - 1 - i)};
        out[i] = static_cast<uint8_t>(a[bit / 64] >> (bit % 64));
    }
}
} // namespace fr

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
bool Enabled() { return g_enabled.load(std::memory_order_relaxed); }
void SetEnabled(bool enabled) { g_enabled.store(enabled, std::memory_order_relaxed); }

G1::G1()
{
    Enter();
    m_data.fill(0);
    ep_set_infty(P(*this));
}

bool G1::IsInfinity() const
{
    Enter();
    return ep_is_infty(P(*this));
}

bool G1::operator==(const G1& other) const
{
    Enter();
    return ep_cmp(P(*this), P(other)) == RLC_EQ;
}

bool G1::Decode(Span<const uint8_t> bytes)
{
    if (!Enabled()) return false;
    Enter();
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
    Enter();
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
    Enter();
    ep_add(P(*this), P(*this), P(other));
}

void G1::Sub(const G1& other)
{
    Enter();
    ep_sub(P(*this), P(*this), P(other));
}

void G1::Mul(const uint8_t* scalar)
{
    Enter();
    const Number k{scalar};
    ep_mul(P(*this), P(*this), k.get());
}

G2::G2()
{
    Enter();
    m_data.fill(0);
    ep4_set_infty(P(*this));
}

bool G2::IsInfinity() const
{
    Enter();
    return ep4_is_infty(P(*this));
}

bool G2::operator==(const G2& other) const
{
    Enter();
    return ep4_cmp(P(*this), P(other)) == RLC_EQ;
}

bool G2::Decode(Span<const uint8_t> bytes)
{
    if (!Enabled()) return false;
    Enter();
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
    Enter();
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
    Enter();
    ep4_add(P(*this), P(*this), P(other));
}

void G2::Mul(const uint8_t* scalar)
{
    Enter();
    const Number k{scalar};
    ep4_mul(P(*this), P(*this), k.get());
}

void G2::MulSecret(const uint8_t* scalar)
{
    Enter();
    const Number k{scalar};
    ep4_mul_lwreg(P(*this), P(*this), k.get());
}

bool IsSecretScalar(const uint8_t* scalar)
{
    Enter();
    const Number k{scalar};
    Number order;
    Order(order.get());
    return !bn_is_zero(k.get()) && bn_cmp(k.get(), order.get()) == RLC_LT;
}

void ScalarAdd(uint8_t* out, const uint8_t* a, const uint8_t* b)
{
    fr::Element x{fr::Load(a, SCALAR_SIZE)}, y{fr::Load(b, SCALAR_SIZE)};
    fr::Element sum{fr::Add(x, y)};
    fr::Store(out, sum);
    memory_cleanse(x.data(), sizeof(x));
    memory_cleanse(y.data(), sizeof(y));
    memory_cleanse(sum.data(), sizeof(sum));
}

bool SecretKeyShare(uint8_t* out, Span<const uint8_t* const> coefficients, const uint256& id)
{
    Enter();
    // The share of id zero is the secret itself
    if (coefficients.empty() || id.IsNull()) return false;
    // Horner's method, in words of fixed width: the coefficients and what is summed are secret
    const fr::Element x{fr::ToMontgomery(fr::Load(id.begin(), id.size()))};
    fr::Element y{fr::Load(coefficients.back(), SCALAR_SIZE)};
    for (size_t i{coefficients.size() - 1}; i > 0; --i) {
        fr::Element coefficient{fr::Load(coefficients[i - 1], SCALAR_SIZE)};
        y = fr::Add(fr::MontgomeryMul(y, x), coefficient);
        memory_cleanse(coefficient.data(), sizeof(coefficient));
    }
    fr::Store(out, y);
    memory_cleanse(y.data(), sizeof(y));
    return true;
}

G2 PublicKeyOf(const uint8_t* secret)
{
    Enter();
    G2 pk;
    ep4_curve_get_gen(P(pk));
    pk.MulSecret(secret);
    return pk;
}

G1 HashToG1(Span<const uint8_t> message, std::string_view dst)
{
    Enter();
    G1 point;
    ep_map_dst(P(point), message.data(), message.size(), reinterpret_cast<const uint8_t*>(dst.data()), dst.size());
    // The mapping has no failing input
    assert(Ok());
    return point;
}

G1 Sign(const uint8_t* secret, const uint256& hash)
{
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
    Enter();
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
    Enter();
    if (pk.IsInfinity() || proof.IsInfinity()) return false;
    return PairingProductIsOne({*P(proof), *P(HashToG1(PossessionMessage(pk, context), POP_DST))}, {*P(pk)});
}

G1 WeightedSum(Span<const G1* const> points, Span<const Scalar> factors)
{
    Enter();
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
    Enter();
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
    Enter();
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
    Enter();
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

std::vector<Scalar> SecureAggregationFactors(Span<const G2* const> pks)
{
    using Encoded = std::array<uint8_t, G2_SIZE>;
    std::vector<std::pair<Encoded, size_t>> sorted;
    sorted.reserve(pks.size());
    for (size_t i{0}; i < pks.size(); i++) {
        sorted.emplace_back(Encoded{}, i);
        pks[i]->Encode(sorted.back().first.data());
    }
    std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) { return a.first < b.first; });

    CSHA256 hasher;
    for (const auto& [bytes, _] : sorted) {
        hasher.Write(bytes.data(), bytes.size());
    }
    std::array<uint8_t, 4 + CSHA256::OUTPUT_SIZE> preimage;
    hasher.Finalize(preimage.data() + 4);

    std::vector<Scalar> factors(pks.size());
    for (size_t i{0}; i < sorted.size(); i++) {
        WriteBE32(preimage.data(), i);
        Scalar& factor{factors[sorted[i].second]};
        factor.fill(0);
        CSHA256().Write(preimage.data(), preimage.size()).Finalize(factor.data() + SCALAR_SIZE - CSHA256::OUTPUT_SIZE);
    }
    return factors;
}

Scalar ScalarFromId(const uint256& id)
{
    Scalar scalar{};
    std::memcpy(scalar.data() + SCALAR_SIZE - id.size(), id.begin(), id.size());
    return scalar;
}

bool InSubgroupByOrder(const G1& point)
{
    Enter();
    if (point.IsInfinity() || !ep_on_curve(P(point))) return false;
    Number order;
    Order(order.get());
    G1 product;
    ep_mul_basic(P(product), P(point), order.get());
    return Ok() && product.IsInfinity();
}

bool InSubgroupByOrder(const G2& point)
{
    Enter();
    if (point.IsInfinity() || !ep4_on_curve(P(point))) return false;
    Number order;
    Order(order.get());
    G2 product;
    ep4_mul_basic(P(product), P(point), order.get());
    return Ok() && product.IsInfinity();
}

bool DecodeAnyCurvePoint(G1& out, Span<const uint8_t> bytes)
{
    Enter();
    bool infinity;
    return DecodeCurvePoint(out, bytes, infinity);
}

bool DecodeAnyCurvePoint(G2& out, Span<const uint8_t> bytes)
{
    Enter();
    bool infinity;
    return DecodeCurvePoint(out, bytes, infinity);
}

Scalar GroupOrder()
{
    Enter();
    Number order;
    Order(order.get());
    return ToScalar(order);
}
} // namespace bls24
