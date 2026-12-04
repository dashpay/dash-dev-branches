#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""An independent reference for BLS24-509 as Dash Core uses it.

Written from the curve's definition and from RFC 9380, sharing no code with RELIC
or with src/bls24: plain integers, affine formulas, no optimisation. It derives
every constant from the curve seed and reproduces

  - the mapping of a message to G1 (hash_to_curve with expand_message_xmd over
    SHA-384 and the Shallue-van de Woestijne map),
  - signing (the mapped point times the secret key),
  - public keys (the generator of G2 times the secret key),
  - the 64-byte and 256-byte encodings,
  - what Dash Core derives around them: the number a member id is, a secret share and its
    public key, the members' aggregate of a commitment, the key that encrypts a DKG share and
    the proof of possession of an operator key for a masternode on a chain.

  - decoding, with every encoding a decoder has to reject,
  - verification, by its own pairing: the ate pairing computed in F_p[w]/(w^24 - 2*w^12 + 2)
    with the final exponentiation as one power, a few seconds a verification,
  - the recovery of a signature from signature shares, the members' aggregate, and the
    aggregate with factors of the quorums on BLS12-381, which this curve does not have: a
    vector that must be refused.

Run it to print the vectors that src/test/bls24_tests.cpp checks.

  reference.py                   the vectors, as the tests have them
  reference.py --markdown        the same with every input in full, and the vectors of verification,
                                 recovery, aggregation and rejection, as a section of a document
  reference.py --update FILE     writes that section into FILE, between the two marker lines
  reference.py --check FILE      fails if the section of FILE is not what --update would write
  reference.py --json FILE       writes the vectors of verification, recovery, aggregation and
                                 rejection as src/test/data/bls24_vectors.json has them
  reference.py --check-json FILE fails if FILE is not what --json would write
"""

import hashlib
import sys

# The seed of the curve. Everything else follows from it.
X = -(2**51) - 2**28 + 2**11 - 1
R = X**8 - X**4 + 1
P = (X - 1)**2 * R // 3 + X
assert (X - 1)**2 * R % 3 == 0
assert P.bit_length() == 509 and R.bit_length() == 409
assert P % 4 == 3

# E: y^2 = x^3 + 1 over F_p
B = 1
# The cofactor is cleared by 1 - x, which maps every point of E(F_p) into G1
H_EFF = 1 - X

SIG_DST = b"BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_NUL_"
POP_DST = b"BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_"

# Security level in bits, which sets the length of hash_to_field's output
K = 192
L = (P.bit_length() + K + 7) // 8


def inv(a):
    return pow(a, P - 2, P)


def is_square(a):
    return a % P == 0 or pow(a, (P - 1) // 2, P) == 1


def sqrt(a):
    root = pow(a, (P + 1) // 4, P)
    return root if root * root % P == a % P else None


def sgn0(a):
    return a % P % 2


def g(x):
    return (x * x * x + B) % P


def find_z_svdw():
    """RFC 9380, appendix H.1, for A = 0."""
    ctr = 1
    while True:
        for z in (ctr, P - ctr):
            gz = g(z)
            if gz == 0:
                continue
            h = (-(3 * z * z) * inv(4 * gz)) % P
            if h == 0 or not is_square(h):
                continue
            if is_square(gz) or is_square(g((-z * inv(2)) % P)):
                return z
        ctr += 1


Z = find_z_svdw()
C1 = g(Z)
C2 = (-Z * inv(2)) % P
C3 = sqrt((-C1 * 3 * Z * Z) % P)
if sgn0(C3) == 1:
    C3 = P - C3
C4 = (-4 * C1 * inv(3 * Z * Z)) % P


def map_to_curve_svdw(u):
    """RFC 9380, section 6.6.1."""
    tv1 = u * u % P * C1 % P
    tv2 = (1 + tv1) % P
    tv1 = (1 - tv1) % P
    tv3 = tv1 * tv2 % P
    tv3 = inv(tv3) if tv3 else 0
    tv4 = u * tv1 % P * tv3 % P * C3 % P
    x1 = (C2 - tv4) % P
    x2 = (C2 + tv4) % P
    x3 = tv2 * tv2 % P * tv3 % P
    x3 = (x3 * x3 % P * C4 + Z) % P
    if is_square(g(x1)):
        x = x1
    elif is_square(g(x2)):
        x = x2
    else:
        x = x3
    y = sqrt(g(x))
    if sgn0(u) != sgn0(y):
        y = P - y
    return (x, y)


def expand_message_xmd(msg, dst, length):
    """RFC 9380, section 5.3.1, with SHA-384."""
    b_in_bytes, s_in_bytes = 48, 128
    ell = (length + b_in_bytes - 1) // b_in_bytes
    assert ell <= 255 and len(dst) <= 255
    dst_prime = dst + bytes([len(dst)])
    b0 = hashlib.sha384(bytes(s_in_bytes) + msg + length.to_bytes(2, "big") + b"\x00" + dst_prime).digest()
    b = [hashlib.sha384(b0 + b"\x01" + dst_prime).digest()]
    for i in range(2, ell + 1):
        b.append(hashlib.sha384(bytes(x ^ y for x, y in zip(b0, b[-1])) + bytes([i]) + dst_prime).digest())
    return b"".join(b)[:length]


class Field:
    """F_p, or an extension of a field by the square root of a non-residue."""

    def __init__(self, base=None, non_residue=None):
        self.base = base
        self.non_residue = non_residue

    def zero(self):
        return 0 if self.base is None else (self.base.zero(), self.base.zero())

    def one(self):
        return 1 if self.base is None else (self.base.one(), self.base.zero())

    def add(self, a, b):
        if self.base is None:
            return (a + b) % P
        return (self.base.add(a[0], b[0]), self.base.add(a[1], b[1]))

    def neg(self, a):
        if self.base is None:
            return -a % P
        return (self.base.neg(a[0]), self.base.neg(a[1]))

    def sub(self, a, b):
        return self.add(a, self.neg(b))

    def mul(self, a, b):
        if self.base is None:
            return a * b % P
        f = self.base
        cross = f.mul(a[1], b[1])
        return (f.add(f.mul(a[0], b[0]), f.mul(cross, self.non_residue)),
                f.add(f.mul(a[0], b[1]), f.mul(a[1], b[0])))

    def inv(self, a):
        if self.base is None:
            return inv(a)
        f = self.base
        norm = f.sub(f.mul(a[0], a[0]), f.mul(f.mul(a[1], a[1]), self.non_residue))
        norm_inv = f.inv(norm)
        return (f.mul(a[0], norm_inv), f.neg(f.mul(a[1], norm_inv)))

    def is_zero(self, a):
        return a == self.zero()


FP = Field()
# F_p2 = F_p[u] / (u^2 + 1), F_p4 = F_p2[v] / (v^2 - (1 + u))
FP2 = Field(FP, P - 1)
FP4 = Field(FP2, (1, 1))


class Curve:
    """y^2 = x^3 + b in affine coordinates. None is the point at infinity."""

    def __init__(self, field, b):
        self.f = field
        self.b = b

    def on_curve(self, point):
        f = self.f
        x, y = point
        return f.mul(y, y) == f.add(f.mul(f.mul(x, x), x), self.b)

    def add(self, p, q):
        f = self.f
        if p is None:
            return q
        if q is None:
            return p
        if p[0] == q[0]:
            if f.is_zero(f.add(p[1], q[1])):
                return None
            slope = f.mul(f.mul(f.add(f.add(p[0], p[0]), p[0]), p[0]), f.inv(f.add(p[1], p[1])))
        else:
            slope = f.mul(f.sub(q[1], p[1]), f.inv(f.sub(q[0], p[0])))
        x = f.sub(f.sub(f.mul(slope, slope), p[0]), q[0])
        return (x, f.sub(f.mul(slope, f.sub(p[0], x)), p[1]))

    def mul(self, point, k):
        if k < 0:
            point, k = (point[0], self.f.neg(point[1])), -k
        result = None
        while k:
            if k & 1:
                result = self.add(result, point)
            point = self.add(point, point)
            k >>= 1
        return result


E1 = Curve(FP, B)

# The generator of G1 and, on the twist y^2 = x^3 + b', the generator of G2. No standard fixes
# generators for this curve. These are the ones RELIC ships for B24_P509.
G1_GENERATOR = (
    0x118F08CEC4C82DCAA9C240B50EC60AAFF53DA181ABB24F4F1BB96C09C696DA1FFB1794746CF9A0582E5ED2ECB5689C3D57A6140EE29D099619C455279C82E2D3,
    0x86B48A4539E514DBD0754CFE03DDD7A76F9B894AF4F84F523D34D14880E62B69E0BF48700BE85CF53E15BA009DF292E06F4512EB44EB6D3C8BE9388E23BED96,
)
TWIST_B = ((0, 0), (
    0xAAAAB7FFF9CE54DFE76F95A7CE0767B65C56424AE8C3F4619750081F008485DB13742DFBE0C507867E5AE3038DD69E97731DE83B746C980509E88C6DC5FE956,
    0xAAAAB7FFF9CE54DFE76F95A7CE0767B65C56424AE8C3F4619750081F008485DB13742DFBE0C507867E5AE3038DD69E97731DE83B746C980509E88C6DC5FE955,
))
G2_GENERATOR = (
    ((0x0927879267500F31E123685DFE56521992D6D0EEDE96F7EFA385466503C9AC6BB88BA1FA43B53E8B98E9E7834FEB83E1854EF3DC869FC9D41939FF7A1A3B90BB,
      0x11382FDD19D128C8C8C5CEE368EF3897D40035D21BC430B57262479DC3EA06277C7680ACE462DC3780E9140845D431E550106F15748785D7796A1063CFF2CA7F),
     (0x122DBC587BBF831B166C137A1D87A5B3236F3A14022BBF90CA7ED890D3FD516E5B5196C7CBB4D77F10CEB26E17A6C9B6BB259BDB5DCCF3A5C4BD8CDA65154E75,
      0x0EFF036115647BC93867F07AF4B118021E1A6F14B13133571643B1066E1528811644E97E22CC6B9DA44B6BBA7D573230E4744D30AA22DD5C826606F4770590B2)),
    ((0x083EEC575FAACA96314A20B6F0304968DDB92C3E2547797B366A74C633C9D35BC52CA825CB1F026E5EA2F022DB7D391CF0EEEBDE10BE091BB957691D86FCF59C,
      0x0E2D3654331C73F199D85B944ABA15483C7AF9777AA75EB71883281CCB50B06C87CDB93717BE728509DBC323191747996D4373E80C9A86E84BD094D3F07A6222),
     (0x02524E0F4325868A6DDCA6AD2BBAB86DE591215578610D034C30474ED2EF75C8A24B6C1FA06796BFF421FFBB99039AC007977B29C657836FE0560A5377FFBF9F,
      0x0EA98163611E033550F5221EECC454CB6AD046BD547C25D4B75ADA44137C794B8A9B2F2D908C573EA3568FC3467C28960FAB660E49DF297363F3DCA0C7E1D77B)),
)
E2 = Curve(FP4, TWIST_B)

assert E1.on_curve(G1_GENERATOR) and E1.mul(G1_GENERATOR, R) is None
assert E2.on_curve(G2_GENERATOR) and E2.mul(G2_GENERATOR, R) is None


def hash_to_g1(msg, dst):
    uniform = expand_message_xmd(msg, dst, 2 * L)
    u0 = int.from_bytes(uniform[:L], "big") % P
    u1 = int.from_bytes(uniform[L:], "big") % P
    point = E1.add(map_to_curve_svdw(u0), map_to_curve_svdw(u1))
    return E1.mul(point, H_EFF)


def flatten(a):
    """The F_p coordinates of a field element, lowest first."""
    if isinstance(a, int):
        return [a]
    return flatten(a[0]) + flatten(a[1])


def sign_of(y):
    """Whether y is the larger of y and -y: decided by the highest non-zero coordinate, which
    is the larger one when it is above (p - 1) / 2."""
    for coordinate in reversed(flatten(y)):
        if coordinate:
            return coordinate > (P - 1) // 2
    return False


def encode(point, size):
    if point is None:
        return bytes([0xc0]) + bytes(size - 1)
    out = bytearray(b"".join(c.to_bytes(64, "big") for c in flatten(point[0])))
    assert len(out) == size
    out[0] |= 0x80 | (0x20 if sign_of(point[1]) else 0)
    return bytes(out)


def public_key(secret):
    return E2.mul(G2_GENERATOR, secret)


def sign(secret, message_hash):
    return E1.mul(hash_to_g1(message_hash, SIG_DST), secret)


def prove_possession(secret, context=b""):
    """The key's own encoding, then what the key is registered for, signed under POP_DST"""
    return E1.mul(hash_to_g1(encode(public_key(secret), 256) + context, POP_DST), secret)


def id_scalar(member_id):
    """A member id is 32 bytes, a hash as it is serialised. The number it stands for is those
    bytes read big-endian. It is below 2^256 and so below the group order: nothing is reduced."""
    assert len(member_id) == 32
    return int.from_bytes(member_id, "big")


def secret_share(coefficients, member_id):
    """The polynomial with these coefficients, lowest first, at the id, modulo the group order.
    The id zero has no share: the polynomial at zero is the secret itself."""
    x = id_scalar(member_id)
    if x == 0:
        raise ValueError("the id zero has no share")
    return sum(c * pow(x, k, R) for k, c in enumerate(coefficients)) % R


def aggregation_weights(public_keys):
    """Not a rule of this curve: the factors of the aggregate that the quorums on BLS12-381 use,
    here only to make the aggregate that a verifier of this curve must refuse (aggregate_secure).
    The weight of each key, in the order the keys are given: the keys
    are sorted by their encodings, c is the SHA-256 of the sorted encodings one after the other,
    and the key at position i of the sorted order has the weight SHA-256(i as 4 bytes big-endian
    then c), a number of 256 bits that is not reduced."""
    encodings = [encode(key, 256) for key in public_keys]
    order = sorted(range(len(encodings)), key=lambda i: encodings[i])
    c = hashlib.sha256(b"".join(encodings[i] for i in order)).digest()
    weights = [None] * len(encodings)
    for position, i in enumerate(order):
        weights[i] = int.from_bytes(hashlib.sha256(position.to_bytes(4, "big") + c).digest(), "big")
    return weights


def share_encryption_key(secret, public):
    """The AES-256 key of the point two parties share: one SHA-256 over the byte 9, the nine
    bytes of "BLS24-IES" and the 256-byte encoding of the point"""
    shared = E2.mul(public, secret)
    return hashlib.sha256(b"\x09BLS24-IES" + encode(shared, 256)).digest()


def field_sqrt(field, a):
    """A square root of a in F_p or in one of its extensions here, or None if a has none.
    In F(sqrt(n)), with a = a0 + a1*sqrt(n) and s a root of the norm a0^2 - n*a1^2 in F:
    x^2 = (a0 + s) / 2 or (a0 - s) / 2, whichever is a square in F, and the root is
    x + (a1 / (2*x))*sqrt(n)."""
    if field.base is None:
        return sqrt(a) if is_square(a) else None
    f = field.base
    a0, a1 = a
    if f.is_zero(a1):
        root = field_sqrt(f, a0)
        if root is not None:
            return (root, f.zero())
        # Not a square in F: then a0 / n is one, and its root times sqrt(n) is a root of a0
        root = field_sqrt(f, f.mul(a0, f.inv(field.non_residue)))
        return None if root is None else (f.zero(), root)
    s = field_sqrt(f, f.sub(f.mul(a0, a0), f.mul(f.mul(a1, a1), field.non_residue)))
    if s is None:
        return None
    half = f.inv(f.add(f.one(), f.one()))
    for candidate in (f.mul(f.add(a0, s), half), f.mul(f.sub(a0, s), half)):
        x = field_sqrt(f, candidate)
        if x is not None and not f.is_zero(x):
            root = (x, f.mul(a1, f.inv(f.add(x, x))))
            if field.mul(root, root) == a:
                return root
    return None


def decode(data, size):
    """The point an encoding of 64 (G1) or 256 (G2) bytes stands for, None for the point at
    infinity. Raises ValueError with the reason for every encoding a decoder has to reject."""
    if len(data) != size:
        raise ValueError("not the size of a point")
    flags = data[0] & 0xe0
    if not flags & 0x80:
        raise ValueError("the compression bit is clear")
    body = bytes([data[0] & 0x1f]) + data[1:]
    if flags & 0x40:
        if flags & 0x20 or any(body):
            raise ValueError("the point at infinity with another bit set")
        return None
    coordinates = [int.from_bytes(body[i:i + 64], "big") for i in range(0, size, 64)]
    if any(c >= P for c in coordinates):
        raise ValueError("a coordinate is not below p")
    curve, x = (E1, coordinates[0]) if size == 64 else (E2, ((coordinates[0], coordinates[1]), (coordinates[2], coordinates[3])))
    f = curve.f
    y = field_sqrt(f, f.add(f.mul(f.mul(x, x), x), curve.b))
    if y is None:
        raise ValueError("no point has this x")
    if f.is_zero(y):
        if flags & 0x20:
            raise ValueError("the sign bit is set for y = 0")
    elif sign_of(y) != bool(flags & 0x20):
        y = f.neg(y)
    if curve.mul((x, y), R) is not None:
        raise ValueError("the point is outside the group of order r")
    return (x, y)


# The pairing. F_p24 = F_p4[w] / (w^6 - v): with u = w^12 - 1 and v = w^6 that is
# F_p[w] / (w^24 - 2*w^12 + 2), and an element is its 24 coefficients, lowest first. The twist
# E' maps to the curve over F_p24 by (x, y) -> (x*w^2, y*w^3), since b' = b / v.
SLOT = 2 * P.bit_length() + 8
SLOT_MASK = (1 << SLOT) - 1
FP24_ONE = [1] + [0] * 23


def fp24_mul(a, b):
    """The product of two polynomials through one product of integers: each coefficient has a
    slot wide enough for a coefficient of the product, which is a sum of 24 products below p^2"""
    product = sum(c << (i * SLOT) for i, c in enumerate(a)) * sum(c << (i * SLOT) for i, c in enumerate(b))
    c = [(product >> (k * SLOT)) & SLOT_MASK for k in range(47)]
    for k in range(46, 23, -1):
        # w^24 = 2*w^12 - 2
        c[k - 12] += 2 * c[k]
        c[k - 24] -= 2 * c[k]
    return [x % P for x in c[:24]]


def fp24_pow(a, e):
    result = FP24_ONE
    for bit in bin(e)[2:]:
        result = fp24_mul(result, result)
        if bit == "1":
            result = fp24_mul(result, a)
    return result


def fp4_times_power_of_w(a, power, scale=1):
    """(a0 + a1*u) + (b0 + b1*u)*v, times an integer, times w^power, as an element of F_p24:
    (a0 - a1) + (b0 - b1)*w^6 + a1*w^12 + b1*w^18, shifted"""
    (a0, a1), (b0, b1) = a
    out = [0] * 24
    for index, c in ((0, a0 - a1), (6, b0 - b1), (12, a1), (18, b1)):
        out[index + power] = c * scale % P
    return out


def miller_loop(q, p):
    """The Miller function of the ate pairing: of length |x|, on a point q of the twist, at a
    point p of the curve over F_p. A line through the image of t with the slope lam*w takes the
    value y_p - lam*x_p*w + (lam*x_t - y_t)*w^3 at p. Lines that are vertical have their value
    in a subfield and are left out, as the final exponentiation takes them to one."""
    f4 = FP4

    def line_and_next(t, other):
        if other is None:
            lam = f4.mul(f4.mul(f4.add(f4.add(t[0], t[0]), t[0]), t[0]), f4.inv(f4.add(t[1], t[1])))
            other = t
        else:
            lam = f4.mul(f4.sub(other[1], t[1]), f4.inv(f4.sub(other[0], t[0])))
        value = [(a + b + c) % P for a, b, c in zip([p[1]] + [0] * 23, fp4_times_power_of_w(f4.neg(lam), 1, p[0]),
                                                 fp4_times_power_of_w(f4.sub(f4.mul(lam, t[0]), t[1]), 3))]
        x = f4.sub(f4.sub(f4.mul(lam, lam), t[0]), other[0])
        return value, (x, f4.sub(f4.mul(lam, f4.sub(t[0], x)), t[1]))

    f, t = FP24_ONE, q
    for bit in bin(abs(X))[3:]:
        value, t = line_and_next(t, None)
        f = fp24_mul(fp24_mul(f, f), value)
        if bit == "1":
            value, t = line_and_next(t, q)
            f = fp24_mul(f, value)
    return f


def pairing_product_is_one(pairs):
    """Whether the product of e(p, q) over the pairs (q on the twist, p on the curve) is one. The
    loop runs over |x| for a negative x, which inverts every factor alike."""
    f = FP24_ONE
    for q, p in pairs:
        f = fp24_mul(f, miller_loop(q, p))
    return fp24_pow(f, (P**24 - 1) // R) == FP24_ONE


def verify(public, message_hash, signature, dst=SIG_DST):
    """e(signature, g2) == e(H(m), public key). Neither may be the point at infinity."""
    if public is None or signature is None:
        return False
    hashed = hash_to_g1(message_hash, dst)
    return pairing_product_is_one([(G2_GENERATOR, signature), (public, (hashed[0], -hashed[1] % P))])


def recover(shares):
    """The signature of the polynomial's constant coefficient from signature shares, given as
    (member id, share): the Lagrange interpolation at zero over the ids as numbers"""
    xs = [id_scalar(member_id) for member_id, _ in shares]
    if 0 in xs:
        raise ValueError("a share at the id zero")
    if len(set(xs)) != len(xs):
        raise ValueError("two shares at one id")
    result = None
    for i, (_, share) in enumerate(shares):
        numerator = denominator = 1
        for j, x in enumerate(xs):
            if j != i:
                numerator = numerator * x % R
                denominator = denominator * (x - xs[i]) % R
        result = E1.add(result, E1.mul(share, numerator * pow(denominator, -1, R) % R))
    return result


def aggregate_members(public_keys, signatures):
    """The members' aggregate of a commitment: the sum of the keys and the sum of their signatures
    of one message. The second verifies under the first. That says that every key signed only
    where every key was registered with a proof of possession; a key given twice counts twice."""
    key = signature = None
    for public, sig in zip(public_keys, signatures):
        key = E2.add(key, public)
        signature = E1.add(signature, sig)
    return key, signature


def aggregate_secure(public_keys, signatures):
    """Not a rule of this curve (aggregation_weights). The aggregate key and the aggregate
    signature of signatures of one message, each key and its signature times the key's weight"""
    weights = aggregation_weights(public_keys)
    key = signature = None
    for weight, public, sig in zip(weights, public_keys, signatures):
        key = E2.add(key, E2.mul(public, weight))
        signature = E1.add(signature, E1.mul(sig, weight))
    return key, signature


def main():
    print(f"p = {P:#x}")
    print(f"r = {R:#x}")
    print(f"h_eff = {H_EFF:#x}")
    print(f"svdw Z = {Z if Z < P // 2 else Z - P}")
    print(f"g1 generator = {encode(G1_GENERATOR, 64).hex()}")
    print(f"g2 generator = {encode(G2_GENERATOR, 256).hex()}")
    print()
    print("# hash_to_curve: message (hex), dst, encoded point")
    for msg in (b"", b"abc", bytes(range(32)), b"\xff" * 32, b"a" * 200):
        for dst in (SIG_DST, POP_DST):
            print(msg.hex() or '""', dst.decode(), encode(hash_to_g1(msg, dst), 64).hex())
    print()
    print("# keys and signatures: secret key, public key, message hash, signature, proof of possession")
    for i, secret in enumerate((1, 2, R - 1, int.from_bytes(hashlib.sha512(b"dash bls24 test secret").digest(), "big") % R)):
        message_hash = hashlib.sha256(b"dash bls24 test message %d" % i).digest()
        print(secret.to_bytes(52, "big").hex())
        print(encode(public_key(secret), 256).hex())
        print(message_hash.hex())
        print(encode(sign(secret, message_hash), 64).hex())
        print(encode(prove_possession(secret), 64).hex())
        print()
    secrets = [1, 2, R - 1, int.from_bytes(hashlib.sha512(b"dash bls24 test secret").digest(), "big") % R]
    print("# member id (32 bytes as serialised), the number it is (52 bytes)")
    ids = [bytes(range(32)), bytes([0xff] * 32), hashlib.sha256(b"dash bls24 test id").digest()]
    for member_id in ids:
        print(member_id.hex(), id_scalar(member_id).to_bytes(52, "big").hex())
    print()
    print("# shares: coefficients (lowest first), then per id: id, secret share, public key share")
    coefficients = secrets[1:]
    print(" ".join(c.to_bytes(52, "big").hex() for c in coefficients))
    for member_id in ids:
        share = secret_share(coefficients, member_id)
        print(member_id.hex())
        print(share.to_bytes(52, "big").hex())
        print(encode(public_key(share), 256).hex())
    print()
    print("# members' aggregate: a message hash, the sum of the public keys of the secrets above, the sum of their signatures of it")
    aggregate_hash = hashlib.sha256(b"dash bls24 test message aggregate").digest()
    aggregate_key, aggregate_signature = aggregate_members([public_key(secret) for secret in secrets],
                                                           [sign(secret, aggregate_hash) for secret in secrets])
    print(aggregate_hash.hex())
    print(encode(aggregate_key, 256).hex())
    print(encode(aggregate_signature, 64).hex())
    print()
    print("# share encryption: secret, public key of the other party, AES-256 key")
    for mine, theirs in ((secrets[1], secrets[3]), (secrets[3], secrets[2])):
        print(mine.to_bytes(52, "big").hex())
        print(encode(public_key(theirs), 256).hex())
        print(share_encryption_key(mine, public_key(theirs)).hex())
    print()
    print("# proof of possession for a registration: secret, context (masternode then chain, 64 bytes), proof")
    context = bytes(range(0x40, 0x60)) + bytes(range(0x80, 0xa0))
    for secret in (secrets[1], secrets[3]):
        print(secret.to_bytes(52, "big").hex())
        print(context.hex())
        print(encode(prove_possession(secret, context), 64).hex())
    print()


TEST_SECRETS = (1, 2, R - 1, int.from_bytes(hashlib.sha512(b"dash bls24 test secret").digest(), "big") % R)
MARKER_BEGIN = "<!-- vectors: written by contrib/bls24/reference.py --update, do not edit by hand -->"
MARKER_END = "<!-- vectors: end -->"


def block(*lines):
    """A code block. A value of more than 64 bytes is broken over lines of 64 bytes."""
    out = ["```"]
    for line in lines:
        label, _, value = line.rpartition(" ")
        if len(value) > 128 and all(c in "0123456789abcdef" for c in value):
            pad = " " * (len(label) + 1 if label else 0)
            chunks = [value[i:i + 128] for i in range(0, len(value), 128)]
            out.append((label + " " if label else "") + chunks[0])
            out.extend(pad + chunk for chunk in chunks[1:])
        else:
            out.append(line)
    out.append("```")
    return out


def markdown():
    def fp(a):
        return f"{a:0128x}"

    def secret_hex(a):
        return a.to_bytes(52, "big").hex()

    def g1(point):
        return encode(point, 64).hex()

    def g2(point):
        return encode(point, 256).hex()

    out = [
        "**Every value in this section is produced by `contrib/bls24/reference.py --update`**, a program in plain",
        "integers that shares no code with RELIC or with `src/bls24`, and `reference.py --check` fails if one of them",
        "is not what the script computes. The implementation (RELIC and `src/bls24`) produced none of them and is",
        "checked against all of them: `src/test/bls24_tests.cpp` compares the encodings, the message mapping, keys,",
        "signatures, proofs, shares and weights (`reference_vectors`, `derived_values_reference_vectors`) and accepts,",
        "rejects, recovers and aggregates as the script does",
        "(`reference_vectors_of_verification_recovery_aggregation_and_rejection`, from `src/test/data/bls24_vectors.json`,",
        "which is `reference.py --json`); `contrib/bls24/kat` runs the first group on hosts of 32 bits and on a",
        "big-endian one. Every input is given in full. Numbers are big-endian; a value of more than 64 bytes is broken",
        "over lines of 64 bytes.",
        "",
        "**Fields.** `F_p2 = F_p[u]/(u^2 + 1)` and `F_p4 = F_p2[v]/(v^2 - (1 + u))`. An element of F_p4 is",
        "`(c0 + c1*u) + (c2 + c3*u)*v` with `c0, c1, c2, c3` in F_p, and is written `(c0, c1, c2, c3)`.",
        "",
        "**Twist.** `E': y^2 = x^3 + b'` over F_p4 with `b' = (b1 + b2*u)*v`, which is `(0, 0, b1, b2)`:",
        "",
        *block(f"b1 = {fp(TWIST_B[1][0])}", f"b2 = {fp(TWIST_B[1][1])}"),
        "",
        "**Generator of G1**, its coordinates and its encoding:",
        "",
        *block(f"x = {fp(G1_GENERATOR[0])}", f"y = {fp(G1_GENERATOR[1])}", f"encoded = {g1(G1_GENERATOR)}"),
        "",
        "**Generator of G2**, a point of `E'`: the coordinates `(c0, c1, c2, c3)` of x and of y, and its encoding,",
        "which is the four coordinates of x with the flags in the first byte. It is the public key of the",
        "secret key 1.",
        "",
        *block(*[f"x.c{i} = {fp(c)}" for i, c in enumerate(flatten(G2_GENERATOR[0]))],
               *[f"y.c{i} = {fp(c)}" for i, c in enumerate(flatten(G2_GENERATOR[1]))],
               f"encoded = {g2(G2_GENERATOR)}"),
        "",
        "**`hash_to_curve`**: the message as bytes in hex, then the encoded point.",
    ]
    messages = (b"", b"abc", bytes(range(32)), b"\xff" * 32, b"a" * 200)
    for dst in (SIG_DST, POP_DST):
        out += ["", f"With the DST `{dst.decode()}`:", ""]
        lines = []
        for msg in messages:
            lines += [f"msg = {msg.hex() or '(empty)'}", f"  -> {g1(hash_to_g1(msg, dst))}"]
        out += block(*lines)
    out += [
        "",
        "**Keys and signatures.** The message of a signature is the 32 bytes of the sign hash as they are",
        "serialised, which is the reverse of the hex string that RPC shows for a hash; `message` below is those",
        "bytes. `possession` is the proof of possession for the empty context. The secrets are 1, 2, `r - 1`",
        "and `SHA-512(\"dash bls24 test secret\") mod r`; the message of the secret at position `i` (from 0) is",
        "`SHA-256(\"dash bls24 test message i\")`.",
    ]
    for i, secret in enumerate(TEST_SECRETS):
        message_hash = hashlib.sha256(b"dash bls24 test message %d" % i).digest()
        out += ["", *block(f"secret     = {secret_hex(secret)}", f"public key = {g2(public_key(secret))}",
                           f"message    = {message_hash.hex()}", f"signature  = {g1(sign(secret, message_hash))}",
                           f"possession = {g1(prove_possession(secret))}")]
    ids = [bytes(range(32)), bytes([0xff] * 32), hashlib.sha256(b"dash bls24 test id").digest()]
    out += ["", "**Member id**: the 32 bytes of a proTxHash as serialised, and the number they are (52 bytes).", ""]
    lines = []
    for member_id in ids:
        lines += [f"id = {member_id.hex()}", f"  -> {secret_hex(id_scalar(member_id))}"]
    out += block(*lines)
    coefficients = TEST_SECRETS[1:]
    out += ["", "**Shares** of the polynomial whose coefficients, lowest first, are the second, third and fourth secret",
            "above, at the three ids above: the secret share and its public key, which is the public key share.", ""]
    lines = []
    for member_id in ids:
        share = secret_share(coefficients, member_id)
        lines += [f"id               = {member_id.hex()}", f"secret share     = {secret_hex(share)}",
                  f"public key share = {g2(public_key(share))}"]
    out += block(*lines)
    aggregate_hash = hashlib.sha256(b"dash bls24 test message aggregate").digest()
    aggregate_key, aggregate_signature = aggregate_members([public_key(secret) for secret in TEST_SECRETS],
                                                           [sign(secret, aggregate_hash) for secret in TEST_SECRETS])
    out += ["", "**Members' aggregate**: the four secrets above sign `SHA-256(\"dash bls24 test message aggregate\")`; the sum of",
            "their public keys and the sum of their signatures.", ""]
    out += block(f"message       = {aggregate_hash.hex()}", f"sum of keys   = {g2(aggregate_key)}",
                 f"sum of sigs   = {g1(aggregate_signature)}")
    out += ["", "**Share encryption key**: one party's secret, the other party's public key, the AES-256 key.", ""]
    lines = []
    for mine, theirs in ((TEST_SECRETS[1], TEST_SECRETS[3]), (TEST_SECRETS[3], TEST_SECRETS[2])):
        lines += [f"secret     = {secret_hex(mine)}", f"public key = {g2(public_key(theirs))}",
                  f"AES key    = {share_encryption_key(mine, public_key(theirs)).hex()}"]
    out += block(*lines)
    context = bytes(range(0x40, 0x60)) + bytes(range(0x80, 0xa0))
    out += ["", "**Proof of possession for a registration**: the secret, the context (the proTxHash, 32 bytes, then the",
            "hash of the genesis block, 32 bytes, each as serialised) and the proof.", ""]
    lines = []
    for secret in (TEST_SECRETS[1], TEST_SECRETS[3]):
        lines += [f"secret  = {secret_hex(secret)}", f"context = {context.hex()}",
                  f"proof   = {g1(prove_possession(secret, context))}"]
    out += block(*lines)
    return "\n".join(out) + "\n" + further_markdown(further_vectors())


def further_vectors():
    """Verification, recovery, the members' aggregate and the encodings to reject, as a structure
    that the DIP's section is written from and that src/test/data/bls24_vectors.json is"""
    def g1(point):
        return encode(point, 64).hex()

    def g2(point):
        return encode(point, 256).hex()

    secret = TEST_SECRETS[3]
    message = hashlib.sha256(b"dash bls24 test message 3").digest()
    public, signature = public_key(secret), sign(secret, message)
    negated = (signature[0], -signature[1] % P)
    verification = [
        ("the signature of the key over the message", public, message, signature),
        ("the same over the message reversed", public, message[::-1], signature),
        ("the same under the public key of the secret 2", public_key(TEST_SECRETS[1]), message, signature),
        ("the signature with the other y", public, message, negated),
        ("the signature of the secret 2 over the message", public, message, sign(TEST_SECRETS[1], message)),
        ("the point at infinity as the public key", None, message, signature),
        ("the point at infinity as the signature", public, message, None),
    ]
    out = {"verification": [{"case": case, "public_key": g2(pk), "message": msg.hex(), "signature": g1(sig),
                             "valid": verify(pk, msg, sig)} for case, pk, msg, sig in verification]}
    assert [v["valid"] for v in out["verification"]] == [True, False, False, False, False, False, False]

    coefficients = TEST_SECRETS[1:]
    ids = [bytes(range(32)), bytes([0xff] * 32), hashlib.sha256(b"dash bls24 test id").digest(),
           hashlib.sha256(b"dash bls24 test id 2").digest(), hashlib.sha256(b"dash bls24 test id 3").digest()]
    shares = [sign(secret_share(coefficients, member_id), message) for member_id in ids]
    recovered = sign(coefficients[0], message)
    for members in ((0, 1, 2), (2, 3, 4), (4, 0, 3)):
        assert recover([(ids[i], shares[i]) for i in members]) == recovered
    assert recover([(ids[i], shares[i]) for i in (0, 1)]) != recovered
    assert verify(public_key(coefficients[0]), message, recovered)
    out["recovery"] = {"message": message.hex(), "ids": [member_id.hex() for member_id in ids],
                       "signature_shares": [g1(share) for share in shares], "members": [[0, 1, 2], [2, 3, 4], [4, 0, 3]],
                       "public_key": g2(public_key(coefficients[0])), "recovered": g1(recovered),
                       "too_few": {"members": [0, 1], "result": g1(recover([(ids[i], shares[i]) for i in (0, 1)]))}}
    # What is no recovery: a share at the id zero, where the polynomial is the secret itself, and two shares at one id
    refused = [("a share at the id zero", [bytes(32), ids[0], ids[1]], [shares[2], shares[0], shares[1]]),
               ("two shares at one id", [ids[0], ids[1], ids[0]], [shares[0], shares[1], shares[0]])]
    out["recovery"]["refused"] = []
    for case, refused_ids, refused_shares in refused:
        try:
            recover(list(zip(refused_ids, refused_shares)))
            raise AssertionError(case)
        except ValueError as reason:
            out["recovery"]["refused"].append({"case": case, "reason": str(reason), "ids": [member_id.hex() for member_id in refused_ids],
                                               "signature_shares": [g1(share) for share in refused_shares]})
    try:
        secret_share(coefficients, bytes(32))
        raise AssertionError("the id zero has a share")
    except ValueError:
        pass

    order = (3, 0, 2, 1)
    aggregate_message = hashlib.sha256(b"dash bls24 test message aggregate").digest()
    keys = [public_key(TEST_SECRETS[i]) for i in order]
    signatures = [sign(TEST_SECRETS[i], aggregate_message) for i in order]
    aggregate_key, aggregate_signature = aggregate_members(keys, signatures)
    assert verify(aggregate_key, aggregate_message, aggregate_signature)
    assert not verify(aggregate_key, message, aggregate_signature)
    out["aggregate"] = {"message": aggregate_message.hex(), "public_keys": [g2(key) for key in keys],
                        "signatures": [g1(sig) for sig in signatures], "aggregate_key": g2(aggregate_key),
                        "aggregate_signature": g1(aggregate_signature)}
    # The aggregate with factors of the same signatures: an aggregate under its own sum of the keys, which is
    # not the members' sum, and neither verifies as the other
    weighted_key, weighted_signature = aggregate_secure(keys, signatures)
    assert verify(weighted_key, aggregate_message, weighted_signature)
    assert not verify(aggregate_key, aggregate_message, weighted_signature)
    assert not verify(weighted_key, aggregate_message, aggregate_signature)
    out["aggregate_weighted"] = {"aggregate_key": g2(weighted_key), "aggregate_signature": g1(weighted_signature)}
    # A key that is given twice counts twice, and so does its signature
    repeated_keys, repeated_signatures = [keys[0], keys[1], keys[0]], [signatures[0], signatures[1], signatures[0]]
    repeated_key, repeated_signature = aggregate_members(repeated_keys, repeated_signatures)
    assert verify(repeated_key, aggregate_message, repeated_signature)
    assert not verify(repeated_key, aggregate_message, aggregate_members(keys[:2], signatures[:2])[1])
    out["aggregate_repeated"] = {"message": aggregate_message.hex(), "public_keys": [g2(key) for key in repeated_keys],
                                 "signatures": [g1(sig) for sig in repeated_signatures], "aggregate_key": g2(repeated_key),
                                 "aggregate_signature": g1(repeated_signature)}

    def flagged(encoding, clear=0, set_=0):
        return bytes([(encoding[0] & ~clear) | set_]) + encoding[1:]

    def first_x(curve, size, wanted):
        """The encoding with the smallest x counted from 1, in the first coordinate, that is `wanted`:
        "no point", or "outside" for a point of the curve that is not in the group"""
        f = curve.f
        for k in range(1, 1000):
            x = k if size == 64 else ((k, 0), (0, 0))
            y = field_sqrt(f, f.add(f.mul(f.mul(x, x), x), curve.b))
            if y is None and wanted == "no point":
                return bytes([0x80]) + bytes(62) + bytes([k]) + bytes(size - 64)
            if y is not None and wanted == "outside" and curve.mul((x, y), R) is not None:
                return encode((x, y), size)
        raise AssertionError

    p_bytes = P.to_bytes(64, "big")
    g1_valid, g2_valid = encode(signature, 64), encode(public, 256)
    rejected = [
        ("G1", "the compression bit is clear", flagged(g1_valid, clear=0x80)),
        ("G1", "all bytes zero, which is \"not set\"", bytes(64)),
        ("G1", "the point at infinity with the sign bit", bytes([0xe0]) + bytes(63)),
        ("G1", "the point at infinity with a bit of x", bytes([0xc0]) + bytes(62) + bytes([1])),
        ("G1", "x = p", flagged(p_bytes, set_=0x80)),
        ("G1", "x = 2^509 - 1", bytes([0x9f]) + bytes([0xff] * 63)),
        ("G1", "no point has this x", first_x(E1, 64, "no point")),
        ("G1", "x = p - 1, where y = 0, with the sign bit", flagged((P - 1).to_bytes(64, "big"), set_=0xa0)),
        ("G1", "x = p - 1, where y = 0: a point of order 2", flagged((P - 1).to_bytes(64, "big"), set_=0x80)),
        ("G1", "a point of the curve outside the group", first_x(E1, 64, "outside")),
        ("G2", "the compression bit is clear", flagged(g2_valid, clear=0x80)),
        ("G2", "all bytes zero, which is \"not set\"", bytes(256)),
        ("G2", "the point at infinity with the sign bit", bytes([0xe0]) + bytes(255)),
        ("G2", "the point at infinity with a bit of x", bytes([0xc0]) + bytes(254) + bytes([1])),
        ("G2", "c0 = p", flagged(p_bytes, set_=0x80) + g2_valid[64:]),
        ("G2", "c3 = p", g2_valid[:192] + p_bytes),
        ("G2", "no point has this x", first_x(E2, 256, "no point")),
        ("G2", "a point of the twist outside the group", first_x(E2, 256, "outside")),
    ]
    out["rejected"] = []
    for group, case, encoding in rejected:
        try:
            decode(encoding, len(encoding))
            raise AssertionError(case)
        except ValueError as reason:
            out["rejected"].append({"group": group, "case": case, "encoding": encoding.hex(), "reason": str(reason)})
    # What decodes, for comparison: a point with either root, and the point at infinity
    accepted = [("G1", "the signature above", g1_valid), ("G1", "the same x with the other root", encode(negated, 64)),
                ("G1", "the point at infinity, which decodes and is no signature", bytes([0xc0]) + bytes(63)),
                ("G2", "the public key above", g2_valid),
                ("G2", "the same x with the other root", encode((public[0], FP4.neg(public[1])), 256)),
                ("G2", "the point at infinity, which decodes and is no key", bytes([0xc0]) + bytes(255))]
    out["accepted"] = []
    for group, case, encoding in accepted:
        point = decode(encoding, len(encoding))
        out["accepted"].append({"group": group, "case": case, "encoding": encoding.hex(), "infinity": point is None})
    return out


def further_markdown(vectors):
    out = ["", "**Verification** with the fourth key above and its message: each case is a public key, a message and a",
           "signature, and whether a verifier accepts. Computed by this script's own pairing (the ate pairing over",
           "`F_p[w]/(w^24 - 2*w^12 + 2)`, with the final exponentiation as one power), which shares no code with RELIC."]
    for case in vectors["verification"]:
        out += ["", *block(f"case       = {case['case']}", f"public key = {case['public_key']}", f"message    = {case['message']}",
                           f"signature  = {case['signature']}", f"accepted   = {'yes' if case['valid'] else 'no'}")]
    recovery = vectors["recovery"]
    out += ["", "**Recovery.** The polynomial of the shares above at five ids: the three above, then",
            "`SHA-256(\"dash bls24 test id 2\")` and `SHA-256(\"dash bls24 test id 3\")`. Each member's signature share is the",
            "signature of its secret share over the message. Any three recover the signature of the constant coefficient,",
            "which verifies under that coefficient's public key; two give another point.", ""]
    lines = [f"message = {recovery['message']}"]
    for index, (member_id, share) in enumerate(zip(recovery["ids"], recovery["signature_shares"])):
        lines += [f"id {index}    = {member_id}", f"share {index} = {share}"]
    lines += [f"recovered from {', '.join(map(str, members))} = {recovery['recovered']}" for members in recovery["members"]]
    lines += [f"public key = {recovery['public_key']}",
              f"from {', '.join(map(str, recovery['too_few']['members']))} alone = {recovery['too_few']['result']}"]
    out += block(*lines)
    out += ["", "**What is no recovery.** A share at the id zero, where the polynomial is the secret itself, and two shares at",
            "one id: an implementation refuses both and returns no signature."]
    for case in recovery["refused"]:
        lines = [f"case = {case['case']}", f"refused: {case['reason']}"]
        for index, (member_id, share) in enumerate(zip(case["ids"], case["signature_shares"])):
            lines += [f"id {index}    = {member_id}", f"share {index} = {share}"]
        out += ["", *block(*lines)]
    aggregate = vectors["aggregate"]
    out += ["", "**Members' aggregate** of the four keys in the order fourth, first, third, second, each signing",
            "`SHA-256(\"dash bls24 test message aggregate\")`: the signatures in that order, the sum of the keys and the sum of",
            "the signatures, which verifies under the sum of the keys.", ""]
    lines = [f"message = {aggregate['message']}"]
    lines += [f"signature {index} = {sig}" for index, sig in enumerate(aggregate["signatures"])]
    lines += [f"aggregate key = {aggregate['aggregate_key']}", f"aggregate signature = {aggregate['aggregate_signature']}"]
    out += block(*lines)
    weighted = vectors["aggregate_weighted"]
    out += ["", "**Refused: the aggregate with factors.** The same four signatures aggregated as the quorums on BLS12-381",
            "aggregate theirs, each key and its signature times a factor derived from all the keys. It verifies under its own",
            "sum of the keys. It does not verify under the sum of the keys above, and the members' aggregate above does not",
            "verify under its key: a verifier of this curve refuses it as a members' signature.", ""]
    out += block(f"aggregate key with factors = {weighted['aggregate_key']}",
                 f"aggregate signature with factors = {weighted['aggregate_signature']}")
    repeated = vectors["aggregate_repeated"]
    out += ["", "**A key given twice.** The first, the second and the first again of the keys of that aggregate, with their",
            "signatures: the key and its signature count twice, and the sum of the signatures verifies under the sum of the",
            "keys. Nothing in this document builds such an aggregate: the signers of a commitment are distinct members, and",
            "no two masternodes have one operator key.", ""]
    lines = [f"message = {repeated['message']}"]
    lines += [f"public key {index} = {key}" for index, key in enumerate(repeated["public_keys"])]
    lines += [f"signature {index} = {sig}" for index, sig in enumerate(repeated["signatures"])]
    lines += [f"aggregate key = {repeated['aggregate_key']}", f"aggregate signature = {repeated['aggregate_signature']}"]
    out += block(*lines)
    out += ["", "**Encodings a decoder rejects**, each with the reason, for G1 (64 bytes) and for G2 (256 bytes):"]
    for case in vectors["rejected"]:
        out += ["", *block(f"{case['group']}: {case['case']}", f"rejected: {case['reason']}", case["encoding"])]
    out += ["", "**Encodings that decode**, for comparison:"]
    for case in vectors["accepted"]:
        out += ["", *block(f"{case['group']}: {case['case']}", case["encoding"])]
    return "\n".join(out) + "\n"


def section_of(text):
    begin = text.index(MARKER_BEGIN) + len(MARKER_BEGIN)
    return begin, text.index(MARKER_END, begin)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.exit(main())
    if sys.argv[1:] == ["--markdown"]:
        sys.stdout.write(markdown())
    elif len(sys.argv) == 3 and sys.argv[1] in ("--json", "--check-json"):
        import json
        # In a list of one: the unit tests' reader of JSON data takes an array
        written = json.dumps([further_vectors()], indent=1) + "\n"
        if sys.argv[1] == "--check-json":
            with open(sys.argv[2], encoding="utf8") as f:
                sys.exit(0 if f.read() == written else f"{sys.argv[2]}: the vectors are not those of this script")
        with open(sys.argv[2], "w", encoding="utf8") as f:
            f.write(written)
    elif len(sys.argv) == 3 and sys.argv[1] in ("--update", "--check"):
        with open(sys.argv[2], encoding="utf8") as f:
            document = f.read()
        begin, end = section_of(document)
        written = "\n\n" + markdown() + "\n"
        if sys.argv[1] == "--check":
            sys.exit(0 if document[begin:end] == written else f"{sys.argv[2]}: the vectors are not those of this script")
        with open(sys.argv[2], "w", encoding="utf8") as f:
            f.write(document[:begin] + written + document[end:])
    else:
        sys.exit(__doc__)
