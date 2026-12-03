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
    public key, the weights of a secure aggregate, the key that encrypts a DKG share and the
    proof of possession of an operator key for a masternode on a chain.

Run it to print the vectors that src/test/bls24_tests.cpp checks. It does not
implement the pairing.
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
    """The polynomial with these coefficients, lowest first, at the id, modulo the group order"""
    x = id_scalar(member_id)
    return sum(c * pow(x, k, R) for k, c in enumerate(coefficients)) % R


def aggregation_weights(public_keys):
    """The weight of each key in a secure aggregate, in the order the keys are given: the keys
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
    print("# secure aggregation: the public keys of the secrets above in the order 4th, 1st, 3rd, 2nd; their weights (52 bytes each)")
    keys = [public_key(secrets[i]) for i in (3, 0, 2, 1)]
    for weight in aggregation_weights(keys):
        print(weight.to_bytes(52, "big").hex())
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


if __name__ == "__main__":
    sys.exit(main())
