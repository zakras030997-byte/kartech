# -*- coding: utf-8 -*-
"""ed25519.py — self-contained Ed25519 (public-domain reference, Bernstein et al).
Zero dependencies. Используется license_keys.py на Mac (sign) и WS (verify).
"""
import hashlib

b = 256
q = 2**255 - 19
l = 2**252 + 27742317777372353535851937790883648493


def H(m):
    return hashlib.sha512(m).digest()


def expmod(b_, e, m):
    if e == 0:
        return 1
    t = expmod(b_, e // 2, m) ** 2 % m
    if e & 1:
        t = t * b_ % m
    return t


def inv(x):
    return expmod(x, q - 2, q)


d = -121665 * inv(121666) % q
I = expmod(2, (q - 1) // 4, q)


def xrecover(y):
    xx = (y * y - 1) * inv(d * y * y + 1)
    x = expmod(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0:
        x = x * I % q
    if x % 2 != 0:
        x = q - x
    return x


By = 4 * inv(5) % q
Bx = xrecover(By)
B = [Bx % q, By % q, 1, Bx * By % q]
ident = [0, 1, 1, 0]


def edwards_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % q
    bb = (y1 + x1) * (y2 + x2) % q
    c = t1 * 2 * d * t2 % q
    dd = z1 * 2 * z2 % q
    e, f, g, h = bb - a, dd - c, dd + c, bb + a
    return [e * f % q, g * h % q, f * g % q, e * h % q]


def scalarmult(P, e):
    if e == 0:
        return ident
    Q = scalarmult(P, e // 2)
    Q = edwards_add(Q, Q)
    if e & 1:
        Q = edwards_add(Q, P)
    return Q


def encodeint(y):
    return y.to_bytes(b // 8, "little")


def encodepoint(P):
    x, y, z, t = P
    zi = inv(z)
    x = x * zi % q
    y = y * zi % q
    return ((y & ((1 << (b - 1)) - 1)) | ((x & 1) << (b - 1))).to_bytes(b // 8, "little")


def bit(h, i):
    return (h[i // 8] >> (i % 8)) & 1


def publickey(sk):
    h = H(sk)
    a = 2 ** (b - 2) + sum(2**i * bit(h, i) for i in range(3, b - 2))
    return encodepoint(scalarmult(B, a))


def Hint(m):
    h = H(m)
    return sum(2**i * bit(h, i) for i in range(2 * b))


def signature(m, sk, pk):
    h = H(sk)
    a = 2 ** (b - 2) + sum(2**i * bit(h, i) for i in range(3, b - 2))
    r = Hint(h[b // 8 : b // 4] + m)
    R = scalarmult(B, r)
    S = (r + Hint(encodepoint(R) + pk + m) * a) % l
    return encodepoint(R) + encodeint(S)


def isoncurve(P):
    x, y, z, t = P
    return (
        z % q != 0
        and x * y % q == z * t % q
        and (y * y - x * x - z * z - d * t * t) % q == 0
    )


def decodeint(s):
    return int.from_bytes(s, "little")


def decodepoint(s):
    y = int.from_bytes(s, "little") & ((1 << (b - 1)) - 1)
    x = xrecover(y)
    if x & 1 != bit(s, b - 1):
        x = q - x
    P = [x, y, 1, x * y % q]
    if not isoncurve(P):
        raise ValueError("decoding point that is not on curve")
    return P


def checkvalid(s, m, pk):
    if len(s) != b // 4:
        return False
    if len(pk) != b // 8:
        return False
    R = decodepoint(s[: b // 8])
    A = decodepoint(pk)
    S = decodeint(s[b // 8 :])
    h = Hint(encodepoint(R) + pk + m)
    P = scalarmult(B, S)
    Q = edwards_add(R, scalarmult(A, h))
    return encodepoint(P) == encodepoint(Q)
