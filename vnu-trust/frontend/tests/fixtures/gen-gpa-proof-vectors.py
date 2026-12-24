#!/usr/bin/env python3
"""Ban cai DOC LAP (chi thu vien chuan) cua bang chung "GPA >= t" (src/lib/gpaProof.ts): ristretto255 theo RFC 9496,
expand_message_xmd-SHA512 theo RFC 9380, Pedersen + bang chung khoang theo bit (chuyen tu mo ta o dau gpaProof.ts).
Moi lan chay deu tu doi chieu voi vector cua hai RFC (rfc-ristretto255-vectors.json) truoc; lech thi dung.

    python3 gen-gpa-proof-vectors.py > gpa-proof-vectors.json        # Python lap, TS kiem (ngau nhien tat dinh: chay lai ra y het)
    python3 gen-gpa-proof-vectors.py verify <tep.json> [...]         # Python kiem bang chung do TS lap; ma thoat 0 = dung het ky vong
"""
import hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
# Hang so RFC 9496 muc 4.1
D = 37095705934669439343138083508754565189542113879843219016388785533085940283555
SQRT_M1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752
SQRT_AD_MINUS_ONE = 25063068953384623474111414158702152701244531502492656460079210482610430750235
INVSQRT_A_MINUS_D = 54469307008909316920995813868745141605393597292927456921205312896311721017578
ONE_MINUS_D_SQ = 1159843021668779879193775521855586647937357759715417654439879720876111806838
D_MINUS_ONE_SQ = 40440834346308536858101042469323190826248399146238708352240133220865137265952
assert D == -121665 * pow(121666, -1, p) % p
assert SQRT_M1**2 % p == p - 1
assert SQRT_AD_MINUS_ONE**2 % p == (-D - 1) % p
assert INVSQRT_A_MINUS_D**2 * (-1 - D) % p == 1
assert ONE_MINUS_D_SQ == (1 - D * D) % p and D_MINUS_ONE_SQ == (D - 1) ** 2 % p

neg = lambda x: x & 1
absf = lambda x: (p - x) % p if x & 1 else x


def sqrt_ratio(u, v):
    u %= p
    v %= p
    r = u * pow(v, 3, p) * pow(u * pow(v, 7, p), (p - 5) // 8, p) % p
    check = v * r * r % p
    correct = check == u
    flipped = check == (p - u) % p
    flipped_i = check == (p - u) * SQRT_M1 % p
    if flipped or flipped_i:
        r = r * SQRT_M1 % p
    return correct or flipped, absf(r)


ZERO = (0, 1, 1, 0)


def add(P, Q):
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = (Y1 - X1) * (Y2 - X2) % p
    B = (Y1 + X1) * (Y2 + X2) % p
    C = T1 * 2 * D * T2 % p
    E2 = Z1 * 2 * Z2 % p
    E, F, G_, H_ = B - A, E2 - C, E2 + C, B + A
    return (E * F % p, G_ * H_ % p, F * G_ % p, E * H_ % p)


neg_pt = lambda P: ((p - P[0]) % p, P[1], P[2], (p - P[3]) % p)
sub = lambda P, Q: add(P, neg_pt(Q))


def mul(P, n):
    n %= L
    R = ZERO
    while n:
        if n & 1:
            R = add(R, P)
        P = add(P, P)
        n >>= 1
    return R


def eq(P, Q):
    return (P[0] * Q[1] - P[1] * Q[0]) % p == 0 or (P[1] * Q[1] - P[0] * Q[0]) % p == 0


def decode(b):
    assert len(b) == 32
    s = int.from_bytes(b, "little")
    if s >= p or neg(s):
        raise ValueError("ma khong chuan tac")
    ss = s * s % p
    u1, u2 = (1 - ss) % p, (1 + ss) % p
    u2s = u2 * u2 % p
    v = (-(D * u1 * u1) - u2s) % p
    sq, inv = sqrt_ratio(1, v * u2s)
    den_x = inv * u2 % p
    den_y = inv * den_x % p * v % p
    x = absf(2 * s * den_x % p)
    y = u1 * den_y % p
    t = x * y % p
    if not sq or neg(t) or y == 0:
        raise ValueError("khong phai diem")
    return (x, y, 1, t)


def encode(P):
    x0, y0, z0, t0 = P
    u1 = (z0 + y0) * (z0 - y0) % p
    u2 = x0 * y0 % p
    _, inv = sqrt_ratio(1, u1 * u2 * u2)
    den1, den2 = inv * u1 % p, inv * u2 % p
    z_inv = den1 * den2 % p * t0 % p
    if neg(t0 * z_inv % p):
        x, y, den_inv = y0 * SQRT_M1 % p, x0 * SQRT_M1 % p, den1 * INVSQRT_A_MINUS_D % p
    else:
        x, y, den_inv = x0, y0, den2
    if neg(x * z_inv % p):
        y = (p - y) % p
    return absf(den_inv * (z0 - y) % p).to_bytes(32, "little")


def elligator(t):
    r = SQRT_M1 * t * t % p
    u = (r + 1) * ONE_MINUS_D_SQ % p
    v = (-1 - r * D) * (r + D) % p
    sq, s = sqrt_ratio(u, v)
    if not sq:
        s = (p - absf(s * t % p)) % p
    c = p - 1 if sq else r
    N = (c * (r - 1) * D_MINUS_ONE_SQ - v) % p
    w0 = 2 * s * v % p
    w1 = N * SQRT_AD_MINUS_ONE % p
    w2 = (1 - s * s) % p
    w3 = (1 + s * s) % p
    return (w0 * w3 % p, w2 * w1 % p, w1 * w3 % p, w0 * w2 % p)


def derive(b):
    assert len(b) == 64
    half = lambda h: (int.from_bytes(h, "little") & ((1 << 255) - 1)) % p
    return add(elligator(half(b[:32])), elligator(half(b[32:])))


def xmd(msg, dst, n):
    ell = (n + 63) // 64
    assert ell <= 255 and len(dst) <= 255
    dst_p = dst + bytes([len(dst)])
    b0 = hashlib.sha512(bytes(128) + msg + n.to_bytes(2, "big") + b"\0" + dst_p).digest()
    bs = [hashlib.sha512(b0 + b"\1" + dst_p).digest()]
    for i in range(2, ell + 1):
        bs.append(hashlib.sha512(bytes(x ^ y for x, y in zip(b0, bs[-1])) + bytes([i]) + dst_p).digest())
    return b"".join(bs)[:n]


BY = 4 * pow(5, -1, p) % p
_, BX = sqrt_ratio(BY * BY - 1, D * BY * BY + 1)
G = (BX, BY, 1, BX * BY % p)


def check_rfc():
    v = json.load(open(os.path.join(HERE, "rfc-ristretto255-vectors.json")))
    acc = ZERO
    for i, h in enumerate(v["multiples"]):
        assert encode(acc).hex() == h, f"RFC 9496 A.1 B[{i}]"
        assert eq(decode(bytes.fromhex(h)), mul(G, i)), f"RFC 9496 A.1 giai ma B[{i}]"
        acc = add(acc, G)
    for h in v["invalid"]:
        try:
            decode(bytes.fromhex(h))
        except ValueError:
            continue
        raise AssertionError(f"RFC 9496 A.2 phai tu choi {h}")
    for i, o in v["derivations"]:
        assert encode(derive(bytes.fromhex(i))).hex() == o, f"RFC 9496 A.3 {i[:16]}"
    for msg, n, out in v["xmd"]:
        assert xmd(msg.encode(), v["xmdDst"].encode(), n).hex() == out, f"RFC 9380 K.3 {msg[:8]!r} {n}"
    return len(v["multiples"]) + len(v["invalid"]) + len(v["derivations"]) + len(v["xmd"])


RFC_CASES = check_rfc()

# ---- Giao thuc (mo ta o dau gpaProof.ts) ----
VERSION = "vnu-trust/gpa-proof/v1"
H = derive(xmd(b"vnu-trust/gpa-commit/v1/H", b"vnu-trust/gpa-commit/v1/H-ristretto255", 64))
hx = lambda P: encode(P).hex()
sx = lambda s: format(s, "064x")  # vo huong: hex big-endian


def challenge(C, t, points, ctx):
    parts = [VERSION.encode(), encode(G), encode(H), encode(C), str(t).encode()] + [encode(P) for P in points] + \
        [ctx[k].encode() for k in ("contentHash", "vcId", "aud", "nonce")]
    msg = b"".join(len(x).to_bytes(4, "big") + x for x in parts)
    return int.from_bytes(xmd(msg, b"vnu-trust/gpa-proof/v1/challenge", 64), "little") % L


def prove(g, r, t, ctx, rnd):
    assert 0 <= t <= g <= 400
    C = add(mul(G, g), mul(H, r))
    bit = [((g - t) >> i) & 1 for i in range(9)]
    rest = [rnd() for _ in range(8)]
    rs = [(r - sum(x << (i + 1) for i, x in enumerate(rest))) % L] + rest
    work = []
    for i, b in enumerate(bit):
        c = add(mul(G, b), mul(H, rs[i]))
        P = [c, sub(c, G)]
        k, ef, zf = rnd(), rnd(), rnd()
        real, fake = mul(H, k), sub(mul(H, zf), mul(P[1 - b], ef))
        work.append((b, c, k, ef, zf, rs[i], real if b == 0 else fake, fake if b == 0 else real))
    e = challenge(C, t, [w[1] for w in work] + [w[6] for w in work] + [w[7] for w in work], ctx)
    bits = []
    for b, c, k, ef, zf, ri, a0, a1 in work:
        eb = (e - ef) % L
        zb = (k + eb * ri) % L
        bits.append({"c": hx(c), "a0": hx(a0), "a1": hx(a1), "e0": sx(eb if b == 0 else ef),
                     "z0": sx(zb if b == 0 else zf), "z1": sx(zf if b == 0 else zb)})
    return {"v": VERSION, "t": t, "bits": bits}


def verify(proof, commit, t, ctx):
    try:
        def scalar(x):
            s = int(x, 16)
            assert len(x) == 64 and x == x.lower() and s < L
            return s
        assert proof["v"] == VERSION and proof["t"] == t and len(proof["bits"]) == 9 and set(proof) == {"v", "t", "bits"}
        C = decode(bytes.fromhex(commit))
        bits = []
        for b in proof["bits"]:
            assert set(b) == {"c", "a0", "a1", "e0", "z0", "z1"}
            bits.append([decode(bytes.fromhex(b[k])) for k in ("c", "a0", "a1")] + [scalar(b[k]) for k in ("e0", "z0", "z1")])
        e = challenge(C, t, [b[0] for b in bits] + [b[1] for b in bits] + [b[2] for b in bits], ctx)
        total = ZERO
        for i, (c, a0, a1, e0, z0, z1) in enumerate(bits):
            if not eq(mul(H, z0), add(a0, mul(c, e0))):
                return False
            if not eq(mul(H, z1), add(a1, mul(sub(c, G), (e - e0) % L))):
                return False
            total = add(total, mul(c, 1 << i))
        return eq(total, sub(C, mul(G, t)))
    except (AssertionError, ValueError, KeyError, TypeError):
        return False


def drbg(label):
    n = [0]

    def rnd():
        n[0] += 1
        return int.from_bytes(hashlib.sha512(f"vnu-gpa-vector/{label}/{n[0]}".encode()).digest(), "little") % L
    return rnd


def generate():
    cases = []
    ctxs = [
        {"contentHash": "0x" + "ab" * 32, "vcId": "urn:uuid:00000000-0000-4000-8000-000000000001", "aud": "did:vnu:0x" + "11" * 32, "nonce": "bm9uY2UtMQ"},
        {"contentHash": "0x" + "cd" * 32, "vcId": "urn:uuid:đơn-vị-2", "aud": "did:vnu:0x" + "22" * 32, "nonce": "nonce tiếng Việt"},
    ]
    for i, (g, t) in enumerate([(342, 320), (320, 320), (0, 0), (400, 0), (400, 400), (307, 307), (399, 143)]):
        rnd = drbg(i)
        r = rnd()
        ctx = ctxs[i % 2]
        proof = prove(g, r, t, ctx, rnd)
        commit = hx(add(mul(G, g), mul(H, r)))
        assert verify(proof, commit, t, ctx) and not verify(proof, commit, t, {**ctx, "nonce": ctx["nonce"] + "x"})
        cases.append({"name": f"g={g} t={t}", "g": g, "r": sx(r), "t": t, "ctx": ctx, "commit": commit, "proof": proof})
    json.dump({"G": hx(G), "H": hx(H), "cases": cases}, sys.stdout, indent=1, ensure_ascii=False)
    print()


def verify_files(files):
    bad = n = 0
    for f in files:
        data = json.load(open(f, encoding="utf-8"))
        assert data["H"] == hx(H) and data["G"] == hx(G), f"{f}: G/H lech"
        for c in data["cases"]:
            n += 1
            got = verify(c["proof"], c["commit"], c["t"], c["ctx"])
            want = c.get("valid", True)
            # Ca co gia tri mo: cam ket phai tinh lai duoc tu (g, r).
            opened = "r" not in c or hx(add(mul(G, c["g"]), mul(H, int(c["r"], 16)))) == c["commit"]
            if got != want or not opened:
                bad += 1
                print(f"LECH {c['name']}: verify={got} mong={want} camKet={opened}")
    print(f"python: {n - bad}/{n} bang chung dung ky vong; {RFC_CASES} vector RFC dat")
    sys.exit(1 if bad or not n else 0)


if __name__ == "__main__":
    if sys.argv[1:2] == ["verify"]:
        verify_files(sys.argv[2:])
    else:
        generate()
