#!/usr/bin/env python3
"""Sinh vector Merkle cho so la LE bang hashlib.sha3_256 (doc lap voi @noble va Go).
Quy tac: la = H(0x00||contentHash); nut = H(0x01||min||max) (so sanh byte);
nut le cuoi tang duoc day len nguyen. Chay: python3 gen-merkle-odd.py > merkle-odd-vectors.json"""
import hashlib, json

H = lambda b: hashlib.sha3_256(b).digest()
leaf = lambda ch: H(b"\x00" + ch)
node = lambda a, b: H(b"\x01" + min(a, b) + max(a, b))
x = lambda b: "0x" + b.hex()

ch = [H(b"vnu-trust/merkle-odd/contentHash/%d" % i) for i in range(5)]
l = [leaf(c) for c in ch]
r3 = node(node(l[0], l[1]), l[2])
r5 = node(node(node(l[0], l[1]), node(l[2], l[3])), l[4])


out = {
    "contentHashes": [x(c) for c in ch],
    "leaves": [x(v) for v in l],
    "root3": x(r3),
    "root5": x(r5),
    "root3_with_last_duplicated": x(node(node(l[0], l[1]), node(l[2], l[2]))),
    "proofLengths": {"3": [2, 2, 1], "5": [3, 3, 3, 3, 1]},
}
print(json.dumps(out, indent=1))
