#!/usr/bin/env python3
"""Sinh vector thong diep chung minh doi khoa (docs/DESIGN_KEY_ROTATION.md muc 1), ghep tung byte, doc lap voi
frontend/src/lib/keyRotation.ts va tests/lib/rotation-proof.mjs. Chay: python3 gen-rotation-proof-vector.py > rotation-proof-vector.json"""
import hashlib, json, struct

PREFIX = bytes(31) + b"\x01" + b"\x07account" + b"\x16RotationProofChallenge"  # TypeInfo: 0x1, ten module, ten struct
assert len(b"RotationProofChallenge") == 0x16
auth = lambda pub: hashlib.sha3_256(pub + b"\x00").digest()
pub = lambda n: bytes((n + i) & 0xFF for i in range(32))  # 32 byte tuy y, khong can la diem tren duong cong

def case(note, seq, first, current, new):
    msg = PREFIX + struct.pack("<Q", seq) + auth(first) + auth(current) + b"\x20" + new
    return {"note": note, "sequence": str(seq), "address": "0x" + auth(first).hex(), "authKey": "0x" + auth(current).hex(),
            "newPublicKeyHex": "0x" + new.hex(), "message": "0x" + msg.hex()}

print(json.dumps({"note": "Sinh boi gen-rotation-proof-vector.py.", "cases": [
    case("lan doi dau: khoa xac thuc = dia chi", 7, pub(1), pub(1), pub(65)),
    case("da doi truoc do: khoa xac thuc khac dia chi, so thu tu lon", 2**53 + 1, pub(1), pub(65), pub(129)),
]}, indent=1))
