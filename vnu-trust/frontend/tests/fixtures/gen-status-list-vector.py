#!/usr/bin/env python3
"""Sinh tai lieu BitstringStatusListCredential da ky bang thu vien Python (hashlib, gzip, cryptography), doc lap voi Go va giao dien.
GZIP cua Python cho byte khac Go va trinh duyet nen vector nay chung minh hai ben so DAI BIT, khong so byte nen.
Khoa rieng la khoa THU, co dinh (byte 01..20). Chay: python3 gen-status-list-vector.py > status-list-vector.json"""
import base64, gzip, hashlib, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58(b):
    n, s = int.from_bytes(b, "big"), ""
    while n: n, r = divmod(n, 58); s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s
# Chi co khoa ASCII, chuoi va so nguyen nen trung RFC 8785.
jcs = lambda d: json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
sha = lambda b: hashlib.sha256(b).digest()

seed = bytes(range(1, 33))
sk = Ed25519PrivateKey.from_private_bytes(seed)
pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
address = "0x" + hashlib.sha3_256(pub + b"\0").hexdigest()
did = "did:vnu:" + address
indices = [0, 7, 8, 4095, 131071]
bits = bytearray(16384)
for i in indices: bits[i // 8] |= 1 << (7 - i % 8)
url = f"https://example.edu.vn/api/status/{address}/revocation"
doc = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    "id": url, "type": ["VerifiableCredential", "BitstringStatusListCredential"], "issuer": did,
    "validFrom": "2026-12-12T00:00:00.000Z", "validUntil": "2026-12-26T00:00:00.000Z",
    "credentialSubject": {"id": url + "#list", "type": "BitstringStatusList", "statusPurpose": "revocation",
                          "encodedList": "u" + base64.urlsafe_b64encode(gzip.compress(bytes(bits), mtime=0)).decode().rstrip("="), "ttl": 5000},
}
opts = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2026-12-12T00:00:00.000Z",
        "verificationMethod": did + "#key-1", "proofPurpose": "assertionMethod"}
sig = sk.sign(sha(jcs({**opts, "@context": doc["@context"]})) + sha(jcs(doc)))
print(json.dumps({"note": "Sinh boi gen-status-list-vector.py", "privateKeyHex": seed.hex(), "publicKeyHex": "0x" + pub.hex(), "address": address,
                  "did": did, "indices": indices, "doc": {**doc, "proof": {**opts, "proofValue": "z" + b58(sig)}}}, indent=1))
