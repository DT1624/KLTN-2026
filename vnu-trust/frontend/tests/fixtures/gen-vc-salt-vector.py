#!/usr/bin/env python3
"""Sinh vector 'van bang co vnu:salt' (muoi CO DINH, khong goi newSalt) bang hashlib doc lap voi @noble va Go.
contentHash = sha3_256(JCS(doc bo proof)); la = sha3_256(0x00 || contentHash). Tai lieu chi co khoa ASCII, chuoi, so nguyen
nen json.dumps(sort_keys, separators, ensure_ascii=False) trung RFC 8785. Chay: python3 gen-vc-salt-vector.py > vc-salt-vector.json"""
import hashlib, json

salt = "AAECAwQFBgcICQoLDA0ODw"  # base64url cua 00 01 .. 0f (16 byte)
doc = {
  "@context": ["https://www.w3.org/ns/credentials/v2", {"vnu": "https://vnu.edu.vn/credentials/v2#"}],
  "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
  "type": ["VerifiableCredential", "VNUDegreeCredential"],
  "name": "Bang Cu nhan", "description": "Van bang mau",
  "issuer": "did:vnu:0x" + "ab" * 32,
  "validFrom": "2026-12-06T00:00:00.000Z",
  "credentialSubject": {"id": "did:vnu:0x" + "cd" * 32, "vnu:fullName": "Nguyễn Văn A", "vnu:classification": "Gioi"},
  "credentialStatus": [{"id": "https://x.test/s#7", "type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "7", "statusListCredential": "https://x.test/s"}],
  "vnu:salt": salt,
}
jcs = lambda d: json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
H = lambda b: hashlib.sha3_256(b).digest()
ch = H(jcs(doc).encode())
leaf = H(b"\x00" + ch)
signed = dict(doc, proof={"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "proofValue": "zIgnoredByStrip"})
out = {"note": "Sinh boi gen-vc-salt-vector.py (hashlib). signed = doc + proof gia; contentHash/leaf tinh tren doc bo proof.",
       "salt": salt, "doc": doc, "signed": signed, "contentHash": "0x" + ch.hex(), "leaf": "0x" + leaf.hex()}
print(json.dumps(out, indent=1, ensure_ascii=False))
