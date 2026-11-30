// Phong bì ĐÚNG CẤU TRÚC cho các kịch bản kiểm thử backend (P3, 13/11/2026).
//
// Backend không giải mã — nó chỉ kiểm cấu trúc phong bì (envelope.service.ts /
// envelope.go) — nên ở đây dùng byte ngẫu nhiên đúng kích thước. Mã hoá THẬT được
// kiểm ở frontend/scripts/vc-crypto-check.ts, chạy chính src/lib/vcCrypto.ts.
import { randomBytes } from "node:crypto";

const b = (n) => randomBytes(n).toString("base64");

export function fakeEnvelope(vcIdHash, holderAddress, issuerAddress, extra = {}) {
  return {
    v: 1, alg: "A256GCM", aad: `vnu-vc:${vcIdHash.toLowerCase()}`, iv: b(12), ct: b(96),
    recipients: [
      { kid: holderAddress, role: "holder", epk: b(32), iv: b(12), wk: b(48) },
      { kid: issuerAddress, role: "issuer", epk: b(32), iv: b(12), wk: b(48) },
    ],
    ...extra,
  };
}

export const fakeShareBlob = () => ({ v: 1, alg: "A256GCM", iv: b(12), ct: b(96) });

// --- GD4 (docs/DESIGN_HOLDER_CUSTODY.md D1): phong bi voi muc holder bi LAM MU ---
// Chep dung cong thuc D1 (X25519 that, HKDF-SHA256 salt = epk) de test backend co the tin vao tag/ackHash.
// Backend khong giai ma, nen ban ma (iv/ct/wk) van la byte ngau nhien dung kich thuoc.
import { x25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { sha3_256 } from "@noble/hashes/sha3";

const hx = (u) => "0x" + Buffer.from(u).toString("hex");
const te = new TextEncoder();

/** Tra { envelope, inboxTag, ackSecret, ackHash }. holderXPub: khoa X25519 cong khai cua holder (mac dinh: ngau nhien). */
export function sealInbox(vcIdHash, issuerAddress, holderXPub = x25519.getPublicKey(x25519.utils.randomPrivateKey())) {
  const eph = x25519.utils.randomPrivateKey();
  const epk = x25519.getPublicKey(eph);
  const shared = x25519.getSharedSecret(eph, holderXPub);
  const inboxTag = hx(hkdf(sha256, shared, epk, te.encode("vnu-trust/inbox-tag/v1"), 16));
  const ackSecret = hx(hkdf(sha256, shared, epk, te.encode("vnu-trust/inbox-ack/v1"), 32));
  const ackHash = hx(sha3_256(Buffer.from(ackSecret.slice(2), "hex")));
  const envelope = {
    v: 1, alg: "A256GCM", aad: `vnu-vc:${vcIdHash.toLowerCase()}`, iv: b(12), ct: b(96),
    recipients: [
      { kid: inboxTag, role: "holder", epk: Buffer.from(epk).toString("base64"), iv: b(12), wk: b(48) },
      { kid: issuerAddress, role: "issuer", epk: b(32), iv: b(12), wk: b(48) },
    ],
  };
  return { envelope, inboxTag, ackSecret, ackHash };
}
