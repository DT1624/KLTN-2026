// Ben xac minh BEN NGOAI cho tai lieu BitstringStatusListCredential: chi dung node:crypto va node:zlib, KHONG nhap ma nao
// cua du an (ke ca tests/lib). Viet theo W3C Bitstring Status List v1.0 ("Validate Algorithm", "Bitstring Expansion
// Algorithm") va VC-DI-EDDSA (eddsa-jcs-2022). Dau vao: tai lieu, khoa cong khai 32 byte (hex) va muc credentialStatus.
import { createHash, createPublicKey, verify } from "node:crypto";
import { gunzipSync } from "node:zlib";

/** RFC 8785 cho du lieu chi gom chuoi, so nguyen, mang, doi tuong. */
function jcs(v) {
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  if (v !== null && typeof v === "object") return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(",")}}`;
  return JSON.stringify(v);
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58(s) {
  let n = 0n;
  for (const c of s) {
    const i = B58.indexOf(c);
    if (i < 0) throw new Error("base58 sai ky tu");
    n = n * 58n + BigInt(i);
  }
  const h = n.toString(16);
  const body = n === 0n ? Buffer.alloc(0) : Buffer.from(h.length % 2 ? `0${h}` : h, "hex");
  return Buffer.concat([Buffer.alloc(/^1*/.exec(s)[0].length), body]);
}

const sha256 = (s) => createHash("sha256").update(s).digest();

/** Kiem chu ky eddsa-jcs-2022; nem loi neu sai. */
function checkProof(doc, publicKeyHex) {
  const { proof, ...unsecured } = doc;
  if (!proof) throw new Error("khong co proof");
  const { proofValue, ...options } = proof;
  if (options.type !== "DataIntegrityProof" || options.cryptosuite !== "eddsa-jcs-2022" || options.proofPurpose !== "assertionMethod") throw new Error("proof khong dung bo mat ma");
  if (String(options.verificationMethod).split("#")[0] !== doc.issuer) throw new Error("khoa ky khong thuoc issuer");
  const data = Buffer.concat([sha256(jcs({ ...options, "@context": doc["@context"] })), sha256(jcs(unsecured))]);
  const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(publicKeyHex.replace(/^0x/, ""), "hex").toString("base64url") }, format: "jwk" });
  if (proofValue[0] !== "z" || !verify(null, data, key, base58(proofValue.slice(1)))) throw new Error("chu ky sai");
}

/** Dai bit da giai nen cua tai lieu (khong kiem chu ky). */
export function expandList(doc) {
  const list = doc.credentialSubject.encodedList;
  if (list[0] !== "u") throw new Error("encodedList khong phai multibase base64url");
  return gunzipSync(Buffer.from(list.slice(1), "base64url"), { maxOutputLength: 1 << 20 });
}

/** Tra 0 hoac 1 la trang thai cua van bang co muc `entry`; nem loi neu tai lieu khong dang tin. */
export function readStatus({ doc, publicKeyHex, entry, now = Date.now() }) {
  checkProof(doc, publicKeyHex);
  if (!doc.type.includes("BitstringStatusListCredential") || doc.credentialSubject.type !== "BitstringStatusList") throw new Error("sai loai tai lieu");
  if (doc.id !== entry.statusListCredential) throw new Error("id khac statusListCredential");
  if (doc.credentialSubject.statusPurpose !== entry.statusPurpose) throw new Error("sai statusPurpose");
  if (Date.parse(doc.validFrom) > now || Date.parse(doc.validUntil) <= now) throw new Error("ngoai thoi han");
  const bits = expandList(doc);
  if (bits.length * 8 < 131072) throw new Error("dai bit qua ngan");
  const index = Number(entry.statusListIndex);
  if (!(index >= 0 && index < bits.length * 8)) throw new Error("chi so ngoai dai bit");
  return (bits[Math.floor(index / 8)] >> (7 - (index % 8))) & 1;
}
