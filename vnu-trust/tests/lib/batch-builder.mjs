// Dung van bang / lo hop le THEO GOI V2 cho cac kich ban kiem thu backend (che do offline va nghiem ngat).
//
// Dung chung cho cac bo trong tests/api (full-flow, e2e, tamper-check, security-regression, contract, ...).
// Moi lo hop le gom: VC (credentialStatus 2 muc URL /status/<issuer_address>/<purpose>, holder.did khop
// dia chi, validUntil <-> expiresAt), chu ky Ed25519 THAT cua issuer tren canonical(VC bo `proof`),
// la/cay/bang chung Merkle (SHA3-256, la = H(0x00||contentHash), nut = H(0x01||min||max)) va phong bi
// dung cau truc. Cai dat Merkle o day doc lap voi backend (doi chieu vector o frontend/tests/fixtures).
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { base58 } from "@scure/base";
import { sealInbox } from "./envelope.mjs";

export function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}
export const sha3 = (v) => "0x" + createHash("sha3-256").update(typeof v === "string" ? v : canonical(v)).digest("hex");
/** Ban sao nong khong co "proof" (contentHash / la Merkle luon tinh tren VC BO proof). */
export const stripProof = (d) => { const { proof: _p, ...rest } = d; return rest; };
/** Noi dung de bam va de don vi cap ky: VC bo `proof` VA bo `vnu:disclosures` (cac muc thuoc tinh di kem). */
export const credentialContent = (d) => { const { "vnu:disclosures": _d, ...rest } = stripProof(d); return rest; };

/** Tiet lo chon loc, cai doc lap voi frontend/backend: bam muc = SHA3-256("vnu-trust/sd/v1" || 0x00 || JCS([muoi, ten, gia tri])). */
export const sdDigest = (item) => sha3("vnu-trust/sd/v1\0" + canonical(item));
/** { "vnu:…": gia tri } -> { sd: khoi "vnu:sd", items: cac muc di kem }. */
export function conceal(attrs) {
  const items = Object.entries(attrs).map(([k, v]) => [randomBytes(16).toString("base64url"), k, v]);
  return { sd: { alg: "sha3-256", digests: items.map(sdDigest).sort() }, items };
}
/** Ban nguoi hoc dua ra: chi giu muc co ten trong `names`. */
export const disclose = (doc, names) => ({ ...doc, "vnu:disclosures": doc["vnu:disclosures"].filter((x) => names.includes(x[1])) });

/** W3C Data Integrity eddsa-jcs-2022, cai doc lap voi frontend/backend (crypto/sha256 cua node + base58 @scure/base).
 *  signBytes(Uint8Array(64)) -> Uint8Array(64). extra: {domain, challenge} cho ban trinh bay tra loi yeu cau. purpose: assertionMethod (VC, ky boi issuer) | authentication (VP, ky boi holder). */
export function diSign(doc, did, purpose, signBytes, created = new Date().toISOString(), extra = {}) {
  const unsecured = stripProof(doc);
  const head = { type: "DataIntegrityProof", cryptosuite: "eddsa-jcs-2022", created, verificationMethod: `${did}#key-1`, proofPurpose: purpose, ...extra };
  const sha = (x) => createHash("sha256").update(canonical(x)).digest();
  const data = Buffer.concat([sha({ "@context": unsecured["@context"], ...head }), sha(unsecured)]);
  return { ...unsecured, proof: { ...head, proofValue: "z" + base58.encode(signBytes(new Uint8Array(data))) } };
}

export const rnd = () => "0x" + randomBytes(32).toString("hex");
export const fakeTx = rnd;

const sha3b = (...parts) => { const h = createHash("sha3-256"); for (const p of parts) h.update(p); return h.digest(); };
const hb = (s) => Buffer.from(s.replace(/^0x/, ""), "hex");
export const leafOf = (contentHash) => "0x" + sha3b(Buffer.from([0]), hb(contentHash)).toString("hex");
const pairOf = (a, b) => {
  const x = hb(a), y = hb(b);
  const [lo, hi] = Buffer.compare(x, y) <= 0 ? [x, y] : [y, x];
  return "0x" + sha3b(Buffer.from([1]), lo, hi).toString("hex");
};
export function buildTree(leaves) {
  const levels = [leaves];
  while (levels.at(-1).length > 1) {
    const cur = levels.at(-1), next = [];
    for (let i = 0; i < cur.length; i += 2) next.push(i + 1 < cur.length ? pairOf(cur[i], cur[i + 1]) : cur[i]);
    levels.push(next);
  }
  const proofs = leaves.map((_, li) => {
    const p = []; let idx = li;
    for (let l = 0; l < levels.length - 1; l++) { if ((idx ^ 1) < levels[l].length) p.push(levels[l][idx ^ 1]); idx >>= 1; }
    return p;
  });
  return { root: levels.at(-1)[0], proofs };
}

/**
 * Dung mot lo n van bang cho `holder`.
 *  who/holder: { address, did, sign(msg: string) -> chu ky hex (co hoac khong 0x) }  (holder chi can address, did)
 *  base: URL goc cua API (de dien statusListCredential)
 *  indices: mang chi so trang thai LIEN TUC start..start+n-1 (v3) -- start lay tu GET /issuer/status-list/next (nextRange)
 *  o.tweakDoc(i, doc, idx): sua VC TRUOC khi ky;  o.afterSign(i, doc, sig): sua SAU khi ky (la Merkle tinh tren ban cuoi);
 *  o.expiresAt: han + validUntil;  o.itemExpiresAt: ghi de han o hang gui len;  o.signer: ky bang khoa khac;
 *  o.vcType (mac dinh 1); o.fields: truong credentialSubject them vao;
 *  o.selective: dang moi -- o.fields (ten "vnu:…") thanh cac muc tiet lo chon loc, docs[i] mang du muc o "vnu:disclosures"
 *  (gan SAU khi ky va SAU o.afterSign). Mac dinh la dang cu (thuoc tinh phang) de ca hai dang deu duoc kiem.
 */
export function buildBatch(base, who, holder, indices, o = {}) {
  const signer = o.signer ?? who;
  if (!o.allowGap && !indices.every((x, i) => x === indices[0] + i)) throw new Error("buildBatch: chi so phai lien tuc start..start+n-1 (v3); dat o.allowGap de co y lam sai");
  const sigs = [];
  const docs = indices.map((idx, i) => {
    const vcId = "urn:uuid:" + randomUUID();
    const hidden = o.selective ? conceal(o.fields ?? {}) : null;
    let d = {
      "@context": ["https://www.w3.org/ns/credentials/v2"], id: vcId, type: ["VerifiableCredential", "VNUDegreeCredential"],
      issuer: who.did,
      credentialSubject: hidden ? { id: holder.did, "vnu:sd": hidden.sd } : { id: holder.did, degree: "Bachelor " + i, ...(o.fields ?? {}) },
      credentialStatus: ["revocation", "suspension"].map((p) => ({
        type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx),
        statusListCredential: `${base}/status/${who.address}/${p}`,
      })),
    };
    // 137.5 #1: backend kiem thoi han tren chinh ban trinh bay, thieu/sai validFrom => "chua toi ngay hieu luc" (nhu verify.ts);
    // ban dung that (frontend buildCredential) dat validFrom = luc dung. Ghi de bang o.tweakDoc.
    d.validFrom = new Date(Date.now() - 60_000).toISOString();
    if (o.expiresAt) d.validUntil = o.expiresAt;
    if (o.tweakDoc) d = o.tweakDoc(i, d, idx);
    const sig = String(signer.sign(canonical(d))).replace(/^0x/, "");
    sigs.push(sig);
    d = o.afterSign ? o.afterSign(i, d, sig) : d;
    return hidden ? { ...d, "vnu:disclosures": hidden.items } : d;
  });
  const contentHashes = docs.map((d) => sha3(credentialContent(d)));
  const { root, proofs } = buildTree(contentHashes.map(leafOf));
  const itemExpires = "itemExpiresAt" in o ? o.itemExpiresAt : (o.expiresAt ?? null);
  // GD4 (DESIGN_HOLDER_CUSTODY D1/D2): dac ta doi -- item KHONG con holderDid/holderAddress; phong bi lam mu muc holder
  // (kid = inboxTag), kem inboxTag + ackHash. seals[i] giu ackSecret de test xac nhan (ack) hop thu.
  const seals = docs.map((d) => sealInbox(sha3(d.id), who.address));
  const items = docs.map((d, i) => ({
    vcId: d.id, statusIndex: indices[i], contentHash: contentHashes[i],
    proofValue: sigs[i], merkleProof: proofs[i], envelope: seals[i].envelope, inboxTag: seals[i].inboxTag, ackHash: seals[i].ackHash,
    issuedAt: new Date(Date.now() - 60_000).toISOString(), expiresAt: itemExpires,
  }));
  return { who, holder, vcType: o.vcType ?? 1, indices, docs, items, seals, root, proofs, vcIds: docs.map((d) => d.id) };
}

/** v3: chi so cap TUAN TU theo dai lien tuc. Doc `nextIndex` cua don vi (GET /issuer/status-list/next); don vi cap phai dung van bang
 *  voi chi so [nextIndex, nextIndex+n) roi neo mot goc cho dai do (start = nextIndex). Thay /issuer/status-list/free (da bo). */
export async function nextIndex(call, who) {
  const r = await call("GET", "/issuer/status-list/next", null, who.token);
  const v = r.data?.data?.nextIndex;
  if (!Number.isInteger(v)) throw new Error(`/issuer/status-list/next: ${r.status} ${JSON.stringify(r.data).slice(0, 160)}`);
  return v;
}
/** n chi so lien tuc bat dau tu nextIndex cua don vi. */
export async function nextRange(call, who, n) {
  const s = await nextIndex(call, who);
  return Array.from({ length: n }, (_, i) => s + i);
}

/** Buoc 1 cua cap lo (POST /issuer/batches): than {txHash, root, vcType, start, count}; `mut` cho phep lam hong than. */
export function anchorBody(b, txHash = fakeTx(), mut) {
  const body = { txHash, root: b.root, vcType: b.vcType, start: b.indices[0], count: b.indices.length };
  if (mut) mut(body);
  return body;
}
/** Buoc 2 (POST /issuer/batches/{root}/items): than {items} voi cac muc [from, to) cua lo; `mut` lam hong than. */
export function itemsBody(b, from = 0, to = b.items.length, mut) {
  const body = { items: structuredClone(b.items.slice(from, to)) };
  if (mut) mut(body);
  return body;
}
/** So muc toi da moi lan tai (chain.MaxItemsPerUpload). */
export const MAX_ITEMS = 128;

/** Dang ky lo (buoc 1) roi tai phong bi theo cum <= 128 (buoc 2). Tra { b, r, anchor, uploads }:
 *  loi dau tien o buoc nao thi r la phan hoi cua buoc do; thanh cong thi r = { status: 201, data: { success: true, data: { root, inserted, unchanged } } } (tong cac cum).
 *  o.txHash: giao dich neo; o.mutAnchor(body): lam hong than buoc 1; o.mut(body, chunkIndex): lam hong than tung cum buoc 2. */
export async function issueBatch(call, base, who, holder, n = 1, o = {}) {
  const indices = o.indices ?? await nextRange(call, who, n);
  const b = buildBatch(base, who, holder, indices, o);
  const anchor = await call("POST", "/issuer/batches", anchorBody(b, o.txHash ?? fakeTx(), o.mutAnchor), who.token);
  if (anchor.status !== 201) return { b, r: anchor, anchor, uploads: [] };
  const uploads = [];
  let inserted = 0, unchanged = 0;
  for (let from = 0, k = 0; from < b.items.length; from += MAX_ITEMS, k++) {
    const u = await call("POST", `/issuer/batches/${b.root}/items`, itemsBody(b, from, from + MAX_ITEMS, o.mut ? (body) => o.mut(body, k) : undefined), who.token);
    uploads.push(u);
    if (u.status !== 200 && u.status !== 201) return { b, r: u, anchor, uploads };
    inserted += u.data.data.inserted; unchanged += u.data.data.unchanged;
  }
  return { b, r: { status: inserted > 0 ? 201 : 200, data: { success: true, data: { root: b.root, inserted, unchanged } } }, anchor, uploads };
}

/** Bang trinh bay (VP) ban ro mang VC ro; vpHash/proof do ben goi tu ky. */
export function plainVp(holderDid, docs, extra = {}) {
  return { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: holderDid, verifiableCredential: docs, ...extra };
}
