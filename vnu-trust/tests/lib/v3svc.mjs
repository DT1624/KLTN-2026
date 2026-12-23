// Tien ich dung chung cho cac bo chay dich vu Go that voi fullnode gia v3 (tests/fakes/fake-chain-v3.mjs).
// Khong phu thuoc batch-builder.mjs. Moi ham nhan `ctx` = { base, call } hoac tu dung tham so, khong giu trang thai toan cuc.
import { Account } from "@aptos-labs/ts-sdk";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { hexOf } from "../fakes/fake-chain-v3.mjs";

export function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}
export const sha3 = (v) => "0x" + createHash("sha3-256").update(typeof v === "string" ? v : canonical(v)).digest("hex");
export const rnd = () => "0x" + randomBytes(32).toString("hex");
/** CIDv1 gia dung hinh dang: "b" + 58 ky tu [a-z2-7] (bai hoc 4). */
export const cidOf = () => "b" + Array.from(randomBytes(58), (b) => "abcdefghijklmnopqrstuvwxyz234567"[b % 32]).join("");
export const stripProof = (d) => { const { proof: _p, ...rest } = d; return rest; };

// ---------- Merkle doc lap (doi chieu vector o tx-binding.mjs) ----------
const sha3b = (...parts) => { const h = createHash("sha3-256"); for (const p of parts) h.update(p); return h.digest(); };
const hb = (s) => Buffer.from(s.replace(/^0x/, ""), "hex");
export const leafOf = (contentHash) => "0x" + sha3b(Buffer.from([0]), hb(contentHash)).toString("hex");
const pairOf = (a, b) => { const x = hb(a), y = hb(b); const [lo, hi] = Buffer.compare(x, y) <= 0 ? [x, y] : [y, x]; return "0x" + sha3b(Buffer.from([1]), lo, hi).toString("hex"); };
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

// ---------- goi API ----------
export function makeCall(base) {
  return async function call(method, path, body, token) {
    const r = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json", ...(token ? { authorization: "Bearer " + token } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const t = await r.text();
    let data; try { data = JSON.parse(t); } catch { data = t.slice(0, 200); }
    return { status: r.status, data };
  };
}
export const errOf = (r) => (typeof r.data === "object" ? r.data?.error : r.data) ?? "";
export const addrOf = (acct) => acct.accountAddress.toStringLong();

/** Ghi DID len chuoi gia bang giao dich that (chu DID tu ky). Tra hash. */
export function registerDidOnChain(chain, address, extra = {}) {
  return chain.tx(address, "did_registry::register_did", [hexOf(`did:vnu:${address}`), hexOf(extra.cid ?? cidOf()), extra.hash ?? rnd()]);
}

/** Tai khoan thu: dang ky + dang nhap tren dich vu. `chainDid` (mac dinh true): ghi DID len chuoi gia truoc.
 *  Tra { acct, address, did, token, sign(msg)->0x.., signBytes(u8)->u8 }. */
export async function newActor(call, chain, o = {}) {
  const acct = o.acct ?? Account.generate();
  const address = addrOf(acct), did = `did:vnu:${address}`;
  if (o.chainDid !== false) registerDidOnChain(chain, address);
  if (o.before) o.before(address);
  const reg = await call("POST", "/entities/register", { address, publicKeyHex: acct.publicKey.toString(), did, label: o.label ?? "Kiem thu v3" });
  if (reg.status !== 201) throw new Error(`dang ky loi ${reg.status}: ${errOf(reg)}`);
  const a = { acct, address, did, pub: acct.publicKey.toString(), sign: (m) => acct.sign(new TextEncoder().encode(m)).toString(), signBytes: (b) => acct.sign(b).toUint8Array() };
  a.login = async () => {
    const ch = await call("POST", "/auth/challenge", { address });
    const signature = acct.sign(new TextEncoder().encode(ch.data.data.message)).toString();
    const vf = await call("POST", "/auth/verify", { address, nonce: ch.data.data.nonce, signature });
    if (vf.status !== 200) throw new Error(`dang nhap loi ${vf.status}: ${errOf(vf)}`);
    a.token = vf.data.data.token; return vf;
  };
  await a.login();
  return a;
}

/** Ban trinh bay (VP) dung nhan va VC. */
export const plainVp = (holderDid, docs, extra = {}) => ({ "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: holderDid, verifiableCredential: docs, ...extra });

export { randomUUID };
