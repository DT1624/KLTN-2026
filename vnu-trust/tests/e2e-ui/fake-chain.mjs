// Fullnode GIA CO TRANG THAI cho bo test trinh duyet (bai hoc #21: giao dich gia ap he qua vao trang thai,
// view doc lai trang thai). Chay bang: tests/node_modules/.bin/tsx tests/e2e-ui/fake-chain.mjs
//
// - POST /transactions/encode_submission: dung thong diep ky bang frontend/src/lib/bcs.ts (cung ma voi vi).
// - POST /transactions: dung lai thong diep tu JSON, KIEM CHU KY Ed25519 that, kiem sequence + so du gas,
//   roi AP DUNG he qua len trang thai theo ma Move trong contracts-v2/sources (port tung ham, cung ma abort).
// - Ham chua ho tro => success:false, vm_status "MOCK_UNSUPPORTED: <ham>" (khong gia vo thanh cong).
// - Tuyen dieu khien: POST /v1/__ctl {failViews, hangViews, badEncode, roleVersionSkew, ...}; GET /v1/__txs (nhat ky + unsupported).
//   (v2, 70.8: them vc_anchor, status_list, uy quyen 2 cap, can_delegate, view xac minh, cac co loi chuoi.)
// 92.2 (dac ta 03/12/2026, goi publish): fullnode theo hop dong MOI - roots luu `indices`; admin_revoke_root va
//   admin_revoke_did CHI root (1001, kiem root TRUOC); thu hoi goc lat bit moi chi so cua lo va phat RootRevokedEvent
//   roi StatusChangedEvent (dung thu tu vc_anchor.move); view get_root_indices; vc_type chi 1,2,4,8,16 (1020);
//   approve_issuer/grant_admin chan pending_root (1016); renew_issuer; change() revoke chi so dang tam ngung xoa bit
//   tam ngung (C2). KHONG con view get_dids/get_owners (chua tung co trong nut gia).
import http from "node:http";
import { signingMessage, hexToBytes } from "../../frontend/src/lib/bcs.ts";
import { privateKeyFromMnemonic } from "../../frontend/src/lib/mnemonic.ts";
import { ed25519 } from "../../frontend/node_modules/@noble/curves/ed25519.js";
import { sha3_256 } from "../../frontend/node_modules/@noble/hashes/sha3.js";
import { rotationProof } from "../lib/rotation-proof.mjs";
import { ROOT_MNEMONIC, PORTS } from "./config.mjs";

const CONTRACT = (process.env.CONTRACT_ADDRESS ?? "").toLowerCase();
if (!/^0x[0-9a-f]{64}$/.test(CONTRACT)) { console.error("CONTRACT_ADDRESS thieu/sai"); process.exit(1); }
const CHAIN_ID = Number(process.env.CHAIN_ID ?? 250);
const PORT = Number(process.env.PORT ?? PORTS.chain);
const hex = (b) => Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const full = (a) => "0x" + String(a).toLowerCase().replace(/^0x/, "").padStart(64, "0");
const short = (a) => "0x" + (String(a).toLowerCase().replace(/^0x/, "").replace(/^0+/, "") || "0");
const addrOf = (pub) => "0x" + hex(sha3_256(new Uint8Array([...pub, 0])));
const ZERO = full("0x0");
const SHORT_MODULE = short(CONTRACT);
const u8 = (h) => Buffer.from(String(h).replace(/^0x/, ""), "hex");
export const ROOT = addrOf(ed25519.getPublicKey(privateKeyFromMnemonic(ROOT_MNEMONIC)));

// ---------------- trang thai ----------------
// `d` gom moi thu ma giao dich co the sua: chup/khoi phuc nguyen khoi khi giao dich abort.
const freshData = () => ({
  dids: new Map(), didCount: 0,
  admins: new Map(), issuers: new Map(),     // addr -> [role]; role cuoi = hien hanh
  parent: new Map(),                         // issuer -> id ban ghi issuer cha da cap
  nextRoleId: 0, root: ROOT, pending: ZERO,
  roots: new Map(), rootCount: 0,            // goc Merkle (hex) -> ban ghi
  lists: new Map(),                          // issuer -> {used,revoked,suspended:Set, ...}
  held: new Map(),                           // root_hold: goc (hex) -> {by, at, code}
  successor: new Map(),                      // trust_window: don vi -> don vi ke nhiem
  auth: new Map(),                           // 0x1::account: dia chi -> khoa xac thuc (chi khi da doi khoa)
  origin: new Map(),                         // 0x1::account OriginatingAddress: khoa xac thuc -> dia chi
  keyOwner: new Map(), keys: new Map(),      // key_history: khoa cong khai -> dia chi; dia chi -> khoang khoa
});
const S = {
  d: freshData(), version: 1000, accounts: new Map(), txs: new Map(), log: [],
  unsupported: new Set(), faucetMints: 0, viewCalls: {}, // viewCalls: ten view -> so lan goi (76.1: kiem ben xac minh khong goi get_status)
  ctl: { failViews: false, hangViews: false, hangMs: 30000, badEncode: false, failTx: false, roleVersionSkew: 0, coded: true, rootHold: false, trustWindow: false, keyHistory: false, ledgerAhead: 0 },
};
const acct = (a) => { a = full(a); if (!S.accounts.has(a)) S.accounts.set(a, { seq: 0, balance: 0n, exists: false }); return S.accounts.get(a); };
const now = () => Math.floor(Date.now() / 1000) + Number(S.ctl.ledgerAhead); // ctl.ledgerAhead (giay): cho gio chuoi chay toi
const authOf = (a) => S.d.auth.get(full(a)) ?? full(a);

class Abort extends Error { constructor(mod, code) { super(`abort ${code}`); this.mod = mod; this.code = code; } }
const A = (mod, code) => { throw new Abort(mod, code); };
const ev = (mod, name, data) => ({ type: `${SHORT_MODULE}::${mod}::${name}`, guid: { creation_number: "0", account_address: "0x0" }, sequence_number: "0", data });
const OK = 0;

// ---- did_registry ----
const didActive = (a) => S.d.dids.get(full(a))?.status === 1;
const assertDidActive = (a) => { const x = S.d.dids.get(full(a)); if (!x) A("did_registry", 2006); if (x.status !== 1) A("did_registry", 2003); };
function setDidStatus(owner, st, by, reason) {
  const x = S.d.dids.get(full(owner)); if (!x) A("did_registry", 2006);
  if (st === 1 && x.status !== 2) A("did_registry", 2004);
  if (x.status === 3) A("did_registry", 2013);
  x.status = st; x.updated_at = now(); x.suspended_by = st === 2 ? full(by) : ZERO;
  return [ev("did_registry", "DIDStatusChangedEvent", { id: String(x.id), owner: short(owner), changed_by: short(by), new_status: st, reason: "0x" + u8(reason).toString("hex"), at: String(now()) })];
}
// ---- authority (port tu authority.move) ----
const cur = (m, a) => m.get(full(a))?.at(-1);
const isLive = (m, a) => { const r = cur(m, a); return !!r && r.status !== 2; };
const adminError = (a) => {
  a = full(a); if (a === S.d.root) return OK;
  if (!didActive(a)) return 2003;
  const r = cur(S.d.admins, a); if (!r || r.status !== 1) return 1010; return OK;
};
const ownIssuerError = (a, t) => {
  if (!didActive(a)) return 2003;
  const r = cur(S.d.issuers, a); if (!r) return 1005;
  if (r.status !== 1) return 1006;
  if (r.expires_at !== 0 && r.expires_at <= t) return 1012;
  return OK;
};
const parentError = (roleId, t) => {
  const owner = [...S.d.issuers.values()].flat().find((r) => r.id === roleId)?.owner;
  if (cur(S.d.issuers, owner)?.id !== roleId) return 1019;
  return ownIssuerError(owner, t);
};
const issuerError = (a, t) => {
  a = full(a); const e = ownIssuerError(a, t); if (e !== OK) return e;
  const p = S.d.parent.get(a);
  if (p !== undefined && parentError(p, t) !== OK) return 1019;
  return OK;
};
const delegatorError = (a, t) => {
  a = full(a); if (!S.d.issuers.has(a)) return 1011;
  const e = issuerError(a, t); if (e !== OK) return e;
  if ((cur(S.d.issuers, a).vc_type_mask & 32) === 0) return 1017;
  return OK;
};
const isCurrentParent = (parent, sub) => {
  const id = S.d.parent.get(full(sub)); if (id === undefined) return false;
  const owner = [...S.d.issuers.values()].flat().find((r) => r.id === id)?.owner;
  return owner === full(parent) && cur(S.d.issuers, owner)?.id === id;
};
const assertRoot = (s) => { if (s !== S.d.root) A("authority", 1001); };
const assertAdminActive = (s) => { const e = adminError(s); if (e) A(e < 2000 ? "authority" : "did_registry", e); };
const newRole = (owner, version, by, mask, cid, hash, exp) => ({ id: S.d.nextRoleId++, owner, version, approved_by: by, approved_at: now(), vc_type_mask: mask, delegation_vc_cid: cid, delegation_vc_hash: hash, expires_at: exp, status: 1, status_reason: "0x", status_updated_at: now() });
const nextVersion = (m, a) => (cur(m, a)?.version ?? 0) + 1;
const addRole = (m, a, r) => { const l = m.get(a) ?? []; l.push(r); m.set(a, l); };
const setRoleStatus = (r, st, reason) => { r.status = st; r.status_reason = reason; r.status_updated_at = now(); };

function issuerStatus(s, issuer, reason, st) {
  const t = now(); issuer = full(issuer);
  let e = adminError(s);
  if (e !== OK && st !== 1) { // issuer cha dang hop le chi duoc tam ngung / thu hoi
    const p = S.d.parent.get(issuer);
    const owner = p === undefined ? null : [...S.d.issuers.values()].flat().find((r) => r.id === p)?.owner;
    if (owner === s && parentError(p, t) === OK) e = OK;
  }
  if (e !== OK) A(e < 2000 ? "authority" : "did_registry", e);
  const r = cur(S.d.issuers, issuer); if (!r) A("authority", 1005);
  if (r.status === 2) A("authority", 1008);
  if (st === 3 && r.status !== 1) A("authority", 1006);
  if (st === 1 && r.status !== 3) A("authority", 1007);
  setRoleStatus(r, st, reason);
  return [ev("authority", "IssuerStatusChangedEvent", { issuer: short(issuer), by: short(s), new_status: st, reason, at: String(now()) })];
}
function assertCanModerate(caller, target) {
  assertAdminActive(caller); target = full(target);
  if (target === S.d.root) A("authority", 1018);
  if (!(caller === S.d.root || !isLive(S.d.admins, target))) A("authority", 1018);
}

// ---- status_list ----
const LIST_SIZE = 131072;
const listOf = (issuer, create) => {
  issuer = full(issuer); let l = S.d.lists.get(issuer);
  if (!l && create) { l = { used: new Set(), revoked: new Set(), suspended: new Set(), version: 0, updated: 0 }; S.d.lists.set(issuer, l); }
  return l;
};
const assertBatch = (idx) => { const n = idx.length; if (!(n > 0 && n <= 256)) A("vc_anchor", 3011); for (let i = 1; i < n; i++) if (!(BigInt(idx[i]) > BigInt(idx[i - 1]))) A("vc_anchor", 3011); };
const assertReason = (r) => { if (u8(r).length > 64) A("status_list", 3024); };
function markUsed(issuer, idx) {
  const l = listOf(issuer, true);
  for (const i of idx) { const n = Number(i); if (!(n < LIST_SIZE)) A("status_list", 3020); if (l.used.has(n)) A("status_list", 3021); l.used.add(n); }
  l.version++; l.updated = now();
}
const canApply = (l, action, i) => {
  if (!l.used.has(i)) return false;
  const rv = l.revoked.has(i); if (action === 0) return !rv;
  const sp = l.suspended.has(i); if (action === 1) return !rv && !sp;
  return sp && !rv;
};
function statusChange(caller, issuer, indices, reason, action) {
  assertBatch(indices); assertReason(reason);
  issuer = full(issuer); const l = listOf(issuer, false); if (!l) A("status_list", 3022);
  // assert_can_change
  const manageOwn = (a) => { assertDidActive(a); if (cur(S.d.issuers, a)?.status !== 1) A("authority", 1006); };
  if (action === 2) assertAdminActive(caller);
  else if (caller === issuer) manageOwn(caller);
  else if (adminError(caller) === OK) { /* admin duoc */ }
  else { if (!isCurrentParent(caller, issuer)) A("status_list", 3025); manageOwn(caller); }
  const changed = [], skipped = [];
  for (const s of indices) {
    const i = Number(s);
    if (canApply(l, action, i)) {
      if (action === 0) { l.revoked.add(i); l.suspended.delete(i); } else if (action === 1) l.suspended.add(i); else l.suspended.delete(i); // C2: revoke xoa bit tam ngung
      changed.push(String(i));
    } else skipped.push(String(i));
  }
  l.version++; l.updated = now();
  return [ev("status_list", "StatusChangedEvent", { issuer: short(issuer), action, changed, skipped, reason, by: short(caller), at: String(now()) })];
}
const assertActiveIssuerFor = (issuer, vcType) => {
  const e = issuerError(issuer, now()); if (e) A(e < 2000 ? "authority" : "did_registry", e);
  if ((cur(S.d.issuers, issuer).vc_type_mask & vcType) !== vcType) A("authority", 1013);
};
// C3 (L-4): dung MOT trong 1,2,4,8,16. Bit 32 chi la quyen uy quyen trong mat na vai tro, khong phai loai van bang.
const singleType = (t) => [1, 2, 4, 8, 16].includes(Number(t));

// ---------------- he qua tung ham entry ----------------
const FN = {
  "did_registry::register_did"(s, [did, cid, hash]) {
    const didStr = u8(did).toString(); const cidB = u8(cid);
    if (!(didStr.length <= 128 && didStr.startsWith("did:vnu:") && didStr.endsWith(s))) A("did_registry", 2011);
    if (cidB.length < 10 || cidB.length > 128) A("did_registry", 2008);
    if (u8(hash).length !== 32) A("errors", 4001);
    if (S.d.dids.has(s)) A("did_registry", S.d.dids.get(s).status === 3 ? 2013 : 2007);
    const id = S.d.didCount++;
    S.d.dids.set(s, { id, owner: s, did_string: did, document_cid: cid, document_hash: hash, status: 1, created_at: now(), updated_at: now(), version: 1, suspended_by: ZERO });
    return [ev("did_registry", "DIDRegisteredEvent", { id: String(id), owner: short(s), did_string: did, document_cid: cid, at: String(now()) })];
  },
  // Vong 121: chu DID tu cap nhat tai lieu (did_registry.move:175-202): kiem cid/hash, DID ton tai, dang hoat dong, version == expected; version+1.
  "did_registry::update_did_document"(s, [cid, hash, expected]) {
    const cidB = u8(cid); if (cidB.length < 10 || cidB.length > 128) A("did_registry", 2008);
    if (u8(hash).length !== 32) A("errors", 4001);
    const x = S.d.dids.get(s); if (!x) A("did_registry", 2006);
    if (x.status !== 1) A("did_registry", 2003);
    if (x.version !== Number(expected)) A("did_registry", 2009);
    Object.assign(x, { document_cid: cid, document_hash: hash, version: x.version + 1, updated_at: now() });
    return [ev("did_registry", "DIDDocumentUpdatedEvent", { id: String(x.id), owner: short(s), new_document_cid: cid, new_version: String(x.version), at: String(now()) })];
  },
  "did_registry::suspend_own_did"(s) { return setDidStatus(s, 2, s, "0x4f74686572"); },
  "did_registry::reactivate_own_did"(s) {
    const x = S.d.dids.get(s); if (!x) A("did_registry", 2006);
    if (x.status !== 2) A("did_registry", 2004);
    if (x.suspended_by !== s) A("did_registry", 2010);
    return setDidStatus(s, 1, s, "0x4f74686572");
  },
  "authority::grant_admin"(s, [admin]) {
    assertRoot(s); admin = full(admin); assertDidActive(admin);
    if (admin === S.d.root || isLive(S.d.issuers, admin)) A("authority", 1016);
    if (S.d.pending !== ZERO && admin === S.d.pending) A("authority", 1016); // C4 (L-2)
    if (isLive(S.d.admins, admin)) A("authority", 1003);
    addRole(S.d.admins, admin, newRole(admin, nextVersion(S.d.admins, admin), s, 0, "0x", "0x", 0));
    return [ev("authority", "AdminGrantedEvent", { to: short(admin), by: short(s), at: String(now()) })];
  },
  "authority::revoke_admin"(s, [admin, reason]) {
    assertRoot(s); admin = full(admin);
    const r = cur(S.d.admins, admin); if (!r) A("authority", 1002);
    if (r.status === 2) A("authority", 1009);
    setRoleStatus(r, 2, reason);
    return [ev("authority", "AdminRevokedEvent", { to: short(admin), by: short(s), reason, at: String(now()) })];
  },
  "authority::approve_issuer"(s, [issuer, mask, cid, hash, expires]) {
    mask = Number(mask); expires = Number(expires); issuer = full(issuer); const t = now();
    if (!(mask !== 0 && (mask & 63) === mask)) A("authority", 1020);
    if (!(expires === 0 || expires > t)) A("authority", 1012);
    let parentId;
    if (s === S.d.root) { /* khong cha */ }
    else if (isLive(S.d.admins, s)) { assertDidActive(s); }
    else {
      const e = delegatorError(s, t); if (e) A(e < 2000 ? "authority" : "did_registry", e);
      const me = cur(S.d.issuers, s);
      if ((mask & me.vc_type_mask) !== mask) A("authority", 1013);
      if (!(me.expires_at === 0 || (expires !== 0 && expires <= me.expires_at))) A("authority", 1012);
      parentId = me.id;
    }
    const grantsDel = (mask & 32) !== 0, byDel = parentId !== undefined;
    if (grantsDel && s !== S.d.root) A("authority", 1001);
    const needProof = grantsDel || byDel;
    const cidB = u8(cid), hashB = u8(hash);
    if ((needProof || cidB.length) && (cidB.length < 10 || cidB.length > 128)) A("did_registry", 2008);
    if ((needProof || hashB.length) && hashB.length !== 32) A("errors", 4001);
    assertDidActive(issuer);
    if (issuer === S.d.root || isLive(S.d.admins, issuer)) A("authority", 1016);
    if (S.d.pending !== ZERO && issuer === S.d.pending) A("authority", 1016); // C4 (L-2)
    if (isLive(S.d.issuers, issuer)) A("authority", 1004);
    const version = nextVersion(S.d.issuers, issuer);
    if (byDel && version !== 1) A("authority", 1011);
    const role = newRole(issuer, version, s, mask, cid, hash, expires);
    addRole(S.d.issuers, issuer, role);
    if (byDel) S.d.parent.set(issuer, parentId); else S.d.parent.delete(issuer);
    return [ev("authority", "IssuerApprovedEvent", { issuer: short(issuer), by: short(s), vc_type_mask: String(mask), delegation_vc_cid: cid, at: String(t), expires_at: String(expires) })];
  },
  "authority::suspend_issuer"(s, [i, r]) { return issuerStatus(s, i, r, 3); },
  "authority::reactivate_issuer"(s, [i, r]) { return issuerStatus(s, i, r, 1); },
  "authority::revoke_issuer"(s, [i, r]) { return issuerStatus(s, i, r, 2); },
  // C5 (L-3): gia han tai cho. Nguoi goi = admin/root, hoac cha hien hanh cua cap duoi; ban ghi phai ACTIVE (ke ca da het han);
  // han moi > now, > han cu (han cu 0 = vo han => khong gia han duoc), cap duoi <= han cha; giu nguyen id, mat na, phien ban.
  "authority::renew_issuer"(s, [issuer, expires]) {
    issuer = full(issuer); expires = Number(expires); const t = now();
    const e = adminError(s);
    if (e !== OK && !(isCurrentParent(s, issuer) && ownIssuerError(s, t) === OK)) A(e < 2000 ? "authority" : "did_registry", e);
    const r = cur(S.d.issuers, issuer); if (!r) A("authority", 1005);
    if (r.status === 2) A("authority", 1008);
    if (r.status !== 1) A("authority", 1006);
    if (!(expires > t) || r.expires_at === 0 || !(expires > r.expires_at)) A("authority", 1012);
    const pid = S.d.parent.get(issuer);
    if (pid !== undefined) {
      if (parentError(pid, t) !== OK) A("authority", 1019); // delegator_not_active
      const par = [...S.d.issuers.values()].flat().find((x) => x.id === pid);
      if (par && par.expires_at !== 0 && expires > par.expires_at) A("authority", 1012);
    }
    r.expires_at = expires;
    return [ev("authority", "IssuerRenewedEvent", { issuer: short(issuer), by: short(s), expires_at: String(expires), at: String(t) })];
  },
  "authority::propose_root"(s, [n]) {
    assertRoot(s); n = full(n);
    if (n === ZERO || n === s) A("authority", 1021);
    if (isLive(S.d.admins, n) || isLive(S.d.issuers, n)) A("authority", 1016);
    S.d.pending = n; return [ev("authority", "RootTransferProposedEvent", { from: short(s), to: short(n), at: String(now()) })];
  },
  "authority::accept_root"(s) {
    if (S.d.pending === ZERO) A("authority", 1014);
    if (s !== S.d.pending) A("authority", 1015);
    if (isLive(S.d.admins, s) || isLive(S.d.issuers, s)) A("authority", 1016);
    const old = S.d.root; S.d.root = s; S.d.pending = ZERO;
    return [ev("authority", "RootTransferredEvent", { from: short(old), to: short(s), at: String(now()) })];
  },
  "authority::cancel_root_transfer"(s) {
    assertRoot(s); if (S.d.pending === ZERO) A("authority", 1014);
    const c = S.d.pending; S.d.pending = ZERO;
    return [ev("authority", "RootTransferCancelledEvent", { root: short(s), cancelled: short(c), at: String(now()) })];
  },
  "authority::admin_suspend_did"(s, [t, r]) { assertCanModerate(s, t); return setDidStatus(t, 2, s, r); },
  "authority::admin_reactivate_did"(s, [t, r]) {
    assertCanModerate(s, t);
    const x = S.d.dids.get(full(t)); if (!x) A("did_registry", 2006);
    if (x.suspended_by === full(t)) A("did_registry", 2012);
    return setDidStatus(t, 1, s, r);
  },
  "authority::admin_revoke_did"(s, [t, r]) {
    assertRoot(s); // 03/12/2026 (D1): CHI root, kiem truoc assertCanModerate
    assertCanModerate(s, t); const out = setDidStatus(t, 3, s, r); t = full(t);
    const ad = cur(S.d.admins, t); if (ad && ad.status !== 2) { setRoleStatus(ad, 2, r); out.push(ev("authority", "AdminRevokedEvent", { to: short(t), by: short(s), reason: r, at: String(now()) })); }
    const is = cur(S.d.issuers, t); if (is && is.status !== 2) { setRoleStatus(is, 2, r); out.push(ev("authority", "IssuerStatusChangedEvent", { issuer: short(t), by: short(s), new_status: 2, reason: r, at: String(now()) })); }
    return out;
  },
  "vc_anchor::anchor_batch"(s, [root, vcType, indices]) {
    root = String(root).toLowerCase();
    if (u8(root).length !== 32) A("errors", 4001);
    if (!singleType(vcType)) A("vc_anchor", 1020);
    assertBatch(indices);
    if (S.d.roots.has(root)) A("vc_anchor", 3017);
    assertActiveIssuerFor(s, Number(vcType));
    markUsed(s, indices);
    S.d.roots.set(root, { issuer: s, vc_type: Number(vcType), count: indices.length, anchored_at: now(), revoked: false, revoked_at: 0, revoked_by: ZERO, reason: "0x", indices: indices.map(Number) });
    S.d.rootCount++;
    return [ev("vc_anchor", "VCBatchAnchoredEvent", { root, issuer: short(s), vc_type: String(vcType), count: String(indices.length), indices: indices.map(String), at: String(now()) })];
  },
  "vc_anchor::reissue"(s, [root, vcType, newIndex, oldIssuer, oldIndex]) {
    root = String(root).toLowerCase(); oldIssuer = full(oldIssuer);
    if (u8(root).length !== 32) A("errors", 4001);
    if (!singleType(vcType)) A("vc_anchor", 1020);
    if (S.d.roots.has(root)) A("vc_anchor", 3017);
    assertActiveIssuerFor(s, Number(vcType));
    if (!(oldIssuer === s || isCurrentParent(s, oldIssuer))) A("status_list", 3025);
    const l = listOf(oldIssuer, false); const oi = Number(oldIndex);
    if (!l || !l.used.has(oi)) A("status_list", 3026);
    if (l.revoked.has(oi)) A("errors", 3004);
    if (l.suspended.has(oi)) A("errors", 3027);
    l.revoked.add(oi); l.version++; l.updated = now();
    const e1 = ev("status_list", "StatusChangedEvent", { issuer: short(oldIssuer), action: 0, changed: [String(oi)], skipped: [], reason: "0x7265706c61636564", by: short(s), at: String(now()) });
    markUsed(s, [newIndex]);
    S.d.roots.set(root, { issuer: s, vc_type: Number(vcType), count: 1, anchored_at: now(), revoked: false, revoked_at: 0, revoked_by: ZERO, reason: "0x", indices: [Number(newIndex)] });
    S.d.rootCount++;
    return [e1,
      ev("vc_anchor", "VCBatchAnchoredEvent", { root, issuer: short(s), vc_type: String(vcType), count: "1", indices: [String(newIndex)], at: String(now()) }),
      ev("vc_anchor", "VCReissuedEvent", { root, issuer: short(s), new_index: String(newIndex), old_issuer: short(oldIssuer), old_index: String(oi), at: String(now()) })];
  },
  // CHI root (1001, kiem TRUOC moi kiem khac); thu hoi goc lat bit "thu hoi" cua moi chi so trong lo (xoa luon bit tam ngung)
  // va phat RootRevokedEvent TRUOC, StatusChangedEvent SAU (vc_anchor.move: emit roi status_list::revoke_batch_for_root).
  "vc_anchor::admin_revoke_root"(s, [root, reason]) {
    root = String(root).toLowerCase(); assertRoot(s); assertReason(reason);
    const r = S.d.roots.get(root); if (!r) A("vc_anchor", 3018);
    if (r.revoked) A("vc_anchor", 3019);
    Object.assign(r, { revoked: true, revoked_at: now(), revoked_by: s, reason });
    const out = [ev("vc_anchor", "RootRevokedEvent", { root, issuer: short(r.issuer), by: short(s), reason, at: String(now()) })];
    const l = listOf(r.issuer, false); const changed = [], skipped = [];
    for (const i of r.indices) {
      if (canApply(l, 0, i)) { l.suspended.delete(i); l.revoked.add(i); changed.push(String(i)); } else skipped.push(String(i));
    }
    l.version++; l.updated = now();
    out.push(ev("status_list", "StatusChangedEvent", { issuer: short(r.issuer), action: 0, changed, skipped, reason, by: short(s), at: String(now()) }));
    return out;
  },
  // root_hold (143.17): suspend_root(admin, goc, ma 0..8) / reinstate_root(admin, goc); thu tu kiem theo root_hold.move.
  "root_hold::suspend_root"(s, [root, code]) {
    root = String(root).toLowerCase(); code = Number(code);
    if (!Number.isInteger(code) || code < 0 || code > 8) A("errors", 3032);
    if (adminError(s) !== OK) A("authority", 1002);
    const r = S.d.roots.get(root); if (!r) A("vc_anchor", 3018);
    if (r.revoked) A("vc_anchor", 3019);
    if (S.d.held.has(root)) A("root_hold", 3040);
    S.d.held.set(root, { by: s, at: now(), code });
    return [ev("root_hold", "RootSuspendedEvent", { root, by: short(s), reason_code: code, at: String(now()) })];
  },
  "root_hold::reinstate_root"(s, [root]) {
    root = String(root).toLowerCase();
    if (adminError(s) !== OK) A("authority", 1002);
    if (!S.d.held.has(root)) A("root_hold", 3041);
    S.d.held.delete(root);
    return [ev("root_hold", "RootReinstatedEvent", { root, by: short(s), at: String(now()) })];
  },
  // key_history.move: cung thu tu kiem; framework kiem khoa cu va hai chu ky chung minh. Doi khoa ngoai module: POST /__rotate.
  "key_history::rotate_key"(s, [oldPub, newPub, byOld, byNew], sequence) {
    if (u8(oldPub).length !== 32 || u8(newPub).length !== 32) A("key_history", 2020);
    if (!didActive(s)) A("key_history", 2003);
    const natural = addrOf(u8(newPub));
    if (newPub === oldPub || natural === s || S.d.keyOwner.get(newPub) === s) A("key_history", 2021);
    if (S.d.keyOwner.has(newPub) || S.d.dids.has(natural)) A("key_history", 2022);
    const t = now(), list = [...(S.d.keys.get(s) ?? [])], last = list.at(-1); // close_current
    let drifted = !last && addrOf(u8(oldPub)) !== s;
    if (last) { last.to = t; if (last.public_key !== oldPub) { last.exact = false; drifted = true; } }
    if (!last || drifted) list.push({ public_key: oldPub, from: last ? last.from : 0, to: t, exact: !drifted });
    list.push({ public_key: newPub, from: t, to: 0, exact: true });
    if (list.length > 32) A("key_history", 2023);
    if (addrOf(u8(oldPub)) !== authOf(s)) throw new Error("Move abort in 0x1::account: EWRONG_CURRENT_PUBLIC_KEY(0x10007): ");
    const m = rotationProof({ sequence, address: s, authKey: authOf(s), newPublicKeyHex: newPub });
    if (!ed25519.verify(u8(byOld), m, u8(oldPub)) || !ed25519.verify(u8(byNew), m, u8(newPub))) {
      throw new Error("Move abort in 0x1::account: EINVALID_PROOF_OF_KNOWLEDGE(0x10008): ");
    }
    S.d.keys.set(s, list);
    if (!S.d.keyOwner.has(oldPub)) S.d.keyOwner.set(oldPub, s);
    S.d.keyOwner.set(newPub, s);
    S.d.origin.delete(authOf(s)); S.d.origin.set(natural, s); S.d.auth.set(s, natural);
    return [ev("key_history", "KeyRotatedEvent", { owner: short(s), old_public_key: oldPub, new_public_key: newPub, drifted, at: String(t) })];
  },
  "status_list::revoke"(s, [i, ix, r]) { return statusChange(s, i, ix, r, 0); },
  "status_list::suspend"(s, [i, ix, r]) { return statusChange(s, i, ix, r, 1); },
  "status_list::reinstate"(s, [i, ix, r]) { return statusChange(s, i, ix, r, 2); },
};

// ---------------- ham *_coded (ly do = ma u8 0..8) ----------------
// Mo phong goi da nang cap phan *_coded (authority, vc_anchor, status_list): CO TRANG THAI, dung chung than ham voi ban cu;
// ly do ghi len chuoi la "RC" + 2 chu so (constants::reason_bytes) nen su kien/audit mang dung chuoi do (hex cua "RC04" ...).
// ctl.coded=false => goi CHUA co cac ham *_coded (module van co): fullnode tra dung thong diep that "could not find entry function by".
// Cac module moi root_hold / trust_window / verifier_view thi KHONG co o ca hai che do (giong production luc do: "Module ... can't be found").
const MISSING_MODULES = new Set(["root_hold", "trust_window", "verifier_view", "key_history"]);
// 143.17: ctl.rootHold=true => goi CO module root_hold (CO TRANG THAI: S.d.held); mac dinh false giu hanh vi cu (module thieu).
const isMissingMod = (mod) => MISSING_MODULES.has(mod) && !(mod === "root_hold" && S.ctl.rootHold === true)
  && !(mod === "trust_window" && S.ctl.trustWindow === true) // ctl.trustWindow: goi CO trust_window, trang thai S.d.successor (chua gia lap cua so)
  && !((mod === "key_history" || mod === "verifier_view") && S.ctl.keyHistory === true); // ctl.keyHistory: goi CO doi khoa (kem verifier_view)
const CODED_OF = ["authority::revoke_admin", "authority::suspend_issuer", "authority::reactivate_issuer", "authority::revoke_issuer",
  "authority::admin_suspend_did", "authority::admin_reactivate_did", "authority::admin_revoke_did", "vc_anchor::admin_revoke_root",
  "status_list::revoke", "status_list::suspend", "status_list::reinstate"];
const reasonHex = (code) => "0x" + Buffer.from("RC" + String(code).padStart(2, "0")).toString("hex");
for (const legacy of CODED_OF) {
  FN[legacy + "_coded"] = (s, args) => {
    const code = Number(args[args.length - 1]);
    if (!Number.isInteger(code) || code < 0 || code > 8) A("errors", 3032); // E_INVALID_REASON_CODE
    return FN[legacy](s, [...args.slice(0, -1), reasonHex(code)]);
  };
}
// Tra {mod, fn} neu entry khong ton tai tren "goi" hien tai theo thong diep that cua fullnode; null neu co.
const MISSING_PREFIX = "could not find entry function by 0x" + CONTRACT_HEX() + "::";
function CONTRACT_HEX() { return CONTRACT.replace(/^0x/, "").toLowerCase(); }
const lookupFn = (mod, name) => {
  if (isMissingMod(mod)) return { missing: `Module ModuleId { address: ${CONTRACT_HEX()}, name: Identifier("${mod}") } can't be found` };
  if (name.endsWith("_coded") && S.ctl.coded === false) return { missing: MISSING_PREFIX + mod + "::" + name };
  return { f: FN[`${mod}::${name}`] };
};

// ---------------- view ----------------
const roleTuple = (r) => [short(r.approved_by), String(r.vc_type_mask), r.delegation_vc_cid, r.delegation_vc_hash, String(r.expires_at), r.status];
const bitmap = (set) => { const b = Buffer.alloc(16384); for (const i of set) b[i >> 3] |= 128 >> (i % 8); return "0x" + b.toString("hex"); };
// key_history.move: get_current_key (state) va check_key_at.
const keyState = (a) => { const l = S.d.keys.get(full(a)); return l ? (addrOf(u8(l.at(-1).public_key)) === authOf(a) ? 1 : 2) : authOf(a) === full(a) ? 0 : 2; };
function checkKeyAt(owner, pub, t) {
  if (u8(pub).length !== 32) return 0;
  const auth = addrOf(u8(pub)), native = auth === full(owner), onChain = auth === authOf(owner), state = keyState(owner), list = S.d.keys.get(full(owner));
  if (!list) return state === 0 ? (native ? 1 : 0) : native || onChain ? 2 : 0;
  let best = 0;
  for (const p of list) if (p.public_key === pub && t >= p.from && (p.to === 0 || t <= p.to)) { if (p.exact && (p.to !== 0 || state === 1)) return 1; best = 2; }
  return (native && t <= list[0].to) || (onChain && t >= list.at(-1).from) ? 2 : best;
}
// verifier_view.move: chi co khi ctl.keyHistory.
const issuerSnap = (a) => {
  const r = cur(S.d.issuers, a), l = listOf(a);
  return { did_active: didActive(a), role_exists: !!r, active: issuerError(a, now()) === OK, approved_by: short(r?.approved_by ?? ZERO), vc_type_mask: String(r?.vc_type_mask ?? 0),
    expires_at: String(r?.expires_at ?? 0), status: r?.status ?? 0, delegation_vc_cid: r?.delegation_vc_cid ?? "0x", delegation_vc_hash: r?.delegation_vc_hash ?? "0x",
    used: bitmap(l?.used ?? []), revoked: bitmap(l?.revoked ?? []), suspended: bitmap(l?.suspended ?? []) };
};
const batchSnap = (root) => {
  const [exists, issuer, vc_type, count, anchored_at, revoked, revoked_at] = VIEWS["vc_anchor::get_root"]([root]);
  const [held, held_by, held_at, held_reason] = VIEWS["root_hold::is_root_suspended"]([root]);
  return { exists, issuer, vc_type, count, anchored_at, revoked, revoked_at, indices: VIEWS["vc_anchor::get_root_indices"]([root])[0], held, held_by, held_at, held_reason };
};
const bundleOf = (i, h, r) => ({ issuer: issuerSnap(i), batch: batchSnap(r), holder_did_active: didActive(h), valid_at_anchor: true,
  window_index: "18446744073709551615", successor: short(S.d.successor.get(full(i)) ?? ZERO) });
const VIEWS = {
  "root_hold::is_root_suspended": ([root]) => { const h = S.d.held.get(String(root).toLowerCase()); return h ? [true, short(h.by), String(h.at), h.code] : [false, short(ZERO), "0", 0]; },
  "trust_window::get_windows": () => [[]],
  "trust_window::issuer_valid_at": () => [true, "18446744073709551615"], // khong co cua so nao: (true, NO_WINDOW)
  "trust_window::get_successor": ([a]) => [short(S.d.successor.get(full(a)) ?? ZERO)],
  "key_history::get_current_key": ([a]) => { const s = keyState(a); return [s, s === 1 ? S.d.keys.get(full(a)).at(-1).public_key : "0x", authOf(a)]; },
  "key_history::get_key_history": ([a]) => [(S.d.keys.get(full(a)) ?? []).map((p) => ({ ...p, from: String(p.from), to: String(p.to) }))],
  "verifier_view::get_issuer_snapshot": ([a]) => [issuerSnap(a)],
  "verifier_view::get_batch_snapshot": ([r]) => [batchSnap(r)],
  "verifier_view::get_verify_bundle": ([i, h, r]) => [bundleOf(i, h, r)],
  "verifier_view::get_verify_bundle_with_keys": ([i, h, r, k]) => {
    const b = bundleOf(i, h, r);
    return [{ bundle: b, issuer_key_status: b.batch.exists ? checkKeyAt(i, String(k).toLowerCase(), Number(b.batch.anchored_at)) : 0, holder_auth_key: authOf(h) }];
  },
  "key_history::find_owner_by_key": ([k]) => {
    if (u8(k).length !== 32) A("key_history", 2020);
    const auth = addrOf(u8(k)), owner = S.d.keyOwner.get(String(k).toLowerCase());
    return owner ? [true, short(owner), authOf(owner) === auth] : [false, short(auth), authOf(auth) === auth];
  },
  "did_registry::has_active_did": ([a]) => [didActive(a)],
  "did_registry::resolve_did_by_owner": ([a]) => { const x = S.d.dids.get(full(a)); if (!x) A("did_registry", 2006); return [x.did_string, x.document_cid, x.document_hash, x.status, String(x.version)]; },
  "did_registry::resolve_did": ([h]) => { const x = [...S.d.dids.values()].find((y) => y.did_string === String(h).toLowerCase()); if (!x) A("did_registry", 2002); return [x.did_string, x.document_cid, x.document_hash, x.status, String(x.version)]; },
  "did_registry::get_did_by_owner": ([a]) => { const x = S.d.dids.get(full(a)); if (!x) A("did_registry", 2006); return [{ ...x, id: String(x.id), owner: short(x.owner), created_at: String(x.created_at), updated_at: String(x.updated_at), version: String(x.version), suspended_by: short(x.suspended_by) }]; },
  "did_registry::total_dids": () => [String(S.d.didCount)],
  "authority::is_active_admin": ([a]) => [adminError(a) === OK],
  "authority::is_active_issuer": ([a]) => [issuerError(a, now()) === OK],
  "authority::can_delegate": ([a]) => [adminError(a) === OK || delegatorError(a, now()) === OK],
  "authority::get_root_admin": () => [short(S.d.root)],
  "authority::get_pending_root": () => [short(S.d.pending)],
  "authority::get_delegator": ([a]) => { const id = S.d.parent.get(full(a)); if (id === undefined) return [short(ZERO)]; return [short([...S.d.issuers.values()].flat().find((r) => r.id === id).owner)]; },
  "authority::stats": () => [String(S.d.admins.size), String(S.d.issuers.size)],
  // Vong 140: danh sach vai tro / DID cho trang quan tri (dinh dang do tu fullnode that 09/12/2026: vector<address> rut gon;
  // DIDRecord voi did_string hex, owner rut gon, status so, u64 chuoi). get_admins/get_issuers giu MOI dia chi tung co vai tro.
  // Vong 140b: moi ban ghi vai tro (ca phien ban cu) theo thu tu id, cung hinh dang get_role.
  "authority::get_roles_paginated": ([start, limit]) => {
    start = Number(start); limit = Number(limit); if (!(limit > 0 && limit <= 200)) A("authority", 2016);
    const all = [...S.d.admins.values(), ...S.d.issuers.values()].flat().sort((a, b) => a.id - b.id);
    return [all.slice(start, start + limit).map((r) => ({ owner: short(r.owner), version: String(r.version), approved_by: short(r.approved_by),
      approved_at: String(r.approved_at), vc_type_mask: String(r.vc_type_mask), delegation_vc_cid: r.delegation_vc_cid, delegation_vc_hash: r.delegation_vc_hash,
      expires_at: String(r.expires_at), status: r.status, status_reason: r.status_reason, status_updated_at: String(r.status_updated_at) }))];
  },
  "authority::get_admins": () => [[...S.d.admins.keys()].map(short)],
  "authority::get_issuers": () => [[...S.d.issuers.keys()].map(short)],
  "did_registry::get_dids_paginated": ([start, limit]) => {
    start = Number(start); limit = Number(limit); if (!(limit > 0 && limit <= 200)) A("did_registry", 2016);
    const all = [...S.d.dids.values()].sort((a, b) => a.id - b.id);
    return [all.slice(start, start + limit).map((x) => ({ ...x, id: String(x.id), owner: short(x.owner), created_at: String(x.created_at), updated_at: String(x.updated_at), version: String(x.version), suspended_by: short(x.suspended_by) }))];
  },
  // Vong 121: struct RoleRecord NGUYEN HINH nhu fullnode that (dich thuc vong 121: u64 la chuoi, status la so, dia chi rut gon, vector<u8> la hex).
  // Giong get_info: admin con song thi tra ban ghi admin, nguoc lai ban ghi issuer; khong co -> abort 2006.
  "authority::get_role": ([a]) => {
    a = full(a); const ad = S.d.admins.get(a), is = S.d.issuers.get(a);
    if (!ad && !is) {
      // Quan tri goc co ban ghi vai tro tren chuoi that (doi chieu vong 121: version "1", approved_by = chinh no, khong co CID); khong thi view tra abort 400 ma giao dien (ProfileUpdateBanner) goi cho root.
      if (a === S.d.root) { const t = String((S.d.rootRoleAt ??= now())); return [{ owner: short(a), version: "1", approved_by: short(a), approved_at: t, vc_type_mask: "0", delegation_vc_cid: "0x", delegation_vc_hash: "0x" + "00".repeat(32), expires_at: "0", status: 1, status_reason: "0x", status_updated_at: t }]; }
      A("authority", 2006);
    }
    const r = (ad && (!is || isLive(S.d.admins, a)) ? ad : is).at(-1);
    return [{ owner: short(a), version: String(r.version + Number(S.ctl.roleVersionSkew || 0)), // ctl.roleVersionSkew: gia lap quyen doi tren chuoi sau khi ho so da ghi (e2e 5.2g/5.2h)
       approved_by: short(r.approved_by), approved_at: String(r.approved_at), vc_type_mask: String(r.vc_type_mask),
      delegation_vc_cid: r.delegation_vc_cid, delegation_vc_hash: r.delegation_vc_hash, expires_at: String(r.expires_at), status: r.status, status_reason: r.status_reason, status_updated_at: String(r.status_updated_at) }];
  },
  "authority::get_info": ([a]) => {
    a = full(a); const ad = S.d.admins.get(a), is = S.d.issuers.get(a);
    if (!ad && !is) A("authority", 2006);
    const l = ad && (!is || isLive(S.d.admins, a)) ? ad : is; return roleTuple(l.at(-1));
  },
  "vc_anchor::root_count": () => [String(S.d.rootCount)],
  "vc_anchor::get_root": ([root]) => { const r = S.d.roots.get(String(root).toLowerCase()); if (!r) return [false, short(ZERO), "0", "0", "0", false, "0"]; return [true, short(r.issuer), String(r.vc_type), String(r.count), String(r.anchored_at), r.revoked, String(r.revoked_at)]; },
  // C1: thay index_in_root (hoi tung chi so lam lo van bang cu the cho nut day du). Goc chua neo => []. vector<u64> = mang chuoi.
  "vc_anchor::get_root_indices": ([root]) => { const r = S.d.roots.get(String(root).toLowerCase()); return [r ? r.indices.map(String) : []]; },
  "vc_anchor::is_index_used": ([i, n]) => [!!listOf(i)?.used.has(Number(n))],
  "status_list::get_status": ([i, n]) => { const l = listOf(i); n = Number(n); return l ? [l.used.has(n), l.revoked.has(n), l.suspended.has(n)] : [false, false, false]; },
  "status_list::get_list_meta": ([i]) => { const l = listOf(i); return l ? [true, String(l.used.size), String(l.revoked.size), String(l.suspended.size), String(l.version), String(l.updated)] : [false, "0", "0", "0", "0", "0"]; },
  "status_list::get_status_list": ([i, p]) => { p = Number(p); if (![0, 1, 2].includes(p)) A("status_list", 3023); const l = listOf(i); return [l ? bitmap(p === 0 ? l.revoked : p === 1 ? l.suspended : l.used) : bitmap([])]; },
};

// ---------------- HTTP ----------------
const cors = { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "GET,POST,OPTIONS" };
const send = (res, code, body, extra = {}) => { res.writeHead(code, { "content-type": "application/json", ...cors, ...extra }); res.end(body === undefined ? "" : JSON.stringify(body)); };
const readBody = (req) => new Promise((ok) => { let d = ""; req.on("data", (c) => (d += c)); req.on("end", () => ok(d)); });
const parseFn = (f) => { const [a, m, n] = String(f).split("::"); return { addr: full(a), mod: m, name: n }; };
/** Nut tu choi giao dich truoc khi chay, dung than loi that (do tren scripts/localnet.sh). */
const INVALID_TX = (code, vm_error_code) => ({ message: `Invalid transaction: Type: Validation Code: ${code}`, error_code: "vm_error", vm_error_code });
const abortStatus = (e) => `Move abort in ${short(CONTRACT)}::${e.mod}: 0x${e.code.toString(16)}`;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x"); const p = url.pathname.replace(/^\/v1/, "");
  if (req.method === "OPTIONS") return send(res, 204);
  try {
    if (req.method === "GET" && (p === "/" || p === "")) return send(res, 200, { chain_id: CHAIN_ID, ledger_version: String(S.version), ledger_timestamp: String(now() * 1e6), node_role: "full_node" });
    if (req.method === "GET" && p === "/estimate_gas_price") return send(res, 200, { gas_estimate: 100, deprioritized_gas_estimate: 100, prioritized_gas_estimate: 100 });
    if (req.method === "GET" && p === "/__txs") return send(res, 200, { log: S.log, faucetMints: S.faucetMints, viewCalls: S.viewCalls, unsupported: [...S.unsupported], ctl: S.ctl });
    if (req.method === "POST" && p === "/__ctl") { Object.assign(S.ctl, JSON.parse(await readBody(req))); return send(res, 200, S.ctl); }
    // 90.6: gieo truc tiep mot lo da neo (goc + chi so 'used') de pha 3 dung du lieu lon ma khong ky hang tram giao dich.
    // Cung ket qua nhu anchor_batch thanh cong (markUsed + roots), khong kiem quyen; chi dung trong bo test.
    if (req.method === "POST" && p === "/__seed") {
      const b = JSON.parse(await readBody(req)); const root = String(b.root).toLowerCase();
      if (u8(root).length !== 32 || S.d.roots.has(root)) return send(res, 400, { message: "seed: goc sai hoac da co" });
      try { markUsed(b.issuer, b.indices); } catch (e) { return send(res, 400, { message: "seed: " + e.message }); }
      S.d.roots.set(root, { issuer: full(b.issuer), vc_type: Number(b.vcType), count: b.indices.length, anchored_at: now(), revoked: false, revoked_at: 0, revoked_by: ZERO, reason: "0x", indices: b.indices.map(Number) });
      S.d.rootCount++;
      return send(res, 200, { ok: true, count: b.indices.length });
    }
    // 143.17: gieo truc tiep mot lo dang bi tam giu (nhu suspend_root thanh cong, khong kiem quyen).
    if (req.method === "POST" && p === "/__hold") {
      const b = JSON.parse(await readBody(req)); const root = String(b.root).toLowerCase();
      if (b.held === false) S.d.held.delete(root); else S.d.held.set(root, { by: S.d.root, at: now(), code: Number(b.code ?? 0) });
      return send(res, 200, { ok: true, held: S.d.held.size });
    }
    // Chu tai khoan doi khoa NGOAI goi nay (goi thang framework): chi khoa xac thuc va OriginatingAddress doi.
    if (req.method === "POST" && p === "/__rotate") {
      const b = JSON.parse(await readBody(req)); const a = full(b.address), auth = addrOf(u8(b.publicKeyHex));
      S.d.origin.delete(authOf(a)); S.d.origin.set(auth, a); S.d.auth.set(a, auth);
      return send(res, 200, { ok: true });
    }
    // Gieo truc tiep don vi ke nhiem (nhu link_successor thanh cong, khong kiem quyen).
    if (req.method === "POST" && p === "/__successor") {
      const b = JSON.parse(await readBody(req)); S.d.successor.set(full(b.issuer), full(b.successor));
      return send(res, 200, { ok: true });
    }
    let m;
    if (req.method === "GET" && (m = p.match(/^\/accounts\/(0x[0-9a-fA-F]+)$/))) {
      const a = acct(m[1]); if (!a.exists) return send(res, 404, { message: "Account not found", error_code: "account_not_found" });
      return send(res, 200, { sequence_number: String(a.seq), authentication_key: authOf(m[1]) });
    }
    if (req.method === "GET" && (m = p.match(/^\/accounts\/(0x[0-9a-fA-F]+)\/balance\//))) {
      const a = acct(m[1]); if (!a.exists) return send(res, 404, { message: "Account not found", error_code: "account_not_found" });
      return send(res, 200, String(a.balance));
    }
    if (req.method === "POST" && p === "/mint") {
      const q = url.searchParams; const a = acct(q.get("address")); a.exists = true; a.balance += BigInt(q.get("amount") ?? 0); S.faucetMints++;
      return send(res, 200, ["0x" + hex(sha3_256(new TextEncoder().encode("mint" + S.faucetMints)))]);
    }
    if (req.method === "POST" && p === "/view") {
      const b = JSON.parse(await readBody(req)); const { addr, mod, name } = parseFn(b.function);
      if (S.ctl.hangViews) { await new Promise((r) => setTimeout(r, S.ctl.hangMs)); return res.destroy(); }
      if (S.ctl.failViews) return send(res, 500, { message: "mock: fullnode loi noi bo (failViews)", error_code: "internal_error" });
      if (b.function === "0x1::account::originating_address") { const o = S.d.origin.get(full(b.arguments[0])); return send(res, 200, [{ vec: o ? [short(o)] : [] }]); }
      if (addr !== CONTRACT) return send(res, 400, { message: "wrong module address", error_code: "module_not_found" });
      S.viewCalls[`${mod}::${name}`] = (S.viewCalls[`${mod}::${name}`] ?? 0) + 1;
      if (isMissingMod(mod)) return send(res, 400, { message: lookupFn(mod, name).missing, error_code: "invalid_input", vm_error_code: null }); // thong diep THAT cua fullnode, khong tinh la "unsupported"
      const f = VIEWS[`${mod}::${name}`];
      if (!f) { S.unsupported.add("view " + mod + "::" + name); return send(res, 400, { message: `MOCK_UNSUPPORTED view ${mod}::${name}`, error_code: "function_not_found" }); }
      try { return send(res, 200, f(b.arguments ?? [])); }
      catch (e) { if (e instanceof Abort) { console.error(`view abort ${mod}::${name} ${JSON.stringify(b.arguments ?? []).slice(0, 120)}`); return send(res, 400, { message: abortStatus(e), error_code: "vm_error", vm_error_code: 4016 }); } throw e; }
    }
    if (req.method === "POST" && p === "/transactions/encode_submission") {
      const t = JSON.parse(await readBody(req));
      { // ham/module chua co tren goi: fullnode that tu choi NGAY o encode_submission (400 invalid_input), khong chay giao dich
        const pf = parseFn(String(t.payload?.function ?? "")); const lk = pf.addr === CONTRACT ? lookupFn(pf.mod, pf.name) : {};
        if (lk.missing) return send(res, 400, { message: "The given transaction is invalid: Failed to parse transaction payload: " + lk.missing, error_code: "invalid_input", vm_error_code: null });
      }
      const msg = signingMessage(t, CHAIN_ID);
      if (S.ctl.badEncode) msg[msg.length - 3] ^= 0xff; // W-01: tra ve thong diep KHAC giao dich dang gui
      return send(res, 200, "0x" + hex(msg));
    }
    if (req.method === "POST" && p === "/transactions") {
      const t = JSON.parse(await readBody(req)); const sig = t.signature ?? {};
      const msg = signingMessage(t, CHAIN_ID);
      const pub = hexToBytes(sig.public_key); const sender = full(t.sender);
      if (addrOf(pub) !== authOf(sender)) return send(res, 400, INVALID_TX("INVALID_AUTH_KEY", 2));
      if (!ed25519.verify(hexToBytes(sig.signature), msg, pub)) return send(res, 400, { message: "INVALID_SIGNATURE", error_code: "vm_error" });
      if (S.ctl.failTx) return send(res, 503, { message: "mock: failTx", error_code: "internal_error" });
      const a = acct(sender);
      if (!a.exists || a.balance < 100000n) return send(res, 400, { message: "INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE", error_code: "vm_error" });
      if (Number(t.sequence_number) < a.seq) return send(res, 400, { message: "SEQUENCE_NUMBER_TOO_OLD", error_code: "vm_error" });
      if (Number(t.sequence_number) > a.seq) return send(res, 400, { message: "SEQUENCE_NUMBER_TOO_NEW", error_code: "vm_error" });
      if (Number(t.expiration_timestamp_secs) <= now()) return send(res, 400, { message: `'UserTransactionRequest' invalid: Expiration time for transaction is in the past, ${t.expiration_timestamp_secs}`, error_code: "invalid_input", vm_error_code: null });
      const { addr, mod, name } = parseFn(t.payload.function);
      let success = true, vm = "Executed successfully", events = [];
      const snap = structuredClone(S.d);
      try {
        const f = addr === CONTRACT ? lookupFn(mod, name).f : null;
        if (!f) { S.unsupported.add(`${mod}::${name}`); throw new Error(`MOCK_UNSUPPORTED: ${mod}::${name}`); }
        events = f(sender, t.payload.arguments, t.sequence_number);
      } catch (e) {
        success = false; vm = e instanceof Abort ? abortStatus(e) : String(e.message); events = [];
        S.d = snap;
        if (!(e instanceof Abort) && !/MOCK_UNSUPPORTED|^Move abort/.test(vm)) console.error("fake-chain loi ham:", e);
      }
      a.seq++; a.balance -= 1000n; S.version++;
      const hash = "0x" + hex(sha3_256(new Uint8Array([...msg, ...hexToBytes(sig.signature)])));
      S.txs.set(hash, { type: "user_transaction", version: String(S.version), hash, sender: short(sender), success, vm_status: vm, gas_used: "10",
        payload: { type: "entry_function_payload", function: `${short(addr)}::${mod}::${name}`, type_arguments: [], arguments: t.payload.arguments }, events });
      // fn = ten "goc" (khong hau to _coded) de cac kich ban dem thu hoi/tam ngung khong phu thuoc cach gui ly do; entry = ten ham THAT da goi; coded = ly do la ma u8.
      S.log.push({ fn: `${mod}::${name.replace(/_coded$/, "")}`, entry: `${mod}::${name}`, coded: /_coded$/.test(name), sender, success, vm, args: t.payload.arguments });
      return send(res, 202, { hash, sender: short(sender), sequence_number: t.sequence_number, type: "pending_transaction" });
    }
    if (req.method === "GET" && (m = p.match(/^\/transactions\/by_hash\/(0x[0-9a-f]+)$/))) {
      const t = S.txs.get(m[1]); if (!t) return send(res, 404, { message: "Transaction not found", error_code: "transaction_not_found" });
      return send(res, 200, t);
    }
    return send(res, 404, { message: `mock: khong co tuyen ${req.method} ${p}`, error_code: "web_framework_error" });
  } catch (e) { console.error("fake-chain loi:", e); send(res, 500, { message: String(e.message) }); }
});
// Node dong ket noi nhan roi sau 5 s: trinh duyet dung lai dung luc do => ERR_EMPTY_RESPONSE (X2.2 do mot lan o luot e2e 23/12). Giu lau hon do tre cua trinh duyet.
server.keepAliveTimeout = 120_000; server.headersTimeout = 125_000;
server.listen(PORT, "127.0.0.1", () => console.log(`fake-chain :${PORT} root=${ROOT} contract=${CONTRACT}`));
