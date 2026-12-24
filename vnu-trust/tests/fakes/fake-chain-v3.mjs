// Fullnode GIA CO TRANG THAI cho hop dong VNU-Trust v3 (bai hoc #21, #31, #34).
// Nguon su that: tests/fixtures/v3-chain/*.json, tests/fixtures/multisig/*.json (JSON that tu localnet),
// contracts-v2/sources cua nhanh f/v3-hop-dong (luat quyen, thu tu kiem, ma abort, module chua abort),
// docs/THIET-KE-V3.md muc 3, 9.
//
// Giao dien:
//   const chain = await startFakeChain({ port, contract, root, now, addrForm });
//   chain.base            "http://127.0.0.1:<port>/v1"  (CHAIN_FULLNODE)
//   chain.tx(sender, "authority::grant_admin", [addr], {dry, events})  -> hash (giao dich da ap he qua; abort => success:false)
//   chain.submit(sender, payload)   -> {accepted, status, hash|body}   (entry_function_payload | multisig_payload; tuong ung POST /v1/transactions)
//   chain.createMultisig({owners, threshold, address}) -> dia chi
//   chain.advance(sec) / chain.setNow(sec)
//   chain.state   {calls, rl, failViews, failPurposes, failHttp, hangViews, inflight, maxInflight, viewDelay, stamps}  (giong fake cu)
//   chain.world   trang thai hop dong (doc de kiem), chain.txs  (hash -> JSON giao dich)
//   chain.close()
// Dia chi trong JSON in o dang RUT GON (bo so 0 dau) nhu fullnode that; addrForm:"long" de in day du.
// Khoa xac thuc (vector<u8>) luon 64 hex day du.
import { createServer } from "node:http";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

export const REAL_PKG = JSON.parse(readFileSync(new URL("../fixtures/v3-chain/world.json", import.meta.url), "utf8")).response.package;

// ---------- dia chi / hex ----------
export const norm = (a) => "0x" + String(a).replace(/^0x/i, "").toLowerCase().padStart(64, "0");
export const shortAddr = (a) => "0x" + (String(a).replace(/^0x/i, "").toLowerCase().replace(/^0+/, "") || "0");
export const hexOf = (s) => "0x" + Buffer.from(s, "utf8").toString("hex");
export const textOf = (h) => Buffer.from(String(h).replace(/^0x/, ""), "hex").toString("utf8");
const Z = norm("0x0");
const sha3 = (...p) => { const h = createHash("sha3-256"); for (const x of p) h.update(x); return h.digest(); };
const lowhex = (s) => { const t = String(s); if (!/^0x([0-9a-fA-F]{2})*$/.test(t)) throw new BadArgs(`vector<u8> khong phai hex: ${t.slice(0, 40)}`); return t.toLowerCase(); };

export class BadArgs extends Error {}
export class FakeUnsupported extends Error {}
class Abort extends Error { constructor(mod, code, site) { super(`abort ${mod} ${code}`); this.mod = mod; this.code = code; this.site = site; } }
const ab = (mod, code, site) => { throw new Abort(mod, code, site); };
const need = (c, mod, code, site) => { if (!c) ab(mod, code, site); };

// ---------- ABI ----------
export const ENTRY = {
  "did_registry::register_did": ["vector<u8>", "vector<u8>", "vector<u8>"],
  "did_registry::update_did_document": ["vector<u8>", "vector<u8>", "u64"],
  "did_registry::suspend_own_did": [], "did_registry::reactivate_own_did": [],
  "authority::propose_root": ["address"], "authority::accept_root": [], "authority::cancel_root_transfer": [],
  "authority::grant_admin": ["address"],
  "authority::suspend_admin": ["address", "u8"], "authority::reactivate_admin": ["address", "u8"], "authority::revoke_admin": ["address", "u8"],
  "authority::approve_issuer": ["address", "u64", "vector<u8>", "vector<u8>", "u64"],
  "authority::suspend_issuer": ["address", "u8"], "authority::reactivate_issuer": ["address", "u8"], "authority::revoke_issuer": ["address", "u8"],
  "authority::renew_issuer": ["address", "u64"],
  "authority::suspend_did": ["address", "u8"], "authority::reactivate_did": ["address", "u8"], "authority::revoke_did": ["address", "u8"],
  "trust_window::add_window": ["address", "u64", "u64", "u8"], "trust_window::close_window": ["address", "u64", "u64"],
  "trust_window::link_successor": ["address", "address"],
  "root_hold::suspend_root": ["vector<u8>", "u8"], "root_hold::reinstate_root": ["vector<u8>"],
  "status_list::revoke_one": ["address", "u64", "u8"], "status_list::suspend_one": ["address", "u64", "u8"], "status_list::reinstate_one": ["address", "u64", "u8"],
  "status_list::revoke_many": ["address", "vector<u64>", "u8"], "status_list::suspend_many": ["address", "vector<u64>", "u8"], "status_list::reinstate_many": ["address", "vector<u64>", "u8"],
  "vc_anchor::anchor_batch": ["vector<u8>", "u64", "u64", "u64"],
  "vc_anchor::reissue": ["vector<u8>", "u64", "u64", "address", "u64"],
  "vc_anchor::revoke_root": ["vector<u8>", "u8"],
  "key_history::rotate_key": ["vector<u8>", "vector<u8>", "vector<u8>", "vector<u8>"],
};
export const MS_ENTRY = {
  "multisig_account::create_with_owners": ["vector<address>", "u64", "vector<string>", "vector<vector<u8>>"],
  "multisig_account::create_with_owners_then_remove_bootstrapper": ["vector<address>", "u64", "vector<string>", "vector<vector<u8>>"],
  "multisig_account::create_transaction": ["address", "vector<u8>"],
  "multisig_account::approve_transaction": ["address", "u64"],
  "multisig_account::reject_transaction": ["address", "u64"],
  "multisig_account::execute_rejected_transaction": ["address"],
};
const VIEW = {
  "did_registry::get_did": ["vector<u8>"], "did_registry::get_did_by_owner": ["address"], "did_registry::has_active_did": ["address"],
  "did_registry::has_did": ["address"], "did_registry::total_dids": [], "did_registry::get_dids_paginated": ["u64", "u64"],
  "authority::is_active_issuer": ["address"], "authority::is_active_admin": ["address"], "authority::can_delegate": ["address"],
  "authority::get_role": ["address"], "authority::get_root_admin": [], "authority::get_pending_root": [], "authority::get_delegator": ["address"],
  "authority::total_roles": [], "authority::get_roles_paginated": ["u64", "u64"],
  "trust_window::issuer_valid_at": ["address", "u64"], "trust_window::get_windows": ["address"], "trust_window::get_successor": ["address"],
  "root_hold::is_root_suspended": ["vector<u8>"],
  "status_list::get_status_list": ["address", "u8"], "status_list::get_status": ["address", "u64"], "status_list::get_list_meta": ["address"],
  "status_list::next_index": ["address"],
  "vc_anchor::get_root": ["vector<u8>"], "vc_anchor::root_count": [],
  "key_history::get_key_history": ["address"], "key_history::get_current_key": ["address"], "key_history::get_key_at": ["address", "u64"],
  "key_history::check_key_at": ["address", "vector<u8>", "u64"], "key_history::find_owner_by_key": ["vector<u8>"],
  "verifier_view::get_verify_bundle_multi": ["address", "vector<vector<u8>>"], "verifier_view::get_batch_status": ["vector<vector<u8>>"],
  "verifier_view::get_identity": ["address"], "verifier_view::get_recipients": ["vector<address>"], "verifier_view::get_roles": ["vector<address>"],
  "verifier_view::get_issuer_dashboard": ["address"], "verifier_view::get_overview": [],
};
const MS_VIEW = {
  "multisig_account::owners": ["address"], "multisig_account::num_signatures_required": ["address"],
  "multisig_account::get_pending_transactions": ["address"], "multisig_account::next_sequence_number": ["address"],
  "multisig_account::last_resolved_sequence_number": ["address"], "multisig_account::can_be_executed": ["address", "u64"],
  "multisig_account::get_transaction": ["address", "u64"], "multisig_account::get_next_multisig_account_address": ["address"],
};
export const MODULES = new Set([...Object.keys(ENTRY), ...Object.keys(VIEW)].map((k) => k.split("::")[0]).concat(["constants", "errors"]));

// ---------- BCS toi thieu (de so khop payload de xuat multisig) ----------
const uleb = (n) => { const o = []; let v = n; do { let b = v & 0x7f; v >>>= 7; if (v) b |= 0x80; o.push(b); } while (v); return Buffer.from(o); };
const u64le = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const hexBuf = (h) => Buffer.from(String(h).replace(/^0x/, ""), "hex");
function encArg(t, v) {
  if (t === "address") return hexBuf(norm(v));
  if (t === "u8") return Buffer.from([Number(v)]);
  if (t === "u64") return u64le(v);
  if (t === "bool") return Buffer.from([v ? 1 : 0]);
  if (t === "vector<u8>") { const b = hexBuf(v); return Buffer.concat([uleb(b.length), b]); }
  if (t === "vector<u64>") return Buffer.concat([uleb(v.length), ...v.map(u64le)]);
  if (t === "vector<address>") return Buffer.concat([uleb(v.length), ...v.map((a) => hexBuf(norm(a)))]);
  throw new FakeUnsupported("BCS kieu " + t);
}
const encStr = (s) => Buffer.concat([uleb(Buffer.byteLength(s)), Buffer.from(s)]);
export function bcsEntry(contract, fn, args) {
  const sig = ENTRY[fn]; if (!sig) throw new FakeUnsupported("ABI " + fn);
  const [m, n] = fn.split("::");
  return "0x00" + Buffer.concat([hexBuf(norm(contract)), encStr(m), encStr(n), uleb(0), uleb(args.length),
    ...args.map((a, i) => { const b = encArg(sig[i], a); return Buffer.concat([uleb(b.length), b]); })]).toString("hex");
}
function decEntry(contract, hex) {
  const b = hexBuf(hex); let p = 0;
  const rd = () => { let v = 0, s = 0; for (;;) { const x = b[p++]; v |= (x & 0x7f) << s; if (!(x & 0x80)) return v; s += 7; } };
  const str = () => { const n = rd(); const s = b.subarray(p, p + n).toString(); p += n; return s; };
  if (b[p++] !== 0) throw new FakeUnsupported("payload khong phai entry function");
  const addr = "0x" + b.subarray(p, p + 32).toString("hex"); p += 32;
  if (addr !== norm(contract)) throw new FakeUnsupported("payload de xuat goi ngoai goi hop dong");
  const fn = `${str()}::${str()}`; const sig = ENTRY[fn]; if (!sig) throw new FakeUnsupported("ABI " + fn);
  if (rd() !== 0) throw new FakeUnsupported("type args"); const na = rd(); const args = [];
  for (let i = 0; i < na; i++) {
    const len = rd(); const raw = b.subarray(p, p + len); p += len; const t = sig[i];
    if (t === "address") args.push(shortAddr("0x" + raw.toString("hex")));
    else if (t === "u8") args.push(raw[0]);
    else if (t === "u64") args.push(String(raw.readBigUInt64LE()));
    else if (t === "vector<u8>") { let q = 0, v = 0, s = 0; for (;;) { const x = raw[q++]; v |= (x & 0x7f) << s; if (!(x & 0x80)) break; s += 7; } args.push("0x" + raw.subarray(q, q + v).toString("hex")); }
    else throw new FakeUnsupported("giai ma " + t);
  }
  return { fn, args };
}

// ---------- tham so ----------
function parseArg(t, v) {
  const num = (x) => { if ((typeof x !== "string" && typeof x !== "number") || !/^\d+$/.test(String(x))) throw new BadArgs(`so khong hop le: ${x}`); return Number(x); };
  if (t === "address") { if (typeof v !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(v)) throw new BadArgs(`dia chi khong hop le: ${v}`); return norm(v); }
  if (t === "u8") { const n = num(v); if (n > 255) throw new BadArgs("u8 > 255"); return n; }
  if (t === "u64") return num(v);
  if (t === "vector<u8>") return lowhex(v);
  if (t === "vector<u64>") { if (!Array.isArray(v)) throw new BadArgs("vector<u64>"); return v.map(num); }
  if (t === "vector<address>") { if (!Array.isArray(v)) throw new BadArgs("vector<address>"); return v.map((x) => parseArg("address", x)); }
  if (t === "vector<vector<u8>>") { if (!Array.isArray(v)) throw new BadArgs("vector<vector<u8>>"); return v.map(lowhex); }
  if (t === "vector<string>") return v;
  throw new BadArgs("kieu " + t);
}
const parseArgs = (sig, args) => { if (args.length !== sig.length) throw new BadArgs(`so tham so ${args.length} != ${sig.length}`); return sig.map((t, i) => parseArg(t, args[i])); };

// ---------- ma loi ----------
const validMask = (m) => m !== 0 && (m & 63) === m;
const singleType = (t) => validMask(t) && (t & (t - 1)) === 0 && t !== 32;
const MAX_BATCH = 1024, LIST_SIZE = 131072, LIST_BYTES = LIST_SIZE / 8, NO_WINDOW = "18446744073709551615";
const MS_ERR = {
  32: "NOT_MULTISIG_OWNER", 34: "MULTISIG_TRANSACTION_INSUFFICIENT_APPROVALS", 40: "MULTISIG_TRANSACTION_PAYLOAD_DOES_NOT_MATCH",
};
// Vi tri abort cua view da do tu fullnode that (fixture): ten ham noi bo, offset, chi so ham, vet ngan xep.
const VIEW_SITES = {
  "did_registry::get_did_by_owner": { fn: "record_of", offset: 17, def: 16, trace: "[(Some(ModuleId { address: PKG, name: Identifier(\"did_registry\") }), FunctionDefinitionIndex(11), 3)]" },
  "authority::get_role": { fn: "get_role", offset: 60, def: 21, trace: "[]" },
};

class Engine {
  constructor({ contract, root, now }) {
    this.contract = norm(contract); this.ev = [];
    this.w = {
      now, root: norm(root), pending: Z, roles: [], admins: new Map(), issuers: new Map(), parent: new Map(), authRoster: 0,
      dids: [], ownerToId: new Map(), byString: new Map(), didRoster: 0,
      lists: new Map(), roots: new Map(), holds: new Map(), windows: new Map(), successor: new Map(), twRoster: 0,
      keys: new Map(), ownerOfKey: new Map(), chainAuth: new Map(), ms: new Map(), msNonce: new Map(), seq: new Map(),
    };
  }
  emit(mod, name, data) { this.ev.push({ mod, name, data }); }
  // ----- doc nhanh -----
  didActive(a) { const id = this.w.ownerToId.get(a); return id !== undefined && this.w.dids[id].status === 1; }
  live(idx, a) { const id = idx.get(a); return id !== undefined && this.w.roles[id].status !== 2; }
  cur(idx, a) { return this.w.roles[idx.get(a)]; }
  ownerActive(a) { const id = this.w.ownerToId.get(a); need(id !== undefined, "did_registry", 2006); need(this.w.dids[id].status === 1, "did_registry", 2003); }
  adminErr(a) {
    if (a === this.w.root) return 0;
    if (!this.didActive(a)) return 2003;
    if (!this.w.admins.has(a) || this.cur(this.w.admins, a).status !== 1) return 1010;
    return 0;
  }
  ownIssuerErr(a) {
    if (!this.didActive(a)) return 2003;
    if (!this.w.issuers.has(a)) return 1005;
    const r = this.cur(this.w.issuers, a);
    if (r.status !== 1) return 1006;
    if (r.expires_at !== 0 && r.expires_at <= this.w.now) return 1012;
    return 0;
  }
  parentErr(pid) {
    const owner = this.w.roles[pid].owner;
    if (this.w.issuers.get(owner) !== pid) return 1019;
    return this.ownIssuerErr(owner);
  }
  issuerErr(a) {
    const e = this.ownIssuerErr(a); if (e) return e;
    const p = this.w.parent.get(a);
    if (p !== undefined && this.parentErr(p)) return 1019;
    return 0;
  }
  delegatorErr(a) {
    if (!this.w.issuers.has(a)) return 1011;
    const e = this.issuerErr(a); if (e) return e;
    if ((this.cur(this.w.issuers, a).vc_type_mask & 32) === 0) return 1017;
    return 0;
  }
  isDelegatorOf(caller, issuer) {
    const p = this.w.parent.get(issuer);
    return p !== undefined && this.w.roles[p].owner === caller && this.parentErr(p) === 0;
  }
  isCurrentParent(parent, sub) {
    const id = this.w.parent.get(sub); if (id === undefined) return false;
    const owner = this.w.roles[id].owner; return owner === parent && this.w.issuers.get(owner) === id;
  }
  assertRoot(a) { need(a === this.w.root, "authority", 1001); }
  assertReason(c) { need(c <= 8, "constants", 3032); }
  assertActiveAdmin(a) { const e = this.adminErr(a); if (e) ab("authority", e); }
  holdsLive(a) { return this.live(this.w.admins, a) || this.live(this.w.issuers, a); }
  newRole(owner, version, by, mask, cid, hash, exp) {
    return { owner, version, approved_by: by, approved_at: this.w.now, vc_type_mask: mask, delegation_vc_cid: cid, delegation_vc_hash: hash,
      expires_at: exp, status: 1, status_reason: 0, status_updated_at: this.w.now };
  }
  addRole(idx, a, rec) { const id = this.w.roles.length; this.w.roles.push(rec); idx.set(a, id); }
  setRoleStatus(rec, st, code) { rec.status = st; rec.status_reason = code; rec.status_updated_at = this.w.now; }
  validCid(h) { const n = (h.length - 2) / 2; need(n >= 10 && n <= 128, "did_registry", 2008); }

  // ----- thuc thi mot ham entry cua goi -----
  exec(fn, S, a) {
    const w = this.w, now = w.now;
    switch (fn) {
      // ===== did_registry =====
      case "did_registry::register_did": {
        const [did, cid, hash] = a; const dstr = textOf(did);
        const suf = norm(S);
        need(dstr.startsWith("did:vnu:") && dstr.length >= 8 + suf.length && dstr.length <= 128 && dstr.endsWith(suf), "did_registry", 2011);
        this.validCid(cid); need((hash.length - 2) / 2 === 32, "did_registry", 4001);
        if (w.ownerToId.has(S)) { need(w.dids[w.ownerToId.get(S)].status !== 3, "did_registry", 2013); ab("did_registry", 2007); }
        need(!w.byString.has(did), "did_registry", 2001);
        const id = w.dids.length;
        w.dids.push({ id, owner: S, did_string: did, document_cid: cid, document_hash: hash, status: 1, created_at: now, updated_at: now, version: 1, suspended_by: Z });
        w.byString.set(did, id); w.ownerToId.set(S, id); w.didRoster++;
        this.emit("did_registry", "DIDRegisteredEvent", { id: String(id), owner: S, did_string: did, document_cid: cid, at: String(now) });
        return;
      }
      case "did_registry::update_did_document": {
        const [cid, hash, expv] = a; this.validCid(cid); need((hash.length - 2) / 2 === 32, "did_registry", 4001);
        const id = w.ownerToId.get(S); need(id !== undefined, "did_registry", 2006);
        const r = w.dids[id]; need(r.status === 1, "did_registry", 2003); need(r.version === expv, "did_registry", 2009);
        r.document_cid = cid; r.document_hash = hash; r.version++; r.updated_at = now; w.didRoster++;
        this.emit("did_registry", "DIDDocumentUpdatedEvent", { id: String(id), owner: S, new_document_cid: cid, new_version: String(r.version), at: String(now) });
        return;
      }
      case "did_registry::suspend_own_did": return this.didStatus(S, 2, S, 0);
      case "did_registry::reactivate_own_did": {
        const id = w.ownerToId.get(S); need(id !== undefined, "did_registry", 2006);
        const r = w.dids[id]; need(r.status === 2, "did_registry", 2004); need(r.suspended_by === S, "did_registry", 2010);
        return this.didStatus(S, 1, S, 0);
      }
      // ===== authority: root =====
      case "authority::propose_root": {
        this.assertRoot(S); const [nr] = a;
        need(nr !== Z && nr !== S, "authority", 1021); need(!this.holdsLive(nr), "authority", 1016);
        w.pending = nr; w.authRoster++;
        return this.emit("authority", "RootTransferProposedEvent", { from: S, to: nr, at: String(now) });
      }
      case "authority::accept_root": {
        need(w.pending !== Z, "authority", 1014); need(S === w.pending, "authority", 1015); need(!this.holdsLive(S), "authority", 1016);
        const old = w.root; w.root = S; w.pending = Z; w.authRoster++;
        return this.emit("authority", "RootTransferredEvent", { from: old, to: S, at: String(now) });
      }
      case "authority::cancel_root_transfer": {
        this.assertRoot(S); need(w.pending !== Z, "authority", 1014);
        const c = w.pending; w.pending = Z; w.authRoster++;
        return this.emit("authority", "RootTransferCancelledEvent", { root: S, cancelled: c, at: String(now) });
      }
      // ===== authority: admin =====
      case "authority::grant_admin": {
        this.assertRoot(S); const [adm] = a; this.ownerActive(adm);
        need(adm !== w.root && adm !== w.pending && !this.live(w.issuers, adm), "authority", 1016);
        need(!this.live(w.admins, adm), "authority", 1003);
        const prev = w.admins.has(adm) ? this.cur(w.admins, adm).version : 0;
        this.addRole(w.admins, adm, this.newRole(adm, prev + 1, S, 0, "0x", "0x", 0)); w.authRoster++;
        return this.emit("authority", "AdminGrantedEvent", { to: adm, by: S, at: String(now) });
      }
      case "authority::suspend_admin": {
        const [t, code] = a; this.assertReason(code); this.assertActiveAdmin(S);
        need(t !== w.root && t !== S, "authority", 1018); need(w.admins.has(t), "authority", 1002);
        const r = this.cur(w.admins, t); need(r.status !== 2, "authority", 1009); need(r.status === 1, "authority", 1010);
        this.setRoleStatus(r, 3, code); w.authRoster++;
        return this.emit("authority", "AdminStatusChangedEvent", { admin: t, by: S, new_status: 3, reason_code: code, at: String(now) });
      }
      case "authority::reactivate_admin": {
        const [t, code] = a; this.assertReason(code); this.assertRoot(S); need(w.admins.has(t), "authority", 1002);
        const r = this.cur(w.admins, t); need(r.status !== 2, "authority", 1009); need(r.status === 3, "authority", 1024);
        this.setRoleStatus(r, 1, code); w.authRoster++;
        return this.emit("authority", "AdminStatusChangedEvent", { admin: t, by: S, new_status: 1, reason_code: code, at: String(now) });
      }
      case "authority::revoke_admin": {
        const [t, code] = a; this.assertReason(code); this.assertRoot(S); need(w.admins.has(t), "authority", 1002);
        const r = this.cur(w.admins, t); need(r.status !== 2, "authority", 1009);
        this.revokeAdminRec(r, S, code); return;
      }
      // ===== authority: issuer =====
      case "authority::approve_issuer": {
        const [iss, mask, cid, hash, exp] = a;
        need(validMask(mask), "authority", 1020); need(exp === 0 || exp > now, "authority", 1012);
        let parent = null;
        if (S === w.root) parent = null;
        else if (this.live(w.admins, S)) { this.ownerActive(S); need(this.cur(w.admins, S).status === 1, "authority", 1010); }
        else {
          const e = this.delegatorErr(S); if (e) ab("authority", e);
          const me = this.cur(w.issuers, S);
          need((mask & me.vc_type_mask) === mask, "authority", 1013);
          need(me.expires_at === 0 || (exp !== 0 && exp <= me.expires_at), "authority", 1012);
          parent = w.issuers.get(S);
        }
        const byDel = parent !== null, grants = (mask & 32) !== 0;
        need(!grants || S === w.root, "authority", 1001);
        if (grants || byDel || cid !== "0x") this.validCid(cid);
        if (grants || byDel || hash !== "0x") need((hash.length - 2) / 2 === 32, "authority", 4001);
        this.ownerActive(iss);
        need(iss !== w.root && iss !== w.pending && !this.live(w.admins, iss), "authority", 1016);
        need(!this.live(w.issuers, iss), "authority", 1004);
        need(!byDel || !w.admins.has(iss), "authority", 1016);
        const ver = w.issuers.has(iss) ? this.cur(w.issuers, iss).version + 1 : 1;
        need(!byDel || ver === 1, "authority", 1011);
        this.addRole(w.issuers, iss, this.newRole(iss, ver, S, mask, cid, hash, exp));
        if (byDel) w.parent.set(iss, parent); else w.parent.delete(iss);
        w.authRoster++;
        return this.emit("authority", "IssuerApprovedEvent", { issuer: iss, by: S, vc_type_mask: String(mask), delegation_vc_cid: cid, at: String(now), expires_at: String(exp) });
      }
      case "authority::suspend_issuer": return this.issuerStatus(S, a[0], 3, a[1]);
      case "authority::reactivate_issuer": return this.issuerStatus(S, a[0], 1, a[1]);
      case "authority::revoke_issuer": return this.issuerStatus(S, a[0], 2, a[1]);
      case "authority::renew_issuer": {
        const [iss, exp] = a;
        let e = this.adminErr(S); if (e && this.isDelegatorOf(S, iss)) e = 0; if (e) ab("authority", e);
        need(w.issuers.has(iss), "authority", 1005);
        const old = this.cur(w.issuers, iss);
        need(old.status !== 2, "authority", 1008); need(old.status === 1, "authority", 1006);
        need(exp > now, "authority", 1012); need(old.expires_at !== 0 && exp > old.expires_at, "authority", 1012);
        const p = w.parent.get(iss);
        if (p !== undefined) { need(this.parentErr(p) === 0, "authority", 1019); const pe = w.roles[p].expires_at; need(pe === 0 || exp <= pe, "authority", 1012); }
        old.expires_at = exp; w.authRoster++;
        return this.emit("authority", "IssuerRenewedEvent", { issuer: iss, by: S, expires_at: String(exp), at: String(now) });
      }
      // ===== authority: kiem duyet DID =====
      case "authority::suspend_did": { const [t, c] = a; this.assertReason(c); this.moderate(S, t); return this.adminDid(S, t, 2, c); }
      case "authority::reactivate_did": {
        const [t, c] = a; this.assertReason(c); this.moderate(S, t);
        const id = w.ownerToId.get(t); need(id !== undefined, "did_registry", 2006);
        need(w.dids[id].suspended_by !== t, "did_registry", 2012);
        return this.didStatus(t, 1, S, c);
      }
      case "authority::revoke_did": {
        const [t, c] = a; this.assertReason(c); this.assertRoot(S); this.moderate(S, t);
        this.didStatus(t, 3, S, c);
        if (this.live(w.admins, t)) this.revokeAdminRec(this.cur(w.admins, t), S, c);
        if (this.live(w.issuers, t)) { const r = this.cur(w.issuers, t); this.setRoleStatus(r, 2, c); w.authRoster++; this.emit("authority", "IssuerStatusChangedEvent", { issuer: t, by: S, new_status: 2, reason_code: c, at: String(now) }); }
        return;
      }
      // ===== trust_window =====
      case "trust_window::add_window": {
        const [iss, from0, to, code] = a; this.assertReason(code);
        need(this.adminErr(S) === 0, "trust_window", 1002);
        need(w.issuers.has(iss), "trust_window", 1034);
        const from = from0 === 0 ? now : from0;
        need(from <= now && (to === 0 || to > from), "trust_window", 1030);
        need(from === now || S === w.root, "trust_window", 1001);
        const list = w.windows.get(iss) ?? []; const idx = list.length;
        need(idx < 8, "trust_window", 1031);
        if (S !== w.root) need(list.filter((x) => x.set_by !== w.root).length < 2, "trust_window", 1036);
        list.push({ from, to, set_by: S, set_at: now, reason_code: code }); w.windows.set(iss, list); w.twRoster++;
        return this.emit("trust_window", "TrustWindowAddedEvent", { issuer: iss, index: String(idx), from: String(from), to: String(to), by: S, reason_code: code, at: String(now) });
      }
      case "trust_window::close_window": {
        const [iss, idx, to] = a; need(S === w.root, "trust_window", 1001);
        const list = w.windows.get(iss); need(list !== undefined && idx < list.length, "trust_window", 1032);
        const x = list[idx]; need(x.to === 0, "trust_window", 1033); need(to > x.from && to <= now, "trust_window", 1030);
        x.to = to; w.twRoster++;
        return this.emit("trust_window", "TrustWindowClosedEvent", { issuer: iss, index: String(idx), to: String(to), by: S, at: String(now) });
      }
      case "trust_window::link_successor": {
        const [old, nw] = a; need(this.adminErr(S) === 0, "trust_window", 1002);
        need(old !== nw, "trust_window", 1035); need(w.issuers.has(old), "trust_window", 1037); need(w.issuers.has(nw), "trust_window", 1034);
        need(!w.successor.has(nw) || w.successor.get(nw) !== old, "trust_window", 1035);
        need(!w.successor.has(old) || S === w.root, "trust_window", 1038);
        w.successor.set(old, nw); w.twRoster++;
        return this.emit("trust_window", "SuccessorLinkedEvent", { old, new: nw, by: S, at: String(now) });
      }
      // ===== root_hold =====
      case "root_hold::suspend_root": {
        const [root, code] = a; this.assertReason(code); this.assertActiveAdmin(S);
        const r = w.roots.get(root); need(r !== undefined, "root_hold", 3018); need(!r.revoked, "root_hold", 3019); need(!w.holds.has(root), "root_hold", 3030);
        w.holds.set(root, { by: S, at: now, reason_code: code });
        return this.emit("root_hold", "RootSuspendedEvent", { root, by: S, reason_code: code, at: String(now) });
      }
      case "root_hold::reinstate_root": {
        const [root] = a; this.assertActiveAdmin(S); need(w.holds.has(root), "root_hold", 3031); w.holds.delete(root);
        return this.emit("root_hold", "RootReinstatedEvent", { root, by: S, at: String(now) });
      }
      // ===== status_list =====
      case "status_list::revoke_one": return this.changeOne(S, a, 0);
      case "status_list::suspend_one": return this.changeOne(S, a, 1);
      case "status_list::reinstate_one": return this.changeOne(S, a, 2);
      case "status_list::revoke_many": return this.changeMany(S, a, 0);
      case "status_list::suspend_many": return this.changeMany(S, a, 1);
      case "status_list::reinstate_many": return this.changeMany(S, a, 2);
      // ===== vc_anchor =====
      case "vc_anchor::anchor_batch": {
        const [root, vt, start, count] = a;
        need((root.length - 2) / 2 === 32, "vc_anchor", 4001); need(singleType(vt), "vc_anchor", 1020);
        need(count > 0 && count <= MAX_BATCH, "status_list", 3011);
        need(!w.roots.has(root), "vc_anchor", 3017);
        const e = this.issuerErr(S); if (e) ab("authority", e);
        need((this.cur(w.issuers, S).vc_type_mask & vt) === vt, "authority", 1013);
        this.allocate(S, start, count);
        w.roots.set(root, { issuer: S, vc_type: vt, start, count, anchored_at: now, revoked: false, revoked_at: 0, revoked_by: Z, reason: 0 });
        return this.emit("vc_anchor", "VCBatchAnchoredEvent", { root, issuer: S, vc_type: String(vt), start: String(start), count: String(count), at: String(now) });
      }
      case "vc_anchor::reissue": {
        const [nr, vt, start, oldIss, oldIdx] = a;
        need((nr.length - 2) / 2 === 32, "vc_anchor", 4001); need(singleType(vt), "vc_anchor", 1020); need(!w.roots.has(nr), "vc_anchor", 3017);
        const e = this.issuerErr(S); if (e) ab("authority", e);
        need((this.cur(w.issuers, S).vc_type_mask & vt) === vt, "authority", 1013);
        need(oldIss === S || this.isCurrentParent(S, oldIss), "vc_anchor", 3025);
        const l = w.lists.get(oldIss);
        need(l !== undefined && oldIdx < l.next_index, "status_list", 3026);
        need(!l.revoked.has(oldIdx), "status_list", 3004); need(!l.suspended.has(oldIdx), "status_list", 3027);
        l.revoked.add(oldIdx); l.rc++; this.finish(l);
        this.emit("status_list", "StatusChangedEvent", { issuer: oldIss, action: 0, changed: [String(oldIdx)], reason_code: 5, by: S, at: String(l.updated_at) });
        this.allocate(S, start, 1);
        w.roots.set(nr, { issuer: S, vc_type: vt, start, count: 1, anchored_at: now, revoked: false, revoked_at: 0, revoked_by: Z, reason: 0 });
        this.emit("vc_anchor", "VCBatchAnchoredEvent", { root: nr, issuer: S, vc_type: String(vt), start: String(start), count: "1", at: String(now) });
        return this.emit("vc_anchor", "VCReissuedEvent", { root: nr, issuer: S, new_index: String(start), old_issuer: oldIss, old_index: String(oldIdx), at: String(now) });
      }
      case "vc_anchor::revoke_root": {
        const [root, code] = a; this.assertReason(code); this.assertRoot(S);
        const r = w.roots.get(root); need(r !== undefined, "vc_anchor", 3018); need(!r.revoked, "vc_anchor", 3019);
        r.revoked = true; r.revoked_at = now; r.revoked_by = S; r.reason = code;
        this.emit("vc_anchor", "RootRevokedEvent", { root, issuer: r.issuer, start: String(r.start), count: String(r.count), by: S, reason_code: code, at: String(now) });
        const l = w.lists.get(r.issuer); let newly = 0;
        for (let i = r.start; i < r.start + r.count; i++) {
          if (!l.revoked.has(i)) { l.revoked.add(i); newly++; }
          if (l.suspended.delete(i)) l.sc--;
        }
        l.rc += newly; this.finish(l);
        return this.emit("status_list", "StatusRangeRevokedEvent", { issuer: r.issuer, start: String(r.start), count: String(r.count), changed_count: String(newly), reason_code: code, by: S, at: String(l.updated_at) });
      }
      // ===== key_history (toi thieu: khong kiem chu ky chung minh cua framework) =====
      case "key_history::rotate_key": {
        const [oldk, newk] = a;
        need((oldk.length - 2) / 2 === 32 && (newk.length - 2) / 2 === 32, "key_history", 2020);
        need(this.didActive(S), "key_history", 2003);
        const natural = "0x" + sha3(hexBuf(newk), Buffer.from([0])).toString("hex");
        need(newk !== oldk && natural !== S, "key_history", 2021);
        if (w.ownerOfKey.has(newk)) { need(w.ownerOfKey.get(newk) === S, "key_history", 2022); ab("key_history", 2021); }
        need(!w.ownerToId.has(natural), "key_history", 2022);
        const list = w.keys.get(S) ?? [];
        if (list.length === 0) list.push({ public_key: oldk, from: 0, to: now, exact: true });
        else { const last = list[list.length - 1]; last.to = now; }
        list.push({ public_key: newk, from: now, to: 0, exact: true });
        need(list.length <= 32, "key_history", 2023);
        w.keys.set(S, list);
        if (!w.ownerOfKey.has(oldk)) w.ownerOfKey.set(oldk, S);
        w.ownerOfKey.set(newk, S);
        w.chainAuth.set(S, "0x" + sha3(hexBuf(newk), Buffer.from([0])).toString("hex"));
        return this.emit("key_history", "KeyRotatedEvent", { owner: S, old_public_key: oldk, new_public_key: newk, drifted: false, at: String(now) });
      }
      default: throw new FakeUnsupported("ham chua mo phong: " + fn);
    }
  }
  // ----- phu tro cho exec -----
  didStatus(target, st, by, code) {
    const w = this.w; const id = w.ownerToId.get(target); need(id !== undefined, "did_registry", 2006);
    const r = w.dids[id]; need(r.status !== 3, "did_registry", 2005);
    if (st === 2) { const take = r.status === 2 && r.suspended_by === target && by !== target; need(r.status === 1 || take, "did_registry", 2003); }
    else if (st === 1) need(r.status === 2, "did_registry", 2004);
    r.status = st; r.suspended_by = st === 2 ? by : Z; r.updated_at = w.now; w.didRoster++;
    this.emit("did_registry", "DIDStatusChangedEvent", { id: String(r.id), owner: target, changed_by: by, new_status: st, reason_code: code, at: String(w.now) });
  }
  adminDid(S, t, st, c) { return this.didStatus(t, st, S, c); }
  moderate(caller, target) {
    const e = this.adminErr(caller); if (e) ab("authority", e);
    need(target !== this.w.root, "authority", 1018);
    need(caller === this.w.root || !this.live(this.w.admins, target), "authority", 1018);
  }
  revokeAdminRec(r, by, code) {
    this.setRoleStatus(r, 2, code); this.w.authRoster++;
    this.emit("authority", "AdminRevokedEvent", { to: r.owner, by, reason_code: code, at: String(this.w.now) });
  }
  issuerStatus(S, iss, st, code) {
    const w = this.w; this.assertReason(code);
    let e = this.adminErr(S); if (e && st !== 1 && this.isDelegatorOf(S, iss)) e = 0; if (e) ab("authority", e);
    need(w.issuers.has(iss), "authority", 1005);
    const r = this.cur(w.issuers, iss); need(r.status !== 2, "authority", 1008);
    if (st === 3) need(r.status === 1, "authority", 1006); else if (st === 1) need(r.status === 3, "authority", 1007);
    this.setRoleStatus(r, st, code); w.authRoster++;
    this.emit("authority", "IssuerStatusChangedEvent", { issuer: iss, by: S, new_status: st, reason_code: code, at: String(w.now) });
  }
  finish(l) { l.version++; l.updated_at = this.w.now; }
  allocate(iss, start, count) {
    const w = this.w; let l = w.lists.get(iss);
    if (!l) { l = { next_index: 0, revoked: new Set(), suspended: new Set(), rc: 0, sc: 0, version: 0, updated_at: 0 }; w.lists.set(iss, l); }
    need(start === l.next_index, "status_list", 3033); need(start + count <= LIST_SIZE, "status_list", 3020);
    l.next_index = start + count; l.version++; l.updated_at = w.now;
  }
  canChange(caller, issuer, action) {
    if (action === 2) return this.assertActiveAdmin(caller);
    if (caller === issuer) return this.manageOwn(caller);
    if (action === 1 && this.adminErr(caller) === 0) return;
    if (action === 0 && caller === this.w.root) return;
    need(this.isCurrentParent(caller, issuer), "status_list", 3025);
    this.manageOwn(caller);
  }
  manageOwn(a) { this.ownerActive(a); need(this.w.issuers.has(a), "authority", 1005); need(this.cur(this.w.issuers, a).status === 1, "authority", 1006); }
  apply(l, action, i) {
    if (action === 0) { if (l.suspended.delete(i)) l.sc--; l.revoked.add(i); l.rc++; }
    else if (action === 1) { l.suspended.add(i); l.sc++; }
    else { l.suspended.delete(i); l.sc--; }
  }
  changeOne(S, a, action) {
    const [iss, idx, code] = a; this.assertReason(code);
    const l = this.w.lists.get(iss); need(l !== undefined, "status_list", 3022);
    this.canChange(S, iss, action);
    need(idx < l.next_index, "status_list", 3026); need(!l.revoked.has(idx), "status_list", 3004);
    if (action === 1) need(!l.suspended.has(idx), "status_list", 3027); else if (action === 2) need(l.suspended.has(idx), "status_list", 3034);
    this.apply(l, action, idx); this.finish(l);
    this.emit("status_list", "StatusChangedEvent", { issuer: iss, action, changed: [String(idx)], reason_code: code, by: S, at: String(l.updated_at) });
  }
  changeMany(S, a, action) {
    const [iss, idxs, code] = a; this.assertReason(code);
    need(idxs.length > 0 && idxs.length <= MAX_BATCH, "status_list", 3011);
    for (let i = 1; i < idxs.length; i++) need(idxs[i] > idxs[i - 1], "status_list", 3011);
    const l = this.w.lists.get(iss); need(l !== undefined, "status_list", 3022);
    this.canChange(S, iss, action);
    const changed = [];
    for (const i of idxs) {
      if (i >= l.next_index) continue;
      const r = l.revoked.has(i), s = l.suspended.has(i);
      const ok = action === 0 ? !r : action === 1 ? !r && !s : s && !r;
      if (ok) { this.apply(l, action, i); changed.push(String(i)); }
    }
    if (!changed.length) return;
    this.finish(l);
    this.emit("status_list", "StatusChangedEvent", { issuer: iss, action, changed, reason_code: code, by: S, at: String(l.updated_at) });
  }
}

// ---------- khoi dong ----------
export async function startFakeChain(opts = {}) {
  const contract = norm(opts.contract ?? REAL_PKG);
  const LONG = (opts.addrForm ?? process.env.MOCK_ADDR_FORM) === "long";
  const out = (a) => (LONG ? norm(a) : shortAddr(a));
  const eng = new Engine({ contract, root: opts.root ?? "0x1", now: opts.now ?? Math.floor(Date.now() / 1000) });
  const mutant = opts.mutant ?? null; // chi cho tu kiem (fake-chain-v3.check.mjs): lam sai co y dang JSON
  const C = out(contract);
  const state = {
    calls: new Map(), rl: new Map(), failViews: new Set(), failPurposes: new Set(), failHttp: new Set(), hangViews: new Set(),
    inflight: 0, maxInflight: 0, viewDelay: 0, stamps: [],
  };
  const txs = new Map();
  let ledger = 1;
  const W = () => eng.w;
  const evType = (e) => `${C}::${e.mod}::${e.name}`;
  const jsonAddrs = (v) => v; // dia chi trong du lieu su kien da duoc `out` o buoc dung JSON
  const authKeyOf = (a) => W().chainAuth.get(a) ?? norm(a);

  // ----- dung JSON tu trang thai -----
  const roleJson = (r) => ({ approved_at: String(r.approved_at), approved_by: out(r.approved_by), delegation_vc_cid: r.delegation_vc_cid, delegation_vc_hash: r.delegation_vc_hash,
    expires_at: String(r.expires_at), owner: out(r.owner), status: r.status, status_reason: r.status_reason, status_updated_at: String(r.status_updated_at),
    vc_type_mask: String(r.vc_type_mask), version: String(r.version) });
  const didJson = (r) => ({ created_at: String(r.created_at), did_string: r.did_string, document_cid: r.document_cid, document_hash: r.document_hash, id: String(r.id),
    owner: out(r.owner), status: r.status, suspended_by: out(r.suspended_by), updated_at: String(r.updated_at), version: String(r.version) });
  const winJson = (x) => ({ from: String(x.from), reason_code: x.reason_code, set_at: String(x.set_at), set_by: out(x.set_by), to: String(x.to) });
  const keyState = (a) => {
    const w = W(), list = w.keys.get(a) ?? [], auth = authKeyOf(a);
    if (!list.length) return [auth === norm(a) ? 0 : 2, "0x", auth];
    const last = list[list.length - 1];
    const ak = "0x" + sha3(hexBuf(last.public_key), Buffer.from([0])).toString("hex");
    return ak !== auth ? [2, "0x", auth] : [1, last.public_key, auth];
  };
  const keyAt = (a, t) => {
    const w = W(), list = w.keys.get(a) ?? [], [st] = keyState(a);
    if (!list.length) return [false, st === 0 ? 1 : 2, "0x"];
    for (let i = list.length - 1; i >= 0; i--) {
      const p = list[i];
      if (t >= p.from && (p.to === 0 || t < p.to)) return [true, p.exact && (p.to !== 0 || st === 1) ? 1 : 2, p.public_key];
    }
    return [true, 0, "0x"];
  };
  const authOfPk = (pk) => "0x" + sha3(hexBuf(pk), Buffer.from([0])).toString("hex");
  const checkKeyAt = (owner, pk, t) => {
    if ((pk.length - 2) / 2 !== 32) return 0;
    const w = W(), list = w.keys.get(owner) ?? [], [st] = keyState(owner), auth = authOfPk(pk);
    const isNative = auth === norm(owner), onChain = auth === authKeyOf(owner);
    if (!list.length) { if (st === 0) return isNative ? 1 : 0; return isNative || onChain ? 2 : 0; }
    let best = 0;
    for (const p of list) if (p.public_key === pk && t >= p.from && (p.to === 0 || t <= p.to)) { if (p.exact && (p.to !== 0 || st === 1)) return 1; best = 2; }
    if (isNative && t <= list[0].to) best = 2;
    if (onChain && t >= list[list.length - 1].from) best = 2;
    return best;
  };
  const didBrief = (a) => { const id = W().ownerToId.get(a); return id === undefined ? [false, 0, "0x"] : [true, W().dids[id].status, W().dids[id].did_string]; };
  const issuerInfo = (a) => {
    const w = W(); if (!w.issuers.has(a)) return [0, 0, 0, Z, Z, "0x", "0x"];
    const r = eng.cur(w.issuers, a); const p = w.parent.get(a);
    return [r.status, r.vc_type_mask, r.expires_at, r.approved_by, p === undefined ? Z : w.roles[p].owner, r.delegation_vc_cid, r.delegation_vc_hash];
  };
  const bitSlice = (set, start, count) => {
    const b = Buffer.alloc(Math.ceil(count / 8));
    for (let j = 0; j < count; j++) if (set.has(start + j)) b[j >> 3] |= 0x80 >> (j & 7);
    return "0x" + b.toString("hex");
  };
  const batchJson = (root) => {
    const w = W(), r = w.roots.get(root), h = w.holds.get(root);
    const base = { exists: !!r, issuer: out(r?.issuer ?? Z), vc_type: String(r?.vc_type ?? 0), start: String(r?.start ?? 0), count: String(r?.count ?? 0),
      anchored_at: String(r?.anchored_at ?? 0), revoked: r?.revoked ?? false, revoked_at: String(r?.revoked_at ?? 0), revoked_by: out(r?.revoked_by ?? Z),
      reason_code: r?.reason ?? 0, held: !!h, held_by: out(h?.by ?? Z), held_at: String(h?.at ?? 0), held_reason: h?.reason_code ?? 0, revoked_bits: "0x", suspended_bits: "0x" };
    if (r) { const l = w.lists.get(r.issuer); base.revoked_bits = bitSlice(l?.revoked ?? new Set(), r.start, r.count); base.suspended_bits = bitSlice(l?.suspended ?? new Set(), r.start, r.count); }
    return base;
  };
  const issuerBundle = (a) => {
    const w = W(), [rs, mask, exp, by, par, cid, hash] = issuerInfo(a); const [, , ds] = didBrief(a);
    return { active: eng.issuerErr(a) === 0, approved_by: out(by), delegation_vc_cid: cid, delegation_vc_hash: hash, did_active: eng.didActive(a), did_string: ds,
      expires_at: String(exp), issuer: out(a), parent: out(par), role_exists: rs !== 0, role_status: rs, successor: out(w.successor.get(a) ?? Z),
      vc_type_mask: String(mask), windows: (w.windows.get(a) ?? []).map(winJson) };
  };
  const tooLarge = (name, n, max) => { if (n > max) ab("verifier_view", 4005, { fn: name }); };
  // Dia chi khong phai multisig: owners / num_signatures_required tra HTTP 400 MISSING_DATA that
  // (tests/fixtures/multisig/40-view-owners-not-multisig.json; FunctionDefinitionIndex 19 / 13). View khac chua co fixture.
  const MS_FDI = { "multisig_account::owners": 19, "multisig_account::num_signatures_required": 13 };
  const msOwners = (m, key) => { const x = W().ms.get(norm(m)); if (!x) { if (key in MS_FDI) throw new NotMultisig(norm(m), MS_FDI[key]); throw new FakeUnsupported("multisig chua co: " + m); } return x; };
  const msTxJson = (t) => ({ creation_time_secs: String(t.creation_time), creator: out(t.creator), payload: { vec: [t.payload] }, payload_hash: { vec: [] },
    votes: { data: [...t.votes].map(([k, v]) => ({ key: out(k), value: v })) } });

  // ----- view -----
  function runView(fn, rawArgs) {
    const w = W(); const [pk, mod, name] = fn.split("::"); const key = `${mod}::${name}`;
    if (norm(pk) === norm("0x1")) {
      const sig = MS_VIEW[key]; if (!sig) throw new MissingFn(fn);
      const a = parseArgs(sig, rawArgs);
      if (name === "get_next_multisig_account_address") return [out(msAddrFor(a[0], w.msNonce.get(a[0]) ?? 0))];
      const m = msOwners(a[0], key);
      switch (name) {
        case "owners": return [m.owners.map(out)];
        case "num_signatures_required": return [String(m.threshold)];
        case "get_pending_transactions": return [[...m.txs].filter(([s]) => s > m.last).map(([, t]) => msTxJson(t))];
        case "next_sequence_number": return [String(m.next)];
        case "last_resolved_sequence_number": return [String(m.last)];
        case "get_transaction": { const t = m.txs.get(a[1]); if (!t) throw new FakeUnsupported("get_transaction: khong co"); return [msTxJson(t)]; }
        case "can_be_executed": { const t = m.txs.get(a[1]); return [!!t && [...t.votes.values()].filter(Boolean).length >= m.threshold]; }
      }
    }
    if (norm(pk) !== contract) throw new MissingMod(pk, mod);
    if (!MODULES.has(mod)) throw new MissingMod(pk, mod);
    const sig = VIEW[key]; if (!sig) throw new MissingFn(fn);
    const a = parseArgs(sig, rawArgs); const U = String;
    try {
      switch (key) {
        case "did_registry::get_did": { const id = w.byString.get(a[0]); need(id !== undefined, "did_registry", 2002); return [didJson(w.dids[id])]; }
        case "did_registry::get_did_by_owner": { const id = w.ownerToId.get(a[0]); need(id !== undefined, "did_registry", 2006, VIEW_SITES[key]); return [didJson(w.dids[id])]; }
        case "did_registry::has_active_did": return [eng.didActive(a[0])];
        case "did_registry::has_did": return [w.ownerToId.has(a[0])];
        case "did_registry::total_dids": return [U(w.dids.length)];
        case "did_registry::get_dids_paginated": { need(a[1] > 0 && a[1] <= 200, "did_registry", 4004); return [w.dids.slice(a[0], a[0] + a[1]).map(didJson)]; }
        case "authority::is_active_issuer": return [eng.issuerErr(a[0]) === 0];
        case "authority::is_active_admin": return [eng.adminErr(a[0]) === 0];
        case "authority::can_delegate": return [eng.adminErr(a[0]) === 0 || eng.delegatorErr(a[0]) === 0];
        case "authority::get_role": {
          const hi = w.issuers.has(a[0]), ha = w.admins.has(a[0]); need(hi || ha, "authority", 2006, VIEW_SITES[key]);
          return [roleJson(ha && (!hi || eng.live(w.admins, a[0])) ? eng.cur(w.admins, a[0]) : eng.cur(w.issuers, a[0]))];
        }
        case "authority::get_root_admin": return [out(w.root)];
        case "authority::get_pending_root": return [out(w.pending)];
        case "authority::get_delegator": { const p = w.parent.get(a[0]); return [out(p === undefined ? Z : w.roles[p].owner)]; }
        case "authority::total_roles": return [U(w.roles.length)];
        case "authority::get_roles_paginated": { need(a[1] > 0 && a[1] <= 200, "authority", 4004); return [w.roles.slice(a[0], a[0] + a[1]).map(roleJson)]; }
        case "trust_window::issuer_valid_at": {
          const list = w.windows.get(a[0]) ?? [];
          for (let i = 0; i < list.length; i++) if (a[1] >= list[i].from && (list[i].to === 0 || a[1] < list[i].to)) return [false, U(i)];
          return [true, NO_WINDOW];
        }
        case "trust_window::get_windows": return [(w.windows.get(a[0]) ?? []).map(winJson)];
        case "trust_window::get_successor": return [out(w.successor.get(a[0]) ?? Z)];
        case "root_hold::is_root_suspended": { const h = w.holds.get(a[0]); return h ? [true, out(h.by), U(h.at), h.reason_code] : [false, out(Z), "0", 0]; }
        case "status_list::get_status_list": {
          need(a[1] === 0 || a[1] === 1, "status_list", 3023);
          const l = w.lists.get(a[0]); const set = !l ? new Set() : a[1] === 0 ? l.revoked : l.suspended;
          return ["0x" + Buffer.from(hexBuf(bitSlice(set, 0, LIST_SIZE))).toString("hex")];
        }
        case "status_list::get_status": { const l = w.lists.get(a[0]); return l ? [a[1] < l.next_index, l.revoked.has(a[1]), l.suspended.has(a[1])] : [false, false, false]; }
        case "status_list::get_list_meta": { const l = w.lists.get(a[0]); return l ? [true, U(l.next_index), U(l.rc), U(l.sc), U(l.version), U(l.updated_at)] : [false, "0", "0", "0", "0", "0"]; }
        case "status_list::next_index": return [U(w.lists.get(a[0])?.next_index ?? 0)];
        case "vc_anchor::get_root": {
          const r = w.roots.get(a[0]);
          return r ? [true, out(r.issuer), U(r.vc_type), U(r.start), U(r.count), U(r.anchored_at), r.revoked, U(r.revoked_at), out(r.revoked_by), r.reason]
            : [false, out(Z), "0", "0", "0", "0", false, "0", out(Z), 0];
        }
        case "vc_anchor::root_count": return [U(w.roots.size)];
        case "key_history::get_key_history": return [(w.keys.get(a[0]) ?? []).map((p) => ({ exact: p.exact, from: U(p.from), public_key: p.public_key, to: U(p.to) }))];
        case "key_history::get_current_key": return keyState(a[0]);
        case "key_history::get_key_at": return keyAt(a[0], a[1]).map((v, i) => (i === 0 || i === 2 ? v : v));
        // DANG TRA VE SUY RA TU key_history.move (chua co JSON that tu fullnode; P4 testnet phai do lai):
        // check_key_at -> u8 (so), find_owner_by_key -> [bool, address, bool]; khoa sai do dai: check_key_at tra 0, find_owner_by_key abort 2020.
        case "key_history::check_key_at": return [checkKeyAt(a[0], a[1], a[2])];
        case "key_history::find_owner_by_key": {
          need((a[0].length - 2) / 2 === 32, "key_history", 2020);
          const auth = authOfPk(a[0]);
          if (w.ownerOfKey.has(a[0])) { const o = w.ownerOfKey.get(a[0]); return [true, out(o), authKeyOf(o) === auth]; }
          return [false, out(auth), authKeyOf(auth) === auth];
        }
        case "verifier_view::get_verify_bundle_multi": {
          tooLarge("get_verify_bundle_multi", a[1].length, 16);
          const roots = [], issuers = [], seen = new Set();
          for (const r of a[1]) {
            const b = batchJson(r); let valid = true, wi = NO_WINDOW, hh = false, ks = 0, k = "0x";
            if (b.exists) {
              const iss = norm(b.issuer); const list = w.windows.get(iss) ?? [];
              for (let i = 0; i < list.length; i++) if (w.roots.get(r).anchored_at >= list[i].from && (list[i].to === 0 || w.roots.get(r).anchored_at < list[i].to)) { valid = false; wi = U(i); break; }
              [hh, ks, k] = keyAt(iss, w.roots.get(r).anchored_at);
              if (!seen.has(iss)) { seen.add(iss); issuers.push(issuerBundle(iss)); }
            }
            roots.push({ batch: b, issuer_key: k, issuer_key_has_history: hh, issuer_key_status: ks, valid_at_anchor: valid, window_index: wi });
          }
          const [hs, , hk] = keyState(a[0]);
          return [{ holder_auth_key: hk, holder_did_active: eng.didActive(a[0]), holder_key_state: hs, issuers, roots }];
        }
        case "verifier_view::get_batch_status": { tooLarge("get_batch_status", a[0].length, 64); return [a[0].map(batchJson)]; }
        case "verifier_view::get_identity": {
          const x = a[0]; const [hd, ds, dstr] = didBrief(x); const as = w.admins.has(x) ? eng.cur(w.admins, x).status : 0;
          const [is, mask, exp, , par] = issuerInfo(x); const [kst, pub, ak] = keyState(x);
          return [{ admin_active: eng.adminErr(x) === 0, admin_status: as, auth_key: ak, can_delegate: eng.adminErr(x) === 0 || eng.delegatorErr(x) === 0,
            did_active: eng.didActive(x), did_status: ds, did_string: dstr, expires_at: U(exp), has_did: hd, is_root: x === w.root, issuer_active: eng.issuerErr(x) === 0,
            issuer_status: is, key_state: kst, parent: out(par), public_key: pub, vc_type_mask: U(mask) }];
        }
        case "verifier_view::get_recipients": {
          tooLarge("get_recipients", a[0].length, 64);
          return [a[0].map((x) => ({ addr: out(x), auth_key: keyState(x)[2], did_active: eng.didActive(x), did_string: didBrief(x)[2] }))];
        }
        case "verifier_view::get_roles": {
          tooLarge("get_roles", a[0].length, 64);
          return [a[0].map((x) => {
            const as = w.admins.has(x) ? eng.cur(w.admins, x) : null; const [is, mask, exp, iby, par] = issuerInfo(x);
            if (as && (is === 0 || as.status !== 2)) return { addr: out(x), approved_by: out(as.approved_by), exists: true, expires_at: "0", is_admin: true, parent: out(Z), status: as.status, vc_type_mask: "0" };
            return { addr: out(x), approved_by: out(iby), exists: is !== 0, expires_at: U(exp), is_admin: false, parent: out(par), status: is, vc_type_mask: U(mask) };
          })];
        }
        case "verifier_view::get_issuer_dashboard": {
          const x = a[0]; const [, dst, ds] = didBrief(x); const [rs, mask, exp, by, par] = issuerInfo(x); const l = w.lists.get(x);
          return [{ active: eng.issuerErr(x) === 0, approved_by: out(by), did_active: dst === 1, did_string: ds, expires_at: U(exp), list_exists: !!l, next_index: U(l?.next_index ?? 0),
            parent: out(par), revoked_count: U(l?.rc ?? 0), role_exists: rs !== 0, role_status: rs, successor: out(w.successor.get(x) ?? Z), suspended_count: U(l?.sc ?? 0),
            updated_at: U(l?.updated_at ?? 0), vc_type_mask: U(mask), version: U(l?.version ?? 0), window_count: U((w.windows.get(x) ?? []).length) }];
        }
        case "verifier_view::get_overview": {
          const cnt = (idx, s) => [...idx.values()].filter((id) => w.roles[id].status === s).length;
          const dc = (s) => w.dids.filter((d) => w.ownerToId.get(d.owner) === d.id && d.status === s).length;
          return [{ admin_active: U(cnt(w.admins, 1)), admin_revoked: U(cnt(w.admins, 2)), admin_suspended: U(cnt(w.admins, 3)), batch_count: U(w.roots.size),
            did_active: U(dc(1)), did_revoked: U(dc(3)), did_suspended: U(dc(2)), issuer_active: U(cnt(w.issuers, 1)), issuer_revoked: U(cnt(w.issuers, 2)),
            issuer_suspended: U(cnt(w.issuers, 3)), pending_root: out(w.pending), root: out(w.root), roster_version: U(w.authRoster + w.didRoster + w.twRoster) }];
        }
      }
    } catch (e) { if (e instanceof Abort) { e.view = key; } throw e; }
    throw new MissingFn(fn);
  }
  class MissingFn extends Error {}
  class NotMultisig extends Error { constructor(addr, fdi) { super(); this.addr = addr; this.fdi = fdi; } }
  class MissingMod extends Error { constructor(pk, mod) { super(); this.pk = pk; this.mod = mod; } }
  const viewAbortBody = (e) => {
    const PKG = C.replace(/^0x/, ""); const site = e.site ?? VIEW_SITES[e.view] ?? { fn: e.view.split("::")[1], offset: 0, def: 0, trace: "[]" };
    const mod = e.mod; const sf = e.view.split("::")[1];
    const fnName = e.site?.fn ?? site.fn ?? sf;
    const trace = (site.trace ?? "[]").replace(/PKG/g, PKG);
    return { message: `Failed to execute function: VMError { major_status: ABORTED, sub_status: Some(${e.code}), message: Some("${C}::${mod}::${fnName} at offset ${site.offset ?? 0}"), exec_state: Some(ExecutionState { stack_trace: ${trace} }), location: Module(ModuleId { address: ${PKG}, name: Identifier("${mod}") }), indices: [], offsets: [(FunctionDefinitionIndex(${site.def ?? 0}), ${site.offset ?? 0})] }`,
      error_code: "invalid_input", vm_error_code: null };
  };

  // ----- giao dich -----
  const msAddrFor = (creator, nonce) => "0x" + sha3(hexBuf(norm(creator)), u64le(nonce), Buffer.from("vnu-fake-multisig")).toString("hex");
  const nextSeq = (s) => { const n = W().seq.get(s) ?? 0; W().seq.set(s, n + 1); return n; };
  const feeEvents = (sender) => [
    { type: "0x1::fungible_asset::Withdraw", data: { amount: "10000", store: out(sha3(Buffer.from(sender)).toString("hex")) } },
    { type: "0x1::fungible_asset::Deposit", data: { amount: "10000", store: out("0x975b461453e8c36ba66937eaf7f874f7d6a9b26d65e89389304bd1bfee94809") } },
    { type: "0x1::transaction_fee::FeeStatement", data: { execution_gas_units: "10", io_gas_units: "5", storage_fee_octas: "0", storage_fee_refund_octas: "0", total_charge_gas_units: "100" } },
  ].map((e) => ({ guid: { creation_number: "0", account_address: "0x0" }, sequence_number: "0", ...e }));
  function record(sender, payload, success, vm_status, events, o = {}) {
    const hash = "0x" + randomBytes(32).toString("hex"); ledger++;
    const now = W().now; const t = {
      version: String(ledger), hash, state_change_hash: "0x" + "00".repeat(32), event_root_hash: "0x" + "00".repeat(32), state_checkpoint_hash: null,
      gas_used: "100", success, vm_status, accumulator_root_hash: "0x" + "00".repeat(32), changes: [], sender: out(sender), sequence_number: String(o.seq ?? nextSeq(sender)),
      max_gas_amount: "2000000", gas_unit_price: "100", expiration_timestamp_secs: String(now + 120), payload,
      signature: { public_key: "0x" + "00".repeat(32), signature: "0x" + "00".repeat(64), type: "ed25519_signature" }, replay_protection_nonce: null,
      events: [...events.map((e) => ({ guid: { creation_number: "0", account_address: "0x0" }, sequence_number: "0", type: e.type ?? evType(e), data: e.data })), ...feeEvents(sender)],
      timestamp: String(now * 1_000_000 + (ledger % 1000000)), type: "user_transaction",
    };
    txs.set(hash, t); W().now += 1; return hash;
  }
  const reject = (code) => ({ accepted: false, status: 400, body: { message: `Invalid transaction: Type: Validation Code: ${MS_ERR[code]}`, error_code: "vm_error", vm_error_code: code } });
  const abortStatus = (mod, code) => `Move abort in ${C}::${mod}: 0x${code.toString(16)}`;
  const moveAbortMs = "Move abort in 0x1::multisig_account: ENOT_OWNER(0x507d3): Account executing this operation is not an owner of the multisig account.";

  // chay mot ham hop dong voi signer; tra ve {ok, events} hoac {abort}. Giu tinh nguyen tu (hoan tac neu abort).
  function runContract(fn, signer, args, dry) {
    const snap = structuredClone(eng.w); eng.ev = [];
    try { eng.exec(fn, signer, args); const ev = eng.ev; if (dry) eng.w = snap; return { ok: true, events: ev.map((e) => ({ type: evType(e), data: e.data })) }; }
    catch (e) { eng.w = snap; if (e instanceof Abort) return { abort: e }; throw e; }
  }
  const fullPayload = (fn, args) => ({ function: `${C}::${fn}`, type_arguments: [], arguments: args, type: "entry_function_payload" });

  // chen su kien Vote/CreateTransaction... cua 0x1::multisig_account
  const msEv = (name, data) => ({ type: `0x1::multisig_account::${name}`, data });
  function runMs(fn, S, a, rawArgs) {
    const w = W(); const name = fn.split("::")[1]; const events = [];
    if (name === "create_with_owners" || name === "create_with_owners_then_remove_bootstrapper") {
      const [add, thr] = a; const owners = name === "create_with_owners" ? [...add, S] : [...add];
      need(thr >= 1 && thr <= owners.length, "multisig_account", 11);
      const n = w.msNonce.get(S) ?? 0; w.msNonce.set(S, n + 1); const addr = msAddrFor(S, n);
      w.ms.set(addr, { address: addr, owners, threshold: thr, txs: new Map(), next: 1, last: 0 });
      // JSON THAT (P4, view-get_current_key-dia-chi-multisig): tai khoan multisig co khoa xac thuc = 0x00..00 (khong co khoa) => state 2 (DRIFTED), khong phai 0 (NATIVE)
      w.chainAuth.set(addr, "0x" + "00".repeat(32)); return events;
    }
    const m = w.ms.get(a[0]); if (!m) throw new FakeUnsupported("multisig chua co");
    if (!m.owners.includes(S)) { const e = new Abort("0x1", 0); e.raw = moveAbortMs; throw e; }
    if (name === "create_transaction") {
      decEntry(contract, a[1]); const seq = m.next++;
      const t = { creator: S, payload: a[1], creation_time: w.now, votes: new Map([[S, true]]) }; m.txs.set(seq, t);
      events.push(msEv("CreateTransaction", { creator: out(S), multisig_account: out(m.address), sequence_number: String(seq), transaction: msTxJson(t) }));
      return events;
    }
    if (name === "execute_rejected_transaction") { // go de xuat DAU HANG da bi tu choi du nguong (khong chay noi dung)
      const hseq = m.last + 1; const ht = m.txs.get(hseq);
      if (!ht || [...ht.votes.values()].filter((v) => v === false).length < m.threshold) throw new FakeUnsupported("multisig: execute_rejected_transaction khi chua du phieu chong (thong diep that chua co fixture)");
      m.txs.delete(hseq); m.last = hseq;
      events.push(msEv("ExecuteRejectedTransaction", { multisig_account: out(m.address), sequence_number: String(hseq), num_rejections: String([...ht.votes.values()].filter((v) => v === false).length), executor: out(S) }));
      return events;
    }
    const seq = a[1]; const t = m.txs.get(seq); if (!t || seq <= m.last) throw new FakeUnsupported("multisig: de xuat khong ton tai (thong diep that chua co fixture)");
    const approve = name === "approve_transaction"; t.votes.set(S, approve);
    events.push(msEv("Vote", { approved: approve, multisig_account: out(m.address), owner: out(S), sequence_number: String(seq) }));
    return events;
  }

  // thuc thi multisig_payload
  function execMultisig(S, p, o) {
    const w = W(); const m = w.ms.get(norm(p.multisig_address)); if (!m) throw new FakeUnsupported("multisig_address chua co: " + p.multisig_address);
    if (!m.owners.includes(S)) return reject(32);
    const seq = m.last + 1; const t = m.txs.get(seq); if (!t) throw new FakeUnsupported("khong co de xuat cho: thong diep that chua co fixture");
    const dec = decEntry(contract, t.payload);
    if (p.transaction_payload) {
      const tp = p.transaction_payload; const [pk, mm, nn] = String(tp.function).split("::");
      let enc = null; try { enc = norm(pk) === contract ? bcsEntry(contract, `${mm}::${nn}`, tp.arguments) : null; } catch { enc = null; }
      if (enc !== t.payload) return reject(40);
    }
    const approvals = [...t.votes.values()].filter(Boolean).length + (t.votes.get(S) === true ? 0 : 1);
    if (approvals < m.threshold) return reject(34);
    const r = runContract(dec.fn, m.address, parseArgs(ENTRY[dec.fn], dec.args), false);
    const m2 = W().ms.get(m.address); m2.txs.delete(seq); m2.last = seq; (m2.txs.get(seq) ?? { votes: new Map() }).votes?.set?.(S, true);
    const base = { executor: out(S), multisig_account: out(m.address), num_approvals: String(approvals), sequence_number: String(seq), transaction_payload: t.payload };
    const events = [...(r.ok ? r.events : [])];
    events.push(msEv("Vote", { approved: true, multisig_account: out(m.address), owner: out(S), sequence_number: String(seq) }));
    if (r.ok) events.push(msEv("TransactionExecutionSucceeded", base));
    else events.push(msEv("TransactionExecutionFailed", { ...base, execution_error: { abort_location: `${C.replace(/^0x/, "")}::${r.abort.mod}`, error_code: String(r.abort.code), error_type: "MoveAbort" } }));
    const payload = { multisig_address: out(m.address), transaction_payload: p.transaction_payload ?? null, type: "multisig_payload" };
    return { accepted: true, status: 202, hash: record(S, payload, true, "Executed successfully", events, o) };
  }

  // Giao dien chung: tuong duong POST /v1/transactions (JSON).
  function submit(sender, payload, o = {}) {
    const S = norm(sender);
    if (payload.type === "multisig_payload") return execMultisig(S, payload, o);
    if (payload.type !== "entry_function_payload") throw new FakeUnsupported("payload " + payload.type);
    const [pk, mod, name] = String(payload.function).split("::"); const fn = `${mod}::${name}`; const args = payload.arguments ?? [];
    if (norm(pk) === norm("0x1")) {
      const sig = MS_ENTRY[fn]; if (!sig) throw new FakeUnsupported("ham khung " + fn);
      const snap = structuredClone(eng.w);
      try { const ev = runMs(fn, S, parseArgs(sig, args), args); return { accepted: true, status: 202, hash: record(S, payload, true, "Executed successfully", ev, o) }; }
      catch (e) { eng.w = snap; if (e instanceof Abort && e.raw) return { accepted: true, status: 202, hash: record(S, payload, false, e.raw, [], o) }; throw e; }
    }
    if (norm(pk) !== contract) throw new FakeUnsupported("goi la " + pk);
    const sig = ENTRY[fn]; if (!sig) throw new FakeUnsupported("ham chua co trong ABI v3: " + fn);
    const a = parseArgs(sig, args);
    const r = runContract(fn, S, a, o.dry === true);
    if (r.abort) return { accepted: true, status: 202, hash: record(S, payload, false, abortStatus(r.abort.mod, r.abort.code), [], o) };
    return { accepted: true, status: 202, hash: record(S, payload, true, "Executed successfully", o.events ?? r.events, o) };
  }
  function tx(sender, fn, args, o = {}) {
    const full = fn.includes("0x") ? fn : `${C}::${fn}`;
    const r = submit(sender, { type: "entry_function_payload", function: full, type_arguments: [], arguments: args }, o);
    if (!r.accepted) throw Object.assign(new Error("giao dich bi tu choi: " + JSON.stringify(r.body)), r);
    return r.hash;
  }

  // Lich su giao dich cua mot tai khoan (GET /v1/accounts/{a}/transactions?start&limit): CUNG doi tuong JSON nhu by_hash, tang dan theo
  // sequence_number; start >= so giao dich da gui => [] (do tren testnet that). Khong co start => `limit` giao dich moi nhat.
  function accountTxs(address, start, limit = 25) {
    const a = norm(address), n = Math.min(Number(limit), 100);
    const mine = [...txs.values()].filter((t) => norm(t.sender) === a).sort((x, y) => Number(x.sequence_number) - Number(y.sequence_number));
    return start === undefined ? mine.slice(-n) : mine.filter((t) => Number(t.sequence_number) >= Number(start)).slice(0, n);
  }

  // ----- HTTP -----
  const mutate = (out_) => {
    if (!mutant) return out_;
    const c = structuredClone(out_); const o = Array.isArray(c[0]) ? c[0][0] : c[0];
    if (mutant === "drop-key" && o && typeof o === "object" && "did_active" in o) delete o.did_active;
    if (mutant === "u8-as-string" && o && "status" in o) o.status = String(o.status);
    if (mutant === "u64-as-number" && o && "next_index" in o) o.next_index = Number(o.next_index);
    if (mutant === "addr-long" && o && typeof o.approved_by === "string") o.approved_by = norm(o.approved_by);
    if (mutant === "bits-as-array" && o && "revoked_bits" in o) o.revoked_bits = [];
    return c;
  };
  const server = createServer((req, res) => {
    let body = ""; req.on("data", (c) => (body += c));
    req.on("end", async () => {
      const send = (code, obj) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
      const url = req.url ?? "";
      const countHit = (key) => {
        state.calls.set(key, (state.calls.get(key) ?? 0) + 1);
        state.stamps.push([key, performance.now()]);
        state.inflight++; state.maxInflight = Math.max(state.maxInflight, state.inflight);
        res.on("close", () => { state.inflight--; });
        const rule = state.rl.get(key);
        if (rule && rule.left > 0) {
          rule.left--;
          res.writeHead(rule.status, { "content-type": "application/json", ...(rule.retryAfter !== undefined ? { "retry-after": String(rule.retryAfter) } : {}) });
          res.end(JSON.stringify({ message: "fullnode gia: gioi han toc do" })); return true;
        }
        return false;
      };
      if (url === "/v1/" || url === "/v1") return send(200, { chain_id: 2, epoch: "1", ledger_version: String(ledger), oldest_ledger_version: "0", ledger_timestamp: String(W().now * 1_000_000), node_role: "full_node", oldest_block_height: "0", block_height: String(ledger), git_hash: "fake" });
      const acc = url.match(/^\/v1\/accounts\/(0x[0-9a-f]+)$/i);
      if (acc && countHit("account")) return;
      if (acc && state.failHttp.has("account")) return send(500, { message: "fullnode gia: loi he thong" });
      if (acc) { const a = norm(acc[1]); return send(200, { sequence_number: String(W().seq.get(a) ?? 0), authentication_key: authKeyOf(a) }); }
      const hist = url.match(/^\/v1\/accounts\/(0x[0-9a-f]+)\/transactions(?:\?(.*))?$/i);
      if (hist && req.method === "GET") {
        if (countHit("account_transactions")) return;
        if (state.failHttp.has("account_transactions")) return send(500, { message: "fullnode gia: loi he thong" });
        const q = new URLSearchParams(hist[2] ?? "");
        for (const k of ["start", "limit"]) if (q.has(k) && !/^\d+$/.test(q.get(k))) return send(400, { message: `fake-chain-v3: ${k} phai la so khong am`, error_code: "invalid_input", vm_error_code: null });
        return send(200, accountTxs(hist[1], q.has("start") ? Number(q.get("start")) : undefined, q.has("limit") ? Number(q.get("limit")) : 25));
      }
      const m = url.match(/^\/v1\/transactions\/(?:wait_)?by_hash\/(0x[0-9a-f]+)$/i);
      if (m && countHit("by_hash")) return;
      if (m) return txs.has(m[1].toLowerCase()) ? send(200, txs.get(m[1].toLowerCase())) : send(404, { message: "Transaction not found by Transaction hash", error_code: "transaction_not_found", vm_error_code: null });
      if (url === "/v1/transactions" && req.method === "POST") {
        if (!/json/.test(req.headers["content-type"] ?? "")) return send(415, { message: "fake-chain-v3: chi nhan JSON (khong nhan BCS)" });
        if (countHit("submit")) return;
        try {
          const t = JSON.parse(body); const r = submit(t.sender, t.payload);
          if (!r.accepted) return send(r.status, r.body);
          return send(202, { hash: r.hash, sender: t.sender, sequence_number: txs.get(r.hash).sequence_number, payload: t.payload, type: "pending_transaction" });
        } catch (e) { return send(e instanceof BadArgs ? 400 : 500, { message: "fake-chain-v3: " + e.message, error_code: "invalid_input", vm_error_code: null }); }
      }
      if (url === "/v1/view" && req.method === "POST") {
        try {
          const { function: fn, arguments: args } = JSON.parse(body); const vname = String(fn).split("::")[2];
          if (state.hangViews.has(vname)) return;
          if (countHit(vname)) return;
          if (state.viewDelay > 0) await new Promise((ok) => setTimeout(ok, state.viewDelay));
          if (state.failHttp.has(vname)) return send(500, { message: "fullnode gia: loi he thong" });
          if (state.failViews.has(vname) || (vname === "get_status_list" && state.failPurposes.has(Number(args?.[1])))) return send(400, { message: "Move abort", error_code: "invalid_input", vm_error_code: null });
          try { return send(200, mutate(runView(fn, args ?? []))); }
          catch (e) {
            if (e instanceof MissingFn) { const [pk, mo, nm] = String(fn).split("::"); return send(400, { message: `could not find view function by ${shortAddr(pk)}::${mo}::${nm}`, error_code: "invalid_input", vm_error_code: null }); }
            if (e instanceof MissingMod) return send(400, { message: `Module ModuleId { address: ${shortAddr(e.pk).replace(/^0x/, "")}, name: Identifier("${e.mod}") } can't be found`, error_code: "invalid_input", vm_error_code: null });
            if (e instanceof NotMultisig) return send(400, { message: `Failed to execute function: VMError { major_status: MISSING_DATA, sub_status: None, message: Some("Failed to borrow global resource from ${e.addr.replace(/^0x/, "")}"), exec_state: Some(ExecutionState { stack_trace: [] }), location: Module(ModuleId { address: ${"0".repeat(63)}1, name: Identifier("multisig_account") }), indices: [], offsets: [(FunctionDefinitionIndex(${e.fdi}), 1)] }`, error_code: "invalid_input", vm_error_code: null });
            if (e instanceof Abort) return send(400, viewAbortBody(e));
            if (e instanceof BadArgs) return send(400, { message: "fake-chain-v3: tham so khong hop le: " + e.message, error_code: "invalid_input", vm_error_code: null });
            throw e;
          }
        } catch (e) { return send(500, { message: "fake-chain-v3: " + e.message }); }
      }
      send(404, { message: "no route" });
    });
  });
  await new Promise((ok, fail) => server.once("error", fail).listen(opts.port ?? 0, opts.host ?? "127.0.0.1", ok));
  const port = server.address().port;

  return {
    port, base: `http://127.0.0.1:${port}/v1`, url: `http://127.0.0.1:${port}`, contract, C, state, txs,
    get world() { return eng.w; },
    // Gieo mot de xuat co payload tuy y (vd ham la khong co trong ABI): bo qua kiem payload cua create_transaction. Chi cho bo thu e2e.
    seedProposal: (multisig, creator, payloadHex) => { const m = W().ms.get(norm(multisig)); const seq = m.next++; m.txs.set(seq, { creator: norm(creator), payload: payloadHex, creation_time: W().now, votes: new Map([[norm(creator), true]]) }); return seq; },
    record, accountTxs,
    tx, submit, bcsEntry: (fn, args) => bcsEntry(contract, fn, args),
    createMultisig({ owners, threshold, address }) {
      const addr = address ? norm(address) : msAddrFor(norm(owners[0]), W().msNonce.get(norm(owners[0])) ?? 0);
      W().ms.set(addr, { address: addr, owners: owners.map(norm), threshold, txs: new Map(), next: 1, last: 0 });
      W().chainAuth.set(addr, "0x" + "00".repeat(32)); return addr; // khoa xac thuc 0x0 nhu chuoi that (xem runMs)
    },
    advance(sec) { W().now += sec; }, setNow(sec) { W().now = sec; },
    resetCalls() { state.calls.clear(); state.stamps.length = 0; state.maxInflight = 0; },
    setRateLimit(key, rule) { state.rl.set(key, rule); },
    close: () => new Promise((ok) => { server.closeAllConnections?.(); server.close(ok); }),
  };
}
