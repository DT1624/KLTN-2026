// Kiem thu xac minh giao dich o che do NGHIEM NGAT bang mot fullnode GIA chay cuc bo -- GOI V2.
//
//   cd tests && MOCK_PORT=4099 GO_BASE=http://localhost:4096/api \
//     node api/tx-binding.mjs
//
// Backend Go phai chay voi VERIFY_ONCHAIN=true va CHAIN_FULLNODE=http://localhost:4099/v1.
// Vi sao dung fullnode gia: muon chung minh backend tu choi giao dich "that nhung sai tham so"
// thi phai co giao dich thanh cong do CHINH nguoi dang dang nhap gui -- tren chuoi that dieu do
// doi gui giao dich (ghi len chuoi). Fullnode gia tra dung hinh dang JSON cua fullnode Movement,
// ke ca thoi quen in dia chi o dang RUT GON (0x0ede7f.. hien ra la 0xede7f..), la thu da lam
// hong phep so ten ham (S-04).
//
// Bai hoc #32: fullnode gia CO TRANG THAI. Giao dich gia ap he qua cua no vao trang thai (anchor_batch
// danh dau chi so da dung + tao goc; status_list::revoke/suspend/reinstate dat/xoa bit theo dung quy
// tac bo qua cua hop dong; reissue nguyen tu) va cac view (get_root, get_status, get_status_list,
// get_list_meta) doc lai tu trang thai do. Su kien gia co dung hinh dang that: ten kieu
// `<dia chi rut gon>::module::Event`, truong so la CHUOI, mang so la mang chuoi.
//
// 92.2 (03/12/2026): theo hop dong MOI - roots luu `indices`; admin_revoke_root lat bit thu hoi moi chi so cua lo (xoa bit tam
// ngung) va phat RootRevokedEvent roi StatusChangedEvent (dung thu tu vc_anchor.move); status_list::revoke xoa bit tam ngung (C2);
// view get_root_indices. Mock KHONG tu choi theo quyen (backend moi la ben chan 403); abort that do ban Move/fake-chain kiem.
//
// Phat hien duoc kiem: S-02 (tham so khong doi chieu, dung lai giao dich), S-04, P-10, B8-T6/T7,
// V2 (giao dich cu), va toan bo duong ghi cua goi v2: cap lo (Merkle), doi trang thai theo chi so,
// theo lo, cap lai nguyen tu, xac minh VP voi bitstring, /status cong khai, /free, phong bi.
import { Account } from "@aptos-labs/ts-sdk";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { request as httpRequest } from "node:http";
import { gunzipSync } from "node:zlib";
import { sealInbox, fakeShareBlob } from "../lib/envelope.mjs";
import { didDoc, profileOf } from "../lib/did-doc.mjs";
import { diSign, stripProof } from "../lib/v2.mjs";
import { guardBases } from "../lib/guard.mjs";
guardBases(["GO_BASE"], { required: false });

const PORT = Number(process.env.MOCK_PORT ?? 4099);
const SIDES = [["Go", process.env.GO_BASE ?? "http://localhost:4096/api"]]
  .filter(([, base]) => base !== "skip");
const CONTRACT = readFileSync(new URL("../../chain.env", import.meta.url), "utf8").match(/^CONTRACT_ADDRESS=(\S+)/m)[1].toLowerCase();
const VECTORS = JSON.parse(readFileSync(new URL("../../frontend/tests/fixtures/merkle-vectors.json", import.meta.url), "utf8"));
const DBN = process.env.DB_NAME ?? "vnu_trust_test";
const LIST_SIZE = 131072, LIST_BYTES = LIST_SIZE / 8;

const results = [];
const check = (name, passed, detail = "") => {
  results.push({ name, passed });
  console.log(`${passed ? "  PASS" : "  FAIL"}  ${name}${detail ? "  -> " + detail : ""}`);
};

// ---------- Merkle (cai dat doc lap cua bo kiem thu, doi chieu voi vector) ----------
const sha3b = (...parts) => { const h = createHash("sha3-256"); for (const p of parts) h.update(p); return h.digest(); };
const hb = (s) => Buffer.from(s.replace(/^0x/, ""), "hex");
const leafOf = (contentHash) => "0x" + sha3b(Buffer.from([0]), hb(contentHash)).toString("hex");
const pairOf = (a, b) => { const x = hb(a), y = hb(b); const [lo, hi] = Buffer.compare(x, y) <= 0 ? [x, y] : [y, x]; return "0x" + sha3b(Buffer.from([1]), lo, hi).toString("hex"); };
function buildTree(leaves) {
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

// ---------- fullnode gia ----------
// MOCK_ADDR_FORM=long: in dia chi day du -- chi de chung minh cac phep S-02 do dung nguyen nhan tren ma
// chua sua S-04 (neu khong, S-04 chan moi giao dich truoc).
const LONG = process.env.MOCK_ADDR_FORM === "long";
const short = (a) => LONG ? "0x" + a.replace(/^0x/, "").padStart(64, "0") : "0x" + (a.replace(/^0x/, "").replace(/^0+/, "") || "0");
const norm = (a) => "0x" + String(a).replace(/^0x/, "").toLowerCase().padStart(64, "0");
const hexOf = (s) => "0x" + Buffer.from(s, "utf8").toString("hex");
const C = short(CONTRACT);
const state = {
  admins: new Set(), issuers: new Set(), root: CONTRACT, dids: new Map(), txs: new Map(), roles: new Map(),
  owners: new Map(), ownerStatus: new Map(),
  // Goi v2
  roots: new Map(),        // goc (0x hex thuong) -> {issuer, vcType, count, revoked}
  lists: new Map(),        // issuer (norm) -> {used:Set, revoked:Set, suspended:Set, version}
  delegators: new Map(),   // issuer con (norm) -> issuer cha (norm)
  failViews: new Set(),    // ten view bi ep loi (vd. "get_status_list")
  failPurposes: new Set(), // muc dich (0/1/2) cua get_status_list bi ep loi
  failHttp: new Set(),     // ten view bi ep tra HTTP 500 (loi ha tang, khong phai abort cua hop dong)
  hangViews: new Set(),    // ten view bi ep treo (khong tra loi) -> backend phai het han cho
  // P-3 (vong 52): gioi han toc do. Khoa = ten view hoac "by_hash"; gia tri {left, status, retryAfter}.
  // left = so lan con tra loi loi (Infinity = luon); het thi tra loi binh thuong.
  rl: new Map(),
  calls: new Map(),        // khoa -> so loi goi toi fullnode gia (dem MOI loi goi, ke ca loi 429)
  inflight: 0, maxInflight: 0, viewDelay: 0, // do dong thoi toi da; viewDelay (ms) de cac loi goi chong len nhau
};
const ROLE_FX = { approve_issuer: 1, grant_admin: 1, reactivate_issuer: 1, revoke_issuer: 2, revoke_admin: 2, suspend_issuer: 3 };
const getList = (issuer) => {
  const a = norm(issuer);
  if (!state.lists.has(a)) state.lists.set(a, { used: new Set(), revoked: new Set(), suspended: new Set(), version: 0 });
  return state.lists.get(a);
};
const cloneList = (l) => ({ used: new Set(l.used), revoked: new Set(l.revoked), suspended: new Set(l.suspended), version: l.version });
const num = (v) => Number(v);
const ev = (name, mod, data) => ({ type: `${C}::${mod}::${name}`, data });

// Quy tac bo qua cua hop dong (status_list::can_apply): da cap; revoke: chua thu hoi;
// suspend: chua thu hoi va chua ngung; reinstate: dang ngung va chua thu hoi.
function canApply(l, action, i) {
  if (!l.used.has(i)) return false;
  const r = l.revoked.has(i), s = l.suspended.has(i);
  if (action === 0) return !r;
  if (action === 1) return !r && !s;
  return s && !r;
}
// Ap he qua cua mot giao dich goi v2 va tra ve cac su kien dung nhu hop dong phat. dry=true: khong ghi
// vao trang thai (dung cho giao dich co y sai -- he qua cua no khong duoc lam lech cac ca khac).
function applyV2(sender, fn, args, dry) {
  const [mod, name] = fn.split("::");
  const me = short(sender);
  if (mod === "vc_anchor" && name === "anchor_batch") {
    const [root, vcType, indices] = args;
    const idx = indices.map(num);
    if (!dry) {
      const l = getList(sender);
      idx.forEach((i) => l.used.add(i)); l.version++;
      state.roots.set(String(root).toLowerCase(), { issuer: norm(sender), vcType: num(vcType), count: idx.length, revoked: false, indices: [...idx] });
    }
    return [ev("VCBatchAnchoredEvent", "vc_anchor", { root, issuer: me, vc_type: String(vcType), count: String(idx.length), indices: idx.map(String), at: "0" })];
  }
  if (mod === "vc_anchor" && name === "reissue") {
    const [root, vcType, newIndex, oldIssuer, oldIndex] = args;
    if (!dry) {
      const old = getList(oldIssuer); old.revoked.add(num(oldIndex)); old.version++;
      const l = getList(sender); l.used.add(num(newIndex)); l.version++;
      state.roots.set(String(root).toLowerCase(), { issuer: norm(sender), vcType: num(vcType), count: 1, revoked: false, indices: [num(newIndex)] });
    }
    return [
      ev("VCBatchAnchoredEvent", "vc_anchor", { root, issuer: me, vc_type: String(vcType), count: "1", indices: [String(newIndex)], at: "0" }),
      ev("VCReissuedEvent", "vc_anchor", { root, issuer: me, new_index: String(newIndex), old_issuer: short(oldIssuer), old_index: String(oldIndex), at: "0" }),
    ];
  }
  if (mod === "vc_anchor" && name === "admin_revoke_root") {
    const [root, reason] = args;
    const rec = state.roots.get(String(root).toLowerCase());
    const evs = [ev("RootRevokedEvent", "vc_anchor", { root, issuer: short(rec?.issuer ?? "0x0"), by: me, reason, at: "0" })];
    if (rec) {
      // revoke_batch_for_root: moi chi so cua lo dung canApply(revoke); xoa bit tam ngung; MOT StatusChangedEvent (action 0).
      const l = dry ? cloneList(getList(rec.issuer)) : getList(rec.issuer);
      const changed = [], skipped = [];
      for (const i of rec.indices ?? []) {
        if (canApply(l, 0, i)) { l.revoked.add(i); l.suspended.delete(i); changed.push(String(i)); } else skipped.push(String(i));
      }
      l.version++;
      if (!dry) rec.revoked = true;
      evs.push(ev("StatusChangedEvent", "status_list", { issuer: short(rec.issuer), action: 0, changed, skipped, reason, by: me, at: "0" }));
    }
    return evs;
  }
  if (mod === "status_list" && ["revoke", "suspend", "reinstate"].includes(name)) {
    const action = { revoke: 0, suspend: 1, reinstate: 2 }[name];
    const [issuer, indices, reason] = args;
    const l = dry ? cloneList(getList(issuer)) : getList(issuer);
    const changed = [], skipped = [];
    for (const i of indices.map(num)) {
      if (canApply(l, action, i)) {
        if (action === 0) { l.revoked.add(i); l.suspended.delete(i); } else if (action === 1) l.suspended.add(i); else l.suspended.delete(i); // C2: revoke xoa bit tam ngung
        changed.push(String(i));
      } else skipped.push(String(i));
    }
    l.version++;
    return [ev("StatusChangedEvent", "status_list", { issuer: short(issuer), action, changed, skipped, reason, by: me, at: "0" })];
  }
  return [];
}
function applyOld(fn, args) {
  const [mod, name] = fn.split("::");
  if (mod === "authority" && ROLE_FX[name]) {
    const a = norm(args[0]);
    const prev = state.roles.get(a) ?? { mask: 0 };
    const mask = name === "approve_issuer" ? Number(args[1]) : name === "grant_admin" ? 0 : prev.mask;
    // Vong 140: kind de get_admins/get_issuers biet ban ghi thuoc danh sach nao (hop dong giu hai bang rieng).
    const kind = name === "grant_admin" || name === "revoke_admin" ? "admin" : name === "approve_issuer" ? "issuer" : (prev.kind ?? "issuer");
    // Vong 140b: ban ghi issuer tren chuoi that luon co mat na khac 0 (constants::is_valid_mask); dia chi chi nam trong
    // state.issuers (actor dung san, chua co ban ghi) ma bi tam ngung/thu hoi thi giu mat na 1 nhu ban ghi suy ra.
    state.roles.set(a, { status: ROLE_FX[name], mask: kind === "issuer" && !mask ? 1 : mask, kind, expires: name === "approve_issuer" ? Number(args[4] ?? 0) : (prev.expires ?? 0) });
  }
  // 92.8 (bai hoc #32): renew_issuer ap he qua vao trang thai gia (han moi), giu nguyen trang thai va mat na.
  if (mod === "authority" && name === "renew_issuer") {
    const a = norm(args[0]), prev = state.roles.get(a);
    if (prev) state.roles.set(a, { ...prev, expires: Number(args[1]) });
  }
}
function applyOwn(sender, fn, args = []) {
  // Vong 121 (bai hoc #32): update_did_document ap he qua vao DID cua nguoi gui NEU expected_version khop (hop dong abort neu lech).
  if (fn === "did_registry::update_did_document") {
    const d = state.dids.get(hexOf(`did:vnu:${norm(sender)}`).toLowerCase());
    if (d && (d.version ?? 1) === Number(args[2])) {
      d.cid = Buffer.from(String(args[0]).replace(/^0x/, ""), "hex").toString("utf8");
      d.hash = args[1]; d.version = (d.version ?? 1) + 1;
    }
  }
  if (fn === "did_registry::suspend_own_did") state.ownerStatus.set(norm(sender), 2);
  if (fn === "did_registry::reactivate_own_did") state.ownerStatus.set(norm(sender), 1);
  // 92.2: kiem duyet DID cua admin/root ap he qua vao trang thai DID cua muc tieu (bai hoc #32: fullnode gia co trang thai).
  if (fn === "authority::admin_suspend_did") state.ownerStatus.set(norm(args[0]), 2);
  if (fn === "authority::admin_reactivate_did") state.ownerStatus.set(norm(args[0]), 1);
  if (fn === "authority::admin_revoke_did") state.ownerStatus.set(norm(args[0]), 3);
}

// o.dry: khong ap he qua; o.events: thay the su kien tu sinh (mang, co the rong).
// 138.19: ham *_coded co cung he qua nhu ham cu, chi khac tham so cuoi la ma ly do u8 (so JSON); hop dong ghi
// chuoi "RCnn" vao su kien. Ap he qua bang ten cu + ly do "RCnn" (bai hoc #21); payload van giu ten *_coded va u8 dang so.
const codedEffect = (fn, args) => /_coded$/.test(fn)
  ? [fn.replace(/_coded$/, ""), [...args.slice(0, -1), hexOf("RC" + String(args[args.length - 1]).padStart(2, "0"))]]
  : [fn, args];
function tx(sender, fn, args, o = {}) {
  const [effFn, effArgs] = codedEffect(fn, args);
  const auto = applyV2(sender, effFn, effArgs, o.dry === true);
  if (!o.dry) { applyOld(effFn, effArgs); applyOwn(sender, effFn, effArgs); }
  const events = o.events ?? auto;
  const hash = "0x" + randomBytes(32).toString("hex");
  state.txs.set(hash, {
    hash, success: true, vm_status: "Executed successfully", sender: short(sender), version: "1", timestamp: "0",
    payload: { type: "entry_function_payload", function: `${C}::${fn}`, type_arguments: [], arguments: args },
    events,
  });
  return hash;
}
const bitsHex = (set) => {
  const b = Buffer.alloc(LIST_BYTES);
  for (const i of set) b[i >> 3] |= 0x80 >> (i & 7);
  return b;
};
function view(fn, args) {
  const name = fn.split("::").slice(1).join("::");
  if (norm(fn.split("::")[0]) !== norm(CONTRACT)) return null;
  if (state.failViews.has(name.split("::")[1])) return null;
  switch (name) {
    // Chuoi that (authority.move admin_error): root luon la admin hoat dong (addr == root_admin => OK, khong doi DID).
    // Ban cu chi xet state.admins; DESIGN_ROLE_UNIFY S2 dua vao tinh chat nay (root vao duoc tuyen /admin/*).
    case "authority::is_active_admin": return [state.admins.has(norm(args[0])) || norm(args[0]) === norm(state.root)];
    case "authority::is_active_issuer": return [state.issuers.has(norm(args[0]))];
    case "authority::can_delegate": return [false];
    case "authority::get_root_admin": return [short(state.root)];
    case "authority::get_pending_root": return ["0x0"];
    case "authority::get_delegator": return [short(state.delegators.get(norm(args[0])) ?? "0x0")];
    case "did_registry::resolve_did": {
      const d = state.dids.get(String(args[0]).toLowerCase());
      return d ? [args[0], hexOf(d.cid), d.hash, d.status ?? 1, String(d.version ?? 1)] : null; // vong 121: version tang khi update_did_document
    }
    case "key_history::get_current_key": return [0, "0x", norm(args[0])]; // chua ai doi khoa (doi khoa: key-rotation.mjs)
    case "did_registry::has_active_did": return [(state.ownerStatus.get(norm(args[0])) ?? 1) === 1];
    case "did_registry::resolve_did_by_owner": {
      const o = state.owners.get(norm(args[0]));
      return o ? [hexOf(o.did), hexOf(o.cid), o.hash, state.ownerStatus.get(norm(args[0])) ?? 1, "1"] : null;
    }
    // Vong 140: danh sach vai tro doc tu chuoi. Dinh dang do tu fullnode that (09/12/2026): get_admins/get_issuers tra
    // [[dia chi rut gon...]]; get_role tra [RoleRecord] (u64 la chuoi, status la so, vector<u8> la hex); get_dids_paginated
    // tra [[DIDRecord...]] (did_string hex, owner rut gon, status so, u64 chuoi). Dia chi chi nam trong state.admins/issuers
    // (actor dung san) chua co ban ghi state.roles thi suy ra ban ghi ACTIVE (mask 0 cho admin, 1 cho issuer).
    case "authority::get_admins": return [[...new Set([...state.admins].map(norm).concat([...state.roles].filter(([, r]) => r.kind === "admin").map(([a]) => a)))].map(short)];
    case "authority::get_issuers": return [[...new Set([...state.issuers].map(norm).concat([...state.roles].filter(([, r]) => r.kind !== "admin").map(([a]) => a)))].map(short)];
    case "authority::get_role": {
      const a = norm(args[0]);
      const r = state.roles.get(a) ?? (state.admins.has(a) ? { status: 1, mask: 0 } : state.issuers.has(a) ? { status: 1, mask: 1 } : null);
      if (!r) return null; // abort nhu chuoi that (owner_not_exists)
      return [{ owner: short(a), version: "1", approved_by: short(r.approvedBy ?? CONTRACT), approved_at: String(r.approvedAt ?? 0), vc_type_mask: String(r.mask ?? 0),
        delegation_vc_cid: "0x", delegation_vc_hash: "0x", expires_at: String(r.expires ?? 0), status: r.status, status_reason: r.reason ?? "0x", status_updated_at: "0" }];
    }
    // Vong 140b: moi ban ghi vai tro (ca phien ban cu) theo thu tu id, nhu fullnode that. Dia chi chi nam trong
    // state.admins/issuers (actor dung san) thi suy ra ban ghi ACTIVE (mask 0 cho admin, 1 cho issuer).
    case "authority::get_roles_paginated": {
      const recs = [];
      const rec = (a, r) => ({ owner: short(a), version: "1", approved_by: short(r.approvedBy ?? CONTRACT), approved_at: String(r.approvedAt ?? 0),
        vc_type_mask: String(r.mask ?? 0), delegation_vc_cid: "0x", delegation_vc_hash: "0x", expires_at: String(r.expires ?? 0),
        status: r.status, status_reason: r.reason ?? "0x", status_updated_at: "0" });
      for (const [a, r] of state.roles) recs.push(rec(a, r));
      for (const a of state.admins) if (state.roles.get(norm(a))?.kind !== "admin") recs.push(rec(norm(a), { status: 1, mask: 0 }));
      for (const a of state.issuers) { const r = state.roles.get(norm(a)); if (!r || r.kind === "admin") recs.push(rec(norm(a), { status: 1, mask: 1 })); }
      const start = num(args[0]), limit = num(args[1]);
      if (!(limit > 0 && limit <= 200)) return null; // invalid_page
      return [recs.slice(start, start + limit)];
    }
    case "did_registry::get_dids_paginated": {
      const all = [...state.owners].map(([a, o], i) => ({ id: String(i), owner: short(a), did_string: hexOf(o.did), document_cid: hexOf(o.cid ?? ""),
        document_hash: o.hash ?? "0x", status: state.ownerStatus.get(a) ?? 1, created_at: String(i), updated_at: String(i), version: "1", suspended_by: "0x0" }));
      const start = num(args[0]), limit = num(args[1]);
      if (!(limit > 0 && limit <= 200)) return null; // invalid_page
      return [all.slice(start, start + limit)];
    }
    case "authority::get_info": {
      const r = state.roles.get(norm(args[0]));
      return r ? [short(CONTRACT), String(r.mask), "0x", "0x", String(r.expires ?? 0), r.status] : null;
    }
    case "vc_anchor::get_root": {
      const r = state.roots.get(String(args[0]).toLowerCase());
      return r ? [true, short(r.issuer), String(r.vcType), String(r.count), "0", r.revoked, "0"] : [false, "0x0", "0", "0", "0", false, "0"];
    }
    // C1: thay index_in_root. Goc chua neo => []. vector<u64> = mang chuoi.
    case "vc_anchor::get_root_indices": return [(state.roots.get(String(args[0]).toLowerCase())?.indices ?? []).map(String)];
    case "vc_anchor::root_count": return [String(state.roots.size)];
    // /stats (M-4): TS doc ca hai view nay va nem loi neu thieu; fullnode gia phai tra loi dung, neu khong /stats luon 502 vi ly do khac.
    case "authority::stats": return [String(state.admins.size), String(state.issuers.size)];
    case "did_registry::total_dids": return [String(state.dids.size)];
    case "status_list::get_status_list": {
      const l = getList(args[0]);
      // 43.1 (L-1): muc dich 2 = bit "da dung" (anchor ghi chi so; khong phu thuoc CSDL).
      if (state.failPurposes.has(num(args[1]))) return null;
      const set = num(args[1]) === 0 ? l.revoked : num(args[1]) === 1 ? l.suspended : l.used;
      return ["0x" + bitsHex(set).toString("hex")];
    }
    case "status_list::get_status": {
      const l = getList(args[0]), i = num(args[1]);
      return [l.used.has(i), l.revoked.has(i), l.suspended.has(i)];
    }
    case "status_list::get_list_meta": {
      const l = getList(args[0]);
      return [l.used.size > 0, String(l.used.size), String(l.revoked.size), String(l.suspended.size), String(l.version), "0"];
    }
    default: return null;
  }
}
const server = createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", async () => {
    const send = (code, obj) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
    const url = req.url ?? "";
    // P-3: dem loi goi + do dong thoi + tra 429/503 theo state.rl (chi cho view va by_hash).
    const countHit = (key) => {
      state.calls.set(key, (state.calls.get(key) ?? 0) + 1);
      // Do khoang cach bang dong ho DON DIEU: dong ho tuong (Date.now) tren WSL co the lui (da thay hieu -1086 ms).
      (state.stamps ??= []).push([key, performance.now()]);
      state.inflight++; state.maxInflight = Math.max(state.maxInflight, state.inflight);
      res.on("close", () => { state.inflight--; });
      const rule = state.rl.get(key);
      if (rule && rule.left > 0) {
        rule.left--;
        res.writeHead(rule.status, { "content-type": "application/json", ...(rule.retryAfter !== undefined ? { "retry-after": String(rule.retryAfter) } : {}) });
        res.end(JSON.stringify({ message: "fullnode gia: gioi han toc do" }));
        return true;
      }
      return false;
    };
    if (url === "/v1/" || url === "/v1") return send(200, { chain_id: 250, ledger_version: "1" });
    const m = url.match(/^\/v1\/transactions\/by_hash\/(0x[0-9a-f]+)$/i);
    if (m && countHit("by_hash")) return;
    if (m) return state.txs.has(m[1].toLowerCase()) ? send(200, state.txs.get(m[1].toLowerCase())) : send(404, { message: "not found" });
    if (url === "/v1/view" && req.method === "POST") {
      try {
        const { function: fn, arguments: args } = JSON.parse(body);
        const vname = String(fn).split("::")[2];
        if (state.hangViews.has(vname)) return; // khong tra loi: client phai tu het han
        if (countHit(vname)) return;
        if (state.viewDelay > 0) await new Promise((ok) => setTimeout(ok, state.viewDelay));
        if (state.failHttp.has(vname)) return send(500, { message: "fullnode gia: loi he thong" });
        const out = view(fn, args ?? []);
        return out ? send(200, out) : send(400, { message: "Move abort" });
      } catch { return send(400, { message: "bad" }); }
    }
    send(404, { message: "no route" });
  });
});
await new Promise((ok, fail) => server.once("error", fail).listen(PORT, "127.0.0.1", ok));

// ---------- tien ich goi API ----------
async function call(base, method, path, body, token) {
  const r = await fetch(base + path, {
    method,
    headers: { "content-type": "application/json", ...(token ? { authorization: "Bearer " + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const t = await r.text();
  let data; try { data = JSON.parse(t); } catch { data = t.slice(0, 200); }
  return { status: r.status, data };
}
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}
const sha3 = (v) => "0x" + createHash("sha3-256").update(typeof v === "string" ? v : canonical(v)).digest("hex");
const cidOf = () => "b" + Array.from(randomBytes(58), (b) => "abcdefghijklmnopqrstuvwxyz234567"[b % 32]).join("");
const err = (r) => (typeof r.data === "object" ? r.data?.error : r.data) ?? "";
const rnd = () => "0x" + randomBytes(32).toString("hex");

async function actor(base, role, onChain) {
  const acct = Account.generate();
  const address = acct.accountAddress.toStringLong();
  if (onChain === "admin") state.admins.add(address);
  if (onChain === "issuer") state.issuers.add(address);
  // DESIGN_ROLE_UNIFY S1: dang ky luon la holder (khong gui role, DID did:vnu:<dia chi>); vai tro admin/issuer den tu
  // chuoi gia (state.admins/issuers) luc dang nhap (S2). Tham so `role` chi con la nhan de doc kich ban.
  const did = `did:vnu:${address}`;
  const reg = await call(base, "POST", "/entities/register", { address, publicKeyHex: acct.publicKey.toString(), did, label: "Kiem thu giao dich" });
  if (reg.status !== 201) throw new Error(`dang ky ${role} loi ${reg.status}: ${err(reg)}`);
  const ch = await call(base, "POST", "/auth/challenge", { address });
  const signature = acct.sign(new TextEncoder().encode(ch.data.data.message)).toString();
  const vf = await call(base, "POST", "/auth/verify", { address, nonce: ch.data.data.nonce, signature });
  return { address, did, token: vf.data.data.token, acct };
}

// Ket qua cua tung phep theo ten, de doi chieu TS voi Go o cuoi.
const statuses = {};
// Tu kiem: cai dat Merkle cua bo kiem thu phai khop vector doc lap (khong tu bia gia tri ky vong).
{
  const t5 = VECTORS.trees["5"], t3 = VECTORS.trees["3"];
  const okLeaf = leafOf(VECTORS.leaf.contentHash) === VECTORS.leaf.leaf;
  const b5 = buildTree(t5.contentHashes.map(leafOf)), b3 = buildTree(t3.contentHashes.map(leafOf));
  check("tu kiem: Merkle cua bo kiem thu khop vector doc lap (la, cay 3 va 5 la, proof)",
    okLeaf && b5.root === t5.root && b3.root === t3.root && JSON.stringify(b5.proofs) === JSON.stringify(t5.proofs));
}

async function run(side, base) {
  const rec = (key, r) => { (statuses[key] ??= {})[side] = r.status; return r; };
  console.log(`\n=== ${side} (${base}) ===`);
  const health = await call(base, "GET", "/health");
  if (health.data?.data?.verifyOnChain !== true) { check(`${side}: backend chay che do nghiem ngat`, false, "verifyOnChain != true"); return; }

  // Moi phep "bi tu choi" phai bi tu choi DUNG O BUOC DANG KIEM (bai hoc 2): `why` la mau thong diep loi.
  const no = (r, why) => r.status === 400 && err(r).includes(why);
  const conflictWith = (r, why) => r.status === 409 && err(r).includes(why);

  // --- DID ---
  const h = await actor(base, "holder");
  const other = await actor(base, "holder");
  const doc = didDoc(h.did, h.acct.publicKey.toUint8Array());
  const cid1 = cidOf(), cid2 = cidOf();
  const didArgs = [hexOf(h.did), hexOf(cid1), sha3(doc)];
  const good = tx(h.address, "did_registry::register_did", didArgs);
  const save = (cid, txHash) => call(base, "POST", "/did/save", { did: h.did, documentCid: cid, documentHash: sha3(doc), docJson: doc, txHash }, h.token);
  let r = rec("did-cid", await save(cid2, good));
  check(`${side} S-02 /did/save: CID khac CID trong giao dich -> 400`, no(r, "Tham số thứ 2"), `${r.status} ${err(r)}`);
  r = rec("did-missing", await save(cid1, good));
  check(`${side} P-10 /did/save: DID chua doc duoc tren chuoi -> 400`, no(r, "Không đọc được DID"), `${r.status} ${err(r)}`);
  state.dids.set(hexOf(h.did).toLowerCase(), { cid: cid1, hash: sha3(doc) });
  r = rec("did-fn", await save(cid1, tx(h.address, "did_registry::update_did_document", didArgs)));
  check(`${side} B8-T7 /did/save: giao dich goi ham khac -> 400`, no(r, "gọi hàm"), `${r.status} ${err(r)}`);
  r = rec("did-sender", await save(cid1, tx(other.address, "did_registry::register_did", didArgs)));
  check(`${side} B8-T6 /did/save: giao dich cua nguoi khac -> 400`, no(r, "Người gửi"), `${r.status} ${err(r)}`);
  r = rec("did-ok", await save(cid1, good));
  check(`${side} S-04 /did/save: giao dich dung (ten ham in dang rut gon) -> 201`, r.status === 201, `${r.status} ${err(r)}`);


  // --- POST /did/update (vong 121): chu DID tu ky update_did_document. Luong: rang buoc GIAO DICH + chong phat lai; cau truc tai lieu o contract.mjs ---
  {
    const u = await actor(base, "holder");
    const pk = u.acct.publicKey.toUint8Array();
    const oldDoc = didDoc(u.did, pk, "hex");
    const c0 = cidOf();
    state.dids.set(hexOf(u.did).toLowerCase(), { cid: c0, hash: sha3(oldDoc), version: 1 });
    const sv = await call(base, "POST", "/did/save", { did: u.did, documentCid: c0, documentHash: sha3(oldDoc), docJson: oldDoc, txHash: tx(u.address, "did_registry::register_did", [hexOf(u.did), hexOf(c0), sha3(oldDoc)]) }, u.token);
    check(`${side} tien de /did/update: DID ban cu (publicKeyHex) luu 201`, sv.status === 201, `${sv.status} ${err(sv)}`);
    const mk = (n) => didDoc(u.did, pk, "multibase", { "vnu:profile": profileOf({ roleVersion: n }), "@context": [...didDoc(u.did, pk)["@context"], { vnu: "https://vnu.edu.vn/ns/did#" }] });
    const docA = mk(1), cidA = cidOf();
    const upd = (doc, cid, expected, txHash, tok = u.token) => call(base, "POST", "/did/update", { did: u.did, documentCid: cid, documentHash: sha3(doc), docJson: doc, txHash, expectedVersion: expected }, tok);
    const argsA = [hexOf(cidA), sha3(docA), "1"];
    r = rec("upd-fn", await upd(docA, cidA, 1, tx(u.address, "did_registry::register_did", argsA, { dry: true })));
    check(`${side} /did/update: giao dich goi ham khac (register_did) -> 400`, no(r, "gọi hàm"), `${r.status} ${err(r)}`);
    r = rec("upd-sender", await upd(docA, cidA, 1, tx(other.address, "did_registry::update_did_document", argsA, { dry: true })));
    check(`${side} /did/update: giao dich cua nguoi khac -> 400`, no(r, "Người gửi"), `${r.status} ${err(r)}`);
    r = rec("upd-u64", await upd(docA, cidA, 1, tx(u.address, "did_registry::update_did_document", [hexOf(cidA), sha3(docA), "2"], { dry: true })));
    check(`${side} /did/update: expected_version trong giao dich (2) khac expectedVersion khai (1) -> 400 tham so 3`, no(r, "Tham số thứ 3"), `${r.status} ${err(r)}`);
    r = rec("upd-unwritten", await upd(docA, cidA, 1, tx(u.address, "did_registry::update_did_document", argsA, { dry: true })));
    check(`${side} /did/update: giao dich dung nhung chuoi CHUA ghi phien ban moi (version van 1) -> 400`, no(r, "Chuỗi chưa ghi phiên bản mới"), `${r.status} ${err(r)}`);
    const txA = tx(u.address, "did_registry::update_did_document", argsA);
    r = rec("upd-ok", await upd(docA, cidA, 1, txA));
    check(`${side} /did/update: giao dich dung, chuoi da len version 2 -> 200, chi muc version 2, nang cap khoa sang Multikey`,
      r.status === 200 && r.data?.data?.version === 2 && r.data.data.document_cid === cidA && r.data.data.doc_json?.verificationMethod?.[0]?.type === "Multikey", `${r.status} ${err(r)} v=${r.data?.data?.version}`);
    r = rec("upd-replay", await upd(docA, cidA, 1, txA));
    check(`${side} /did/update: phat lai CUNG giao dich sau khi da ghi -> 409`, conflictWith(r, "đã được cập nhật bởi giao dịch khác"), `${r.status} ${err(r)}`);
    // Chuoi di xa hon chi muc (2 cap nhat ma backend chua nghe): giao dich cu khop expected nhung cid/hash hien hanh KHAC -> 409, khong ghi de.
    const docB = mk(2), cidB = cidOf(), docC = mk(3), cidC = cidOf();
    const txB = tx(u.address, "did_registry::update_did_document", [hexOf(cidB), sha3(docB), "2"]);
    tx(u.address, "did_registry::update_did_document", [hexOf(cidC), sha3(docC), "3"]);
    r = rec("upd-stale", await upd(docB, cidB, 2, txB));
    check(`${side} /did/update: giao dich cu khi chuoi da co ban moi hon (cid khac) -> 409, khong ghi de`, conflictWith(r, "đã được cập nhật bởi giao dịch khác"), `${r.status} ${err(r)}`);
    // Hoi lai chuoi (buoc 4): khong doc duoc -> 400 (nghiem ngat khong qua lang le); DID khong con active -> 400 dung trang thai.
    // Giao dich DUNG tham so (dry: khong ap he qua) de loi den tu buoc hoi lai chu khong phai buoc giao dich.
    const docD = mk(4), cidD = cidOf(), argsD = [hexOf(cidD), sha3(docD), "2"];
    state.failViews.add("resolve_did");
    r = rec("upd-unreadable", await upd(docD, cidD, 2, tx(u.address, "did_registry::update_did_document", argsD, { dry: true })));
    state.failViews.delete("resolve_did");
    check(`${side} /did/update: resolve_did loi (fullnode khong tra loi) -> 400 'Khong doc duoc DID', khong ghi`, r.status === 400 && err(r) === "Không đọc được DID này trên chuỗi — không thể đối chiếu bản cập nhật", `${r.status} ${err(r)}`);
    const chainDid = state.dids.get(hexOf(u.did).toLowerCase());
    chainDid.status = 2;
    r = rec("upd-suspended", await upd(docD, cidD, 2, tx(u.address, "did_registry::update_did_document", argsD, { dry: true })));
    delete chainDid.status;
    check(`${side} /did/update: DID tren chuoi dang suspended -> 400 dung trang thai`, r.status === 400 && err(r) === 'DID trên chuỗi đang ở trạng thái "suspended"', `${r.status} ${err(r)}`);
  }

  // --- Quyen han ---
  const admin = await actor(base, "admin", "admin");
  const x = await actor(base, "holder"), y = await actor(base, "holder");
  const approve = tx(admin.address, "authority::approve_issuer", [short(x.address), "1", "0x", "0x", "0"]);
  r = rec("auth-target", await call(base, "POST", "/admin/authority/issuers", { address: y.address, vcTypeMask: 1, expiresAt: 0, txHash: approve }, admin.token));
  check(`${side} S-02 approve_issuer dung cho dia chi khac -> 400`, no(r, "Tham số thứ 1"), `${r.status} ${err(r)}`);
  r = rec("auth-mask", await call(base, "POST", "/admin/authority/issuers", { address: x.address, vcTypeMask: 2, expiresAt: 0, txHash: approve }, admin.token));
  check(`${side} S-02 approve_issuer khai mat na khac giao dich -> 400`, no(r, "Tham số thứ 2"), `${r.status} ${err(r)}`);
  r = rec("auth-ok", await call(base, "POST", "/admin/authority/issuers", { address: x.address, vcTypeMask: 1, expiresAt: 0, txHash: approve }, admin.token));
  check(`${side} approve_issuer dung dia chi + mat na -> 201`, r.status === 201, `${r.status} ${err(r)}`);
  const ex = await actor(base, "holder");
  r = rec("root-replay", await call(base, "POST", "/authority/root/accept", { txHash: tx(ex.address, "authority::accept_root", []) }, ex.token));
  check(`${side} S-02 phat lai accept_root khi chuoi noi root la nguoi khac -> 403`, r.status === 403 && err(r).includes("accept_root đã cũ"), `${r.status} ${err(r)}`);
  const revokeIss = tx(admin.address, "authority::revoke_issuer", [short(x.address), hexOf("thu hoi")]);
  r = rec("role-revoke", await call(base, "POST", `/admin/authority/issuers/${x.address}/status`, { status: "revoked", reason: "kiem thu", txHash: revokeIss }, admin.token));
  check(`${side} thu hoi issuer bang giao dich dung -> 200`, r.status === 200, `${r.status} ${err(r)}`);
  r = rec("role-reapprove", await call(base, "POST", "/admin/authority/issuers", { address: x.address, vcTypeMask: 1, expiresAt: 0, txHash: tx(admin.address, "authority::approve_issuer", [short(x.address), "1", "0x", "0x", "0"]) }, admin.token));
  check(`${side} cap lai issuer -> 201`, r.status === 201, `${r.status} ${err(r)}`);
  r = rec("role-replay", await call(base, "POST", `/admin/authority/issuers/${x.address}/status`, { status: "revoked", reason: "phat lai", txHash: revokeIss }, admin.token));
  check(`${side} phat lai revoke_issuer CU sau khi cap lai -> 409`, conflictWith(r, "giao dịch đã cũ"), `${r.status} ${err(r)}`);

  // ===== GOI V2: cap lo =====
  const issuer = await actor(base, "issuer", "issuer");
  const takenIdx = new Set(); // chi so da ghi vao CSDL cua issuer, de kiem /free
  const free = async (who, n) => (await call(base, "GET", `/issuer/status-list/free?count=${n}`, null, who.token)).data?.data?.indices;
  // Dung mot lo: n van bang cho `holder`. tweakDoc(i, doc, idx) cho phep lam hong credentialStatus.
  async function makeBatch(who, holder, n, o = {}) {
    const indices = o.indices ?? await free(who, n);
    // M-3: moi van bang mang chu ky Ed25519 THAT cua issuer tren canonicalize(VC bo `proof`) -- backend
    // kiem chu ky nay khi xac minh (bindingProblem). o.signer: ky bang khoa khac; o.afterSign: sua SAU khi ky
    // (la Merkle tinh tren ban cuoi nen proof van khop); o.expiresAt: hang het han + validUntil trong VC;
    // o.itemExpiresAt: ghi de rieng han o hang CSDL.
    const signer = o.signer ?? who.acct;
    const sigs = [];
    const docs = indices.map((idx, i) => {
      const vcId = "urn:uuid:" + randomUUID();
      let d = {
        "@context": ["https://www.w3.org/ns/credentials/v2"], id: vcId, issuer: who.did,
        credentialSubject: { id: holder.did, degree: "Bachelor " + i },
        credentialStatus: ["revocation", "suspension"].map((p) => ({
          type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx),
          statusListCredential: `${base}/status/${who.address}/${p}`,
        })),
      };
      d.validFrom = new Date(Date.now() - 60_000).toISOString(); // 137.5 #1: thieu validFrom => buoc "trong thoi han" do (nhu verify.ts)
      if (o.expiresAt) d.validUntil = o.expiresAt;
      if (o.tweakDoc) d = o.tweakDoc(i, d, idx);
      // 121: o.di => proof nhung W3C Data Integrity (eddsa-jcs-2022) do who.did ky; proofValue "z..." thanh chu ky luu o hang CSDL.
      if (o.di) {
        const dd = diSign(d, who.did, o.diPurpose ?? "assertionMethod", (m) => signer.sign(m).toUint8Array());
        sigs.push(dd.proof.proofValue);
        return o.afterSign ? o.afterSign(i, dd, dd.proof.proofValue) : dd;
      }
      const sig = signer.sign(new TextEncoder().encode(canonical(d))).toString().replace(/^0x/, "");
      sigs.push(sig);
      return o.afterSign ? o.afterSign(i, d, sig) : d;
    });
    // contentHash va la Merkle luon tren VC BO proof (dac ta 121).
    const contentHashes = docs.map((d) => sha3(stripProof(d)));
    const { root, proofs } = buildTree(contentHashes.map(leafOf));
    const itemExpires = "itemExpiresAt" in o ? o.itemExpiresAt : (o.expiresAt ?? null);
    // Dac ta doi o GD4 (DESIGN_HOLDER_CUSTODY D2): item bo holderDid/holderAddress, them inboxTag + ackHash; muc holder cua phong bi
    // co kid = inboxTag (lam mu nguoi nhan).
    const seals = docs.map((d) => sealInbox(sha3(d.id), who.address));
    const items = docs.map((d, i) => ({
      vcId: d.id, statusIndex: indices[i], contentHash: contentHashes[i],
      proofValue: sigs[i], merkleProof: proofs[i], envelope: seals[i].envelope, inboxTag: seals[i].inboxTag, ackHash: seals[i].ackHash,
      issuedAt: new Date(Date.now() - 60_000).toISOString(), expiresAt: itemExpires,
    }));
    return { who, holder, vcType: 1, indices, docs, items, seals, root, proofs, vcIds: docs.map((d) => d.id) };
  }
  const anchor = (b, o = {}) => tx(b.who.address, "vc_anchor::anchor_batch", [b.root, String(b.vcType), b.indices.map(String)], o);
  const post = (b, txHash, mut) => {
    const body = { txHash, root: b.root, vcType: b.vcType, items: structuredClone(b.items) };
    if (mut) mut(body);
    return call(base, "POST", "/issuer/credentials", body, b.who.token);
  };
  const track = (b) => b.indices.forEach((i) => takenIdx.add(i));

  const hA = await actor(base, "holder"), hB = await actor(base, "holder");
  // Cap lo 1 va 3 van bang thanh cong.
  const b1 = await makeBatch(issuer, hA, 1);
  r = rec("b1-ok", await post(b1, anchor(b1)));
  check(`${side} cap lo 1 van bang khop giao dich + su kien + chuoi -> 201`, r.status === 201 && r.data?.data?.count === 1 && r.data?.data?.vcIds?.[0] === b1.vcIds[0] && r.data?.data?.root === b1.root, `${r.status} ${err(r)}`);
  if (r.status === 201) track(b1);
  const b3 = await makeBatch(issuer, hA, 3);
  r = rec("b3-ok", await post(b3, anchor(b3)));
  check(`${side} cap lo 3 van bang -> 201, vcIds dung thu tu`, r.status === 201 && JSON.stringify(r.data?.data?.vcIds) === JSON.stringify(b3.vcIds), `${r.status} ${err(r)}`);
  if (r.status === 201) track(b3);
  // CSDL: hang credentials co status_index / merkle_root / merkle_proof; vc_envelopes co hang (doc qua API).
  // Dac ta doi o GD4 (DESIGN_HOLDER_CUSTODY D3): GET /holder/credentials[/:id/envelope] da bo (404 "Khong co tuyen"); holder doc
  // phong bi + meta o hop thu cong khai theo the (/inbox/{tag}).
  const mineOld = await call(base, "GET", "/holder/credentials", null, hA.token);
  check(`${side} GD4: GET /holder/credentials da bo -> 404 "Không có tuyến"`, mineOld.status === 404 && /Không có tuyến/.test(err(mineOld)), `${mineOld.status} ${err(mineOld)}`);
  const metas = [];
  // Dac ta doi 03/12/2026 (A1, .run/agent/89-spec.md S1): GET /inbox/{tag} bo; mo bang POST /inbox/open-batch kem ackSecret.
  const openOne = async (sl) => { const o = await call(base, "POST", "/inbox/open-batch", { items: [{ tag: sl.inboxTag, ackSecret: sl.ackSecret }] }); return { status: o.status, data: { data: o.data?.data?.items?.[0], error: o.data?.error } }; };
  for (const sl of b3.seals) metas.push((await openOne(sl)).data?.data?.meta);
  const okRows = b3.vcIds.every((id, i) => {
    const m = metas[i];
    return m && m.vcId === id && m.statusIndex === b3.indices[i] && m.merkleRoot === b3.root && JSON.stringify(m.merkleProof) === JSON.stringify(b3.proofs[i]);
  });
  check(`${side} CSDL (qua open-batch .meta): statusIndex, merkleRoot, merkleProof dung cho tung van bang cua lo 3`, okRows, JSON.stringify(metas[0]));
  const envH = await openOne(b3.seals[0]);
  check(`${side} vc_envelopes co hang: hop thu tra phong bi, aad gan voi van bang`, envH.status === 200 && envH.data?.data?.envelope?.aad === `vnu-vc:${sha3(b3.vcIds[0])}`, `${envH.status} ${err(envH)}`);
  const ghost = sealInbox(sha3("urn:uuid:x"), issuer.address);
  r = rec("env-wrong-tag", await call(base, "POST", "/inbox/open-batch", { items: [{ tag: ghost.inboxTag, ackSecret: ghost.ackSecret }] }));
  check(`${side} the hop thu KHONG ton tai -> 200, status not_found (open-batch)`, r.status === 200 && r.data?.data?.items?.[0]?.status === "not_found", `${r.status} ${err(r)}`);
  r = rec("env-addr-tag", await call(base, "POST", "/inbox/open-batch", { items: [{ tag: hB.address, ackSecret: ghost.ackSecret }] }));
  check(`${side} open-batch voi the la dia chi vi (sai dinh dang the) -> 400, khong phai 200`, r.status === 400, `${r.status} ${err(r)}`);
  r = rec("env-wrong-secret", await call(base, "POST", "/inbox/open-batch", { items: [{ tag: b3.seals[0].inboxTag, ackSecret: "0x" + "ab".repeat(32) }] }));
  check(`${side} open-batch dung the, sai ackSecret -> status forbidden, khong lo envelope/meta`, r.status === 200 && r.data?.data?.items?.[0]?.status === "forbidden" && !/envelope|contentHash/.test(JSON.stringify(r.data?.data?.items?.[0])), `${r.status} ${err(r)}`);
  r = rec("env-old-get", await call(base, "GET", `/inbox/${b3.seals[0].inboxTag}`));
  check(`${side} GET /inbox/{tag} (tuyen cu) da bo -> 404 "Không có tuyến"`, r.status === 404 && /Không có tuyến/.test(err(r)), `${r.status} ${err(r)}`);
  const ackBad = await call(base, "POST", `/inbox/${b3.seals[0].inboxTag}/ack`, { ackSecret: "0x" + "ab".repeat(32), keep: false });
  check(`${side} ack sai bi mat -> 403 "Bí mật xác nhận không đúng"`, ackBad.status === 403 && /Bí mật xác nhận không đúng/.test(err(ackBad)), `${ackBad.status} ${err(ackBad)}`);
  const ackOk = await call(base, "POST", `/inbox/${b3.seals[0].inboxTag}/ack`, { ackSecret: b3.seals[0].ackSecret, keep: false });
  check(`${side} ack dung bi mat -> 200`, ackOk.status === 200, `${ackOk.status} ${err(ackOk)}`);
  const envI = await call(base, "GET", `/issuer/credentials/${encodeURIComponent(b3.vcIds[0])}/envelope`, null, issuer.token);
  check(`${side} issuer da cap doc duoc phong bi`, envI.status === 200 && !!envI.data?.data?.envelope, `${envI.status} ${err(envI)}`);
  const issuer2 = await actor(base, "issuer", "issuer");
  r = rec("env-other-issuer", await call(base, "GET", `/issuer/credentials/${encodeURIComponent(b3.vcIds[0])}/envelope`, null, issuer2.token));
  check(`${side} phong bi cua issuer KHAC -> 404`, r.status === 404, `${r.status} ${err(r)}`);

  // /free: chi so ngau nhien, tang dan, khong trung chi so da dung.
  const f1 = await call(base, "GET", "/issuer/status-list/free?count=8", null, issuer.token);
  const f2 = await call(base, "GET", "/issuer/status-list/free?count=8", null, issuer.token);
  const fi = f1.data?.data?.indices ?? [], fj = f2.data?.data?.indices ?? [];
  const ascending = (a) => a.every((v, i) => i === 0 || v > a[i - 1]);
  check(`${side} /free: 8 chi so tang nghiem ngat, trong [0,131072), khong trung chi so da dung, capacity 131072`,
    f1.status === 200 && fi.length === 8 && ascending(fi) && fi.every((i) => Number.isInteger(i) && i >= 0 && i < LIST_SIZE && !takenIdx.has(i)) && f1.data.data.capacity === LIST_SIZE, `${f1.status} ${JSON.stringify(f1.data?.data)}`);
  check(`${side} /free: hai lan goi cho tap chi so khac nhau (ngau nhien, khong tuan tu)`, fi.length === 8 && fj.length === 8 && JSON.stringify(fi) !== JSON.stringify(fj));
  r = rec("free-0", await call(base, "GET", "/issuer/status-list/free?count=0", null, issuer.token));
  check(`${side} /free?count=0 -> 400`, r.status === 400, `${r.status} ${err(r)}`);
  r = rec("free-257", await call(base, "GET", "/issuer/status-list/free?count=257", null, issuer.token));
  check(`${side} /free?count=257 -> 400`, r.status === 400, `${r.status} ${err(r)}`);

  // --- Cac ca bi tu choi (moi ca dung lo MOI; giao dich sai dung dry de khong lam lech trang thai) ---
  let b = await makeBatch(issuer, hA, 2);
  r = rec("a-fn", await post(b, tx(issuer.address, "vc_anchor::reissue", [b.root, "1", String(b.indices[0]), short(issuer.address), "1"], { dry: true })));
  check(`${side} cap lo bang giao dich sai ham (reissue) -> 400`, no(r, "gọi hàm"), `${r.status} ${err(r)}`);
  r = rec("a-sender", await post(b, tx(other.address, "vc_anchor::anchor_batch", [b.root, "1", b.indices.map(String)], { dry: true })));
  check(`${side} cap lo bang giao dich cua nguoi khac -> 400`, no(r, "Người gửi"), `${r.status} ${err(r)}`);
  r = rec("a-root", await post(b, tx(issuer.address, "vc_anchor::anchor_batch", [rnd(), "1", b.indices.map(String)], { dry: true })));
  check(`${side} S-02 args lech goc Merkle -> 400 (tham so thu 1)`, no(r, "Tham số thứ 1"), `${r.status} ${err(r)}`);
  r = rec("a-type", await post(b, tx(issuer.address, "vc_anchor::anchor_batch", [b.root, "2", b.indices.map(String)], { dry: true })));
  check(`${side} S-02 args lech loai van bang -> 400 (tham so thu 2)`, no(r, "Tham số thứ 2"), `${r.status} ${err(r)}`);
  r = rec("a-idx", await post(b, tx(issuer.address, "vc_anchor::anchor_batch", [b.root, "1", [String(b.indices[0]), String(b.indices[1] + 1)]], { dry: true })));
  check(`${side} S-02 args lech chi so -> 400 (tham so thu 3)`, no(r, "Tham số thứ 3"), `${r.status} ${err(r)}`);
  r = rec("a-idx-short", await post(b, tx(issuer.address, "vc_anchor::anchor_batch", [b.root, "1", [String(b.indices[0])]], { dry: true })));
  check(`${side} S-02 args thieu mot chi so (do dai khac) -> 400 (tham so thu 3)`, no(r, "Tham số thứ 3"), `${r.status} ${err(r)}`);
  r = rec("a-noevent", await post(b, anchor(b, { dry: true, events: [] })));
  check(`${side} giao dich khong phat VCBatchAnchoredEvent -> 400`, no(r, "VCBatchAnchoredEvent"), `${r.status} ${err(r)}`);
  const evOf = (over) => [ev("VCBatchAnchoredEvent", "vc_anchor", { root: b.root, issuer: short(issuer.address), vc_type: "1", count: "2", indices: b.indices.map(String), at: "0", ...over })];
  r = rec("a-ev-root", await post(b, anchor(b, { dry: true, events: evOf({ root: rnd() }) })));
  check(`${side} su kien neo goc KHAC goc dang ghi -> 400`, no(r, "Gốc Merkle không khớp sự kiện"), `${r.status} ${err(r)}`);
  r = rec("a-ev-issuer", await post(b, anchor(b, { dry: true, events: evOf({ issuer: short(other.address) }) })));
  check(`${side} su kien neo cua issuer KHAC -> 400`, no(r, "Người neo"), `${r.status} ${err(r)}`);
  // get_root lech (V2)
  b = await makeBatch(issuer, hA, 2);
  let t = anchor(b); state.roots.get(b.root).count = 99;
  r = rec("a-count", await post(b, t));
  check(`${side} V2 get_root: count tren chuoi lech -> 409`, conflictWith(r, "neo 99 văn bằng"), `${r.status} ${err(r)}`);
  b = await makeBatch(issuer, hA, 2);
  t = anchor(b); state.roots.get(b.root).revoked = true;
  r = rec("a-revoked", await post(b, t));
  check(`${side} V2 get_root: goc da bi thu hoi tren chuoi -> 409`, conflictWith(r, "đã bị thu hồi trên chuỗi"), `${r.status} ${err(r)}`);
  b = await makeBatch(issuer, hA, 2);
  t = anchor(b); state.roots.delete(b.root);
  r = rec("a-noroot", await post(b, t));
  check(`${side} V2 get_root: chuoi chua co goc nay -> 409`, conflictWith(r, "chưa có gốc Merkle"), `${r.status} ${err(r)}`);
  b = await makeBatch(issuer, hA, 2);
  t = anchor(b); state.roots.get(b.root).issuer = norm(other.address);
  r = rec("a-rootissuer", await post(b, t));
  check(`${side} V2 get_root: goc thuoc issuer khac -> 409`, conflictWith(r, "issuer khác"), `${r.status} ${err(r)}`);
  // Kiem ngoai chuoi
  b = await makeBatch(issuer, hA, 2);
  r = rec("a-proof", await post(b, anchor(b, { dry: true }), (body) => { body.items[0].merkleProof = [rnd()]; }));
  check(`${side} bang chung Merkle sai -> 400`, no(r, "bằng chứng Merkle"), `${r.status} ${err(r)}`);
  r = rec("a-proof-short", await post(b, anchor(b, { dry: true }), (body) => { body.items[1].merkleProof = []; }));
  check(`${side} bang chung Merkle bi cat -> 400`, no(r, "bằng chứng Merkle"), `${r.status} ${err(r)}`);
  r = rec("a-leaf", await post(b, anchor(b, { dry: true }), (body) => { body.items[0].contentHash = rnd(); }));
  check(`${side} contentHash khong phai la cua cay (la sai) -> 400`, no(r, "bằng chứng Merkle"), `${r.status} ${err(r)}`);
  r = rec("a-order", await post(b, anchor(b, { dry: true }), (body) => { body.items.reverse(); }));
  check(`${side} chi so khong tang nghiem ngat theo thu tu items -> 400`, no(r, "tăng nghiêm ngặt"), `${r.status} ${err(r)}`);
  r = rec("a-dupid", await post(b, anchor(b, { dry: true }), (body) => { body.items[1].vcId = body.items[0].vcId; }));
  check(`${side} vcId trung trong lo -> 400`, no(r, "trùng"), `${r.status} ${err(r)}`);
  r = rec("a-env", await post(b, anchor(b, { dry: true }), (body) => { const z = sealInbox(sha3("urn:uuid:khac"), issuer.address); Object.assign(body.items[0], { envelope: z.envelope, inboxTag: z.inboxTag, ackHash: z.ackHash }); }));
  check(`${side} phong bi gan voi van bang KHAC (aad lech) -> 400`, no(r, "aad"), `${r.status} ${err(r)}`);
  // Dac ta doi o GD4 (DESIGN_HOLDER_CUSTODY D2/D4): "phong bi khong co holder dang cap" = muc holder phai co kid == inboxTag;
  // phep "issuer tu cap cho chinh minh" (a-self) bo khoi may chu -- may chu khong con biet nguoi nhan; chan o trinh duyet issuer
  // (localIndexProblem) va o buoc xac minh 5b ("credentialSubject.id trung don vi cap").
  r = rec("a-env-holder", await post(b, anchor(b, { dry: true }), (body) => { body.items[0].inboxTag = sealInbox(sha3(body.items[0].vcId), issuer.address).inboxTag; }));
  check(`${side} inboxTag khac kid muc holder cua phong bi -> 400 "holder không nằm"`, no(r, "holder không nằm"), `${r.status} ${err(r)}`);
  r = rec("a-kid-addr", await post(b, anchor(b, { dry: true }), (body) => { body.items[0].envelope.recipients[0].kid = hA.address; }));
  // TS assertEnvelope theo thu tu Go (59.2): holder kid phai la the -> CUNG thong diep o hai backend (bo chap nhan "holder khong nam").
  check(`${side} kid muc holder la dia chi vi (kieu cu) -> 400 "kid phải là địa chỉ hoặc nhãn hộp thư"`, no(r, "kid phải là địa chỉ hoặc nhãn hộp thư"), `${r.status} ${err(r)}`);
  r = rec("a-kid-junk", await post(b, anchor(b, { dry: true }), (body) => { body.items[0].envelope.recipients[0].kid = "khong-phai-dia-chi-hay-the"; }));
  check(`${side} kid muc holder khong phai dia chi cung khong phai the -> 400 "kid phải là địa chỉ hoặc nhãn hộp thư"`, no(r, "kid phải là địa chỉ hoặc nhãn hộp thư"), `${r.status} ${err(r)}`);
  r = rec("a-notag", await post(b, anchor(b, { dry: true }), (body) => { delete body.items[0].inboxTag; }));
  check(`${side} thieu inboxTag -> 400 nhac inboxTag`, r.status === 400 && /inboxTag/.test(err(r)), `${r.status} ${err(r)}`);
  r = rec("a-noack", await post(b, anchor(b, { dry: true }), (body) => { delete body.items[0].ackHash; }));
  check(`${side} thieu ackHash -> 400 nhac ackHash`, r.status === 400 && /ackHash/.test(err(r)), `${r.status} ${err(r)}`);
  r = rec("a-badack", await post(b, anchor(b, { dry: true }), (body) => { body.items[0].ackHash = "0x" + "A".repeat(64); }));
  check(`${side} ackHash sai dinh dang (chu hoa) -> 400 nhac ackHash`, r.status === 400 && /ackHash/.test(err(r)), `${r.status} ${err(r)}`);
  r = rec("a-oldholder", await post(b, anchor(b, { dry: true }), (body) => { body.items[0].holderDid = hA.did; }));
  check(`${side} thân cu con holderDid (truong la) -> 400 nhac holderDid`, r.status === 400 && /holderDid/.test(err(r)), `${r.status} ${err(r)}`);
  r = rec("a-exp", await post(b, anchor(b, { dry: true }), (body) => { body.items[0].expiresAt = new Date(Date.now() - 3_600_000).toISOString(); }));
  check(`${side} het han truoc thoi diem cap -> 400`, no(r, "hết hạn"), `${r.status} ${err(r)}`);
  r = rec("a-vctype", await post(b, anchor(b, { dry: true }), (body) => { body.vcType = 3; }));
  check(`${side} vcType khong phai mot bit don -> 400`, r.status === 400, `${r.status} ${err(r)}`);
  // 409: trung vcId / goc / chi so da ghi
  r = rec("a-dup-vcid", await post(b3, anchor(b3, { dry: true })));
  check(`${side} gui lai lo da ghi (vcId da co) -> 409`, conflictWith(r, "đã được ghi nhận"), `${r.status} ${err(r)}`);
  {
    const dup = await makeBatch(issuer, hA, 1);
    dup.items[0].contentHash = b1.items[0].contentHash; dup.items[0].merkleProof = b1.proofs[0]; dup.root = b1.root;
    r = rec("a-dup-root", await post(dup, anchor(dup, { dry: true })));
    check(`${side} goc Merkle da ghi (vcId moi) -> 409`, conflictWith(r, "Gốc Merkle này đã được ghi nhận"), `${r.status} ${err(r)}`);
    const dupIdx = await makeBatch(issuer, hA, 1, { indices: [b1.indices[0]] });
    r = rec("a-dup-index", await post(dupIdx, anchor(dupIdx, { dry: true })));
    check(`${side} chi so trang thai da dung (goc moi) -> 409`, conflictWith(r, "Chỉ số trạng thái"), `${r.status} ${err(r)}`);
  }
  // Chi so tren chuoi da dung bat thuong: khong co ca nay o backend (chuoi chan) -- khong kiem.

  // ===== Doi trang thai theo chi so (don) =====
  const vcS = b3.vcIds[0], iS = b3.indices[0];
  const encS = encodeURIComponent(vcS);
  const stArgs = (idx, reason) => [short(issuer.address), [String(idx)], hexOf(reason)];
  const suspendTx = tx(issuer.address, "status_list::suspend", stArgs(iS, "tam ngung"));
  r = rec("st-suspend", await call(base, "POST", `/issuer/credentials/${encS}/suspend`, { reason: "tam ngung", txHash: suspendTx }, issuer.token));
  check(`${side} issuer tam ngung VC bang giao dich dung -> 200`, r.status === 200 && r.data?.data?.status === "suspended", `${r.status} ${err(r)}`);
  r = rec("st-reinstate-issuer", await call(base, "POST", `/admin/credentials/${encS}/reinstate`, { reason: "kich hoat lai", txHash: tx(issuer.address, "status_list::reinstate", stArgs(iS, "kich hoat lai"), { dry: true }) }, issuer.token));
  check(`${side} issuer goi tuyen admin kich hoat lai -> 403`, r.status === 403, `${r.status} ${err(r)}`);
  r = rec("st-reinstate", await call(base, "POST", `/admin/credentials/${encS}/reinstate`, { reason: "kich hoat lai", txHash: tx(admin.address, "status_list::reinstate", stArgs(iS, "kich hoat lai")) }, admin.token));
  check(`${side} admin kich hoat lai VC -> 200`, r.status === 200 && r.data?.data?.status === "active", `${r.status} ${err(r)}`);
  r = rec("st-replay", await call(base, "POST", `/issuer/credentials/${encS}/suspend`, { reason: "tam ngung", txHash: suspendTx }, issuer.token));
  check(`${side} V2 phat lai giao dich tam ngung CU sau khi admin kich hoat lai -> 409`, conflictWith(r, "giao dịch đã cũ"), `${r.status} ${err(r)}`);
  r = rec("st-admin-fn", await call(base, "POST", `/admin/credentials/${encS}/suspend`, { reason: "kiem thu", txHash: tx(admin.address, "status_list::revoke", stArgs(iS, "kiem thu"), { dry: true }) }, admin.token));
  check(`${side} admin tam ngung bang giao dich revoke (sai ham) -> 400`, no(r, "gọi hàm"), `${r.status} ${err(r)}`);
  r = rec("st-idx", await call(base, "POST", `/issuer/credentials/${encS}/suspend`, { reason: "kiem thu", txHash: tx(issuer.address, "status_list::suspend", stArgs(b3.indices[1], "kiem thu"), { dry: true }) }, issuer.token));
  check(`${side} S-02 tam ngung bang giao dich cua CHI SO khac -> 400 (tham so thu 2)`, no(r, "Tham số thứ 2"), `${r.status} ${err(r)}`);
  r = rec("st-reason", await call(base, "POST", `/issuer/credentials/${encS}/suspend`, { reason: "ly do A", txHash: tx(issuer.address, "status_list::suspend", stArgs(iS, "ly do B"), { dry: true }) }, issuer.token));
  check(`${side} S-02 ly do khac ly do tren chuoi -> 400 (tham so thu 3)`, no(r, "Tham số thứ 3"), `${r.status} ${err(r)}`);
  r = rec("st-sender", await call(base, "POST", `/issuer/credentials/${encS}/suspend`, { reason: "kiem thu", txHash: tx(other.address, "status_list::suspend", stArgs(iS, "kiem thu"), { dry: true }) }, issuer.token));
  check(`${side} giao dich cua nguoi khac -> 400`, no(r, "Người gửi"), `${r.status} ${err(r)}`);
  r = rec("st-foreign", await call(base, "POST", `/issuer/credentials/${encS}/suspend`, { reason: "kiem thu", txHash: tx(issuer2.address, "status_list::suspend", stArgs(iS, "kiem thu"), { dry: true }) }, issuer2.token));
  check(`${side} issuer KHAC (khong cap van bang) tam ngung -> 403`, r.status === 403, `${r.status} ${err(r)}`);
  r = rec("st-revoke-ok", await call(base, "POST", `/issuer/credentials/${encS}/revoke`, { reason: "thu hoi", txHash: tx(issuer.address, "status_list::revoke", stArgs(iS, "thu hoi")) }, issuer.token));
  check(`${side} issuer thu hoi VC -> 200`, r.status === 200 && r.data?.data?.status === "revoked", `${r.status} ${err(r)}`);
  r = rec("st-after-revoke", await call(base, "POST", `/issuer/credentials/${encS}/suspend`, { reason: "phat lai", txHash: suspendTx }, issuer.token));
  check(`${side} thu hoi roi gui lai giao dich tam ngung cu -> 409 (VC da thu hoi)`, conflictWith(r, "đã bị thu hồi"), `${r.status} ${err(r)}`);
  const adminRevoke = tx(admin.address, "status_list::revoke", stArgs(b3.indices[1], "admin thu hoi"));
  r = rec("st-admin-revoke", await call(base, "POST", `/admin/credentials/${encodeURIComponent(b3.vcIds[1])}/revoke`, { reason: "admin thu hoi", txHash: adminRevoke }, admin.token));
  check(`${side} admin thu hoi VC cua issuer -> 200`, r.status === 200, `${r.status} ${err(r)}`);
  r = rec("st-reason-long", await call(base, "POST", `/issuer/credentials/${encodeURIComponent(b1.vcIds[0])}/suspend`, { reason: "x".repeat(65), txHash: rnd() }, issuer.token));
  check(`${side} ly do > 64 byte -> 400`, r.status === 400, `${r.status} ${err(r)}`);

  // ===== Theo lo (C2) =====
  const bb = await makeBatch(issuer, hA, 5);
  r = await post(bb, anchor(bb)); track(bb);
  if (r.status !== 201) throw new Error(`cap lo 5 loi ${r.status}: ${err(r)}`);
  const [c1, c2, c3, c4, c5] = bb.vcIds, [i1, i2, i3, i4, i5] = bb.indices;
  const batchBody = (ids, txHash, action = "revoke", reason = "xem xet theo lo") => ({ action, vcIds: ids, reason, txHash });
  const sorted = (a) => a.map(String);
  // c2 da bi thu hoi tu truoc: hop dong se bo qua.
  await call(base, "POST", `/issuer/credentials/${encodeURIComponent(c2)}/revoke`, { reason: "thu hoi", txHash: tx(issuer.address, "status_list::revoke", stArgs(i2, "thu hoi")) }, issuer.token);
  const bargs = (idx, reason = "xem xet theo lo") => [short(issuer.address), sorted(idx), hexOf(reason)];
  r = rec("c2-fn", await call(base, "POST", "/admin/credentials/batch", batchBody([c1, c2, c3], tx(admin.address, "status_list::suspend", bargs([i1, i2, i3]), { dry: true })), admin.token));
  check(`${side} lo: action revoke nhung giao dich suspend -> 400`, no(r, "gọi hàm"), `${r.status} ${err(r)}`);
  r = rec("c2-idx", await call(base, "POST", "/admin/credentials/batch", batchBody([c1, c2, c3], tx(admin.address, "status_list::revoke", bargs([i1, i2, i4]), { dry: true })), admin.token));
  check(`${side} lo: chi so trong giao dich khac danh sach -> 400 (tham so thu 2)`, no(r, "Tham số thứ 2"), `${r.status} ${err(r)}`);
  r = rec("c2-reason", await call(base, "POST", "/admin/credentials/batch", batchBody([c1, c2, c3], tx(admin.address, "status_list::revoke", bargs([i1, i2, i3], "ly do khac"), { dry: true })), admin.token));
  check(`${side} lo: ly do khac ly do tren chuoi -> 400 (tham so thu 3)`, no(r, "Tham số thứ 3"), `${r.status} ${err(r)}`);
  r = rec("c2-noevent", await call(base, "POST", "/admin/credentials/batch", batchBody([c1, c2, c3], tx(admin.address, "status_list::revoke", bargs([i1, i2, i3]), { dry: true, events: [] })), admin.token));
  check(`${side} lo: giao dich khong phat StatusChangedEvent -> 400`, no(r, "StatusChangedEvent"), `${r.status} ${err(r)}`);
  const sev = (over) => [ev("StatusChangedEvent", "status_list", { issuer: short(issuer.address), action: 0, changed: [String(i1)], skipped: [], reason: hexOf("xem xet theo lo"), by: short(admin.address), at: "0", ...over })];
  r = rec("c2-ev-action", await call(base, "POST", "/admin/credentials/batch", batchBody([c1, c2, c3], tx(admin.address, "status_list::revoke", bargs([i1, i2, i3]), { dry: true, events: sev({ action: 1 }) })), admin.token));
  check(`${side} lo: su kien sai hanh dong -> 400`, no(r, "StatusChangedEvent không khớp"), `${r.status} ${err(r)}`);
  r = rec("c2-ev-issuer", await call(base, "POST", "/admin/credentials/batch", batchBody([c1, c2, c3], tx(admin.address, "status_list::revoke", bargs([i1, i2, i3]), { dry: true, events: sev({ issuer: short(other.address) }) })), admin.token));
  check(`${side} lo: su kien cua danh sach issuer khac -> 400`, no(r, "StatusChangedEvent không khớp"), `${r.status} ${err(r)}`);
  // Mot phan bi bo qua: i2 da thu hoi tren chuoi -> hop dong bo qua; backend ghi theo SU KIEN.
  r = rec("c2-ok", await call(base, "POST", "/admin/credentials/batch", batchBody([c1, c2, c3], tx(admin.address, "status_list::revoke", bargs([i1, i2, i3]))), admin.token));
  let d = r.data?.data ?? {};
  check(`${side} lo admin hop le: doi 2 (c1,c3), bo qua c2 da thu hoi -> 200`,
    r.status === 200 && JSON.stringify(d.changed) === JSON.stringify([c1, c3]) && JSON.stringify(d.skipped) === JSON.stringify([c2]) && (d.stale ?? []).length === 0, `${r.status} ${JSON.stringify(d)}`);
  // Toan bo cu: tam ngung c4, kich hoat lai, phat lai giao dich cu -> moi muc stale -> 409.
  const susB = tx(admin.address, "status_list::suspend", bargs([i4]));
  r = rec("c2-sus", await call(base, "POST", "/admin/credentials/batch", batchBody([c4], susB, "suspend"), admin.token));
  check(`${side} lo tam ngung -> 200`, r.status === 200 && r.data?.data?.changed?.[0] === c4, `${r.status} ${err(r)}`);
  r = await call(base, "POST", `/admin/credentials/${encodeURIComponent(c4)}/reinstate`, { reason: "mo lai", txHash: tx(admin.address, "status_list::reinstate", stArgs(i4, "mo lai")) }, admin.token);
  r = rec("c2-replay", await call(base, "POST", "/admin/credentials/batch", batchBody([c4], susB, "suspend"), admin.token));
  check(`${side} V2 phat lai lo tam ngung CU sau khi kich hoat lai (toan stale) -> 409`, conflictWith(r, "giao dịch đã cũ"), `${r.status} ${err(r)}`);
  // Khac issuer -> 400 (khong cham chuoi).
  const bx = await makeBatch(issuer2, hB, 1);
  r = await post(bx, anchor(bx)); track(bx);
  r = rec("c2-mixed", await call(base, "POST", "/admin/credentials/batch", batchBody([c5, bx.vcIds[0]], rnd()), admin.token));
  check(`${side} lo tron van bang cua hai issuer -> 400`, no(r, "cùng một đơn vị cấp"), `${r.status} ${err(r)}`);
  r = rec("c2-missing", await call(base, "POST", "/admin/credentials/batch", batchBody([c5, "urn:uuid:khong-ton-tai"], rnd()), admin.token));
  check(`${side} lo co van bang khong ton tai -> 404`, r.status === 404, `${r.status} ${err(r)}`);
  r = rec("c2-dup", await call(base, "POST", "/admin/credentials/batch", batchBody([c5, c5], rnd()), admin.token));
  check(`${side} lo co vcId trung -> 400`, r.status === 400, `${r.status} ${err(r)}`);
  // Issuer cha xem xet van bang cua sub-issuer.
  const sub = await actor(base, "issuer", "issuer");
  state.delegators.set(norm(sub.address), norm(issuer.address));
  const bs = await makeBatch(sub, hB, 2);
  r = await post(bs, anchor(bs)); track(bs);
  const subArgs = (action, reason = "cha xem xet") => [short(sub.address), sorted(bs.indices), hexOf(reason)];
  r = rec("par-notparent", await call(base, "POST", "/issuer/review/batch", batchBody(bs.vcIds, rnd(), "suspend", "cha xem xet"), issuer2.token));
  check(`${side} issuer KHONG phai cha cua sub-issuer xem xet lo -> 403`, r.status === 403, `${r.status} ${err(r)}`);
  r = rec("par-ok", await call(base, "POST", "/issuer/review/batch", batchBody(bs.vcIds, tx(issuer.address, "status_list::suspend", subArgs()), "suspend", "cha xem xet"), issuer.token));
  d = r.data?.data ?? {};
  check(`${side} issuer cha tam ngung lo van bang cua sub-issuer -> 200 (2 doi)`, r.status === 200 && d.changed?.length === 2, `${r.status} ${JSON.stringify(d)}`);

  // ===== 138.19: reasonCode (ma ly do u8) cho moi nhom tuyen doi trang thai =====
  // Dac ta 138.16: than nhan DUNG MOT trong `reason` (chuoi) hoac `reasonCode` (0..8). Co reasonCode -> giao dich phai la ham
  // *_coded (tham so cuoi u8, fullnode tra SO JSON), CSDL/audit luu "RCnn". Moi nhom: coded dung -> 200 + RCnn; ma trong giao dich
  // khac reasonCode -> 400 "Tham số thứ N"; ham cu + reasonCode -> 400 "cần ..._coded"; ham coded + reason chuoi -> 400 "gọi hàm";
  // duong reason chuoi cu van chay.
  {
    if (DBN === "vnu_trust") throw new Error("tu choi doi CSDL dev vnu_trust");
    const q = (sql) => execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc", sql]).toString().trim();
    const vcReason = (vcId) => q(`SELECT coalesce(status_reason, '<null>') FROM credentials WHERE vc_id = '${vcId}'`);
    const auditReason = (h) => q(`SELECT coalesce(string_agg(detail->>'reason', ','), '<none>') FROM audit_log WHERE detail->>'txHash' = '${h}'`);
    const rcRootBefore = state.root;
    const rt = await actor(base, "admin", "admin");
    const rcb = await makeBatch(issuer, hA, 8);
    r = await post(rcb, anchor(rcb)); track(rcb);
    check(`${side} RC tien de: cap lo 8 van bang -> 201`, r.status === 201, `${r.status} ${err(r)}`);
    const sl = (idx, code) => [short(issuer.address), idx.map(String), code];
    const enc = encodeURIComponent;
    const bad = (key, res, why, label) => { rec(key, res); check(`${side} ${label} -> 400 "${why}"`, no(res, why), `${res.status} ${err(res)}`); };

    // --- VC theo chi so (issuer + admin) ---
    let h = tx(issuer.address, "status_list::suspend_coded", sl([rcb.indices[0]], 3));
    r = rec("rc-vc-issuer-suspend", await call(base, "POST", `/issuer/credentials/${enc(rcb.vcIds[0])}/suspend`, { reasonCode: 3, txHash: h }, issuer.token));
    check(`${side} RC VC issuer tam ngung bang suspend_coded + reasonCode 3 -> 200, status_reason = "RC03"`, r.status === 200 && r.data?.data?.status === "suspended" && vcReason(rcb.vcIds[0]) === "RC03", `${r.status} ${err(r)} ${vcReason(rcb.vcIds[0])}`);
    h = tx(admin.address, "status_list::reinstate_coded", sl([rcb.indices[0]], 5));
    r = rec("rc-vc-admin-reinstate", await call(base, "POST", `/admin/credentials/${enc(rcb.vcIds[0])}/reinstate`, { reasonCode: 5, txHash: h }, admin.token));
    check(`${side} RC VC admin kich hoat lai bang reinstate_coded + reasonCode 5 -> 200, status_reason = "RC05"`, r.status === 200 && r.data?.data?.status === "active" && vcReason(rcb.vcIds[0]) === "RC05", `${r.status} ${err(r)} ${vcReason(rcb.vcIds[0])}`);
    h = tx(admin.address, "status_list::revoke_coded", sl([rcb.indices[1]], 0));
    r = rec("rc-vc-admin-revoke0", await call(base, "POST", `/admin/credentials/${enc(rcb.vcIds[1])}/revoke`, { reasonCode: 0, txHash: h }, admin.token));
    check(`${side} RC VC admin thu hoi bang revoke_coded + reasonCode 0 (bien duoi) -> 200, status_reason = "RC00"`, r.status === 200 && r.data?.data?.status === "revoked" && vcReason(rcb.vcIds[1]) === "RC00", `${r.status} ${err(r)} ${vcReason(rcb.vcIds[1])}`);
    h = tx(issuer.address, "status_list::revoke_coded", sl([rcb.indices[2]], 8));
    r = rec("rc-vc-issuer-revoke8", await call(base, "POST", `/issuer/credentials/${enc(rcb.vcIds[2])}/revoke`, { reasonCode: 8, txHash: h }, issuer.token));
    check(`${side} RC VC issuer thu hoi bang revoke_coded + reasonCode 8 (bien tren) -> 200, status_reason = "RC08"`, r.status === 200 && vcReason(rcb.vcIds[2]) === "RC08", `${r.status} ${err(r)} ${vcReason(rcb.vcIds[2])}`);
    // lech ma / sai ham / reason+coded; moi ca dung tx dry (khong ap he qua)
    bad("rc-vc-mismatch", await call(base, "POST", `/issuer/credentials/${enc(rcb.vcIds[3])}/suspend`, { reasonCode: 2, txHash: tx(issuer.address, "status_list::suspend_coded", sl([rcb.indices[3]], 3), { dry: true }) }, issuer.token), "Tham số thứ 3", "RC VC: ma trong giao dich (3) khac reasonCode (2)");
    bad("rc-vc-oldfn", await call(base, "POST", `/issuer/credentials/${enc(rcb.vcIds[3])}/suspend`, { reasonCode: 3, txHash: tx(issuer.address, "status_list::suspend", [short(issuer.address), [String(rcb.indices[3])], hexOf("RC03")], { dry: true }) }, issuer.token), "suspend_coded", "RC VC: giao dich ham cu suspend + reasonCode (cần suspend_coded)");
    bad("rc-vc-codedfn-reason", await call(base, "POST", `/issuer/credentials/${enc(rcb.vcIds[3])}/suspend`, { reason: "RC03", txHash: tx(issuer.address, "status_list::suspend_coded", sl([rcb.indices[3]], 3), { dry: true }) }, issuer.token), "gọi hàm", "RC VC: giao dich suspend_coded + reason chuoi (cần ham cu)");
    bad("rc-vc-wrongkind", await call(base, "POST", `/admin/credentials/${enc(rcb.vcIds[3])}/suspend`, { reasonCode: 3, txHash: tx(admin.address, "status_list::revoke_coded", sl([rcb.indices[3]], 3), { dry: true }) }, admin.token), "suspend_coded", "RC VC: reasonCode + revoke_coded nhung tuyen suspend");
    check(`${side} RC VC: cac ca loi KHONG doi status_reason (van bang 3 con active, reason null)`, vcReason(rcb.vcIds[3]) === "<null>", vcReason(rcb.vcIds[3]));
    // duong cu van chay
    r = rec("rc-vc-legacy", await call(base, "POST", `/issuer/credentials/${enc(rcb.vcIds[3])}/suspend`, { reason: "ly do cu", txHash: tx(issuer.address, "status_list::suspend", [short(issuer.address), [String(rcb.indices[3])], hexOf("ly do cu")]) }, issuer.token));
    check(`${side} RC VC: duong reason chuoi + ham cu van chay -> 200, status_reason = "ly do cu"`, r.status === 200 && vcReason(rcb.vcIds[3]) === "ly do cu", `${r.status} ${err(r)} ${vcReason(rcb.vcIds[3])}`);

    // --- Theo lo (admin) + issuer cha xem xet ---
    const [, , , , v4, v5, v6, v7] = rcb.vcIds, [, , , , x4, x5, x6, x7] = rcb.indices;
    const bb2 = (ids, code, txHash, action = "revoke") => ({ action, vcIds: ids, reasonCode: code, txHash });
    bad("rc-batch-mismatch", await call(base, "POST", "/admin/credentials/batch", bb2([v4, v5], 1, tx(admin.address, "status_list::revoke_coded", sl([x4, x5], 2), { dry: true })), admin.token), "Tham số thứ 3", "RC lo admin: ma giao dich (2) khac reasonCode (1)");
    bad("rc-batch-oldfn", await call(base, "POST", "/admin/credentials/batch", bb2([v4, v5], 2, tx(admin.address, "status_list::revoke", [short(issuer.address), [String(x4), String(x5)], hexOf("RC02")], { dry: true })), admin.token), "revoke_coded", "RC lo admin: ham cu revoke + reasonCode (cần revoke_coded)");
    bad("rc-batch-codedfn-reason", await call(base, "POST", "/admin/credentials/batch", { action: "revoke", vcIds: [v4, v5], reason: "RC02", txHash: tx(admin.address, "status_list::revoke_coded", sl([x4, x5], 2), { dry: true }) }, admin.token), "gọi hàm", "RC lo admin: revoke_coded + reason chuoi");
    bad("rc-batch-wrongaction", await call(base, "POST", "/admin/credentials/batch", bb2([v4, v5], 2, tx(admin.address, "status_list::suspend_coded", sl([x4, x5], 2), { dry: true })), admin.token), "revoke_coded", "RC lo admin: action revoke nhung giao dich suspend_coded");
    r = rec("rc-batch-admin", await call(base, "POST", "/admin/credentials/batch", bb2([v4, v5], 2, tx(admin.address, "status_list::revoke_coded", sl([x4, x5], 2))), admin.token));
    check(`${side} RC lo admin thu hoi bang revoke_coded + reasonCode 2 -> 200, hai dong "RC02"`, r.status === 200 && r.data?.data?.changed?.length === 2 && vcReason(v4) === "RC02" && vcReason(v5) === "RC02", `${r.status} ${err(r)} ${vcReason(v4)} ${vcReason(v5)}`);
    // 143.17: kich hoat lai THEO LO bang reinstate_coded (nhanh coded cua action reinstate; ban ghep main vao dev).
    // Chon nham EntryStatusSuspendCoded thay vi ...ReinstateCoded o handlers/review.go => ca "rc-batch-rein-ok" do (thong diep 'reinstate_coded').
    {
      const bbR = (code, txHash, extra = {}) => ({ action: "reinstate", vcIds: [v6, v7], reasonCode: code, txHash, ...extra });
      r = await call(base, "POST", "/admin/credentials/batch", bb2([v6, v7], 3, tx(admin.address, "status_list::suspend_coded", sl([x6, x7], 3)), "suspend"), admin.token);
      check(`${side} RC lo reinstate tien de: tam ngung 2 van bang bang suspend_coded + reasonCode 3 -> 200, "RC03"`, r.status === 200 && r.data?.data?.changed?.length === 2 && vcReason(v6) === "RC03" && vcReason(v7) === "RC03", `${r.status} ${err(r)} ${vcReason(v6)}`);
      bad("rc-batch-rein-oldfn", await call(base, "POST", "/admin/credentials/batch", bbR(5, tx(admin.address, "status_list::reinstate", [short(issuer.address), [String(x6), String(x7)], hexOf("RC05")], { dry: true })), admin.token), "reinstate_coded", "RC lo reinstate: ham cu reinstate + reasonCode (cần reinstate_coded)");
      bad("rc-batch-rein-suspendcoded", await call(base, "POST", "/admin/credentials/batch", bbR(5, tx(admin.address, "status_list::suspend_coded", sl([x6, x7], 5), { dry: true })), admin.token), "reinstate_coded", "RC lo reinstate: action reinstate nhung giao dich suspend_coded");
      bad("rc-batch-rein-codedfn-reason", await call(base, "POST", "/admin/credentials/batch", { action: "reinstate", vcIds: [v6, v7], reason: "RC05", txHash: tx(admin.address, "status_list::reinstate_coded", sl([x6, x7], 5), { dry: true }) }, admin.token), "gọi hàm", "RC lo reinstate: reinstate_coded + reason chuoi");
      bad("rc-batch-rein-both", await call(base, "POST", "/admin/credentials/batch", bbR(5, tx(admin.address, "status_list::reinstate_coded", sl([x6, x7], 5), { dry: true }), { reason: "RC05" }), admin.token), "Chỉ được gửi một trong hai trường reason hoặc reasonCode, không được gửi cả hai", "RC lo reinstate: gui ca reason va reasonCode");
      bad("rc-batch-rein-mismatch", await call(base, "POST", "/admin/credentials/batch", bbR(4, tx(admin.address, "status_list::reinstate_coded", sl([x6, x7], 5), { dry: true })), admin.token), "Tham số thứ 3", "RC lo reinstate: ma giao dich (5) khac reasonCode (4)");
      check(`${side} RC lo reinstate: cac ca loi KHONG doi trang thai (van "RC03", con tam ngung)`, vcReason(v6) === "RC03" && vcReason(v7) === "RC03", `${vcReason(v6)} ${vcReason(v7)}`);
      r = rec("rc-batch-rein-ok", await call(base, "POST", "/admin/credentials/batch", bbR(5, tx(admin.address, "status_list::reinstate_coded", sl([x6, x7], 5))), admin.token));
      check(`${side} RC lo reinstate bang reinstate_coded + reasonCode 5 -> 200, hai dong active, "RC05"`, r.status === 200 && r.data?.data?.changed?.length === 2 && vcReason(v6) === "RC05" && vcReason(v7) === "RC05", `${r.status} ${err(r)} ${vcReason(v6)} ${vcReason(v7)}`);
    }
    // issuer cha xem xet lo cua sub-issuer (tuyen /issuer/review/batch)
    const rsub = await actor(base, "issuer", "issuer");
    state.delegators.set(norm(rsub.address), norm(issuer.address));
    const rsb = await makeBatch(rsub, hB, 2);
    r = await post(rsb, anchor(rsb)); track(rsb);
    const pa = (code) => [short(rsub.address), rsb.indices.map(String), code];
    bad("rc-par-oldfn", await call(base, "POST", "/issuer/review/batch", bb2(rsb.vcIds, 6, tx(issuer.address, "status_list::suspend", [short(rsub.address), rsb.indices.map(String), hexOf("RC06")], { dry: true }), "suspend"), issuer.token), "suspend_coded", "RC lo issuer cha: ham cu suspend + reasonCode");
    r = rec("rc-par-ok", await call(base, "POST", "/issuer/review/batch", bb2(rsb.vcIds, 6, tx(issuer.address, "status_list::suspend_coded", pa(6)), "suspend"), issuer.token));
    check(`${side} RC lo issuer cha tam ngung bang suspend_coded + reasonCode 6 -> 200, hai dong "RC06"`, r.status === 200 && r.data?.data?.changed?.length === 2 && vcReason(rsb.vcIds[0]) === "RC06" && vcReason(rsb.vcIds[1]) === "RC06", `${r.status} ${err(r)} ${vcReason(rsb.vcIds[0])}`);

    // --- Goc Merkle (root) ---
    state.root = rt.address;
    const rrb = await makeBatch(issuer, hA, 2);
    r = await post(rrb, anchor(rrb)); track(rrb);
    const rrv = (body) => call(base, "POST", `/admin/batches/${rrb.root}/revoke`, body, rt.token);
    bad("rc-root-mismatch", await rrv({ reasonCode: 4, txHash: tx(rt.address, "vc_anchor::admin_revoke_root_coded", [rrb.root, 7], { dry: true }) }), "Tham số thứ 2", "RC goc: ma giao dich (7) khac reasonCode (4)");
    bad("rc-root-oldfn", await rrv({ reasonCode: 4, txHash: tx(rt.address, "vc_anchor::admin_revoke_root", [rrb.root, hexOf("RC04")], { dry: true }) }), "admin_revoke_root_coded", "RC goc: ham cu admin_revoke_root + reasonCode");
    bad("rc-root-codedfn-reason", await rrv({ reason: "RC04", txHash: tx(rt.address, "vc_anchor::admin_revoke_root_coded", [rrb.root, 4], { dry: true }) }), "gọi hàm", "RC goc: admin_revoke_root_coded + reason chuoi");
    h = tx(rt.address, "vc_anchor::admin_revoke_root_coded", [rrb.root, 4]);
    r = rec("rc-root-ok", await rrv({ reasonCode: 4, txHash: h }));
    check(`${side} RC goc: admin_revoke_root_coded + reasonCode 4 -> 200, hai dong "RC04", audit reason "RC04"`, r.status === 200 && vcReason(rrb.vcIds[0]) === "RC04" && vcReason(rrb.vcIds[1]) === "RC04" && auditReason(h) === "RC04", `${r.status} ${err(r)} ${vcReason(rrb.vcIds[0])} ${auditReason(h)}`);
    const rrb2 = await makeBatch(issuer, hA, 1);
    r = await post(rrb2, anchor(rrb2)); track(rrb2);
    r = rec("rc-root-legacy", await call(base, "POST", `/admin/batches/${rrb2.root}/revoke`, { reason: "ly do cu", txHash: tx(rt.address, "vc_anchor::admin_revoke_root", [rrb2.root, hexOf("ly do cu")]) }, rt.token));
    check(`${side} RC goc: duong reason chuoi + admin_revoke_root van chay -> 200, dong "ly do cu"`, r.status === 200 && vcReason(rrb2.vcIds[0]) === "ly do cu", `${r.status} ${err(r)} ${vcReason(rrb2.vcIds[0])}`);

    // --- DID (admin; revoked chi root) ---
    const mkT = async () => { const t = await actor(base, "holder"); state.owners.set(norm(t.address), { did: t.did, cid: cidOf(), hash: sha3({ id: t.did }) }); return t; };
    const dst = (t, body, token) => call(base, "POST", `/admin/dids/${t.address}/status`, body, token);
    const td = await mkT();
    bad("rc-did-mismatch", await dst(td, { status: "suspended", reasonCode: 1, txHash: tx(admin.address, "authority::admin_suspend_did_coded", [short(td.address), 2], { dry: true }) }, admin.token), "Tham số thứ 2", "RC DID: ma giao dich (2) khac reasonCode (1)");
    bad("rc-did-oldfn", await dst(td, { status: "suspended", reasonCode: 1, txHash: tx(admin.address, "authority::admin_suspend_did", [short(td.address), hexOf("RC01")], { dry: true }) }, admin.token), "admin_suspend_did_coded", "RC DID: ham cu admin_suspend_did + reasonCode");
    bad("rc-did-codedfn-reason", await dst(td, { status: "suspended", reason: "RC01", txHash: tx(admin.address, "authority::admin_suspend_did_coded", [short(td.address), 1], { dry: true }) }, admin.token), "gọi hàm", "RC DID: admin_suspend_did_coded + reason chuoi");
    h = tx(admin.address, "authority::admin_suspend_did_coded", [short(td.address), 1]);
    r = rec("rc-did-suspend", await dst(td, { status: "suspended", reasonCode: 1, txHash: h }, admin.token));
    check(`${side} RC DID: suspended bang admin_suspend_did_coded + reasonCode 1 -> 200, audit "RC01", DID gia = 2`, r.status === 200 && auditReason(h) === "RC01" && state.ownerStatus.get(norm(td.address)) === 2, `${r.status} ${err(r)} ${auditReason(h)} ${state.ownerStatus.get(norm(td.address))}`);
    h = tx(admin.address, "authority::admin_reactivate_did_coded", [short(td.address), 0]);
    r = rec("rc-did-active", await dst(td, { status: "active", reasonCode: 0, txHash: h }, admin.token));
    check(`${side} RC DID: active bang admin_reactivate_did_coded + reasonCode 0 -> 200, audit "RC00", DID gia = 1`, r.status === 200 && auditReason(h) === "RC00" && state.ownerStatus.get(norm(td.address)) === 1, `${r.status} ${err(r)} ${auditReason(h)}`);
    h = tx(rt.address, "authority::admin_revoke_did_coded", [short(td.address), 8]);
    r = rec("rc-did-revoke", await dst(td, { status: "revoked", reasonCode: 8, txHash: h }, rt.token));
    check(`${side} RC DID: revoked (root) bang admin_revoke_did_coded + reasonCode 8 -> 200, audit "RC08", DID gia = 3`, r.status === 200 && auditReason(h) === "RC08" && state.ownerStatus.get(norm(td.address)) === 3, `${r.status} ${err(r)} ${auditReason(h)}`);
    const td2 = await mkT();
    bad("rc-did-revoke-oldfn", await dst(td2, { status: "revoked", reasonCode: 8, txHash: tx(rt.address, "authority::admin_revoke_did", [short(td2.address), hexOf("RC08")], { dry: true }) }, rt.token), "admin_revoke_did_coded", "RC DID revoked: ham cu admin_revoke_did + reasonCode");
    bad("rc-did-revoke-mismatch", await dst(td2, { status: "revoked", reasonCode: 8, txHash: tx(rt.address, "authority::admin_revoke_did_coded", [short(td2.address), 7], { dry: true }) }, rt.token), "Tham số thứ 2", "RC DID revoked: ma giao dich (7) khac reasonCode (8)");
    h = tx(admin.address, "authority::admin_suspend_did", [short(td2.address), hexOf("ly do cu")]);
    r = rec("rc-did-legacy", await dst(td2, { status: "suspended", reason: "ly do cu", txHash: h }, admin.token));
    check(`${side} RC DID: duong reason chuoi + ham cu van chay -> 200, audit "ly do cu"`, r.status === 200 && auditReason(h) === "ly do cu", `${r.status} ${err(r)} ${auditReason(h)}`);

    // --- Issuer (admin) ---
    const ist = (t, body) => call(base, "POST", `/admin/authority/issuers/${t.address}/status`, body, admin.token);
    const ti = await actor(base, "holder");
    r = await call(base, "POST", "/admin/authority/issuers", { address: ti.address, vcTypeMask: 1, expiresAt: 0, txHash: tx(admin.address, "authority::approve_issuer", [short(ti.address), "1", "0x", "0x", "0"]) }, admin.token);
    check(`${side} RC tien de: cap quyen issuer cho muc tieu -> 201`, r.status === 201, `${r.status} ${err(r)}`);
    bad("rc-iss-mismatch", await ist(ti, { status: "suspended", reasonCode: 1, txHash: tx(admin.address, "authority::suspend_issuer_coded", [short(ti.address), 2], { dry: true }) }), "Tham số thứ 2", "RC issuer: ma giao dich (2) khac reasonCode (1)");
    bad("rc-iss-oldfn", await ist(ti, { status: "suspended", reasonCode: 1, txHash: tx(admin.address, "authority::suspend_issuer", [short(ti.address), hexOf("RC01")], { dry: true }) }), "suspend_issuer_coded", "RC issuer: ham cu suspend_issuer + reasonCode");
    bad("rc-iss-codedfn-reason", await ist(ti, { status: "suspended", reason: "RC01", txHash: tx(admin.address, "authority::suspend_issuer_coded", [short(ti.address), 1], { dry: true }) }), "gọi hàm", "RC issuer: suspend_issuer_coded + reason chuoi");
    h = tx(admin.address, "authority::suspend_issuer_coded", [short(ti.address), 1]);
    r = rec("rc-iss-suspend", await ist(ti, { status: "suspended", reasonCode: 1, txHash: h }));
    check(`${side} RC issuer: suspended bang suspend_issuer_coded + reasonCode 1 -> 200, audit "RC01"`, r.status === 200 && auditReason(h) === "RC01", `${r.status} ${err(r)} ${auditReason(h)}`);
    h = tx(admin.address, "authority::reactivate_issuer_coded", [short(ti.address), 2]);
    r = rec("rc-iss-active", await ist(ti, { status: "active", reasonCode: 2, txHash: h }));
    check(`${side} RC issuer: active bang reactivate_issuer_coded + reasonCode 2 -> 200, audit "RC02"`, r.status === 200 && auditReason(h) === "RC02", `${r.status} ${err(r)} ${auditReason(h)}`);
    h = tx(admin.address, "authority::revoke_issuer_coded", [short(ti.address), 3]);
    r = rec("rc-iss-revoke", await ist(ti, { status: "revoked", reasonCode: 3, txHash: h }));
    check(`${side} RC issuer: revoked bang revoke_issuer_coded + reasonCode 3 -> 200, audit "RC03"`, r.status === 200 && auditReason(h) === "RC03", `${r.status} ${err(r)} ${auditReason(h)}`);
    bad("rc-iss-revoke-oldfn", await ist(ti, { status: "revoked", reasonCode: 3, txHash: tx(admin.address, "authority::revoke_issuer", [short(ti.address), hexOf("RC03")], { dry: true }) }), "revoke_issuer_coded", "RC issuer revoked: ham cu revoke_issuer + reasonCode");

    // --- Sub-issuer (issuer cha) ---
    const rpar = await actor(base, "issuer", "issuer"), rsi = await actor(base, "issuer", "issuer"), rsi2 = await actor(base, "issuer", "issuer");
    state.delegators.set(norm(rsi.address), norm(rpar.address)); state.delegators.set(norm(rsi2.address), norm(rpar.address));
    const sst = (t, body) => call(base, "POST", `/issuer/sub-issuers/${t.address}/status`, body, rpar.token);
    bad("rc-sub-mismatch", await sst(rsi, { status: "suspended", reasonCode: 1, txHash: tx(rpar.address, "authority::suspend_issuer_coded", [short(rsi.address), 2], { dry: true }) }), "Tham số thứ 2", "RC sub-issuer: ma giao dich (2) khac reasonCode (1)");
    bad("rc-sub-oldfn", await sst(rsi, { status: "suspended", reasonCode: 1, txHash: tx(rpar.address, "authority::suspend_issuer", [short(rsi.address), hexOf("RC01")], { dry: true }) }), "suspend_issuer_coded", "RC sub-issuer: ham cu suspend_issuer + reasonCode");
    bad("rc-sub-codedfn-reason", await sst(rsi, { status: "suspended", reason: "RC01", txHash: tx(rpar.address, "authority::suspend_issuer_coded", [short(rsi.address), 1], { dry: true }) }), "gọi hàm", "RC sub-issuer: suspend_issuer_coded + reason chuoi");
    h = tx(rpar.address, "authority::suspend_issuer_coded", [short(rsi.address), 1]);
    r = rec("rc-sub-suspend", await sst(rsi, { status: "suspended", reasonCode: 1, txHash: h }));
    check(`${side} RC sub-issuer: suspended bang suspend_issuer_coded + reasonCode 1 -> 200, audit "RC01"`, r.status === 200 && auditReason(h) === "RC01", `${r.status} ${err(r)} ${auditReason(h)}`);
    h = tx(rpar.address, "authority::revoke_issuer_coded", [short(rsi2.address), 5]);
    r = rec("rc-sub-revoke", await sst(rsi2, { status: "revoked", reasonCode: 5, txHash: h }));
    check(`${side} RC sub-issuer: revoked bang revoke_issuer_coded + reasonCode 5 -> 200, audit "RC05"`, r.status === 200 && auditReason(h) === "RC05", `${r.status} ${err(r)} ${auditReason(h)}`);
    const rsi3 = await actor(base, "issuer", "issuer"); state.delegators.set(norm(rsi3.address), norm(rpar.address));
    h = tx(rpar.address, "authority::suspend_issuer", [short(rsi3.address), hexOf("ly do cu")]);
    r = rec("rc-sub-legacy", await sst(rsi3, { status: "suspended", reason: "ly do cu", txHash: h }));
    check(`${side} RC sub-issuer: duong reason chuoi + ham cu van chay -> 200, audit "ly do cu"`, r.status === 200 && auditReason(h) === "ly do cu", `${r.status} ${err(r)} ${auditReason(h)}`);

    // --- Thu hoi admin (chi root) ---
    const rad = (t, body) => call(base, "POST", `/admin/authority/admins/${t.address}/revoke`, body, rt.token);
    const ta = await actor(base, "holder"), ta2 = await actor(base, "holder");
    bad("rc-adm-mismatch", await rad(ta, { reasonCode: 6, txHash: tx(rt.address, "authority::revoke_admin_coded", [short(ta.address), 7], { dry: true }) }), "Tham số thứ 2", "RC thu hoi admin: ma giao dich (7) khac reasonCode (6)");
    bad("rc-adm-oldfn", await rad(ta, { reasonCode: 6, txHash: tx(rt.address, "authority::revoke_admin", [short(ta.address), hexOf("RC06")], { dry: true }) }), "revoke_admin_coded", "RC thu hoi admin: ham cu revoke_admin + reasonCode");
    bad("rc-adm-codedfn-reason", await rad(ta, { reason: "RC06", txHash: tx(rt.address, "authority::revoke_admin_coded", [short(ta.address), 6], { dry: true }) }), "gọi hàm", "RC thu hoi admin: revoke_admin_coded + reason chuoi");
    h = tx(rt.address, "authority::revoke_admin_coded", [short(ta.address), 6]);
    r = rec("rc-adm-ok", await rad(ta, { reasonCode: 6, txHash: h }));
    check(`${side} RC thu hoi admin: revoke_admin_coded + reasonCode 6 -> 200, audit "RC06"`, r.status === 200 && auditReason(h) === "RC06", `${r.status} ${err(r)} ${auditReason(h)}`);
    h = tx(rt.address, "authority::revoke_admin", [short(ta2.address), hexOf("ly do cu")]);
    r = rec("rc-adm-legacy", await rad(ta2, { reason: "ly do cu", txHash: h }));
    check(`${side} RC thu hoi admin: duong reason chuoi + revoke_admin van chay -> 200, audit "ly do cu"`, r.status === 200 && auditReason(h) === "ly do cu", `${r.status} ${err(r)} ${auditReason(h)}`);
    state.root = rcRootBefore;
  }

  // ===== Cap lai nguyen tu (C3) =====
  const hx = await actor(base, "holder"), hy = await actor(base, "holder");
  const bo = await makeBatch(issuer, hx, 1);
  r = await post(bo, anchor(bo)); track(bo);
  const oldId = bo.vcIds[0], oldIdx = bo.indices[0];
  const newBatch = async (holder, over = {}) => {
    const nb = await makeBatch(issuer, holder, 1, over);
    return nb;
  };
  const rePost = (id, nb, txHash, mut) => {
    const body = { txHash, root: nb.root, vcType: 1, item: structuredClone(nb.items[0]) };
    if (mut) mut(body);
    return call(base, "POST", `/issuer/credentials/${encodeURIComponent(id)}/reissue`, body, issuer.token);
  };
  const reArgs = (nb, oIdx = oldIdx, oIss = issuer) => [nb.root, "1", String(nb.indices[0]), short(oIss.address), String(oIdx)];
  let nb = await newBatch(hx);
  r = rec("re-args-old", await rePost(oldId, nb, tx(issuer.address, "vc_anchor::reissue", reArgs(nb, oldIdx + 1), { dry: true })));
  check(`${side} cap lai: giao dich nham chi so van bang cu khac -> 400 (tham so thu 5)`, no(r, "Tham số thứ 5"), `${r.status} ${err(r)}`);
  r = rec("re-args-root", await rePost(oldId, nb, tx(issuer.address, "vc_anchor::reissue", [rnd(), ...reArgs(nb).slice(1)], { dry: true })));
  check(`${side} cap lai: giao dich neo goc khac -> 400 (tham so thu 1)`, no(r, "Tham số thứ 1"), `${r.status} ${err(r)}`);
  r = rec("re-fn", await rePost(oldId, nb, tx(issuer.address, "vc_anchor::anchor_batch", [nb.root, "1", [String(nb.indices[0])]], { dry: true })));
  check(`${side} cap lai bang giao dich anchor_batch (khong thu hoi cu) -> 400`, no(r, "gọi hàm"), `${r.status} ${err(r)}`);
  r = rec("re-noev", await rePost(oldId, nb, tx(issuer.address, "vc_anchor::reissue", reArgs(nb), { dry: true, events: [ev("VCBatchAnchoredEvent", "vc_anchor", { root: nb.root, issuer: short(issuer.address), vc_type: "1", count: "1", indices: [String(nb.indices[0])], at: "0" })] })));
  check(`${side} cap lai: thieu VCReissuedEvent -> 400`, no(r, "VCReissuedEvent"), `${r.status} ${err(r)}`);
  r = rec("re-ev-old", await rePost(oldId, nb, tx(issuer.address, "vc_anchor::reissue", reArgs(nb), { dry: true, events: [
    ev("VCBatchAnchoredEvent", "vc_anchor", { root: nb.root, issuer: short(issuer.address), vc_type: "1", count: "1", indices: [String(nb.indices[0])], at: "0" }),
    ev("VCReissuedEvent", "vc_anchor", { root: nb.root, issuer: short(issuer.address), new_index: String(nb.indices[0]), old_issuer: short(issuer.address), old_index: String(oldIdx + 1), at: "0" })] })));
  check(`${side} cap lai: VCReissuedEvent ghi chi so cu khac -> 400`, no(r, "VCReissuedEvent"), `${r.status} ${err(r)}`);
  // V2: goc co tren chuoi nhung chi so cu CHUA thu hoi -> 409.
  state.roots.set(nb.root, { issuer: norm(issuer.address), vcType: 1, count: 1, revoked: false });
  r = rec("re-stale", await rePost(oldId, nb, tx(issuer.address, "vc_anchor::reissue", reArgs(nb), { dry: true })));
  check(`${side} V2 cap lai: chi so cu chua thu hoi tren chuoi -> 409`, conflictWith(r, "chưa bị thu hồi"), `${r.status} ${err(r)}`);
  state.roots.delete(nb.root);
  r = rec("re-noroot", await rePost(oldId, nb, tx(issuer.address, "vc_anchor::reissue", reArgs(nb), { dry: true })));
  check(`${side} V2 cap lai: chuoi chua co goc moi -> 409`, conflictWith(r, "chưa có gốc Merkle"), `${r.status} ${err(r)}`);
  // Dac ta doi o GD4 (DESIGN_HOLDER_CUSTODY D4): phep "cap lai sang vi moi khi holder cu con DID hoat dong -> 409" BO khoi may chu
  // (may chu khong con biet vi cu); chuyen sang trinh duyet issuer (lay vi cu tu ket issuer, hasActiveDid) -- khong kiem o day.
  r = rec("re-type", await rePost(oldId, nb, tx(issuer.address, "vc_anchor::reissue", reArgs(nb), { dry: true }), (body) => { body.vcType = 2; }));
  check(`${side} cap lai khac loai van bang -> 400`, no(r, "cùng loại"), `${r.status} ${err(r)}`);
  const nbF = await makeBatch(issuer2, hx, 1); // phong bi phai dung cho issuer2, neu khong bi chan o buoc phong bi truoc
  r = rec("re-forbid", await call(base, "POST", `/issuer/credentials/${encodeURIComponent(oldId)}/reissue`, { txHash: rnd(), root: nbF.root, vcType: 1, item: nbF.items[0] }, issuer2.token));
  check(`${side} issuer khac (khong cap, khong phai cha) cap lai -> 403`, r.status === 403, `${r.status} ${err(r)}`);
  // Thanh cong (cung holder).
  r = rec("re-ok", await rePost(oldId, nb, tx(issuer.address, "vc_anchor::reissue", reArgs(nb))));
  check(`${side} cap lai khop giao dich + 2 su kien + chuoi -> 201, mang replaces_vc_id`, r.status === 201 && r.data?.data?.replaces_vc_id === oldId && r.data?.data?.status_index === nb.indices[0], `${r.status} ${err(r)}`);
  track(nb);
  const oldRow = await call(base, "GET", `/issuer/credentials/${encodeURIComponent(oldId)}`, null, issuer.token);
  check(`${side} cap lai: van bang cu revoked, ly do "replaced", tro toi ban moi`,
    oldRow.data?.data?.status === "revoked" && oldRow.data?.data?.status_reason === "replaced" && oldRow.data?.data?.replaced_by_vc_id === nb.vcIds[0], JSON.stringify(oldRow.data?.data));
  const nb2 = await newBatch(hx);
  r = rec("re-twice", await rePost(oldId, nb2, tx(issuer.address, "vc_anchor::reissue", reArgs(nb2), { dry: true })));
  check(`${side} cap lai lan hai cho van bang da bi thay -> 409`, conflictWith(r, "đã bị thu hồi"), `${r.status} ${err(r)}`);
  // Doi holder khi holder cu da bi khoa DID.
  const bo2 = await makeBatch(issuer, hx, 1);
  r = await post(bo2, anchor(bo2)); track(bo2);
  state.ownerStatus.set(norm(hx.address), 2);
  const nbZ = await newBatch(hy);
  r = rec("re-holder-ok", await rePost(bo2.vcIds[0], nbZ, tx(issuer.address, "vc_anchor::reissue", reArgs(nbZ, bo2.indices[0]))));
  // GD4: ket qua khong con holder_address; chi kiem 201 va the moi cua nguoi nhan moi nam o hop thu.
  const inboxZ0 = await call(base, "POST", "/inbox/open-batch", { items: [{ tag: nbZ.seals[0].inboxTag, ackSecret: nbZ.seals[0].ackSecret }] });
  const inboxZ = { status: inboxZ0.status, data: { data: inboxZ0.data?.data?.items?.[0] } };
  check(`${side} cap lai sang nguoi nhan moi (khong con chan o may chu) -> 201 va the hop thu moi mo duoc (open-batch)`, r.status === 201 && inboxZ.status === 200 && inboxZ.data?.data?.status === "ok" && inboxZ.data?.data?.meta?.vcId === nbZ.vcIds[0], `${r.status} ${err(r)} inbox ${inboxZ.status}`);
  track(nbZ);
  state.ownerStatus.delete(norm(hx.address));

  // ===== Xac minh VP (7 buoc) voi bitstring =====
  const hv = h; // h co DID da dang ky tren fullnode gia (buoc "DID nguoi trinh bay" can resolve duoc)
  const verifyBatch = await makeBatch(issuer, hv, 3);
  r = await post(verifyBatch, anchor(verifyBatch)); track(verifyBatch);
  const mkShare = async (docsToShare, vcIds) => {
    const vp = { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: hv.did, verifiableCredential: docsToShare, created: new Date().toISOString() };
    // GD3 (C4): than chia se mang `blob`, khong con ghim IPFS.
    const res = await call(base, "POST", "/holder/presentations", {
      vpId: "urn:uuid:" + randomUUID(), verifierDid: null, blob: fakeShareBlob(), vpHash: sha3(vp),
      proofValue: hv.acct.sign(new TextEncoder().encode(canonical(vp))).toString(), challenge: null, ttlSeconds: 3600,
    }, hv.token);
    return { vp, token: res.data?.data?.share?.token, res };
  };
  const stepOf = (rep, name) => rep.data?.data?.checks?.find((c) => c.name === name);
  const S5 = "Tất cả chứng chỉ còn hiệu lực", S5b = "Nội dung văn bằng khớp bản neo trên chuỗi";
  const [v0, v1, v2] = verifyBatch.docs, [vi0, vi1, vi2] = verifyBatch.indices;
  const share = await mkShare([v0], [v0.id]);
  check(`${side} tao VP cho van bang dang hieu luc -> 201`, share.res.status === 201 && !!share.token, `${share.res.status} ${err(share.res)}`);
  let rep = rec("vp-ok", await call(base, "POST", `/verify/share/${share.token}`, { vp: share.vp }));
  check(`${side} xac minh VP: buoc "con hieu luc" + "khop goc Merkle" xanh, overallValid`,
    rep.status === 200 && stepOf(rep, S5)?.passed === true && stepOf(rep, S5b)?.passed === true && rep.data.data.overallValid === true, `${rep.status} ${JSON.stringify(rep.data?.data?.checks?.map((c) => [c.name, c.passed]))}`);
  // Bit thu hoi bat -> buoc 5 do, trang thai "revoked".
  getList(issuer.address).revoked.add(vi0);
  rep = rec("vp-revoked", await call(base, "POST", `/verify/share/${share.token}`, { vp: share.vp }));
  check(`${side} xac minh: bit thu hoi bat -> buoc "con hieu luc" DO (status revoked)`,
    stepOf(rep, S5)?.passed === false && rep.data?.data?.credentials?.[0]?.status === "revoked" && rep.data?.data?.overallValid === false, `${rep.status} ${JSON.stringify(rep.data?.data?.credentials)}`);
  getList(issuer.address).revoked.delete(vi0);
  // Bit tam ngung bat -> suspended.
  getList(issuer.address).suspended.add(vi0);
  rep = rec("vp-suspended", await call(base, "POST", `/verify/share/${share.token}`, { vp: share.vp }));
  check(`${side} xac minh: bit tam ngung bat -> status suspended, buoc DO`, stepOf(rep, S5)?.passed === false && rep.data?.data?.credentials?.[0]?.status === "suspended", `${rep.status} ${JSON.stringify(rep.data?.data?.credentials)}`);
  getList(issuer.address).suspended.delete(vi0);
  // View loi -> unknown, KHONG BAO GIO active.
  state.failViews.add("get_status_list");
  rep = rec("vp-unknown", await call(base, "POST", `/verify/share/${share.token}`, { vp: share.vp }));
  check(`${side} xac minh: view get_status_list loi -> status "unknown", buoc DO (khong bao gio active)`,
    stepOf(rep, S5)?.passed === false && rep.data?.data?.credentials?.[0]?.status === "unknown" && rep.data?.data?.overallValid === false, `${rep.status} ${JSON.stringify(rep.data?.data?.credentials)}`);
  state.failViews.delete("get_status_list");
  // Goc bi admin thu hoi -> revoked; buoc 5b van xanh (bang chung van dung), buoc 5 do.
  state.roots.get(verifyBatch.root).revoked = true;
  rep = rec("vp-rootrev", await call(base, "POST", `/verify/share/${share.token}`, { vp: share.vp }));
  check(`${side} xac minh: goc Merkle bi thu hoi tren chuoi -> status revoked`, stepOf(rep, S5)?.passed === false && rep.data?.data?.credentials?.[0]?.status === "revoked", `${rep.status} ${JSON.stringify(rep.data?.data?.credentials)}`);
  state.roots.get(verifyBatch.root).revoked = false;
  // Goc khong doc duoc -> buoc 5b do.
  state.failViews.add("get_root");
  rep = rec("vp-rootview", await call(base, "POST", `/verify/share/${share.token}`, { vp: share.vp }));
  check(`${side} xac minh: view get_root loi -> buoc "khop goc Merkle" DO va trang thai unknown`,
    stepOf(rep, S5b)?.passed === false && rep.data?.data?.credentials?.[0]?.status === "unknown", `${rep.status} ${JSON.stringify(rep.data?.data?.checks?.map((c) => [c.name, c.passed]))}`);
  state.failViews.delete("get_root");
  // Noi dung bi sua (la khong dan toi goc) -> 5b do, con buoc 5 van xanh.
  const tampered = structuredClone(share.vp);
  tampered.verifiableCredential[0].credentialSubject.degree = "PhD (gia mao)";
  rep = rec("vp-tamper", await call(base, "POST", `/verify/share/${share.token}`, { vp: tampered }));
  check(`${side} xac minh: noi dung van bang bi sua -> buoc "khop goc Merkle" DO, buoc "con hieu luc" van xanh`,
    stepOf(rep, S5b)?.passed === false && stepOf(rep, S5)?.passed === true && rep.data?.data?.overallValid === false, `${rep.status} ${JSON.stringify(rep.data?.data?.checks?.map((c) => [c.name, c.passed]))}`);
  // statusListIndex trong VC khac chi so trong CSDL (proof van hop le vi cay dung tren chinh tai lieu do).
  const badIdx = await makeBatch(issuer, hv, 1, { tweakDoc: (i, d, idx) => { d.credentialStatus[0].statusListIndex = String(idx + 1); return d; } });
  r = await post(badIdx, anchor(badIdx)); track(badIdx);
  const control = await makeBatch(issuer, hv, 1);
  r = await post(control, anchor(control)); track(control);
  const shBad = await mkShare([badIdx.docs[0]], [badIdx.vcIds[0]]);
  const shCtl = await mkShare([control.docs[0]], [control.vcIds[0]]);
  const repBad = rec("vp-statusindex", await call(base, "POST", `/verify/share/${shBad.token}`, { vp: shBad.vp }));
  const repCtl = await call(base, "POST", `/verify/share/${shCtl.token}`, { vp: shCtl.vp });
  check(`${side} xac minh: statusListIndex trong VC != chi so CSDL (proof hop le) -> buoc "khop goc Merkle" DO; doi chung xanh`,
    stepOf(repBad, S5b)?.passed === false && stepOf(repCtl, S5b)?.passed === true, `bad=${stepOf(repBad, S5b)?.detail} ctl=${stepOf(repCtl, S5b)?.detail}`);
  // Khong tao duoc VP cho van bang dang bi thu hoi / tam ngung (chuoi la nguon su that).
  getList(issuer.address).revoked.add(vi1);
  // Dac ta doi o GD4 (DESIGN_HOLDER_CUSTODY D4): POST /holder/presentations bo vcIds va phep kiem VC (may chu khong biet VC cua ai) nen phep
  // cu "khong tao duoc VP cho van bang bi thu hoi -> 400" bi bo; chuoi van la nguon su that -- VP bi bat o buoc 5 LUC XAC MINH.
  const blocked = await mkShare([v1], [v1.id]);
  const blockedRep = await call(base, "POST", `/verify/share/${blocked.token}`, { vp: blocked.vp });
  check(`${side} van bang bi thu hoi tren chuoi: tao VP duoc (201) nhung xac minh THAT BAI o buoc "con hieu luc"`,
    blocked.res.status === 201 && blockedRep.data?.data?.overallValid === false && stepOf(blockedRep, S5)?.passed === false,
    `${blocked.res.status} overall=${blockedRep.data?.data?.overallValid} s5=${stepOf(blockedRep, S5)?.passed}`);
  getList(issuer.address).revoked.delete(vi1);
  void v2; void vi2;

  // ===== /status cong khai (W3C Bitstring Status List) =====
  const stIss = await actor(base, "issuer", "issuer");  // issuer moi => khong dinh dem 5 giay cua lan truoc
  const sl = getList(stIss.address);
  [3, 7, 8, 131071].forEach((i) => sl.used.add(i));
  [3, 131071].forEach((i) => sl.revoked.add(i));
  sl.suspended.add(8);
  const decode = (j) => gunzipSync(Buffer.from(j.credentialSubject.encodedList.slice(1), "base64url"));
  const fetchStatus = async (addr, purpose) => {
    const rr = await fetch(`${base}/status/${addr}/${purpose}`);
    const txt = await rr.text(); let j; try { j = JSON.parse(txt); } catch { j = txt; }
    return { status: rr.status, j };
  };
  const sr = await fetchStatus(stIss.address, "revocation");
  const bytesR = sr.status === 200 ? decode(sr.j) : Buffer.alloc(0);
  check(`${side} /status revocation: 200, KHONG boc {success,data}, giai gzip ra dung 16384 byte, bit khop trang thai gia`,
    sr.status === 200 && sr.j.success === undefined && sr.j.type?.includes("BitstringStatusListCredential") && sr.j.credentialSubject?.statusPurpose === "revocation"
      && sr.j.credentialSubject.encodedList.startsWith("u") && bytesR.length === LIST_BYTES && bytesR.equals(bitsHex(sl.revoked)), `${sr.status} len=${bytesR.length}`);
  const ss = await fetchStatus(stIss.address, "suspension");
  const bytesS = ss.status === 200 ? decode(ss.j) : Buffer.alloc(0);
  check(`${side} /status suspension: bit khop (chi bit 8 bat)`, ss.status === 200 && bytesS.length === LIST_BYTES && bytesS.equals(bitsHex(sl.suspended)) && sl.suspended.size === 1, `${ss.status}`);
  const sBad = await fetchStatus(stIss.address, "bogus");
  check(`${side} /status purpose sai -> 400`, sBad.status === 400, `${sBad.status}`);
  const sBadAddr = await fetchStatus("khong-phai-dia-chi", "revocation");
  check(`${side} /status issuer sai dinh dang -> 400`, sBadAddr.status === 400, `${sBadAddr.status}`);
  state.failViews.add("get_status_list");
  const sFail = await fetchStatus(norm(randomBytes(32).toString("hex")), "revocation");
  check(`${side} /status khi chuoi loi -> 502 (khong bao gio tra danh sach rong gia)`, sFail.status === 502, `${sFail.status}`);
  state.failViews.delete("get_status_list");
  (statuses["status-200"] ??= {})[side] = sr.status; (statuses["status-400"] ??= {})[side] = sBad.status; (statuses["status-502"] ??= {})[side] = sFail.status;

  // ===== VONG 44: ban sua ra soat v2 (H-1 /check, M-1, M-2, M-3, M-4, L-1, L-2) =====
  const sameErr = (r, code, why) => r.status === code && err(r).includes(why);
  const M1 = "DID người nhận không khớp địa chỉ ví người nhận";
  const dbCounts = () => {
    if (DBN === "vnu_trust") throw new Error("tu choi doi CSDL dev vnu_trust");
    return execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc",
      "SELECT (SELECT count(*) FROM credentials)||','||(SELECT count(*) FROM vc_envelopes)||','||(SELECT count(*) FROM audit_log)"]).toString().trim();
  };

  // --- H-1: /check la kiem kho, KHONG ghi gi ---
  {
    const ck = await makeBatch(issuer, hA, 2);
    const checkBody = (bt, mut) => { const body = { root: bt.root, vcType: bt.vcType, items: structuredClone(bt.items) }; if (mut) mut(body); return body; };
    const chk = (bt, mut) => call(base, "POST", "/issuer/credentials/check", checkBody(bt, mut), issuer.token);
    const before = dbCounts();
    r = rec("ck-ok", await chk(ck));
    const after = dbCounts();
    check(`${side} H-1 /check lo hop le -> 200 {ok:true}, KHONG ghi gi (credentials, vc_envelopes, audit_log truoc/sau)`,
      r.status === 200 && r.data?.data?.ok === true && before === after, `${r.status} ${JSON.stringify(r.data)} truoc=${before} sau=${after}`);
    r = rec("ck-txhash", await call(base, "POST", "/issuer/credentials/check", { ...checkBody(ck), txHash: rnd() }, issuer.token));
    check(`${side} H-1 /check co txHash trong than -> 400 (truong la bi tu choi)`, r.status === 400, `${r.status} ${err(r)}`);
    // Dac ta doi o GD4 (DESIGN_HOLDER_CUSTODY D4): M-1 chuyen sang trinh duyet issuer; may chu kiem CAU TRUC the hop thu.
    r = rec("ck-m1", await chk(ck, (body) => { body.items[0].holderDid = `did:vnu:fake:${hA.address}`; }));
    check(`${side} GD4 /check item con holderDid (truong la) -> 400 nhac holderDid`, r.status === 400 && /holderDid/.test(err(r)), `${r.status} ${err(r)}`);
    r = rec("ck-m1b", await chk(ck, (body) => { delete body.items[1].ackHash; }));
    check(`${side} GD4 /check muc thu 2 thieu ackHash -> 400 nhac ackHash`, r.status === 400 && /ackHash/.test(err(r)), `${r.status} ${err(r)}`);
    r = rec("ck-m1c", await chk(ck, (body) => { delete body.items[0].inboxTag; }));
    check(`${side} GD4 /check thieu inboxTag -> 400 nhac inboxTag`, r.status === 400 && /inboxTag/.test(err(r)), `${r.status} ${err(r)}`);
    // Dac ta doi o GD5 (DESIGN_HOLDER_CUSTODY E1): loi tung muc (vcId/goc/chi so da ton tai) khong con la 409 ma gom vao
    // 200 {ok:false, problems:[{index,vcId,message}]}; goc da ton tai co index:null. Thong diep van la cua tuyen cap that.
    r = rec("ck-dup", await chk(b3));
    const dupP = r.data?.data?.problems ?? [];
    check(`${side} GD5 E1 /check lo da cap (vcId, goc, chi so da co) -> 200 {ok:false}, problems gom goc (index null) + vcId tung muc`,
      r.status === 200 && r.data?.data?.ok === false && dupP.some((p) => p.index === null && /Gốc Merkle này đã được ghi nhận/.test(p.message))
        && [0, 1, 2].every((i) => dupP.some((p) => p.index === i && p.vcId === b3.vcIds[i] && /VC này đã được ghi nhận/.test(p.message))),
      `${r.status} ${JSON.stringify(r.data?.data ?? r.data).slice(0, 300)}`);
    r = rec("ck-shape", await chk(ck, (body) => { body.items.reverse(); }));
    check(`${side} H-1 /check chi so khong tang nghiem ngat -> 400 (cung thong diep tuyen that)`, no(r, "tăng nghiêm ngặt"), `${r.status} ${err(r)}`);
    const after2 = dbCounts();
    check(`${side} H-1 /check cac ca loi cung khong ghi gi`, before === after2, `truoc=${before} sau=${after2}`);

    // --- GD5 E2: GET /admin/reconcile (chi doc): CSDL lech chuoi -> drift; khong lech -> khong co muc cua minh; KHONG ghi gi ---
    {
      const psql = (q) => {
        if (DBN === "vnu_trust") throw new Error("tu choi doi CSDL dev vnu_trust");
        return execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc", q]).toString().trim();
      };
      const snap = () => psql("SELECT (SELECT count(*) FROM audit_log)||'/'||(SELECT count(*) FROM credentials)||'/'||(SELECT md5(coalesce(string_agg(vc_id||status::text, ',' ORDER BY vc_id),'')) FROM credentials)");
      const rcB = await makeBatch(issuer, hA, 2);
      r = await post(rcB, anchor(rcB)); track(rcB);
      check(`${side} GD5 E2 chuan bi: cap lo 2 van bang cho doi soat -> 201`, r.status === 201, `${r.status} ${err(r)}`);
      const [rcV0, rcV1] = rcB.vcIds, encV0 = encodeURIComponent(rcV0);
      const revTx = tx(issuer.address, "status_list::revoke", [short(issuer.address), [String(rcB.indices[0])], hexOf("doi soat")]);
      r = await call(base, "POST", `/issuer/credentials/${encV0}/revoke`, { reason: "doi soat", txHash: revTx }, issuer.token);
      check(`${side} GD5 E2 chuan bi: issuer thu hoi van bang 0 (chuoi gia + CSDL cung 'revoked') -> 200`, r.status === 200 && r.data?.data?.status === "revoked", `${r.status} ${err(r)}`);
      const nonAdmin = await call(base, "GET", "/admin/reconcile", null, hA.token);
      check(`${side} GD5 E2 non-admin (holder) GET /admin/reconcile -> 403`, nonAdmin.status === 403, `${nonAdmin.status} ${err(nonAdmin)}`);
      const s0 = snap();
      const rc0 = await call(base, "GET", "/admin/reconcile", null, admin.token);
      const d0 = rc0.data?.data;
      const mine = (d) => (d?.drift ?? []).filter((x) => x.vcId === rcV0 || x.vcId === rcV1);
      check(`${side} GD5 E2 CSDL khop chuoi -> 200 {checked >= 2, drift, unreadable}, KHONG co muc nao cua hai van bang nay`,
        rc0.status === 200 && Number.isInteger(d0?.checked) && d0.checked >= 2 && Array.isArray(d0?.drift) && Array.isArray(d0?.unreadable) && mine(d0).length === 0,
        `${rc0.status} ${err(rc0)} checked=${d0?.checked} drift=${JSON.stringify(d0?.drift)?.slice(0, 200)} unreadable=${JSON.stringify(d0?.unreadable)?.slice(0, 120)}`);
      const base0 = (d0?.drift ?? []).length;
      // Lech 1: chuoi noi 'revoked', CSDL bi sua thanh 'active'.
      psql(`UPDATE credentials SET status = 'active' WHERE vc_id = '${rcV0}'`);
      // Lech 2: chuoi noi 'active' (khong ai thu hoi), CSDL bi sua thanh 'revoked'.
      psql(`UPDATE credentials SET status = 'revoked' WHERE vc_id = '${rcV1}'`);
      const s1 = snap();
      const rc1 = await call(base, "GET", "/admin/reconcile", null, admin.token);
      const d1 = rc1.data?.data, m1 = mine(d1);
      const e0 = m1.find((x) => x.vcId === rcV0), e1 = m1.find((x) => x.vcId === rcV1);
      check(`${side} GD5 E2 sua CSDL lech chuoi -> drift co DUNG 2 muc: vc0 {db:active, chain:revoked}, vc1 {db:revoked, chain:active}`,
        rc1.status === 200 && m1.length === 2 && e0?.db === "active" && e0?.chain === "revoked" && e1?.db === "revoked" && e1?.chain === "active",
        `${rc1.status} ${err(rc1)} ${JSON.stringify(m1)}`);
      check(`${side} GD5 E2 drift tang dung 2 muc so voi truoc khi lech (khong sinh muc la)`, (d1?.drift ?? []).length === base0 + 2, `truoc=${base0} sau=${(d1?.drift ?? []).length}`);
      const s2 = snap();
      check(`${side} GD5 E2 reconcile KHONG ghi gi (so hang audit_log/credentials + md5 trang thai truoc/sau lan goi)`, s1 === s2, `truoc=${s1} sau=${s2}`);
      // Hoan tac, doi soat lai: het lech.
      psql(`UPDATE credentials SET status = 'revoked' WHERE vc_id = '${rcV0}'`);
      psql(`UPDATE credentials SET status = 'active' WHERE vc_id = '${rcV1}'`);
      const rc2 = await call(base, "GET", "/admin/reconcile", null, admin.token);
      check(`${side} GD5 E2 khoi phuc CSDL -> khong con muc lech cua hai van bang (drift tro ve ${base0} muc)`,
        rc2.status === 200 && mine(rc2.data?.data).length === 0 && (rc2.data?.data?.drift ?? []).length === base0, `${rc2.status} ${JSON.stringify(mine(rc2.data?.data))}`);
      check(`${side} GD5 E2 reconcile lan dau cung khong ghi gi (audit/credentials truoc == sau lan goi dau)`, s0.split("/")[0] === s1.split("/")[0], `s0=${s0} s1=${s1}`);
    }

    // reissue/check
    const bo3 = await makeBatch(issuer, hx, 1);
    r = await post(bo3, anchor(bo3)); track(bo3);
    const rn = await makeBatch(issuer, hx, 1);
    const rck = (mut, id = bo3.vcIds[0], rbody) => {
      const body = rbody ?? { root: rn.root, vcType: 1, item: structuredClone(rn.items[0]) };
      if (mut) mut(body);
      return call(base, "POST", `/issuer/credentials/${encodeURIComponent(id)}/reissue/check`, body, issuer.token);
    };
    const rb = dbCounts();
    r = rec("rck-ok", await rck());
    const ra = dbCounts();
    check(`${side} H-1 reissue/check hop le -> 200 {ok:true}, KHONG ghi gi`, r.status === 200 && r.data?.data?.ok === true && rb === ra, `${r.status} ${JSON.stringify(r.data)} truoc=${rb} sau=${ra}`);
    r = rec("rck-txhash", await rck((body) => { body.txHash = rnd(); }));
    check(`${side} H-1 reissue/check co txHash trong than -> 400`, r.status === 400, `${r.status} ${err(r)}`);
    r = rec("rck-m1", await rck((body) => { body.item.holderDid = `did:vnu:fake:${hx.address}`; }));
    check(`${side} GD4 reissue/check item con holderDid (truong la) -> 400 nhac holderDid`, r.status === 400 && /holderDid/.test(err(r)), `${r.status} ${err(r)}`);
    r = rec("rck-notag", await rck((body) => { delete body.item.inboxTag; }));
    check(`${side} GD4 reissue/check thieu inboxTag -> 400 nhac inboxTag`, r.status === 400 && /inboxTag/.test(err(r)), `${r.status} ${err(r)}`);
    r = rec("rck-dup", await rck(null, bo3.vcIds[0], { root: b3.root, vcType: 1, item: structuredClone(b3.items[0]) }));
    check(`${side} H-1 reissue/check vcId moi da ton tai -> 409`, conflictWith(r, "đã được ghi nhận"), `${r.status} ${err(r)}`);
    r = rec("rck-type", await rck((body) => { body.vcType = 2; }));
    check(`${side} H-1 reissue/check khac loai van bang -> 400`, no(r, "cùng loại"), `${r.status} ${err(r)}`);
    check(`${side} H-1 reissue/check cac ca loi cung khong ghi gi`, rb === dbCounts());

    // --- GD4: kiem cau truc the hop thu o tuyen THAT (cap lo + cap lai) thay cho M-1 ---
    // Dac ta doi o GD4 (DESIGN_HOLDER_CUSTODY D4): 4 phep M-1 cu (DID khop duoi dia chi / DID cua nguoi khac) chuyen sang trinh duyet
    // issuer (getDidByOwner tren chuoi); phep "reissue 409 vi cu" cung chuyen sang trinh duyet issuer (D4).
    const m1b = await makeBatch(issuer, hA, 2);
    r = rec("m1-fake", await post(m1b, anchor(m1b, { dry: true }), (body) => { body.items[0].holderDid = `did:vnu:fake:${hA.address}`; }));
    check(`${side} GD4 cap lo: item con holderDid -> 400 nhac holderDid`, r.status === 400 && /holderDid/.test(err(r)), `${r.status} ${err(r)}`);
    r = rec("m1-other", await post(m1b, anchor(m1b, { dry: true }), (body) => { body.items[1].inboxTag = body.items[0].inboxTag; }));
    check(`${side} GD4 cap lo: inboxTag muc 2 khac kid muc holder cua phong bi (trung the muc 1) -> 400 "holder không nằm"`, no(r, "holder không nằm"), `${r.status} ${err(r)}`);
    r = rec("m1-re", await rePost(bo3.vcIds[0], rn, tx(issuer.address, "vc_anchor::reissue", reArgs(rn, bo3.indices[0]), { dry: true }), (body) => { body.item.holderDid = hy.did; }));
    check(`${side} GD4 cap lai: item con holderDid -> 400 nhac holderDid`, r.status === 400 && /holderDid/.test(err(r)), `${r.status} ${err(r)}`);
    r = rec("m1-re2", await rePost(bo3.vcIds[0], rn, tx(issuer.address, "vc_anchor::reissue", reArgs(rn, bo3.indices[0]), { dry: true }), (body) => { delete body.item.ackHash; }));
    check(`${side} GD4 cap lai: thieu ackHash -> 400 nhac ackHash`, r.status === 400 && /ackHash/.test(err(r)), `${r.status} ${err(r)}`);
  }

  // --- M-2: `effective` o 5 tuyen ---
  {
    const E = await makeBatch(issuer, hA, 2);
    r = await post(E, anchor(E)); track(E);
    const S = await makeBatch(sub, hB, 1);
    r = await post(S, anchor(S)); track(S);
    const routes = [
      ["GET /issuer/credentials", `/issuer/credentials`, issuer.token, E],
      ["GET /issuer/credentials/:vcId", `/issuer/credentials/${encodeURIComponent(E.vcIds[0])}`, issuer.token, E],
      ["GET /issuer/review/:address/credentials", `/issuer/review/${sub.address}/credentials`, issuer.token, S],
      ["GET /admin/credentials/:vcId", `/admin/credentials/${encodeURIComponent(E.vcIds[0])}`, admin.token, E],
      ["GET /admin/issuers/:address/credentials", `/admin/issuers/${issuer.address}/credentials`, admin.token, E],
    ];
    const effOf = (rr, vcId) => {
      const dd = rr.data?.data;
      return (Array.isArray(dd) ? dd.find((x) => x?.vc_id === vcId) : dd)?.effective;
    };
    const owner = (bt) => bt === S ? sub : issuer;
    const snap = async () => Promise.all(routes.map(([, path, tok]) => call(base, "GET", path, null, tok)));
    const base0 = await snap();
    getList(issuer.address).revoked.add(E.indices[0]); getList(sub.address).revoked.add(S.indices[0]);
    const rev = await snap();
    state.failViews.add("get_status_list");
    const unk = await snap();
    state.failViews.delete("get_status_list");
    getList(issuer.address).revoked.delete(E.indices[0]); getList(sub.address).revoked.delete(S.indices[0]);
    routes.forEach(([name, , , bt], k) => {
      const id = bt.vcIds[0];
      const a = effOf(base0[k], id), b = effOf(rev[k], id), c = effOf(unk[k], id);
      (statuses[`m2-${name}`] ??= {})[side] = `${base0[k].status}/${rev[k].status}/${unk[k].status}`;
      check(`${side} M-2 ${name}: co effective; bit thu hoi bat tren chuoi ma CSDL con active -> revoked + drift; view loi -> unknown`,
        a?.status === "active" && a.drift === false && a.source === "chain"
        && b?.status === "revoked" && b.drift === true && b.source === "chain"
        && c?.status === "unknown" && c.drift === false,
        `${name}: ${JSON.stringify([a, b, c])} http=${base0[k].status}/${rev[k].status}/${unk[k].status}`);
    });
    void owner;
    // CSDL con 'active' (khong bi sua): chi effective moi doi
    const dbRow = (rev[0].data?.data ?? []).find((x) => x.vc_id === E.vcIds[0]);
    check(`${side} M-2 hang CSDL van la active khi chuoi da thu hoi (chi so lech duoc lo ra qua effective)`, dbRow?.status === "active", JSON.stringify(dbRow?.status));
    const lineOther = (rev[0].data?.data ?? []).find((x) => x.vc_id === E.vcIds[1]);
    check(`${side} M-2 van bang con lai (bit khong bat) giu active, drift=false`, lineOther?.effective?.status === "active" && lineOther.effective.drift === false, JSON.stringify(lineOther?.effective));
  }

  // --- S2 (vong 89, .run/agent/89-spec.md): phan trang GET /issuer/review/{addr}/credentials (quan he uy quyen that tren fullnode gia) ---
  {
    const P = await makeBatch(sub, hB, 3);
    r = await post(P, anchor(P)); track(P);
    const rvUrl = (qs) => `/issuer/review/${sub.address}/credentials${qs}`;
    const full = await call(base, "GET", rvUrl("?limit=100"), null, issuer.token);
    const allIds = (full.data?.data ?? []).map((x) => x.vc_id);
    check(`${side} S2 review ?limit=100 -> 200, mang >= 5 van bang cua sub-issuer`, full.status === 200 && allIds.length >= 5, `${full.status} ${err(full)} n=${allIds.length}`);
    const pg = [];
    for (let off = 0; off < allIds.length + 2; off += 2) pg.push(await call(base, "GET", rvUrl(`?limit=2&offset=${off}`), null, issuer.token));
    const pgIds = pg.flatMap((x) => (x.data?.data ?? []).map((y) => y.vc_id));
    check(`${side} S2 review limit=2: moi trang <= 2, ghep lai == limit=100 dung thu tu, khong trung`,
      pg.every((x) => x.status === 200 && (x.data?.data ?? []).length <= 2) && new Set(pgIds).size === pgIds.length && JSON.stringify(pgIds) === JSON.stringify(allIds), `n=${pgIds.length}/${allIds.length}`);
    for (const [qs, key] of [["?limit=101", "limit"], ["?limit=0", "limit"], ["?limit=abc", "limit"], ["?offset=-1", "offset"], ["?offset=2147483648", "offset"], ["?thua=1", "thua"]]) {
      r = await call(base, "GET", rvUrl(qs), null, issuer.token);
      check(`${side} S2 review ${qs} -> 400 nhac ${key}`, r.status === 400 && err(r).includes(key), `${r.status} ${err(r)}`);
    }
    r = await call(base, "GET", `/issuer/review/${sub.address}/credentials?limit=2`, null, issuer2.token);
    check(`${side} S2 review: issuer KHONG phai cha van bi 403 khi co limit hop le`, r.status === 403, `${r.status} ${err(r)}`);
  }

  // --- M-3: ban trinh bay phai nhat quan voi hang CSDL (issuer, subject.id, URL, proof, chu ky, validUntil) ---
  {
    const E1 = new Date(Date.now() + 86_400_000).toISOString(), E2 = new Date(Date.now() + 172_800_000).toISOString();
    const pb = async (o) => {
      const bt = await makeBatch(issuer, hv, 1, o);
      const pr = await post(bt, anchor(bt)); track(bt);
      if (pr.status !== 201) return { fail: `cap lo ${pr.status} ${err(pr)}` };
      const sh = await mkShare([bt.docs[0]], [bt.vcIds[0]]);
      if (!sh.token) return { fail: `tao VP ${sh.res.status} ${err(sh.res)}` };
      const rp = await call(base, "POST", `/verify/share/${sh.token}`, { vp: sh.vp });
      return { rp, step: stepOf(rp, S5b), vcId: bt.vcIds[0], overall: rp.data?.data?.overallValid };
    };
    const norm1 = (t) => String(t ?? "").replace(/urn:uuid:[0-9a-f-]+/g, "<vc>");
    const details = (statuses.__m3detail ??= {});
    const red = async (key, label, o, reason) => {
      const x = await pb(o);
      if (x.fail) return check(`${side} M-3 ${label}`, false, x.fail);
      (details[key] ??= {})[side] = norm1(x.step?.detail);
      rec(`m3-${key}`, x.rp);
      check(`${side} M-3 ${label} -> buoc "khop ban neo" DO, ly do: ${reason}`,
        x.step?.passed === false && x.overall === false && x.step.detail.includes(` — không đạt: ${x.vcId}: ${reason}`) && x.step.detail.startsWith("0/1 khớp"),
        x.step?.detail);
    };
    const green = await pb({});
    check(`${side} M-3 VP hop le (chu ky issuer that) -> buoc "khop ban neo" xanh, overallValid`, !green.fail && green.step?.passed === true && green.overall === true && !green.step.detail.includes("không đạt"), green.fail ?? green.step?.detail);
    const gv = await pb({ expiresAt: E1 });
    check(`${side} M-3 VP co validUntil == expires_at -> xanh`, !gv.fail && gv.step?.passed === true && gv.overall === true, gv.fail ?? gv.step?.detail);
    await red("issuer", "doc.issuer != issuer_did", { tweakDoc: (i, d) => { d.issuer = other.did; return d; } }, "issuer trong văn bằng không khớp đơn vị cấp đã ghi");
    await red("subject", "credentialSubject.id != holder_did", { tweakDoc: (i, d) => { d.credentialSubject.id = hB.did; return d; } }, "credentialSubject.id không khớp người nhận đã ghi");
    await red("url", "statusListCredential tro issuer khac",
      { tweakDoc: (i, d) => { d.credentialStatus[0].statusListCredential = `${base}/status/${issuer2.address}/revocation`; return d; } },
      "statusListCredential của mục revocation không trỏ tới danh sách của đơn vị cấp");
    await red("nosus", "thieu muc suspension", { tweakDoc: (i, d) => { d.credentialStatus = [d.credentialStatus[0]]; return d; } }, "thiếu mục credentialStatus suspension");
    await red("proofval", "proof.proofValue khac hang CSDL", { afterSign: (i, d) => ({ ...d, proof: { type: "Ed25519Signature2020", proofValue: "0".repeat(128) } }) }, "proof.proofValue không khớp chữ ký đã ghi");
    await red("sig", "chu ky bang khoa khac (noi dung ky lai, la Merkle van khop)", { signer: issuer2.acct }, "chữ ký của đơn vị cấp không khớp nội dung văn bằng");
    await red("until-diff", "validUntil lech expires_at", { expiresAt: E1, tweakDoc: (i, d) => { d.validUntil = E2; return d; } }, "validUntil không khớp hạn đã ghi");
    await red("until-null", "validUntil co ma expires_at null", { itemExpiresAt: null, tweakDoc: (i, d) => { d.validUntil = E1; return d; } }, "văn bằng có validUntil nhưng bản ghi không có hạn");
  }

  // --- 121 DI: VC/VP nhung proof Data Integrity qua /verify/share (ban trinh bay phai nhat quan voi hang CSDL) ---
  {
    // vpMode: false = VP cu (khong proof nhung); true = VP DI hop le; object = bien the VP:
    //   { di: true, signer, purpose, pv (proofValue luu o CSDL ghi de), downgrade (doi proof.type thanh loai cu sau khi ky) } | { legacyProof: true } (VP proof NHUNG kieu cu).
    const pbDi = async (o, vpMode = false) => {
      const vo = vpMode === true ? { di: true } : vpMode || {};
      const bt = await makeBatch(issuer, hv, 1, { di: true, ...o });
      const pr = await post(bt, anchor(bt)); track(bt);
      if (pr.status !== 201) return { fail: `cap lo ${pr.status} ${err(pr)}` };
      let vp = { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: hv.did, verifiableCredential: [bt.docs[0]] };
      let proofValue;
      if (vo.di) {
        vp = diSign(vp, hv.did, vo.purpose ?? "authentication", (m) => (vo.signer ?? hv.acct).sign(m).toUint8Array());
        proofValue = vo.pv ?? vp.proof.proofValue;
        if (vo.downgrade) vp.proof = { ...vp.proof, type: "Ed25519Signature2020" };
      } else if (vo.legacyProof) {
        proofValue = hv.acct.sign(new TextEncoder().encode(canonical(vp))).toString();
        vp.proof = { type: "Ed25519Signature2020", proofValue };
      } else { vp.created = new Date().toISOString(); proofValue = hv.acct.sign(new TextEncoder().encode(canonical(vp))).toString(); }
      const res = await call(base, "POST", "/holder/presentations", { vpId: "urn:uuid:" + randomUUID(), verifierDid: null, blob: fakeShareBlob(), vpHash: sha3(vp), proofValue, challenge: null, ttlSeconds: 3600 }, hv.token);
      const token = res.data?.data?.share?.token;
      if (!token) return { fail: `tao VP ${res.status} ${err(res)}` };
      const rp = await call(base, "POST", `/verify/share/${token}`, { vp });
      return { rp, vcId: bt.vcIds[0], step: stepOf(rp, S5b), sig: stepOf(rp, "Chữ ký của người trình bày"), overall: rp.data?.data?.overallValid };
    };
    const g = await pbDi({});
    check(`${side} DI VC nhung proof DataIntegrityProof (VP cu) -> "khop ban neo" xanh, overallValid`, !g.fail && g.step?.passed === true && g.overall === true, g.fail ?? g.step?.detail);
    const gv = await pbDi({}, true);
    check(`${side} DI VP nhung proof authentication (VC moi) -> chu ky nguoi trinh bay xanh, overallValid`, !gv.fail && gv.sig?.passed === true && gv.overall === true, gv.fail ?? JSON.stringify(gv.sig));
    // VP: moi bien the chi doi MOT thu; chu ky nguoi trinh bay phai do dung ly do (nhanh vp verify.go: Chu ky cua nguoi trinh bay).
    const gold = await pbDi({ di: false }, true);
    check(`${side} DI VC CU (hex) + VP DI -> chu ky nguoi trinh bay xanh va "khop ban neo" xanh, overallValid`, !gold.fail && gold.sig?.passed === true && gold.step?.passed === true && gold.overall === true, gold.fail ?? JSON.stringify(gold.sig));
    const gleg = await pbDi({}, { legacyProof: true });
    check(`${side} DI VP co proof NHUNG kieu cu (Ed25519Signature2020, khong phai DI) -> duong cu, chu ky xanh, overallValid`, !gleg.fail && gleg.sig?.passed === true && gleg.overall === true, gleg.fail ?? JSON.stringify(gleg.sig));
    const sigRed = (x, why) => !x.fail && x.sig?.passed === false && x.overall === false && x.sig.detail === why;
    const vpPv = await pbDi({}, { di: true, pv: "z" + "2".repeat(86) });
    check(`${side} DI VP proofValue trong ban trinh bay != proofValue da luu o CSDL -> chu ky nguoi trinh bay DO`, sigRed(vpPv, "proof.proofValue không khớp chữ ký đã ghi"), vpPv.fail ?? JSON.stringify(vpPv.sig));
    const vpKey = await pbDi({}, { di: true, signer: issuer2.acct });
    check(`${side} DI VP ky bang khoa khac -> chu ky nguoi trinh bay DO, ly do chu ky khong khop`, sigRed(vpKey, "Chữ ký Data Integrity không hợp lệ: chữ ký không khớp nội dung"), vpKey.fail ?? JSON.stringify(vpKey.sig));
    const vpPur = await pbDi({}, { di: true, purpose: "assertionMethod" });
    check(`${side} DI VP proofPurpose = assertionMethod (phai la authentication) -> DO, ly do purpose`, sigRed(vpPur, "Chữ ký Data Integrity không hợp lệ: proof.proofPurpose phải là authentication"), vpPur.fail ?? JSON.stringify(vpPur.sig));
    const vpDown = await pbDi({}, { di: true, downgrade: true });
    check(`${side} DI VP ha cap (doi proof.type ve loai cu, giu proofValue DI "z...") -> khong duoc roi ve duong cu: DO`, sigRed(vpDown, "Chữ ký không khớp khoá công khai của holder"), vpDown.fail ?? JSON.stringify(vpDown.sig));
    const bad = await pbDi({ afterSign: (i, d) => ({ ...d, proof: { ...d.proof, proofValue: "z" + d.proof.proofValue.slice(1).split("").reverse().join("") } }) });
    check(`${side} DI proof.proofValue lech hang CSDL -> "khop ban neo" DO, ly do`,
      !bad.fail && bad.step?.passed === false && bad.overall === false && bad.step.detail.includes(` — không đạt: ${bad.vcId}: proof.proofValue không khớp chữ ký đã ghi`), bad.fail ?? bad.step?.detail);
    const vcPur = await pbDi({ diPurpose: "authentication" });
    check(`${side} DI VC proofPurpose = authentication (phai la assertionMethod) -> "khop ban neo" DO, ly do purpose`,
      !vcPur.fail && vcPur.step?.passed === false && vcPur.overall === false && vcPur.step.detail.includes(`${vcPur.vcId}: chữ ký Data Integrity của đơn vị cấp không hợp lệ: proof.proofPurpose phải là assertionMethod`), vcPur.fail ?? vcPur.step?.detail);
    const bsig = await pbDi({ signer: issuer2.acct });
    check(`${side} DI VC ky bang khoa khac -> "khop ban neo" DO, ly do chu ky Data Integrity`,
      !bsig.fail && bsig.step?.passed === false && bsig.overall === false && bsig.step.detail.includes(`${bsig.vcId}: chữ ký Data Integrity của đơn vị cấp không hợp lệ: chữ ký không khớp nội dung`), bsig.fail ?? bsig.step?.detail);
  }

  // --- L-1: /free dung bit "da dung" tren chuoi + regex count ---
  {
    const fx = await actor(base, "issuer", "issuer");
    const fl = getList(fx.address);
    for (let i = 0; i < 65536; i++) fl.used.add(i);           // chi so da dung CHI tren chuoi (anchor, khong co hang CSDL)
    const fcall = (q) => call(base, "GET", `/issuer/status-list/free${q}`, null, fx.token);
    r = rec("free-chain", await fcall("?count=32"));
    const fidx = r.data?.data?.indices ?? [];
    check(`${side} L-1 /free: khong tra chi so dang bat o bit "da dung" tren chuoi (32 chi so, nua dau danh sach da dung chi tren chuoi)`,
      r.status === 200 && fidx.length === 32 && fidx.every((i) => i >= 65536 && !fl.used.has(i)) && r.data.data.used >= 65536, `${r.status} ${JSON.stringify(r.data?.data)?.slice(0, 200)}`);
    for (const q of ["", "0x10", "1e2", "1.5", "-1", "0", "257", " 5", "5 "]) {
      r = rec(`free-q-${q}`, await fcall(`?count=${encodeURIComponent(q)}`));
      check(`${side} M-4 /free?count=${JSON.stringify(q)} -> 400`, r.status === 400, `${r.status} ${err(r)}`);
    }
    r = rec("free-001", await fcall("?count=001"));
    check(`${side} M-4 /free?count=001 -> 200, 1 chi so`, r.status === 200 && r.data?.data?.indices?.length === 1, `${r.status} ${err(r)}`);
    state.failPurposes.add(2);
    r = rec("free-p2fail", await fcall("?count=2"));
    check(`${side} L-1 /free khi view purpose 2 loi -> 502 (khong chon mu)`, sameErr(r, 502, "chỉ số đã dùng"), `${r.status} ${err(r)}`);
    const s2 = await fetchStatus(fx.address, "revocation");
    check(`${side} L-1 purpose 2 loi khong lam hong /status revocation (van 200)`, s2.status === 200, `${s2.status}`);
    state.failPurposes.delete(2);
  }

  // --- M-4: lech TS<->Go da dong ---
  {
    const ck = await makeBatch(issuer, hA, 1);
    const cb = (mut) => { const body = { root: ck.root, vcType: 1, items: structuredClone(ck.items) }; mut(body); return body; };
    r = rec("m4-offset", await call(base, "POST", "/issuer/credentials/check", cb((body) => { body.items[0].expiresAt = "2099-01-01T00:00:00+07:00"; }), issuer.token));
    check(`${side} M-4 expiresAt co offset +07:00 -> 400 (chi nhan Z)`, r.status === 400, `${r.status} ${err(r)}`);
    r = rec("m4-z", await call(base, "POST", "/issuer/credentials/check", cb((body) => { body.items[0].expiresAt = "2099-01-01T00:00:00Z"; }), issuer.token));
    check(`${side} M-4 expiresAt dang Z -> 200`, r.status === 200, `${r.status} ${err(r)}`);
    const raw = JSON.stringify({ root: ck.root, vcType: 1, items: ck.items });
    const rr = await fetch(base + "/issuer/credentials/check", { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + issuer.token }, body: raw + raw });
    (statuses["m4-trailing"] ??= {})[side] = rr.status;
    check(`${side} M-4 than {..}{..} (du lieu thua sau JSON) -> 400`, rr.status === 400, `${rr.status} ${(await rr.text()).slice(0, 120)}`);
    const rr2 = await fetch(base + "/issuer/credentials/check", { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + issuer.token }, body: raw + "  \n" });
    check(`${side} M-4 than JSON + khoang trang cuoi -> 200 (khong chan nham)`, rr2.status === 200, `${rr2.status}`);
    // /stats khi root_count loi -> 502 (khong 0 gia). Dam bao dem 5 giay da het truoc.
    await new Promise((ok) => setTimeout(ok, 5200));
    state.failViews.add("root_count");
    const st = await call(base, "GET", "/stats");
    (statuses["m4-stats"] ??= {})[side] = st.status;
    check(`${side} M-4 /stats khi root_count loi -> 502`, st.status === 502, `${st.status} ${err(st)}`);
    state.failViews.delete("root_count");
    await new Promise((ok) => setTimeout(ok, 5200));
    const st2 = await call(base, "GET", "/stats");
    check(`${side} M-4 /stats khi view tro lai -> 200`, st2.status === 200, `${st2.status} ${err(st2)}`);
  }

  // --- L-2: /status tu hai Host khac nhau: id khac, encodedList nhu nhau ---
  {
    const hi = await actor(base, "issuer", "issuer");
    [5, 9].forEach((i) => getList(hi.address).revoked.add(i));
    const u = new URL(base);
    const getWithHost = (host) => new Promise((ok, fail) => {
      const rq = httpRequest({ host: u.hostname, port: u.port, path: `${u.pathname}/status/${hi.address}/revocation`, headers: { host } }, (res) => {
        let t = ""; res.on("data", (c) => (t += c)); res.on("end", () => ok({ status: res.statusCode, j: JSON.parse(t) }));
      });
      rq.on("error", fail); rq.end();
    });
    const A = await getWithHost("a.example.test:1111"), B = await getWithHost("b.example.test:2222");
    check(`${side} L-2 /status tu hai Host khac nhau trong 5 giay: id theo Host tung yeu cau`, A.status === 200 && B.status === 200
      && A.j.id === `http://a.example.test:1111/api/status/${hi.address}/revocation` && B.j.id === `http://b.example.test:2222/api/status/${hi.address}/revocation` && A.j.id !== B.j.id,
      `${A.j?.id} | ${B.j?.id}`);
    check(`${side} L-2 /status hai Host: encodedList (giai nen) nhu nhau, dung bit thu hoi`, A.status === 200 && B.status === 200
      && decode(A.j).equals(decode(B.j)) && decode(A.j).equals(bitsHex(getList(hi.address).revoked)), "");
  }

  // ===== P4.1: tu khoa DID =====
  state.owners.set(norm(h.address), { did: h.did, cid: cid1, hash: sha3(doc) });
  r = rec("p41-fn", await call(base, "POST", "/did/self-status", { status: "suspended", txHash: tx(h.address, "did_registry::reactivate_own_did", []) }, h.token));
  check(`${side} P4.1 tu khoa bang giao dich reactivate_own_did -> 400`, no(r, "gọi hàm"), `${r.status} ${err(r)}`);
  r = rec("p41-sender", await call(base, "POST", "/did/self-status", { status: "suspended", txHash: tx(other.address, "did_registry::suspend_own_did", []) }, h.token));
  check(`${side} P4.1 tu khoa bang giao dich cua nguoi khac -> 400`, no(r, "Người gửi"), `${r.status} ${err(r)}`);
  const selfLock = tx(h.address, "did_registry::suspend_own_did", []);
  r = rec("p41-ok", await call(base, "POST", "/did/self-status", { status: "suspended", txHash: selfLock }, h.token));
  check(`${side} P4.1 tu khoa DID bang giao dich dung -> 200`, r.status === 200, `${r.status} ${err(r)}`);
  r = rec("p41-open", await call(base, "POST", "/did/self-status", { status: "active", txHash: tx(h.address, "did_registry::reactivate_own_did", []) }, h.token));
  check(`${side} P4.1 tu mo DID -> 200`, r.status === 200, `${r.status} ${err(r)}`);
  r = rec("p41-replay", await call(base, "POST", "/did/self-status", { status: "suspended", txHash: selfLock }, h.token));
  check(`${side} P4.1 phat lai giao dich tu khoa CU sau khi da mo -> 409`, conflictWith(r, "giao dịch đã cũ"), `${r.status} ${err(r)}`);

  // ===== VONG 51: P-1 (loi fullnode o phep kiem quyen -> 502, khong 403 nham, khong dem loi) va
  //       P-2 (admin thu hoi CA LO: POST /admin/batches/:root/revoke + truong `batch`) =====
  // Tien de can doc ky (bai hoc 31): "view tra false" la CAU TRA LOI HOP LE cua chuoi -> 403; "view loi"
  // (HTTP 500, abort, treo) la KHONG DOC DUOC -> 502. Khong bao gio dung 403 cho loi ha tang, va 502 khong duoc
  // dem lai (sau khi fullnode hoi phuc, yeu cau ke tiep phai thanh cong ngay, khong cho het han dem 5 giay).
  {
    const MSG = "Không đọc được quyền trên chuỗi";
    // Dem vai tro 5 giay (ROLE_CACHE_MS) co the con "da qua cua" tu luc dang ky/dang nhap: cho het han de
    // phep kiem THAT SU di qua view (neu khong, phep "view loi" khong cham toi view va tra 200).
    const cold = () => new Promise((ok) => setTimeout(ok, 5300));
    const probe = async (label, key, viewName, mkTarget, mode = "http") => {
      const t = await mkTarget();
      await cold();
      const set = mode === "hang" ? state.hangViews : mode === "abort" ? state.failViews : state.failHttp;
      set.add(viewName);
      let res;
      try { res = rec(`${key}-502`, await t.go()); } finally { set.delete(viewName); }
      check(`${side} P-1 ${label}: fullnode ${mode === "hang" ? "treo" : mode === "abort" ? "abort" : "tra 500"} -> 502 "${MSG}" (khong 403)`, sameErr(res, 502, MSG), `${res.status} ${err(res)}`);
      if (mode === "http") {
        const back = rec(`${key}-back`, await t.go());
        check(`${side} P-1 ${label}: fullnode hoi phuc -> yeu cau ke tiep thanh cong NGAY (loi khong bi dem)`, back.status === (t.okStatus ?? 200), `${back.status} ${err(back)}`);
      }
    };
    const vcA = encodeURIComponent(b3.vcIds[0]);
    const mkAdmin = async () => { const a = await actor(base, "admin", "admin"); return { go: () => call(base, "GET", `/admin/credentials/${vcA}`, null, a.token) }; };
    // /issuer/status-list/free chi can vai tro trong CSDL (khong hoi chuoi) -> dung /issuer/credentials/check (onchain issuer).
    const checkCall = async (a) => { const ck = await makeBatch(a, hA, 1); return () => call(base, "POST", "/issuer/credentials/check", { root: ck.root, vcType: 1, items: structuredClone(ck.items) }, a.token); };
    const mkIssuer = async () => { const a = await actor(base, "issuer", "issuer"); return { go: await checkCall(a) }; };
    await probe("is_active_admin (tuyen admin)", "p1-admin", "is_active_admin", mkAdmin);
    await probe("is_active_issuer (tuyen issuer)", "p1-issuer", "is_active_issuer", mkIssuer);
    await probe("get_root_admin (/admin/authority/root)", "p1-root", "get_root_admin", async () => {
      const a = await actor(base, "admin", "admin"); return { go: () => call(base, "GET", "/admin/authority/root", null, a.token) };
    });
    await probe("has_active_did (/auth/me)", "p1-did", "has_active_did", async () => {
      const a = await actor(base, "holder"); return { go: () => call(base, "GET", "/auth/me", null, a.token) };
    });
    // get_delegator: view tra binh thuong (0x0) -> 403 "khong phai sub-issuer do ban cap"; view loi -> 502.
    const sub = await actor(base, "issuer", "issuer");
    const dl = await actor(base, "issuer", "issuer");
    const subStatus = () => call(base, "POST", `/issuer/sub-issuers/${sub.address}/status`, { status: "suspended", reason: "kiem thu", txHash: rnd() }, dl.token);
    r = rec("p1-deleg-403", await subStatus());
    check(`${side} P-1 get_delegator tra 0x0 (cau tra loi hop le) -> 403 "khong phai sub-issuer do ban cap"`, sameErr(r, 403, "không phải sub-issuer do bạn cấp"), `${r.status} ${err(r)}`);
    state.failHttp.add("get_delegator");
    r = rec("p1-deleg-502", await subStatus());
    state.failHttp.delete("get_delegator");
    check(`${side} P-1 get_delegator: fullnode tra 500 -> 502 "${MSG}" (khong 403 nham)`, sameErr(r, 502, MSG), `${r.status} ${err(r)}`);
    r = rec("p1-deleg-back", await subStatus());
    check(`${side} P-1 get_delegator: hoi phuc -> 403 dung nghia (khong dem loi)`, sameErr(r, 403, "không phải sub-issuer do bạn cấp"), `${r.status} ${err(r)}`);
    // View tra FALSE -> van 403 (khong bi 502 nuot mat).
    // Dang ky duoc (co quyen luc dang ky), roi bi thu hoi tren chuoi -> CSDL con vai tro admin, chuoi noi false.
    const nAdmin = await actor(base, "admin", "admin"); state.admins.delete(norm(nAdmin.address));
    const nIss = await actor(base, "issuer", "issuer"); const nIssGo = await checkCall(nIss); state.issuers.delete(norm(nIss.address));
    await cold();
    r = rec("p1-admin-403", await call(base, "GET", `/admin/credentials/${vcA}`, null, nAdmin.token));
    check(`${side} P-1 is_active_admin tra false -> 403 (khong phai 502)`, sameErr(r, 403, "không phải admin đang hoạt động trên chuỗi"), `${r.status} ${err(r)}`);
    r = rec("p1-issuer-403", await nIssGo());
    check(`${side} P-1 is_active_issuer tra false -> 403 (khong phai 502)`, sameErr(r, 403, "chưa được cấp quyền issuer"), `${r.status} ${err(r)}`);
    // Mat kiem: bao gio loi roi thanh cong cung khong lam hong dem THANH CONG (5 giay): admin da qua cua van qua.
    // Timeout: fullnode treo -> backend het han cho (TS 15 giay, Go 20 giay) -> 502, khong treo mai.
    await probe("is_active_admin (tuyen admin)", "p1-hang", "is_active_admin", mkAdmin, "hang");
  }

  // --- P-1: /verify khi is_active_issuer loi: buoc 6 la CANH BAO -> passed:false + chi tiet moi, van 200 ---
  {
    const S6 = "Đơn vị cấp còn được tin cậy";
    const vb = await makeBatch(issuer, hv, 1);
    r = await post(vb, anchor(vb)); track(vb);
    const sh = await mkShare([vb.docs[0]], [vb.vcIds[0]]);
    const ok0 = rec("p1v-ok", await call(base, "POST", `/verify/share/${sh.token}`, { vp: sh.vp }));
    check(`${side} P-1 /verify binh thuong: buoc 6 passed:true, overallValid:true`, ok0.status === 200 && stepOf(ok0, S6)?.passed === true && ok0.data.data.overallValid === true, `${ok0.status} ${JSON.stringify(stepOf(ok0, S6))}`);
    state.failHttp.add("is_active_issuer");
    const bad = rec("p1v-fail", await call(base, "POST", `/verify/share/${sh.token}`, { vp: sh.vp }));
    state.failHttp.delete("is_active_issuer");
    const s6 = stepOf(bad, S6);
    check(`${side} P-1 /verify khi is_active_issuer loi: 200, buoc 6 passed:false + "Không đọc được quyền của đơn vị cấp trên chuỗi lúc này", advisory`,
      bad.status === 200 && s6?.passed === false && s6?.advisory === true && s6?.detail === "Không đọc được quyền của đơn vị cấp trên chuỗi lúc này", `${bad.status} ${JSON.stringify(s6)}`);
    check(`${side} P-1 /verify khi is_active_issuer loi: overallValid KHONG doi (true), cac buoc khac van xanh`,
      bad.data?.data?.overallValid === true && bad.data.data.checks.filter((c) => !c.advisory).every((c) => c.passed), `${JSON.stringify(bad.data?.data?.checks?.map((c) => [c.name, c.passed]))}`);
    const ok1 = await call(base, "POST", `/verify/share/${sh.token}`, { vp: sh.vp });
    check(`${side} P-1 /verify sau khi hoi phuc: buoc 6 xanh lai ngay (khong dem loi)`, stepOf(ok1, S6)?.passed === true && ok1.data?.data?.overallValid === true, `${JSON.stringify(stepOf(ok1, S6))}`);
  }

  // ===== P-2: POST /admin/batches/:root/revoke =====
  // 92.2 (D1, dac ta 03/12/2026): CHI root thu hoi lo. Nguoi ky/goi thanh cong o day la ROOT (get_root_admin tren fullnode gia tro vao
  // `adm`); admin thuong (`admin`) bi 403 SAU kiem hinh dang (400) va TRUOC 404 / xac minh giao dich. state.root duoc khoi phuc cuoi khoi.
  {
    const adm = await actor(base, "admin", "admin");
    const rootBefore = state.root; state.root = adm.address;
    const rb = await makeBatch(issuer, hv, 2);
    r = await post(rb, anchor(rb)); track(rb);
    const shR = await mkShare([rb.docs[0]], [rb.vcIds[0]]);   // tao VP TRUOC khi thu hoi (sau do bi chan)
    check(`${side} P-2 tien de: cap lo 2 van bang -> 201`, r.status === 201, `${r.status} ${err(r)}`);
    const REASON = "gian lan khoa";
    const url = (root) => `/admin/batches/${root}/revoke`;
    const rv = (root, body, token = adm.token) => call(base, "POST", url(root), body, token);
    const entry = (args, o) => tx(adm.address, "vc_anchor::admin_revoke_root", args, o);
    const good = () => ({ reason: REASON, txHash: rnd() });
    const dbRow = (sql) => execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc", sql]).toString().trim();
    if (DBN === "vnu_trust") throw new Error("tu choi doi CSDL dev vnu_trust");

    const rowsOf = (root) => dbRow(`SELECT coalesce(string_agg(status || ':' || n, ',' ORDER BY status), '') FROM (SELECT status, count(*) n FROM credentials WHERE merkle_root = '${root}' GROUP BY status) t`);
    const auditOf = (root) => dbRow(`SELECT count(*) FROM audit_log WHERE action='vc.revoke_root' AND target='${root}'`);
    // --- D1: admin thuong (khong phai root) ---
    const ROOT_MSG = "root_admin";
    r = rec("d1-admin-shape", await rv("0x1234", good(), admin.token));
    check(`${side} D1 admin thuong + goc sai dinh dang -> 400 (hinh dang dung TRUOC rao root)`, r.status === 400, `${r.status} ${err(r)}`);
    r = rec("d1-admin-extra", await rv(rb.root, { ...good(), extra: 1 }, admin.token));
    check(`${side} D1 admin thuong + truong la -> 400 (hinh dang dung TRUOC rao root)`, r.status === 400, `${r.status} ${err(r)}`);
    r = rec("d1-admin-404", await rv(rnd(), good(), admin.token));
    check(`${side} D1 admin thuong + goc KHONG co trong CSDL + txHash vo nghia -> 403 "${ROOT_MSG}" (rao root dung TRUOC 404 va xac minh giao dich)`, sameErr(r, 403, ROOT_MSG), `${r.status} ${err(r)}`);
    const b3Before = rowsOf(b3.root); // lo b3 da bi doi trang thai tung van bang o cac phep truoc: lay moc THAT, khong gia dinh
    const stale0 = tx(admin.address, "vc_anchor::admin_revoke_root", [rb.root, hexOf(REASON)], { dry: true });
    const callsBefore = state.calls.get("by_hash") ?? 0;
    r = rec("d1-admin-real", await rv(rb.root, { reason: REASON, txHash: stale0 }, admin.token));
    check(`${side} D1 admin thuong + lo CO THAT + giao dich dung hinh dang -> 403 "${ROOT_MSG}" (khong 200)`, sameErr(r, 403, ROOT_MSG), `${r.status} ${err(r)}`);
    check(`${side} D1 rao root dung TRUOC xac minh giao dich: backend KHONG goi by_hash cho yeu cau bi 403`, (state.calls.get("by_hash") ?? 0) === callsBefore, `by_hash ${callsBefore} -> ${state.calls.get("by_hash") ?? 0}`);
    check(`${side} D1 sau cac lan admin thuong bi 403: khong hang credentials nao doi (active:2) va khong audit vc.revoke_root`, rowsOf(rb.root) === "active:2" && auditOf(rb.root) === "0", `${rowsOf(rb.root)} audit=${auditOf(rb.root)}`);
    r = rec("p2-badroot", await rv("0x1234", good()));
    check(`${side} P-2 root sai dinh dang (0x1234) -> 400`, r.status === 400, `${r.status} ${err(r)}`);
    r = rec("p2-noroot", await rv(rnd(), good()));
    check(`${side} P-2 goc khong co trong CSDL -> 404 "Không tìm thấy lô"`, sameErr(r, 404, "Không tìm thấy lô"), `${r.status} ${err(r)}`);
    r = rec("p2-fn", await rv(rb.root, { reason: REASON, txHash: tx(adm.address, "vc_anchor::reissue", [rb.root, "1", "1", short(issuer.address), "1"], { dry: true }) }));
    check(`${side} P-2 giao dich sai ham (reissue) -> 400 "gọi hàm"`, no(r, "gọi hàm"), `${r.status} ${err(r)}`);
    r = rec("p2-sender", await rv(rb.root, { reason: REASON, txHash: tx(other.address, "vc_anchor::admin_revoke_root", [rb.root, hexOf(REASON)], { dry: true }) }));
    check(`${side} P-2 giao dich cua nguoi khac -> 400 "Người gửi"`, no(r, "Người gửi"), `${r.status} ${err(r)}`);
    r = rec("p2-argroot", await rv(rb.root, { reason: REASON, txHash: entry([rnd(), hexOf(REASON)], { dry: true }) }));
    check(`${side} P-2 giao dich thu hoi goc KHAC -> 400 "Tham số thứ 1"`, no(r, "Tham số thứ 1"), `${r.status} ${err(r)}`);
    r = rec("p2-argreason", await rv(rb.root, { reason: REASON, txHash: entry([rb.root, hexOf("ly do khac")], { dry: true }) }));
    check(`${side} P-2 giao dich ly do KHAC ly do khai -> 400 "Tham số thứ 2"`, no(r, "Tham số thứ 2"), `${r.status} ${err(r)}`);
    r = rec("p2-noev", await rv(rb.root, { reason: REASON, txHash: entry([rb.root, hexOf(REASON)], { dry: true, events: [] }) }));
    check(`${side} P-2 giao dich khong phat RootRevokedEvent -> 400`, no(r, "RootRevokedEvent"), `${r.status} ${err(r)}`);
    r = rec("p2-evroot", await rv(rb.root, { reason: REASON, txHash: entry([rb.root, hexOf(REASON)], { dry: true, events: [ev("RootRevokedEvent", "vc_anchor", { root: rnd(), issuer: short(issuer.address), by: short(adm.address), reason: hexOf(REASON), at: "0" })] }) }));
    check(`${side} P-2 su kien RootRevokedEvent cua goc KHAC -> 400 "Gốc Merkle không khớp sự kiện"`, no(r, "Gốc Merkle không khớp sự kiện"), `${r.status} ${err(r)}`);
    // V2: giao dich dung hinh dang nhung chuoi CHUA thu hoi (dry khong ap he qua) -> 409.
    const stale = entry([rb.root, hexOf(REASON)], { dry: true });
    r = rec("p2-stale", await rv(rb.root, { reason: REASON, txHash: stale }));
    check(`${side} P-2 V2: chuoi chua thu hoi goc -> 409 "chưa bị thu hồi"`, conflictWith(r, "chưa bị thu hồi"), `${r.status} ${err(r)}`);
    state.failViews.add("get_root");
    r = rec("p2-getroot-fail", await rv(rb.root, { reason: REASON, txHash: stale }));
    state.failViews.delete("get_root");
    check(`${side} P-2 get_root loi -> 502 "Không đọc được gốc Merkle" (khong 409/400)`, sameErr(r, 502, "Không đọc được gốc Merkle"), `${r.status} ${err(r)}`);
    r = rec("p2-extra", await rv(rb.root, { ...good(), extra: 1 }));
    check(`${side} P-2 truong la trong than -> 400`, r.status === 400, `${r.status} ${err(r)}`);
    r = rec("p2-long", await rv(rb.root, { reason: "x".repeat(65), txHash: rnd() }));
    check(`${side} P-2 ly do 65 byte -> 400`, r.status === 400 && /64|reason|lý do/i.test(err(r) + JSON.stringify(r.data)), `${r.status} ${err(r)}`);
    r = rec("p2-notadmin", await rv(rb.root, good(), h.token));
    check(`${side} P-2 holder goi tuyen admin -> 403`, r.status === 403, `${r.status} ${err(r)}`);
    // Chua co hang audit nao cho goc nay (moi ca loi o tren khong duoc ghi).
    check(`${side} P-2 cac ca loi KHONG ghi audit vc.revoke_root`, dbRow(`SELECT count(*) FROM audit_log WHERE action='vc.revoke_root' AND target='${rb.root}'`) === "0");
    // D2: giao dich hong / sai nguoi gui / chua thu hoi tren chuoi => KHONG hang credentials nao doi.
    check(`${side} D2 moi ca loi o tren (giao dich sai ham/nguoi gui/tham so/su kien/chuoi chua thu hoi/get_root loi) KHONG doi hang nao: rows van active:2`, rowsOf(rb.root) === "active:2", rowsOf(rb.root));
    // Truoc khi thu hoi: batch.revoked === false.
    const vcOf = (b, i = 0) => encodeURIComponent(b.vcIds[i]);
    r = rec("p2-batch-before", await call(base, "GET", `/admin/credentials/${vcOf(rb)}`, null, adm.token));
    check(`${side} P-2 GET /admin/credentials/:vcId batch truoc thu hoi = {root, count:2, revoked:false, revokedAt:null}`,
      r.status === 200 && r.data?.data?.batch?.root === rb.root && r.data.data.batch.count === 2 && r.data.data.batch.revoked === false && r.data.data.batch.revokedAt === null, JSON.stringify(r.data?.data?.batch));
    // Thanh cong.
    const okTx = entry([rb.root, hexOf(REASON)]);
    r = rec("p2-ok", await rv(rb.root, { reason: REASON, txHash: okTx }));
    check(`${side} P-2 thu hoi lo bang giao dich + su kien + chuoi dung -> 200 {root, revoked:true, count:2}`,
      r.status === 200 && r.data?.data?.root === rb.root && r.data.data.revoked === true && r.data.data.count === 2, `${r.status} ${err(r)} ${JSON.stringify(r.data?.data)}`);
    check(`${side} P-2 audit vc.revoke_root ghi dung 1 hang cho goc nay`, dbRow(`SELECT count(*) FROM audit_log WHERE action='vc.revoke_root' AND target='${rb.root}'`) === "1");
    // D2 (dac ta 03/12/2026): thu hoi goc da xac minh => UPDATE credentials SET status='revoked' moi hang cung merkle_root; goc khac khong doi.
    check(`${side} D2 thu hoi goc xong: MOI hang cung merkle_root co status='revoked' (revoked:2)`, rowsOf(rb.root) === "revoked:2", rowsOf(rb.root));
    check(`${side} D2 hang cua goc KHAC khong doi: lo b3 giu nguyen so hang theo trang thai nhu truoc (${b3Before})`, b3Before !== "" && rowsOf(b3.root) === b3Before, `${b3Before} -> ${rowsOf(b3.root)}`);
    // Tien de cua D2: chuoi gia (co trang thai) that su lat bit moi chi so cua lo -- ky vong lay tu CHINH nut gia, doi chieu doc lap voi backend.
    check(`${side} D2 tien de: nut gia da lat bit thu hoi cua ca ${rb.indices.length} chi so cua lo (get_status_list purpose 0)`, rb.indices.every((i) => getList(issuer.address).revoked.has(i)), JSON.stringify([...getList(issuer.address).revoked].filter((i) => rb.indices.includes(i))));
    r = rec("p2-again", await rv(rb.root, { reason: REASON, txHash: okTx }));
    check(`${side} D2 thu hoi lai cung goc bang cung giao dich: khong hang nao doi them (van revoked:2)`, rowsOf(rb.root) === "revoked:2", `${r.status} ${rowsOf(rb.root)}`);
    r = rec("p2-batch-after", await call(base, "GET", `/admin/credentials/${vcOf(rb, 1)}`, null, adm.token));
    check(`${side} P-2 batch sau thu hoi: revoked:true, count:2 (ca hai van bang cua lo)`,
      r.status === 200 && r.data?.data?.batch?.revoked === true && r.data.data.batch.count === 2, JSON.stringify(r.data?.data?.batch));
    // batch cua lo chua thu hoi (b3, 3 van bang).
    r = rec("p2-batch-b3", await call(base, "GET", `/admin/credentials/${vcOf(b3, 2)}`, null, adm.token));
    check(`${side} P-2 batch cua lo khac (b3): count:3, revoked:false`, r.status === 200 && r.data?.data?.batch?.count === 3 && r.data.data.batch.revoked === false, JSON.stringify(r.data?.data?.batch));
    // View loi -> batch.revoked null (KHONG phai false), van 200.
    state.failViews.add("get_root");
    r = rec("p2-batch-viewfail", await call(base, "GET", `/admin/credentials/${vcOf(rb)}`, null, adm.token));
    state.failViews.delete("get_root");
    check(`${side} P-2 batch khi get_root loi: 200, revoked:null, revokedAt:null (khong noi doi la false)`,
      r.status === 200 && r.data?.data?.batch?.revoked === null && r.data.data.batch.revokedAt === null && r.data.data.batch.root === rb.root, `${r.status} ${JSON.stringify(r.data?.data?.batch)}`);
    // Hang khong co merkle_root -> batch null.
    const nb0 = await makeBatch(issuer, hA, 1);
    r = await post(nb0, anchor(nb0)); track(nb0);
    dbRow(`UPDATE credentials SET merkle_root = NULL WHERE vc_id = '${nb0.vcIds[0]}'`);
    r = rec("p2-batch-null", await call(base, "GET", `/admin/credentials/${vcOf(nb0)}`, null, adm.token));
    check(`${side} P-2 hang khong co merkle_root -> batch === null`, r.status === 200 && r.data?.data?.batch === null, `${r.status} ${JSON.stringify(r.data?.data?.batch)}`);
    // /verify sau thu hoi lo: status revoked.
    r = rec("p2-verify-pre", { status: shR.res.status });
    check(`${side} P-2 tien de: tao VP cho van bang cua lo truoc thu hoi -> 201`, shR.res.status === 201 && !!shR.token, `${shR.res.status} ${err(shR.res)}`);
    const rr = rec("p2-verify", await call(base, "POST", `/verify/share/${shR.token}`, { vp: shR.vp }));
    check(`${side} P-2 /verify van bang thuoc lo da thu hoi -> status revoked, buoc "con hieu luc" do, overallValid false`,
      stepOf(rr, S5)?.passed === false && rr.data?.data?.credentials?.[0]?.status === "revoked" && rr.data.data.overallValid === false, `${rr.status} ${JSON.stringify(rr.data?.data?.credentials)}`);
    state.root = rootBefore;
  }

  // ===== 92.2 D1: chuyen DID sang "revoked" CHI root (admin_revoke_did); suspended/active van cho admin =====
  {
    const dbq = (sql) => execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc", sql]).toString().trim();
    if (DBN === "vnu_trust") throw new Error("tu choi doi CSDL dev vnu_trust");
    const rootBefore = state.root;
    const rt = await actor(base, "admin", "admin"); state.root = rt.address;
    const mkTarget = async () => {
      const t = await actor(base, "holder"); state.owners.set(norm(t.address), { did: t.did, cid: cidOf(), hash: sha3({ id: t.did }) });
      return t;
    };
    const stat = (t, st, txHash, token) => call(base, "POST", `/admin/dids/${t.address}/status`, { status: st, reason: "kiem duyet", txHash }, token);
    const mod = (who, fn, t) => tx(who.address, fn, [short(t.address), hexOf("kiem duyet")]);
    const ROOT_MSG = "root_admin";
    const t1 = await mkTarget();
    r = rec("d1d-shape", await stat(t1, "xoa", rnd(), admin.token));
    check(`${side} D1 DID: trang thai la ("xoa") voi admin thuong -> 400 (hinh dang TRUOC rao root)`, r.status === 400, `${r.status} ${err(r)}`);
    r = rec("d1d-admin-garbage", await stat(t1, "revoked", rnd(), admin.token));
    check(`${side} D1 DID: admin thuong chuyen DID sang revoked + txHash vo nghia -> 403 "${ROOT_MSG}" (TRUOC xac minh giao dich)`, sameErr(r, 403, ROOT_MSG), `${r.status} ${err(r)}`);
    // 92.8: giao dich cua admin THUONG tren chuoi that se ABORT (assertRoot) nen khong de lai he qua; mock phai khong ap (dry),
    // neu khong phep "trang thai DID khong doi" do vi chinh tien de cua test (ownerStatus=3), khong phai vi backend.
    const goodAdminTx = tx(admin.address, "authority::admin_revoke_did", [short(t1.address), hexOf("kiem duyet")], { dry: true });
    r = rec("d1d-admin-real", await stat(t1, "revoked", goodAdminTx, admin.token));
    check(`${side} D1 DID: admin thuong + giao dich admin_revoke_did dung hinh dang -> 403 "${ROOT_MSG}" (khong 200)`, sameErr(r, 403, ROOT_MSG), `${r.status} ${err(r)}`);
    check(`${side} D1 DID: sau cac lan admin thuong bi 403 trang thai DID tren fullnode gia khong doi (active) va khong audit did.revoke cho muc tieu`, (state.ownerStatus.get(norm(t1.address)) ?? 1) === 1 && dbq(`SELECT count(*) FROM audit_log WHERE target = '${t1.address}' AND action LIKE 'did.%'`) === "0", `${state.ownerStatus.get(norm(t1.address))}`);
    // suspended / active van cho admin thuong.
    r = rec("d1d-suspend", await stat(t1, "suspended", mod(admin, "authority::admin_suspend_did", t1), admin.token));
    check(`${side} D1 DID: admin thuong van khoa (suspended) DID duoc -> 200`, r.status === 200, `${r.status} ${err(r)}`);
    r = rec("d1d-active", await stat(t1, "active", mod(admin, "authority::admin_reactivate_did", t1), admin.token));
    check(`${side} D1 DID: admin thuong van mo (active) DID duoc -> 200`, r.status === 200, `${r.status} ${err(r)}`);
    // root chuyen sang revoked duoc (muc tieu RIENG, de ket qua khong bi che boi lan admin thuong o tren khi ma san pham chua doi).
    const t2 = await mkTarget();
    r = rec("d1d-root", await stat(t2, "revoked", mod(rt, "authority::admin_revoke_did", t2), rt.token));
    check(`${side} D1 DID: root chuyen DID sang revoked bang giao dich dung -> 200`, r.status === 200, `${r.status} ${err(r)}`);
    check(`${side} D1 DID: sau khi root thu hoi, nut gia ghi DID = revoked (status 3)`, state.ownerStatus.get(norm(t2.address)) === 3, String(state.ownerStatus.get(norm(t2.address))));
    state.root = rootBefore;
  }

  // ===== VONG 52: P-3 -- fullnode cong khai gioi han toc do (429/503) =====
  // Tien de can doc ky (bai hoc 31): CHI yeu cau DOC duoc thu lai (toi da 3 loi goi TONG, cho 300/900 ms
  // hoac Retry-After chan 2 s, tong cho <= 3 s); 400/404 la cau tra loi that cua chuoi -> KHONG thu lai
  // (1 loi goi). Hai backend phai cung hanh vi. Dem loi goi do CHINH fullnode gia dem (state.calls), khong
  // phai do backend tu bao. Backend khong gui POST /transactions (giao dich do trinh duyet gui) nen khong co
  // duong ghi nao de kiem "khong thu lai ghi" o day -- rao nay chi la hang `retryable()` o hai client.
  {
    const S6 = "Đơn vị cấp còn được tin cậy";
    const vb = await makeBatch(issuer, hv, 1);
    r = await post(vb, anchor(vb)); track(vb);
    const sh = await mkShare([vb.docs[0]], [vb.vcIds[0]]);
    const ver = () => call(base, "POST", `/verify/share/${sh.token}`, { vp: sh.vp });
    const timed = async (fn) => { const t0 = performance.now(); const res = await fn(); return { res, ms: Math.round(performance.now() - t0) }; }; // performance.now(): don dieu, khong lui nhu dong ho tuong
    const rule = (key, status, n, retryAfter) => state.rl.set(key, { left: n, status, retryAfter });
    const calls = (key) => state.calls.get(key) ?? 0;
    const fresh = () => { state.rl.clear(); state.calls.clear(); state.stamps = []; };
    // Do thoi gian cho bang MOC DEN cua chinh fullnode gia (khoang cach giua cac loi goi), khong bang tong thoi gian
    // yeu cau: tong con cong them do tre ngau nhien cua may (da thay +1,4 s ngau nhien tren Go, gap thuc van dung).
    const gapSum = (key) => { const t0 = (state.stamps ?? []).filter((x) => x[0] === key).map((x) => x[1]); return t0.length > 1 ? t0.at(-1) - t0[0] : 0; };
    const gaps = (key) => { const t0 = (state.stamps ?? []).filter((x) => x[0] === key).map((x) => x[1]); return t0.slice(1).map((x, i) => x - t0[i]).join("+"); };
    const nm = (x) => String(x).replace(/^\s+/, "");
    // Do thoi gian cho: neu khoang cach vuot can tren (mot so lan Go dung ~1,5 s ngau nhien giua hai loi goi, chua ro
    // nguyen nhan, TS khong bi), thu lai TOI DA 3 lan. Mot lo hong that (cho 4 s thay vi 3 s) vuot can tren ca 3 lan nen
    // van do; chi do tre ngau nhien cua moi truong moi qua duoc o lan thu 2-3. So lan thu duoc in ra.
    let attemptsUsed = 1;
    const timedBound = async (status, n, retryAfter, maxGap) => {
      let out;
      for (attemptsUsed = 1; attemptsUsed <= 3; attemptsUsed++) {
        fresh(); rule("is_active_issuer", status, n, retryAfter);
        out = await timed(ver);
        if (gapSum("is_active_issuer") <= maxGap) break;
        console.log(`  INFO  ${side} lan ${attemptsUsed}: khoang cach ${gapSum("is_active_issuer")} ms > ${maxGap} (${gaps("is_active_issuer")}), thu lai`);
      }
      attemptsUsed = Math.min(attemptsUsed, 3);
      return out;
    };
    check(`${side} P-3 tien de: cap lo + tao VP -> 201`, r.status === 201 && !!sh.token, `${r.status} ${sh.res.status}`);

    fresh();
    const b0 = await timed(ver); rec("p3-base", b0.res);
    const nIss = calls("is_active_issuer"), nSl = calls("get_status_list");
    check(`${side} P-3 moc: khong gioi han -> 200 overallValid, ${nIss} loi goi is_active_issuer, ${nSl} get_status_list (${b0.ms} ms)`,
      b0.res.status === 200 && b0.res.data?.data?.overallValid === true && nIss >= 1 && nSl >= 1, `${b0.res.status} ${nIss} ${nSl}`);

    // 1) 429 x2 roi OK -> xanh, dung nIss+2 loi goi
    let t = await timedBound(429, 2, undefined, 2500); rec("p3-429x2", t.res);
    check(`${side} P-3 is_active_issuer 429 x2 roi OK: /verify xanh, buoc 6 passed, DUNG ${nIss + 2} loi goi view do (la ${calls("is_active_issuer")}), cho ${gapSum("is_active_issuer")} ms giua loi goi dau va cuoi`,
      t.res.status === 200 && t.res.data?.data?.overallValid === true && stepOf(t.res, S6)?.passed === true && calls("is_active_issuer") === nIss + 2 && gapSum("is_active_issuer") >= 1000 && gapSum("is_active_issuer") <= 2500,
      `${t.res.status} ${calls("is_active_issuer")} ${JSON.stringify(stepOf(t.res, S6))}`);

    // 2) luon 429 -> dung 3 * nIss loi goi, buoc 6 canh bao "khong doc duoc"
    t = await timedBound(429, Infinity, undefined, 2500); rec("p3-429always-s6", t.res);
    const s6 = stepOf(t.res, S6);
    check(`${side} P-3 is_active_issuer LUON 429: dung ${3 * nIss} loi goi (la ${calls("is_active_issuer")}), buoc 6 advisory "Không đọc được", /verify van 200 (${t.ms} ms)`,
      t.res.status === 200 && calls("is_active_issuer") === 3 * nIss && s6?.passed === false && s6?.advisory === true && String(s6?.detail).includes("Không đọc được") && t.res.data?.data?.overallValid === true,
      `${t.res.status} ${calls("is_active_issuer")} ${JSON.stringify(s6)}`);
    check(`${side} P-3 luon 429: tong cho 300+900 ms (+jitter) -> ${gapSum("is_active_issuer")} ms giua loi goi dau va cuoi, nam trong [1100, 2500]`, gapSum("is_active_issuer") >= 1100 && gapSum("is_active_issuer") <= 2500, `${gapSum("is_active_issuer")}`);

    // 3) get_status_list luon 429 -> unknown
    fresh(); rule("get_status_list", 429, Infinity);
    t = await timed(ver); rec("p3-429always-sl", t.res);
    const cSl = calls("get_status_list");
    check(`${side} P-3 get_status_list LUON 429: trang thai "unknown", buoc "con hieu luc" DO, moi loi goi bi thu DUNG 3 lan (${cSl} loi goi, boi cua 3, <= ${3 * nSl})`,
      t.res.data?.data?.credentials?.[0]?.status === "unknown" && stepOf(t.res, S5)?.passed === false && t.res.data?.data?.overallValid === false && cSl >= 3 && cSl % 3 === 0 && cSl <= 3 * nSl,
      `${t.res.status} ${cSl} ${JSON.stringify(t.res.data?.data?.credentials)}`);

    // 4) phep kiem quyen (is_active_admin) luon 429 -> 502 dung thong diep, dung 3 loi goi; hoi phuc ngay
    {
      const a = await actor(base, "admin", "admin");
      const vcA = encodeURIComponent(b3.vcIds[0]);
      const go = () => call(base, "GET", `/admin/credentials/${vcA}`, null, a.token);
      await new Promise((ok) => setTimeout(ok, 5300)); // het dem vai tro 5 giay -> phep kiem THAT SU di qua view
      fresh(); rule("is_active_admin", 429, Infinity);
      t = await timed(go); rec("p3-admin-502", t.res);
      check(`${side} P-3 is_active_admin LUON 429: 502 "Không đọc được quyền trên chuỗi, thử lại sau" (khong 403), DUNG 3 loi goi (la ${calls("is_active_admin")}), ${t.ms} ms`,
        t.res.status === 502 && err(t.res).includes("Không đọc được quyền trên chuỗi, thử lại sau") && calls("is_active_admin") === 3, `${t.res.status} ${err(t.res)} ${calls("is_active_admin")}`);
      fresh();
      const back = rec("p3-admin-back", await go());
      check(`${side} P-3 sau khi het gioi han: yeu cau ke tiep 200 NGAY (loi 429 khong bi dem)`, back.status === 200, `${back.status} ${err(back)}`);
    }

    // 5) Retry-After: 10 -> cho chan 2 s roi thu lai
    t = await timedBound(429, 1, 10, 2300); rec("p3-ra10", t.res);
    check(`${side} P-3 Retry-After: 10 x1: cho chan ~2 s (khong 10 s), 2 loi goi tuong ung, xanh (${gapSum("is_active_issuer")} ms giua loi goi dau va cuoi)`,
      t.res.status === 200 && stepOf(t.res, S6)?.passed === true && calls("is_active_issuer") === nIss + 1 && (console.log(`  INFO  khoang cach giua cac loi goi view (ms): ${gaps("is_active_issuer")}`), true) && gapSum("is_active_issuer") >= 1900 && gapSum("is_active_issuer") <= 3300, `${t.res.status} ${calls("is_active_issuer")} ${gapSum("is_active_issuer")}`);
    t = await timedBound(429, 2, 10, 3300); rec("p3-ra10x2", t.res);
    check(`${side} P-3 Retry-After: 10 x2: tong cho bi chan 3 s (2 s + 1 s), van thu lan 3 va xanh (${gapSum("is_active_issuer")} ms giua loi goi dau va cuoi)`,
      t.res.status === 200 && stepOf(t.res, S6)?.passed === true && calls("is_active_issuer") === nIss + 2 && (console.log(`  INFO  khoang cach giua cac loi goi view (ms): ${gaps("is_active_issuer")}`), true) && gapSum("is_active_issuer") >= 2800 && gapSum("is_active_issuer") <= 3400, `${t.res.status} ${calls("is_active_issuer")} ${gapSum("is_active_issuer")}`);

    // 6) 503 -> thu lai
    fresh(); rule("is_active_issuer", 503, 1);
    t = await timed(ver); rec("p3-503", t.res);
    check(`${side} P-3 is_active_issuer 503 x1 roi OK: thu lai, xanh, ${nIss + 1} loi goi (la ${calls("is_active_issuer")})`,
      t.res.status === 200 && stepOf(t.res, S6)?.passed === true && calls("is_active_issuer") === nIss + 1, `${t.res.status} ${calls("is_active_issuer")}`);

    // 7) 400 / 404 -> KHONG thu lai (dung nIss loi goi)
    fresh(); state.failViews.add("is_active_issuer");
    t = await timed(ver); state.failViews.delete("is_active_issuer"); rec("p3-400", t.res);
    check(`${side} P-3 is_active_issuer tra 400 (abort): KHONG thu lai, dung ${nIss} loi goi (la ${calls("is_active_issuer")})`, calls("is_active_issuer") === nIss && gapSum("is_active_issuer") === 0, `${calls("is_active_issuer")}`);
    fresh(); rule("is_active_issuer", 404, Infinity);
    t = await timed(ver); rec("p3-404", t.res);
    check(`${side} P-3 is_active_issuer tra 404: KHONG thu lai, dung ${nIss} loi goi (la ${calls("is_active_issuer")})`, calls("is_active_issuer") === nIss && gapSum("is_active_issuer") === 0, `${calls("is_active_issuer")}`);
    fresh(); rule("is_active_issuer", 500, Infinity);
    t = await timed(ver); rec("p3-500", t.res);
    check(`${side} P-3 is_active_issuer tra 500: KHONG thu lai (chi 429/503 + loi mang tam), dung ${nIss} loi goi (la ${calls("is_active_issuer")})`, calls("is_active_issuer") === nIss && gapSum("is_active_issuer") === 0, `${calls("is_active_issuer")}`);

    // 8) by_hash: 404 -> "khong tim thay giao dich" NGAY (1 loi goi); 429 x2 roi OK -> 201; luon 429 -> 502 sau 3 loi goi
    {
      const n = await actor(base, "holder");
      const ndoc = didDoc(n.did, n.acct.publicKey.toUint8Array());
      const ncid = cidOf();
      const nsave = (txHash) => call(base, "POST", "/did/save", { did: n.did, documentCid: ncid, documentHash: sha3(ndoc), docJson: ndoc, txHash }, n.token);
      fresh();
      t = await timed(() => nsave(rnd())); rec("p3-bh404", t.res);
      check(`${side} P-3 by_hash 404: "Không tìm thấy giao dịch" NGAY, DUNG 1 loi goi (la ${calls("by_hash")}), ${t.ms} ms`,
        t.res.status === 400 && err(t.res).includes("Không tìm thấy giao dịch") && calls("by_hash") === 1 && t.ms < 700, `${t.res.status} ${err(t.res)} ${calls("by_hash")}`);
      fresh(); rule("by_hash", 429, Infinity);
      t = await timed(() => nsave(rnd())); rec("p3-bh429", t.res);
      // Ghi chu: getTransaction (TS va Go) nuot MOI loi cua by_hash thanh null -> "khong tim thay giao dich", ke ca 429
      // da het luot thu. Day la hanh vi co san (an toan: tu choi), KHONG thuoc dac ta P-3 -> chi kiem: bi tu choi + dung 3 loi goi.
      check(`${side} P-3 by_hash LUON 429: giao dich bi TU CHOI (khong 2xx), DUNG 3 loi goi (la ${calls("by_hash")})`,
        t.res.status >= 400 && calls("by_hash") === 3, `${t.res.status} ${err(t.res)} ${calls("by_hash")}`);
      const nargs = [hexOf(n.did), hexOf(ncid), sha3(ndoc)];
      const ntx = tx(n.address, "did_registry::register_did", nargs);
      state.dids.set(hexOf(n.did).toLowerCase(), { cid: ncid, hash: sha3(ndoc) });
      fresh(); rule("by_hash", 429, 2);
      t = await timed(() => nsave(ntx)); rec("p3-bh429x2", t.res);
      check(`${side} P-3 by_hash 429 x2 roi OK: /did/save 201, DUNG 3 loi goi (la ${calls("by_hash")})`, t.res.status === 201 && calls("by_hash") === 3, `${t.res.status} ${err(t.res)} ${calls("by_hash")}`);
    }

    // 9) dong thoi: xac minh VP nhieu VC / nhieu issuer, moi view tre 80 ms de cac loi goi chong len nhau
    {
      const iss2 = await actor(base, "issuer", "issuer");
      const bigA = await makeBatch(issuer, hv, 6); r = await post(bigA, anchor(bigA)); track(bigA);
      const bigB = await makeBatch(iss2, hv, 6);   const rB = await post(bigB, anchor(bigB));
      const docs = [...bigA.docs, ...bigB.docs], ids = [...bigA.vcIds, ...bigB.vcIds];
      const big = await mkShare(docs, ids);
      check(`${side} P-3 tien de: 12 van bang / 2 issuer cap + tao VP -> 201`, r.status === 201 && rB.status === 201 && !!big.token, `${r.status} ${rB.status} ${big.res.status}`);
      fresh(); state.viewDelay = 80; state.maxInflight = 0;
      t = await timed(() => call(base, "POST", `/verify/share/${big.token}`, { vp: big.vp }));
      state.viewDelay = 0; rec("p3-conc", t.res);
      const total = [...state.calls.values()].reduce((x, y) => x + y, 0);
      console.log(`  INFO  ${side} P-3 dong thoi toi da toi fullnode gia khi xac minh VP 12 VC / 2 issuer: ${state.maxInflight} (tong ${total} loi goi view, ${t.ms} ms)`);
      check(`${side} P-3 VP 12 VC / 2 issuer: 200 overallValid${side === "Go" ? ", dong thoi toi fullnode <= 4 (do duoc " + state.maxInflight + ")" : " (TS khong gioi han, chi ghi nhan so do " + state.maxInflight + ")"}`,
        t.res.status === 200 && t.res.data?.data?.overallValid === true && (side !== "Go" || state.maxInflight <= 4), `${t.res.status} max=${state.maxInflight}`);
      // Go: de mutation "cap 64" do duoc, can chung minh tai nay THUC SU can >4 neu khong co rao
      if (side === "Go") check(`${side} P-3 Go co hon 1 loi goi dong thoi (tai nay khong tam thuong): max >= 2`, state.maxInflight >= 2, `${state.maxInflight}`);
      // Nhieu yeu cau /verify DONG THOI: moi yeu cau tu gioi han 4 view, nen chi semaphore CHUNG cua client Go
      // moi chan duoc tong dong thoi (6 yeu cau x 4 = 24 neu khong co rao).
      fresh(); state.viewDelay = 80; state.maxInflight = 0;
      const many = await timed(() => Promise.all(Array.from({ length: 6 }, () => call(base, "POST", `/verify/share/${big.token}`, { vp: big.vp }))));
      state.viewDelay = 0;
      const allOk = many.res.every((x) => x.status === 200 && x.data?.data?.overallValid === true);
      console.log(`  INFO  ${side} P-3 6 yeu cau /verify dong thoi (12 VC): dong thoi toi da toi fullnode gia = ${state.maxInflight} (${many.ms} ms)`);
      check(`${side} P-3 6 /verify dong thoi: tat ca 200 overallValid${side === "Go" ? ", dong thoi toi fullnode <= 4 (do duoc " + state.maxInflight + ")" : " (TS khong gioi han, chi ghi nhan so do " + state.maxInflight + ")"}`,
        allOk && (side !== "Go" || state.maxInflight <= 4), `${many.res.map((x) => x.status)} max=${state.maxInflight}`);
      if (side === "Go") check(`${side} P-3 Go: 6 /verify dong thoi that su tao tai > 4 neu khong co rao (tai tong so loi goi >= 24): ${[...state.calls.values()].reduce((x, y) => x + y, 0)}`,
        [...state.calls.values()].reduce((x, y) => x + y, 0) >= 24);
      state.calls.clear();
    }
    state.rl.clear();
  }

  // ===== Vong 143 (09/12/2026): xem theo lo (dem loi goi chuoi), kich hoat lai theo lo, han uy quyen cua don vi =====
  // Dac ta .run/143/SPEC.md B2, B3, B5. Moi ca phai DO tren ma cu (tuyen /issuer/batches chua co => 404; action reinstate => 400).
  {
    const dbq = (q) => {
      if (DBN === "vnu_trust") throw new Error("tu choi doi CSDL dev vnu_trust");
      return execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc", q]).toString().trim();
    };
    const r1 = await actor(base, "issuer", "issuer");
    const nowMs = Date.now();
    const atMs = (msAgo) => (body) => body.items.forEach((it, i) => { it.issuedAt = new Date(nowMs - msAgo + i * 1000).toISOString(); });
    const mkB = async (n, msAgo) => { const bb = await makeBatch(r1, hA, n); const rr = await post(bb, anchor(bb), atMs(msAgo)); if (rr.status !== 201) throw new Error(`R143 cap lo ${n} loi ${rr.status}: ${err(rr)}`); track(bb); return bb; };
    // --- B2: ba lo voi trang thai TREN CHUOI khac nhau ---
    const L1 = await mkB(4, 3 * 3600e3), L2 = await mkB(1, 2 * 3600e3), L3 = await mkB(1, 1 * 3600e3);
    getList(r1.address).suspended.add(L1.indices[1]);                  // L1[1]: bit tam ngung tren chuoi (CSDL van 'active')
    getList(r1.address).revoked.add(L1.indices[2]);                    // L1[2]: bit thu hoi tren chuoi
    dbq(`UPDATE credentials SET expires_at = now() - interval '1 hour' WHERE vc_id = '${L1.vcIds[3]}'`); // L1[3]: het han (theo CSDL)
    state.roots.get(L2.root).revoked = true;                           // L2: goc bi admin thu hoi tren chuoi
    // B2' (dac ta doi sau 143.9, do fullnode that: 2 + N loi goi, 4-9 s cho 10-20 lo): danh sach LO chi doc dai bit, KHONG goi get_root.
    // Hop dong that lat bit thu hoi moi chi so khi admin_revoke_root (vc_anchor.move:209 -> revoke_batch_for_root), nen bit du;
    // fake-chain (admin_revoke_root o tren) mo phong dung hang vi nay, vay L2 phai co bit thu hoi nhu chuoi that.
    for (const i of state.roots.get(L2.root).indices ?? []) getList(r1.address).revoked.add(i);
    const cnts = (it) => JSON.stringify([it?.counts?.active, it?.counts?.suspended, it?.counts?.expired, it?.counts?.revoked, it?.counts?.unknown]);
    const calls = (k) => state.calls.get(k) ?? 0;
    const fresh143 = () => { state.rl.clear(); state.calls.clear(); };
    const bget = (path, tok = r1.token) => call(base, "GET", path, null, tok);

    fresh143();
    let pg = await bget("/issuer/batches?limit=2&offset=0");
    let its = pg.data?.data?.items ?? [];
    check(`${side} R143 B2 /issuer/batches limit=2: 200, 2 muc = [L3, L2] (moi nhat truoc), total 3`, pg.status === 200 && JSON.stringify(its.map((x) => x.merkleRoot)) === JSON.stringify([L3.root, L2.root]) && pg.data.data.total === 3, `${pg.status} ${err(pg)} ${its.length}`);
    check(`${side} R143 B2 counts theo CHUOI: L3 active 1; L2 (goc bi thu hoi) revoked 1`, cnts(its[0]) === "[1,0,0,0,0]" && cnts(its[1]) === "[0,0,0,1,0]", `${cnts(its[0])} ${cnts(its[1])}`);
    check(`${side} R143 B2' trang 2 lo: get_status_list trong [1,2] va get_root == 0 (do duoc ${calls("get_status_list")}/${calls("get_root")})`,
      pg.status === 200 && calls("get_status_list") >= 1 && calls("get_status_list") <= 2 && calls("get_root") === 0, `status_list=${calls("get_status_list")} root=${calls("get_root")}`);
    fresh143();
    pg = await bget("/issuer/batches?limit=2&offset=2");
    its = pg.data?.data?.items ?? [];
    check(`${side} R143 B2 trang 2 (offset 2) = [L1]; counts L1 theo chuoi: active 1, suspended 1, expired 1 (CSDL), revoked 1, unknown 0`, pg.status === 200 && its.length === 1 && its[0].merkleRoot === L1.root && cnts(its[0]) === "[1,1,1,1,0]", `${pg.status} ${its.length} ${cnts(its[0])}`);
    check(`${side} R143 B2' trang 1 lo (3 lo, limit=2, offset 2): get_root == 0 (do duoc ${calls("get_root")}), get_status_list trong [1,2] (${calls("get_status_list")})`, pg.status === 200 && calls("get_root") === 0 && calls("get_status_list") >= 1 && calls("get_status_list") <= 2, `root=${calls("get_root")} list=${calls("get_status_list")}`);
    // Tang tong so lo len 15: so loi goi cua cung mot trang KHONG duoc tang (bai hoc #34).
    for (let k = 0; k < 12; k++) await mkB(1, (4 + k) * 3600e3);
    fresh143();
    pg = await bget("/issuer/batches?limit=2&offset=0");
    check(`${side} R143 B2 15 lo: total 15, trang dau van [L3, L2]`, pg.status === 200 && pg.data?.data?.total === 15 && JSON.stringify((pg.data.data.items ?? []).map((x) => x.merkleRoot)) === JSON.stringify([L3.root, L2.root]), `${pg.status} total=${pg.data?.data?.total}`);
    check(`${side} R143 B2' 15 lo, limit=2: get_status_list trong [1,2] va get_root == 0, KHONG tang theo tong so lo (do duoc ${calls("get_status_list")}/${calls("get_root")})`,
      pg.status === 200 && calls("get_status_list") >= 1 && calls("get_status_list") <= 2 && calls("get_root") === 0, `status_list=${calls("get_status_list")} root=${calls("get_root")}`);
    fresh143();
    const pgd = await bget("/issuer/batches?limit=20&offset=0");
    check(`${side} R143 B2' 15 lo, limit=20 (ca 15 lo): get_status_list trong [1,2] va get_root == 0 (KHONG phu thuoc so lo)`, pgd.status === 200 && pgd.data?.data?.items?.length === 15 && calls("get_status_list") >= 1 && calls("get_status_list") <= 2 && calls("get_root") === 0, `n=${pgd.data?.data?.items?.length} list=${calls("get_status_list")} root=${calls("get_root")}`);
    // Tuyen admin: cung ket qua, cung gioi han loi goi.
    fresh143();
    const adm = await bget(`/admin/issuers/${r1.address}/batches?limit=2&offset=0`, admin.token);
    check(`${side} R143 B2 /admin/issuers/{addr}/batches: giong tuyen issuer (cung 2 lo dau), get_status_list <= 2, get_root == 0 (B2')`,
      adm.status === 200 && JSON.stringify(adm.data?.data) === JSON.stringify(pg.data?.data) && calls("get_status_list") <= 2 && calls("get_status_list") >= 1 && calls("get_root") === 0,
      `${adm.status} ${err(adm)} list=${calls("get_status_list")} root=${calls("get_root")}`);
    // Chuoi loi => 200, muc vao unknown (khong 5xx).
    state.failViews.add("get_status_list"); fresh143();
    pg = await bget("/issuer/batches?limit=1&offset=2"); // 1 muc o vi tri 3 theo moi nhat truoc = L1 (nhung L1 nam sau L3, L2: offset 2 la L1)
    its = pg.data?.data?.items ?? [];
    state.failViews.delete("get_status_list");
    check(`${side} R143 B2 get_status_list loi => 200; lo L1: 3 van bang con han vao unknown, 1 het han (CSDL) van expired`, pg.status === 200 && its[0]?.merkleRoot === L1.root && cnts(its[0]) === "[0,0,1,0,3]", `${pg.status} ${err(pg)} ${cnts(its[0])}`);
    state.failViews.add("get_root"); fresh143();
    pg = await bget("/issuer/batches?limit=2&offset=0");
    its = pg.data?.data?.items ?? [];
    state.failViews.delete("get_root");
    // B2': trang lo khong goi get_root nen get_root loi khong anh huong: dung trang thai theo bit (L3 active, L2 revoked qua bit).
    check(`${side} R143 B2' get_root loi => trang lo van dung trang thai theo bit (L3 active, L2 revoked), khong goi get_root (do duoc ${calls("get_root")})`, pg.status === 200 && its[0]?.merkleRoot === L3.root && cnts(its[0]) === "[1,0,0,0,0]" && cnts(its[1]) === "[0,0,0,1,0]" && calls("get_root") === 0, `${pg.status} ${err(pg)} ${cnts(its[0])} ${cnts(its[1])} get_root=${calls("get_root")}`);
    // Lo loc ?merkleRoot= tren tuyen issuer (chuoi that: trang thai hieu luc)
    const mr = await bget(`/issuer/credentials?merkleRoot=${L1.root}`);
    const effOf = (id) => (mr.data?.data ?? []).find((x) => x.vc_id === id)?.effective?.status;
    check(`${side} R143 B2 /issuer/credentials?merkleRoot=<L1>: 4 muc, trang thai hieu luc [active, suspended, revoked, expired]`,
      mr.status === 200 && mr.data?.data?.length === 4 && JSON.stringify(L1.vcIds.map(effOf)) === JSON.stringify(["active", "suspended", "revoked", "expired"]), `${mr.status} ${JSON.stringify(L1.vcIds.map(effOf))}`);
    // Rao chong bo nham get_root o duong CHI TIET: danh sach VC (khong phai danh sach lo) van gom get_root (B2' chi doi danh sach lo).
    fresh143();
    const mrd = await bget(`/issuer/credentials?merkleRoot=${L2.root}`);
    check(`${side} R143 B2' /issuer/credentials?merkleRoot= (chi tiet) VAN goi get_root >= 1 (do duoc ${calls("get_root")}) va L2 revoked`, mrd.status === 200 && calls("get_root") >= 1 && (mrd.data?.data ?? []).every((x) => x.effective?.status === "revoked") && (mrd.data?.data ?? []).length === 1, `${mrd.status} ${err(mrd)} get_root=${calls("get_root")}`);
    // quyen: issuer khac vao tuyen admin => 403, dung vai tro
    const no403 = await bget(`/admin/issuers/${r1.address}/batches`, r1.token);
    check(`${side} R143 B2 issuer goi tuyen admin batches => 403`, no403.status === 403, `${no403.status} ${err(no403)}`);

    // --- B5: han uy quyen (RoleInfo = authority::get_info, MOT loi goi) ---
    {
      const T = Math.floor(Date.now() / 1000) + 20 * 86400;
      state.roles.set(norm(r1.address), { status: 1, mask: 1, kind: "issuer", expires: T });
      fresh143();
      const rs = await bget("/issuer/stats");
      check(`${side} R143 B5 /issuer/stats: roleExpiresAt = han tren chuoi (${T}), dung 1 loi goi get_info (${calls("get_info")})`, rs.status === 200 && rs.data?.data?.roleExpiresAt === T && calls("get_info") === 1, `${rs.status} ${err(rs)} roleExpiresAt=${rs.data?.data?.roleExpiresAt} get_info=${calls("get_info")}`);
      state.roles.set(norm(r1.address), { status: 1, mask: 1, kind: "issuer", expires: 0 });
      const rs0 = await bget("/issuer/stats");
      check(`${side} R143 B5 han 0 tren chuoi (khong han) => roleExpiresAt = 0 (khac null)`, rs0.status === 200 && rs0.data?.data?.roleExpiresAt === 0, `roleExpiresAt=${JSON.stringify(rs0.data?.data?.roleExpiresAt)}`);
      state.failViews.add("get_info");
      const rsF = await bget("/issuer/stats");
      state.failViews.delete("get_info");
      check(`${side} R143 B5 chuoi loi (get_info abort) => 200 va roleExpiresAt null, cac so lieu khac van co`, rsF.status === 200 && rsF.data?.data && "roleExpiresAt" in rsF.data.data && rsF.data.data.roleExpiresAt === null && typeof rsF.data.data.total === "number", `${rsF.status} ${err(rsF)} ${JSON.stringify(rsF.data?.data?.roleExpiresAt)}`);
      state.failHttp.add("get_info");
      const rsH = await bget("/issuer/stats");
      state.failHttp.delete("get_info");
      check(`${side} R143 B5 fullnode tra 500 cho get_info => 200 va roleExpiresAt null`, rsH.status === 200 && rsH.data?.data?.roleExpiresAt === null, `${rsH.status} ${err(rsH)}`);
      state.roles.delete(norm(r1.address));
    }

    // --- B3: kich hoat lai theo lo, giao dich status_list::reinstate ---
    {
      const bR = await makeBatch(r1, hA, 3);
      r = await post(bR, anchor(bR)); track(bR);
      const [c0, c1, c2] = bR.vcIds, [j0, j1, j2] = bR.indices;
      const RS = "mo lai theo lo";
      const args = (idx, reason = RS) => [short(r1.address), idx.map(String), hexOf(reason)];
      const B = (action, ids, txHash, reason = RS) => ({ action, vcIds: ids, reason, txHash });
      const post143 = (body) => call(base, "POST", "/admin/credentials/batch", body, admin.token);
      const statusOf = async (id) => (await call(base, "GET", `/admin/credentials/${encodeURIComponent(id)}`, null, admin.token)).data?.data?.status;
      r = await post143(B("suspend", [c0, c1, c2], tx(admin.address, "status_list::suspend", args([j0, j1, j2])), RS));
      check(`${side} R143 B3 tien de: tam ngung 3 van bang theo lo -> 200 (3 doi)`, r.status === 200 && r.data?.data?.changed?.length === 3, `${r.status} ${err(r)}`);
      // Tu choi (moi ca dung giao dich dry => khong lam lech trang thai); thong diep phai dung BUOC.
      r = await post143(B("reinstate", [c0, c1, c2], tx(admin.address, "status_list::suspend", args([j0, j1, j2]), { dry: true })));
      check(`${side} R143 B3 action reinstate nhung giao dich suspend -> 400 'goi ham'`, no(r, "gọi hàm"), `${r.status} ${err(r)}`);
      r = await post143(B("reinstate", [c0, c1, c2], tx(admin.address, "status_list::reinstate", args([j0, j1]), { dry: true })));
      check(`${side} R143 B3 chi so trong giao dich khac danh sach -> 400 (tham so thu 2)`, no(r, "Tham số thứ 2"), `${r.status} ${err(r)}`);
      r = await post143(B("reinstate", [c0, c1, c2], tx(admin.address, "status_list::reinstate", args([j0, j1, j2], "ly do khac"), { dry: true })));
      check(`${side} R143 B3 ly do khac ly do tren chuoi -> 400 (tham so thu 3)`, no(r, "Tham số thứ 3"), `${r.status} ${err(r)}`);
      r = await post143(B("reinstate", [c0, c1, c2], tx(admin.address, "status_list::reinstate", args([j0, j1, j2]), { dry: true, events: [] })));
      check(`${side} R143 B3 giao dich khong phat StatusChangedEvent -> 400`, no(r, "StatusChangedEvent"), `${r.status} ${err(r)}`);
      const rev = (over) => [ev("StatusChangedEvent", "status_list", { issuer: short(r1.address), action: 2, changed: [String(j0)], skipped: [], reason: hexOf(RS), by: short(admin.address), at: "0", ...over })];
      for (const [label, over] of [["action 1 (suspend)", { action: 1 }], ["action 0 (revoke)", { action: 0 }], ["issuer khac", { issuer: short(other.address) }]]) {
        r = await post143(B("reinstate", [c0, c1, c2], tx(admin.address, "status_list::reinstate", args([j0, j1, j2]), { dry: true, events: rev(over) })));
        check(`${side} R143 B3 su kien ${label} cho yeu cau reinstate -> 400 'StatusChangedEvent khong khop'`, no(r, "StatusChangedEvent không khớp"), `${r.status} ${err(r)}`);
      }
      // Thanh cong: ca 3 dang tam ngung tren chuoi.
      const txRe = tx(admin.address, "status_list::reinstate", args([j0, j1, j2]));
      r = await post143(B("reinstate", [c0, c1, c2], txRe));
      let d = r.data?.data ?? {};
      check(`${side} R143 B3 reinstate hop le: 200, doi 3 van bang, khong bo qua, khong stale`, r.status === 200 && JSON.stringify([...(d.changed ?? [])].sort()) === JSON.stringify([c0, c1, c2].sort()) && (d.skipped ?? []).length === 0 && (d.stale ?? []).length === 0, `${r.status} ${err(r)} ${JSON.stringify(d)}`);
      check(`${side} R143 B3 chi muc: ca 3 van bang tro lai active; chuoi gia da xoa bit tam ngung`, (await statusOf(c0)) === "active" && (await statusOf(c1)) === "active" && (await statusOf(c2)) === "active" && ![j0, j1, j2].some((i) => getList(r1.address).suspended.has(i)), `${await statusOf(c0)}`);
      // Phat lai giao dich reinstate CU sau khi chuoi da tam ngung lai => moi muc stale => 409.
      r = await post143(B("suspend", [c0, c1, c2], tx(admin.address, "status_list::suspend", args([j0, j1, j2]))));
      check(`${side} R143 B3 tien de: tam ngung lai 3 van bang -> 200`, r.status === 200 && r.data?.data?.changed?.length === 3, `${r.status} ${err(r)}`);
      r = await post143(B("reinstate", [c0, c1, c2], txRe));
      check(`${side} R143 B3 phat lai giao dich reinstate CU khi chuoi dang tam ngung lai (toan stale) -> 409 'giao dich da cu'`, conflictWith(r, "giao dịch đã cũ"), `${r.status} ${err(r)}`);
      // Mot phan bo qua: j2 duoc kich hoat lai rieng, roi giao dich reinstate [j0,j1,j2] chi doi j0, j1 (j2 khong con tam ngung => hop dong bo qua).
      r = await post143(B("reinstate", [c2], tx(admin.address, "status_list::reinstate", args([j2]))));
      check(`${side} R143 B3 tien de: kich hoat lai rieng c2 -> 200`, r.status === 200 && r.data?.data?.changed?.[0] === c2, `${r.status} ${err(r)}`);
      r = await post143(B("reinstate", [c0, c1, c2], tx(admin.address, "status_list::reinstate", args([j0, j1, j2]))));
      d = r.data?.data ?? {};
      check(`${side} R143 B3 reinstate co muc bi hop dong bo qua: changed [c0,c1], skipped [c2]`, r.status === 200 && JSON.stringify([...(d.changed ?? [])].sort()) === JSON.stringify([c0, c1].sort()) && JSON.stringify(d.skipped) === JSON.stringify([c2]), `${r.status} ${err(r)} ${JSON.stringify(d)}`);
      // Tuyen issuer cha khong nhan reinstate (kiem o buoc hinh dang, truoc moi truy van, ke ca khi nguoi goi khong phai cha).
      r = await call(base, "POST", "/issuer/review/batch", B("reinstate", [c0], rnd()), issuer2.token);
      check(`${side} R143 B3 /issuer/review/batch action reinstate -> 400 thong diep cu (khong phai 403, khong cham chuoi)`, r.status === 400 && err(r) === "action: phải là suspend hoặc revoke", `${r.status} ${err(r)}`);
    }
  }

}


// ===== 92.8 (04/12/2026): tuyen gia han don vi cap (authority::renew_issuer) =====
// Hop dong tuyen (92-spec): POST /admin/authority/issuers/{a}/renew va /issuer/sub-issuers/{a}/renew, than strict {expiresAt:int, txHash}.
// Thu tu: hinh dang 400 -> actor -> [sub-issuer: offline 403 / khong phai cha 403] -> han <= now 400 -> xac minh tx (400) ->
// hoi lai chuoi 409 -> audit "issuer.renew". Fullnode gia CO TRANG THAI: renew_issuer ap han moi vao state.roles (bai hoc #32).
async function renewCases(side, base) {
  console.log(`\n=== ${side} gia han (${base}) ===`);
  const no = (r, why) => r.status === 400 && err(r).includes(why);
  const rec = (key, r) => { (statuses[key] ??= {})[side] = r.status; return r; };
  const psql = (q) => {
    if (DBN === "vnu_trust") throw new Error("tu choi doi CSDL dev vnu_trust");
    return execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc", q]).toString().trim();
  };
  const auditN = (target) => Number(psql(`SELECT count(*) FROM audit_log WHERE action='issuer.renew' AND lower(target)='${norm(target)}'`));
  const nowS = Math.floor(Date.now() / 1000);
  const T1 = nowS + 30 * 86400, T2 = nowS + 60 * 86400;
  const admin = await actor(base, "admin", "admin");
  const x = await actor(base, "holder"), y = await actor(base, "holder");
  const ap = (who, to, exp) => tx(who.address, "authority::approve_issuer", [short(to.address), "1", "0x", "0x", String(exp)]);
  ap(admin, x, T1); ap(admin, y, T1); // chuoi gia: x, y la issuer active han T1
  const url = (a) => `/admin/authority/issuers/${a}/renew`;
  const renewTx = (who, to, exp, o) => tx(who.address, "authority::renew_issuer", [short(to.address), String(exp)], o);
  const send = (who, to, body) => call(base, "POST", url(to.address), body, who.token);

  // --- hinh dang: 400 TRUOC moi buoc khac (txHash la rnd, neu thu tu sai se ra "Khong tim thay giao dich") ---
  let r = rec("rn-str", await send(admin, x, { expiresAt: String(T2), txHash: rnd() }));
  check(`${side} gia han: expiresAt dang CHUOI -> 400 (chi so nguyen)`, r.status === 400 && /expiresAt/.test(err(r)), `${r.status} ${err(r)}`);
  r = rec("rn-float", await send(admin, x, { expiresAt: T2 + 0.5, txHash: rnd() }));
  check(`${side} gia han: expiresAt so le -> 400`, r.status === 400 && /expiresAt/.test(err(r)), `${r.status} ${err(r)}`);
  r = rec("rn-extra", await send(admin, x, { expiresAt: T2, txHash: rnd(), reason: "la" }));
  check(`${side} gia han: truong la -> 400`, r.status === 400, `${r.status} ${err(r)}`);
  r = rec("rn-nohash", await send(admin, x, { expiresAt: T2 }));
  check(`${side} gia han: thieu txHash -> 400`, r.status === 400 && /txHash/.test(err(r)), `${r.status} ${err(r)}`);
  r = rec("rn-addr", await call(base, "POST", url("0xkhong"), { expiresAt: T2, txHash: rnd() }, admin.token));
  check(`${side} gia han: dia chi sai dang -> 400`, r.status === 400, `${r.status} ${err(r)}`);

  // --- han <= now: 400 TRUOC xac minh giao dich (txHash la rnd: neu sai thu tu se la "Khong tim thay giao dich") ---
  r = rec("rn-past", await send(admin, x, { expiresAt: nowS - 3600, txHash: rnd() }));
  check(`${side} gia han: han trong QUA KHU -> 400 "Thời điểm hết hạn phải ở tương lai" (truoc khi hoi giao dich)`, no(r, "Thời điểm hết hạn phải ở tương lai"), `${r.status} ${err(r)}`);

  // --- xac minh giao dich: hoi lai chuoi chua duoc cham toi (state.roles van han T1) ---
  const roleExp = (a) => state.roles.get(norm(a.address))?.expires;
  r = rec("rn-sender", await send(admin, x, { expiresAt: T2, txHash: renewTx(y, x, T2, { dry: true }) }));
  check(`${side} gia han: giao dich cua NGUOI KHAC gui -> 400 "Người gửi"`, no(r, "Người gửi"), `${r.status} ${err(r)}`);
  r = rec("rn-arg1", await send(admin, x, { expiresAt: T2, txHash: renewTx(admin, y, T2, { dry: true }) }));
  check(`${side} gia han: giao dich gia han DIA CHI KHAC -> 400 "Tham số thứ 1"`, no(r, "Tham số thứ 1"), `${r.status} ${err(r)}`);
  r = rec("rn-arg2", await send(admin, x, { expiresAt: T2, txHash: renewTx(admin, x, T2 + 5, { dry: true }) }));
  check(`${side} gia han: giao dich khai HAN KHAC -> 400 "Tham số thứ 2"`, no(r, "Tham số thứ 2"), `${r.status} ${err(r)}`);
  r = rec("rn-fn", await send(admin, x, { expiresAt: T2, txHash: tx(admin.address, "authority::suspend_issuer", [short(x.address), hexOf("a")], { dry: true }) }));
  check(`${side} gia han: giao dich goi HAM KHAC -> 400 "gọi hàm"`, no(r, "gọi hàm"), `${r.status} ${err(r)}`);
  check(`${side} gia han: sau cac ca 400, chuoi gia khong doi han (${roleExp(x)}) va khong co audit`, roleExp(x) === T1 && auditN(x.address) === 0, `${roleExp(x)} audit=${auditN(x.address)}`);

  // --- chuoi CHUA doi han (giao dich dung nhung dry => khong ap he qua) -> 409 ---
  r = rec("rn-stale", await send(admin, x, { expiresAt: T2, txHash: renewTx(admin, x, T2, { dry: true }) }));
  check(`${side} gia han: giao dich dung nhung chuoi CHUA doi han -> 409 "giao dịch đã cũ"`, conflictOf(r, "giao dịch đã cũ"), `${r.status} ${err(r)}`);
  check(`${side} gia han: 409 khong ghi audit`, auditN(x.address) === 0, `audit=${auditN(x.address)}`);

  // --- ok: admin gia han, he qua ap vao chuoi gia, audit issuer.renew ---
  const good = renewTx(admin, x, T2);
  check(`${side} gia han: tien de - nut gia ap han moi (${roleExp(x)} == ${T2})`, roleExp(x) === T2);
  r = rec("rn-ok", await send(admin, x, { expiresAt: T2, txHash: good }));
  check(`${side} gia han: admin + giao dich dung + chuoi da doi han -> 200`, r.status === 200 && r.data?.data?.address === norm(x.address), `${r.status} ${JSON.stringify(r.data)}`);
  check(`${side} gia han: ghi DUNG 1 audit "issuer.renew" cho dia chi do`, auditN(x.address) === 1, `audit=${auditN(x.address)}`);
  const ad = psql(`SELECT detail->>'expiresAt' FROM audit_log WHERE action='issuer.renew' AND lower(target)='${norm(x.address)}'`);
  check(`${side} gia han: audit mang expiresAt=${T2}`, ad === String(T2), ad);

  // --- sub-issuer: cha dung ok, cha khac 403 ---
  const par = await actor(base, "issuer", "issuer"), other = await actor(base, "issuer", "issuer"), sub = await actor(base, "issuer", "issuer");
  state.delegators.set(norm(sub.address), norm(par.address));
  ap(par, sub, T1);
  const surl = `/issuer/sub-issuers/${sub.address}/renew`;
  r = rec("rn-sub-str", await call(base, "POST", surl, { expiresAt: String(T2), txHash: rnd() }, par.token));
  check(`${side} gia han sub: expiresAt dang chuoi -> 400`, r.status === 400 && /expiresAt/.test(err(r)), `${r.status} ${err(r)}`);
  r = rec("rn-sub-extra", await call(base, "POST", surl, { expiresAt: T2, txHash: rnd(), x: 1 }, par.token));
  check(`${side} gia han sub: truong la -> 400`, r.status === 400, `${r.status} ${err(r)}`);
  const stx = renewTx(par, sub, T2);
  r = rec("rn-sub-other", await call(base, "POST", surl, { expiresAt: T2, txHash: stx }, other.token));
  check(`${side} gia han sub: issuer KHAC (khong phai cha) -> 403 "không phải sub-issuer do bạn cấp"`, r.status === 403 && err(r).includes("không phải sub-issuer do bạn cấp"), `${r.status} ${err(r)}`);
  check(`${side} gia han sub: 403 khong ghi audit`, auditN(sub.address) === 0, `audit=${auditN(sub.address)}`);
  r = rec("rn-sub-past", await call(base, "POST", surl, { expiresAt: nowS - 10, txHash: rnd() }, par.token));
  check(`${side} gia han sub: cha dung nhung han qua khu -> 400 "tương lai"`, no(r, "tương lai"), `${r.status} ${err(r)}`);
  r = rec("rn-sub-sender", await call(base, "POST", surl, { expiresAt: T2, txHash: renewTx(other, sub, T2, { dry: true }) }, par.token));
  check(`${side} gia han sub: cha dung nhung giao dich cua nguoi khac -> 400 "Người gửi"`, no(r, "Người gửi"), `${r.status} ${err(r)}`);
  r = rec("rn-sub-ok", await call(base, "POST", surl, { expiresAt: T2, txHash: stx }, par.token));
  check(`${side} gia han sub: cha dung + giao dich dung -> 200`, r.status === 200, `${r.status} ${err(r)}`);
  check(`${side} gia han sub: ghi 1 audit "issuer.renew"`, auditN(sub.address) === 1, `audit=${auditN(sub.address)}`);
}
const conflictOf = (r, why) => r.status === 409 && err(r).includes(why);

// ===== DESIGN_ROLE_UNIFY (30/11/2026) S1-S3: mot kieu dang ky, vai tro theo chuoi =====
// Doc docs/DESIGN_ROLE_UNIFY.md. Vai tro hieu luc luc dang nhap = GetRootAdmin==addr ? root : is_active_admin ? admin :
// is_active_issuer ? issuer : holder (Online); loi chuoi => giu vai tro CSDL, khong nang, khong ghi.
async function roleUnify(side, base) {
  const rec = (key, r) => { (statuses[key] ??= {})[side] = r.status; return r; };
  console.log(`\n=== ${side} (${base}) -- DESIGN_ROLE_UNIFY S1/S2 ===`);
  const sql = (q) => {
    if (DBN === "vnu_trust") throw new Error("tu choi doi CSDL dev vnu_trust");
    return execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust", "-d", DBN, "-Atc", q]).toString().trim();
  };
  const dbRole = (addr) => sql(`SELECT role FROM entities WHERE address = '${addr}'`);
  const seedRole = (addr, role) => sql(`UPDATE entities SET role = '${role}' WHERE address = '${addr}'`);
  const enroll = async (label = "Kiem thu vai tro") => {
    const acct = Account.generate();
    const address = acct.accountAddress.toStringLong(), publicKeyHex = acct.publicKey.toString();
    const r = await call(base, "POST", "/entities/register", { address, publicKeyHex, did: `did:vnu:${address}`, label });
    if (r.status !== 201) throw new Error(`dang ky lỗi ${r.status}: ${err(r)}`);
    return { acct, address };
  };
  const login = async (a) => {
    const ch = await call(base, "POST", "/auth/challenge", { address: a.address });
    const signature = a.acct.sign(new TextEncoder().encode(ch.data.data.message)).toString();
    const vf = await call(base, "POST", "/auth/verify", { address: a.address, nonce: ch.data.data.nonce, signature });
    return { status: vf.status, token: vf.data?.data?.token, role: vf.data?.data?.entity?.role, error: err(vf) };
  };
  const jwtRole = (tok) => JSON.parse(Buffer.from(tok.split(".")[1], "base64url").toString()).role;
  const meRole = async (tok) => (await call(base, "GET", "/auth/me", null, tok)).data?.data?.entity?.role;
  const rootBefore = state.root;
  const resetChain = () => { state.root = rootBefore; state.failHttp.delete("is_active_admin"); state.failHttp.delete("is_active_issuer"); state.failHttp.delete("get_root_admin"); };
  try {
    // --- S1: dang ky kieu moi ---
    {
      const a = Account.generate(), address = a.accountAddress.toStringLong();
      const r = await call(base, "POST", "/entities/register", { address, publicKeyHex: a.publicKey.toString(), did: `did:vnu:${address}`, label: "Kiem thu S1" });
      rec("ru-s1-new", r);
      check(`${side} S1: dang ky khong role, DID did:vnu:<dia chi> (che do nghiem ngat) -> 201 role holder`,
        r.status === 201 && r.data?.data?.role === "holder", `${r.status} ${err(r)} role=${r.data?.data?.role}`);
    }

    // --- T-A: root theo chuoi ---
    {
      const a = await enroll("Root theo chuoi");
      state.root = a.address; // get_root_admin tren fullnode gia tro vao dia chi nay (resetChain() khoi phuc sau ca)
      const l = await login(a);
      rec("ru-A-login", l);
      check(`${side} T-A: get_root_admin == dia chi => dang nhap 200, entity.role = root (la "${l.role}" ${l.error})`, l.status === 200 && l.role === "root", `${l.status} ${l.role}`);
      check(`${side} T-A: JWT mang vai tro root (la "${l.token ? jwtRole(l.token) : "-"}")`, !!l.token && jwtRole(l.token) === "root");
      check(`${side} T-A: /auth/me entity.role = root (la "${l.token ? await meRole(l.token) : "-"}")`, !!l.token && (await meRole(l.token)) === "root");
      check(`${side} T-A: CSDL ghi dem vai tro root`, dbRole(a.address) === "root", dbRole(a.address));
      const g = await call(base, "GET", "/admin/authority/root", null, l.token);
      rec("ru-A-getroot", g);
      check(`${side} T-A: GET /admin/authority/root khong bi 403 vi vai tro -> 200 va callerIsRoot (la ${g.status} ${err(g)})`, g.status === 200 && g.data?.data?.callerIsRoot === true, `${g.status}`);
      const p = await call(base, "POST", "/admin/authority/admins", { address: "0x" + "ab".repeat(32), txHash: rnd() }, l.token);
      rec("ru-A-grant", p);
      check(`${side} T-A: POST /admin/authority/admins (than toi thieu) khong bi 403 vi vai tro: toi buoc kiem giao dich -> 400 "giao dịch" (la ${p.status} ${err(p)})`,
        p.status === 400 && /giao dịch/i.test(err(p)), `${p.status} ${err(p)}`);
      resetChain();
    }

    // --- T-B: cap quyen SAU khi dang ky ---
    {
      const a = await enroll("Cap issuer sau dang ky");
      const l0 = await login(a);
      check(`${side} T-B tien de: chua duoc cap quyen => dang nhap role holder`, l0.status === 200 && l0.role === "holder", `${l0.status} ${l0.role}`);
      state.issuers.add(a.address);
      const l = await login(a);
      rec("ru-B-issuer", l);
      check(`${side} T-B: cap issuer tren chuoi SAU khi dang ky => dang nhap lai role issuer (la "${l.role}")`, l.status === 200 && l.role === "issuer", `${l.status} ${l.role}`);
      const st = await call(base, "GET", "/issuer/stats", null, l.token);
      rec("ru-B-stats", st);
      check(`${side} T-B: GET /issuer/stats voi token moi -> 200 (la ${st.status} ${err(st)})`, st.status === 200, `${st.status}`);
      check(`${side} T-B: CSDL ghi dem issuer`, dbRole(a.address) === "issuer", dbRole(a.address));
      state.issuers.delete(a.address);

      const b = await enroll("Cap admin sau dang ky");
      state.admins.add(b.address);
      const lb = await login(b);
      rec("ru-B-admin", lb);
      check(`${side} T-B: admin tren chuoi => role admin (la "${lb.role}")`, lb.status === 200 && lb.role === "admin", `${lb.status} ${lb.role}`);
      const ov = await call(base, "GET", "/admin/authority/root", null, lb.token);
      check(`${side} T-B: admin goi GET /admin/authority/root -> 200 (la ${ov.status} ${err(ov)})`, ov.status === 200, `${ov.status}`);
      state.admins.delete(b.address);

      const c = await enroll("Vua admin vua issuer");
      state.admins.add(c.address); state.issuers.add(c.address);
      const lc = await login(c);
      rec("ru-B-both", lc);
      check(`${side} T-B: vua admin vua issuer => admin (admin xet truoc issuer) (la "${lc.role}")`, lc.status === 200 && lc.role === "admin", `${lc.status} ${lc.role}`);
      state.admins.delete(c.address); state.issuers.delete(c.address);
    }

    // --- T-C: root dong thoi trong admins => root ---
    {
      const a = await enroll("Root va admin");
      state.root = a.address; state.admins.add(a.address); state.issuers.add(a.address);
      const l = await login(a);
      rec("ru-C", l);
      check(`${side} T-C: root dong thoi la admin va issuer => root (root xet truoc) (la "${l.role}")`, l.status === 200 && l.role === "root", `${l.status} ${l.role}`);
      state.admins.delete(a.address); state.issuers.delete(a.address); resetChain();
    }

    // --- T-D: bi go khoi chuoi => ha ve holder, ghi dem ---
    {
      const a = await enroll("Bi go quyen");
      seedRole(a.address, "issuer"); // chi muc CSDL con "issuer" nhung chuoi khong con cong nhan
      check(`${side} T-D tien de: CSDL dang ghi issuer, chuoi khong cong nhan`, dbRole(a.address) === "issuer" && !state.issuers.has(a.address));
      const l = await login(a);
      rec("ru-D", l);
      check(`${side} T-D: chuoi khong cong nhan => dang nhap role holder (la "${l.role}")`, l.status === 200 && l.role === "holder", `${l.status} ${l.role}`);
      check(`${side} T-D: JWT mang vai tro holder (la "${l.token ? jwtRole(l.token) : "-"}")`, !!l.token && jwtRole(l.token) === "holder");
      check(`${side} T-D: CSDL da ghi lai holder (la "${dbRole(a.address)}")`, dbRole(a.address) === "holder");
      const st = await call(base, "GET", "/issuer/stats", null, l.token);
      check(`${side} T-D: /issuer/stats bi chan 403 vi vai tro (la ${st.status} ${err(st)})`, st.status === 403 && /vai trò/i.test(err(st)), `${st.status}`);
    }

    // --- T-E: chuoi loi luc dang nhap => giu vai tro CSDL, khong nang, khong ghi ---
    {
      const a = await enroll("Chuoi loi luc dang nhap");
      state.issuers.add(a.address);
      for (const v of ["is_active_admin", "is_active_issuer", "get_root_admin"]) state.failHttp.add(v);
      const l = await login(a);
      rec("ru-E", l);
      check(`${side} T-E: fullnode loi view luc dang nhap => van 200, role = CSDL holder, KHONG nang (la ${l.status} "${l.role}" ${l.error})`, l.status === 200 && l.role === "holder", `${l.status} ${l.role}`);
      check(`${side} T-E: CSDL khong bi ghi (van holder)`, dbRole(a.address) === "holder", dbRole(a.address));
      // Hai chieu: chuoi loi cung KHONG ha vai tro CSDL (khong ghi khi loi).
      const b = await enroll("Chuoi loi, CSDL issuer");
      seedRole(b.address, "issuer");
      const lb = await login(b);
      check(`${side} T-E: fullnode loi + CSDL issuer => van issuer, KHONG ha (la ${lb.status} "${lb.role}")`, lb.status === 200 && lb.role === "issuer", `${lb.status} ${lb.role}`);
      check(`${side} T-E: CSDL van issuer sau khi chuoi loi`, dbRole(b.address) === "issuer", dbRole(b.address));
      resetChain();
      const l2 = await login(a);
      check(`${side} T-E: het loi + chuoi cong nhan issuer => dang nhap lai len issuer (la "${l2.role}")`, l2.status === 200 && l2.role === "issuer", `${l2.status} ${l2.role}`);
      state.issuers.delete(a.address);
    }
  } finally { resetChain(); }
}

// ===== Vong 140 (09/12/2026): danh sach vai tro / DID doc tu CHUOI, loc theo trang thai, admin khong xem duoc admin =====
// Truoc vong 140, /admin/issuers va /admin/admins lay danh sach tu CSDL chi muc (entities.role) va so dem lay authority::stats
// (so TUNG cap): don vi bi thu hoi / het han / mat quyen theo cha bien mat hoac hien sai. Moi ca duoi day phai DO tren main cu
// (tuyen /admin/roster chua co => 404; /admin/admins admin goi duoc => 200) va XANH tren ban sua.
async function rosterCases(side, base) {
  console.log(`\n=== ${side} danh sach vai tro tu chuoi (${base}) ===`);
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
  const relogin = async (a) => {
    const ch = await call(base, "POST", "/auth/challenge", { address: a.address });
    const signature = a.acct.sign(new TextEncoder().encode(ch.data.data.message)).toString();
    const vf = await call(base, "POST", "/auth/verify", { address: a.address, nonce: ch.data.data.nonce, signature });
    return vf.data?.data?.token;
  };
  const rootBefore = state.root;
  try {
    const admin = await actor(base, "admin", "admin");
    const rt = await actor(base, "holder"); state.root = rt.address; rt.token = await relogin(rt);
    // Dung trang thai tren chuoi gia: moi dia chi mot ly do mat quyen khac nhau.
    const mk = async () => (await actor(base, "holder")).address;
    const iAct = await mk(), iRev = await mk(), iExp = await mk(), iPar = await mk(), iSus = await mk(), iDid = await mk(), aRev = await mk();
    const nowS = Math.floor(Date.now() / 1000);
    state.issuers.add(iAct); state.roles.set(norm(iAct), { status: 1, mask: 1, kind: "issuer", expires: 0, approvedAt: nowS });
    state.roles.set(norm(iRev), { status: 2, mask: 1, kind: "issuer", expires: 0, reason: hexOf("thu hoi kiem thu 140") });
    state.roles.set(norm(iExp), { status: 1, mask: 1, kind: "issuer", expires: nowS - 3600 });
    // ban ghi ACTIVE, DID con, do DON VI CAP iAct phe duyet (uy quyen), nhung is_active_issuer = false => mat quyen theo cha
    state.roles.set(norm(iPar), { status: 1, mask: 1, kind: "issuer", expires: 0, approvedBy: iAct });
    state.roles.set(norm(iSus), { status: 3, mask: 1, kind: "issuer", expires: 0 });
    state.roles.set(norm(iDid), { status: 1, mask: 1, kind: "issuer", expires: 0 }); state.ownerStatus.set(norm(iDid), 2);
    state.roles.set(norm(aRev), { status: 2, mask: 0, kind: "admin", expires: 0, reason: hexOf("thu hoi admin 140") });
    await sleep(5200); // het dem 5 giay cua danh sach (cac ca truoc co the da tinh san)

    const get = (path, tok) => call(base, "GET", path, null, tok);
    // Tim mot dia chi qua moi trang cua mot bo loc (danh sach that co the dai hon 1 trang vi cac ca truoc).
    const find = async (kind, status, addr, tok) => {
      for (let off = 0; off < 5000; off += 100) {
        const r = await get(`/admin/roster/${kind}?status=${status}&limit=100&offset=${off}`, tok);
        if (r.status !== 200) return { status: r.status, error: err(r) };
        const hit = r.data.data.items.find((x) => norm(x.address ?? x.owner) === norm(addr));
        if (hit) return hit;
        if (r.data.data.items.length < 100) return null;
      }
      return null;
    };
    const expect = [[iAct, "active"], [iRev, "revoked"], [iExp, "expired"], [iPar, "parent_lost"], [iSus, "suspended"], [iDid, "did_inactive"]];
    for (const [a, st] of expect) {
      const all = await find("issuers", "all", a, admin.token);
      check(`${side} R140 don vi cap ${st}: co trong danh sach 'all' voi trang thai ${st} (la ${all?.status ?? "khong co"})`, all?.status === st, JSON.stringify(all)?.slice(0, 160));
      const only = await find("issuers", st, a, admin.token);
      check(`${side} R140 loc status=${st}: tim thay dung dia chi`, only?.status === st, JSON.stringify(only)?.slice(0, 120));
    }
    const rev = await find("issuers", "revoked", iRev, admin.token);
    check(`${side} R140 ly do thu hoi doc tu chuoi (status_reason hex -> chu)`, rev?.reason === "thu hoi kiem thu 140", rev?.reason);
    const act = await find("issuers", "active", iAct, admin.token);
    check(`${side} R140 muc co ten tu chi muc: registered=true, label = ten dang ky`, act?.registered === true && act?.label === "Kiem thu giao dich", `${act?.registered} ${act?.label}`);

    // Bo loc chi tra dung trang thai; dem khop tong.
    const pg = await get(`/admin/roster/issuers?status=active&limit=100`, admin.token);
    const items = pg.data?.data?.items ?? [];
    check(`${side} R140 status=active: moi muc deu active (${items.length} muc)`, pg.status === 200 && items.length > 0 && items.every((x) => x.status === "active"), `${pg.status}`);
    const c = pg.data?.data?.counts ?? {};
    const sum = ["active", "suspended", "revoked", "expired", "parent_lost", "did_inactive"].reduce((n, k) => n + (c[k] ?? 0), 0);
    check(`${side} R140 counts: tong cac trang thai = all (${sum} vs ${c.all}), total = counts.active`, sum === c.all && pg.data.data.total === c.active, JSON.stringify(c));
    check(`${side} R140 so dang hoat dong KHAC so tung cap (co ban ghi thu hoi/het han)`, c.active < c.all, JSON.stringify(c));

    // Phan trang: hai trang lien tiep khong trung nhau, tong khong doi.
    const p0 = await get(`/admin/roster/issuers?limit=2&offset=0`, admin.token), p1 = await get(`/admin/roster/issuers?limit=2&offset=2`, admin.token);
    const ids0 = (p0.data?.data?.items ?? []).map((x) => x.address), ids1 = (p1.data?.data?.items ?? []).map((x) => x.address);
    check(`${side} R140 phan trang: 2 muc moi trang, khong trung, total nhu nhau`, ids0.length === 2 && ids1.length === 2 && !ids0.some((x) => ids1.includes(x)) && p0.data.data.total === p1.data.data.total, `${ids0} | ${ids1}`);

    // Hop dong API: loai sai 404, status sai 400 (truoc khi doc chuoi), limit sai 400.
    const bk = await get(`/admin/roster/khac`, admin.token);
    check(`${side} R140 kind khong co -> 404`, bk.status === 404 && err(bk) === "Không có danh sách này", `${bk.status} ${err(bk)}`);
    const bs = await get(`/admin/roster/issuers?status=dang-chay`, admin.token);
    check(`${side} R140 status sai -> 400`, bs.status === 400 && err(bs).startsWith("status: phải là all hoặc một trong active, suspended, revoked, expired, parent_lost, did_inactive"), `${bs.status} ${err(bs)}`);
    const bl = await get(`/admin/roster/issuers?limit=0`, admin.token);
    check(`${side} R140 limit=0 -> 400`, bl.status === 400, `${bl.status} ${err(bl)}`);

    // Quan tri vien: admin KHONG xem duoc (ca tuyen moi lan tuyen cu), root xem duoc kem ban ghi da thu hoi.
    const fa = await get(`/admin/roster/admins`, admin.token);
    check(`${side} R140 admin xem danh sach quan tri vien -> 403`, fa.status === 403 && err(fa) === "Chỉ quản trị gốc xem được danh sách quản trị viên", `${fa.status} ${err(fa)}`);
    const fo = await get(`/admin/admins`, admin.token);
    check(`${side} R140 admin goi tuyen cu /admin/admins -> 403`, fo.status === 403, `${fo.status} ${err(fo)}`);
    const ro = await get(`/admin/admins`, rt.token);
    check(`${side} R140 root goi tuyen cu /admin/admins -> 200`, ro.status === 200, `${ro.status} ${err(ro)}`);
    const ar = await find("admins", "revoked", aRev, rt.token);
    check(`${side} R140 root thay quan tri vien da thu hoi kem ly do`, ar?.status === "revoked" && ar?.reason === "thu hoi admin 140", JSON.stringify(ar)?.slice(0, 160));
    const aa = await find("admins", "active", admin.address, rt.token);
    check(`${side} R140 root thay quan tri vien dang hoat dong`, aa?.status === "active", JSON.stringify(aa)?.slice(0, 120));
    const bsa = await get(`/admin/roster/admins?status=expired`, rt.token);
    check(`${side} R140 admins khong co trang thai expired -> 400`, bsa.status === 400, `${bsa.status} ${err(bsa)}`);

    // Vong 140b (loi production 09/12/2026): ban dau doc get_role/is_active_* cho TUNG dia chi, 4 luong song song => ~60 loi
    // goi, fullnode cong khai tra 429, ca danh sach thanh loi. Rao: so loi goi view khi dung danh sach KHONG tang theo so don
    // vi: chi vai loi goi gop (get_admins, get_issuers, get_root_admin, get_roles_paginated, get_dids_paginated) + is_active_issuer
    // cho don vi do mot don vi cap khac phe duyet + has_active_did cho dia chi chua co DID trong danh sach.
    {
      // Dem moi loi goi view TRU has_active_did (fallback cho dia chi chua co DID trong danh sach get_dids_paginated: tren chuoi
      // that moi don vi cap deu co DID nen = 0; o fullnode gia actor khong nam trong state.owners) va is_active_issuer (rieng ben duoi).
      const SKIP = new Set(["by_hash", "has_active_did", "is_active_issuer"]);
      const tot = () => [...state.calls.entries()].filter(([k]) => !SKIP.has(k)).reduce((n, [, v]) => n + v, 0);
      const perRole = () => (state.calls.get("get_role") ?? 0) + (state.calls.get("is_active_admin") ?? 0);
      await call(base, "POST", "/auth/challenge", { address: iAct }); // xoa dem danh sach
      await new Promise((ok) => setTimeout(ok, 5200)); // het dem quyen 5 s cua middleware (is_active_admin cua chinh admin)
      const b0 = tot(), r0 = perRole(), a0 = state.calls.get("is_active_issuer") ?? 0;
      const lst = await get(`/admin/roster/issuers?status=all&limit=1`, admin.token);
      const used = tot() - b0, nIss = lst.data?.data?.counts?.all ?? 0;
      const delegated = [...state.roles.values()].filter((r) => r.kind !== "admin" && r.approvedBy && r.status === 1).length;
      const activeCalls = (state.calls.get("is_active_issuer") ?? 0) - a0;
      const extra = perRole() - r0 - 1; // tru 1 is_active_admin cua middleware cho chinh nguoi goi
      check(`${side} R140b dung danh sach ${nIss} don vi: khong goi get_role/is_active_admin tung dia chi (${extra}); is_active_issuer chi cho don vi uy quyen (${activeCalls} <= ${delegated})`,
        lst.status === 200 && nIss >= 10 && extra <= 0 && activeCalls <= delegated, `get_role+is_active_admin=${perRole() - r0}; is_active_issuer=${activeCalls}`);
      check(`${side} R140b loi goi view gop (${used}) <= 6 + 2*so trang, KHONG tang theo so don vi (${nIss})`,
        lst.status === 200 && used <= 6 + 2 * Math.ceil(Math.max(nIss, 1) / 200), `tong=${used}`);
    }

    // Tong quan + /stats: so dang hoat dong lay tu cung danh sach.
    const ov = await get(`/admin/overview`, admin.token);
    const ri = ov.data?.data?.roster?.issuers;
    check(`${side} R140 tong quan: roster.issuers.active/total khop counts cua danh sach`, typeof ri?.active === "number" && typeof c.active === "number" && ri.active === c.active && ri.total === c.all, JSON.stringify(ri)?.slice(0, 200));
    const st = await call(base, "GET", "/stats");
    check(`${side} R140 /stats co activeIssuers, activeAdmins, activeDids la so`, ["activeIssuers", "activeAdmins", "activeDids"].every((k) => typeof st.data?.data?.[k] === "number"), JSON.stringify(st.data?.data)?.slice(0, 240));

    // Xoa dem khi ghi: doi chuoi gia roi mot yeu cau GHI thanh cong => lan doc ke tiep thay ngay (khong cho 5 giay).
    state.issuers.delete(iAct); state.roles.set(norm(iAct), { status: 2, mask: 1, kind: "issuer", expires: 0, reason: hexOf("doi sau ghi") });
    await call(base, "POST", "/auth/challenge", { address: iAct });
    const after = await find("issuers", "all", iAct, admin.token);
    check(`${side} R140 sau mot yeu cau ghi thanh cong, danh sach doc lai chuoi ngay (iAct -> revoked)`, after?.status === "revoked", JSON.stringify(after)?.slice(0, 120));

    // DID: danh sach tu get_dids_paginated, loc theo trang thai.
    state.owners.set(norm(iDid), { did: `did:vnu:${norm(iDid)}`, cid: "", hash: "0x" });
    await call(base, "POST", "/auth/challenge", { address: iDid });
    const dd = await find("dids", "suspended", iDid, admin.token);
    check(`${side} R140 DID bi khoa nam trong loc status=suspended`, dd?.status === "suspended" && dd?.did === `did:vnu:${norm(iDid)}`, JSON.stringify(dd)?.slice(0, 160));
    const dall = await get(`/admin/roster/dids?limit=1`, admin.token);
    const dc = dall.data?.data?.counts ?? {};
    check(`${side} R140 DID counts: active+suspended+revoked = all`, (dc.active ?? 0) + (dc.suspended ?? 0) + (dc.revoked ?? 0) === dc.all && dc.all >= 1, JSON.stringify(dc));

    // Chuoi khong tra loi => 502 (khong tra danh sach thieu ma trong nhu day du).
    state.failHttp.add("get_issuers");
    await call(base, "POST", "/auth/challenge", { address: iAct });
    const down = await get(`/admin/roster/issuers`, admin.token);
    check(`${side} R140 get_issuers loi -> 502`, down.status === 502, `${down.status} ${err(down)}`);
    state.failHttp.delete("get_issuers");
  } finally { state.root = rootBefore; state.failHttp.delete("get_issuers"); }
}

// ===== Vong 143 B4: /admin/overview roster.issuers.expiringSoon = so don vi ACTIVE co 0 < expiresAt <= now + 30 ngay =====
// So lieu tinh tren anh chup san co: KHONG them loi goi chuoi (so sanh voi lan do truoc khi gieo them don vi).
async function r143Roster(side, base) {
  console.log(`\n=== ${side} R143 B4 don vi sap het han uy quyen (${base}) ===`);
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
  const admin = await actor(base, "admin", "admin");
  const mk = async () => (await actor(base, "holder")).address;
  const get = (path) => call(base, "GET", path, null, admin.token);
  const nowS = Math.floor(Date.now() / 1000);
  const SKIP = new Set(["by_hash", "has_active_did", "is_active_issuer", "is_active_admin"]);
  const tot = () => [...state.calls.entries()].filter(([k]) => !SKIP.has(k)).reduce((n, [, v]) => n + v, 0);
  const overview = async () => {
    await call(base, "POST", "/auth/challenge", { address: admin.address }); // xoa dem danh sach (yeu cau ghi)
    await sleep(300);
    const b = tot();
    const ov = await get("/admin/overview");
    return { ov, used: tot() - b, ri: ov.data?.data?.roster?.issuers };
  };
  const before = await overview();
  check(`${side} R143 B4 tien de: /admin/overview 200 va roster.issuers co expiringSoon la so (hien ${JSON.stringify(before.ri?.expiringSoon)})`,
    before.ov.status === 200 && typeof before.ri?.expiringSoon === "number", `${before.ov.status} ${JSON.stringify(before.ri)?.slice(0, 200)}`);
  const base0 = before.ri?.expiringSoon;
  // Chuoi gia: moi dia chi mot hoan canh. Chi iSoon va iEdge duoc tinh (active, 0 < han <= 30 ngay).
  const iSoon = await mk(), iEdge = await mk(), iFar = await mk(), iNever = await mk(), iPast = await mk(), iRevSoon = await mk(), iSusSoon = await mk();
  const D = 86400;
  state.roles.set(norm(iSoon), { status: 1, mask: 1, kind: "issuer", expires: nowS + 10 * D });
  state.roles.set(norm(iEdge), { status: 1, mask: 1, kind: "issuer", expires: nowS + 30 * D - 3600 }); // con 29 ngay 23 gio
  state.roles.set(norm(iFar), { status: 1, mask: 1, kind: "issuer", expires: nowS + 30 * D + 3600 });   // vua qua 30 ngay: khong tinh
  state.roles.set(norm(iNever), { status: 1, mask: 1, kind: "issuer", expires: 0 });                      // khong han: khong tinh
  state.roles.set(norm(iPast), { status: 1, mask: 1, kind: "issuer", expires: nowS - 3600 });             // da het han => trang thai expired: khong tinh
  state.roles.set(norm(iRevSoon), { status: 2, mask: 1, kind: "issuer", expires: nowS + 5 * D });         // da thu hoi: khong tinh
  state.roles.set(norm(iSusSoon), { status: 3, mask: 1, kind: "issuer", expires: nowS + 5 * D });         // dang tam ngung: khong tinh
  for (const a of [iSoon, iEdge, iFar, iNever]) state.issuers.add(a); // is_active_issuer = true cho cac don vi con hieu luc
  const after = await overview();
  check(`${side} R143 B4 expiringSoon tang dung 2 (chi iSoon 10 ngay va iEdge 29 ngay 23 gio; ${base0} -> ${after.ri?.expiringSoon})`,
    typeof base0 === "number" && after.ov.status === 200 && after.ri?.expiringSoon === base0 + 2, `${after.ov.status} ${JSON.stringify(after.ri)?.slice(0, 220)}`);
  check(`${side} R143 B4 active/total van khop danh sach (roster.issuers.active = counts.active)`, after.ov.status === 200 && after.ri?.active === (await get("/admin/roster/issuers?limit=1")).data?.data?.counts?.active, JSON.stringify(after.ri)?.slice(0, 160));
  check(`${side} R143 B4 KHONG them loi goi chuoi khi them 7 don vi (${before.used} -> ${after.used})`, after.ov.status === 200 && after.used <= before.used, `truoc ${before.used}, sau ${after.used}`);
  // Chuoi khong doc duoc => summary null nhu cu (khong bia 0).
  state.failHttp.add("get_issuers");
  await call(base, "POST", "/auth/challenge", { address: admin.address });
  const down = await get("/admin/overview");
  state.failHttp.delete("get_issuers");
  check(`${side} R143 B4 get_issuers loi => /admin/overview 200 va roster.issuers null (khong bia expiringSoon)`, down.status === 200 && down.data?.data?.roster?.issuers === null, `${down.status} ${JSON.stringify(down.data?.data?.roster?.issuers)}`);
  for (const a of [iSoon, iEdge, iFar, iNever, iPast, iRevSoon, iSusSoon]) { state.roles.delete(norm(a)); state.issuers.delete(a); }
}

try {
  for (const [side, base] of SIDES) { if (process.env.ONLY_ROLE_UNIFY !== "1") await run(side, base); await roleUnify(side, base); await renewCases(side, base); await rosterCases(side, base); await r143Roster(side, base); }
  for (const [key, v] of Object.entries(statuses)) {
    if (key === "__m3detail") {
      for (const [k, dv] of Object.entries(v)) if (dv.TS !== undefined && dv.Go !== undefined && dv.TS !== dv.Go) check(`doi chieu M-3 detail ${k}: TS=${dv.TS} Go=${dv.Go}`, false);
      continue;
    }
    if (v.TS !== undefined && v.Go !== undefined && v.TS !== v.Go) check(`doi chieu ${key}: TS=${v.TS} Go=${v.Go}`, false);
  }
} catch (e) {
  check("kich ban chay het", false, String(e?.stack ?? e));
} finally {
  server.close();
}
const failed = results.filter((r) => !r.passed);
console.log(`\n${results.length - failed.length}/${results.length} PASS  -- ${failed.length ? failed.length + " FAIL" : "xac minh giao dich doi chieu du tham so (goi v2)"}`);
process.exit(failed.length ? 1 : 0);
