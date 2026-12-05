// LUONG DAY DU tren he thong that: vong doi vai tro, uy quyen, trang thai van bang, bien gioi may chu, mat khoa, chuyen root.
//
//   cd frontend && PHASE=A ../tests/node_modules/.bin/tsx ../eval/live/03-flows.mjs
//
// Chia pha vi mot so thao tac CHI ROOT lam duoc (script khong co khoa root). Cuoi moi pha co thao tac root, script ghi
// eval/results/<ngay>/root-plan.jsonl va DUNG; nguoi dung chay `! bash eval/live/root-ops.sh`, roi chay pha ke tiep.
// Pha sau doc root-result.json nhung KHONG tin no mot minh: moi giao dich duoc kiem lai bang /transactions/by_hash
// (thanh cong, nguoi gui = root, dung ham, dung tham so) va bang view tren chuoi.
//
//   A  sinh vi + DID + gom von (04-sweep neu bank < 3 MOVE) + F1 + F3/F5/F6/F8 khong can root + F4(cap lai am)
//      -> ke hoach R1..R5: grant_admin A2..A5, approve_issuer P (mask 33 + uy quyen)
//   B  kiem R1..R5; F2 (da admin) + F4 (uy quyen) + F7 (mat khoa)
//      -> ke hoach R6..R8: revoke_admin A3, admin_suspend_did A4, admin_revoke_did A5
//   C  kiem R6..R8; F2 phan con lai (mat quyen)
//      -> ke hoach R9: admin_reactivate_did A4 (va R10 propose_root(T) neu ROOT_TRANSFER=1)
//   D  kiem R9 (R10); A4 co lai quyen; (ROOT_TRANSFER=1: F9 phan 1 -> ke hoach R11 cancel_root_transfer) ; tong ket
//   E  chi khi ROOT_TRANSFER=1: kiem R11; F9 phan 2; tong ket
//
// Bien moi truong: PHASE (A..E), ROOT_TRANSFER=1 (bat F9), FORCE=1 (cho phep chay lai pha A: tao bo vi MOI),
// EXPIRY_S (han uy quyen cua issuer het han, mac dinh 75 s), API_BASE...
// Ket qua: eval/results/<ngay>/raw/flows-<PHASE>.json (ghi ke ca khi loi giua chung), trang thai lien pha: raw/flows-state.json
// (chi dia chi + ten vi, KHONG khoa/JWT; khoa o $LIVE_HOME/ (mac dinh ~/.vnu-trust-prod-9ef9)/wallets.json).
// Khong gui accept_root that (lib tu choi); moi ca am khang dinh MA abort hex + TEN hang so, hoac ma HTTP + thong diep.
import { readFileSync, writeFileSync, mkdirSync, existsSync, renameSync, appendFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as L from "./lib.mjs";
import { MOD, CFG, RAW, OUT } from "./config.mjs";
import { sweep } from "./04-sweep.mjs";

const PHASE = String(process.env.PHASE ?? process.argv.find((a) => /^([A-Ea-e]|[Aa][23])$/.test(a)) ?? "").toUpperCase();
const ROOT_TRANSFER = process.env.ROOT_TRANSFER === "1";
const EXPIRY_S = Number(process.env.EXPIRY_S ?? 75);
const PHASES = ROOT_TRANSFER ? ["A", "B", "C", "D", "E"] : ["A", "B", "C", "D"];
if (!PHASES.includes(PHASE) && PHASE !== "A2" && PHASE !== "A3") {
  console.error(`Dung: PHASE=${PHASES.join("|")}|A2 tsx ../eval/live/03-flows.mjs${ROOT_TRANSFER ? "" : "   (PHASE=E chi khi ROOT_TRANSFER=1)"}`);
  process.exit(2);
}

const STATE_FILE = `${RAW}/flows-state.json`;
const PLAN_FILE = `${OUT}/root-plan.jsonl`;
const RESULT_FILE = `${OUT}/root-result.json`;
const MOVE = (x) => BigInt(Math.round(x * 1e8));
const fmt = (b) => (Number(b) / 1e8).toFixed(4) + " MOVE";
const enc = encodeURIComponent;
const FN = (m, f) => `${MOD[m]}::${f}`;
const rndHash = () => L.hex(randomBytes(32));
const rndRoot = () => L.hex(randomBytes(32));
const rndIndex = () => 100_000 + Math.floor(Math.random() * 30_000); // chi so ngau nhien it khi trung
const reasonHex = (s) => L.utf8Hex(s);
const bogusTx = () => L.hex(randomBytes(32));

// ---------------------------------------------------------------- bo vi
// ten vi -> {f: von (MOVE), e: dang ky thuc the o may chu (1/0), did: dang ky DID tren chuoi (mac dinh 1)}
const SPEC = {
  a2: { f: 0.05, e: 1 }, a3: { f: 0.05, e: 1 }, a4: { f: 0.05, e: 1 }, a5: { f: 0.05, e: 1 },
  p: { f: 0.15, e: 1 }, s: { f: 0.12, e: 1 }, s2: { f: 0.06, e: 1 },
  x1: { f: 0.03, e: 1 }, x2: { f: 0, e: 0, did: 0 },
  i1: { f: 0.3, e: 1 }, i2: { f: 0.08, e: 1 }, i3: { f: 0.1, e: 1 }, i4: { f: 0.1, e: 1 },
  h0: { f: 0.05, e: 1 }, h1: { f: 0.05, e: 1 }, h2: { f: 0.05, e: 1 },
  d1: { f: 0.05, e: 1 }, d2: { f: 0.04, e: 0 }, d3: { f: 0.04, e: 0 }, d4: { f: 0.04, e: 0 }, d5: { f: 0.04, e: 0 },
  ...(ROOT_TRANSFER ? { t: { f: 0.03, e: 1 } } : {}),
};

let S = null; // trang thai lien pha
function loadState() { try { return JSON.parse(readFileSync(STATE_FILE, "utf8")); } catch { return null; } }
function saveState() { mkdirSync(RAW, { recursive: true }); writeFileSync(STATE_FILE, JSON.stringify(S, null, 1)); }

const W = {}; // vai -> vi (co khoa, chi trong bo nho)
function loadWallets() {
  for (const [role, v] of Object.entries(S.wallets)) {
    const w = L.walletNamed(v.name, { create: false });
    if (!w) throw new Error(`khong thay vi ${v.name} (${role}) trong $LIVE_HOME/ (mac dinh ~/.vnu-trust-prod-9ef9)/wallets.json`);
    if (w.address !== v.address) throw new Error(`vi ${v.name}: dia chi khong khop flows-state.json`);
    W[role] = w;
  }
}

// ---------------------------------------------------------------- khoi tao ghi ket qua
S = loadState();
if (PHASE === "A") {
  if (S && S.done?.includes("A") && process.env.FORCE !== "1") {
    console.error("Pha A da chay (flows-state.json co done=A). Chay lai se tao bo vi MOI va luu ke hoach cu: FORCE=1 de dong y.");
    process.exit(2);
  }
} else {
  if (!S) { console.error("Chua co raw/flows-state.json: chay PHASE=A truoc."); process.exit(2); }
  const prev = PHASE === "A2" || PHASE === "A3" ? "A" : PHASES[PHASES.indexOf(PHASE) - 1];
  if (!S.done?.includes(prev)) { console.error(`Pha ${prev} chua xong (done=${JSON.stringify(S.done)}): chay PHASE=${prev} truoc.`); process.exit(2); }
}
const stampFor = S?.stamp ?? L.stamp();
const rec = new L.Rec(`${RAW}/flows-${PHASE}.json`, { script: "03-flows", phase: PHASE, stamp: stampFor, rootTransfer: ROOT_TRANSFER });
const call = L.mkApi(rec);

// ---------------------------------------------------------------- tien ich ghi ca
const C = (id, group, desc, expect, actual, ok, extra = {}) => rec.case({ id, group, desc, expect, actual, ok, ...extra });
const OBS = (id, group, desc, actual) => rec.case({ id, group, desc, expect: "", actual, kind: "observe" });
/** Ca HTTP: status (so hoac mang) va, neu co, thong diep khop `re`. */
function hcase(id, group, desc, r, want, re) {
  const okS = Array.isArray(want) ? want.includes(r.status) : r.status === want;
  const txt = L.errText(r);
  const okM = re ? re.test(txt) : true;
  return C(id, group, desc, `HTTP ${want}${re ? " + " + re : ""}`, `HTTP ${r.status} ${txt}`, okS && okM, { ms: r.ms });
}
/** Ca am tren chuoi: mo phong phai abort dung ma hex (kem ten hang so). o.observe: chi ghi nhan. */
async function ab(id, group, desc, w, fn, args, code, o = {}) {
  const r = await L.expectAbort(w, fn, args, code, o.maxGas);
  const exp = `abort ${code} ${L.ABORT[code] ?? ""}`.trim();
  const act = r.ok ? `abort ${r.got} ${r.name}` : `${r.got ? `abort ${r.got} ${r.name ?? "?"}: ` : ""}${r.vm}`;
  if (o.observe) return { ...r, row: rec.case({ id, group, desc, expect: exp, actual: act, kind: "observe" }) };
  C(id, group, desc, exp, act, r.ok, { gas: r.gas });
  return r;
}
/** Ca duong tinh: mo phong phai THANH CONG. */
async function simOk(id, group, desc, w, fn, args, maxGas = 100_000) {
  let r;
  try { r = await L.simulate(w, fn, args, maxGas); } catch (e) { r = { ok: false, vm: `loi mo phong: ${String(e.message).slice(0, 200)}`, gas: null }; }
  C(id, group, desc, "mo phong thanh cong", r.ok ? `thanh cong, gas ${r.gas}` : r.vm, r.ok, { gas: r.gas });
  return r;
}
/** Gui giao dich that va ghi vao danh sach giao dich. o.expectFail: giao dich du kien that bai (khong tinh loi). */
async function tx(label, w, fn, args, o = {}) {
  const { expectFail, ...so } = o;
  const t = await L.submit(w, fn, args, { maxGas: 100_000, ...so });
  if (expectFail) {
    rec.data.tx.push({ name: label, ok: t.ok, gas: t.gas, ms: L.rms(t.ms), msPost: L.rms(t.msPost), hash: t.hash, vm: t.vm, expectFail: true, who: w.name });
    console.log(`  TX*   ${label}  gas=${t.gas} ok=${t.ok}${t.ok ? "" : "  vm=" + t.vm}`);
  } else rec.tx(label, t, { who: w.name });
  return t;
}
async function section(name, fn) {
  console.log(`\n===== ${name}`);
  try { await fn(); } catch (e) { rec.error(name, e); }
}
async function login(w) {
  try { await L.login(call, w); return true; } catch (e) { rec.error(`dang nhap ${w.name}`, e); return false; }
}
/** Cho /auth/me bao vai tro `role` (me dong bo vai tro theo chuoi). */
async function awaitRole(w, role, maxMs = 45_000) {
  const t0 = L.now();
  while (L.now() - t0 < maxMs) {
    const me = await call("GET", "/auth/me", null, w.token, { name: "GET /auth/me (poll vai tro)" });
    if (me.d?.entity?.role === role) return true;
    await L.sleep(800);
  }
  return false;
}
async function reg(w, label) {
  const r = await call("POST", "/entities/register", { address: w.address, publicKeyHex: w.publicKeyHex, did: w.did, label });
  return r.status === 201 || r.status === 409;
}
const vBool = async (fn, args) => (await L.view(fn, args))?.[0];
const chainStatus = async (issuer, idx) => L.view(FN("sl", "get_status"), [issuer, String(idx)]);

/**
 * Cap mot lo cho `holders` (vong tron): chi so tu /issuer/status-list/free (hoac o.indices), neo tren chuoi, roi POST.
 * o: {indices, vcType, post=false de khong POST, validUntil/issuedAt/expiresAt/subject/validFrom}. Tra lot (+ txHash, post).
 */
async function issueLot(label, issuer, holders, o = {}) {
  let indices = o.indices;
  if (!indices) {
    const fr = await call("GET", `/issuer/status-list/free?count=${holders.length}`, null, issuer.token, { name: "GET /issuer/status-list/free" });
    if (fr.status !== 200) throw new Error(`status-list/free ${fr.status} ${L.errText(fr)}`);
    indices = fr.d.indices;
  }
  const lot = await L.buildLot({
    issuer, holderOf: (i) => holders[i % holders.length], indices, vcType: o.vcType ?? 1, subject: o.subject,
    validFrom: o.validFrom, validUntil: o.validUntil, issuedAt: o.issuedAt, expiresAt: o.expiresAt,
  });
  const t = await tx(`anchor_batch(${indices.length}) ${label}`, issuer, FN("anchor", "anchor_batch"), [lot.root, String(lot.vcType), indices.map(String)], { maxGas: 300_000 });
  if (!t.ok) throw new Error(`anchor_batch ${label}: ${t.vm}`);
  lot.txHash = t.hash;
  if (o.post !== false) {
    lot.post = await call("POST", "/issuer/credentials", { txHash: t.hash, root: lot.root, vcType: lot.vcType, items: lot.items }, issuer.token, { name: "POST /issuer/credentials" });
    if (lot.post.status !== 201) throw new Error(`POST /issuer/credentials ${label}: ${lot.post.status} ${L.errText(lot.post)}`);
  }
  return lot;
}
/** Duong dan tuyet doi cua van bang trong URL. */
const vcPath = (lot, i) => enc(lot.docs[i].id);

/** Admin cap quyen issuer qua giao dich that + POST chi muc. Tra {t, p}. */
async function approveIssuerAs(label, admin, target, mask, { expires = 0, cid = "0x", hash = "0x", post = true } = {}) {
  const t = await tx(label, admin, FN("auth", "approve_issuer"), [target.address, String(mask), cid, hash, String(expires)]);
  let p = null;
  if (t.ok && post) p = await call("POST", "/admin/authority/issuers", { address: target.address, vcTypeMask: mask, expiresAt: expires, txHash: t.hash }, admin.token);
  return { t, p };
}
/** Admin doi trang thai issuer (suspend_issuer / reactivate_issuer / revoke_issuer) + POST chi muc. */
async function issuerStatusAs(admin, target, status, reason) {
  const fn = { suspended: "suspend_issuer", active: "reactivate_issuer", revoked: "revoke_issuer" }[status];
  const t = await tx(`${fn} ${target.name}`, admin, FN("auth", fn), [target.address, reasonHex(reason)]);
  let p = null;
  if (t.ok) p = await call("POST", `/admin/authority/issuers/${target.address}/status`, { status, reason, txHash: t.hash }, admin.token);
  return { t, p };
}
/** anchor_batch gia de thu quyen cua mot issuer (khong ghi gi). */
const anchorArgs = () => [rndRoot(), "1", [String(rndIndex())]];

/** 9 ca mo phong dung chung giua pha A va pha A2 (cung id, ky vong, ham, tham so). args la ham de moi lan sinh gia tri ngau nhien moi. */
const flowCases = () => ({
  "F1.8": { group: "F1", desc: "d2 tu mo DID bi admin khoa -> NOT_SELF_SUSPENDED", w: W.d2, fn: FN("did", "reactivate_own_did"), args: () => [], code: "0x7da" },
  "F1.15": { group: "F1", desc: "d4 dang ky DID lai -> DID_PERMANENTLY_REVOKED", w: W.d4, fn: FN("did", "register_did"), args: () => [L.utf8Hex(W.d4.did), L.utf8Hex(L.fakeCid()), rndHash()], code: "0x7dd" },
  "F1.16": { group: "F1", desc: "d4 cap nhat tai lieu DID da thu hoi -> DID_NOT_ACTIVE", w: W.d4, fn: FN("did", "update_did_document"), args: () => [L.utf8Hex(L.fakeCid()), rndHash(), "1"], code: "0x7d3" },
  "F1.17": { group: "F1", desc: "d4 tu mo DID da thu hoi -> DID_NOT_SUSPENDED", w: W.d4, fn: FN("did", "reactivate_own_did"), args: () => [], code: "0x7d4" },
  "F1.21": { group: "F1", desc: "update_did_document sai version (1 thay vi 2) -> STABLE_DID_VERSION", w: W.d5, fn: FN("did", "update_did_document"), args: () => [L.utf8Hex(L.fakeCid()), rndHash(), "1"], code: "0x7d9" },
  "F1.22": { group: "F1", desc: "update_did_document CID qua ngan -> INVALID_CID", w: W.d5, fn: FN("did", "update_did_document"), args: () => [L.utf8Hex("short"), rndHash(), "2"], code: "0x7d8" },
  "F1.23": { group: "F1", desc: "update_did_document hash 31 byte -> HASH_WRONG_LENGTH", w: W.d5, fn: FN("did", "update_did_document"), args: () => [L.utf8Hex(L.fakeCid()), "0x" + "ab".repeat(31), "2"], code: "0xfa1" },
  "F3.6": { group: "F3", desc: "I3 anchor_batch (mo phong) sau kich hoat lai", w: W.i3, fn: FN("anchor", "anchor_batch"), args: anchorArgs, sim: true },
  "F3.13": { group: "F3", desc: "I3 anchor_batch (mo phong) sau khi cap lai", w: W.i3, fn: FN("anchor", "anchor_batch"), args: anchorArgs, sim: true },
});
async function runFlowCase(id, descSuffix = "") {
  const c = flowCases()[id];
  const desc = c.desc + descSuffix;
  return c.sim ? simOk(id, c.group, desc, c.w, c.fn, c.args()) : ab(id, c.group, desc, c.w, c.fn, c.args(), c.code);
}

// ---------------------------------------------------------------- DOI DAC TA (goi 0xb791, 04/12/2026)
// Dac ta: .run/agent/92-spec.md muc C (hop dong) va D1 (backend). authority::admin_revoke_did va vc_anchor::admin_revoke_root
// CHI ROOT goi duoc (assert_is_root -> NOT_ROOT_ADMIN 0x3e9); POST /admin/batches/{root}/revoke va POST /admin/dids/{addr}/status
// voi status=revoked tra 403 (thong diep chua root_admin) TRUOC 404/xac minh giao dich. Cac ca cu F1.13 va F5.16/F5.17 (admin
// thu hoi duoc) la hanh vi cua hop dong CU, nen doi ky vong thanh: admin bi tu choi; viec thu hoi that do root lam (R12, R13 trong
// root-plan), va hieu ung duoc kiem o pha B (B9).
async function rootOnlyNegatives(A1, D4, lot) {
  await ab("F1.13", "F1", "[doi dac ta C/D1] admin_revoke_did d4 -> NOT_ROOT_ADMIN (chi root)", A1, FN("auth", "admin_revoke_did"), [D4.address, reasonHex("do thu: thu hoi")], "0x3e9");
  hcase("F1.13b", "F1", "[doi dac ta D1] POST /admin/dids/{d4}/status revoked boi admin -> 403 root_admin", await call("POST", `/admin/dids/${D4.address}/status`, { status: "revoked", reason: "do thu: thu hoi", txHash: bogusTx() }, A1.token), 403, /root_admin/);
  await ab("F5.16", "F5", "[doi dac ta C] admin_revoke_root -> NOT_ROOT_ADMIN (chi root)", A1, FN("anchor", "admin_revoke_root"), [lot.root, reasonHex("do thu: thu hoi lo")], "0x3e9");
  hcase("F5.16b", "F5", "[doi dac ta D1] POST /admin/batches/{root}/revoke boi admin -> 403 root_admin", await call("POST", `/admin/batches/${lot.root}/revoke`, { reason: "do thu: thu hoi lo", txHash: bogusTx() }, A1.token), 403, /root_admin/);
  const g = await L.view(FN("anchor", "get_root"), [lot.root]);
  C("F5.16c", "F5", "lo chua bi thu hoi sau khi admin bi tu choi (get_root.revoked=false)", "exists, revoked=false", JSON.stringify(g), g?.[0] === true && g?.[5] === false);
}
/** Luu phan CONG KHAI cua mot lo (khong khoa) de pha sau dung lai cho F6.8. */
function compactLot(lot) {
  return { root: lot.root, vcType: lot.vcType, indices: lot.indices, docs: [lot.docs[0]],
    items: [{ merkleProof: lot.items[0].merkleProof, proofValue: lot.items[0].proofValue }], txHash: lot.txHash };
}
function planRootOps() {
  addPlan("R12", "authority::admin_revoke_did", [`address:${W.d4.address}`, `hex:${reasonHex("do thu: root thu hoi DID d4")}`], "root thu hoi vinh vien DID d4 (admin khong con quyen nay)");
  addPlan("R13", "vc_anchor::admin_revoke_root", [`hex:${S.lr.root}`, `hex:${reasonHex("do thu: root thu hoi lo")}`], "root thu hoi ca lo LR");
}

// ---------------------------------------------------------------- ke hoach root
function readPlan() {
  const out = {};
  if (!existsSync(PLAN_FILE)) return out;
  for (const line of readFileSync(PLAN_FILE, "utf8").split("\n")) { if (line.trim()) { const r = JSON.parse(line); out[r.id] = r; } }
  return out;
}
function addPlan(id, fn, args, why) {
  if (readPlan()[id]) return;
  mkdirSync(OUT, { recursive: true });
  appendFileSync(PLAN_FILE, JSON.stringify({ id, fn, args, why }) + "\n");
}
function announce(next) {
  const pend = Object.keys(readPlan()).filter((id) => { try { return JSON.parse(readFileSync(RESULT_FILE, "utf8"))[id]?.ok !== true; } catch { return true; } });
  console.log("\n==================================================================");
  console.log(`THAO TAC ROOT can nguoi dung (script khong co khoa root): ${pend.join(", ")}`);
  console.log("  Xem truoc : bash eval/live/root-ops.sh --dry");
  console.log("  Chay that : ! bash eval/live/root-ops.sh");
  console.log(`  Roi chay  : cd frontend && PHASE=${next}${ROOT_TRANSFER ? " ROOT_TRANSFER=1" : ""} ../tests/node_modules/.bin/tsx ../eval/live/03-flows.mjs`);
  console.log("==================================================================");
}
const argsMatch = (planArgs, got) => Array.isArray(got) && got.length === planArgs.length && planArgs.every((a, i) => {
  const k = a.slice(0, a.indexOf(":")), v = a.slice(a.indexOf(":") + 1);
  if (k === "address") return L.normAddr(v) === L.normAddr(got[i]);
  if (k === "u64") return String(got[i]) === String(v);
  return String(got[i]).toLowerCase() === v.toLowerCase();
});
/**
 * Kiem cac thao tac root: khong tin root-result.json mot minh, doc lai giao dich tu fullnode.
 * Tra {id: giao dich da kiem | null}.
 */
async function verifyRootOps(group, ids) {
  const plan = readPlan();
  let results = {};
  try { results = JSON.parse(readFileSync(RESULT_FILE, "utf8")); } catch { /* chua co */ }
  const out = {};
  for (const id of ids) {
    const p = plan[id], r = results[id];
    const desc = `${id}: ${p ? p.fn + " - " + p.why : "khong co trong ke hoach"}`;
    if (!p) { C(`ROOT.${id}`, group, desc, "co trong root-plan.jsonl", "khong co", false); out[id] = null; continue; }
    if (!r?.ok || !r.hash) { C(`ROOT.${id}`, group, desc, "root-result.json co ok=true + hash", JSON.stringify(r ?? null).slice(0, 200), false); out[id] = null; continue; }
    const t = await L.txByHash(r.hash);
    const parts = String(t?.payload?.function ?? "").split("::");
    const okTx = !!t && t.type === "user_transaction" && t.success === true
      && L.normAddr(t.sender) === L.normAddr(CFG.ROOT)
      && parts.length === 3 && L.normAddr(parts[0]) === CFG.PKG && `${parts[1]}::${parts[2]}` === p.fn
      && argsMatch(p.args, t.payload.arguments);
    C(`ROOT.${id}`, group, desc, "tren chuoi: thanh cong, nguoi gui = root, dung ham + tham so",
      t ? `success=${t.success} sender=${String(t.sender).slice(0, 12)} fn=${parts.slice(1).join("::")} vm=${t.vm_status}` : "khong thay giao dich " + r.hash, okTx);
    out[id] = okTx ? t : null;
  }
  return out;
}

// ================================================================ PHA A
async function phaseA() {
  const bankW = () => W.bank;
  await section("A0 rao an toan, von, bo vi", async () => {
    const pf = await L.preflight(call);
    C("A0.preflight", "harness", "preflight: /health go + verifyOnChain=true + get_root_admin == root", "dat", `cold=${pf.cold}`, true, { ms: pf.ms });
    W.bank = L.walletNamed("bank", { create: false });
    W.admin = L.walletNamed("admin", { create: false });
    if (!W.bank || !W.admin) throw new Error("chua co vi bank/admin: chay 00-prepare.mjs");
    const need = Object.values(SPEC).reduce((s, v) => s + v.f, 0) + 0.15;
    let bal = await L.balance(W.bank.address);
    if (bal < MOVE(3)) {
      console.log(`  bank ${fmt(bal)} < 3 MOVE: gom so du cac vi cu (04-sweep)`);
      bal = (await sweep({})).bankAfter;
    }
    if (bal < MOVE(need)) throw new Error(`bank chi con ${fmt(bal)}, can >= ${need.toFixed(2)} MOVE`);
    const ab1 = await L.balance(W.admin.address);
    if (ab1 < MOVE(0.3)) await L.fundFrom(W.bank, W.admin, MOVE(0.3) - ab1);
    rec.data.refs.bankBefore = String(await L.balance(W.bank.address));

    // bo vi MOI, luu ten + dia chi TRUOC khi nap tien
    if (S) {
      for (const f of [PLAN_FILE, RESULT_FILE]) if (existsSync(f)) renameSync(f, `${f}.bak-${S.stamp}`);
    }
    S = { stamp: L.stamp(), wallets: {}, done: [], rootTransfer: ROOT_TRANSFER };
    for (const role of Object.keys(SPEC)) {
      W[role] = L.walletNamed(`fl-${S.stamp}-${role}`);
      S.wallets[role] = { name: W[role].name, address: W[role].address };
    }
    S.wallets.bank = { name: "bank", address: W.bank.address };
    S.wallets.admin = { name: "admin", address: W.admin.address };
    saveState();
    rec.data.meta.stamp = S.stamp;
    rec.data.refs.wallets = Object.fromEntries(Object.entries(S.wallets).map(([k, v]) => [k, v.address]));
    for (const [role, spec] of Object.entries(SPEC)) {
      if (spec.f > 0) await L.fundFrom(W.bank, W[role], MOVE(spec.f));
    }
    C("A0.fund", "harness", "cap von cho bo vi thu", "tat ca vi co von", `${Object.keys(SPEC).length} vi`, true);
  });
  if (!W.i1) return; // A0 hong giua chung: chua co bo vi, dung

  await section("A1 DID tren chuoi + dang ky thuc the", async () => {
    const roles = Object.entries(SPEC).filter(([, v]) => v.did !== 0).map(([r]) => r);
    S.regs = {};
    for (let i = 0; i < roles.length; i += 5) {
      await Promise.all(roles.slice(i, i + 5).map(async (r) => {
        const x = await L.registerDidFast(W[r]);
        S.regs[r] = { cid: x.cid };
        W[r].reg = x;
        if (!x.tx.ok) throw new Error(`register_did ${r}: ${x.tx.vm}`);
        rec.tx(`register_did(fast) ${r}`, x.tx, { who: W[r].name });
      }));
    }
    for (const [r, v] of Object.entries(SPEC)) if (v.e) await reg(W[r], `Flows ${r}`);
    saveState();
    C("A1.did", "harness", "register_did (CID gia dung hinh dang CIDv1) + POST /entities/register", "tat ca thanh cong", `${roles.length} DID`, true);
  });

  const { admin: A1, i1: I1, i2: I2, i3: I3, i4: I4, h0: H0, h1: H1, h2: H2, d1: D1, d2: D2, d3: D3, d4: D4, d5: D5, x2: X2 } = W;
  await section("A2 dang nhap + cap quyen issuer I1, I2, I3 (admin A1)", async () => {
    for (const w of [A1, I1, I2, I3, H1, H2, D1]) await login(w);
    const me = await call("GET", "/auth/me", null, A1.token);
    C("A2.admin", "harness", "admin thu A1 la admin tren chuoi", "role=admin, isActiveAdmin", `role=${me.d?.entity?.role} onChain=${JSON.stringify(me.d?.onChain)}`, me.d?.entity?.role === "admin" && me.d?.onChain?.isActiveAdmin === true);
    for (const [w, mask] of [[I1, 7], [I2, 1], [I3, 7]]) {
      const { t, p } = await approveIssuerAs(`approve_issuer ${w.name}`, A1, w, mask);
      C(`A2.${w.name}`, "harness", `A1 cap issuer ${w.name} mask ${mask} (tx + POST chi muc)`, "tx ok + POST 201", `tx=${t.ok} POST=${p?.status}`, t.ok && p?.status === 201);
    }
  });

  // ------------------------------------------------ F1: DID
  await section("F1 vong doi DID (b1-b6, e10)", async () => {
    const group = "F1";
    // d1: tu khoa / tu mo, kem tuyen /did/self-status; can /did/save de may chu biet DID
    const sv = await call("POST", "/did/save", { did: D1.did, documentCid: D1.reg.cid, documentHash: D1.reg.docHash, docJson: D1.reg.doc, txHash: D1.reg.tx.hash }, D1.token);
    hcase("F1.0", group, "d1: POST /did/save (DID cid gia)", sv, 201);
    const sus = await tx("suspend_own_did d1", D1, FN("did", "suspend_own_did"), []);
    C("F1.1", group, "d1 tu khoa DID: giao dich ok, has_active_did=false", "ok, false", `tx=${sus.ok} active=${await vBool(FN("did", "has_active_did"), [D1.address])}`, sus.ok && (await vBool(FN("did", "has_active_did"), [D1.address])) === false);
    hcase("F1.2", group, "POST /did/self-status suspended (d1)", await call("POST", "/did/self-status", { status: "suspended", txHash: sus.hash }, D1.token), 200);
    const rea = await tx("reactivate_own_did d1", D1, FN("did", "reactivate_own_did"), []);
    C("F1.3", group, "d1 tu mo DID: giao dich ok, has_active_did=true", "ok, true", `tx=${rea.ok} active=${await vBool(FN("did", "has_active_did"), [D1.address])}`, rea.ok && (await vBool(FN("did", "has_active_did"), [D1.address])) === true);
    hcase("F1.4", group, "POST /did/self-status active (d1)", await call("POST", "/did/self-status", { status: "active", txHash: rea.hash }, D1.token), 200);
    S.d1SuspendTx = sus.hash;
    hcase("F1.5", group, "phat lai txHash suspend cu khi DID dang active -> 409 (chuoi khong khop)", await call("POST", "/did/self-status", { status: "suspended", txHash: sus.hash }, D1.token), 409, /không khớp thao tác/);

    // d2: admin khoa => chu khong tu mo duoc (0x7da); admin mo duoc
    const a2s = await tx("admin_suspend_did d2", A1, FN("auth", "admin_suspend_did"), [D2.address, reasonHex("do thu: khoa")]);
    C("F1.6", group, "admin A1 khoa DID d2 (giao dich ok)", "ok", `tx=${a2s.ok} ${a2s.vm}`, a2s.ok);
    const a2post = await call("POST", `/admin/dids/${D2.address}/status`, { status: "suspended", reason: "do thu: khoa", txHash: a2s.hash }, A1.token);
    hcase("F1.7", group, "POST /admin/dids/{d2}/status suspended (DID chua ghi danh thuc the)", a2post, 200);
    await runFlowCase("F1.8");
    const a2r = await tx("admin_reactivate_did d2", A1, FN("auth", "admin_reactivate_did"), [D2.address, reasonHex("do thu: mo")]);
    C("F1.9", group, "admin mo lai DID d2", "ok, active", `tx=${a2r.ok} active=${await vBool(FN("did", "has_active_did"), [D2.address])}`, a2r.ok && (await vBool(FN("did", "has_active_did"), [D2.address])) === true);
    S.d2SuspendTx = a2s.hash;
    hcase("F1.10", group, "phat lai tx admin khoa d2 khi DID dang active -> 409", await call("POST", `/admin/dids/${D2.address}/status`, { status: "suspended", reason: "do thu: khoa", txHash: a2s.hash }, A1.token), 409, /không khớp thao tác/);

    // d3: chu tu khoa => admin mo khong duoc (0x7dc)
    const d3s = await tx("suspend_own_did d3", D3, FN("did", "suspend_own_did"), []);
    S.d3SuspendTx = d3s.hash;
    await ab("F1.11", group, "admin mo DID do CHU tu khoa -> OWNER_LOCKED", A1, FN("auth", "admin_reactivate_did"), [D3.address, reasonHex("do thu")], "0x7dc");
    const d3r = await tx("reactivate_own_did d3", D3, FN("did", "reactivate_own_did"), []);
    C("F1.12", group, "d3 tu mo lai DID cua minh", "ok", `tx=${d3r.ok}`, d3r.ok);

    // d4: thu hoi vinh vien. DOI DAC TA: chi root thu hoi duoc (R12); F1.14-F1.18 chuyen sang pha B (B9) sau khi root thu hoi.
    // F1.13 (am: admin bi tu choi) chay cung F5.16 trong khoi rootOnlyNegatives o phan lo.

    // d5: cap nhat tai lieu DID dung / sai version
    const cid2 = L.fakeCid();
    const h2 = rndHash();
    const up = await tx("update_did_document d5", D5, FN("did", "update_did_document"), [L.utf8Hex(cid2), h2, "1"]);
    C("F1.19", group, "d5 update_did_document dung version=1", "ok", `tx=${up.ok} ${up.vm}`, up.ok);
    let rs = null;
    for (let k = 0; k < 6; k++) {
      rs = await call("GET", `/did/resolve?did=${enc(D5.did)}`, null, null, { name: "GET /did/resolve" });
      if (rs.d?.version === 2) break;
      await L.sleep(1500);
    }
    C("F1.20", group, "/did/resolve thay version=2 va CID moi (nguon chuoi)", "version 2, documentCid moi", `version=${rs?.d?.version} cid=${String(rs?.d?.documentCid).slice(0, 12)} source=${rs?.d?.source}`, rs?.d?.version === 2 && rs?.d?.documentCid === cid2 && rs?.d?.source === "chain");
    await runFlowCase("F1.21");
    await runFlowCase("F1.22");
    await runFlowCase("F1.23");
    saveState();
  });

  // ------------------------------------------------ lo dung chung cho F3/F5/F6/F8
  const LOTS = {};
  await section("A3 cac lo van bang dung chung (issuer I1)", async () => {
    LOTS.L1 = await issueLot("L1", I1, [H1, H1]);
    const now = Date.now();
    LOTS.LE = await issueLot("LE (het han)", I1, [H1], { validUntil: now - 3_600_000, issuedAt: now - 7_200_000, expiresAt: now - 1_800_000 });
    LOTS.LS = await issueLot("LS", I1, [H1]);
    LOTS.LR = await issueLot("LR", I1, [H1]);
    LOTS.LV = await issueLot("LV", I1, [H1]);
    C("A3.lots", "harness", "L1(2), LE, LS, LR, LV: anchor_batch + POST /issuer/credentials", "tat ca 201", Object.entries(LOTS).map(([k, l]) => `${k}=${l.post.status}`).join(" "), Object.values(LOTS).every((l) => l.post.status === 201));
  });

  // ------------------------------------------------ F3: vong doi issuer
  await section("F3 vong doi issuer (b9, b10, e4, e9, c7, c8, c13)", async () => {
    const group = "F3";
    const LI3 = await issueLot("LI3", I3, [H1]);
    const idx3 = LI3.indices[0];
    // tam ngung
    const s1 = await issuerStatusAs(A1, I3, "suspended", "do thu: tam ngung");
    C("F3.1", group, "A1 tam ngung issuer I3 (tx + POST /admin/authority/issuers/{a}/status)", "tx ok + 200", `tx=${s1.t.ok} POST=${s1.p?.status}`, s1.t.ok && s1.p?.status === 200);
    await ab("F3.2", group, "issuer tam ngung anchor_batch -> ISSUER_NOT_ACTIVE", I3, FN("anchor", "anchor_batch"), anchorArgs(), "0x3ee");
    await ab("F3.3", group, "issuer tam ngung tu thu hoi VC cua minh -> ISSUER_NOT_ACTIVE", I3, FN("sl", "revoke"), [I3.address, [String(idx3)], reasonHex("do thu")], "0x3ee");
    await ab("F3.4", group, "issuer tu kich hoat lai VC (reinstate chi admin) -> ADMIN_NOT_ACTIVE", I3, FN("sl", "reinstate"), [I3.address, [String(idx3)], reasonHex("do thu")], "0x3f2");
    const s2 = await issuerStatusAs(A1, I3, "active", "do thu: kich hoat lai");
    C("F3.5", group, "A1 kich hoat lai I3", "tx ok + 200", `tx=${s2.t.ok} POST=${s2.p?.status}`, s2.t.ok && s2.p?.status === 200);
    await runFlowCase("F3.6");
    // thu hoi roi cap lai (version 2)
    const s3 = await issuerStatusAs(A1, I3, "revoked", "do thu: thu hoi");
    C("F3.7", group, "A1 thu hoi issuer I3", "tx ok + 200", `tx=${s3.t.ok} POST=${s3.p?.status}`, s3.t.ok && s3.p?.status === 200);
    await ab("F3.8", group, "issuer da thu hoi anchor_batch -> ISSUER_NOT_ACTIVE", I3, FN("anchor", "anchor_batch"), anchorArgs(), "0x3ee");
    await ab("F3.9", group, "admin kich hoat lai issuer da thu hoi -> ISSUER_ALREADY_REVOKED", A1, FN("auth", "reactivate_issuer"), [I3.address, reasonHex("do thu")], "0x3f0");
    await ab("F3.10", group, "admin thu hoi issuer lan hai -> ISSUER_ALREADY_REVOKED", A1, FN("auth", "revoke_issuer"), [I3.address, reasonHex("do thu")], "0x3f0");
    const re = await approveIssuerAs("approve_issuer I3 (version 2)", A1, I3, 7);
    C("F3.11", group, "A1 cap lai quyen issuer I3 (ban ghi version 2)", "tx ok + POST 201", `tx=${re.t.ok} POST=${re.p?.status}`, re.t.ok && re.p?.status === 201);
    const info = await L.view(FN("auth", "get_info"), [I3.address]);
    C("F3.12", group, "get_info(I3): mask 7, trang thai active(1), duoc approve boi A1", "mask 7, status 1", `mask=${info?.[1]} status=${info?.[5]} by=${String(info?.[0]).slice(0, 12)}`, String(info?.[1]) === "7" && Number(info?.[5]) === 1 && L.normAddr(info?.[0]) === L.normAddr(A1.address));
    await runFlowCase("F3.13");
    await ab("F3.14", group, "cap quyen issuer cho dia chi dang la issuer -> ISSUER_ALREADY_EXISTS", A1, FN("auth", "approve_issuer"), [I3.address, "7", "0x", "0x", "0"], "0x3ec");

    // issuer khac thu hoi danh sach khong phai cua minh; issuer reinstate
    const vcI1 = LOTS.L1.docs[0].id, idxI1 = LOTS.L1.indices[0];
    await ab("F3.15", group, "issuer I2 thu hoi chi so trong danh sach cua I1 -> NOT_STATUS_AUTHORITY", I2, FN("sl", "revoke"), [I1.address, [String(idxI1)], reasonHex("do thu")], "0xbd1");
    hcase("F3.16", group, "POST /issuer/credentials/{vc cua I1}/revoke boi I2 -> 403", await call("POST", `/issuer/credentials/${enc(vcI1)}/revoke`, { reason: "do thu: khong phai cua minh", txHash: bogusTx() }, I2.token), 403, /Chỉ issuer đã cấp hoặc admin/);
    await ab("F3.17", group, "issuer I1 reinstate (chi admin) -> ADMIN_NOT_ACTIVE", I1, FN("sl", "reinstate"), [I1.address, [String(idxI1)], reasonHex("do thu")], "0x3f2");
    hcase("F3.18", group, "POST /admin/credentials/{vc}/reinstate boi issuer -> 403", await call("POST", `/admin/credentials/${enc(vcI1)}/reinstate`, { reason: "do thu", txHash: bogusTx() }, I1.token), 403, /Yêu cầu vai trò/);
  });

  // ------------------------------------------------ F5 + F6 (khong can root)
  await section("F5 van bang va trang thai (b13-b16, d4, d6-d9, e5-e7)", async () => {
    const group = "F5";
    // chi so bien
    const LB = await issueLot("LB (131070,131071)", I1, [H1, H1], { indices: [131070, 131071] });
    C("F5.1", group, "lo chua chi so 131071 (bien tren): anchor + POST 201", "201", `POST=${LB.post.status}`, LB.post.status === 201);
    const st = await chainStatus(I1.address, 131071);
    C("F5.2", group, "get_status(I1, 131071) = used", "[true,false,false]", JSON.stringify(st), st?.[0] === true && st?.[1] === false && st?.[2] === false);
    await ab("F5.3", group, "anchor_batch chi so 131072 -> INDEX_OUT_OF_RANGE", I1, FN("anchor", "anchor_batch"), [rndRoot(), "1", ["131072"]], "0xbcc");
    const lotOut = await L.buildLot({ issuer: I1, holderOf: () => H1, indices: [131072] });
    hcase("F5.4", group, "POST /issuer/credentials/check voi statusIndex 131072 -> 400", await call("POST", "/issuer/credentials/check", { root: lotOut.root, vcType: 1, items: lotOut.items }, I1.token), 400, /statusIndex/);
    // hinh dang lo
    await ab("F5.5", group, "anchor_batch 257 chi so -> INVALID_BATCH", I1, FN("anchor", "anchor_batch"), [rndRoot(), "1", Array.from({ length: 257 }, (_, i) => String(1000 + i))], "0xbc3");
    await ab("F5.6", group, "anchor_batch chi so khong tang [20,10] -> INVALID_BATCH", I1, FN("anchor", "anchor_batch"), [rndRoot(), "1", ["20", "10"]], "0xbc3");
    await ab("F5.7", group, "anchor_batch chi so trung [10,10] -> INVALID_BATCH", I1, FN("anchor", "anchor_batch"), [rndRoot(), "1", ["10", "10"]], "0xbc3");
    await ab("F5.8", group, "anchor_batch lo rong -> INVALID_BATCH", I1, FN("anchor", "anchor_batch"), [rndRoot(), "1", []], "0xbc3");
    await ab("F5.9", group, "cung chi so 131071 o lo thu hai cua cung issuer -> INDEX_USED", I1, FN("anchor", "anchor_batch"), [rndRoot(), "1", ["131071"]], "0xbcd");
    await ab("F5.10", group, "cung goc Merkle o issuer thu hai -> ROOT_EXISTS", I2, FN("anchor", "anchor_batch"), [LOTS.L1.root, "1", [String(rndIndex())]], "0xbc9");
    // ly do 65 byte
    const idxS = LOTS.LS.indices[0], vcS = LOTS.LS.docs[0].id;
    const r65 = "a".repeat(65);
    await ab("F5.11", group, "status_list::revoke ly do 65 byte -> REASON_TOO_LONG", I1, FN("sl", "revoke"), [I1.address, [String(idxS)], L.utf8Hex(r65)], "0xbd0");
    hcase("F5.12", group, "POST /issuer/credentials/{vc}/revoke ly do 65 byte -> 400", await call("POST", `/issuer/credentials/${enc(vcS)}/revoke`, { reason: r65, txHash: bogusTx() }, I1.token), 400, /64 byte/);
    // tam ngung roi admin thu hoi cung chi so
    const sus = await tx("status_list::suspend LS", I1, FN("sl", "suspend"), [I1.address, [String(idxS)], reasonHex("do thu: tam ngung")]);
    const pS = await call("POST", `/issuer/credentials/${enc(vcS)}/suspend`, { reason: "do thu: tam ngung", txHash: sus.hash }, I1.token);
    C("F5.13", group, "issuer tam ngung VC LS (tx + POST 200, status=suspended)", "ok, 200, suspended", `tx=${sus.ok} POST=${pS.status} ${pS.d?.status}`, sus.ok && pS.status === 200 && pS.d?.status === "suspended");
    const rev = await tx("status_list::revoke LS (admin A1)", A1, FN("sl", "revoke"), [I1.address, [String(idxS)], reasonHex("do thu: thu hoi")]);
    const pR = await call("POST", `/admin/credentials/${enc(vcS)}/revoke`, { reason: "do thu: thu hoi", txHash: rev.hash }, A1.token);
    C("F5.14", group, "admin thu hoi VC dang tam ngung (tx + POST 200, status=revoked)", "ok, 200, revoked", `tx=${rev.ok} POST=${pR.status} ${pR.d?.status}`, rev.ok && pR.status === 200 && pR.d?.status === "revoked");
    const eff = await call("GET", `/issuer/credentials/${enc(vcS)}`, null, I1.token, { name: "GET /issuer/credentials/:vcId" });
    const sts = await chainStatus(I1.address, idxS);
    C("F5.15", group, "effective.status = revoked (thu hoi de len tam ngung) va chuoi: revoked=true", "revoked, revoked bit", `effective=${eff.d?.effective?.status} source=${eff.d?.effective?.source} chain=${JSON.stringify(sts)}`, eff.d?.effective?.status === "revoked" && sts?.[1] === true);
    // DOI DAC TA: admin_revoke_root chi root; thu hoi that o R13, kiem o pha B (B9). Ca am o day.
    S.lr = compactLot(LOTS.LR);
    await rootOnlyNegatives(A1, D4, LOTS.LR);
    // POST song song cung txHash
    const LP = await issueLot("LP (POST song song)", I1, [H1], { post: false });
    const body = { txHash: LP.txHash, root: LP.root, vcType: LP.vcType, items: LP.items };
    const pp = await Promise.all([call("POST", "/issuer/credentials", body, I1.token, { name: "POST /issuer/credentials (song song)" }), call("POST", "/issuer/credentials", body, I1.token, { name: "POST /issuer/credentials (song song)" })]);
    const codes = pp.map((r) => r.status).sort((a, b) => a - b);
    C("F5.19", group, "hai POST /issuer/credentials song song cung txHash -> mot 201 + mot 409", "[201,409]", `${JSON.stringify(codes)} ${pp.map((r) => L.errText(r).slice(0, 70)).join(" | ")}`, codes[0] === 201 && codes[1] === 409);

    // F5.20 ... xac minh phia trinh duyet: VC het han (validUntil qua khu) + F6
    const group6 = "F6";
    const vcRevLot = LOTS.LV;
    const tRev = await tx("status_list::revoke LV (issuer)", I1, FN("sl", "revoke"), [I1.address, [String(vcRevLot.indices[0])], reasonHex("do thu: thu hoi")]);
    const pRev = await call("POST", `/issuer/credentials/${enc(vcRevLot.docs[0].id)}/revoke`, { reason: "do thu: thu hoi", txHash: tRev.hash }, I1.token);
    C("F6.0", group6, "issuer thu hoi VC LV (tx + POST 200)", "ok, 200", `tx=${tRev.ok} POST=${pRev.status}`, tRev.ok && pRev.status === 200);
    S.lvRevokeTx = tRev.hash; S.lvId = vcRevLot.docs[0].id;

    const builtMix = await L.makePayload(call, H1, [L.entryOfLot(LOTS.L1, 0, I1), L.entryOfLot(LOTS.LE, 0, I1)]);
    const cvMix = await L.clientVerify(builtMix.payload);
    const gMix = L.groupStates(cvMix.report), fMix = L.failedChecks(cvMix.report);
    C("F5.20", group, "VC co validUntil trong qua khu: verify trinh duyet DO nhom hieu luc, 'Văn bằng trong thời hạn hiệu lực' (126: gộp phép)", "validity=red + buoc hết hạn do", `groups=${JSON.stringify(gMix)} fails=${fMix.join(" | ")}`, gMix.validity === "red" && fMix.some((f) => /^validity:.*Văn bằng trong thời hạn hiệu lực/.test(f)));
    C("F6.1", group6, "VP gom 1 VC tot + 1 VC het han: nhom toan ven van XANH, overallValid=false", "integrity=green, overallValid=false", `groups=${JSON.stringify(gMix)} overall=${cvMix.report.overallValid}`, gMix.integrity === "green" && cvMix.report.overallValid === false);
    const shMix = await L.createShare(call, H1, builtMix, 600, "POST /holder/presentations (F6)");
    if (shMix.token) {
      const srv = await call("POST", `/verify/share/${shMix.token}`, { vp: builtMix.payload.vp }, null, { name: "POST /verify/share/:token (F6)" });
      OBS("F5.21", group, "may chu co dong y voi trinh duyet ve VC het han khong", `client overall=${cvMix.report.overallValid}, server overall=${srv.d?.overallValid} (HTTP ${srv.status}); server do: ${(srv.d?.checks ?? []).filter((c) => !c.passed).map((c) => c.name).join(" | ")}`);
      // VP rong / > 20 VC
      const vpEmpty = { ...builtMix.payload.vp, verifiableCredential: [] };
      hcase("F6.2", group6, "VP rong (0 VC) -> 400", await call("POST", `/verify/share/${shMix.token}`, { vp: vpEmpty }, null, { name: "neg: POST /verify/share/:token (VP rong)" }), 400, /từ 1 đến 20/);
      const vp21 = { ...builtMix.payload.vp, verifiableCredential: Array.from({ length: 21 }, () => builtMix.payload.vp.verifiableCredential[0]) };
      hcase("F6.3", group6, "VP 21 VC -> 400", await call("POST", `/verify/share/${shMix.token}`, { vp: vp21 }, null, { name: "neg: POST /verify/share/:token (VP 21)" }), 400, /từ 1 đến 20/);
      const vp20 = { ...builtMix.payload.vp, verifiableCredential: Array.from({ length: 20 }, () => builtMix.payload.vp.verifiableCredential[0]) };
      const r20 = await call("POST", `/verify/share/${shMix.token}`, { vp: vp20 }, null, { name: "POST /verify/share/:token (VP 20)" });
      OBS("F6.4", group6, "VP 20 VC (bien tren; cung mot VC lap 20 lan, hash VP lech) - may chu xu ly the nao", `HTTP ${r20.status} ${r20.status === 200 ? "overall=" + r20.d?.overallValid : L.errText(r20)}`);
    } else C("F6.2", group6, "tao lien ket chia se de thu VP rong/21 VC", "co token", L.errText(shMix.res), false);
    hcase("F6.5", group6, "ttlSeconds=59 -> 400", (await L.createShare(call, H1, builtMix, 59, "neg: POST /holder/presentations (ttl 59)")).res, 400, /ttlSeconds/);
    hcase("F6.6", group6, "ttlSeconds=604801 -> 400", (await L.createShare(call, H1, builtMix, 604801, "neg: POST /holder/presentations (ttl 604801)")).res, 400, /ttlSeconds/);
    const builtRev = await L.makePayload(call, H1, [L.entryOfLot(vcRevLot, 0, I1)]);
    const cvRev = await L.clientVerify(builtRev.payload);
    const gRev = L.groupStates(cvRev.report), fRev = L.failedChecks(cvRev.report);
    C("F6.7", group6, "VP chua VC DA THU HOI: nhom hieu luc DO, 'chưa bị thu hồi'", "validity=red", `groups=${JSON.stringify(gRev)} fails=${fRev.join(" | ")}`, gRev.validity === "red" && fRev.some((f) => /chưa bị thu hồi/.test(f)));
    // F6.8 (VP chua VC thuoc lo bi root thu hoi) chuyen sang pha B (B9): lo chi bi thu hoi sau thao tac root R13.
  });

  // ------------------------------------------------ F4: cap lai am tinh (khong can root) + F8
  await section("F4 cap lai VC dang tam ngung / da thu hoi (d6-d9)", async () => {
    const group = "F4";
    const lotNew = await L.buildLot({ issuer: I1, holderOf: () => H1, indices: [rndIndex()] });
    // L1[0]: dang active; LS (da thu hoi o F5.14); can mot VC tam ngung: L1[1]
    const idxSus = LOTS.L1.indices[1], vcSus = LOTS.L1.docs[1].id;
    const sus = await tx("status_list::suspend L1[1]", I1, FN("sl", "suspend"), [I1.address, [String(idxSus)], reasonHex("do thu: tam ngung")]);
    const pS = await call("POST", `/issuer/credentials/${enc(vcSus)}/suspend`, { reason: "do thu: tam ngung", txHash: sus.hash }, I1.token);
    C("F4.0", group, "chuan bi: VC L1[1] dang tam ngung", "ok, 200", `tx=${sus.ok} POST=${pS.status}`, sus.ok && pS.status === 200);
    const reissueArgs = (oldIdx) => [lotNew.root, "1", String(lotNew.indices[0]), I1.address, String(oldIdx)];
    await ab("F4.1", group, "reissue VC dang tam ngung -> VC_SUSPENDED", I1, FN("anchor", "reissue"), reissueArgs(idxSus), "0xbd3");
    await ab("F4.2", group, "reissue VC da thu hoi -> VC_ALREADY_REVOKED", I1, FN("anchor", "reissue"), reissueArgs(LOTS.LS.indices[0]), "0xbbc");
    await ab("F4.3", group, "reissue chi so chua cap -> INDEX_NOT_USED", I1, FN("anchor", "reissue"), reissueArgs(131000), "0xbd2");
    await ab("F4.4", group, "reissue voi goc da ton tai -> ROOT_EXISTS", I1, FN("anchor", "reissue"), [LOTS.L1.root, "1", String(lotNew.indices[0]), I1.address, String(LOTS.L1.indices[0])], "0xbc9");
    hcase("F4.5", group, "POST .../reissue cho VC dang tam ngung -> 409", await call("POST", `/issuer/credentials/${enc(vcSus)}/reissue`, { txHash: bogusTx(), root: lotNew.root, vcType: 1, item: lotNew.items[0] }, I1.token), 409, /Chỉ cấp lại được văn bằng đang hoạt động/);
    hcase("F4.6", group, "POST .../reissue cho VC da thu hoi -> 409", await call("POST", `/issuer/credentials/${enc(LOTS.LS.docs[0].id)}/reissue`, { txHash: bogusTx(), root: lotNew.root, vcType: 1, item: lotNew.items[0] }, I1.token), 409, /đã bị thu hồi/);
  });

  await section("F8 bien gioi backend: truong la, phat lai, txHash sai, sai vai tro", async () => {
    const group = "F8";
    const vcA = LOTS.L1.docs[0].id;
    // truong la o 6 tuyen ghi
    const X = { zzextra: 1 };
    const unk = /unknown field/;
    hcase("F8.1", group, "truong la POST /did/save -> 400", await call("POST", "/did/save", { did: D1.did, documentCid: "x", documentHash: rndHash(), docJson: {}, txHash: bogusTx(), ...X }, D1.token), 400, unk);
    hcase("F8.2", group, "truong la POST /issuer/credentials -> 400", await call("POST", "/issuer/credentials", { txHash: bogusTx(), root: rndRoot(), vcType: 1, items: [], ...X }, I1.token), 400, unk);
    hcase("F8.3", group, "truong la POST /issuer/credentials/{id}/revoke -> 400", await call("POST", `/issuer/credentials/${enc(vcA)}/revoke`, { reason: "do thu", txHash: bogusTx(), ...X }, I1.token), 400, unk);
    hcase("F8.4", group, "truong la POST /admin/authority/issuers -> 400", await call("POST", "/admin/authority/issuers", { address: X2.address, vcTypeMask: 1, expiresAt: 0, txHash: bogusTx(), ...X }, A1.token), 400, unk);
    hcase("F8.5", group, "truong la POST /admin/identity-migrations -> 400", await call("POST", "/admin/identity-migrations", { oldAddress: H0.address, newAddress: H1.address, note: "do thu", ...X }, A1.token), 400, unk);
    hcase("F8.6", group, "truong la POST /did/self-status -> 400", await call("POST", "/did/self-status", { status: "suspended", txHash: bogusTx(), ...X }, D1.token), 400, unk);
    // phat lai
    const l1 = LOTS.L1;
    hcase("F8.7", group, "phat lai POST /issuer/credentials (lo da cap) -> 409", await call("POST", "/issuer/credentials", { txHash: l1.txHash, root: l1.root, vcType: 1, items: l1.items }, I1.token), 409, /đã được ghi nhận/);
    hcase("F8.8", group, "phat lai POST /did/save (DID da ghi) -> 409", await call("POST", "/did/save", { did: D1.did, documentCid: D1.reg.cid, documentHash: D1.reg.docHash, docJson: D1.reg.doc, txHash: D1.reg.tx.hash }, D1.token), 409, /đã được ghi nhận/);
    hcase("F8.9", group, "phat lai POST /issuer/credentials/{id}/revoke (VC da thu hoi) -> 409", await call("POST", `/issuer/credentials/${enc(S.lvId)}/revoke`, { reason: "do thu: thu hoi", txHash: S.lvRevokeTx }, I1.token), 409, /đã bị thu hồi/);
    // txHash bia / sai ham / cua nguoi khac
    hcase("F8.10", group, "txHash bia (khong co tren chuoi) o POST /admin/authority/issuers -> 400", await call("POST", "/admin/authority/issuers", { address: X2.address, vcTypeMask: 1, expiresAt: 0, txHash: bogusTx() }, A1.token), 400, /Không tìm thấy giao dịch/);
    hcase("F8.11", group, "txHash bia o POST /issuer/credentials/{id}/suspend -> 400", await call("POST", `/issuer/credentials/${enc(LOTS.L1.docs[0].id)}/suspend`, { reason: "do thu", txHash: bogusTx() }, I1.token), 400, /Không tìm thấy giao dịch/);
    hcase("F8.12", group, "txHash dung dinh dang nhung SAI HAM (anchor_batch dung cho suspend) -> 400", await call("POST", `/issuer/credentials/${enc(LOTS.L1.docs[0].id)}/suspend`, { reason: "do thu", txHash: LOTS.L1.txHash }, I1.token), 400, /Giao dịch gọi hàm/);
    hcase("F8.13", group, "txHash cua NGUOI KHAC (suspend_own_did cua d3) o /did/self-status cua d1 -> 400", await call("POST", "/did/self-status", { status: "suspended", txHash: S.d3SuspendTx }, D1.token), 400, /Người gửi giao dịch không khớp/);
    hcase("F8.14", group, "txHash khong phai hex 64 -> 400", await call("POST", "/admin/authority/issuers", { address: X2.address, vcTypeMask: 1, expiresAt: 0, txHash: "0x1234" }, A1.token), 400, /txHash/);
    // sai vai tro / chua dang nhap
    const h = H2.token;
    hcase("F8.15", group, "holder GET /issuer/stats -> 403", await call("GET", "/issuer/stats", null, h), 403, /Yêu cầu vai trò/);
    hcase("F8.16", group, "holder POST /issuer/credentials -> 403", await call("POST", "/issuer/credentials", { txHash: bogusTx(), root: rndRoot(), vcType: 1, items: [] }, h), 403, /Yêu cầu vai trò/);
    hcase("F8.17", group, "holder GET /issuer/delegation -> 403", await call("GET", "/issuer/delegation", null, h), 403, /Yêu cầu vai trò/);
    hcase("F8.18", group, "holder GET /admin/overview -> 403", await call("GET", "/admin/overview", null, h), 403, /Yêu cầu vai trò/);
    hcase("F8.19", group, "holder POST /admin/credentials/batch -> 403", await call("POST", "/admin/credentials/batch", { action: "revoke", vcIds: [vcA], reason: "do thu", txHash: bogusTx() }, h), 403, /Yêu cầu vai trò/);
    hcase("F8.20", group, "issuer GET /admin/overview -> 403", await call("GET", "/admin/overview", null, I1.token), 403, /Yêu cầu vai trò/);
    hcase("F8.21", group, "khong token GET /issuer/stats -> 401", await call("GET", "/issuer/stats", null, null, { name: "neg: GET /issuer/stats (khong token)" }), 401);
  });

  // ------------------------------------------------ F3 (het han): CUOI pha A vi phai cho
  await section("F3b issuer het han (c7, c8)", async () => {
    const group = "F3";
    await login(I4);
    const exp = (await L.chainNow()) + EXPIRY_S;
    const ap = await approveIssuerAs(`approve_issuer I4 (het han sau ${EXPIRY_S} s)`, A1, I4, 1, { expires: exp });
    C("F3.20", group, `A1 cap quyen issuer I4 het han luc chain=${exp}`, "tx ok + POST 201", `tx=${ap.t.ok} POST=${ap.p?.status}`, ap.t.ok && ap.p?.status === 201);
    const LI4 = await issueLot("LI4", I4, [H1]);
    const left = exp - (await L.chainNow());
    C("F3.21", group, "I4 cap duoc van bang TRUOC khi het han", "anchor + POST 201", `POST=${LI4.post.status}, con ${left} s`, LI4.post.status === 201 && left > 0);
    for (;;) {
      const n = await L.chainNow();
      if (n >= exp + 2) break;
      console.log(`  cho het han: con ${exp + 2 - n} s`);
      await L.sleep(Math.min(5000, Math.max(1000, (exp + 2 - n) * 1000)));
    }
    await ab("F3.22", group, "issuer het han anchor_batch -> ISSUER_CAP_EXPIRED", I4, FN("anchor", "anchor_batch"), anchorArgs(), "0x3f4");
    C("F3.23", group, "is_active_issuer(I4) = false sau han", "false", String(await vBool(FN("auth", "is_active_issuer"), [I4.address])), (await vBool(FN("auth", "is_active_issuer"), [I4.address])) === false);
    const idx4 = LI4.indices[0], vc4 = LI4.docs[0].id;
    const self = await tx("status_list::revoke LI4 (issuer het han tu thu hoi)", I4, FN("sl", "revoke"), [I4.address, [String(idx4)], reasonHex("do thu: tu thu hoi")]);
    const st4 = await chainStatus(I4.address, idx4);
    C("F3.24", group, "issuer HET HAN van tu thu hoi VC cua minh tren chuoi (thu hoi de hon cap)", "tx ok, revoked bit", `tx=${self.ok} ${self.vm} status=${JSON.stringify(st4)}`, self.ok && st4?.[1] === true);
    const pb = await call("POST", `/issuer/credentials/${enc(vc4)}/revoke`, { reason: "do thu: tu thu hoi", txHash: self.hash }, I4.token);
    OBS("F3.25", group, "backend: POST /issuer/credentials/{id}/revoke boi issuer HET HAN (vai tro CSDL chua dong bo) - nghi lech: de 403?", `HTTP ${pb.status} ${L.errText(pb)}`);
    const me = await call("GET", "/auth/me", null, I4.token);
    OBS("F3.26", group, "backend: /auth/me cua issuer het han sau dong bo vai tro", `role=${me.d?.entity?.role} onChain=${JSON.stringify(me.d?.onChain)}`);
  });

  // ------------------------------------------------ ke hoach root
  await section("A9 ke hoach thao tac root R1..R5, R12, R13", async () => {
    const cid = L.utf8Hex(L.fakeCid()), hash = rndHash();
    addPlan("R1", "authority::grant_admin", [`address:${W.a2.address}`], "cap admin cho A2");
    addPlan("R2", "authority::grant_admin", [`address:${W.a3.address}`], "cap admin cho A3 (se bi thu hoi o pha B)");
    addPlan("R3", "authority::grant_admin", [`address:${W.a4.address}`], "cap admin cho A4 (DID se bi khoa o pha B)");
    addPlan("R4", "authority::approve_issuer", [`address:${W.p.address}`, "u64:33", `hex:${cid}`, `hex:${hash}`, "u64:0"], "cap issuer P mask 33 (1 + bit uy quyen 32) kem CID/hash uy quyen, vinh vien");
    addPlan("R5", "authority::grant_admin", [`address:${W.a5.address}`], "cap admin cho A5 (DID se bi thu hoi o pha B)");
    planRootOps();
    C("A9.plan", "harness", "ghi ke hoach R1..R5 + R12, R13 (doi dac ta) vao root-plan.jsonl", "7 dong", `${Object.keys(readPlan()).length} dong`, Object.keys(readPlan()).length >= 7);
  });
  S.done = [...new Set([...(S.done ?? []), "A"])];
  saveState();
  announce("B");
  void bankW;
}

// ================================================================ PHA A2
// Chay lai dung 9 ca pha A hong vi loi bo do (simulate chua ha max_gas theo so du): F1.8, F1.15-17, F1.21-23, F3.6, F3.13.
// Dung cac vi cua pha A (flows-state.json); khong ghi root-plan; chi them S.a2Done vao flows-state.
async function phaseA2() {
  const { admin: A1, bank, d2: D2, d4: D4, d5: D5, i3: I3 } = W;
  await section("A2.0 preflight + gas toi thieu cho mo phong", async () => {
    await L.preflight(call);
    for (const w of [D2, D4, D5, I3, A1]) {
      const b = await L.balance(w.address);
      if (b < MOVE(0.011)) await L.fundFrom(bank, w, MOVE(0.01));
    }
    C("A2.0.gas", "harness", "moi vi dung cho mo phong co >= 0.011 MOVE (nap 0.01 MOVE tu bank neu thieu)", "du gas", "dat", true);
  });

  await section("A2.1 F1.8: d2 tu mo DID bi admin khoa", async () => {
    // pha A da cho admin mo lai d2 (F1.9) nen can khoa lai de dung tien de, roi mo lai de tra trang thai
    let suspendedHere = false;
    if ((await vBool(FN("did", "has_active_did"), [D2.address])) === true) {
      const s = await tx("admin_suspend_did d2 (A2 dung lai tien de F1.8)", A1, FN("auth", "admin_suspend_did"), [D2.address, reasonHex("do thu: khoa")]);
      suspendedHere = s.ok;
    }
    const act = await vBool(FN("did", "has_active_did"), [D2.address]);
    C("A2.1.prep", "harness", "tien de F1.8: DID d2 dang bi admin khoa (has_active_did=false)", "false", String(act), act === false);
    await runFlowCase("F1.8", " [A2: khoa lai d2 bang admin_suspend_did roi chay]");
    if (suspendedHere) {
      const r = await tx("admin_reactivate_did d2 (A2 tra trang thai)", A1, FN("auth", "admin_reactivate_did"), [D2.address, reasonHex("do thu: mo")]);
      C("A2.1.restore", "harness", "admin mo lai DID d2 sau F1.8", "ok, active", `tx=${r.ok} active=${await vBool(FN("did", "has_active_did"), [D2.address])}`, r.ok && (await vBool(FN("did", "has_active_did"), [D2.address])) === true);
    }
  });

  await section("A2.2 F1.15-17: d4 (DID da thu hoi)", async () => {
    for (const id of ["F1.15", "F1.16", "F1.17"]) await runFlowCase(id);
  });

  await section("A2.3 F1.21-23: d5 (DID version 2)", async () => {
    const rs = await call("GET", `/did/resolve?did=${enc(W.d5.did)}`, null, null, { name: "GET /did/resolve" });
    C("A2.3.prep", "harness", "tien de F1.21-23: DID d5 dang o version 2", "version 2", `version=${rs.d?.version}`, rs.d?.version === 2);
    for (const id of ["F1.21", "F1.22", "F1.23"]) await runFlowCase(id);
  });

  await section("A2.4 F3.6, F3.13: I3 dang la issuer active", async () => {
    // pha A ket thuc voi I3 da duoc cap lai (F3.11, mask 7, active); neu khong con dung, dung lai tien de toi thieu
    let note = "";
    if ((await vBool(FN("auth", "is_active_issuer"), [I3.address])) !== true) {
      const r1 = await issuerStatusAs(A1, I3, "active", "do thu: kich hoat lai");
      if ((await vBool(FN("auth", "is_active_issuer"), [I3.address])) !== true) {
        const r2 = await approveIssuerAs("approve_issuer I3 (A2 dung lai tien de)", A1, I3, 7);
        note = ` [A2: dung lai tien de: reactivate tx=${r1.t.ok}, approve_issuer tx=${r2.t.ok}]`;
      } else note = ` [A2: dung lai tien de: reactivate_issuer tx=${r1.t.ok}]`;
    }
    const act = await vBool(FN("auth", "is_active_issuer"), [I3.address]);
    C("A2.4.prep", "harness", "tien de F3.6/F3.13: is_active_issuer(I3) = true", "true", String(act), act === true);
    await runFlowCase("F3.6", note);
    await runFlowCase("F3.13", note);
  });
  S.a2Done = true;
  saveState();
}

// ================================================================ PHA A3
// BU phan pha A da chay TRUOC khi bo do duoc doi theo dac ta 92 (chi root thu hoi DID/lo): F1.13 va F5.16 moi (am), tao lo LR
// (cong khai, luu S.lr), ghi ke hoach R12/R13. Dung cac vi cua pha A. Pha A moi da gom san phan nay, nen A3 chi can cho trang thai cu.
async function phaseA3() {
  const { admin: A1, i1: I1, h1: H1, d4: D4 } = W;
  await section("A3.0 preflight", async () => { await L.preflight(call); await login(A1); await login(I1); });
  await section("A3.1 lo LR moi + ca am doi dac ta", async () => {
    const LR = await issueLot("LR (A3)", I1, [H1]);
    C("A3.1.lot", "harness", "lo LR: anchor_batch + POST /issuer/credentials", "201", String(LR.post.status), LR.post.status === 201);
    S.lr = compactLot(LR);
    await rootOnlyNegatives(A1, D4, LR);
  });
  await section("A3.2 ke hoach root R12, R13", async () => {
    planRootOps();
    C("A3.plan", "harness", "R12, R13 co trong root-plan.jsonl", "co", Object.keys(readPlan()).filter((k) => /^R1[23]$/.test(k)).join(","), !!readPlan().R12 && !!readPlan().R13);
  });
  S.done = [...new Set([...(S.done ?? []), "A3"])];
  saveState();
  announce("B");
}

// ================================================================ PHA B
async function phaseB() {
  const { admin: A1, a2: A2, a3: A3, a4: A4, a5: A5, p: P, s: Sx, s2: S2, x1: X1, x2: X2, i1: I1, i2: I2, h0: H0, h1: H1, h2: H2, d1: D1 } = W;
  await section("B0 kiem thao tac root R1..R5 tren chuoi", async () => {
    await L.preflight(call);
    const ok = await verifyRootOps("root", ["R1", "R2", "R3", "R4", "R5"]);
    for (const [id, w] of [["R1", A2], ["R2", A3], ["R3", A4], ["R5", A5]]) {
      const v = await vBool(FN("auth", "is_active_admin"), [w.address]);
      C(`B0.${id}.view`, "root", `is_active_admin(${w.name}) = true (view)`, "true", String(v), v === true && !!ok[id]);
    }
    const info = await L.view(FN("auth", "get_info"), [P.address]);
    const act = await vBool(FN("auth", "is_active_issuer"), [P.address]);
    const can = await vBool(FN("auth", "can_delegate"), [P.address]);
    C("B0.R4.view", "root", "P: mask 33, active, duoc approve boi root, can_delegate=true", "33, status 1, root, true", `mask=${info?.[1]} status=${info?.[5]} by=${String(info?.[0]).slice(0, 12)} active=${act} can_delegate=${can}`, String(info?.[1]) === "33" && Number(info?.[5]) === 1 && L.normAddr(info?.[0]) === CFG.ROOT && act === true && can === true && !!ok.R4);
    for (const w of [A1, A2, A3, A4, A5, P, Sx, S2, I1, I2, H0, H1, H2]) await login(w);
    for (const w of [A2, A3, A4, A5]) {
      const okr = await awaitRole(w, "admin");
      C(`B0.role.${w.name}`, "root", `${w.name}: /auth/me dong bo vai tro admin theo chuoi`, "role=admin", `role=${okr ? "admin" : "khac"}`, okr);
    }
  });

  // ---------------- F2: da admin
  await section("F2 da admin (a2, a3, b7, b8, c1, c14, d1-d3, e1-e3, e11)", async () => {
    const group = "F2";
    // cung cap mot issuer: hai admin song song
    const [t2, t3] = await Promise.all([
      tx("approve_issuer x1 (A2)", A2, FN("auth", "approve_issuer"), [X1.address, "1", "0x", "0x", "0"], { expectFail: true }),
      tx("approve_issuer x1 (A3)", A3, FN("auth", "approve_issuer"), [X1.address, "1", "0x", "0x", "0"], { expectFail: true }),
    ]);
    const win = t2.ok && !t3.ok ? [A2, t2, A3, t3] : !t2.ok && t3.ok ? [A3, t3, A2, t2] : null;
    C("F2.1", group, "hai admin cung cap mot issuer song song: dung MOT thanh cong", "mot ok, mot that bai", `A2 ok=${t2.ok} (${t2.vm}); A3 ok=${t3.ok} (${t3.vm})`, !!win);
    if (win) {
      const [wW, wT, lW, lT] = win;
      const code = L.abortCodeOf(lT.vm);
      C("F2.2", group, "giao dich thua cuoc abort ISSUER_ALREADY_EXISTS (0x3ec)", "abort 0x3ec ISSUER_ALREADY_EXISTS", `abort ${code} ${L.ABORT[code] ?? "?"}: ${lT.vm}`, code === "0x3ec");
      const pw = await call("POST", "/admin/authority/issuers", { address: X1.address, vcTypeMask: 1, expiresAt: 0, txHash: wT.hash }, wW.token);
      hcase("F2.3", group, "POST chi muc tx thang -> 201", pw, 201);
      const pl = await call("POST", "/admin/authority/issuers", { address: X1.address, vcTypeMask: 1, expiresAt: 0, txHash: lT.hash }, lW.token);
      hcase("F2.4", group, "POST chi muc tx thua -> 400 (giao dich that bai tren chuoi)", pl, 400, /Giao dịch thất bại trên chuỗi/);
      const px = await call("POST", "/admin/authority/issuers", { address: X1.address, vcTypeMask: 1, expiresAt: 0, txHash: wT.hash }, lW.token);
      hcase("F2.5", group, "admin KHAC POST txHash cua tx thang -> 400 (nguoi gui khong khop)", px, 400, /Người gửi giao dịch không khớp/);
      const pr = await call("POST", "/admin/authority/issuers", { address: X1.address, vcTypeMask: 1, expiresAt: 0, txHash: wT.hash }, wW.token);
      OBS("F2.6", "F8", "phat lai POST approve_issuer cung txHash (chuoi: issuer van active, mask khop) - nghi 201 lan hai", `HTTP ${pr.status} ${L.errText(pr)}`);
    }
    await ab("F2.7", group, "admin thu ba cap lai issuer da duoc cap -> ISSUER_ALREADY_EXISTS", A4, FN("auth", "approve_issuer"), [X1.address, "1", "0x", "0x", "0"], "0x3ec");

    // hai admin cung thu hoi mot chi so
    const LX = await issueLot("LX (2 admin thu hoi)", I1, [H1]);
    const idx = LX.indices[0], vcX = LX.docs[0].id;
    const [r2, r3] = await Promise.all([
      tx("status_list::revoke LX (A2)", A2, FN("sl", "revoke"), [I1.address, [String(idx)], reasonHex("do thu: A2")], { expectFail: true }),
      tx("status_list::revoke LX (A3)", A3, FN("sl", "revoke"), [I1.address, [String(idx)], reasonHex("do thu: A3")], { expectFail: true }),
    ]);
    const chg = (t) => t.events.find((e) => String(e.type).endsWith("::StatusChangedEvent"))?.data;
    const e2 = chg(r2), e3 = chg(r3);
    const n2 = e2?.changed?.length ?? -1, n3 = e3?.changed?.length ?? -1;
    C("F2.8", group, "hai admin cung thu hoi mot chi so: ca hai giao dich thanh cong, dung MOT co changed=[idx], mot skipped=[idx]", "mot changed, mot skipped", `A2 ok=${r2.ok} changed=${JSON.stringify(e2?.changed)} skipped=${JSON.stringify(e2?.skipped)}; A3 ok=${r3.ok} changed=${JSON.stringify(e3?.changed)} skipped=${JSON.stringify(e3?.skipped)}`, r2.ok && r3.ok && ((n2 === 1 && n3 === 0 && e3.skipped.length === 1) || (n3 === 1 && n2 === 0 && e2.skipped.length === 1)));
    if (r2.ok && r3.ok && n2 + n3 === 1) {
      const [first, second] = n2 === 1 ? [[A2, r2], [A3, r3]] : [[A3, r3], [A2, r2]];
      const pa = await call("POST", `/admin/credentials/${enc(vcX)}/revoke`, { reason: first[0] === A2 ? "do thu: A2" : "do thu: A3", txHash: first[1].hash }, first[0].token);
      hcase("F2.9", group, "POST thu hoi cua tx co `changed` -> 200", pa, 200);
      const pb = await call("POST", `/admin/credentials/${enc(vcX)}/revoke`, { reason: second[0] === A2 ? "do thu: A2" : "do thu: A3", txHash: second[1].hash }, second[0].token);
      hcase("F2.10", group, "POST thu hoi cua tx `skipped` (VC da thu hoi) -> 409", pb, 409, /đã bị thu hồi/);
    }

    // bao ve muc tieu + quyen chi root, tren chuoi
    await ab("F2.11", group, "admin khoa DID cua admin khac -> PROTECTED_TARGET", A1, FN("auth", "admin_suspend_did"), [A2.address, reasonHex("do thu")], "0x3fa");
    await ab("F2.12", group, "admin khoa DID cua root -> PROTECTED_TARGET", A2, FN("auth", "admin_suspend_did"), [CFG.ROOT, reasonHex("do thu")], "0x3fa");
    await ab("F2.13", group, "admin goi grant_admin (chi root) -> NOT_ROOT_ADMIN", A2, FN("auth", "grant_admin"), [D1.address], "0x3e9");
    await ab("F2.14", group, "admin goi revoke_admin -> NOT_ROOT_ADMIN", A2, FN("auth", "revoke_admin"), [A3.address, reasonHex("do thu")], "0x3e9");
    await ab("F2.15", group, "admin goi propose_root -> NOT_ROOT_ADMIN", A2, FN("auth", "propose_root"), [D1.address], "0x3e9");
    await ab("F2.16", group, "admin goi cancel_root_transfer -> NOT_ROOT_ADMIN", A2, FN("auth", "cancel_root_transfer"), [], "0x3e9");
    // tham so approve_issuer
    await ab("F2.17", group, "approve_issuer mask=0 -> INVALID_VC_TYPE", A2, FN("auth", "approve_issuer"), [D1.address, "0", "0x", "0x", "0"], "0x3fc");
    await ab("F2.18", group, "approve_issuer mask=64 -> INVALID_VC_TYPE", A2, FN("auth", "approve_issuer"), [D1.address, "64", "0x", "0x", "0"], "0x3fc");
    await ab("F2.19", group, "approve_issuer expires_at trong qua khu -> ISSUER_CAP_EXPIRED", A2, FN("auth", "approve_issuer"), [D1.address, "1", "0x", "0x", "1"], "0x3f4");
    await ab("F2.20", group, "admin cap bit uy quyen (mask 33) -> NOT_ROOT_ADMIN", A2, FN("auth", "approve_issuer"), [D1.address, "33", L.utf8Hex(L.fakeCid()), rndHash(), "0"], "0x3e9");
    await ab("F2.21", group, "approve_issuer cho dia chi khong co DID -> OWNER_NOT_EXISTS", A2, FN("auth", "approve_issuer"), [L.randomWallet("none").address, "1", "0x", "0x", "0"], "0x7d6");
    // backend: tuyen chi root + tham so
    const tx0 = bogusTx();
    hcase("F2.22", group, "admin POST /admin/authority/admins (chi root) -> 403", await call("POST", "/admin/authority/admins", { address: D1.address, txHash: tx0 }, A2.token), 403, /root_admin/);
    hcase("F2.23", group, "admin POST /admin/authority/admins/{a}/revoke -> 403", await call("POST", `/admin/authority/admins/${A3.address}/revoke`, { reason: "do thu", txHash: tx0 }, A2.token), 403, /root_admin/);
    hcase("F2.24", group, "admin POST /admin/authority/root/propose -> 403", await call("POST", "/admin/authority/root/propose", { address: D1.address, txHash: tx0 }, A2.token), 403, /root_admin/);
    hcase("F2.25", group, "admin POST /admin/authority/root/cancel -> 403", await call("POST", "/admin/authority/root/cancel", { txHash: tx0 }, A2.token), 403, /root_admin/);
    hcase("F2.26", group, "POST /admin/authority/issuers mask=0 -> 400", await call("POST", "/admin/authority/issuers", { address: D1.address, vcTypeMask: 0, expiresAt: 0, txHash: tx0 }, A2.token), 400, /vcTypeMask/);
    hcase("F2.27", group, "POST /admin/authority/issuers mask=64 -> 400", await call("POST", "/admin/authority/issuers", { address: D1.address, vcTypeMask: 64, expiresAt: 0, txHash: tx0 }, A2.token), 400, /vcTypeMask/);
    hcase("F2.28", group, "POST /admin/authority/issuers expiresAt trong qua khu -> 400", await call("POST", "/admin/authority/issuers", { address: D1.address, vcTypeMask: 1, expiresAt: 1, txHash: tx0 }, A2.token), 400, /Thời điểm hết hạn/);
  });

  // ---------------- F4: uy quyen
  await section("F4 uy quyen hai cap (a5-a7, b11, b12, c3-c6, e14)", async () => {
    const group = "F4";
    await awaitRole(P, "issuer");
    const dg = await call("GET", "/issuer/delegation", null, P.token);
    C("F4.1", group, "P (mask 33): /issuer/delegation canDelegate=true, delegableMask=1", "true, 1", `canDelegate=${dg.d?.canDelegate} delegableMask=${dg.d?.delegableMask}`, dg.d?.canDelegate === true && dg.d?.delegableMask === 1);
    const cid = L.utf8Hex(L.fakeCid()), hash = rndHash();
    // P cap S
    const tS = await tx("approve_issuer S (P uy quyen)", P, FN("auth", "approve_issuer"), [Sx.address, "1", cid, hash, "0"]);
    const pS = tS.ok ? await call("POST", "/issuer/sub-issuers", { address: Sx.address, vcTypeMask: 1, expiresAt: 0, txHash: tS.hash }, P.token) : null;
    C("F4.2", group, "P cap sub-issuer S mask 1 (tx + POST /issuer/sub-issuers 201)", "tx ok, 201", `tx=${tS.ok} POST=${pS?.status} ${pS ? L.errText(pS).slice(0, 100) : ""}`, tS.ok && pS?.status === 201);
    const infoS = await L.view(FN("auth", "get_info"), [Sx.address]);
    C("F4.3", group, "get_info(S): approved_by = P, mask 1", "P, 1", `by=${String(infoS?.[0]).slice(0, 12)} mask=${infoS?.[1]}`, L.normAddr(infoS?.[0]) === L.normAddr(P.address) && String(infoS?.[1]) === "1");
    await awaitRole(Sx, "issuer");
    // S cap lo, P xem xet
    const LS1 = await issueLot("LS1 (S)", Sx, [H2, H2]);
    C("F4.4", group, "S (sub-issuer) neo lo 2 VC + POST 201", "201", `POST=${LS1.post.status}`, LS1.post.status === 201);
    const rv = await call("GET", `/issuer/review/${Sx.address}/credentials`, null, P.token, { name: "GET /issuer/review/:addr/credentials" });
    C("F4.5", group, "P xem VC cua S (/issuer/review/{S}/credentials)", "200, co 2 VC cua lo", `HTTP ${rv.status} n=${Array.isArray(rv.d) ? rv.d.length : "?"}`, rv.status === 200 && Array.isArray(rv.d) && LS1.docs.every((d) => rv.d.some((x) => x.vc_id === d.id)));
    const id0 = LS1.docs[0].id, idx0 = LS1.indices[0];
    const tRv = await tx("status_list::revoke (P xem xet VC cua S)", P, FN("sl", "revoke"), [Sx.address, [String(idx0)], reasonHex("do thu: xem xet")]);
    const pRv = tRv.ok ? await call("POST", "/issuer/review/batch", { action: "revoke", vcIds: [id0], reason: "do thu: xem xet", txHash: tRv.hash }, P.token) : null;
    C("F4.6", group, "P thu hoi VC cua S qua /issuer/review/batch", "tx ok, 200, changed=[id]", `tx=${tRv.ok} POST=${pRv?.status} changed=${JSON.stringify(pRv?.d?.changed)}`, tRv.ok && pRv?.status === 200 && pRv.d?.changed?.length === 1 && pRv.d.changed[0] === id0);
    // P cap lai VC cua S
    const id1 = LS1.docs[1].id, idx1 = LS1.indices[1];
    const fr = await call("GET", "/issuer/status-list/free?count=1", null, P.token, { name: "GET /issuer/status-list/free" });
    const lotP = await L.buildLot({ issuer: P, holderOf: () => H2, indices: fr.d.indices });
    const chk = await call("POST", `/issuer/credentials/${enc(id1)}/reissue/check`, { root: lotP.root, vcType: 1, item: lotP.items[0] }, P.token, { name: "POST /issuer/credentials/:vcId/reissue/check" });
    hcase("F4.7", group, "P: POST .../reissue/check (VC cua S) -> 200 ok", chk, 200);
    const tRe = await tx("vc_anchor::reissue (P cap lai VC cua S)", P, FN("anchor", "reissue"), [lotP.root, "1", String(lotP.indices[0]), Sx.address, String(idx1)]);
    const pRe = tRe.ok ? await call("POST", `/issuer/credentials/${enc(id1)}/reissue`, { txHash: tRe.hash, root: lotP.root, vcType: 1, item: lotP.items[0] }, P.token) : null;
    C("F4.8", group, "P cap lai VC cua S (reissue: tx + POST 201)", "tx ok, 201", `tx=${tRe.ok} POST=${pRe?.status} ${pRe && pRe.status !== 201 ? L.errText(pRe) : ""}`, tRe.ok && pRe?.status === 201);
    const stOld = await chainStatus(Sx.address, idx1);
    C("F4.9", group, "chuoi: chi so cu cua S da bi thu hoi (ly do replaced)", "revoked=true", JSON.stringify(stOld), stOld?.[1] === true);

    // ca am
    await ab("F4.10", group, "S (khong co bit uy quyen) cap sub-sub -> CANNOT_DELEGATE", Sx, FN("auth", "approve_issuer"), [X2.address, "1", cid, hash, "0"], "0x3f9");
    hcase("F4.11", group, "S POST /issuer/sub-issuers -> 403", await call("POST", "/issuer/sub-issuers", { address: X2.address, vcTypeMask: 1, expiresAt: 0, txHash: bogusTx() }, Sx.token), 403, /bit uỷ quyền/);
    await ab("F4.12", group, "P cap mask ngoai mask cua minh (2) -> UNAUTHORIZED_VC_TYPE", P, FN("auth", "approve_issuer"), [X2.address, "2", cid, hash, "0"], "0x3f5");
    await ab("F4.13", group, "P cap bit uy quyen (mask 33) -> NOT_ROOT_ADMIN", P, FN("auth", "approve_issuer"), [X2.address, "33", cid, hash, "0"], "0x3e9");
    hcase("F4.14", group, "P POST /issuer/sub-issuers mask 33 -> 400", await call("POST", "/issuer/sub-issuers", { address: X2.address, vcTypeMask: 33, expiresAt: 0, txHash: bogusTx() }, P.token), 400, /1\.\.31/);
    await ab("F4.15", group, "P cap lai cho S dang active -> ISSUER_ALREADY_EXISTS", P, FN("auth", "approve_issuer"), [Sx.address, "1", cid, hash, "0"], "0x3ec");
    hcase("F4.16", group, "P POST /issuer/sub-issuers/{addr khong phai sub cua P}/status -> 403", await call("POST", `/issuer/sub-issuers/${X2.address}/status`, { status: "suspended", reason: "do thu", txHash: bogusTx() }, P.token), 403, /không phải sub-issuer do bạn cấp/);
    hcase("F4.17", group, "P doi trang thai sub-issuer thanh 'active' -> 400 (chi suspended/revoked)", await call("POST", `/issuer/sub-issuers/${Sx.address}/status`, { status: "active", reason: "do thu", txHash: bogusTx() }, P.token), 400, /suspended hoặc revoked/);
    await ab("F4.18", group, "P kich hoat lai sub-issuer (chi admin) -> ADMIN_NOT_ACTIVE", P, FN("auth", "reactivate_issuer"), [Sx.address, reasonHex("do thu")], "0x3f2");
    // P thu hoi S -> khong cap lai duoc
    const tRvS = await tx("revoke_issuer S (P thu hoi sub-issuer)", P, FN("auth", "revoke_issuer"), [Sx.address, reasonHex("do thu: thu hoi")]);
    const pRvS = tRvS.ok ? await call("POST", `/issuer/sub-issuers/${Sx.address}/status`, { status: "revoked", reason: "do thu: thu hoi", txHash: tRvS.hash }, P.token) : null;
    C("F4.19", group, "P thu hoi sub-issuer S (tx + POST 200)", "tx ok, 200", `tx=${tRvS.ok} POST=${pRvS?.status}`, tRvS.ok && pRvS?.status === 200);
    await ab("F4.20", group, "S da bi thu hoi anchor_batch -> ISSUER_NOT_ACTIVE", Sx, FN("anchor", "anchor_batch"), anchorArgs(), "0x3ee");
    await ab("F4.21", group, "P cap lai S sau khi S bi thu hoi (version 2 qua uy quyen) -> NOT_AUTHORIZED", P, FN("auth", "approve_issuer"), [Sx.address, "1", cid, hash, "0"], "0x3f3");

    // S2: P bi admin tam ngung / thu hoi / cap lai => S2 chet
    const tS2 = await tx("approve_issuer S2 (P uy quyen)", P, FN("auth", "approve_issuer"), [S2.address, "1", cid, hash, "0"]);
    const pS2 = tS2.ok ? await call("POST", "/issuer/sub-issuers", { address: S2.address, vcTypeMask: 1, expiresAt: 0, txHash: tS2.hash }, P.token) : null;
    C("F4.22", group, "P cap sub-issuer S2", "tx ok, 201", `tx=${tS2.ok} POST=${pS2?.status}`, tS2.ok && pS2?.status === 201);
    await simOk("F4.23", group, "S2 anchor_batch (mo phong) khi P hop le", S2, FN("anchor", "anchor_batch"), anchorArgs());
    const sp = await issuerStatusAs(A1, P, "suspended", "do thu: tam ngung P");
    C("F4.24", group, "A1 tam ngung P", "tx ok + 200", `tx=${sp.t.ok} POST=${sp.p?.status}`, sp.t.ok && sp.p?.status === 200);
    await ab("F4.25", group, "P tam ngung => S2 anchor_batch -> DELEGATOR_NOT_ACTIVE", S2, FN("anchor", "anchor_batch"), anchorArgs(), "0x3fb");
    const ap = await issuerStatusAs(A1, P, "active", "do thu: kich hoat lai P");
    C("F4.26", group, "A1 kich hoat lai P", "tx ok + 200", `tx=${ap.t.ok} POST=${ap.p?.status}`, ap.t.ok && ap.p?.status === 200);
    await simOk("F4.27", group, "P kich hoat lai => S2 anchor_batch (mo phong) lai duoc", S2, FN("anchor", "anchor_batch"), anchorArgs());
    const rp = await issuerStatusAs(A1, P, "revoked", "do thu: thu hoi P");
    C("F4.28", group, "A1 thu hoi P", "tx ok + 200", `tx=${rp.t.ok} POST=${rp.p?.status}`, rp.t.ok && rp.p?.status === 200);
    await ab("F4.29", group, "P bi thu hoi => S2 anchor_batch -> DELEGATOR_NOT_ACTIVE", S2, FN("anchor", "anchor_batch"), anchorArgs(), "0x3fb");
    const re = await approveIssuerAs("approve_issuer P (cap lai, mask 7)", A1, P, 7);
    C("F4.30", group, "A1 cap lai P (ban ghi moi, mask 7)", "tx ok + 201", `tx=${re.t.ok} POST=${re.p?.status}`, re.t.ok && re.p?.status === 201);
    await ab("F4.31", group, "P duoc cap lai => S2 VAN chet (lien ket tro ban ghi cu) -> DELEGATOR_NOT_ACTIVE", S2, FN("anchor", "anchor_batch"), anchorArgs(), "0x3fb");
  });

  // ---------------- F7: mat khoa
  await section("F7 mat khoa va chuyen vi (e8)", async () => {
    const group = "F7";
    const LH0 = await issueLot("LH0 (VC cua H0)", I1, [H0]);
    const oldId = LH0.docs[0].id, oldIdx = LH0.indices[0];
    C("F7.1", group, "H0 co 1 VC (I1 cap, POST 201)", "201", `POST=${LH0.post.status}`, LH0.post.status === 201);
    const noteOK = "do thu: mat khoa H0, chuyen sang H1";
    hcase("F7.2", group, "ghi chuyen vi khi ví cu con DID hoat dong -> 409", await call("POST", "/admin/identity-migrations", { oldAddress: H0.address, newAddress: H1.address, note: noteOK }, A1.token), 409, /vẫn có DID hoạt động/);
    const sus = await tx("suspend_own_did H0 (mat khoa -> khoa DID)", H0, FN("did", "suspend_own_did"), []);
    C("F7.3", group, "H0 tu khoa DID", "tx ok, has_active_did=false", `tx=${sus.ok} active=${await vBool(FN("did", "has_active_did"), [H0.address])}`, sus.ok && (await vBool(FN("did", "has_active_did"), [H0.address])) === false);
    const m1 = await call("POST", "/admin/identity-migrations", { oldAddress: H0.address, newAddress: H1.address, note: noteOK }, A1.token);
    hcase("F7.4", group, "admin ghi chuyen vi H0 -> H1 -> 201", m1, 201);
    hcase("F7.5", group, "ghi chuyen vi lan hai -> 409", await call("POST", "/admin/identity-migrations", { oldAddress: H0.address, newAddress: H1.address, note: noteOK }, A1.token), 409, /đã được chuyển/);
    const mg = await call("GET", `/issuer/holders/${H0.address}/migration`, null, I1.token, { name: "GET /issuer/holders/:addr/migration" });
    C("F7.6", group, "issuer I1 tra duoc vi moi cua H0 (GET /issuer/holders/{H0}/migration)", "200, new_address = H1", `HTTP ${mg.status} new=${String(mg.d?.new_address).slice(0, 14)}`, mg.status === 200 && L.normAddr(mg.d?.new_address) === L.normAddr(H1.address));
    // issuer mo phong bi cua chinh minh de cap lai cho vi moi
    const plain = await L.issuerOpenCredential(call, I1, oldId);
    C("F7.7", group, "issuer giai ma duoc phong bi VC cu (la nguoi nhan role issuer)", "credentialSubject.id = H0.did", String(plain?.credentialSubject?.id), plain?.credentialSubject?.id === H0.did);
    const { id: _ignored, ...subject } = plain.credentialSubject;
    const fr = await call("GET", "/issuer/status-list/free?count=1", null, I1.token, { name: "GET /issuer/status-list/free" });
    const lotN = await L.buildLot({ issuer: I1, holderOf: () => H1, indices: fr.d.indices, subject });
    const cursor = { after: await L.inboxEnd(call) };
    const tRe = await tx("vc_anchor::reissue (cap lai cho vi moi H1)", I1, FN("anchor", "reissue"), [lotN.root, "1", String(lotN.indices[0]), I1.address, String(oldIdx)]);
    const t0 = L.now();
    const pRe = tRe.ok ? await call("POST", `/issuer/credentials/${enc(oldId)}/reissue`, { txHash: tRe.hash, root: lotN.root, vcType: 1, item: lotN.items[0] }, I1.token) : null;
    C("F7.8", group, "I1 cap lai VC cho H1 (reissue: tx + POST 201)", "tx ok, 201", `tx=${tRe.ok} POST=${pRe?.status} ${pRe && pRe.status !== 201 ? L.errText(pRe) : ""}`, tRe.ok && pRe?.status === 201);
    const old = await call("GET", `/issuer/credentials/${enc(oldId)}`, null, I1.token, { name: "GET /issuer/credentials/:vcId" });
    C("F7.9", group, "VC cu: effective revoked, replaced_by_vc_id tro VC moi", "revoked + replaced", `effective=${old.d?.effective?.status} replaced_by=${String(old.d?.replaced_by_vc_id).slice(0, 20)}`, old.d?.effective?.status === "revoked" && old.d?.replaced_by_vc_id === lotN.docs[0].id);
    const vault = new Map();
    const sync = await L.syncHolder(call, H1, vault, cursor, { expect: 1, since: t0, timeoutMs: 60_000 });
    const got = vault.get(lotN.docs[0].id);
    C("F7.10", group, "H1 nhan VC moi qua hop thu mu, giai ma + tu kiem dung", "found 1, khong loi, subject.id = H1.did", `found=${sync.found} processed=${sync.processed} problems=${sync.problems.join("; ")} id=${got?.plain?.credentialSubject?.id}`, sync.found >= 1 && sync.problems.length === 0 && got?.plain?.credentialSubject?.id === H1.did && got?.ok === true);
  });

  // ---------------- B8: hieu ung cua R12/R13 (doi dac ta: chi root thu hoi DID va ca lo)
  if (readPlan().R12 && readPlan().R13) await section("B8 R12/R13: root thu hoi DID d4 va lo LR", async () => {
    const { d4: D4, i1: I1v, h1: H1v } = W;
    const ok = await verifyRootOps("root", ["R12", "R13"]);
    const act = await vBool(FN("did", "has_active_did"), [D4.address]);
    C("F1.13r", "F1", "root thu hoi DID d4: has_active_did(d4)=false (view)", "false", String(act), act === false && !!ok.R12);
    await ab("F1.14", "F1", "set_status sau thu hoi: admin khoa lai -> DID_ALREADY_REVOKED", A1, FN("auth", "admin_suspend_did"), [D4.address, reasonHex("do thu")], "0x7d5");
    await runFlowCase("F1.15");
    await runFlowCase("F1.16");
    await runFlowCase("F1.17");
    await ab("F1.18", "F1", "admin mo DID da thu hoi (ghi nhan ma thuc te)", A1, FN("auth", "admin_reactivate_did"), [D4.address, reasonHex("do thu")], "0x7d5", { observe: true });
    const lr = S.lr;
    const g = await L.view(FN("anchor", "get_root"), [lr.root]);
    C("F5.16r", "F5", "root thu hoi lo LR: get_root.revoked=true (view)", "exists, revoked=true", JSON.stringify(g), g?.[0] === true && g?.[5] === true && !!ok.R13);
    const bits = [];
    for (const ix of lr.indices) bits.push((await chainStatus(I1v.address, ix))?.[1] === true);
    C("F5.16s", "F5", "moi chi so cua lo LR co bit thu hoi (status_list::get_status)", "tat ca true", JSON.stringify(bits), bits.length > 0 && bits.every(Boolean));
    await ab("F5.17", "F5", "[doi dac ta C] admin_revoke_root lo da thu hoi: NOT_ROOT_ADMIN truoc ROOT_ALREADY_REVOKED (thu tu kiem: root truoc)", A1, FN("anchor", "admin_revoke_root"), [lr.root, reasonHex("do thu")], "0x3e9");
    const lot = { ...lr, docs: lr.docs, items: lr.items };
    const builtRoot = await L.makePayload(call, H1v, [L.entryOfLot(lot, 0, I1v)]);
    const cvRoot = await L.clientVerify(builtRoot.payload);
    const fRoot = L.failedChecks(cvRoot.report);
    C("F6.8", "F6", "VP chua VC thuoc lo bi root thu hoi: nhom hieu luc DO ('Gốc Merkle chưa bị thu hồi')", "validity=red", `groups=${JSON.stringify(L.groupStates(cvRoot.report))} fails=${fRoot.join(" | ")}`, L.groupStates(cvRoot.report).validity === "red" && fRoot.some((f) => /Gốc Merkle chưa bị thu hồi/.test(f)));
    const eff = await call("GET", `/issuer/credentials/${enc(lr.docs[0].id)}`, null, I1v.token, { name: "GET /issuer/credentials/:vcId" });
    OBS("F5.16e", "F5", "backend: effective.status cua VC trong lo bi root thu hoi (CSDL chua doi: root khong co token trong bo do)", `HTTP ${eff.status} effective=${eff.d?.effective?.status} source=${eff.d?.effective?.source} db=${eff.d?.status}`);
  });

  await section("B9 ke hoach root R6..R8", async () => {
    addPlan("R6", "authority::revoke_admin", [`address:${A3.address}`, `hex:${reasonHex("do thu: thu hoi admin A3")}`], "thu hoi quyen admin cua A3");
    addPlan("R7", "authority::admin_suspend_did", [`address:${A4.address}`, `hex:${reasonHex("do thu: khoa DID A4")}`], "root khoa DID cua admin A4");
    addPlan("R8", "authority::admin_revoke_did", [`address:${A5.address}`, `hex:${reasonHex("do thu: thu hoi DID A5")}`], "root thu hoi vinh vien DID cua admin A5 (thu hoi moi vai tro)");
    C("B9.plan", "harness", "ke hoach R6..R8", "3 dong moi", `${Object.keys(readPlan()).length} dong tong`, Object.keys(readPlan()).length >= 8);
  });
  S.done = [...new Set([...(S.done ?? []), "B"])];
  saveState();
  announce("C");
  void X1; void X2; void S2; void I2; void H2;
}

// ================================================================ PHA C
async function phaseC() {
  const { admin: A1, a2: A2, a3: A3, a4: A4, a5: A5, i2: I2, i1: I1, d1: D1, h2: H2 } = W;
  let okOps = {};
  await section("C0 kiem thao tac root R6..R8", async () => {
    await L.preflight(call);
    okOps = await verifyRootOps("root", ["R6", "R7", "R8"]);
  });
  const fakeRoot = rndRoot();
  const sinceTx = (t) => (t ? Math.floor(Date.now() / 1000 - Number(BigInt(t.timestamp) / 1_000_000n)) : null);

  await section("F2 admin A3 bi root thu hoi (c1, e1)", async () => {
    const group = "F2";
    const v = await vBool(FN("auth", "is_active_admin"), [A3.address]);
    C("F2.C1", group, "is_active_admin(A3) = false sau revoke_admin", "false", String(v), v === false && !!okOps.R6);
    await ab("F2.C2", group, "A3 (admin da thu hoi) suspend_issuer -> ADMIN_NOT_ACTIVE", A3, FN("auth", "suspend_issuer"), [I2.address, reasonHex("do thu")], "0x3f2");
    await ab("F2.C3", group, "A3 admin_revoke_root -> NOT_ROOT_ADMIN [doi dac ta C: admin_revoke_root chi root, assert_is_root chay dau tien => moi nguoi khong phai root nhan NOT_ROOT_ADMIN truoc cac kiem tra cu]", A3, FN("anchor", "admin_revoke_root"), [fakeRoot, reasonHex("do thu")], "0x3e9");
    await ab("F2.C4", group, "A3 approve_issuer (khong con la admin, khong phai issuer uy quyen) -> NOT_AUTHORIZED", A3, FN("auth", "approve_issuer"), [D1.address, "1", "0x", "0x", "0"], "0x3f3");
    await ab("F2.C5", group, "A3 reinstate (chi admin dang hoat dong) -> ADMIN_NOT_ACTIVE", A3, FN("sl", "reinstate"), [I1.address, ["1"], reasonHex("do thu")], "0x3f2");
    // backend: dang nhap roi doi cua so dem 5 s
    await login(A3);
    const since = sinceTx(okOps.R6);
    const r1 = await call("GET", "/admin/overview", null, A3.token, { name: "neg: GET /admin/overview (admin da thu hoi)" });
    OBS("F2.C6", group, "backend: GET /admin/overview cua A3 ngay sau khi bi thu hoi (cua so dem vai tro 5 s)", `HTTP ${r1.status} ${L.errText(r1)}; tinh tu luc tx root R6: ${since} s`);
    if (since != null && since < 7) await L.sleep((7 - since) * 1000);
    const r2 = await call("GET", "/admin/overview", null, A3.token, { name: "neg: GET /admin/overview (admin da thu hoi, >= 6 s)" });
    hcase("F2.C7", group, "backend: sau >= 6 s tuyen admin cua A3 -> 403", r2, 403);
    hcase("F2.C8", group, "backend: A3 POST /admin/authority/issuers -> 403", await call("POST", "/admin/authority/issuers", { address: D1.address, vcTypeMask: 1, expiresAt: 0, txHash: bogusTx() }, A3.token), 403);
    // doi chung: A2 van la admin
    await login(A2);
    await ab("F2.C9", group, "doi chung: A2 (con admin) admin_revoke_root goc khong ton tai -> NOT_ROOT_ADMIN [doi dac ta C: admin_revoke_root chi root, assert_is_root chay dau tien => moi nguoi khong phai root nhan NOT_ROOT_ADMIN truoc cac kiem tra cu]", A2, FN("anchor", "admin_revoke_root"), [fakeRoot, reasonHex("do thu")], "0x3e9");
    hcase("F2.C10", group, "doi chung: A2 GET /admin/overview -> 200", await call("GET", "/admin/overview", null, A2.token), 200);
  });

  await section("F2 DID admin A4 bi root khoa (e2, c14)", async () => {
    const group = "F2";
    const act = await vBool(FN("did", "has_active_did"), [A4.address]);
    C("F2.C11", group, "has_active_did(A4) = false sau admin_suspend_did cua root", "false", String(act), act === false && !!okOps.R7);
    await ab("F2.C12", group, "A4 (DID bi khoa) admin_revoke_root -> NOT_ROOT_ADMIN [doi dac ta C: admin_revoke_root chi root, assert_is_root chay dau tien => moi nguoi khong phai root nhan NOT_ROOT_ADMIN truoc cac kiem tra cu]", A4, FN("anchor", "admin_revoke_root"), [fakeRoot, reasonHex("do thu")], "0x3e9");
    await ab("F2.C13", group, "A4 admin_suspend_did -> DID_NOT_ACTIVE", A4, FN("auth", "admin_suspend_did"), [D1.address, reasonHex("do thu")], "0x7d3");
    await ab("F2.C14", group, "A4 tu mo DID do root khoa -> NOT_SELF_SUSPENDED", A4, FN("did", "reactivate_own_did"), [], "0x7da");
    await login(A4);
    hcase("F2.C15", group, "backend: A4 GET /admin/overview -> 403", await call("GET", "/admin/overview", null, A4.token), 403);
    const rolesView = await vBool(FN("auth", "is_active_admin"), [A4.address]);
    C("F2.C16", group, "is_active_admin(A4) = false (DID khong hoat dong)", "false", String(rolesView), rolesView === false);
  });

  await section("F2 DID admin A5 bi root thu hoi vinh vien (e3)", async () => {
    const group = "F2";
    const act = await vBool(FN("did", "has_active_did"), [A5.address]);
    C("F2.C17", group, "has_active_did(A5) = false sau admin_revoke_did cua root", "false", String(act), act === false && !!okOps.R8);
    const adm = await vBool(FN("auth", "is_active_admin"), [A5.address]);
    C("F2.C18", group, "is_active_admin(A5) = false (moi vai tro bi thu hoi cung DID)", "false", String(adm), adm === false);
    await ab("F2.C19", group, "A5 admin_revoke_root -> NOT_ROOT_ADMIN [doi dac ta C: admin_revoke_root chi root, assert_is_root chay dau tien => moi nguoi khong phai root nhan NOT_ROOT_ADMIN truoc cac kiem tra cu]", A5, FN("anchor", "admin_revoke_root"), [fakeRoot, reasonHex("do thu")], "0x3e9");
    await ab("F2.C20", group, "A5 tu mo DID da thu hoi -> DID_NOT_SUSPENDED", A5, FN("did", "reactivate_own_did"), [], "0x7d4");
    await ab("F2.C21", group, "A5 dang ky DID lai -> DID_PERMANENTLY_REVOKED (vinh vien)", A5, FN("did", "register_did"), [L.utf8Hex(A5.did), L.utf8Hex(L.fakeCid()), rndHash()], "0x7dd");
    await login(A5);
    hcase("F2.C22", group, "backend: A5 GET /admin/overview -> 403", await call("GET", "/admin/overview", null, A5.token), 403);
    const info = await L.view(FN("auth", "get_info"), [A5.address]);
    C("F2.C23", group, "get_info(A5): ban ghi admin trang thai revoked (2)", "status 2", `status=${info?.[5]}`, Number(info?.[5]) === 2);
  });

  await section("C9 ke hoach root R9 (" + (ROOT_TRANSFER ? "R10" : "khong R10") + ")", async () => {
    addPlan("R9", "authority::admin_reactivate_did", [`address:${A4.address}`, `hex:${reasonHex("do thu: mo DID A4")}`], "root mo lai DID cua admin A4 (do root khoa)");
    if (ROOT_TRANSFER) addPlan("R10", "authority::propose_root", [`address:${W.t.address}`], "F9: de cu T lam root (KHONG accept)");
    C("C9.plan", "harness", "ke hoach R9" + (ROOT_TRANSFER ? ", R10" : ""), "co", `${Object.keys(readPlan()).length} dong tong`, Object.keys(readPlan()).length >= (ROOT_TRANSFER ? 10 : 9));
  });
  S.done = [...new Set([...(S.done ?? []), "C"])];
  saveState();
  announce("D");
  void A1; void H2;
}

// ================================================================ PHA D
async function phaseD() {
  const { a4: A4, a2: A2, h2: H2, d1: D1 } = W;
  let okOps = {};
  await section("D0 kiem thao tac root", async () => {
    await L.preflight(call);
    okOps = await verifyRootOps("root", ROOT_TRANSFER ? ["R9", "R10"] : ["R9"]);
  });
  await section("F2 A4 co lai quyen sau admin_reactivate_did (e2)", async () => {
    const group = "F2";
    const act = await vBool(FN("did", "has_active_did"), [A4.address]);
    const adm = await vBool(FN("auth", "is_active_admin"), [A4.address]);
    C("F2.D1", group, "has_active_did(A4) = true va is_active_admin(A4) = true sau khi root mo DID", "true, true", `did=${act} admin=${adm}`, act === true && adm === true && !!okOps.R9);
    await ab("F2.D2", group, "A4 admin_revoke_root goc khong ton tai -> NOT_ROOT_ADMIN [doi dac ta C: admin_revoke_root chi root, assert_is_root chay dau tien => moi nguoi khong phai root nhan NOT_ROOT_ADMIN truoc cac kiem tra cu]", A4, FN("anchor", "admin_revoke_root"), [rndRoot(), reasonHex("do thu")], "0x3e9");
    await login(A4);
    await call("GET", "/auth/me", null, A4.token); // dong bo vai tro theo chuoi
    const ok = await awaitRole(A4, "admin", 20_000);
    OBS("F2.D3", group, "backend: vai tro CSDL cua A4 sau khi duoc mo DID (dong bo bang /auth/me)", `role admin=${ok}`);
    hcase("F2.D4", group, "backend: A4 GET /admin/overview -> 200 (co lai quyen)", await call("GET", "/admin/overview", null, A4.token), 200);
    void A2;
  });

  if (ROOT_TRANSFER) {
    await section("F9 chuyen root phan 1 (de cu T, chua huy)", async () => {
      const group = "F9";
      const T = W.t;
      const pend = await vBool(FN("auth", "get_pending_root"), []);
      C("F9.1", group, "get_pending_root = T sau propose_root", "T", String(pend).slice(0, 14), L.normAddr(pend) === L.normAddr(T.address) && !!okOps.R10);
      await login(H2);
      const rr = await call("GET", "/authority/root", null, H2.token, { name: "GET /authority/root" });
      C("F9.2", group, "GET /authority/root: pendingRoot = T, rootAdmin = root, callerIsPendingRoot=false (nguoi la)", "pendingRoot=T", `HTTP ${rr.status} pending=${String(rr.d?.pendingRoot).slice(0, 14)} root=${String(rr.d?.rootAdmin).slice(0, 14)} caller=${rr.d?.callerIsPendingRoot}`, rr.status === 200 && L.normAddr(rr.d?.pendingRoot) === L.normAddr(T.address) && L.normAddr(rr.d?.rootAdmin) === CFG.ROOT && rr.d?.callerIsPendingRoot === false);
      await ab("F9.3", group, "nguoi la (H2) accept_root (MO PHONG) -> NOT_PENDING_ROOT", H2, FN("auth", "accept_root"), [], "0x3f7");
      await login(T);
      const rt = await call("GET", "/authority/root", null, T.token, { name: "GET /authority/root (T)" });
      OBS("F9.4", group, "GET /authority/root voi token cua T", `callerIsPendingRoot=${rt.d?.callerIsPendingRoot}`);
      addPlan("R11", "authority::cancel_root_transfer", [], "F9: huy de cu T (T khong bao gio accept)");
    });
  }
  void D1;
  S.done = [...new Set([...(S.done ?? []), "D"])];
  saveState();
  if (ROOT_TRANSFER) announce("E");
  else console.log("\nDa xong cac pha (khong ROOT_TRANSFER). Chay `sweep` neu muon gom von: tsx ../eval/live/04-sweep.mjs");
}

// ================================================================ PHA E
async function phaseE() {
  const T = W.t;
  await section("E0 kiem R11", async () => {
    await L.preflight(call);
    const ok = await verifyRootOps("root", ["R11"]);
    const pend = await vBool(FN("auth", "get_pending_root"), []);
    C("F9.5", "F9", "get_pending_root = 0x0 sau cancel_root_transfer", "0x0", String(pend), L.normAddr(pend) === L.normAddr("0x0") && !!ok.R11);
    await ab("F9.6", "F9", "T accept_root (MO PHONG) sau khi huy -> NO_PENDING_ROOT", T, FN("auth", "accept_root"), [], "0x3f6");
    const rt = await vBool(FN("auth", "get_root_admin"), []);
    C("F9.7", "F9", "root van la root cu", "root cu", String(rt).slice(0, 14), L.normAddr(rt) === CFG.ROOT);
  });
  S.done = [...new Set([...(S.done ?? []), "E"])];
  saveState();
}

// ================================================================ chay
let exitCode = 0;
try {
  if (PHASE === "A") await phaseA();
  else {
    loadWallets();
    if (PHASE === "A2") await phaseA2();
    else if (PHASE === "A3") await phaseA3();
    else if (PHASE === "B") await phaseB();
    else if (PHASE === "C") await phaseC();
    else if (PHASE === "D") await phaseD();
    else await phaseE();
  }
} catch (e) {
  rec.error(`pha ${PHASE}`, e);
}
try {
  rec.data.refs.nodeStats = L.nodeStats;
  rec.save();
} catch (e) { console.error("khong ghi duoc ket qua:", e); }
{
  const cs = rec.data.cases;
  const chk = cs.filter((c) => c.kind === "check");
  const pass = chk.filter((c) => c.ok).length;
  const obs = cs.length - chk.length;
  const bad = chk.filter((c) => !c.ok);
  console.log(`\nPha ${PHASE}: ${pass}/${chk.length} ca đạt, ${obs} quan sát${rec.data.errors.length ? `, ${rec.data.errors.length} ngoại lệ` : ""}; ${rec.data.tx.length} giao dịch, 429: ${rec.n429}`);
  for (const c of bad) console.log(`  KHÔNG ĐẠT [${c.id}] ${c.desc} -> cần: ${c.expect}; được: ${c.actual}`.slice(0, 400));
  exitCode = bad.length || rec.data.errors.length ? 1 : 0;
}
process.exit(exitCode);
