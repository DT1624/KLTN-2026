// Luong day du tren GOI THU v3 (root = hoi dong multisig 2/3) qua dich vu Go local: ghi danh, hoi dong cap quyen, phe duyet don vi
// cap voi chung thu ghim that, cap lo 3 va lo 1024, nguoi hoc nhan qua hop thu mu, xac minh ba nhom bang CHINH verifyPayload cua
// giao dien, thu hoi/tam ngung/tam ngung goc, doi khoa nguoi hoc, cac thao tac cua hoi dong va dem loi goi view.
//
//   cd frontend && CHAIN_ENV=<tep chuoi> LIVE_HOME=<thu muc vi> ../tests/node_modules/.bin/tsx ../eval/live/dev-flow.mjs [--dry|--go] [tuy chon]
//
//   --dry (mac dinh)  chi doc + mo phong (khong dang nhap, khong gui, khong ghim)
//   --go              gui giao dich THAT; dung ngay o buoc HONG va giu bang chung (request/response, vm_status)
//   --big <n>         so van bang cua lo lon (mac dinh 1024)      --runs <n>   so luot do dem view (mac dinh 5)
//   --allow-nonempty  chay tren CSDL da co du lieu cap (mac dinh --go doi CSDL trong)
//
// CHAIN_ENV (BAT BUOC, khong co mac dinh) la tep chuoi cua goi THU co CONTRACT_ADDRESS, CHAIN_FULLNODE, COUNCIL_ADDRESS:
//   localnet : CHAIN_ENV=$PWD/.run/localnet/chain.env  LIVE_HOME=$PWD/.run/localnet  (cung thu muc voi wallets.json cua council-setup)
//   testnet  : CHAIN_ENV=$PWD/chain.dev.env            LIVE_HOME=~/.vnu-trust-dev
// Dich vu: API_BASE (mac dinh http://localhost:4001/api, BAT BUOC loopback) chay VOI GOI NAY va CSDL dev trong (DEV_DB, mac dinh
// vnu_trust_dev, doc bang `docker exec vnu_trust_postgres psql`; khong doc duoc thi bo qua cac buoc doi chieu CSDL).
// Rao (scripts/lib/chain-tx.mjs): nut la 127.0.0.1 hoac chain_id 2 (Aptos testnet); goi KHAC chain.env, chain.local.env, 0xd46f..., 0x1fce...;
// get_root_admin = COUNCIL_ADDRESS; owners/nguong hoi dong khop vi council-1..3. Khong dung faucet. Khoa vi nam o
// $LIVE_HOME/wallets.json (do dev-chain-seed.mjs / council-setup.mjs tao), khoa "vi local" (cap gas cho vi tam thoi o A7) o
// <thu muc CHAIN_ENV>/root.key hoac ~/.vnu-trust-local/key.hex (hoac ROOT_KEY_FILE); khong bao gio in khoa.
//
// Cac buoc: A0 rao; A1 DID + dang ky/dang nhap; A2 hoi dong (grant_admin, ca reject + execute_rejected, nguoi ngoai bi tu choi);
// A3 admin approve_issuer (chung thu ghim that); A4 cap lo 3 + nhan hop thu + xac minh; A5 lo lon (do thoi gian, 1 giao dich neo);
// A4/A5/A7 dung CHINH ma cap lo cua giao dien (issueBatch.ts, vcBuild.buildCredential co tiet lo chon loc, vcStore.sealCredential):
// POST /issuer/batches/check tung phan -> anchor_batch -> POST /issuer/batches -> items (<= 128/phan). Lo lon: 16 nguoi nhan lap vong
// (15 vi tam chi ghi danh danh ba + dev-holder; khong them giao dich), dev-holder nhan 1/16 so van bang qua hop thu mu;
// kiem nguoi nhan tren chuoi (checkRecipients) bi bo qua vi vi tam khong co DID; loi "trung nguoi nhan" cua kiem cuc bo duoc loc.
// A6 thu hoi/tam ngung/dai/goc; A7 doi khoa nguoi hoc (vi tam thoi); A8 thao tac hoi dong (3 phieu, cua so, ke nhiem, gia han,
// thu hoi DID/lo) + chi muc dich vu; A9 doi chieu CSDL <-> chuoi; A10 dem loi goi view; A11 ghi .run/dev-flow-<gio>.json.
// "Du 3 phieu": suspend_admin o A8 co ca council-3 phe duyet (A2 dung nguong 2).
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import "../../frontend/tests/support/fake-idb";
import { connect, entryPayload, pad64, walletFromKeyFile } from "../../scripts/lib/chain-tx.mjs";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const argv = process.argv.slice(2);
const GO = argv.includes("--go");
const ALLOW_NONEMPTY = argv.includes("--allow-nonempty");
const argVal = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : d; };
const BIG_N = Number(argVal("--big", 1024));
const N_RUNS = Number(argVal("--runs", 5));
const die = (m) => { console.error("LOI: " + m); process.exit(1); };
if (!Number.isInteger(BIG_N) || BIG_N < 1 || BIG_N > 1024) die("--big phai la so nguyen 1..1024");
if (!Number.isInteger(N_RUNS) || N_RUNS < 1 || N_RUNS > 50) die("--runs phai la so nguyen 1..50");

// ---- rao goi/nut TRUOC khi nap config.mjs (no doc process.env luc nap)
if (!process.env.CHAIN_ENV) die("thieu CHAIN_ENV=<tep chuoi cua goi thu> (.run/localnet/chain.env hoac chain.dev.env). Khong co mac dinh de khong cham nham goi khac.");
const ENV_FILE = resolve(process.env.CHAIN_ENV);
const MS = "0x1::multisig_account";
const MS_FNS = ["create_transaction", "approve_transaction", "reject_transaction", "execute_rejected_transaction"].map((f) => `${MS}::${f}`);
const chain = await connect(ENV_FILE, { allow: MS_FNS });
const PKG = chain.PKG;
const COUNCIL = chain.env.COUNCIL_ADDRESS ? pad64(chain.env.COUNCIL_ADDRESS) : die(`${ENV_FILE} chua co COUNCIL_ADDRESS: chay scripts/council-setup.mjs create / propose-root / accept-root truoc.`);
const envDir = dirname(ENV_FILE);
process.env.CONTRACT_ADDRESS = PKG;
process.env.CHAIN_FULLNODE = chain.NODE;
process.env.CHAIN_ID = String(chain.chainId);
if (chain.env.CHAIN_FAUCET) process.env.CHAIN_FAUCET = chain.env.CHAIN_FAUCET;
process.env.ROOT_ADDRESS = COUNCIL;
process.env.LIVE_HOME ??= existsSync(join(envDir, "wallets.json")) ? envDir : `${homedir()}/.vnu-trust-dev`;
process.env.API_BASE ??= "http://localhost:4001/api";
process.env.ALLOW_DEV = "1";
process.env.EVAL_DATE ??= "dev-flow";
process.env.VIEW_GAP_MS ??= chain.local ? "50" : "400"; // nut cong khai gioi han tan suat (bai hoc 23)

const L = await import("./lib.mjs");
const { CFG, MOD } = L;
const { quantile } = await import("./stats.mjs");
if (L.normAddr(CFG.PKG) !== PKG) die(`CFG.PKG=${CFG.PKG} lech goi trong ${ENV_FILE} (${PKG})`);
if (CFG.NODE !== chain.NODE) die(`CFG.NODE=${CFG.NODE} lech nut cua chain-tx (${chain.NODE})`);
if (!/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\]):\d+\//.test(CFG.API + "/")) die("API_BASE phai tro vao localhost");

// ---- verify.ts + keyRotation.ts THAT (esbuild, nhu frontend/tests/pending-scale-check.ts): chainViews() goi fullnode that cua goi thu
const reqF = createRequire(new URL("../../frontend/package.json", import.meta.url));
const { buildSync } = reqF("esbuild");
const { ed25519 } = reqF("@noble/curves/ed25519");
const feDefine = { "import.meta.env": JSON.stringify({
  VITE_CHAIN_FULLNODE: CFG.NODE, VITE_CHAIN_FAUCET: CFG.FAUCET, VITE_CHAIN_ID: String(chain.chainId), VITE_CONTRACT_ADDRESS: PKG, VITE_API_GO_URL: CFG.API,
}) };
const bundleOf = async (contents) => {
  const code = buildSync({ stdin: { contents, resolveDir: `${REPO}frontend`, loader: "ts" }, bundle: true, format: "esm", platform: "node", write: false, define: feDefine }).outputFiles[0].text;
  return import("data:text/javascript;base64," + Buffer.from(code).toString("base64"));
};
const V = await bundleOf('export * from "./src/lib/verify"; export { rotationProofMessage } from "./src/lib/keyRotation";');
// Cap van bang: CHINH ma giao dien (issueBatch.buildBatch/splitParts/localBatchProblems/dryCheckParts, vcBuild.buildCredential co
// muoi + vnu:disclosures, vcStore.sealCredential voi bang khoa tra gop POST /entities/by-address). VITE_API_GO_URL = CFG.API nen
// api.ts goi dung dich vu local va buildCredential ghi credentialStatus dung URL. Phan IndexedDB cua issueBatch (vaultIssued,
// finishBatch) khong duoc goi.
const UI = await bundleOf('export { buildBatch, splitParts, localBatchProblems, dryCheckParts } from "./src/lib/issueBatch"; export { lookupDirectory } from "./src/lib/vcStore"; export { emptyRecipient, recipientProblem, vcKindOf } from "./src/lib/vcBuild";');
// api.ts doc token tu sessionStorage; o day dat bang token cua vi dang cap (dryCheckParts goi POST /issuer/batches/check qua api.post)
let apiToken = null;
Object.defineProperty(globalThis, "sessionStorage", { configurable: true, value: { getItem: () => apiToken, setItem() {}, removeItem() {} } });

// ---- dem loi goi view (boc fetch): ten ham + thoi gian
let counting = false;
const viewLog = [];
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init) => {
  const u = String(url);
  if (counting && u.endsWith("/view") && init?.method === "POST") {
    let fn = "?"; try { fn = JSON.parse(init.body).function.split("::").pop(); } catch { /* bo qua */ }
    const t0 = performance.now();
    try { return await realFetch(url, init); } finally { viewLog.push({ fn, ms: performance.now() - t0 }); }
  }
  return realFetch(url, init);
};

// ---- vi
const need = (n) => L.walletNamed(n, { create: false }) ?? die(`thieu vi ${n} trong ${process.env.LIVE_HOME}/wallets.json (chay dev-chain-seed.mjs va council-setup.mjs wallets)`);
const admin = need("dev-admin");
const issuer = need("dev-issuer");
const issuer2 = need("dev-issuer-2");
const holder = need("dev-holder");
const council = ["council-1", "council-2", "council-3"].map(need);
const [c1, c2, c3] = council;
const WALLETS = { admin, issuer, issuer2, holder, c1, c2, c3 };
const LABELS = { "dev-admin": "Quan tri vien dev", "dev-issuer": "Don vi cap dev", "dev-issuer-2": "Don vi cap thu 2 dev", "dev-holder": "Nguoi hoc dev", "council-1": "Hoi dong 1 dev", "council-2": "Hoi dong 2 dev", "council-3": "Hoi dong 3 dev" };

// ---- vi local: nguon cap gas cho vi tam thoi o A7 (nap khi can)
let bank = null;
const localWallet = () => {
  if (bank) return bank;
  const f = process.env.ROOT_KEY_FILE ?? (existsSync(join(envDir, "root.key")) ? join(envDir, "root.key") : `${homedir()}/.vnu-trust-local/key.hex`);
  if (!existsSync(f)) throw new Error(`khong co tep khoa vi local (${f}); dat ROOT_KEY_FILE`);
  bank = walletFromKeyFile(f, "local");
  return bank;
};

// ---- CSDL dev (tuy chon)
const PG = { container: process.env.PG_CONTAINER ?? "vnu_trust_postgres", user: process.env.PG_USER ?? "vnu_trust", db: process.env.DEV_DB ?? "vnu_trust_dev" };
const pg = (sql) => {
  try { return execFileSync("docker", ["exec", PG.container, "psql", "-U", PG.user, "-d", PG.db, "-Atc", sql], { stdio: ["ignore", "pipe", "pipe"] }).toString().trim(); } catch { return null; }
};
const q = (s) => String(s).replace(/'/g, "''");

// ---- ghi ket qua
const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
mkdirSync(`${REPO}.run`, { recursive: true });
const OUT = `${REPO}.run/dev-flow-${stamp}.json`;
const rec = new L.Rec(OUT, { script: "dev-flow", mode: GO ? "go" : "dry", pkg: PKG });
const call = L.mkApi(rec);
const R = { meta: { mode: GO ? "go" : "dry", pkg: PKG, council: COUNCIL, api: CFG.API, node: CFG.NODE, chainId: chain.chainId, db: PG.db, big: BIG_N, runs: N_RUNS, startedAt: new Date().toISOString() },
  wallets: Object.fromEntries(Object.entries(WALLETS).map(([n, w]) => [n, w.address])), steps: [], txs: [], metrics: {}, evidence: {}, balances: {} };
const save = () => {
  R.meta.finishedAt = new Date().toISOString();
  R.meta.api429 = rec.n429;
  R.meta.nodeStats = L.nodeStats;
  writeFileSync(OUT, L.scrub(JSON.stringify(R, null, 1)));
};

const ensure = (c, m) => { if (!c) throw new Error(m); };
const sleep = L.sleep;
const out = (id, ok, name, extra = "", skip = false) => console.log(`  ${skip ? "BOQU" : ok ? "DAT " : "HONG"} ${id} ${name}${extra ? "  " + extra : ""}`);

class StepFail extends Error { constructor(m, ev) { super(m); this.ev = ev; } }
let halted = false;
/** Chay mot buoc. fn tra {metrics?, note?, skip?}; nem loi => HONG va DUNG o che do --go (va ca --dry). Ghi file sau MOI buoc. */
async function step(id, name, fn) {
  if (halted) { R.steps.push({ id, name, status: "BO QUA", note: "da dung vi buoc truoc HONG" }); return null; }
  const t0 = performance.now();
  try {
    const r = (await fn()) ?? {};
    const ms = Math.round(performance.now() - t0);
    R.steps.push({ id, name, status: r.skip ? "BO QUA" : "DAT", ms, ...(r.note ? { note: r.note } : {}), ...(r.metrics ? { metrics: r.metrics } : {}) });
    out(id, true, name, `${r.note ?? ""} (${ms} ms)`, !!r.skip);
    save();
    return r;
  } catch (e) {
    const ms = Math.round(performance.now() - t0);
    R.steps.push({ id, name, status: "HONG", ms, error: String(e.message).slice(0, 500), evidence: e.ev ?? null });
    out(id, false, name, String(e.message).slice(0, 300));
    halted = true; R.meta.halted = { id, error: String(e.message).slice(0, 500) };
    save();
    return null;
  }
}

// ---- giao dich THAT: ghi hash + gas, that bai => StepFail kem vm_status da dich
let gasUnits = 0;
const PACE = chain.local ? 0 : 600; // nghi sau moi giao dich tren nut cong khai (bai hoc 23)
const ALLOW_FNS = new Set([...MS_FNS, "0x1::aptos_account::transfer"]);
const record = (t) => {
  R.txs.push(t); gasUnits += t.gas ?? 0;
  console.log(`      tx ${t.label} by ${t.by} gas=${t.gas} ${t.ok ? "ok" : "LOI " + t.vm} ${t.hash}`);
};
async function send(w, fn, args, { maxGas = 200_000, label, via, typeArgs, seq } = {}) {
  if (!GO) throw new Error("send() goi o che do dry");
  ensure(fn.startsWith(PKG + "::") || ALLOW_FNS.has(fn), "tu choi: ham ngoai goi thu: " + fn);
  const r = await L.submit(w, fn, args, { maxGas, skipSelfCheck: true, via, typeArgs, seq });
  const row = { fn: fn.split("::").slice(-2).join("::"), label: label ?? fn.split("::").slice(-2).join("::"), by: w.name, hash: r.hash, ok: r.ok, gas: r.gas, ms: Math.round(r.ms), vm: r.vm, via: !!via };
  record(row);
  if (!r.ok) throw new StepFail(`${row.label} that bai tren chuoi: ${r.vm}`, row);
  if (PACE) await sleep(PACE);
  return r;
}
/** Hoi dong chay mot giao dich cua goi (xem lib.councilExec). Moi giao dich con deu vao R.txs, ke ca khi hong. */
async function viaCouncil(inner, label, { votes = 2, executor } = {}) {
  if (!GO) throw new Error("viaCouncil() goi o che do dry");
  ensure(inner.fn.startsWith(PKG + "::"), "tu choi: ham ngoai goi thu: " + inner.fn);
  try {
    const r = await L.councilExec(chain, { ms: COUNCIL, c: council, inner, votes, executor, label, pause: PACE });
    for (const t of r.txs) record(t);
    return r;
  } catch (e) {
    for (const t of e.txs ?? []) record(t);
    throw new StepFail(String(e.message), e.txs?.at(-1) ?? null);
  }
}
/** Mo phong (khong ghi chuoi). */
async function sim(w, fn, args, maxGas = 200_000) {
  ensure(fn.startsWith(PKG + "::") || ALLOW_FNS.has(fn), "tu choi mo phong ngoai goi thu");
  return L.simulate(w, fn, args, maxGas);
}
const simAbort = async (w, fn, args, wantHex, wantName) => {
  const r = await L.expectAbort(w, fn, args, wantHex);
  ensure(r.ok, `ky vong abort ${wantHex} (${wantName}), duoc: got=${r.got} (${r.name}) vm=${r.vm}`);
  return r;
};

const viewB = async (fn, a) => (await L.view(fn, a))?.[0];
const fnOf = (m, f) => `${PKG}::${m}::${f}`;
const identity = async (a) => viewB(`${MOD.vv}::get_identity`, [a]);
const nextIndex = async (a) => Number(await viewB(`${MOD.sl}::next_index`, [a]));
const until = async (what, fn, maxMs = 40_000) => {
  const t0 = performance.now(); let last;
  for (;;) {
    last = await fn();
    if (last?.ok) return last;
    if (performance.now() - t0 > maxMs) throw new StepFail(`${what}: khong dat sau ${maxMs} ms: ${JSON.stringify(last?.why ?? last).slice(0, 400)}`, last?.why ?? null);
    await sleep(1500);
  }
};
const cnt = (x) => (Array.isArray(x) ? x.length : Number(x));

// ---- phien dich vu (JWT het han; vai tro trong JWT theo CHUOI luc dang nhap => dang nhap lai sau moi lan doi quyen)
const SESSION_MS = 20 * 60_000;
const loginAt = new Map();
async function fresh(w) {
  const t = loginAt.get(w.name);
  if (!w.token || t == null || Date.now() - t > SESSION_MS) { await L.ensureLogin(call, w, LABELS[w.name] ?? w.name); loginAt.set(w.name, Date.now()); }
  return w.token;
}
const relogin = (w) => loginAt.delete(w.name);
const POST = async (w, path, body, wantStatus, what) => {
  const r = await call("POST", path, body, await fresh(w));
  ensure(wantStatus.includes(r.status), `${what}: ${r.status} ${L.errText(r)}`);
  R.evidence[what] = { status: r.status, data: r.d ?? null };
  return r;
};

// ---- cap lo bang ma giao dien that (xem UI o tren): kiem nguoi nhan -> tra khoa danh ba gop -> dung/ky/niem phong -> kiem cuc bo
// -> POST /issuer/batches/check tung phan. Buoc neo + dang ky lo + tai phan do anchorAndUpload lam.
const DUP_HOLDER = /người nhận trùng với một dòng khác/;
const rowOf = (h, i) => ({
  ...UI.emptyRecipient(), holderAddress: h.address, holderDid: h.did, fullName: "Nguyen Van A", dateOfBirth: "2004-05-17",
  studentId: String(22028000 + i), majorCode: "7480201", major: "Khoa hoc May tinh", faculty: "Cong nghe thong tin", year: "2026", classification: "Gioi",
});
/** Nguoi nhan phai co thuc the trong danh ba (giao dien tra khoa cong khai de niem phong); khong can DID tren chuoi cho ca buoc nay. */
async function registerEntity(w) {
  if ((await call("GET", `/entities/by-address/${w.address}`, null, null, { name: "GET /entities/by-address/:hex" })).status === 200) return;
  const r = await call("POST", "/entities/register", { address: w.address, publicKeyHex: w.publicKeyHex, did: w.did, label: w.name }, null, { name: "POST /entities/register" });
  ensure(r.status === 201, `register ${w.name}: ${r.status} ${L.errText(r)}`);
}
/** `holders[i]` = vi nhan van bang thu i (co the lap lai: ban nay chi loc dung loi "trung nguoi nhan" cua localBatchProblems). */
async function buildLotUi(w, holders, start, vcType = 1) {
  const t0 = performance.now();
  const rows = holders.map(rowOf);
  rows.forEach((r, i) => { const p = UI.recipientProblem(UI.vcKindOf(vcType), r); ensure(!p, `dong ${i + 1}: ${p}`); });
  apiToken = await fresh(w);
  const dirKeys = await UI.lookupDirectory(rows.map((r) => r.holderAddress));
  const built = await UI.buildBatch({ wallet: w, vcType, rows, authKeys: rows.map(() => null), start, expiresAt: "", dirKeys });
  const buildMs = performance.now() - t0;
  const parts = UI.splitParts(built.items);
  const local = UI.localBatchProblems(w.address, built);
  const bad = [...local.general, ...Object.values(local.byRow).flat()].filter((m) => !DUP_HOLDER.test(m));
  ensure(bad.length === 0, `kiem cuc bo: ${bad.slice(0, 3).join(" | ")}`);
  const checkMs = [];
  let tp = performance.now();
  const remote = await UI.dryCheckParts(built, parts, () => { const t = performance.now(); checkMs.push(Math.round(t - tp)); tp = t; });
  ensure(!remote.skipped, "dich vu khong co tuyen POST /issuer/batches/check");
  const rbad = [...remote.problems.general, ...Object.values(remote.problems.byRow).flat()];
  ensure(rbad.length === 0, `check: ${rbad.slice(0, 3).join(" | ")}`);
  return {
    root: built.root, vcType, start, indices: built.items.map((it) => it.statusIndex), items: built.items, parts, checkMs,
    docs: built.items.map((it) => ({ id: it.vcId })), holders: holders.map((h) => h.address), buildMs,
  };
}

// ---- xac minh bang verify.ts that
async function verifyRun(payload) {
  const views = V.chainViews();
  viewLog.length = 0; counting = true;
  const t0 = performance.now();
  let report;
  try { report = await V.verifyPayload(payload, views); } finally { counting = false; }
  const ms = performance.now() - t0;
  const by = {};
  for (const x of viewLog) by[x.fn] = (by[x.fn] ?? 0) + 1;
  return { report, ms, calls: viewLog.length, by, viewMs: viewLog.map((x) => x.ms) };
}
const checkOf = (report, name) => (report.checks ?? []).filter((c) => c.name === name);
const groups = (report) => L.groupStates(report, false);
const vcState = (report, vcId) => report.statusByVcId?.[vcId];
const advisoryFails = (report) => (report.checks ?? []).filter((c) => c.advisory && c.passed !== true).map((c) => `${c.name}=${c.passed}`);
const N_HOLD = "Gốc Merkle không bị tạm ngưng";
const N_WINDOW = "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo";
const N_TRUST = "Đơn vị cấp còn được tin cậy";
const N_HOLDER_SIG = "Chữ ký người trình bày";

// ---------------------------------------------------------------- trang thai
const fmt = (b) => (Number(b) / 1e8).toFixed(6);
const bal = async () => Object.fromEntries(await Promise.all(Object.entries(WALLETS).map(async ([n, w]) => [n, await L.balance(w.address)])));
const state = { vault: new Map(), entries: [], indices: [], big: null, rot: null };
const payloadOf = async (idxs, entries = state.entries, who = holder) => (await L.makePayload(call, who, idxs.map((i) => entries[i]))).payload;
/** Van bang thu i cua lo lon (phai la cua dev-holder, i thuoc state.big.hi) lay tu ket sau khi nhan qua hop thu. */
const bigEntry = (i) => {
  const v = state.big.vault.get(state.big.lot.docs[i].id);
  ensure(v?.ok, `ket thieu van bang ${i} cua lo lon`);
  return { plain: v.plain, meta: { ...v.meta, vcType: 1 } };
};

console.log(`Goi thu   : ${PKG}`);
console.log(`Hoi dong  : ${COUNCIL}`);
console.log(`Dich vu   : ${CFG.API}   CSDL: ${PG.db}`);
console.log(`Fullnode  : ${CFG.NODE} (chain_id ${chain.chainId})`);
console.log(`Che do    : ${GO ? "GUI THAT (--go)" : "KHO (--dry: chi doc + mo phong)"}\n`);
const balStart = await bal();
R.balances.start = Object.fromEntries(Object.entries(balStart).map(([n, b]) => [n, b.toString()]));
for (const [n, b] of Object.entries(balStart)) console.log(`  vi ${n.padEnd(7)} ${WALLETS[n].address}  ${fmt(b)} MOVE`);
for (const [n, b] of Object.entries(balStart)) {
  if (b < (n.startsWith("c") && n.length === 2 ? 10_000_000n : 20_000_000n)) {
    console.log(`\nThieu gas: vi ${n} < ${n.length === 2 && n.startsWith("c") ? "0,1" : "0,2"} MOVE (khong dung faucet; chay dev-chain-seed.mjs --go hoac council-setup.mjs fund). DUNG.`);
    R.meta.halted = { id: "gas", error: `vi ${n} thieu gas` }; save(); process.exit(3);
  }
}

// ===== A0 rao
await step("A0", "Rao: dich vu Go that + VERIFY_ONCHAIN, root = hoi dong, owners/nguong 2/3, CSDL dev trong", async () => {
  const pf = await L.preflight(call); // /health backend=go verifyOnChain=true; get_root_admin = CFG.ROOT = COUNCIL
  const owners = ((await L.view(`${MS}::owners`, [COUNCIL]))?.[0] ?? []).map(L.normAddr).sort();
  const want = council.map((w) => L.normAddr(w.address)).sort();
  const thr = Number((await L.view(`${MS}::num_signatures_required`, [COUNCIL]))?.[0]);
  ensure(JSON.stringify(owners) === JSON.stringify(want) && thr === 2, `hoi dong sai cau hinh: owners=${owners.join(",")} nguong=${thr} (can vi council-1..3, nguong 2)`);
  const c = pg("select (select count(*) from credentials)||'|'||(select count(*) from vc_batches)||'|'||(select count(*) from vc_envelopes)");
  let dbNote;
  if (c === null) {
    ensure(!GO || ALLOW_NONEMPTY, `khong doc duoc CSDL ${PG.db} qua docker exec ${PG.container} (dung --allow-nonempty de bo qua doi chieu CSDL)`);
    dbNote = "CSDL khong doc duoc (bo qua cac buoc doi chieu CSDL)";
  } else {
    ensure(c === "0|0|0" || ALLOW_NONEMPTY || !GO, `CSDL ${PG.db} khong trong (credentials|vc_batches|vc_envelopes = ${c}); xoa/dung CSDL moi, hoac --allow-nonempty`);
    dbNote = `CSDL ${PG.db}: ${c}`;
  }
  R.meta.dbAtStart = c;
  R.meta.overviewAtStart = await viewB(`${MOD.vv}::get_overview`, []); // moc de A9 so theo hieu so (goi co the da dung lai)
  return { note: `backend=${pf.health.backend} verifyOnChain=${pf.health.verifyOnChain}; root = hoi dong, owners khop, nguong ${thr}; ${dbNote}` };
});

// ===== A1 DID + ghi danh + dang nhap
await step("A1", "DID cua 4 vi thu + 3 vi hoi dong; ghi danh va dang nhap dich vu", async () => {
  const missing = [];
  for (const w of Object.values(WALLETS)) if (await viewB(`${MOD.did}::has_active_did`, [w.address]) !== true) missing.push(w);
  if (!GO) {
    const reg = [];
    for (const w of Object.values(WALLETS)) if ((await call("GET", `/entities/by-address/${w.address}`, null, null, { name: "GET /entities/by-address/:hex" })).status !== 200) reg.push(w.name);
    return { skip: true, note: `dry: chua co DID: ${missing.map((w) => w.name).join(",") || "khong"}; chua ghi danh: ${reg.join(",") || "khong"}; --go se lam` };
  }
  for (const w of missing) {
    const t = await L.registerDidFast(w);
    record({ fn: "did_registry::register_did", label: `register_did ${w.name}`, by: w.name, hash: t.tx.hash, ok: t.tx.ok, gas: t.tx.gas, ms: Math.round(t.tx.ms), vm: t.tx.vm, via: false });
    if (!t.tx.ok) throw new StepFail(`register_did ${w.name}: ${t.tx.vm}`, t.tx.vm);
  }
  for (const w of Object.values(WALLETS)) ensure(await viewB(`${MOD.did}::has_active_did`, [w.address]) === true, `${w.name} chua co DID active`);
  for (const w of Object.values(WALLETS)) await fresh(w);
  const roles = Object.fromEntries(Object.values(WALLETS).map((w) => [w.name, w.role]));
  return { note: `${missing.length} DID moi; 7 vi da dang nhap; vai tro (theo chuoi): ${JSON.stringify(roles)}`, metrics: { newDids: missing.length, roles } };
});

// ===== A2 hoi dong
const grantAdmin = (w) => ({ fn: fnOf("authority", "grant_admin"), args: [w.address] });
await step("A2a", "Hoi dong grant_admin(dev-admin): c1 tao, c2 phe duyet + thuc thi (R3) + POST /admin/authority/admins", async () => {
  if (await viewB(`${MOD.auth}::is_active_admin`, [admin.address]) === true) return { skip: true, note: "dev-admin da la quan tri vien (dev-chain-seed da cap); chi muc dich vu khong co giao dich de gui" };
  if (!GO) {
    const bytes = await chain.multisigPayloadBytes(entryPayload(grantAdmin(admin).fn, grantAdmin(admin).args));
    const s = await sim(c1, `${MS}::create_transaction`, [COUNCIL, L.hex(bytes)], 200_000);
    ensure(s.ok, "mo phong tao giao dich hoi dong: " + s.vm);
    return { skip: true, note: `dry: mo phong buoc tao giao dich hoi dong dat, gas ${s.gas}` };
  }
  const r = await viaCouncil(grantAdmin(admin), "grant_admin(dev-admin)", { votes: 2, executor: c2 });
  const p = await POST(c2, "/admin/authority/admins", { address: admin.address, txHash: r.exec.hash }, [200, 201], "grant_admin->service");
  ensure(await viewB(`${MOD.auth}::is_active_admin`, [admin.address]) === true, "get_identity: dev-admin chua active sau grant_admin");
  relogin(admin);
  return { note: `seq hoi dong #${r.seq}; dich vu ${p.status}; dev-admin active` };
});
await step("A2b", "Ca bi tu choi: c1 tao, c2 + c3 reject (du nguong), c1 execute_rejected_transaction; viec KHONG xay ra", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const inner = grantAdmin(holder); // se bi tu choi nen khong bao gio chay
  const bytes = await chain.multisigPayloadBytes(entryPayload(inner.fn, inner.args));
  const seq = Number(await viewB(`${MS}::next_sequence_number`, [COUNCIL]));
  const stepTx = async (w, fn, args, label) => { const r = await send(w, fn, args, { label: `${label} #${seq}`, maxGas: 200_000 }); return r; };
  await stepTx(c1, `${MS}::create_transaction`, [COUNCIL, L.hex(bytes)], "reject: c1 tao");
  await stepTx(c2, `${MS}::reject_transaction`, [COUNCIL, String(seq)], "reject: c2 tu choi");
  await stepTx(c3, `${MS}::reject_transaction`, [COUNCIL, String(seq)], "reject: c3 tu choi");
  ensure(await viewB(`${MS}::can_be_rejected`, [COUNCIL, String(seq)]) === true, `#${seq} chua du phieu tu choi`);
  await stepTx(c1, `${MS}::execute_rejected_transaction`, [COUNCIL], "reject: c1 execute_rejected_transaction");
  const last = Number(await viewB(`${MS}::last_resolved_sequence_number`, [COUNCIL]));
  ensure(last === seq, `last_resolved=${last}, mong doi ${seq}`);
  ensure(await viewB(`${MOD.auth}::is_active_admin`, [holder.address]) !== true, "dev-holder bi cap quyen admin du giao dich da bi tu choi");
  return { note: `#${seq} bi tu choi roi dong (last_resolved=${last}); dev-holder khong thanh admin` };
});
await step("A2c", "Mo phong nguoi ngoai: dev-holder grant_admin -> abort 1001; dev-holder tao giao dich hoi dong -> bi tu choi", async () => {
  const a = await simAbort(holder, fnOf("authority", "grant_admin"), [issuer.address], "0x3e9", "NOT_ROOT_ADMIN (1001)");
  const bytes = await chain.multisigPayloadBytes(entryPayload(grantAdmin(issuer).fn, grantAdmin(issuer).args));
  const b = await sim(holder, `${MS}::create_transaction`, [COUNCIL, L.hex(bytes)], 200_000);
  ensure(!b.ok, "nguoi ngoai tao duoc giao dich hoi dong (mo phong thanh cong)");
  return { note: `grant_admin abort ${a.got} = 1001; create_transaction cua nguoi ngoai that bai: ${String(b.vm).slice(0, 90)}` };
});

// ===== A3 admin phe duyet don vi cap (chung thu ghim that)
const APPROVE = [
  { key: "issuer", w: issuer, name: "Don vi cap thu (dev)", code: "DEV", exp: 0 },
  { key: "issuer2", w: issuer2, name: "Don vi cap thu 2 (dev)", code: "DEV2", exp: Math.floor(Date.now() / 1000) + 90 * 86400 },
];
await step("A3", "admin approve_issuer cho dev-issuer va dev-issuer-2 voi chung thu ghim THAT + POST /admin/authority/issuers", async () => {
  if (await viewB(`${MOD.auth}::is_active_admin`, [admin.address]) !== true) {
    if (!GO) return { skip: true, note: "dry: dev-admin chua la quan tri vien (A2a se cap o --go)" };
    throw new Error("dev-admin chua la quan tri vien (A2a)");
  }
  const done = [];
  for (const a of APPROVE) {
    if (await viewB(`${MOD.auth}::is_active_issuer`, [a.w.address]) === true) { done.push(`${a.w.name} da active`); continue; }
    if (!GO) {
      const s = await sim(admin, fnOf("authority", "approve_issuer"), [a.w.address, "1", L.utf8Hex(L.fakeCid()), L.buildApproval(admin, a.w, { name: a.name, code: a.code, expiresAt: a.exp }).hash, String(a.exp)], 100_000);
      ensure(s.ok, `mo phong approve_issuer ${a.w.name}: ${s.vm}`);
      done.push(`${a.w.name}: mo phong dat gas ${s.gas}`);
      continue;
    }
    await fresh(admin);
    const built = L.buildApproval(admin, a.w, { name: a.name, code: a.code, expiresAt: a.exp });
    const p = await L.pinApproval(call, admin, built, a.w.address.slice(0, 10));
    ensure(p.verified, `chua doc lai duoc chung thu ghim ${p.cid} de doi chieu sha3 (Pinata cham?); chua neo gi`);
    const t = await send(admin, fnOf("authority", "approve_issuer"), [a.w.address, "1", L.utf8Hex(p.cid), built.hash, String(a.exp)], { maxGas: 200_000, label: `approve_issuer(${a.w.name})` });
    const r = await POST(admin, "/admin/authority/issuers", { address: a.w.address, vcTypeMask: 1, expiresAt: a.exp, txHash: t.hash }, [200, 201], `approve_issuer(${a.w.name})->service`);
    relogin(a.w); await fresh(a.w);
    ensure(a.w.role === "issuer", `${a.w.name}: vai tro dich vu ${a.w.role} (can issuer)`);
    done.push(`${a.w.name}: cid ${p.cid.slice(0, 12)}..., dich vu ${r.status}`);
  }
  if (!GO) return { skip: true, note: "dry: " + done.join("; ") };
  return { note: done.join("; ") };
});

// ===== A4 cap lo 3
const EXPECT_GROUPS = (g, m) => ensure(g.integrity === "green" && g.issuer === "green" && g.validity === "green", `${m}: nhom ${JSON.stringify(g)}`);
await step("A4a", "next_index tu chuoi = GET /issuer/status-list/next; dung lo 3 (ky Data Integrity, Merkle, phong bi mu) + POST /issuer/batches/check", async () => {
  if (!GO) {
    const views = V.chainViews();
    const b = await views.getBundleMulti(holder.address, []);
    ensure(b && b.holderDidActive === true, "get_verify_bundle_multi(holder, []): " + JSON.stringify(b)?.slice(0, 200));
    return { skip: true, note: `dry: get_verify_bundle_multi that: holderDidActive=true, holderKeyState=${b.holderKeyState}` };
  }
  const start = await nextIndex(issuer.address);
  const svc = await call("GET", "/issuer/status-list/next", null, await fresh(issuer));
  ensure(svc.status === 200 && Number(svc.d?.nextIndex) === start, `next_index chuoi ${start} khac dich vu ${JSON.stringify(svc.d)}`);
  const indices = [start, start + 1, start + 2];
  // ca 3 van bang cho dev-holder (de A6 thu hoi/tam ngung tren cung nguoi hoc); trung nguoi nhan chi bi loc o kiem cuc bo
  const lot = await buildLotUi(issuer, indices.map(() => holder), start);
  state.lot = lot; state.indices = indices; state.start = start;
  return { note: `start ${start}; goc ${lot.root.slice(0, 14)}...; check ok (${lot.parts.length} phan); dung ${Math.round(lot.buildMs)} ms`, metrics: { start, buildMs: Math.round(lot.buildMs), checkMs: lot.checkMs } };
});
const anchorAndUpload = async (w, lot, start, label) => {
  const n = lot.indices.length;
  const t = await send(w, fnOf("vc_anchor", "anchor_batch"), [lot.root, "1", String(start), String(n)], { maxGas: 2_000_000, label });
  const p = await call("POST", "/issuer/batches", { txHash: t.hash, root: lot.root, vcType: 1, start, count: n }, w.token);
  ensure(p.status === 201, `POST /issuer/batches: ${p.status} ${L.errText(p)}`);
  const parts = lot.parts; // splitParts cua giao dien: <= 128 muc va < 1,8 MB moi phan
  const upMs = [];
  let inserted = 0;
  for (const part of parts) {
    const t0 = performance.now();
    const u = await call("POST", `/issuer/batches/${lot.root}/items`, { items: part }, w.token);
    ensure(u.status === 201 || u.status === 200, `POST items: ${u.status} ${L.errText(u)}`);
    inserted += Number(u.d?.inserted ?? 0);
    upMs.push(Math.round(performance.now() - t0));
  }
  ensure(inserted === n, `dich vu ghi ${inserted}/${n} muc`);
  const g = await L.view(`${MOD.anchor}::get_root`, [lot.root]);
  ensure(g[0] === true && L.normAddr(g[1]) === L.normAddr(w.address) && Number(g[3]) === start && Number(g[4]) === n, "get_root khong khop lo vua neo: " + JSON.stringify(g));
  return { tx: t, anchoredAt: Number(g[5]), parts: parts.length, upMs };
};
await step("A4b", "anchor_batch(start = next_index) -> POST /issuer/batches -> POST /items; get_root khop", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  state.inboxEnd = await L.inboxEnd(call);
  const r = await anchorAndUpload(issuer, state.lot, state.start, "anchor_batch(lo 3)");
  state.root4 = state.lot.root; state.anchoredAt = r.anchoredAt; state.anchorHash = r.tx.hash;
  return { note: `anchored_at=${r.anchoredAt}; ${r.parts} phan tai len; gas anchor ${r.tx.gas}`, metrics: { anchorGas: r.tx.gas, anchorMs: Math.round(r.tx.ms), upMs: r.upMs } };
});
await step("A4c", "Nguoi hoc nhan 3 van bang qua hop thu mu (quet, mo lo, giai ma, kiem, ack)", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const s = await L.syncHolder(call, holder, state.vault, { after: state.inboxEnd }, { expect: 3, since: L.now(), timeoutMs: 120_000 });
  ensure(s.processed === 3 && s.problems.length === 0, `xu ly ${s.processed}/3; ${s.problems.join(" | ")}`);
  state.entries = state.lot.docs.map((d) => {
    const v = state.vault.get(d.id); ensure(v?.ok, "ket thieu " + d.id);
    return { plain: v.plain, meta: { ...v.meta, vcType: 1 } };
  });
  return { note: `da nhan ${s.processed}; thay dau tien ${Math.round(s.firstSeenMs)} ms`, metrics: { firstSeenMs: Math.round(s.firstSeenMs), allSeenMs: Math.round(s.allSeenMs ?? 0) } };
});
await step("A4d", "Xac minh 3 van bang bang verifyPayload that: overallValid, ba nhom xanh", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const run = await verifyRun(await payloadOf([0, 1, 2]));
  const g = groups(run.report);
  ensure(run.report.overallValid === true, "overallValid=" + run.report.overallValid + " loi: " + L.failedChecks(run.report).join(" | "));
  EXPECT_GROUPS(g, "A4d");
  const adv = advisoryFails(run.report);
  return { note: `overallValid=true; nhom ${JSON.stringify(g)}; phep tham khao khong dat: ${adv.join("; ") || "khong"}; ${run.calls} loi goi view`, metrics: { groups: g, advisoryNotPassed: adv, calls: run.calls, by: run.by } };
});

// ===== A5 lo lon
await step("A5", `Lo ${BIG_N} van bang: dung, kiem kho theo phan, MOT giao dich neo, tai len, xac minh mau`, async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const start = await nextIndex(issuer.address);
  // Nhieu nguoi nhan: K vi tam trong bo nho (chi ghi danh vao danh ba, khong DID/gas => 0 giao dich them) + dev-holder, lap vong
  // (van bang i -> pool[i % K]); K = min(16, BIG_N). Moi 16 van bang co 1 cai cua dev-holder nhan qua hop thu mu nhu A4.
  const K = Math.min(16, BIG_N);
  const pool = [holder];
  while (pool.length < K) { const t = L.randomWallet(`tmp-nhan-${pool.length}`); await registerEntity(t); pool.push(t); }
  const holders = Array.from({ length: BIG_N }, (_, i) => pool[i % K]);
  const hi = holders.map((h, i) => (h === holder ? i : -1)).filter((i) => i >= 0);
  state.inboxEnd5 = await L.inboxEnd(call);
  const lot = await buildLotUi(issuer, holders, start);
  state.big = { lot, start, hi };
  const checkMs = lot.checkMs;
  const before = R.txs.filter((t) => t.fn === "vc_anchor::anchor_batch").length;
  const r = await anchorAndUpload(issuer, lot, start, `anchor_batch(lo ${BIG_N})`);
  ensure(R.txs.filter((t) => t.fn === "vc_anchor::anchor_batch").length === before + 1, "lo lon phai dung dung 1 giao dich neo");
  ensure(await nextIndex(issuer.address) === start + BIG_N, "next_index sau neo lech");
  state.big.anchoredAt = r.anchoredAt;
  // dev-holder nhan phan cua minh qua hop thu mu (quet, mo lo, giai ma, kiem, ack)
  const vault = new Map();
  const s = await L.syncHolder(call, holder, vault, { after: state.inboxEnd5 }, { expect: hi.length, since: L.now(), timeoutMs: 240_000 });
  ensure(s.processed === hi.length && s.problems.length === 0, `dev-holder xu ly ${s.processed}/${hi.length}; ${s.problems.slice(0, 3).join(" | ")}`);
  state.big.vault = vault;
  // xac minh mau: dau, giua, cuoi trong cac van bang cua dev-holder
  const picks = [...new Set([hi[0], hi[Math.floor(hi.length / 2)], hi[hi.length - 1]])];
  const entries = picks.map(bigEntry);
  const run = await verifyRun((await L.makePayload(call, holder, entries)).payload);
  ensure(run.report.overallValid === true, "overallValid=" + run.report.overallValid + " loi: " + L.failedChecks(run.report).join(" | "));
  const m = { n: BIG_N, recipients: K, holderItems: hi.length, buildMs: Math.round(lot.buildMs), checkMs, anchorGas: r.tx.gas, anchorMs: Math.round(r.tx.ms), anchorTxCount: 1, parts: r.parts, upMs: r.upMs, upTotalMs: r.upMs.reduce((a, b) => a + b, 0), holderSyncMs: Math.round(s.allSeenMs ?? 0), verifySampleMs: Math.round(run.ms), verifySampleCalls: run.calls };
  R.metrics.bigBatch = m;
  return { note: `${K} nguoi nhan lap vong; dung ${m.buildMs} ms; check ${checkMs.length} phan; anchor gas ${m.anchorGas} (${m.anchorMs} ms, 1 tx); tai ${r.parts} phan ${m.upTotalMs} ms; dev-holder nhan ${hi.length}; xac minh mau ${picks.length} van bang dat`, metrics: m };
});

// ===== A6 thu hoi / tam ngung / dai / goc
const vcOf = (i) => state.entries[i].plain.id;
await step("A6a", "issuer revoke_one(chi so 0, ma 4) -> POST /issuer/credentials/:vcId/revoke; CSDL RC04; xac minh do", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const vc = vcOf(0);
  const t = await send(issuer, fnOf("status_list", "revoke_one"), [issuer.address, String(state.indices[0]), 4], { maxGas: 200_000 });
  const p = await POST(issuer, `/issuer/credentials/${encodeURIComponent(vc)}/revoke`, { reasonCode: 4, txHash: t.hash }, [200], "revoke_one->service");
  const row = pg(`select status::text || '|' || coalesce(status_reason,'<null>') from credentials where vc_id='${q(vc)}'`);
  if (row !== null) ensure(row === "revoked|RC04", `CSDL: ${row}`);
  const r = await until("thu hoi hien tren chuoi", async () => {
    const x = await verifyRun(await payloadOf([0]));
    return { ok: groups(x.report).validity === "red" && x.report.overallValid === false, x, why: { g: groups(x.report), overall: x.report.overallValid } };
  });
  const st = vcState(r.x.report, vc);
  ensure(st?.state === "revoked", "trang thai: " + JSON.stringify(st));
  return { note: `dich vu ${p.status}; CSDL ${row ?? "(khong doc)"}; trang thai "${st.label}"` };
});
await step("A6b", "Mo phong admin revoke_one(van bang cua don vi khac) -> abort 3025 NOT_STATUS_AUTHORITY", async () => {
  if (!GO) {
    if (await nextIndex(issuer.address) === 0) return { skip: true, note: "dry: don vi chua co danh sach trang thai (abort se la LIST_NOT_FOUND 3022)" };
  }
  const idx = GO ? state.indices[1] : 0;
  const r = await simAbort(admin, fnOf("status_list", "revoke_one"), [issuer.address, String(idx), 4], "0xbd1", "NOT_STATUS_AUTHORITY (3025)");
  return { note: `abort ${r.got} = ${r.name}` };
});
await step("A6c", "admin suspend_one -> xac minh 'Dang bi tam ngung'; admin reinstate_one -> hop le tro lai (kem chi muc dich vu)", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const vc = vcOf(1), idx = state.indices[1];
  const t1 = await send(admin, fnOf("status_list", "suspend_one"), [issuer.address, String(idx), 7], { maxGas: 200_000 });
  await POST(admin, `/admin/credentials/${encodeURIComponent(vc)}/suspend`, { reasonCode: 7, txHash: t1.hash }, [200], "suspend_one->service");
  const r1 = await until("tam ngung hien o xac minh", async () => {
    const x = await verifyRun(await payloadOf([1]));
    return { ok: vcState(x.report, vc)?.state === "suspended", x, why: vcState(x.report, vc) };
  });
  const t2 = await send(admin, fnOf("status_list", "reinstate_one"), [issuer.address, String(idx), 7], { maxGas: 200_000 });
  await POST(admin, `/admin/credentials/${encodeURIComponent(vc)}/reinstate`, { reasonCode: 7, txHash: t2.hash }, [200], "reinstate_one->service");
  const r2 = await until("mo lai hien o xac minh", async () => {
    const x = await verifyRun(await payloadOf([1]));
    return { ok: x.report.overallValid === true, x, why: L.failedChecks(x.report) };
  });
  return { note: `tam ngung: "${vcState(r1.x.report, vc).label}"; sau reinstate overallValid=true; nhom ${JSON.stringify(groups(r2.x.report))}` };
});
await step("A6d", "issuer revoke_many(dai 10 chi so cua lo lon, ma 2) -> POST /issuer/review/batch; CSDL; xac minh mau do", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const { lot, start } = state.big;
  const n = Math.min(10, BIG_N);
  const idxs = Array.from({ length: n }, (_, i) => start + i);
  const t = await send(issuer, fnOf("status_list", "revoke_many"), [issuer.address, idxs.map(String), 2], { maxGas: 500_000 });
  const p = await POST(issuer, "/issuer/review/batch", { action: "revoke", vcIds: idxs.map((_, i) => lot.docs[i].id), reasonCode: 2, txHash: t.hash }, [200], "revoke_many->service");
  ensure(cnt(p.d?.changed) === n, `changed=${JSON.stringify(p.d?.changed)?.slice(0, 80)} (can ${n})`);
  const c = pg(`select count(*) from credentials where merkle_root='${q(lot.root)}' and status='revoked'`);
  if (c !== null) ensure(Number(c) === n, `CSDL: ${c} van bang revoked (can ${n})`);
  const e0 = bigEntry(0);
  const r = await until("thu hoi dai hien o xac minh", async () => {
    const x = await verifyRun((await L.makePayload(call, holder, [e0])).payload);
    return { ok: vcState(x.report, lot.docs[0].id)?.state === "revoked", x, why: vcState(x.report, lot.docs[0].id) };
  });
  return { note: `changed ${cnt(p.d?.changed)}/${n}; CSDL ${c ?? "(khong doc)"}; trang thai "${vcState(r.x.report, lot.docs[0].id).label}"`, metrics: { gas: t.gas } };
});
await step("A6e", "admin suspend_root(goc lo 3, ma 7) -> 'Lo dang tam ngung'; reinstate_root -> hop le", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const vc = vcOf(2);
  await send(admin, fnOf("root_hold", "suspend_root"), [state.root4, 7], { maxGas: 200_000 });
  const h = await L.view(`${MOD.hold}::is_root_suspended`, [state.root4]);
  ensure(h[0] === true && Number(h[3]) === 7 && L.normAddr(h[1]) === L.normAddr(admin.address), "is_root_suspended: " + JSON.stringify(h));
  const r1 = await until("tam ngung goc hien o xac minh", async () => {
    const x = await verifyRun(await payloadOf([2]));
    const c = checkOf(x.report, N_HOLD);
    return { ok: c.length > 0 && c.every((y) => y.passed === false && y.code === "root-held"), x, why: c.map((y) => [y.passed, y.code]) };
  });
  ensure(vcState(r1.x.report, vc)?.label === "Lô đang tạm ngưng", "nhan: " + JSON.stringify(vcState(r1.x.report, vc)));
  await send(admin, fnOf("root_hold", "reinstate_root"), [state.root4], { maxGas: 200_000 });
  const r2 = await until("het tam ngung", async () => {
    const x = await verifyRun(await payloadOf([2]));
    return { ok: x.report.overallValid === true, x, why: L.failedChecks(x.report) };
  });
  return { note: `tam ngung: phep=false (root-held), "${vcState(r1.x.report, vc).label}"; sau reinstate overallValid=true; nhom ${JSON.stringify(groups(r2.x.report))}` };
});

// ===== A7 doi khoa nguoi hoc (vi tam thoi: khong sua wallets.json; vi bi bo lai sau khi doi khoa)
await step("A7", "Doi khoa nguoi hoc (vi tam thoi): VP khoa cu hop le truoc, bi tu choi sau; VP khoa moi hop le; chuoi khop key_history", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const rot = L.randomWallet("dev-holder-rot");
  state.rot = rot;
  const f = await L.fundFrom(localWallet(), rot, 20_000_000);
  record({ fn: "aptos_account::transfer", label: "cap gas vi tam thoi (cong cu dev)", by: "local", hash: f.hash, ok: f.ok, gas: f.gas, ms: Math.round(f.ms), vm: f.vm, via: false });
  const d = await L.registerDidFast(rot);
  record({ fn: "did_registry::register_did", label: "register_did vi tam thoi", by: rot.name, hash: d.tx.hash, ok: d.tx.ok, gas: d.tx.gas, ms: Math.round(d.tx.ms), vm: d.tx.vm, via: false });
  ensure(d.tx.ok, "register_did vi tam thoi: " + d.tx.vm);
  // dev-issuer cap 1 van bang cho vi tam thoi
  const start = await nextIndex(issuer.address);
  await registerEntity(rot); // danh ba can khoa cong khai cua nguoi nhan de niem phong
  const lot = await buildLotUi(issuer, [rot], start);
  const end = await L.inboxEnd(call);
  await anchorAndUpload(issuer, lot, start, "anchor_batch(lo cua vi tam thoi)");
  state.rootRot = lot.root;
  const vault = new Map();
  const s = await L.syncHolder(call, rot, vault, { after: end }, { expect: 1, since: L.now(), timeoutMs: 120_000 });
  ensure(s.processed === 1 && s.problems.length === 0, `xu ly ${s.processed}/1; ${s.problems.join(" | ")}`);
  const v = vault.get(lot.docs[0].id); ensure(v?.ok, "ket thieu van bang cua vi tam thoi");
  const entries = [{ plain: v.plain, meta: { ...v.meta, vcType: 1 } }];
  state.entriesRot = entries;
  const pre = await verifyRun((await L.makePayload(call, rot, entries)).payload);
  ensure(pre.report.overallValid === true, "truoc khi doi khoa: overallValid=" + pre.report.overallValid + " " + L.failedChecks(pre.report).join(" | "));
  // doi khoa: chu ky khoa cu va khoa moi tren cung thong diep, sequence = so thu tu cua chinh giao dich nay
  const newPriv = ed25519.utils.randomPrivateKey();
  const newPub = L.hex(ed25519.getPublicKey(newPriv));
  const seq = await L.seqOf(rot.address);
  const authKey = (await L.node(`/accounts/${rot.address}`)).authentication_key;
  const msg = V.rotationProofMessage({ sequence: String(seq), address: rot.address, authKey, newPublicKeyHex: newPub });
  const sigOld = L.hex(ed25519.sign(msg, rot.priv)), sigNew = L.hex(ed25519.sign(msg, newPriv));
  await send(rot, fnOf("key_history", "rotate_key"), [rot.publicKeyHex, newPub, sigOld, sigNew], { maxGas: 500_000, seq, label: "rotate_key(nguoi hoc)" });
  const cur = await L.view(`${MOD.kh}::get_current_key`, [rot.address]);
  ensure(Number(cur[0]) === 1 && String(cur[1]).toLowerCase() === newPub, "get_current_key: " + JSON.stringify(cur));
  const own = await L.view(`${MOD.kh}::find_owner_by_key`, [rot.publicKeyHex]);
  ensure(own[0] === true && L.normAddr(own[1]) === L.normAddr(rot.address) && own[2] === false, "find_owner_by_key(khoa cu): " + JSON.stringify(own));
  const hist = await L.view(`${MOD.kh}::get_key_history`, [rot.address]);
  // sau khi doi: ban trinh bay ky bang KHOA CU phai khong dat (ky "bay gio" theo khoa hien hanh); bang khoa MOI phai dat
  const old = await verifyRun((await L.makePayload(call, rot, entries)).payload);
  const sig = checkOf(old.report, N_HOLDER_SIG)[0];
  ensure(old.report.overallValid !== true && sig?.passed === false, `VP khoa cu: overallValid=${old.report.overallValid}, "${N_HOLDER_SIG}"=${sig?.passed}`);
  const w2 = { ...L.mkWallet(newPriv, "dev-holder-rot-moi"), address: rot.address, did: rot.did };
  const neu = await verifyRun((await L.makePayload(call, w2, entries)).payload);
  ensure(neu.report.overallValid === true, "VP khoa moi: overallValid=" + neu.report.overallValid + " " + L.failedChecks(neu.report).join(" | "));
  ensure(neu.report.authenticByVcId?.[lot.docs[0].id] === true, "noi dung van bang cu khong con xac thuc sau khi doi khoa");
  return { note: `key_history ${Array.isArray(hist[0]) ? hist[0].length : "?"} khoang; VP khoa cu: "${N_HOLDER_SIG}"=false; VP khoa moi: overallValid=true; van bang cu van xac thuc`, metrics: { rotateGas: R.txs.at(-1)?.gas } };
});

// ===== A8 thao tac hoi dong
const expiredIssuer2 = async () => Number((await identity(issuer2.address))?.expires_at ?? 0);
await step("A8a", "Hoi dong suspend_admin(dev-admin, ma 7) DU 3 PHIEU (c1 tao, c2 + c3 phe duyet, c3 thuc thi) + POST chi muc", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  ensure((await identity(admin.address))?.admin_active === true, "dev-admin chua active");
  const r = await viaCouncil({ fn: fnOf("authority", "suspend_admin"), args: [admin.address, 7] }, "suspend_admin(dev-admin)", { votes: 3, executor: c3 });
  await POST(c3, `/admin/authority/admins/${admin.address}/status`, { status: "suspended", reasonCode: 7, txHash: r.exec.hash }, [200], "suspend_admin->service");
  ensure((await identity(admin.address))?.admin_active === false, "dev-admin van active sau suspend_admin");
  return { note: `seq #${r.seq}, ${r.txs.filter((t) => /phe duyet/.test(t.label)).length + 1} phieu thuan` };
});
await step("A8b", "Hoi dong reactivate_admin(dev-admin, ma 7) + POST chi muc; admin dang nhap lai", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const r = await viaCouncil({ fn: fnOf("authority", "reactivate_admin"), args: [admin.address, 7] }, "reactivate_admin(dev-admin)", { votes: 2, executor: c2 });
  await POST(c2, `/admin/authority/admins/${admin.address}/status`, { status: "active", reasonCode: 7, txHash: r.exec.hash }, [200], "reactivate_admin->service");
  ensure((await identity(admin.address))?.admin_active === true, "dev-admin chua active tro lai");
  relogin(admin); await fresh(admin);
  ensure(admin.role === "admin", `vai tro dich vu cua dev-admin: ${admin.role}`);
  return { note: `seq #${r.seq}; dev-admin active, vai tro dich vu admin` };
});
await step("A8c", "Hoi dong add_window(dev-issuer, lui ve truoc luc neo) -> phep cua so do; close_window -> phep dat", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const from = state.anchoredAt - 60;
  const before = await L.view(`${MOD.tw}::get_windows`, [issuer.address]);
  const winIndex = before[0].length;
  await viaCouncil({ fn: fnOf("trust_window", "add_window"), args: [issuer.address, String(from), "0", 1] }, "add_window(dev-issuer)", { votes: 2, executor: c2 });
  const w = await L.view(`${MOD.tw}::get_windows`, [issuer.address]);
  const last = w[0][w[0].length - 1];
  ensure(w[0].length === winIndex + 1 && Number(last.from) === from && Number(last.to) === 0, "get_windows: " + JSON.stringify(w));
  const r1 = await until("cua so hien o xac minh", async () => {
    const x = await verifyRun(await payloadOf([2]));
    const c = checkOf(x.report, N_WINDOW);
    return { ok: c.length > 0 && c.every((y) => y.passed === false && y.code === "issuer-untrusted-window"), x, why: c.map((y) => [y.passed, y.code]) };
  });
  const to = state.anchoredAt - 30;
  await viaCouncil({ fn: fnOf("trust_window", "close_window"), args: [issuer.address, String(winIndex), String(to)] }, "close_window(dev-issuer)", { votes: 2, executor: c2 });
  const r2 = await until("cua so dong hien o xac minh", async () => {
    const x = await verifyRun(await payloadOf([2]));
    const c = checkOf(x.report, N_WINDOW);
    return { ok: c.length > 0 && c.every((y) => y.passed === true) && x.report.overallValid === true, x, why: { c: c.map((y) => y.passed), failed: L.failedChecks(x.report) } };
  });
  const av = await L.view(`${MOD.tw}::issuer_valid_at`, [issuer.address, String(state.anchoredAt)]);
  ensure(av[0] === true, "issuer_valid_at(anchored_at) phai true: " + JSON.stringify(av));
  return { note: `cua so ${winIndex}: [${from}, 0) -> phep=false (${checkOf(r1.x.report, N_WINDOW)[0].code}); dong tai ${to} -> phep dat, overallValid=${r2.x.report.overallValid}` };
});
await step("A8d", "Hoi dong link_successor(dev-issuer -> dev-issuer-2): fact 'Don vi ke nhiem' o xac minh, chi la thong tin", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const want = L.normAddr(issuer2.address);
  await viaCouncil({ fn: fnOf("trust_window", "link_successor"), args: [issuer.address, issuer2.address] }, "link_successor", { votes: 2, executor: c2 });
  ensure(L.normAddr(await viewB(`${MOD.tw}::get_successor`, [issuer.address])) === want, "get_successor khong khop");
  const r = await until("ke nhiem hien o xac minh", async () => {
    const x = await verifyRun(await payloadOf([2]));
    const f = checkOf(x.report, N_TRUST).flatMap((y) => y.facts ?? []).find((y) => y.label === "Đơn vị kế nhiệm");
    return { ok: !!f && L.normAddr(f.value) === want, x, f, why: checkOf(x.report, N_TRUST).map((y) => y.facts) };
  });
  ensure(r.x.report.overallValid === true, "ke nhiem chi la thong tin: overallValid=" + r.x.report.overallValid);
  return { note: `fact "Don vi ke nhiem" = ${r.f.value.slice(0, 10)}... (= dev-issuer-2); overallValid=true` };
});
await step("A8e", "Hoi dong renew_issuer(dev-issuer-2, +400 ngay) + POST /admin/authority/issuers/:addr/renew", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const old = await expiredIssuer2();
  if (old === 0) return { skip: true, note: "dev-issuer-2 duoc phe duyet khong han: hop dong khong gia han duoc han vo han (1012); seed v3 phe duyet voi han +90 ngay" };
  const exp = Math.floor(Date.now() / 1000) + 400 * 86400;
  const r = await viaCouncil({ fn: fnOf("authority", "renew_issuer"), args: [issuer2.address, String(exp)] }, "renew_issuer(dev-issuer-2)", { votes: 2, executor: c2 });
  await POST(c2, `/admin/authority/issuers/${issuer2.address}/renew`, { expiresAt: exp, txHash: r.exec.hash }, [200, 201], "renew_issuer->service");
  ensure(await expiredIssuer2() === exp, "han tren chuoi khong khop sau renew_issuer");
  return { note: `han ${old} -> ${exp}` };
});
await step("A8f", "Hoi dong revoke_did(vi tam thoi, ma 4) + POST /admin/dids/:addr/status", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const rot = state.rot; ensure(rot, "chua co vi tam thoi (A7)");
  const r = await viaCouncil({ fn: fnOf("authority", "revoke_did"), args: [rot.address, 4] }, "revoke_did(vi tam thoi)", { votes: 2, executor: c2 });
  await POST(c2, `/admin/dids/${rot.address}/status`, { status: "revoked", reasonCode: 4, txHash: r.exec.hash }, [200], "revoke_did->service");
  ensure(await viewB(`${MOD.did}::has_active_did`, [rot.address]) === false, "DID van active sau revoke_did");
  return { note: `seq #${r.seq}; DID cua vi tam thoi bi thu hoi vinh vien` };
});
await step("A8g", "Hoi dong revoke_root(lo lon, ma 4) + POST /admin/batches/:root/revoke; xac minh: goc bi thu hoi", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const { lot } = state.big;
  const r = await viaCouncil({ fn: fnOf("vc_anchor", "revoke_root"), args: [lot.root, 4] }, "revoke_root(lo lon)", { votes: 2, executor: c2 });
  const p = await POST(c2, `/admin/batches/${lot.root}/revoke`, { reasonCode: 4, txHash: r.exec.hash }, [200], "revoke_root->service");
  ensure(p.d?.revoked === true && cnt(p.d?.count) === BIG_N, "phan hoi dich vu: " + JSON.stringify(p.d)?.slice(0, 120));
  const li = state.big.hi.at(-1); // van bang cuoi cung cua dev-holder trong lo
  const e = bigEntry(li);
  const x = await until("thu hoi goc hien o xac minh", async () => {
    const y = await verifyRun((await L.makePayload(call, holder, [e])).payload);
    return { ok: vcState(y.report, lot.docs[li].id)?.state === "revoked", x: y, why: vcState(y.report, lot.docs[li].id) };
  });
  return { note: `dich vu: ${JSON.stringify(p.d)?.slice(0, 80)}; van bang ${li} cua lo: "${vcState(x.x.report, lot.docs[li].id).label}"` };
});

// ===== A9 doi chieu CSDL <-> chuoi
const popcount = (b) => { let n = 0; for (const x of b ?? []) { let v = x; while (v) { n += v & 1; v >>= 1; } } return n; };
await step("A9", "Doi chieu CSDL <-> chuoi: /admin/reconcile, chuoi bam audit, dai bit tung lo, tong quan", async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const rc = await call("GET", "/admin/reconcile", null, await fresh(admin));
  ensure(rc.status === 200 && cnt(rc.d?.drift) === 0 && cnt(rc.d?.unreadable) === 0, `reconcile: ${rc.status} ${JSON.stringify(rc.d)?.slice(0, 300)}`);
  const au = await call("GET", "/admin/audit/verify", null, admin.token);
  ensure(au.status === 200 && au.d?.ok === true && au.d?.brokenAt == null, `audit/verify: ${au.status} ${JSON.stringify(au.d)?.slice(0, 200)}`);
  const roots = [state.root4, state.big.lot.root, state.rootRot];
  const bs = await V.chainViews().getBatchStatus(roots);
  ensure(bs && bs.length === 3, "get_batch_status khong tra du 3 lo");
  const want = [{ revoked: false, bits: 1 }, { revoked: true, bits: BIG_N }, { revoked: false, bits: 0 }];
  const rows = [];
  roots.forEach((r, i) => {
    const bits = popcount(bs[i].revokedBits);
    const db = pg(`select count(*) from credentials where merkle_root='${q(r)}' and status='revoked'`);
    ensure(bs[i].exists && bs[i].revoked === want[i].revoked && bits === want[i].bits, `lo ${i}: chuoi revoked=${bs[i].revoked} bits=${bits} (can ${want[i].revoked}/${want[i].bits})`);
    if (db !== null) ensure(Number(db) === bits, `lo ${i}: CSDL ${db} van bang revoked khac ${bits} bit thu hoi tren chuoi`);
    rows.push({ root: r.slice(0, 12), chainBits: bits, db });
  });
  // tong quan O(1) tren chuoi: so lo them 3 va DID thu hoi them 1 so voi luc bat dau (goi co the da dung lai ca lan chay truoc)
  const ov = await viewB(`${MOD.vv}::get_overview`, []);
  const ov0 = R.meta.overviewAtStart ?? {};
  const dBatch = Number(ov.batch_count) - Number(ov0.batch_count ?? 0), dRevoked = Number(ov.did_revoked) - Number(ov0.did_revoked ?? 0);
  ensure(dBatch === 3 && dRevoked === 1 && Number(ov.issuer_active) >= 2 && Number(ov.admin_active) >= 1, `get_overview: them ${dBatch} lo (can 3), ${dRevoked} DID thu hoi (can 1): ` + JSON.stringify(ov));
  R.metrics.overview = ov;
  return { note: `drift 0, unreadable 0; audit ok (${au.d?.checked} hang); lo: ${JSON.stringify(rows)}; batch_count=${ov.batch_count}` };
});

// ===== A10 dem loi goi view
await step("A10", `Dem loi goi view: bundle 1 / <=16 lo, khong tang theo so van bang hay so lo (${N_RUNS} luot, p50/p95)`, async () => {
  if (!GO) return { skip: true, note: "dry: chi chay o --go" };
  const eBig = bigEntry(state.big.hi[Math.min(1, state.big.hi.length - 1)]);
  const P = {
    "1 van bang": (await L.makePayload(call, holder, [state.entries[2]])).payload,
    "3 van bang, 1 lo": (await L.makePayload(call, holder, state.entries)).payload,
    "2 lo": (await L.makePayload(call, holder, [state.entries[2], eBig])).payload,
  };
  const names = Object.keys(P);
  const res = Object.fromEntries(names.map((n) => [n, []]));
  for (let i = 0; i < N_RUNS; i++) for (const n of names) { res[n].push(await verifyRun(P[n])); await sleep(chain.local ? 100 : 700); }
  const sum = (rs) => ({
    calls: rs.map((r) => r.calls), by: rs[0].by,
    msP50: Math.round(quantile(rs.map((r) => r.ms), 0.5)), msP95: Math.round(quantile(rs.map((r) => r.ms), 0.95)),
    viewMsP50: Math.round(quantile(rs.flatMap((r) => r.viewMs), 0.5)), viewMsP95: Math.round(quantile(rs.flatMap((r) => r.viewMs), 0.95)),
  });
  const S = Object.fromEntries(names.map((n) => [n, sum(res[n])]));
  for (const n of names) {
    ensure(new Set(S[n].calls).size === 1, `${n}: so loi goi view khong on dinh giua cac luot: ${S[n].calls}`);
    ensure(S[n].by.get_verify_bundle_multi === 1, `${n}: get_verify_bundle_multi phai dung 1 lan: ${JSON.stringify(S[n].by)}`);
    for (const old of ["get_issuer_snapshot", "get_batch_snapshot", "get_verify_bundle", "get_root_indices", "get_status"]) ensure(!S[n].by[old], `${n}: con goi ham cu ${old}`);
  }
  const base = S["1 van bang"].calls[0];
  ensure(S["3 van bang, 1 lo"].calls[0] === base, `3 van bang cung lo: ${S["3 van bang, 1 lo"].calls[0]} loi goi, 1 van bang: ${base} (khong duoc tang theo so van bang)`);
  ensure(S["2 lo"].calls[0] === base, `2 lo cung don vi: ${S["2 lo"].calls[0]} loi goi, 1 lo: ${base} (khong duoc tang theo so lo)`);
  R.metrics.verifyViews = S;
  return { note: Object.entries(S).map(([n, s]) => `${n}: ${s.calls[0]} loi goi, p50 ${s.msP50} ms, p95 ${s.msP95} ms`).join("; ") + `; by ${JSON.stringify(S["1 van bang"].by)}`, metrics: S };
});

// ===== H hoi dap loi (chi mo phong)
await step("H1", "Mo phong add_window boi nguoi hoc (khong quyen) -> abort 1002 NOT_ADMIN", async () => {
  const r = await simAbort(holder, fnOf("trust_window", "add_window"), [issuer.address, "0", "0", 1], "0x3ea", "NOT_ADMIN (1002)");
  return { note: `abort ${r.got} = 1002 NOT_ADMIN; vm: ${String(r.vm).slice(0, 90)}` };
});
await step("H2", "Mo phong revoke_one ma ly do 9 -> abort 3032 INVALID_REASON_CODE (kiem truoc moi kiem khac)", async () => {
  const r = await simAbort(issuer, fnOf("status_list", "revoke_one"), [issuer.address, "0", 9], "0xbd8", "INVALID_REASON_CODE (3032)");
  return { note: `abort ${r.got} = 3032 (kiem truoc moi kiem khac)` };
});

// ===== A11 tong ket + ghi file
const balEnd = await bal();
R.balances.end = Object.fromEntries(Object.entries(balEnd).map(([n, b]) => [n, b.toString()]));
R.balances.spentOctas = Object.fromEntries(Object.entries(balEnd).map(([n, b]) => [n, (balStart[n] - b).toString()]));
R.meta.txCount = R.txs.length;
R.meta.gasUnits = gasUnits;
// gas theo ham: giao dich thuc thi cua hoi dong (via) tinh rieng vi gom them phi payload
const gasBy = {};
for (const t of R.txs) { const k = t.fn + (t.via ? " (via hoi dong)" : ""); (gasBy[k] ??= []).push(t.gas); }
R.metrics.gasByFunction = Object.fromEntries(Object.entries(gasBy).map(([k, v]) => [k, { n: v.length, min: Math.min(...v), p50: quantile(v, 0.5), max: Math.max(...v) }]));
save();
console.log("\n==== TONG KET ====");
for (const s of R.steps) console.log(`  ${s.status.padEnd(7)} ${s.id.padEnd(6)} ${s.name}`);
console.log(`\nGiao dich: ${R.txs.length}; gas ${gasUnits} don vi`);
for (const [k, v] of Object.entries(R.metrics.gasByFunction)) console.log(`  ${k.padEnd(46)} n=${String(v.n).padEnd(3)} gas min/p50/max = ${v.min}/${v.p50}/${v.max}`);
for (const [n, b] of Object.entries(balEnd)) console.log(`  so du ${n.padEnd(7)} ${fmt(b)} MOVE (da tra ${fmt(balStart[n] - b)})`);
console.log(`\nDa ghi ${OUT}`);
const bad = R.steps.filter((s) => s.status === "HONG").length;
process.exit(bad ? 2 : 0);
