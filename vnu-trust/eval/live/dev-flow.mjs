// Luong day du tren GOI DEV (testnet) qua dich vu local: cap lo, nhan hop thu, xac minh, thu hoi ma ly do,
// tam ngung goc Merkle, cua so bat tin nhiem, hoi dap loi. Moi ghi co tham chieu chuoi deu kem txHash cho dich vu.
//
//   cd frontend && ../tests/node_modules/.bin/tsx ../eval/live/dev-flow.mjs --dry     # mac dinh: chi doc + mo phong
//   cd frontend && ../tests/node_modules/.bin/tsx ../eval/live/dev-flow.mjs --go      # gui giao dich THAT len goi dev
//
// Rao dau script: CONTRACT_ADDRESS phai = goi dev (chain.dev.env) va khac chain.local.env / chain.env; dich vu phai
// o localhost. Khong dung faucet. Khoa vi thu o ~/.vnu-trust-dev/wallets.json, khoa goc o ~/.vnu-trust-local/key.hex
// (khong bao gio in). Ket qua: .run/dev-flow-<gio>.json.
// Khi mot buoc HONG o che do --go: DUNG ngay, giu bang chung (request/response, vm_status), khong va ma san pham.
import { readFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const GO = process.argv.includes("--go");
const DEV_PKG = "0xd46fca9fb30d449f6b10de20622a8b5586deadf88a7004f37ce2302bcaf2516e";
const die = (m) => { console.error("LOI: " + m); process.exit(1); };
const envOf = (file) => {
  const p = REPO + file;
  if (!existsSync(p)) return null;
  const m = readFileSync(p, "utf8").match(/^CONTRACT_ADDRESS=(\S+)/m);
  return m ? m[1].toLowerCase() : null;
};

// ---- bien moi truong TRUOC khi nap config.mjs (no doc process.env luc nap)
const devEnv = envOf("chain.dev.env");
process.env.CONTRACT_ADDRESS ??= devEnv ?? "";
const localRoot = readFileSync(`${homedir()}/.vnu-trust-local/address.txt`, "utf8").trim().split(/\s+/)[0];
process.env.ROOT_ADDRESS ??= localRoot;
process.env.LIVE_HOME ??= `${homedir()}/.vnu-trust-dev`;
process.env.API_BASE ??= "http://localhost:4001/api";
process.env.ALLOW_DEV = "1";
process.env.EVAL_DATE ??= "dev-flow";

const PKG = process.env.CONTRACT_ADDRESS.toLowerCase();
if (PKG !== DEV_PKG) die(`CONTRACT_ADDRESS=${PKG} khac goi dev ${DEV_PKG}`);
if (devEnv !== DEV_PKG) die(`chain.dev.env khong khai goi dev (${devEnv})`);
for (const f of ["chain.local.env", "chain.env"]) if (envOf(f) === PKG) die(`CONTRACT_ADDRESS trung goi trong ${f}`);
if (!/^https?:\/\/(localhost|127\.0\.0\.1):\d+\//.test(process.env.API_BASE + "/")) die("API_BASE phai tro vao localhost");

const L = await import("./lib.mjs");
const { CFG, MOD } = L;
const { quantile } = await import("./stats.mjs");
const { pickFreeIndices } = await import("../../frontend/src/lib/statusPick");
if (CFG.PKG !== DEV_PKG) die("CFG.PKG lech goi dev");

// ---- verify.ts THAT (esbuild, nhu frontend/tests/pending-scale-check.ts): chainViews() goi fullnode that cua goi dev
const reqF = createRequire(new URL("../../frontend/package.json", import.meta.url));
const { buildSync } = reqF("esbuild");
const bundled = buildSync({
  entryPoints: [`${REPO}frontend/src/lib/verify.ts`], bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({
    VITE_CHAIN_FULLNODE: CFG.NODE, VITE_CHAIN_FAUCET: CFG.FAUCET, VITE_CONTRACT_ADDRESS: DEV_PKG, VITE_API_GO_URL: CFG.API,
  }) },
}).outputFiles[0].text;
const V = await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"));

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
let k = readFileSync(`${homedir()}/.vnu-trust-local/key.hex`, "utf8").replace(/\s+/g, "");
if (k.toLowerCase().startsWith("ed25519-priv-")) k = k.slice(13);
if (k.toLowerCase().startsWith("0x")) k = k.slice(2);
const root = L.mkWallet(Uint8Array.from(Buffer.from(k, "hex")), "root-local"); k = "";
if (L.normAddr(root.address) !== L.normAddr(CFG.ROOT)) die("khoa goc khong khop ROOT_ADDRESS");
const admin = L.walletNamed("dev-admin", { create: false });
const issuer = L.walletNamed("dev-issuer", { create: false });
const issuer2 = L.walletNamed("dev-issuer-2", { create: false });
const holder = L.walletNamed("dev-holder", { create: false });
if (!admin || !issuer || !holder || !issuer2) die("thieu vi thu trong ~/.vnu-trust-dev/wallets.json (chay make dev-chain-seed GO=1)");
const WALLETS = { root, admin, issuer, holder, issuer2 };

// ---- ghi ket qua
const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
mkdirSync(`${REPO}.run`, { recursive: true });
const OUT = `${REPO}.run/dev-flow-${stamp}.json`;
const rec = new L.Rec(OUT, { script: "dev-flow", mode: GO ? "go" : "dry", pkg: PKG });
const call = L.mkApi(rec);
const R = { meta: { mode: GO ? "go" : "dry", pkg: PKG, api: CFG.API, node: CFG.NODE, startedAt: new Date().toISOString() },
  wallets: {}, steps: [], txs: [], metrics: {}, evidence: {}, balances: {} };
const addrs = Object.fromEntries(Object.entries(WALLETS).map(([n, w]) => [n, w.address]));
R.wallets = addrs;
const save = () => {
  R.meta.finishedAt = new Date().toISOString();
  writeFileSync(OUT, L.scrub(JSON.stringify(R, null, 1)));
};

const ensure = (c, m) => { if (!c) throw new Error(m); };
const sleep = L.sleep;
const out = (id, ok, name, extra = "", skip = false) => console.log(`  ${skip ? "BOQU" : ok ? "DAT " : "HONG"} ${id} ${name}${extra ? "  " + extra : ""}`);

class StepFail extends Error { constructor(m, ev) { super(m); this.ev = ev; } }
let halted = false;
/** Chay mot buoc. fn tra {metrics?, note?}; nem loi => HONG va DUNG o che do --go. */
async function step(id, name, fn, { optional = false } = {}) {
  if (halted) { R.steps.push({ id, name, status: "BO QUA", note: "da dung vi buoc truoc HONG" }); return null; }
  const t0 = performance.now();
  try {
    const r = (await fn()) ?? {};
    const ms = Math.round(performance.now() - t0);
    R.steps.push({ id, name, status: r.skip ? "BO QUA" : "DAT", ms, ...(r.note ? { note: r.note } : {}), ...(r.metrics ? { metrics: r.metrics } : {}) });
    out(id, true, name, `${r.note ?? ""} (${ms} ms)`, !!r.skip);
    return r;
  } catch (e) {
    const ms = Math.round(performance.now() - t0);
    R.steps.push({ id, name, status: "HONG", ms, error: String(e.message).slice(0, 500), evidence: e.ev ?? null });
    out(id, false, name, String(e.message).slice(0, 300));
    if (!optional) { halted = true; R.meta.halted = { id, error: String(e.message).slice(0, 500) }; }
    return null;
  }
}

// ---- giao dich THAT: rao goi, ghi hash + gas, that bai => StepFail kem vm_status
let gasUnits = 0, gasPrice = null;
async function send(w, fn, args, { maxGas = 200_000, label } = {}) {
  if (!GO) throw new Error("send() goi o che do dry");
  ensure(fn.startsWith(PKG + "::"), "tu choi: ham khong thuoc goi dev: " + fn);
  const r = await L.submit(w, fn, args, { maxGas, skipSelfCheck: true });
  const row = { label: label ?? fn.split("::").slice(1).join("::"), by: w.name, hash: r.hash, ok: r.ok, gas: r.gas, ms: Math.round(r.ms), vm: r.vm };
  R.txs.push(row); gasUnits += r.gas;
  console.log(`      tx ${row.label} by ${w.name} gas=${r.gas} ${r.ok ? "ok" : "LOI " + r.vm} ${r.hash}`);
  if (!r.ok) throw new StepFail(`${row.label} that bai tren chuoi: ${r.vm}`, row);
  return r;
}
/** Mo phong va ghi lai (khong ghi chuoi). */
async function sim(w, fn, args, maxGas = 200_000) {
  ensure(fn.startsWith(PKG + "::"), "tu choi mo phong ngoai goi dev");
  return L.simulate(w, fn, args, maxGas);
}
const simAbort = async (w, fn, args, wantHex, wantName) => {
  const r = await L.expectAbort(w, fn, args, wantHex);
  ensure(r.ok, `ky vong abort ${wantHex} (${wantName}), duoc: got=${r.got} vm=${r.vm}`);
  return r;
};

const viewB = async (fn, a) => (await L.view(fn, a))?.[0];
const hdr = {
  root: () => viewB(`${MOD.auth}::get_root_admin`, []),
};
const until = async (what, fn, maxMs = 40_000) => {
  const t0 = performance.now(); let last;
  for (;;) {
    last = await fn();
    if (last?.ok) return last;
    if (performance.now() - t0 > maxMs) throw new StepFail(`${what}: khong dat sau ${maxMs} ms: ${JSON.stringify(last?.why ?? last).slice(0, 400)}`, last);
    await sleep(1500);
  }
};

// ---- xac minh bang verify.ts that
// mode: "bundle" (mac dinh, du ca ba ham), "snapshot" (bo getVerifyBundle), "legacy" (bo ca getVerifyBundle, getIssuerSnapshot, getBatchSnapshot)
async function verifyRun(payload, { mode = "bundle" } = {}) {
  const views = V.chainViews();
  const v = { ...views };
  if (mode !== "bundle") delete v.getVerifyBundle;
  if (mode === "legacy") { delete v.getIssuerSnapshot; delete v.getBatchSnapshot; }
  viewLog.length = 0; counting = true;
  const t0 = performance.now();
  let report;
  try { report = await V.verifyPayload(payload, v); } finally { counting = false; }
  const ms = performance.now() - t0;
  const by = {};
  for (const x of viewLog) by[x.fn] = (by[x.fn] ?? 0) + 1;
  return { report, ms, calls: viewLog.length, by, viewMs: viewLog.map((x) => x.ms) };
}
const checkOf = (report, name) => (report.checks ?? []).filter((c) => c.name === name);
const groups = (report) => L.groupStates(report, false);
const vcState = (report, vcId) => report.statusByVcId?.[vcId];
const advisoryFails = (report) => (report.checks ?? []).filter((c) => c.advisory && c.passed !== true).map((c) => `${c.name}=${c.passed}`);

// ---------------------------------------------------------------- tien trinh
const fmt = (b) => (Number(b) / 1e8).toFixed(6);
const bal = async () => Object.fromEntries(await Promise.all(Object.entries(WALLETS).map(async ([n, w]) => [n, await L.balance(w.address)])));
const state = { lot: null, vault: new Map(), entries: [], revokedIdx: null };

console.log(`Goi dev   : ${PKG}`);
console.log(`Dich vu   : ${CFG.API}`);
console.log(`Fullnode  : ${CFG.NODE}`);
console.log(`Che do    : ${GO ? "GUI THAT (--go)" : "KHO (--dry: chi doc + mo phong)"}\n`);
const balStart = await bal();
R.balances.start = Object.fromEntries(Object.entries(balStart).map(([n, b]) => [n, b.toString()]));
for (const [n, b] of Object.entries(balStart)) console.log(`  vi ${n.padEnd(7)} ${addrs[n]}  ${fmt(b)} MOVE`);
for (const [n, b] of Object.entries(balStart)) if (n !== "root" && b < 20_000_000n) { console.log(`\nThieu gas: vi ${n} < 0,2 MOVE (khong dung faucet). DUNG.`); R.meta.halted = { id: "gas", error: `vi ${n} thieu gas` }; save(); process.exit(3); }

// ===== A. chuan bi dich vu
await step("A0", "Rao: dich vu Go that, VERIFY_ONCHAIN=true, get_root_admin = vi goc", async () => {
  const pf = await L.preflight(call);
  return { note: `backend=${pf.health.backend} verifyOnChain=${pf.health.verifyOnChain}` };
});
await step("A1", "Vai tro tren chuoi: admin, don vi cap, DID ca bon vi", async () => {
  ensure(await viewB(`${MOD.auth}::is_active_admin`, [admin.address]) === true, "admin chua active");
  ensure(await viewB(`${MOD.auth}::is_active_issuer`, [issuer.address]) === true, "don vi cap chua active");
  ensure(await viewB(`${MOD.auth}::is_active_issuer`, [issuer2.address]) === true, "don vi cap 2 chua active");
  for (const w of Object.values(WALLETS)) ensure(await viewB(`${MOD.did}::has_active_did`, [w.address]) === true, `${w.name} chua co DID`);
  return { note: "admin, 2 issuer active; 5 DID active" };
});
await step("A2", "Dang ky thuc the o dich vu (giong giao dien) + dang nhap ky nonce", async () => {
  const have = {};
  for (const [n, w] of Object.entries(WALLETS)) have[n] = (await call("GET", `/entities/by-address/${w.address}`)).status === 200;
  if (!GO && Object.values(have).some((x) => !x)) return { skip: true, note: `dry: chua dang ky ${Object.entries(have).filter(([, x]) => !x).map(([n]) => n)}; --go se dang ky` };
  const labels = { root: "Goc dev", admin: "Quan tri vien dev", issuer: "Don vi cap dev", holder: "Nguoi hoc dev", issuer2: "Don vi cap thu 2 dev" };
  for (const [n, w] of Object.entries(WALLETS)) {
    if (!have[n]) {
      const r = await call("POST", "/entities/register", { address: w.address, publicKeyHex: w.publicKeyHex, did: w.did, label: labels[n] });
      ensure(r.status === 201, `register ${n}: ${r.status} ${L.errText(r)}`);
    }
    await L.login(call, w);
  }
  const roles = Object.fromEntries(Object.entries(WALLETS).map(([n, w]) => [n, w.role]));
  ensure(roles.root === "root" && roles.admin === "admin" && roles.issuer === "issuer" && roles.holder === "holder" && roles.issuer2 === "issuer", "vai tro dich vu: " + JSON.stringify(roles));
  return { note: "vai tro theo chuoi: " + JSON.stringify(roles), metrics: { roles } };
});
// Chung thu uy quyen: CID tren chuoi do seed dat la CID gia (khong ghim IPFS) nen phep "Ten don vi cap da duoc phe duyet"
// (tham khao) se khong dat; khong doi duoc neu khong phe duyet lai => ghi nhan o C.

// ===== B. cap 1 lo 3 van bang
await step("B1", "pickFreeIndices(3) tu get_status_list that", async () => {
  const c = { n: 0, by: {} };
  const read = async (a, p) => { c.n++; const r = await L.view(`${MOD.sl}::get_status_list`, [a, p]); return r[0]; };
  const idx = await pickFreeIndices(3, { address: issuer.address, readStatusList: read });
  ensure(idx.length === 3 && new Set(idx).size === 3 && idx.every((i) => Number.isInteger(i) && i >= 0 && i < 131072), "chi so khong hop le: " + idx);
  const used = L.parseStatusListHex(await read(issuer.address, 2)) ?? null;
  state.indices = idx;
  return { note: `chi so ${idx}; ${c.n} loi goi get_status_list`, metrics: { indices: idx, statusListCalls: c.n, usedBitsReadable: used !== null } };
});
await step("B2", "Dung lo (ky Data Integrity, cay Merkle, phong bi hop thu mu) + POST /issuer/credentials/check", async () => {
  const lot = await L.buildLot({ issuer, holderOf: () => holder, indices: state.indices, vcType: 1 });
  state.lot = lot;
  const items = lot.items;
  if (!issuer.token) return { skip: true, note: "dry: dich vu chua co thuc the don vi cap (chua dang nhap); dung duoc lo " + lot.root.slice(0, 14) + "..." };
  const chk = await call("POST", "/issuer/credentials/check", { root: lot.root, vcType: 1, items }, issuer.token);
  ensure(chk.status === 200 && chk.d?.ok === true, `check: ${chk.status} ${L.errText(chk)}`);
  return { note: `goc ${lot.root.slice(0, 14)}...; check ok; dung ${Math.round(lot.buildMs)} ms` };
});
await step("B3", "Mo phong anchor_batch (don vi cap)", async () => {
  const r = await sim(issuer, `${MOD.anchor}::anchor_batch`, [state.lot.root, "1", state.indices.map(String)], 200_000);
  ensure(r.ok, "mo phong anchor_batch: " + r.vm);
  return { note: `mo phong dat, gas ${r.gas}`, metrics: { simGas: r.gas } };
});
if (GO) {
  await step("B4", "anchor_batch that + POST /issuer/credentials (kem txHash)", async () => {
    const lot = state.lot;
    const end = await L.inboxEnd(call);
    state.inboxEnd = end;
    const t = await send(issuer, `${MOD.anchor}::anchor_batch`, [lot.root, "1", state.indices.map(String)], { maxGas: 200_000 });
    state.anchorHash = t.hash;
    const p = await call("POST", "/issuer/credentials", { txHash: t.hash, root: lot.root, vcType: 1, items: lot.items }, issuer.token);
    ensure(p.status === 201, `POST /issuer/credentials: ${p.status} ${L.errText(p)}`);
    const root = await L.view(`${MOD.anchor}::get_root`, [lot.root]);
    state.anchoredAt = Number(root[4]);
    ensure(root[0] === true && state.anchoredAt > 0, "get_root khong thay lo vua neo");
    return { note: `anchored_at=${state.anchoredAt}; dich vu 201` };
  });
  await step("B5", "Nguoi hoc nhan 3 van bang qua hop thu mu (quet, mo lo, giai ma, kiem, ack)", async () => {
    const s = await L.syncHolder(call, holder, state.vault, { after: state.inboxEnd }, { expect: 3, since: L.now(), timeoutMs: 120_000 });
    ensure(s.processed === 3 && s.problems.length === 0, `xu ly ${s.processed}/3; ${s.problems.join(" | ")}`);
    state.entries = state.lot.docs.map((d, i) => {
      const v = state.vault.get(d.id); ensure(v?.ok, "ket thieu " + d.id);
      return { plain: v.plain, meta: { ...v.meta, vcType: 1 } };
    });
    return { note: `da nhan ${s.processed}; thay dau tien ${Math.round(s.firstSeenMs)} ms`, metrics: { firstSeenMs: Math.round(s.firstSeenMs), allSeenMs: Math.round(s.allSeenMs ?? 0) } };
  });
}

const payloadOf = async (idxs) => (await L.makePayload(call, holder, idxs.map((i) => state.entries[i]))).payload;
const N_RUNS = 5;

// ===== C. xac minh + dem loi goi view
if (GO) {
  await step("C1", "Xac minh 3 van bang bang verifyPayload that: overallValid, 3 nhom", async () => {
    const payload = await payloadOf([0, 1, 2]);
    const run = await verifyRun(payload);
    const g = groups(run.report);
    const adv = advisoryFails(run.report);
    state.firstReport = run.report;
    ensure(run.report.overallValid === true, "overallValid=" + run.report.overallValid + " loi: " + L.failedChecks(run.report).join(" | "));
    ensure(g.integrity === "green" && g.issuer === "green" && g.validity === "green", "nhom: " + JSON.stringify(g));
    return { note: `overallValid=true; nhom ${JSON.stringify(g)}; phep tham khao khong dat: ${adv.join("; ") || "khong"}`, metrics: { groups: g, advisoryNotPassed: adv } };
  });
  await step("C2", `Dem loi goi view + thoi gian: ba duong bundle / snapshot / cu (${N_RUNS} luot moi duong, xen ke)`, async () => {
    const payload = await payloadOf([0, 1, 2]);
    const MODES = ["bundle", "snapshot", "legacy"];
    const res = { bundle: [], snapshot: [], legacy: [] };
    for (let i = 0; i < N_RUNS; i++) {
      for (const m of MODES) {
        const a = await verifyRun(payload, { mode: m });
        ensure(a.report.overallValid === true, `${m} luot ${i}: ` + L.failedChecks(a.report).join(" | "));
        res[m].push(a); await sleep(700);
      }
    }
    const sum = (rs) => ({
      calls: rs.map((r) => r.calls), callsP50: quantile(rs.map((r) => r.calls), 0.5), msP50: Math.round(quantile(rs.map((r) => r.ms), 0.5)),
      msMin: Math.round(Math.min(...rs.map((r) => r.ms))), msMax: Math.round(Math.max(...rs.map((r) => r.ms))),
      viewMsP50: Math.round(quantile(rs.flatMap((r) => r.viewMs), 0.5)), by: rs[0].by,
    });
    const B = sum(res.bundle), S = sum(res.snapshot), O = sum(res.legacy);
    // bundle: dung 1 loi goi get_verify_bundle, khong view le nao; so lan goi giam dan bundle < snapshot < cu
    ensure(B.by.get_verify_bundle === 1, "bundle: get_verify_bundle phai 1 lan: " + JSON.stringify(B.by));
    ensure(!S.by.get_verify_bundle && !O.by.get_verify_bundle && !O.by.get_issuer_snapshot && !O.by.get_batch_snapshot, "duong thap bi lan ham cao: " + JSON.stringify([S.by, O.by]));
    ensure(B.callsP50 < S.callsP50 && S.callsP50 < O.callsP50, `so loi goi khong giam dan: ${B.callsP50} / ${S.callsP50} / ${O.callsP50}`);
    // cung ket luan: cung nhom, cung overallValid
    const g0 = JSON.stringify(groups(res.bundle[0].report));
    ensure(g0 === JSON.stringify(groups(res.snapshot[0].report)) && g0 === JSON.stringify(groups(res.legacy[0].report)), "ba duong cho nhom khac nhau");
    const m = { bundle: B, snapshot: S, legacy: O, callsSavedVsLegacy: O.callsP50 - B.callsP50, callsSavedVsSnapshot: S.callsP50 - B.callsP50, msSavedVsLegacyP50: O.msP50 - B.msP50 };
    R.metrics.verifyViews = m;
    return { note: `view p50: bundle ${B.callsP50} / snapshot ${S.callsP50} / cu ${O.callsP50}; ms p50 ${B.msP50} (${B.msMin}-${B.msMax}) / ${S.msP50} (${S.msMin}-${S.msMax}) / ${O.msP50} (${O.msMin}-${O.msMax}); by bundle ${JSON.stringify(B.by)}`, metrics: m };
  });
}

// ===== D. thu hoi ma 4
if (GO) {
  await step("D1", "status_list::revoke_coded(ma 4) -> POST /issuer/credentials/:vcId/revoke {reasonCode:4,txHash}", async () => {
    const vc = state.entries[0].plain.id, idx = state.indices[0];
    const t = await send(issuer, `${MOD.sl}::revoke_coded`, [issuer.address, [String(idx)], 4], { maxGas: 100_000 });
    const p = await call("POST", `/issuer/credentials/${encodeURIComponent(vc)}/revoke`, { reasonCode: 4, txHash: t.hash }, issuer.token);
    ensure(p.status === 200, `POST revoke: ${p.status} ${L.errText(p)}`);
    R.evidence.revokeResponse = p.data;
    state.revokedVc = vc;
    return { note: `dich vu 200; tx ${t.hash.slice(0, 12)}...` };
  });
  await step("D2", 'CSDL vnu_trust_dev: status = revoked, status_reason = "RC04"', async () => {
    const sql = `select status::text || '|' || coalesce(status_reason,'<null>') from credentials where vc_id='${state.revokedVc.replace(/'/g, "''")}'`;
    const o = execFileSync("docker", ["exec", "vnu_trust_postgres", "psql", "-U", "vnu_trust", "-d", "vnu_trust_dev", "-Atc", sql]).toString().trim();
    R.evidence.dbRow = o;
    ensure(o === "revoked|RC04", `CSDL: ${o}`);
    return { note: "CSDL: " + o };
  });
  await step("D3", "Xac minh van bang bi thu hoi: nhom hieu luc Khong dat", async () => {
    const r = await until("thu hoi hien tren chuoi", async () => {
      const x = await verifyRun(await payloadOf([0]));
      const g = groups(x.report);
      return { ok: g.validity === "red" && x.report.overallValid === false, x, g, why: { g, overall: x.report.overallValid } };
    });
    const st = vcState(r.x.report, state.revokedVc);
    ensure(st?.state === "revoked", "trang thai: " + JSON.stringify(st));
    ensure(r.g.integrity === "green" && r.g.issuer === "green", "toan ven/don vi phai dat: " + JSON.stringify(r.g));
    return { note: `nhom ${JSON.stringify(r.g)}; trang thai "${st.label}"`, metrics: { groups: r.g, label: st.label } };
  });
}

// ===== E. tam ngung goc
if (GO) {
  const rootHex = () => state.lot.root;
  await step("E1", "admin: root_hold::suspend_root(goc lo, ma 7) -> is_root_suspended = true", async () => {
    await send(admin, `${PKG}::root_hold::suspend_root`, [rootHex(), 7], { maxGas: 100_000 });
    const r = await L.view(`${PKG}::root_hold::is_root_suspended`, [rootHex()]);
    ensure(r[0] === true && Number(r[3]) === 7 && L.normAddr(r[1]) === L.normAddr(admin.address), "is_root_suspended: " + JSON.stringify(r));
    return { note: `held=true, by admin, ma ${r[3]}, at ${r[2]}` };
  });
  await step("E2", 'Xac minh van bang khac trong lo: "Goc Merkle khong bi tam ngung" = false, "Lo dang tam ngung"', async () => {
    const r = await until("tam ngung hien o xac minh", async () => {
      const x = await verifyRun(await payloadOf([1]));
      const c = checkOf(x.report, "Gốc Merkle không bị tạm ngưng");
      return { ok: c.length > 0 && c.every((y) => y.passed === false), x, why: c.map((y) => y.passed) };
    });
    const id = state.entries[1].plain.id;
    const st = vcState(r.x.report, id);
    ensure(st?.label === "Lô đang tạm ngưng", "nhan: " + JSON.stringify(st));
    const cc = checkOf(r.x.report, "Gốc Merkle không bị tạm ngưng")[0];
    ensure(cc.code === "root-held", "code: " + cc.code);
    return { note: `phep=false (code ${cc.code}); trang thai "${st.label}"; overallValid=${r.x.report.overallValid}`, metrics: { label: st.label, overall: r.x.report.overallValid, groups: groups(r.x.report) } };
  });
  await step("E2b", '(b) Van bang DA THU HOI (D1) trong lo dang bi tam ngung: trang thai "Da bi thu hoi" (thu hoi uu tien hon "Lo dang tam ngung")', async () => {
    const r = await until("van bang thu hoi + lo tam ngung", async () => {
      const x = await verifyRun(await payloadOf([0]));
      const st = vcState(x.report, state.revokedVc);
      const held = checkOf(x.report, "Gốc Merkle không bị tạm ngưng").some((c) => c.passed === false && c.code === "root-held");
      return { ok: held && st?.state === "revoked", x, st, why: { st, held } };
    });
    ensure(r.st.label === "Đã bị thu hồi", "nhan: " + JSON.stringify(r.st));
    return { note: `lo dang tam ngung (root-held) va van bang thu hoi => "${r.st.label}"`, metrics: { label: r.st.label, state: r.st.state } };
  });
  await step("E3", "admin: reinstate_root -> xac minh lai dat", async () => {
    await send(admin, `${PKG}::root_hold::reinstate_root`, [rootHex()], { maxGas: 100_000 });
    const r = await until("het tam ngung", async () => {
      const x = await verifyRun(await payloadOf([1]));
      return { ok: x.report.overallValid === true, x, why: L.failedChecks(x.report) };
    });
    const h = await L.view(`${PKG}::root_hold::is_root_suspended`, [rootHex()]);
    ensure(h[0] === false, "is_root_suspended van true");
    return { note: `is_root_suspended=false; overallValid=true; nhom ${JSON.stringify(groups(r.x.report))}` };
  });
}

// ===== F. cua so bat tin nhiem
if (GO) {
  await step("F1", "admin: trust_window::add_window(don vi cap, from=anchored_at-60, to=0, ma 1)", async () => {
    const from = state.anchoredAt - 60;
    const before = await L.view(`${PKG}::trust_window::get_windows`, [issuer.address]);
    state.winIndex = before[0].length;
    await send(admin, `${PKG}::trust_window::add_window`, [issuer.address, String(from), "0", 1], { maxGas: 100_000 });
    const w = await L.view(`${PKG}::trust_window::get_windows`, [issuer.address]);
    const last = w[0][w[0].length - 1];
    ensure(w[0].length === state.winIndex + 1 && Number(last.from) === from && Number(last.to) === 0, "get_windows: " + JSON.stringify(w));
    return { note: `chi so cua so ${state.winIndex}; [${from}, 0)` };
  });
  await step("F2", 'Xac minh: "Don vi cap khong nam trong cua so bat tin nhiem khi neo" = false (issuer-untrusted-window)', async () => {
    const r = await until("cua so hien o xac minh", async () => {
      const x = await verifyRun(await payloadOf([1]));
      const c = checkOf(x.report, "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo");
      return { ok: c.length > 0 && c.every((y) => y.passed === false), x, why: c.map((y) => y.passed) };
    });
    const c = checkOf(r.x.report, "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo")[0];
    ensure(c.code === "issuer-untrusted-window", "code: " + c.code);
    const st = vcState(r.x.report, state.entries[1].plain.id);
    return { note: `phep=false (${c.code}); trang thai "${st?.label}"; nhom ${JSON.stringify(groups(r.x.report))}`, metrics: { label: st?.label, groups: groups(r.x.report) } };
  });
  await step("F3", "root: close_window(index, to=anchored_at-30) -> xac minh lai phep do dat", async () => {
    const to = state.anchoredAt - 30;
    await send(root, `${PKG}::trust_window::close_window`, [issuer.address, String(state.winIndex), String(to)], { maxGas: 100_000 });
    const r = await until("cua so dong hien o xac minh", async () => {
      const x = await verifyRun(await payloadOf([1]));
      const c = checkOf(x.report, "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo");
      return { ok: c.length > 0 && c.every((y) => y.passed === true) && x.report.overallValid === true, x, why: { c: c.map((y) => y.passed), failed: L.failedChecks(x.report) } };
    });
    const av = await L.view(`${PKG}::trust_window::issuer_valid_at`, [issuer.address, String(state.anchoredAt)]);
    ensure(av[0] === true, "issuer_valid_at(anchored_at) phai true: " + JSON.stringify(av));
    return { note: `[from, ${to}) khong chua anchored_at ${state.anchoredAt}; phep dat; overallValid=true` };
  });
}

// ===== I. don vi cap thu 2 (dev-issuer-2, chung thu uy quyen ghim IPFS that): ten da phe duyet; roi G. link_successor
const N_NAME = "Tên đơn vị cấp đã được phê duyệt";
const NAME2 = "Don vi cap thu 2 (dev)";
if (GO) {
  await step("I1", "dev-issuer-2: cap 1 lo nho (2 van bang) -> nguoi hoc nhan qua hop thu mu", async () => {
    ensure(issuer2.token, "dich vu chua dang nhap dev-issuer-2 (A2)");
    const idx = await pickFreeIndices(2, { address: issuer2.address, readStatusList: async (a, p) => (await L.view(`${MOD.sl}::get_status_list`, [a, p]))[0] });
    ensure(idx.length === 2, "chi so: " + idx);
    state.idx2 = idx;
    const lot = await L.buildLot({ issuer: issuer2, holderOf: () => holder, indices: idx, vcType: 1 });
    state.lot2 = lot;
    const chk = await call("POST", "/issuer/credentials/check", { root: lot.root, vcType: 1, items: lot.items }, issuer2.token);
    ensure(chk.status === 200 && chk.d?.ok === true, `check: ${chk.status} ${L.errText(chk)}`);
    const end = await L.inboxEnd(call);
    const t = await send(issuer2, `${MOD.anchor}::anchor_batch`, [lot.root, "1", idx.map(String)], { maxGas: 200_000 });
    const p = await call("POST", "/issuer/credentials", { txHash: t.hash, root: lot.root, vcType: 1, items: lot.items }, issuer2.token);
    ensure(p.status === 201, `POST /issuer/credentials: ${p.status} ${L.errText(p)}`);
    const vault2 = new Map();
    const s2 = await L.syncHolder(call, holder, vault2, { after: end }, { expect: 2, since: L.now(), timeoutMs: 120_000 });
    ensure(s2.processed === 2 && s2.problems.length === 0, `xu ly ${s2.processed}/2; ${s2.problems.join(" | ")}`);
    state.entries2 = lot.docs.map((d) => { const v = vault2.get(d.id); ensure(v?.ok, "ket thieu " + d.id); return { plain: v.plain, meta: { ...v.meta, vcType: 1 } }; });
    return { note: `goc ${lot.root.slice(0, 14)}...; chi so ${idx}; da nhan 2` };
  });
  await step("I2", `Xac minh van bang cua dev-issuer-2: "${N_NAME}" DAT voi ten "${NAME2}" (chung thu ghim IPFS that)`, async () => {
    const payload = (await L.makePayload(call, holder, state.entries2)).payload;
    const run = await verifyRun(payload);
    const cs = checkOf(run.report, N_NAME);
    ensure(cs.length > 0 && cs.every((c) => c.passed === true), `phep ten: ${JSON.stringify(cs.map((c) => [c.passed, c.detail]))}`);
    const nm = run.report.issuerNameByAddress?.[L.normAddr(issuer2.address)]?.name ?? run.report.issuerNameByAddress?.[issuer2.address]?.name;
    ensure(nm === NAME2, `ten da phe duyet: ${nm}`);
    ensure(run.report.overallValid === true, "overallValid=" + run.report.overallValid + " " + L.failedChecks(run.report).join(" | "));
    return { note: `phep "${N_NAME}" dat; ten="${nm}"; overallValid=true; phep tham khao khong dat: ${advisoryFails(run.report).join("; ") || "khong"}`, metrics: { name: nm } };
  });
}
await step("G", "link_successor(dev-issuer -> dev-issuer-2) boi admin; xac minh van bang dev-issuer co fact \"Don vi ke nhiem\"", async () => {
  if (!GO) {
    const a = await simAbort(admin, `${PKG}::trust_window::link_successor`, [issuer.address, admin.address], "0x40a", "WINDOW_ISSUER_NO_ROLE (1034)");
    const b = await simAbort(admin, `${PKG}::trust_window::link_successor`, [issuer.address, issuer.address], "0x40b", "SUCCESSOR_INVALID (1035)");
    return { skip: true, note: `dry: mo phong new=admin abort ${a.got}, new=old abort ${b.got}` };
  }
  const cur = L.normAddr((await L.view(`${PKG}::trust_window::get_successor`, [issuer.address]))[0] ?? "0x0");
  const want = L.normAddr(issuer2.address);
  if (cur !== want) {
    ensure(/^0x0*$/.test(cur), "dev-issuer da co ke nhiem khac: " + cur);
    await send(admin, `${PKG}::trust_window::link_successor`, [issuer.address, issuer2.address], { maxGas: 100_000 });
  }
  const after = L.normAddr((await L.view(`${PKG}::trust_window::get_successor`, [issuer.address]))[0]);
  ensure(after === want, "get_successor: " + after);
  const r = await until("ke nhiem hien o xac minh", async () => {
    const x = await verifyRun(await payloadOf([1]));
    const c = checkOf(x.report, "Đơn vị cấp còn được tin cậy");
    const f = c.flatMap((y) => y.facts ?? []).find((y) => y.label === "Đơn vị kế nhiệm");
    return { ok: !!f && L.normAddr(f.value) === want, x, f, why: c.map((y) => y.facts) };
  });
  // ba duong cho cung fact
  const viaSnap = await verifyRun(await payloadOf([1]), { mode: "snapshot" });
  const viaLeg = await verifyRun(await payloadOf([1]), { mode: "legacy" });
  for (const [n, x] of [["snapshot", viaSnap], ["cu", viaLeg]]) {
    const f = checkOf(x.report, "Đơn vị cấp còn được tin cậy").flatMap((y) => y.facts ?? []).find((y) => y.label === "Đơn vị kế nhiệm");
    ensure(f && L.normAddr(f.value) === want, `duong ${n}: khong co fact ke nhiem`);
  }
  ensure(r.x.report.overallValid === true, "ke nhiem chi la thong tin: overallValid=" + r.x.report.overallValid);
  return { note: `fact "Don vi ke nhiem" = ${r.f.value.slice(0, 10)}... (= dev-issuer-2); ca ba duong (bundle/snapshot/cu) cho cung fact; overallValid=true`, metrics: { successor: r.f.value } };
});

// ===== H. hoi dap loi (chi mo phong)
await step("H1", "Mo phong add_window boi nguoi hoc (khong quyen) -> abort 1002", async () => {
  const r = await simAbort(holder, `${PKG}::trust_window::add_window`, [issuer.address, String(Math.floor(Date.now() / 1000) - 600), "0", 1], "0x3ea", "NOT_ADMIN (1002)");
  return { note: `abort ${r.got} = 1002 NOT_ADMIN; vm: ${String(r.vm).slice(0, 90)}` };
});
await step("H2", "Mo phong revoke_coded ma 9 -> abort 3032", async () => {
  const idx = state.indices?.[2] ?? 0;
  const r = await simAbort(issuer, `${MOD.sl}::revoke_coded`, [issuer.address, [String(idx)], 9], "0xbd8", "INVALID_REASON_CODE (3032)");
  return { note: `abort ${r.got} = 3032 INVALID_REASON_CODE (kiem truoc moi kiem khac)` };
});
if (!GO) {
  // Chi doc / mo phong them o che do kho: ban chup chuoi that cua goi dev + mo phong cac ham ghi
  await step("D-dry", "Doc ban chup don vi cap (get_issuer_snapshot) bang chainViews that", async () => {
    const views = V.chainViews();
    const s = await views.getIssuerSnapshot(issuer.address);
    ensure(s && !s.missing && s.didActive === true && s.roleExists === true && s.active === true, "snapshot: " + JSON.stringify(s)?.slice(0, 200));
    ensure(s.used instanceof Uint8Array && s.revoked instanceof Uint8Array && s.suspended instanceof Uint8Array, "dai bit khong doc duoc");
    const b = await views.getBatchSnapshot("0x" + "ab".repeat(32));
    ensure(b && !b.missing && b.exists === false && b.held === false, "batch snapshot goc chua neo: " + JSON.stringify(b));
    const gb = await views.getVerifyBundle(issuer.address, holder.address, "0x" + "ab".repeat(32));
    ensure(gb && !gb.missing && gb.issuer.active === true && gb.issuer.used.length === 16384 && gb.batch.exists === false && gb.holderDidActive === true
      && gb.validAtAnchor === true && gb.windowIndex === "18446744073709551615", "get_verify_bundle: " + JSON.stringify(gb)?.slice(0, 300));
    return { note: `didActive, roleExists, active=true; 3 dai bit 16384 byte; lo chua neo exists=false; get_verify_bundle that: holderDidActive=true, goc chua neo exists=false, validAtAnchor=true, windowIndex=u64 max, successor="${gb.successor}"`, metrics: { mask: s.info?.vcTypeMask, approvedBy: s.info?.approvedBy } };
  });
  await step("E-dry", "Mo phong suspend_root goc chua neo -> ROOT_NOT_FOUND (3018); add_window hop le mo phong dat", async () => {
    const a = await simAbort(admin, `${PKG}::root_hold::suspend_root`, ["0x" + "cd".repeat(32), 7], "0xbca", "ROOT_NOT_FOUND (3018)");
    const now = Math.floor(Date.now() / 1000);
    const w = await sim(admin, `${PKG}::trust_window::add_window`, [issuer.address, String(now - 60), "0", 1], 100_000);
    ensure(w.ok, "mo phong add_window: " + w.vm);
    return { note: `suspend_root abort ${a.got}; add_window mo phong dat gas ${w.gas}` };
  });
}

// ---------------------------------------------------------------- tong ket
const balEnd = await bal();
R.balances.end = Object.fromEntries(Object.entries(balEnd).map(([n, b]) => [n, b.toString()]));
R.balances.spentOctas = Object.fromEntries(Object.entries(balEnd).map(([n, b]) => [n, (balStart[n] - b).toString()]));
R.meta.txCount = R.txs.length;
R.meta.gasUnits = gasUnits;
R.meta.nodeStats = L.nodeStats;
save();
console.log("\n==== TONG KET ====");
for (const s of R.steps) console.log(`  ${s.status.padEnd(7)} ${s.id.padEnd(6)} ${s.name}`);
console.log(`\nGiao dich: ${R.txs.length}; gas ${gasUnits} don vi`);
for (const t of R.txs) console.log(`  ${t.label.padEnd(26)} ${t.by.padEnd(7)} gas=${String(t.gas).padEnd(6)} ${t.hash}`);
for (const [n, b] of Object.entries(balEnd)) console.log(`  so du ${n.padEnd(7)} ${fmt(b)} MOVE (da tra ${fmt(balStart[n] - b)})`);
console.log(`\nDa ghi ${OUT}`);
const bad = R.steps.filter((s) => s.status === "HONG").length;
process.exit(bad ? 2 : 0);
