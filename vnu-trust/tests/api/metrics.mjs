// PROFILE: offline
// Trang giam sat: GET /api/admin/metrics (docs/API.md muc "Giam sat", TASK 150.15/150.16). Bo nay TU BAT dich vu Go rieng
// (nghiem ngat, fullnode gia co trang thai dung sau mot proxy de chen loi va dem loi goi) tren Postgres THAT, CSDL rieng <DB_NAME>_gs.
//
//   cd tests && DB_NAME=vnu_trust_test DB_PASSWORD=... node api/metrics.mjs [A B ...]
import { Account } from "@aptos-labs/ts-sdk";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { setInterval } from "node:timers/promises";
import { guardBases } from "../lib/guard.mjs";
import { startFakeChain, REAL_PKG } from "../fakes/fake-chain-v3.mjs";
import { addrOf, errOf, registerDidOnChain } from "../lib/v3svc.mjs";

// Bo nay tu bat dich vu rieng; API_BASE (neu test.sh dat) khong duoc tro vao backend dev.
guardBases(["API_BASE"], { required: false });

const BASE_DB = process.env.DB_NAME ?? "vnu_trust_test";
if (!/^vnu_trust_(test|mut)[a-z0-9_]*$/.test(BASE_DB)) { console.error(`tu choi chay: DB_NAME=${BASE_DB} khong phai CSDL kiem thu`); process.exit(2); }
const DBN = `${BASE_DB}_gs`;
const PG = process.env.PG_CONTAINER ?? "vnu_trust_postgres";
const DB_USER = process.env.DB_USER ?? "vnu_trust";
const PORT = 4196 + Number(process.env.MUT_PORT_OFFSET ?? 0);
const API = `http://localhost:${PORT}/api`;
const GO_DIR = fileURLToPath(new URL("../../backend-go/", import.meta.url));
const SCHEMA = readFileSync(new URL("../../db/schema.sql", import.meta.url), "utf8");
const MIGRATION = readFileSync(new URL("../../db/migrations/2026-12-24-metrics.sql", import.meta.url), "utf8");

const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok: !!ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok ? "" : `  -> ${String(detail).slice(0, 500)}`}`);
};
const stable = (v) => JSON.stringify(v, (_, x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort()) : x));
const same = (name, got, want) => check(name, stable(got) === stable(want), `nhan ${JSON.stringify(got)}, mong ${JSON.stringify(want)}`);
/** Cho theo trang thai that: hoi lai `cond` toi khi dung hoac qua han. */
async function until(cond, { timeout = 15000, every = 50 } = {}) {
  const signal = AbortSignal.timeout(timeout);
  try {
    for await (const _ of setInterval(every, undefined, { signal })) if (await cond()) return true;
  } catch (e) { if (e.name !== "AbortError" && e.name !== "TimeoutError") throw e; }
  return false;
}
const psql = (db, args, input) => execFileSync("docker", ["exec", "-i", PG, "psql", "-U", DB_USER, "-d", db, "-v", "ON_ERROR_STOP=1", "-qAt", ...args],
  { input, stdio: ["pipe", "pipe", "pipe"] }).toString().trim();
const sql = (q) => psql(DBN, ["-c", q]);
const createDb = (name) => psql("postgres", ["-c", `DROP DATABASE IF EXISTS ${name} WITH (FORCE)`, "-c", `CREATE DATABASE ${name}`]);
const dropDb = (name) => psql("postgres", ["-c", `DROP DATABASE IF EXISTS ${name} WITH (FORCE)`]);

// ---------- proxy truoc fullnode gia: chen loi, so du vi voi, dem ----------
const F = { fail: 0, balance: "1234567890", calls: 0, errors: 0, balanceHits: 0 };
let chain = null, upstream = "";
const proxy = http.createServer((req, res) => {
  const chunks = []; req.on("data", (c) => chunks.push(c)); req.on("end", async () => {
    const send = (code, body) => { res.writeHead(code, { "content-type": "application/json" }); res.end(body); };
    F.calls++;
    const fail = (code) => { if (code === 429 || code >= 500) F.errors++; send(code, JSON.stringify({ message: "loi chen", error_code: "loi_chen" })); };
    if (F.fail) return fail(F.fail);
    if (/\/balance\//.test(req.url)) {
      F.balanceHits++;
      return F.balance === null ? fail(500) : send(200, F.balance);
    }
    const r = await fetch(upstream + req.url, { method: req.method, headers: { "content-type": req.headers["content-type"] ?? "application/json" }, body: chunks.length ? Buffer.concat(chunks) : undefined });
    if (r.status === 429 || r.status >= 500) F.errors++;
    send(r.status, await r.text());
  });
});

// ---------- dich vu ----------
const work = mkdtempSync(join(tmpdir(), "metrics-"));
const BIN = join(work, "srv");
const JWT = randomBytes(48).toString("hex");
const rootAcct = Account.generate();
const ROOT_ADDR = addrOf(rootAcct);
let svc = null, svcLog = "";
async function stopSvc() {
  if (!svc || svc.exitCode !== null) { svc = null; return null; }
  const gone = once(svc, "close", { signal: AbortSignal.timeout(12000) }).then(() => true, () => false);
  svc.kill("SIGTERM");
  const code = (await gone) ? svc.exitCode : null;
  if (code === null) svc.kill("SIGKILL");
  svc = null;
  return code;
}
const OFF = "WALLET AUTH_ADDR IPFS_READ BOX_READ BOX_CREATE ANSWER PIN PRESENTATION SHARE_VERIFY VERIFY_RECORD WRITE ITEMS".split(" ");
async function startSvc(extra = {}) {
  await stopSvc();
  const keep = Object.fromEntries(["PATH", "HOME", "DB_HOST", "DB_PORT", "DB_PASSWORD"].filter((k) => process.env[k] !== undefined).map((k) => [k, process.env[k]]));
  const env = { ...keep, PORT: String(PORT), DB_NAME: DBN, DB_USER, JWT_SECRET: JWT, CONTRACT_ADDRESS: REAL_PKG, VERIFY_ONCHAIN: "true",
    CHAIN_FULLNODE: `http://127.0.0.1:${proxy.address().port}/v1`, IPFS_PROVIDER: "mock", PINATA_JWT: "", TRUST_PROXY_HOPS: "1", CHAIN_WATCH_INTERVAL_SEC: "0",
    REGISTER_DAILY_TOTAL: "0", RATE_LIMIT_PER_MIN: "100000", AUTH_RATE_LIMIT_PER_MIN: "5000", REGISTER_RATE_PER_MIN: "100000", REGISTER_TOTAL_PER_MIN: "1000000",
    PUBLIC_CHAIN_RATE_PER_MIN: "100000", PUBLIC_CHAIN_BURST: "100000", PUBLIC_CHAIN_TOTAL_PER_MIN: "1000000",
    ...Object.fromEntries(OFF.map((n) => [n + "_RATE_PER_MIN", "0"])), ...extra };
  // Cwd la thu muc tam: khong co .env nao de doc.
  const p = spawn(BIN, [], { cwd: work, env, stdio: ["ignore", "pipe", "pipe"] });
  svcLog = "";
  p.stdout.on("data", (d) => (svcLog += d)); p.stderr.on("data", (d) => (svcLog += d));
  svc = p;
  let up = false;
  await until(async () => {
    if (p.exitCode !== null) return true;
    try { up = (await fetch(`${API}/health`)).ok; } catch { /* chua len */ }
    return up;
  });
  if (up) return;
  throw new Error(`dich vu khong len: ${svcLog.slice(-600)}`);
}
// Tat dich vu cu TRUOC khi dung lai CSDL: lan ghi luc tat cua no khong duoc roi vao CSDL moi.
async function fresh() { await stopSvc(); createDb(DBN); psql(DBN, ["-f", "-"], SCHEMA); }

async function call(method, path, body, token, ip) {
  const r = await fetch(API + path, {
    method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(token ? { authorization: "Bearer " + token } : {}), ...(ip ? { "x-forwarded-for": ip } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const t = await r.text();
  let data; try { data = JSON.parse(t); } catch { data = t.slice(0, 200); }
  return { status: r.status, data, raw: t, cache: r.headers.get("cache-control") };
}
const show = (r) => `HTTP ${r.status} ${errOf(r)}`;
let ipSeq = 0;
const nextIp = () => { ipSeq++; return `100.64.${(ipSeq >> 8) & 255}.${ipSeq & 255}`; };
const metrics = async (who, range = "24h") => {
  const r = await call("GET", `/admin/metrics?range=${range}`, null, who.token, nextIp());
  if (r.status !== 200) throw new Error(`metrics ${range}: ${show(r)} ${svcLog.slice(-300)}`);
  return r.data.data;
};

async function actor(acct = Account.generate()) {
  const address = addrOf(acct);
  const a = { acct, address, did: `did:vnu:${address}`, pub: acct.publicKey.toString(), ip: nextIp() };
  const reg = await call("POST", "/entities/register", { address, publicKeyHex: a.pub, did: a.did, label: "Kiem thu giam sat" }, null, a.ip);
  if (reg.status !== 201) throw new Error("dang ky: " + show(reg));
  await login(a);
  return a;
}
async function login(a) {
  const ch = await call("POST", "/auth/challenge", { address: a.address }, null, a.ip);
  if (ch.status !== 200) throw new Error("challenge: " + show(ch));
  const signature = a.acct.sign(new TextEncoder().encode(ch.data.data.message)).toString();
  const vf = await call("POST", "/auth/verify", { address: a.address, nonce: ch.data.data.nonce, signature, publicKeyHex: a.pub }, null, a.ip);
  if (vf.status !== 200) throw new Error("verify: " + show(vf));
  a.token = vf.data.data.token;
}
/** Vai tro tu CHUOI: root cua fullnode gia va mot quan tri vien do root cap. */
let ROOT = null, ADMIN = null, HOLDER = null;
async function staff() {
  ROOT = await actor(rootAcct);
  const adm = Account.generate();
  registerDidOnChain(chain, addrOf(adm));
  chain.tx(ROOT_ADDR, "authority::grant_admin", [addrOf(adm)]);
  ADMIN = await actor(adm);
  HOLDER = await actor();
}

/** Khong de dich vu khoi dong lai vat qua ranh gioi o 15 phut. */
async function stayInBucket(needSec = 45) {
  const left = 900 - (Math.floor(Date.now() / 1000) % 900);
  if (left >= needSec) return;
  console.log(`  (cho ${left} s qua ranh gioi o 15 phut)`);
  await until(() => Math.floor(Date.now() / 1000) % 900 < 900 - needSec, { timeout: (left + 5) * 1000, every: 500 });
}
const table = () => sql(`SELECT COALESCE(json_agg(row_to_json(m) ORDER BY bucket_start), '[]') FROM metrics_15m m`);
const tableRows = () => JSON.parse(table());
const sum = (xs, k) => xs.reduce((s, x) => s + x[k], 0);

const TOP_KEYS = ["bucketMinutes", "events", "from", "generatedAt", "now", "points", "since", "status", "to", "totals"];
const POINT_KEYS = ["activeWallets", "at", "chainCalls", "chainErrors", "clientErrors", "limited", "p50Ms", "p95Ms", "requests", "serverErrors"];
const TOTAL_KEYS = ["chainCalls", "chainErrors", "clientErrors", "limited", "p50Ms", "p95Ms", "peakWallets", "requests", "serverErrors"];
const RANGES = { "15m": [1, 15 * 60], "1h": [1, 3600], "24h": [15, 86400], "7d": [120, 7 * 86400], "30d": [1440, 30 * 86400] };
const keys = (o) => Object.keys(o ?? {}).sort();
const vnDay = (ms) => new Date(ms + 7 * 3600_000).toISOString().slice(0, 10);
const isoSec = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

/** Luu luong biet truoc: 7 luot 200, 3 luot 404, 2 luot 401, 1 luot 400 = 13; kem cac luot KHONG duoc dem. */
async function traffic(token) {
  const ip = nextIp();
  const got = [];
  for (let i = 0; i < 7; i++) got.push((await call("GET", "/catalog/classifications", null, token, ip)).status);
  for (let i = 0; i < 3; i++) got.push((await call("GET", "/khong-co-tuyen-zz-bi-mat", null, null, ip)).status);
  for (let i = 0; i < 2; i++) got.push((await call("GET", "/admin/overview", null, null, ip)).status);
  got.push((await call("GET", `/issuers/0x${"1".repeat(64)}/majors?la=1`, null, null, ip)).status);
  return got;
}
async function uncounted() {
  for (let i = 0; i < 5; i++) {
    await fetch(`${API}/health`);
    await fetch(`http://localhost:${PORT}/health`);
    await fetch(`${API}/catalog/classifications`, { method: "OPTIONS" });
    await call("GET", "/admin/metrics", null, null, nextIp());
  }
}

const PHASES = {
  async A() {
    console.log("\n=== A. Quyen, tham so, no-store ===");
    await fresh(); await startSvc(); await staff();
    for (const [label, path, token, status, msg] of [
      ["khong token", "/admin/metrics", null, 401],
      ["token rac", "/admin/metrics", "abc.def.ghi", 401],
      ["holder", "/admin/metrics", HOLDER.token, 403],
      ["holder kem tham so la (quyen kiem truoc)", "/admin/metrics?la=1", HOLDER.token, 403],
      ["tham so la", "/admin/metrics?la=1", ADMIN.token, 400, "Tham số không được nhận: la"],
      ["tham so la kem range hop le", "/admin/metrics?range=24h&x=1", ADMIN.token, 400, "Tham số không được nhận: x"],
      ["range la", "/admin/metrics?range=2d", ADMIN.token, 400, "range: phải là 15m, 1h, 24h, 7d hoặc 30d"],
      ["range rong", "/admin/metrics?range=", ADMIN.token, 400, "range: phải là 15m, 1h, 24h, 7d hoặc 30d"],
    ]) {
      const r = await call("GET", path, null, token, nextIp());
      check(`A ${label} -> ${status}`, r.status === status && (!msg || errOf(r) === msg), show(r));
      check(`A ${label}: Cache-Control no-store`, r.cache === "no-store", r.cache);
    }
    for (const [label, who] of [["quan tri vien", ADMIN], ["root", ROOT]]) {
      const r = await call("GET", "/admin/metrics", null, who.token, nextIp());
      check(`A ${label} -> 200, no-store`, r.status === 200 && r.cache === "no-store", `${show(r)} ${r.cache}`);
      check(`A ${label}: khong range thi la 24h`, r.data?.data?.bucketMinutes === 15, r.data?.data?.bucketMinutes);
    }
  },

  async B() {
    console.log("\n=== B. Dang tra ve o moi range ===");
    await fresh(); await startSvc(); await staff();
    await traffic(HOLDER.token);
    for (const [range, [bucket, span]] of Object.entries(RANGES)) {
      const d = await metrics(ADMIN, range);
      same(`B ${range}: khoa cap mot`, keys(d), TOP_KEYS);
      same(`B ${range}: status, bucketMinutes`, [d.status, d.bucketMinutes], ["ok", bucket]);
      check(`B ${range}: co diem, khoa cua diem`, d.points.length >= 1 && d.points.every((p) => JSON.stringify(keys(p)) === JSON.stringify(POINT_KEYS)), JSON.stringify(d.points[0]));
      same(`B ${range}: khoa totals`, keys(d.totals), TOTAL_KEYS);
      const from = Date.parse(d.from), to = Date.parse(d.to), got = (to - from) / 1000;
      check(`B ${range}: do dai khoang trong mot o`, got > span - bucket * 60 - 1 && got <= span + 1, `${d.from} .. ${d.to}`);
      const phase = range === "30d" ? 17 * 3600_000 : 0;
      check(`B ${range}: from va at tren ranh gioi o`, [from, ...d.points.map((p) => Date.parse(p.at))].every((t) => (t - phase) % (bucket * 60_000) === 0), `${d.from} ${d.points.map((p) => p.at)}`);
      same(`B ${range}: totals = tong cac diem`, ["requests", "clientErrors", "limited", "serverErrors", "chainCalls", "chainErrors"].map((k) => d.totals[k]),
        ["requests", "clientErrors", "limited", "serverErrors", "chainCalls", "chainErrors"].map((k) => sum(d.points, k)));
      check(`B ${range}: since trong khoang`, d.since !== null && Date.parse(d.since) >= from && Date.parse(d.since) <= to, d.since);
      const n = range === "30d" ? 30 : 7;
      same(`B ${range}: events du ${n} ngay Viet Nam toi hom nay`, d.events.map((e) => e.day), Array.from({ length: n }, (_, i) => vnDay(to - (n - 1 - i) * 86400_000)));
      same(`B ${range}: khoa su kien`, keys(d.events[0]), ["day", "gasDrips", "issued", "registered", "revoked", "verified"]);
      same(`B ${range}: khoa now`, [keys(d.now), keys(d.now.chain), keys(d.now.db), keys(d.now.gasTap)],
        [["chain", "db", "gasTap", "openAlerts", "uptimeSec"], ["calls", "errors", "lastOkAt", "ok"], ["ok", "sizeBytes"], ["balanceOctas", "dailyMax", "dripsLeft", "dripsToday", "enabled"]]);
      check(`B ${range}: now hop le`, d.now.chain.ok === true && d.now.chain.calls > 0 && d.now.chain.errors === 0 && typeof d.now.chain.lastOkAt === "string" && d.now.db.ok === true && d.now.db.sizeBytes > 1e6 && d.now.openAlerts === 0 && d.now.uptimeSec >= 0, JSON.stringify(d.now));
      same(`B ${range}: voi tat`, d.now.gasTap, { balanceOctas: null, dailyMax: d.now.gasTap.dailyMax, dripsLeft: null, dripsToday: 0, enabled: false });
    }
  },

  async C() {
    console.log("\n=== C. Dem dung luot goi; bo qua health, OPTIONS, tuyen metrics; 429 ===");
    await fresh(); await startSvc(); await staff();
    await stayInBucket(60);
    await startSvc(); // bo dem moi
    const codes = await traffic(HOLDER.token);
    same("C1 luu luong dung nhu dinh truoc", codes, [200, 200, 200, 200, 200, 200, 200, 404, 404, 404, 401, 401, 400]);
    await uncounted();
    for (const range of Object.keys(RANGES)) {
      // 7d/30d/24h con doc CSDL (da co cac luot dang ky ghi luc tat), 15m/1h chi trong bo nho cua tien trinh nay.
      if (range !== "15m" && range !== "1h") continue;
      const t = (await metrics(ADMIN, range)).totals;
      same(`C2 ${range}: dung 13 luot, 6 loi 4xx, khong 429/5xx`, [t.requests, t.clientErrors, t.limited, t.serverErrors, t.peakWallets], [13, 6, 0, 0, 1]);
      check(`C2 ${range}: p50, p95 la so, p50 <= p95`, Number.isInteger(t.p50Ms) && Number.isInteger(t.p95Ms) && t.p50Ms <= t.p95Ms, JSON.stringify(t));
    }
    // Ca hai xo trong cmd/server: bo dem phai dung NGOAI xo vi va luoi IP.
    await startSvc({ WALLET_RATE_PER_MIN: "2", WALLET_BURST: "2", RATE_LIMIT_PER_MIN: "1", RATE_LIMIT_BURST: "5" });
    const walletCodes = [];
    for (let i = 0; i < 4; i++) walletCodes.push((await call("GET", "/catalog/classifications", null, HOLDER.token, nextIp())).status);
    same("C3 xo vi chan luot thu 3, 4", walletCodes, [200, 200, 429, 429]);
    const ip = nextIp(), ipCodes = [];
    for (let i = 0; i < 8; i++) ipCodes.push((await call("GET", "/catalog/classifications", null, null, ip)).status);
    same("C4 luoi IP chan 3 luot cuoi", ipCodes, [200, 200, 200, 200, 200, 429, 429, 429]);
    const t = (await metrics(ROOT, "15m")).totals;
    same("C5 429 cua ca hai xo vao limited, khong vao clientErrors", [t.requests, t.limited, t.clientErrors, t.serverErrors], [12, 5, 0, 0]);
  },

  async D() {
    console.log("\n=== D. Ghi xuong CSDL, khoi dong lai giua o, khong ghi khi khong co luot ===");
    await fresh(); await startSvc();
    same("D0 moi khoi dong: bang rong", tableRows(), []);
    same("D0 tat khi chua co luot nao: thoat 0", await stopSvc(), 0);
    same("D0 khong ghi gi", tableRows(), []);
    await stayInBucket(60);
    await startSvc(); await staff(); // 3 tai khoan dang nhap
    await traffic(HOLDER.token); await traffic(ADMIN.token);
    const before = await metrics(ROOT, "24h");
    same("D1 SIGTERM thoat 0", await stopSvc(), 0);
    const first = tableRows();
    same("D2 SIGTERM da ghi: mot hang", first.length, 1);
    same("D2 hang = so truoc khi ghi", [first[0]?.requests, first[0]?.client_errors, first[0]?.limited, first[0]?.server_errors, first[0]?.active_wallets],
      [before.totals.requests, before.totals.clientErrors, 0, 0, before.totals.peakWallets]);
    same("D2 histogram 12 o, tong = requests", [first[0]?.latency_hist.length, first[0]?.latency_hist.reduce((a, b) => a + b, 0)], [12, first[0]?.requests]);
    check("D2 chain_calls duoc ghi", first[0]?.chain_calls >= before.totals.chainCalls && first[0]?.chain_errors === 0, JSON.stringify(first[0]));
    check("D2 bucket_start tren ranh 15 phut", Date.parse(first[0]?.bucket_start) % 900_000 === 0, first[0]?.bucket_start);

    await startSvc();
    let d = await metrics(ROOT, "24h");
    same("D3 tong requests khong doi sau khi ghi va khoi dong lai", [d.totals.requests, d.totals.clientErrors, d.totals.peakWallets, d.totals.p95Ms],
      [before.totals.requests, before.totals.clientErrors, before.totals.peakWallets, before.totals.p95Ms]);
    await traffic(HOLDER.token); // 1 vi
    same("D4 tat lan 2", await stopSvc(), 0);
    const second = tableRows();
    same("D4 cung o 15 phut thi CONG vao hang cu", [second.length, second[0]?.requests, second[0]?.client_errors], [1, first[0].requests + 13, first[0].client_errors + 6]);
    same("D4 so vi lay LON NHAT, khong cong", second[0]?.active_wallets, first[0].active_wallets);
    same("D4 histogram cong tung o", second[0]?.latency_hist.reduce((a, b) => a + b, 0), second[0]?.requests);
    check("D4 tung o histogram khong giam", second[0]?.latency_hist.every((v, i) => v >= first[0].latency_hist[i]), `${first[0].latency_hist} -> ${second[0]?.latency_hist}`);

    const xmin = () => sql(`SELECT string_agg(xmin::text || ':' || requests || ':' || chain_calls, ',') FROM metrics_15m`);
    const x0 = xmin();
    await startSvc();
    await uncounted();
    d = await metrics(ADMIN, "24h"); // co loi goi chuoi (kiem quyen) nhung khong co luot duoc dem
    same("D5 chi hoi tuyen metrics: tong khong doi", d.totals.requests, second[0].requests);
    await stopSvc();
    same("D5 khong co luot moi thi khong ghi (hang khong bi dong vao)", xmin(), x0);

    // Ghi that bai luc tat khong lam treo hay sap dich vu.
    await startSvc(); await traffic(null);
    sql(`ALTER TABLE metrics_15m ADD CONSTRAINT thu_hong CHECK (false) NOT VALID`);
    same("D6 ghi hong luc tat: van thoat 0", await stopSvc(), 0);
    check("D6 co ghi nhat ky loi", /ghi số đo vận hành lỗi/.test(svcLog), svcLog.slice(-400));
    same("D6 khong ghi mot phan", xmin(), x0);
  },

  async E() {
    console.log("\n=== E. Bien ngay Viet Nam va su kien ===");
    await fresh(); await startSvc({ GAS_TAP_KEY: randomBytes(32).toString("hex"), GAS_TAP_AMOUNT_OCTAS: "10000000", GAS_TAP_FLOOR_OCTAS: "500000000", GAS_TAP_DAILY_MAX: "777" });
    await staff();
    const now = Date.now();
    const D = vnDay(now - 3 * 86400_000), D1 = vnDay(now - 2 * 86400_000);
    const late = `${D}T16:59:00Z`, early = `${D}T17:00:00Z`; // 23:59 ngay D va 00:00 ngay D+1 gio Viet Nam
    const ago = (days) => isoSec(now - days * 86400_000);
    const first30 = isoSec(Date.parse(`${vnDay(now - 29 * 86400_000)}T00:00:00+07:00`));
    sql(`UPDATE entities SET created_at = '${ago(60)}'`); // tai khoan cua bo thu khong tinh vao su kien
    sql(`DELETE FROM audit_log`);
    const ent = (at, n) => `INSERT INTO entities (address, public_key_hex, did, role, label, created_at) SELECT '0x' || md5(random()::text), 'k', 'did:vnu:' || md5(random()::text), 'holder', 'su kien', '${at}' FROM generate_series(1, ${n})`;
    let idx = 0;
    const vc = (status, created, updated) => `INSERT INTO credentials (vc_id, issuer_did, issuer_address, vc_type, content_hash, proof_value, status, issued_at, tx_hash, status_index, merkle_root, merkle_proof, anchor_tx_hash, created_at, updated_at) VALUES ('vc-${++idx}', 'd', 'a', 1, 'h', 'p', '${status}', now(), 't', ${idx}, 'r', '[]', 't', '${created}', '${updated}')`;
    const ver = (at) => `INSERT INTO verifications (vp_id, verifier_address, overall_valid, report, created_at) VALUES ('v', 'a', true, '{}', '${at}')`;
    const audit = (at) => `INSERT INTO audit_log (actor, action, created_at) VALUES ('a', 'gas.drip', '${at}')`;
    const drip = (at, status) => `INSERT INTO gas_drips (address, ip_hash, amount_octas, status, created_at) VALUES ('0x' || md5(random()::text), 'h', 1, '${status}', '${at}')`;
    psql(DBN, ["-f", "-"], [
      "SET session_replication_role = replica",
      ent(late, 2), ent(early, 3), ent(first30, 4), ent(isoSec(Date.parse(first30) - 1000), 8),
      vc("active", late, late), vc("active", early, early), vc("revoked", ago(60), early), vc("active", ago(60), late),
      ver(late), ver(early), ver(early),
      audit(late), audit(early), audit(early), audit(ago(20)), audit(ago(20)),
      `INSERT INTO audit_log (actor, action, created_at) VALUES ('a', 'gas.khac', '${early}')`,
      // co trong gas_drips ma khong co trong audit_log: khong duoc dem vao su kien
      drip(ago(10), "sent"), drip(ago(10), "sent"), drip(ago(10), "sent"),
      drip(isoSec(now), "sent"), drip(isoSec(now), "sent"), drip(isoSec(now), "failed"),
    ].join(";\n") + ";");

    const d7 = await metrics(ADMIN, "7d");
    const day = (d, k) => d.events.find((e) => e.day === k);
    same(`E1 16:59Z thuoc ngay ${D}`, day(d7, D), { day: D, registered: 2, issued: 1, revoked: 0, verified: 1, gasDrips: 1 });
    same(`E2 17:00Z thuoc ngay ${D1}`, day(d7, D1), { day: D1, registered: 3, issued: 1, revoked: 1, verified: 2, gasDrips: 2 });
    same("E3 7d: khong dem lan cap phi 20 ngay truoc, khong dem hang chi co o gas_drips", sum(d7.events, "gasDrips"), 3);
    const d30 = await metrics(ADMIN, "30d");
    same("E4 30d: hang gas.drip 20 ngay truoc dem duoc (dung ngay)", day(d30, vnDay(now - 20 * 86400_000))?.gasDrips, 2);
    same("E5 30d: tong lan cap phi = chi audit_log", sum(d30.events, "gasDrips"), 5);
    same("E6 30d: 00:00 gio VN cua ngay dau tinh, som hon 1 giay thi khong", [day(d30, vnDay(now - 29 * 86400_000))?.registered, sum(d30.events, "registered")], [4, 9]);
    same("E7 dripsToday van tu gas_drips (hang sent hom nay), khong tu audit_log", d30.now.gasTap.dripsToday, 2);
    same("E8 so du vi voi va so lan con du: (1234567890 - 500000000) / 10000000 = 73", d30.now.gasTap,
      { enabled: true, balanceOctas: "1234567890", dripsLeft: 73, dripsToday: 2, dailyMax: 777 });
    const hits = F.balanceHits;
    await metrics(ADMIN, "24h"); await metrics(ADMIN, "1h"); await metrics(ADMIN, "15m");
    same("E9 so du duoc dem 60 s: them ba range khong hoi lai fullnode", F.balanceHits, hits);

    // So du duoi san; khong doc duoc so du.
    await startSvc({ GAS_TAP_KEY: randomBytes(32).toString("hex"), GAS_TAP_FLOOR_OCTAS: "2000000000" });
    same("E10 so du duoi san: dripsLeft 0", (await metrics(ADMIN, "24h")).now.gasTap.dripsLeft, 0);
    await startSvc({ GAS_TAP_KEY: randomBytes(32).toString("hex") });
    F.balance = null;
    const g = (await metrics(ADMIN, "24h")).now.gasTap;
    same("E11 khong doc duoc so du: null, khong phai 0", [g.enabled, g.balanceOctas, g.dripsLeft, g.dripsToday], [true, null, null, 2]);
    F.balance = "1234567890";

    // Diem 30d gop theo ngay Viet Nam tu cac o luu.
    const bucket = (at, requests) => `INSERT INTO metrics_15m VALUES ('${at}', ${requests}, 0, 0, 0, '{${requests},0,0,0,0,0,0,0,0,0,0,0}', 1, 0, 0)`;
    sql(`DELETE FROM metrics_15m`);
    sql(bucket(`${D}T16:45:00Z`, 3)); sql(bucket(`${D}T17:00:00Z`, 5)); sql(bucket(`${D1}T16:45:00Z`, 7));
    await startSvc();
    const p = (await metrics(ADMIN, "30d")).points.filter((x) => x.at < `${D1}T17`);
    same("E12 diem 30d: moc ngay la 17:00Z hom truoc; 16:45Z va 17:00Z thuoc hai ngay", p.map((x) => [x.at, x.requests]),
      [[isoSec(Date.parse(`${D}T00:00:00+07:00`)), 3], [isoSec(Date.parse(`${D1}T00:00:00+07:00`)), 12]]);
  },

  async F() {
    console.log("\n=== F. Loi fullnode ===");
    for (const [fail, errorExpected] of [[429, true], [503, true], [404, false]]) {
      await fresh(); await startSvc(); await staff();
      await startSvc(); // bo dem moi
      F.calls = 0; F.errors = 0;
      F.fail = fail;
      for (let i = 0; i < 4; i++) await call("GET", `/admin/check/${addrOf(Account.generate())}`, null, ADMIN.token, nextIp());
      for (let i = 0; i < 4; i++) await call("GET", `/did/by-address/${addrOf(Account.generate())}`, null, null, nextIp());
      F.fail = 0;
      const d = await metrics(ADMIN, "15m");
      check(`F ${fail}: co goi fullnode`, F.calls > 0, F.calls);
      same(`F ${fail}: chainCalls/chainErrors khop so loi goi proxy thay`, [d.totals.chainCalls, d.totals.chainErrors], [F.calls, F.errors]);
      check(`F ${fail}: ${errorExpected ? "tinh" : "KHONG tinh"} la loi`, errorExpected ? d.totals.chainErrors > 0 : d.totals.chainErrors === 0, d.totals.chainErrors);
      same(`F ${fail}: now.chain cung so`, [d.now.chain.calls, d.now.chain.errors], [d.totals.chainCalls, d.totals.chainErrors]);
    }
    await fresh(); await startSvc(); await staff();
    await startSvc();
    F.fail = 503;
    for (let i = 0; i < 4; i++) await call("GET", `/did/by-address/${addrOf(Account.generate())}`, null, null, nextIp());
    F.fail = 0;
    await stopSvc();
    const r = tableRows();
    check("F loi chuoi duoc ghi xuong bang", sum(r, "chain_errors") > 0, JSON.stringify(r));
  },

  async G() {
    console.log("\n=== G. Thieu bang, canh bao lo la, don qua 30 ngay ===");
    await fresh(); await startSvc(); await staff();
    sql(`DROP TABLE metrics_15m`);
    await startSvc();
    await traffic(HOLDER.token);
    const d = await metrics(ADMIN, "24h");
    same("G1 thieu metrics_15m: unavailable", d.status, "unavailable");
    same("G1 diem chi con phan trong bo nho", [d.totals.requests, d.points.length >= 1], [13, true]);
    check("G1 now va events van co", d.now?.db?.ok === true && d.events?.length === 7 && d.events.some((e) => e.registered >= 3), JSON.stringify(d.events));
    same("G2 15m khong doc bang nen ok", (await metrics(ADMIN, "15m")).status, "ok");
    same("G3 tat khi thieu bang: thoat 0", await stopSvc(), 0);
    check("G3 nhat ky nhac ap migration", /2026-12-24-metrics\.sql/.test(svcLog), svcLog.slice(-400));

    psql(DBN, ["-f", "-"], MIGRATION);
    const alert = (i, seen, state) => `INSERT INTO chain_alerts (contract, issuer_address, start_index, item_count, first_seen, state) VALUES ('${REAL_PKG}', 'a', ${i}, 1, now() - interval '${seen}', '${state}')`;
    sql(alert(1, "2 hours", "open")); sql(alert(2, "3 hours", "open")); sql(alert(3, "1 minute", "open")); sql(alert(4, "2 hours", "revoked"));
    sql(`INSERT INTO chain_alerts (contract, issuer_address, start_index, item_count, first_seen, state) VALUES ('0xkhac', 'a', 1, 1, now() - interval '2 hours', 'open')`);
    await startSvc();
    same("G4 openAlerts: chi canh bao mo, qua an han, cua goi nay", (await metrics(ADMIN, "24h")).now.openAlerts, 2);
    sql(`DROP TABLE chain_alerts`);
    await startSvc();
    const n = await metrics(ADMIN, "24h");
    same("G5 thieu chain_alerts: openAlerts null, phan khac van co", [n.now.openAlerts, n.status, n.now.db.ok, n.events.length], [null, "ok", true, 7]);

    await stopSvc();
    sql(`DELETE FROM metrics_15m`);
    const old = (ago) => `INSERT INTO metrics_15m VALUES (date_trunc('hour', now()) - interval '${ago}', 1, 0, 0, 0, '{1,0,0,0,0,0,0,0,0,0,0,0}', 0, 0, 0)`;
    sql(old("31 days")); sql(old("45 days")); sql(old("29 days"));
    await startSvc({ PURGE_INTERVAL_SEC: "1" });
    await until(() => sql(`SELECT count(*) FROM metrics_15m WHERE bucket_start < now() - interval '30 days'`) === "0", { timeout: 8000, every: 200 });
    same("G6 don hang qua 30 ngay, giu hang 29 ngay", sql(`SELECT string_agg(round(extract(epoch FROM now() - bucket_start) / 86400)::text, ',' ORDER BY bucket_start) FROM metrics_15m`), "29");
  },

  async H() {
    console.log("\n=== H. Khong lo IP, vi, duong dan, token ===");
    await fresh(); await startSvc(); await staff();
    const ip = "203.0.113.77";
    await call("GET", "/khong-co-tuyen-zz-bi-mat?q=tham-so-bi-mat", null, HOLDER.token, ip);
    await call("GET", `/admin/check/${HOLDER.address}`, null, ADMIN.token, ip);
    await call("GET", `/did/by-address/${HOLDER.address}`, null, null, ip);
    const secrets = [ip, "203.0.113", ROOT.address.slice(2), ADMIN.address.slice(2), HOLDER.address.slice(2), "zz-bi-mat", "tham-so-bi-mat", "/api/", "by-address", HOLDER.token, ADMIN.token, JWT];
    const leaks = (text) => secrets.filter((s) => text.toLowerCase().includes(s.toLowerCase())).map((s) => s.slice(0, 16));
    for (const range of Object.keys(RANGES)) {
      const r = await call("GET", `/admin/metrics?range=${range}`, null, ROOT.token, ip);
      same(`H ${range}: cau tra loi sach`, [r.status, leaks(r.raw)], [200, []]);
    }
    await stopSvc();
    check("H bang co du lieu", tableRows().length >= 1, table());
    same("H bang sach", leaks(table()), []);
    same("H bang chi co cot so va moc o", sql(`SELECT string_agg(column_name || ':' || data_type, ',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_name = 'metrics_15m'`),
      "bucket_start:timestamp with time zone,requests:bigint,client_errors:bigint,limited:bigint,server_errors:bigint,latency_hist:ARRAY,active_wallets:bigint,chain_calls:bigint,chain_errors:bigint");
  },

  async L() {
    console.log("\n=== L. Luoc do: migration va schema.sql ===");
    const describe = (db) => psql(db, ["-c", `SELECT column_name, data_type, udt_name, is_nullable, coalesce(column_default, ''), ordinal_position FROM information_schema.columns WHERE table_name = 'metrics_15m' ORDER BY ordinal_position`,
      "-c", `SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'metrics_15m'::regclass ORDER BY 1`,
      "-c", `SELECT indexdef FROM pg_indexes WHERE tablename = 'metrics_15m' ORDER BY 1`]);
    const m = `${DBN}_m`;
    try {
      await fresh();
      createDb(m);
      psql(m, ["-f", "-"], MIGRATION);
      psql(m, ["-f", "-"], MIGRATION);
      same("L1 migration (chay hai lan) cho cau truc giong schema.sql", describe(m), describe(DBN));
      check("L1 mo ta khong rong", describe(m).split("\n").length >= 11, describe(m));
      psql(DBN, ["-f", "-"], MIGRATION);
      psql(DBN, ["-f", "-"], MIGRATION);
      same("L2 ap migration len CSDL da co bang: khong loi, khong doi", describe(DBN), describe(m));
    } finally { dropDb(m); }
  },
};

const want = process.argv.length > 2 ? process.argv.slice(2) : Object.keys(PHASES);
try {
  chain = await startFakeChain({ port: 0, contract: REAL_PKG, root: ROOT_ADDR });
  upstream = chain.base.replace(/\/v1$/, "");
  await new Promise((r, e) => { proxy.once("error", e); proxy.listen(0, "127.0.0.1", r); });
  execFileSync("go", ["build", "-o", BIN, "./cmd/server"], { cwd: GO_DIR, env: { ...process.env, GOFLAGS: "-mod=mod" }, stdio: ["ignore", "inherit", "inherit"] });
  for (const k of want) {
    try { await PHASES[k](); }
    catch (e) { check(`pha ${k} chay het khong ngoai le`, false, String(e?.stack ?? e).split("\n").slice(0, 4).join(" | ")); }
    F.fail = 0;
  }
} finally {
  await stopSvc();
  chain?.close?.(); proxy.close(); proxy.closeAllConnections?.();
  try { dropDb(DBN); } catch { /* de lai */ }
  rmSync(work, { recursive: true, force: true });
}
const bad = rows.filter((r) => !r.ok).length;
console.log(`\nGiam sat: ${rows.length - bad}/${rows.length} dat`);
process.exit(bad || !rows.length ? 1 : 0);
