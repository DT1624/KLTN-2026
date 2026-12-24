// Gia lap nhieu nguoi dung cung luc tren dich vu Go that, voi HAN MUC MAC DINH va cau hinh giong production:
// may ao gioi han CPU/RAM nhu Render free (0,1 CPU, 512 MB), DB_POOL_MAX=5, TRUST_PROXY_HOPS=3, fullnode gia tre 150 ms.
// CSDL rieng (tao moi, xoa khi xong). Khong dung toi production, khong gui giao dich that.
//
//   cd tests && DB_PASSWORD=... node tools/load-users.mjs [N=100] [CPUS=0.1] [SECS=40] [MODE=ip-rieng,chung-ip] [CHAIN_CONC=3] [OUT=tep.json]
//
// Hai kieu mang: "ip-rieng" (moi nguoi mot IP) va "chung-ip" (ca N nguoi sau mot IP, nhu wifi cua truong).
// Moi kieu: (1) don dap: N nguoi mo trang va dang nhap trong 2 giay; (2) dung deu: moi nguoi lam mot viec roi nghi 1-4 giay.
import { Account } from "@aptos-labs/ts-sdk";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes, randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { startFakeChain, REAL_PKG } from "../fakes/fake-chain-v3.mjs";
import { addrOf, canonical, plainVp, registerDidOnChain, sha3 } from "../lib/v3svc.mjs";
import { fakeShareBlob } from "../lib/envelope.mjs";

const opt = Object.fromEntries(process.argv.slice(2).map((a) => a.split("=")));
const N = Number(opt.N ?? 100), CPUS = opt.CPUS ?? "0.1", SECS = Number(opt.SECS ?? 40);
const DBN = "vnu_trust_test_tai", PG = process.env.PG_CONTAINER ?? "vnu_trust_postgres", DB_USER = process.env.DB_USER ?? "vnu_trust";
const PORT = 4197, API = `http://127.0.0.1:${PORT}/api`, BOX = "vnu_trust_tai";
const at = (p) => fileURLToPath(new URL(p, import.meta.url));
const psql = (db, args, input) => execFileSync("docker", ["exec", "-i", PG, "psql", "-U", DB_USER, "-d", db, "-v", "ON_ERROR_STOP=1", "-qAt", ...args], { input, stdio: ["pipe", "pipe", "pipe"] }).toString().trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pct = (xs, p) => (xs.length ? [...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor(p * xs.length))] : null);
const pick = (xs) => xs[Math.floor(Math.random() * xs.length)];

const work = mkdtempSync(join(tmpdir(), "tai-"));
const chainStat = { calls: 0 };
let chain, proxy, exit = 0;
const report = { at: new Date().toISOString(), n: N, cpus: CPUS, secs: SECS, modes: {} };
function cleanup() {
  try { execFileSync("docker", ["rm", "-f", BOX], { stdio: "ignore" }); } catch { /* chua co */ }
  try { psql("postgres", ["-c", `DROP DATABASE IF EXISTS ${DBN} WITH (FORCE)`]); } catch (e) { console.error("khong xoa duoc CSDL:", e.message); }
  rmSync(work, { recursive: true, force: true });
}
process.on("SIGINT", () => { cleanup(); process.exit(130); });

let sink = [];
async function call(u, method, path, body, name = path) {
  const t = performance.now(); let status = 0, data = null;
  try {
    const r = await fetch(API + path, { method, signal: AbortSignal.timeout(30000), body: body ? JSON.stringify(body) : undefined,
      headers: { ...(body ? { "content-type": "application/json" } : {}), ...(u.token ? { authorization: "Bearer " + u.token } : {}), "x-forwarded-for": `${u.ip}, 172.70.0.1, 10.30.0.1` } });
    const text = await r.text(); status = r.status; try { data = JSON.parse(text); } catch { data = text; }
  } catch { status = 0; }
  sink.push({ name: `${method} ${name}`, ms: performance.now() - t, status });
  return { status, data: data?.data ?? data };
}
async function login(u) {
  const ch = await call(u, "POST", "/auth/challenge", { address: u.address });
  if (ch.status !== 200) return false;
  const vf = await call(u, "POST", "/auth/verify", { address: u.address, nonce: ch.data.nonce, signature: u.acct.sign(new TextEncoder().encode(ch.data.message)).toString() });
  u.token = vf.data?.token; return !!u.token;
}
const open = (u) => Promise.all([call(u, "GET", "/health"), call(u, "GET", "/stats")]);
/** Mot vi moi lan dau mo ung dung: dang ky, dang nhap, tai trang van bang. */
async function arrive(u) {
  await open(u);
  await call(u, "POST", "/entities/register", { address: u.address, publicKeyHex: u.acct.publicKey.toString(), did: u.did, label: "Nguoi dung thu" });
  if (!(await login(u))) return;
  await Promise.all([call(u, "GET", "/auth/me"), call(u, "GET", "/authority/root"), call(u, "GET", "/inbox/marks")]);
}
const shares = [];
const JOBS = {
  holder: [
    (u) => Promise.all([call(u, "GET", "/inbox/scan?after=0&limit=100", null, "/inbox/scan"), call(u, "GET", "/holder/shares"), call(u, "GET", "/auth/me")]),
    (u) => call(u, "GET", `/did/resolve?did=${encodeURIComponent(u.did)}`, null, "/did/resolve"),
    async (u) => {
      if (u.shared) return call(u, "GET", "/holder/shares");
      u.shared = true; const vp = plainVp(u.did, [{ id: randomUUID() }]);
      const r = await call(u, "POST", "/holder/presentations", { vpId: `urn:uuid:${randomUUID()}`, blob: fakeShareBlob(), vpHash: sha3(vp), proofValue: u.acct.sign(new TextEncoder().encode(canonical(vp))).toString() });
      if (r.data?.share?.token) shares.push(r.data.share.token);
    },
  ],
  verifier: [
    async (u) => { if (shares.length) await call(u, "GET", `/verify/share/${pick(shares)}`, null, "/verify/share/{ma}"); const o = pick(users); await call(u, "GET", `/did/by-address/${o.address}`, null, "/did/by-address"); },
    (u) => call(u, "GET", `/lookup?q=${encodeURIComponent(pick(users).address)}`, null, "/lookup"),
    (u) => call(u, "GET", "/verify/history"),
    (u) => open(u),
  ],
  staff: [(u) => call(u, "GET", "/admin/metrics?range=15m", null, "/admin/metrics"), (u) => call(u, "GET", "/admin/overview"), (u) => call(u, "GET", "/admin/chain-alerts")],
};
let users = [];
function summarize(rows, secs) {
  const by = {}; for (const r of rows) (by[r.name] ??= []).push(r);
  const line = (rs) => { const ok = rs.filter((r) => r.status >= 200 && r.status < 400).map((r) => r.ms), c = (f) => rs.filter(f).length;
    return { n: rs.length, p50: pct(ok, 0.5), p95: pct(ok, 0.95), max: ok.length ? Math.max(...ok) : null, s429: c((r) => r.status === 429), s4xx: c((r) => r.status >= 400 && r.status < 500 && r.status !== 429), s5xx: c((r) => r.status >= 500), net: c((r) => r.status === 0) }; };
  return { rps: rows.length / secs, all: line(rows), routes: Object.fromEntries(Object.entries(by).map(([k, v]) => [k, line(v)]).sort((a, b) => (b[1].p95 ?? 0) - (a[1].p95 ?? 0))) };
}
const f = (x) => (x === null ? "-" : Math.round(x)).toString().padStart(6);
function print(title, s, top = 6) {
  const row = (k, a) => console.log(`  ${k.padEnd(32)} ${String(a.n).padStart(5)} yc  p50 ${f(a.p50)}  p95 ${f(a.p95)}  max ${f(a.max)} ms  429:${a.s429} 4xx:${a.s4xx} 5xx:${a.s5xx} mat:${a.net}`);
  console.log(`-- ${title}: ${s.rps.toFixed(1)} yc/s`); row("TAT CA", s.all);
  for (const [k, a] of Object.entries(s.routes)) if (top-- > 0 || a.s429 || a.s4xx || a.s5xx || a.net) row(k, a);
}
/** Bo dem that cua cgroup (docker stats mot nhip cho 0%): CPU da dung, so chu ky bi ham vi cham tran, RAM. */
const usage = () => {
  const t = execFileSync("docker", ["exec", BOX, "sh", "-c", "cat /sys/fs/cgroup/cpu.stat /sys/fs/cgroup/memory.current"], { encoding: "utf8" });
  const v = (k) => Number(t.match(new RegExp(`^${k} (\\d+)`, "m"))?.[1] ?? NaN);
  return { cpuMs: v("usage_usec") / 1000, throttled: v("nr_throttled"), periods: v("nr_periods"), memMB: Number(t.trim().split("\n").at(-1)) / 1048576 };
};
const used = (a, b, secs) => `CPU ${((b.cpuMs - a.cpuMs) / secs / 1000).toFixed(3)}/${CPUS} loi, bi ham ${b.throttled - a.throttled}/${b.periods - a.periods} chu ky, RAM ${b.memMB.toFixed(0)} MB`;

async function boot(root) {
  try { execFileSync("docker", ["rm", "-f", BOX], { stdio: "ignore" }); } catch { /* chua co */ }
  psql("postgres", ["-c", `DROP DATABASE IF EXISTS ${DBN} WITH (FORCE)`, "-c", `CREATE DATABASE ${DBN}`]);
  psql(DBN, ["-f", "-"], readFileSync(at("../../db/schema.sql"), "utf8"));
  const env = { PORT, DB_HOST: "127.0.0.1", DB_PORT: process.env.DB_PORT ?? "5432", DB_NAME: DBN, DB_USER, JWT_SECRET: randomBytes(48).toString("hex"), CONTRACT_ADDRESS: REAL_PKG, VERIFY_ONCHAIN: "true",
    CHAIN_FULLNODE: `http://127.0.0.1:${proxy.address().port}/v1`, IPFS_PROVIDER: "mock", PINATA_JWT: "", TRUST_PROXY_HOPS: "3", CHAIN_WATCH_INTERVAL_SEC: "0", DB_POOL_MAX: "5", GOMEMLIMIT: "400MiB", ...(opt.CHAIN_CONC ? { PUBLIC_CHAIN_CONCURRENCY: opt.CHAIN_CONC } : {}) };
  // Mat khau CSDL truyen qua moi truong, khong hien tren dong lenh.
  execFileSync("docker", ["run", "-d", "--name", BOX, "--network", "host", "--cpus", CPUS, "--memory", "512m", "-v", `${work}:/w:ro`, "-w", "/tmp", "-e", "DB_PASSWORD",
    ...Object.entries(env).flatMap(([k, v]) => ["-e", `${k}=${v}`]), "--entrypoint", "/w/srv", "postgres:16-alpine"], { stdio: ["ignore", "ignore", "inherit"] });
  for (let i = 0; ; i++) {
    try { if ((await fetch(`${API}/health`)).ok) return; } catch { /* chua len */ }
    if (i > 120) throw new Error("dich vu khong len: " + execFileSync("docker", ["logs", "--tail", "20", BOX], { encoding: "utf8" }));
    await sleep(500);
  }
}

try {
  execFileSync("go", ["build", "-o", join(work, "srv"), "./cmd/server"], { cwd: at("../../backend-go/"), env: { ...process.env, CGO_ENABLED: "0", GOFLAGS: "-mod=mod" }, stdio: "inherit" });
  const root = Account.generate();
  chain = await startFakeChain({ root: addrOf(root) });
  proxy = http.createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    chainStat.calls++; await sleep(150);
    const r = await fetch(chain.url.replace(/\/v1\/?$/, "") + req.url, { method: req.method, headers: { "content-type": req.headers["content-type"] ?? "application/json" }, body: chunks.length ? Buffer.concat(chunks) : undefined });
    res.writeHead(r.status, { "content-type": "application/json" }); res.end(await r.text());
  });
  await new Promise((ok) => proxy.listen(0, "127.0.0.1", ok));

  for (const mode of (opt.MODE ?? "ip-rieng,chung-ip").split(",")) {
    await boot(); shares.length = 0; chainStat.calls = 0;
    users = Array.from({ length: N }, (_, i) => {
      const acct = i === 0 ? root : Account.generate(), address = addrOf(acct);
      if (i % 2 === 1) registerDidOnChain(chain, address);
      return { acct, address, did: `did:vnu:${address}`, ip: mode === "chung-ip" ? "113.23.1.1" : `100.64.${i >> 8}.${i & 255}`, role: i < 1 ? "staff" : i < N * 0.6 ? "holder" : "verifier" };
    });
    sink = []; let t = performance.now(), u0 = usage();
    await Promise.all(users.map(async (u) => { await sleep(Math.random() * 2000); await arrive(u); u.ready = performance.now() - t; }));
    const burstSecs = (performance.now() - t) / 1000, burst = summarize(sink, burstSecs), inside = users.filter((u) => u.token).length;
    const mem1 = used(u0, usage(), burstSecs);
    print(`[${mode}] don dap (${mem1}): ${N} nguoi vao trong 2 giay, ${inside}/${N} dang nhap duoc, nguoi cuoi xong sau ${burstSecs.toFixed(1)} s`, burst);
    sink = []; t = performance.now(); u0 = usage();
    await Promise.all(users.map(async (u) => { while (performance.now() - t < SECS * 1000) { await sleep(1000 + Math.random() * 3000); await pick(JOBS[u.role])(u); } }));
    const mem = used(u0, usage(), (performance.now() - t) / 1000);
    const steady = summarize(sink, (performance.now() - t) / 1000);
    print(`[${mode}] dung deu ${SECS} s (${mem}; ${chainStat.calls} loi goi chuoi)`, steady);
    report.modes[mode] = { inside, burstSecs, burst, steady, use: { burst: mem1, steady: mem }, chainCalls: chainStat.calls };
    if (inside < N || burst.all.s5xx || steady.all.s5xx || burst.all.net || steady.all.net || burst.all.s429 || steady.all.s429) exit = 1;
  }
  if (opt.OUT) writeFileSync(opt.OUT, JSON.stringify(report, null, 1));
  console.log(exit ? "CO VAN DE: xem 429/5xx/mat o tren" : "ON: khong 429, khong 5xx, moi nguoi vao duoc");
} catch (e) { exit = 2; console.error(e); } finally { cleanup(); await chain?.close?.(); proxy?.close(); }
process.exit(exit);
