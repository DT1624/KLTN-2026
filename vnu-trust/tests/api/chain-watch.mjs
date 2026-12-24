// PROFILE: offline
// Tu phat hien lo la (docs/API.md "Phat hien lo la"; A1): khoa don vi cap bi lo thi lo duoc neo thang len chuoi, khong qua
// dich vu. Bo nay TU BAT dich vu Go rieng (nghiem ngat, fullnode gia co trang thai) tren CSDL rieng <DB_NAME>_cw, nen khong dung
// dich vu cua profile; profile chi de co Postgres. Moi lan can mot luot quet xac dinh: khoi dong lai voi chu ky 3600 s (quet dung
// MOT lan luc khoi dong). Phan chu ky nen kiem rieng voi chu ky 1 s.
//
//   cd tests && DB_NAME=vnu_trust_test DB_PASSWORD=... node api/chain-watch.mjs      (khong can dich vu nao dang chay)
import { Account } from "@aptos-labs/ts-sdk";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { setInterval as every } from "node:timers/promises";
import { startFakeChain, norm, REAL_PKG } from "../fakes/fake-chain-v3.mjs";
import { rnd, makeCall, errOf, addrOf, newActor } from "../lib/v3svc.mjs";
import { buildBatch, anchorBody } from "../lib/batch-builder.mjs";
import { guardBases } from "../lib/guard.mjs";
// Bo nay khong goi API_BASE (tu bat dich vu tren cong rieng); van tu choi khi moi truong dang tro vao backend dev.
guardBases(["API_BASE"], { required: false });

const BASE_DB = process.env.DB_NAME ?? "vnu_trust_test";
if (!/^vnu_trust_(test|mut)[a-z0-9_]*$/.test(BASE_DB)) { console.error(`tu choi chay: DB_NAME=${BASE_DB} khong phai CSDL kiem thu`); process.exit(2); }
const DBN = `${BASE_DB}_cw`, DBM = `${BASE_DB}_cwm`; // CSDL rieng cua bo (xoa duoc bang, dem loi goi chinh xac)
const PG = process.env.PG_CONTAINER ?? "vnu_trust_postgres";
const DB_USER = process.env.DB_USER ?? "vnu_trust";
const PORT = 4197 + Number(process.env.MUT_PORT_OFFSET ?? 0);
const API = `http://localhost:${PORT}/api`;
const GO_DIR = fileURLToPath(new URL("../../backend-go/", import.meta.url));
const SCHEMA = readFileSync(new URL("../../db/schema.sql", import.meta.url), "utf8");
const MIGRATION = readFileSync(new URL("../../db/migrations/2026-12-24-chain-alerts.sql", import.meta.url), "utf8");

const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok: !!ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok ? "" : `  -> ${String(detail).slice(0, 400)}`}`);
};
/** Cho theo DIEU KIEN: tra true ngay khi cond() dung, false neu qua `timeout` ma chua dung. */
async function until(cond, { timeout, step = 100 }) {
  const end = performance.now() + timeout;
  for await (const _ of every(step)) {
    if (await cond()) return true;
    if (performance.now() >= end) return false;
  }
}

function psql(db, args, input) {
  return execFileSync("docker", ["exec", "-i", PG, "psql", "-U", DB_USER, "-d", db, "-v", "ON_ERROR_STOP=1", "-qAt", ...args],
    { input, stdio: ["pipe", "pipe", "pipe"] }).toString().trim();
}
const sql = (q) => psql(DBN, ["-c", q]);
const apply = (db, text) => psql(db, ["-f", "-"], text);
const recreate = (db) => { psql("postgres", ["-c", `DROP DATABASE IF EXISTS ${db} WITH (FORCE)`, "-c", `CREATE DATABASE ${db}`]); };

// ---------- tien trinh dich vu ----------
const work = mkdtempSync(join(tmpdir(), "chain-watch-"));
const BIN = join(work, "srv");
const JWT = randomBytes(48).toString("hex");
let svc = null, svcLog = "";
async function stopSvc() {
  if (!svc || svc.exitCode !== null || svc.signalCode !== null) { svc = null; return; }
  const gone = once(svc, "exit", { signal: AbortSignal.timeout(4000) });
  svc.kill("SIGTERM");
  // Phai cho tien trinh cu thoat HAN: con song thi no giu cong, /health cua no lam tuong dich vu moi da len.
  try { await gone; } catch { const dead = once(svc, "exit"); svc.kill("SIGKILL"); await dead; }
  svc = null;
}
async function startSvc(chain, { interval = 3600, grace = 0, verify = true } = {}) {
  await stopSvc();
  // Moi truong SACH (khong ke thua .env cua may, khong khoa API fullnode that); cwd la thu muc tam nen dich vu khong doc .env nao.
  const keep = Object.fromEntries(["PATH", "HOME", "DB_HOST", "DB_PORT", "DB_PASSWORD"].filter((k) => process.env[k] !== undefined).map((k) => [k, process.env[k]]));
  const env = { ...keep, PORT: String(PORT), DB_NAME: DBN, DB_USER, JWT_SECRET: JWT, CONTRACT_ADDRESS: REAL_PKG, VERIFY_ONCHAIN: String(verify),
    CHAIN_FULLNODE: chain.base, IPFS_PROVIDER: "mock", PINATA_JWT: "", LOG_LEVEL: "warn", RATE_LIMIT_PER_MIN: "100000", AUTH_RATE_LIMIT_PER_MIN: "5000",
    AUTH_ADDR_RATE_PER_MIN: "0", WALLET_RATE_PER_MIN: "0", WRITE_RATE_PER_MIN: "0", ITEMS_RATE_PER_MIN: "0",
    CHAIN_WATCH_INTERVAL_SEC: String(interval), CHAIN_WATCH_GRACE_SEC: String(grace) };
  // /health chi tra "co ai nghe o cong": cong con tien trinh khac (luot chay khac, dich vu mo coi) thi dich vu moi khong bind duoc
  // ma vong cho van tuong da len, roi cac loi goi sau hong kho hieu. Kiem cong trong TRUOC khi bat.
  const healthy = () => fetch(`${API}/health`).then((r) => r.ok, () => false);
  if (await healthy()) throw new Error(`cong ${PORT} dang co tien trinh khac nghe: khong bat dich vu chong len`);
  svcLog = "";
  const p = spawn(BIN, [], { cwd: work, env, stdio: ["ignore", "pipe", "pipe"] });
  p.stdout.on("data", (d) => (svcLog += d)); p.stderr.on("data", (d) => (svcLog += d));
  svc = p;
  let up = false;
  await until(async () => p.exitCode !== null || (up = await healthy()), { timeout: 10000 });
  if (!up) throw new Error(`dich vu khong len: ${svcLog.slice(-600)}`);
}
const watchRow = () => {
  const l = sql("SELECT scanned_at::text || '|' || ok || '|' || batch_count FROM chain_watch");
  if (!l) return null;
  const [at, ok, bc] = l.split("|");
  return { at, ok: ok === "true", batchCount: Number(bc) };
};
/** Cho toi khi co luot quet moi (scanned_at doi so voi `before`). */
async function scanned(before, ms = 40000) {
  let w = null;
  if (await until(() => (w = watchRow()) !== null && w.at !== before?.at, { timeout: ms })) return w;
  throw new Error(`khong thay luot quet moi sau ${ms} ms; log dich vu: ${svcLog.slice(-600)}`);
}
// Dong ho WSL co luc bi lui ~1,5 s (CLAUDE.md bai hoc 35): voi an han 0, hang vua ghi co the co first_seen > now() va bi an.
// Cho toi khi moi hang con mo da cu hon khoang lui theo dong ho CSDL roi moi doc danh sach.
async function settled() {
  const young = () => Number(sql("SELECT count(*) FROM chain_alerts WHERE state = 'open' AND first_seen > now() - interval '2 seconds'"));
  if (!(await until(() => young() === 0, { timeout: 20000, step: 250 }))) throw new Error("hang canh bao khong on dinh sau 20 s");
}
/** Khoi dong lai => DUNG MOT luot quet. Tra { w, calls } (calls = loi goi chuoi cua rieng luot do). */
async function scan(chain, o = {}) {
  await stopSvc();
  const before = watchRow();
  chain.resetCalls();
  await startSvc(chain, o);
  const w = await scanned(before);
  const calls = Object.fromEntries(chain.state.calls); // chup TRUOC khi cho: chi cua rieng luot quet
  await settled();
  return { w, calls };
}

async function main() {
  console.log("\n=== Luoc do va migration ===");
  recreate(DBN); recreate(DBM);
  let e1 = "";
  try { apply(DBN, SCHEMA); apply(DBN, SCHEMA); } catch (e) { e1 = String(e.stderr ?? e.message); }
  check("db/schema.sql ap HAI lan khong loi", e1 === "", e1);
  let e2 = "";
  try { apply(DBM, MIGRATION); apply(DBM, MIGRATION); } catch (e) { e2 = String(e.stderr ?? e.message); }
  check("migration 2026-12-24-chain-alerts.sql ap HAI lan khong loi", e2 === "", e2);
  let e3 = "";
  try { apply(DBN, MIGRATION); } catch (e) { e3 = String(e.stderr ?? e.message); }
  check("migration ap len CSDL da co luoc do day du khong loi", e3 === "", e3);
  const shape = (db) => psql(db, ["-c", `SELECT table_name, column_name, data_type, is_nullable, coalesce(column_default,'') FROM information_schema.columns WHERE table_name IN ('chain_alerts','chain_watch') ORDER BY 1,2`,
    "-c", `SELECT conrelid::regclass::text, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid::regclass::text IN ('chain_alerts','chain_watch') ORDER BY 1,2`,
    "-c", `SELECT indexdef FROM pg_indexes WHERE tablename IN ('chain_alerts','chain_watch') ORDER BY 1`]);
  const sm = shape(DBM), ss = shape(DBN);
  check("hai ban (migration va schema.sql) giong het: cot, rang buoc, chi muc", sm === ss && /chain_alerts/.test(sm) && /idx_chain_alerts_issuer/.test(sm) && /UNIQUE \(contract, issuer_address, start_index\)/.test(sm), `${sm}\n---\n${ss}`);

  try { execFileSync("go", ["build", "-o", BIN, "./cmd/server"], { cwd: GO_DIR, env: { ...process.env, GOFLAGS: "-mod=mod" }, stdio: ["ignore", "pipe", "pipe"] }); }
  catch (e) { check("(build) [build failed] dung duoc ban build dich vu", false, String(e.stderr ?? e.message)); return; }

  // ---------- chuoi gia + vai tro ----------
  const R0 = Account.generate(), R0A = addrOf(R0);
  const chain = await startFakeChain({ contract: REAL_PKG, root: R0A });
  try { await scenario(chain, R0A); }
  catch (e) { e.svcState = svc ? `exit=${svc.exitCode} signal=${svc.signalCode}` : "khong chay"; throw e; } // chup truoc khi stopSvc
  finally { await stopSvc(); await chain.close(); }
}

async function scenario(chain, R0A) {
  const call = makeCall(API);
  const tx = (s, fn, args) => { const h = chain.tx(s, fn, args); const t = chain.txs.get(h); if (!t.success) throw new Error(`giao dich gia that bai: ${fn} ${t.vm_status}`); return h; };
  await startSvc(chain, { interval: 3600 });
  await scanned(null);
  const issuerOf = (label) => newActor(call, chain, { label, before: (a) => tx(R0A, "authority::approve_issuer", [a, "1", "0x", "0x", "0"]) });
  const AD = await newActor(call, chain, { label: "CW Quan tri", before: (a) => tx(R0A, "authority::grant_admin", [a]) });
  const A = await issuerOf("CW Don vi A"), B = await issuerOf("CW Don vi B"), C = await issuerOf("CW Don vi C");
  const H = await newActor(call, chain, { label: "CW Nguoi hoc" });
  const ROLES = 4; // AD + A + B + C (root khong nam trong danh sach vai tro)

  const nextOf = (who) => chain.world.lists.get(norm(who.address))?.next_index ?? 0;
  const admin = () => call("GET", "/admin/chain-alerts", null, AD.token);
  const mine = (who) => call("GET", "/issuer/chain-alerts", null, who.token);
  const items = (r) => r.data?.data?.items ?? [];
  const status = (r) => r.data?.data?.status;
  const brief = (l) => JSON.stringify(l.map((x) => [x.issuerAddress.slice(2, 8), x.start, x.count, x.root?.slice(0, 10) ?? null]));
  const has = (list, who, start, count, root) => list.some((x) => x.issuerAddress === norm(who.address) && x.start === start && x.count === count && x.root === root);
  const stateOf = (who, start) => sql(`SELECT state || ':' || (resolved_at IS NOT NULL) FROM chain_alerts WHERE issuer_address = '${norm(who.address)}' AND start_index = ${start}`);
  const alertCount = () => Number(sql("SELECT count(*) FROM chain_alerts"));

  /** Neo THANG tren chuoi (khong qua dich vu): goc ngau nhien, dung dai ke tiep. */
  const rogue = (who, count) => { const root = rnd(), start = nextOf(who); return { root, start, count, tx: tx(who.address, "vc_anchor::anchor_batch", [root, "1", String(start), String(count)]) }; };
  /** Lo that co ho so: neo tren chuoi; register() dang ky voi dich vu sau (bat ky luc nao). */
  const prepare = (who, n) => {
    const start = nextOf(who);
    const b = buildBatch(API, who, H, Array.from({ length: n }, (_, i) => start + i));
    const h = tx(who.address, "vc_anchor::anchor_batch", [b.root, "1", String(start), String(n)]);
    return { b, start, root: b.root, register: async () => { const r = await call("POST", "/issuer/batches", anchorBody(b, h), who.token); if (r.status !== 201) throw new Error(`dang ky lo ${r.status} ${errOf(r)}`); return r; } };
  };
  const issue = async (who, n) => { const p = prepare(who, n); await p.register(); return p; };

  console.log("\n=== Trang thai quet ===");
  let r = await admin();
  check("chua co gi: 200, status ok, items [], scannedAt co gia tri", r.status === 200 && status(r) === "ok" && JSON.stringify(items(r)) === "[]" && !Number.isNaN(Date.parse(r.data.data.scannedAt)), JSON.stringify(r.data));
  sql("DELETE FROM chain_watch");
  r = await admin();
  check("chua quet lan nao: never_scanned, scannedAt null", status(r) === "never_scanned" && r.data.data.scannedAt === null, JSON.stringify(r.data));
  await scan(chain);
  sql("UPDATE chain_watch SET scanned_at = now() - interval '4 hours'");
  r = await admin();
  check("luot cuoi qua 3 chu ky (chu ky 1 gio, quet 4 gio truoc): stale", status(r) === "stale", JSON.stringify(r.data));

  console.log("\n=== Lo binh thuong, so loi goi chuoi ===");
  const a1 = await issue(A, 2); await issue(A, 1); await issue(A, 3); const b1 = await issue(B, 2);
  let s = await scan(chain);
  r = await admin();
  check("lo cap dung quy trinh: khong canh bao, khong hang chain_alerts, batch_count = 4", status(r) === "ok" && items(r).length === 0 && alertCount() === 0 && s.w.ok && s.w.batchCount === 4, `${JSON.stringify(r.data)} rows=${alertCount()} ${JSON.stringify(s.w)}`);
  r = await mine(B);
  check("tuyen don vi: indexedRoots chi gom lo cua chinh minh {root, anchoredAt}", r.status === 200 && JSON.stringify((r.data.data.indexedRoots ?? []).map((x) => x.root)) === JSON.stringify([b1.root]) && !Number.isNaN(Date.parse(r.data.data.indexedRoots[0].anchoredAt)) && items(r).length === 0, JSON.stringify(r.data));
  s = await scan(chain);
  check("batch_count khong doi, khong canh bao mo: ca luot chi 1 loi goi (get_overview)", JSON.stringify(s.calls) === '{"get_overview":1}' && s.w.ok, JSON.stringify(s.calls));
  await issue(A, 1);
  s = await scan(chain);
  const after5 = s.calls.next_index;
  for (let i = 0; i < 4; i++) await issue(A, 1);
  s = await scan(chain);
  check(`batch_count doi: next_index = SO DON VI (${ROLES}), khong theo so lo (5 lo roi 9 lo)`, after5 === ROLES && s.calls.next_index === ROLES && !s.calls.account && !s.calls.account_transactions && s.w.batchCount === 9, `5 lo: ${after5}; 9 lo: ${JSON.stringify(s.calls)}`);

  console.log("\n=== Lo la neo thang tren chuoi ===");
  const x = rogue(B, 3);
  s = await scan(chain);
  r = await admin();
  const it = items(r)[0] ?? {};
  check("neo thang: dung MOT canh bao cua don vi B voi start/count/goc/giao dich", items(r).length === 1 && has(items(r), B, x.start, 3, x.root) && it.txHash === x.tx, `${brief(items(r))} cho [B, ${x.start}, 3, ${x.root.slice(0, 10)}] status=${status(r)}`);
  check("canh bao du truong: nhan don vi, anchoredAt, firstSeen; khong lo truong noi bo",
    it.issuerLabel === "CW Don vi B" && !Number.isNaN(Date.parse(it.anchoredAt)) && !Number.isNaN(Date.parse(it.firstSeen)) && JSON.stringify(Object.keys(it).sort()) === '["anchoredAt","count","firstSeen","issuerAddress","issuerLabel","root","start","txHash"]', JSON.stringify(it));
  check("tim giao dich: doc sequence_number roi lich su cua DUNG don vi do (1 + 1 loi goi)", s.calls.account === 1 && s.calls.account_transactions === 1, JSON.stringify(s.calls));
  r = await mine(B);
  check("don vi B thay canh bao cua minh, khong co issuerLabel", r.status === 200 && has(items(r), B, x.start, 3, x.root) && !("issuerLabel" in (items(r)[0] ?? { issuerLabel: 1 })), JSON.stringify(r.data));
  r = await mine(A);
  check("don vi A KHONG thay canh bao cua don vi B", r.status === 200 && status(r) === "ok" && items(r).length === 0, brief(items(r)));
  s = await scan(chain);
  check("con canh bao mo: batch_count khong doi van quet day du; hang da co goc khong doc lai lich su", s.calls.next_index === ROLES && !s.calls.account && !s.calls.account_transactions, JSON.stringify(s.calls));
  sql(`INSERT INTO chain_alerts (contract, issuer_address, start_index, item_count, state, first_seen) VALUES ('0x${"de".repeat(32)}', '${norm(B.address)}', 900, 1, 'open', now() - interval '1 day')`);
  r = await admin();
  check("canh bao cua GOI KHAC khong hien", items(r).length === 1, brief(items(r)));
  sql(`DELETE FROM chain_alerts WHERE start_index = 900`);

  console.log("\n=== Quyen va tham so ===");
  r = await call("GET", "/admin/chain-alerts", null, H.token);
  check("nguoi thuong goi tuyen quan tri: 403", r.status === 403, `${r.status} ${errOf(r)}`);
  r = await call("GET", "/issuer/chain-alerts", null, H.token);
  check("nguoi thuong goi tuyen don vi: 403", r.status === 403, `${r.status} ${errOf(r)}`);
  r = await call("GET", "/admin/chain-alerts", null, A.token);
  check("don vi cap goi tuyen quan tri: 403", r.status === 403, `${r.status} ${errOf(r)}`);
  r = await call("GET", "/admin/chain-alerts"); const r401 = await call("GET", "/issuer/chain-alerts");
  check("khong dang nhap: 401 ca hai tuyen", r.status === 401 && r401.status === 401, `${r.status} ${r401.status}`);
  r = await call("GET", "/admin/chain-alerts?x=1", null, AD.token);
  check("tham so la tren tuyen quan tri: 400 'Tham số không được nhận: x'", r.status === 400 && errOf(r) === "Tham số không được nhận: x", `${r.status} ${errOf(r)}`);
  r = await call("GET", `/issuer/chain-alerts?issuer=${B.address}`, null, A.token);
  check("don vi khong chon duoc dia chi khac: ?issuer => 400", r.status === 400 && errOf(r) === "Tham số không được nhận: issuer", `${r.status} ${errOf(r)}`);
  r = await call("GET", "/admin/chain-alerts?x=1", null, H.token);
  check("quyen kiem TRUOC tham so: nguoi thuong + tham so la => 403", r.status === 403, `${r.status} ${errOf(r)}`);

  console.log("\n=== An han va dang ky muon ===");
  const late = prepare(C, 2);
  await scan(chain, { grace: 3600 });
  r = await admin(); const rc = await mine(C);
  check("trong an han: hang da ghi (open) nhung KHONG hien o tuyen quan tri lan don vi", stateOf(C, late.start) === "open:false" && status(r) === "ok" && items(r).length === 0 && items(rc).length === 0, `${stateOf(C, late.start)} admin=${brief(items(r))} issuer=${brief(items(rc))}`);
  await late.register();
  await scan(chain, { grace: 3600 });
  check("dang ky muon trong an han: hang chuyen indexed, chua tung hien", stateOf(C, late.start) === "indexed:true", stateOf(C, late.start));
  r = await admin();
  check("dang ky muon: bo an han cung khong con hien", items(r).length === 0, brief(items(r)));
  sql(`UPDATE chain_alerts SET first_seen = now() - interval '2 hours' WHERE issuer_address = '${norm(B.address)}' AND start_index = ${x.start}`);
  await scan(chain, { grace: 3600 });
  r = await admin();
  check("qua an han tinh tu lan dau thay (quet lai khong dat lai first_seen): hien", items(r).length === 1 && has(items(r), B, x.start, 3, x.root), brief(items(r)));

  const reported = prepare(C, 2);
  await scan(chain);
  r = await admin();
  check("lo chua dang ky (an han 0): bi bao", has(items(r), C, reported.start, 2, reported.root), brief(items(r)));
  await reported.register();
  await scan(chain);
  r = await admin();
  check("dang ky sau khi da bao: canh bao bien mat, hang = indexed", !items(r).some((v) => v.root === reported.root) && items(r).length === 1 && stateOf(C, reported.start) === "indexed:true", `${brief(items(r))} ${stateOf(C, reported.start)}`);

  console.log("\n=== Cap lai la, khoang trong nhieu lo, khong tim duoc giao dich ===");
  const nr = rnd(), ri = nextOf(A);
  const rtx = tx(A.address, "vc_anchor::reissue", [nr, "1", String(ri), A.address, String(a1.start)]);
  await scan(chain);
  r = await mine(A);
  check("cap lai (reissue) thang tren chuoi: bao dung chi so moi, goc moi, giao dich", items(r).length === 1 && has(items(r), A, ri, 1, nr) && items(r)[0].txHash === rtx, `${brief(items(r))} cho ${ri}`);
  const c1 = rogue(C, 2), c2 = rogue(C, 3);
  await scan(chain);
  r = await mine(C);
  check("mot khoang trong gom hai lo: hai canh bao rieng, moi cai dung goc va giao dich", items(r).length === 2 && has(items(r), C, c1.start, 2, c1.root) && has(items(r), C, c2.start, 3, c2.root) && items(r).every((v) => v.txHash === (v.start === c1.start ? c1.tx : c2.tx)), brief(items(r)));
  const gapStart = nextOf(A);
  chain.world.lists.get(norm(A.address)).next_index += 2; // chi so da dung ma khong co giao dich neo nao tim duoc
  chain.world.roots.set(rnd(), { issuer: norm(A.address), vc_type: 1, start: gapStart, count: 2, anchored_at: chain.world.now, revoked: false, revoked_at: 0, revoked_by: norm("0x0"), reason: 0 });
  await scan(chain);
  r = await mine(A);
  const unk = items(r).find((v) => v.start === gapStart) ?? {};
  check("khong tim duoc giao dich: van bao dai, root/txHash/anchoredAt = null", unk.count === 2 && unk.root === null && unk.txHash === null && unk.anchoredAt === null, JSON.stringify(items(r)));

  console.log("\n=== Lo la bi thu hoi ===");
  tx(R0A, "vc_anchor::revoke_root", [x.root, 1]);
  s = await scan(chain);
  r = await mine(B);
  check("lo bi thu hoi tren chuoi: roi khoi danh sach, hang = revoked (giu lai)", items(r).length === 0 && stateOf(B, x.start) === "revoked:true" && s.calls.get_batch_status === 1, `${brief(items(r))} ${stateOf(B, x.start)} ${JSON.stringify(s.calls)}`);
  s = await scan(chain);
  r = await mine(B);
  check("quet lai: hang revoked van revoked", items(r).length === 0 && stateOf(B, x.start) === "revoked:true", stateOf(B, x.start));

  console.log("\n=== Luot quet loi giua chung ===");
  const good = await admin();
  const before = brief(items(good)), stored = watchRow().batchCount;
  const y = rogue(B, 1);
  const dbState = () => sql("SELECT issuer_address, start_index, item_count, state FROM chain_alerts ORDER BY 1,2");
  const keep = dbState();
  const broken = async (label, inject, undo) => {
    inject();
    const s2 = await scan(chain);
    const r2 = await admin();
    undo();
    check(`${label}: status failed (khong phai ok), canh bao cu con nguyen, lo moi chua ghi, batch_count giu ${stored}`,
      status(r2) === "failed" && !s2.w.ok && brief(items(r2)) === before && dbState() === keep && s2.w.batchCount === stored,
      `status=${status(r2)} ${brief(items(r2))} w=${JSON.stringify(s2.w)} calls=${JSON.stringify(s2.calls)}`);
  };
  const http500 = (n) => broken(`fullnode 500 o ${n}`, () => chain.state.failHttp.add(n), () => chain.state.failHttp.delete(n));
  const r429 = (n) => broken(`fullnode 429 o ${n}`, () => chain.setRateLimit(n, { left: 1000, status: 429 }), () => chain.state.rl.delete(n));
  await http500("get_overview");
  await http500("next_index");
  await r429("next_index");
  await http500("account");
  await r429("account_transactions");
  await http500("get_batch_status");
  s = await scan(chain);
  r = await admin();
  check("chuoi tro lai: status ok, lo moi neo luc loi duoc phat hien (khong bi bo qua)", status(r) === "ok" && s.w.ok && has(items(r), B, y.start, 1, y.root) && items(r).length === JSON.parse(before).length + 1, `${status(r)} ${brief(items(r))}`);

  console.log("\n=== Quet nen theo chu ky (1 s) ===");
  await startSvc(chain, { interval: 1 });
  let w = await scanned(watchRow());
  const z = rogue(A, 2);
  await until(async () => has(items(r = await admin()), A, z.start, 2, z.root), { timeout: 15000 });
  check("lo la neo luc dich vu dang chay duoc phat hien o luot sau, khong can khoi dong lai", has(items(r), A, z.start, 2, z.root) && status(r) === "ok", brief(items(r)));
  w = await scanned(watchRow()); const w2 = await scanned(w);
  check("scannedAt tien theo tung chu ky", w2.at !== w.at && w2.ok, `${w.at} -> ${w2.at}`);

  console.log("\n=== Tat quet, khong noi chuoi ===");
  await startSvc(chain, { interval: 0 });
  chain.resetCalls();
  // khang dinh PHU DINH: trong cua so 1,2 s khong co loi goi chuoi nao cua luot quet
  await until(() => chain.state.calls.has("get_overview"), { timeout: 1200 });
  const idle = Object.fromEntries(chain.state.calls);
  r = await admin();
  check("CHAIN_WATCH_INTERVAL_SEC=0: offline, items [], scannedAt null du CSDL con hang; khong loi goi quet", r.status === 200 && status(r) === "offline" && items(r).length === 0 && r.data.data.scannedAt === null && alertCount() > 0 && !idle.get_overview && !idle.next_index, `${JSON.stringify(r.data).slice(0, 200)} ${JSON.stringify(idle)}`);
  r = await mine(A);
  check("tat quet: tuyen don vi van tra indexedRoots", status(r) === "offline" && (r.data.data.indexedRoots ?? []).length > 0, JSON.stringify(r.data).slice(0, 200));
  await startSvc(chain, { interval: 1, verify: false });
  chain.resetCalls();
  await until(() => chain.state.calls.size > 0, { timeout: 1500 });
  r = await call("GET", "/issuer/chain-alerts", null, A.token);
  check("VERIFY_ONCHAIN=false: offline, khong goi chuoi", status(r) === "offline" && items(r).length === 0 && chain.state.calls.size === 0, `${r.status} ${JSON.stringify(r.data).slice(0, 160)} ${JSON.stringify([...chain.state.calls])}`);

  console.log("\n=== Thieu bang (chua ap migration) ===");
  await startSvc(chain, { interval: 1 });
  await scanned(watchRow());
  sql("DROP TABLE chain_alerts, chain_watch");
  const failedScans = () => svcLog.split("quét lô lạ không thành công").length - 1;
  check("thieu bang: moi nhip quet ghi canh bao roi song tiep (>= 2 nhip)", await until(() => failedScans() >= 2, { timeout: 15000 }), svcLog.slice(-400));
  r = await admin();
  check("bang bi bo khi dang chay: 200 unavailable, items [], scannedAt null", r.status === 200 && status(r) === "unavailable" && JSON.stringify(items(r)) === "[]" && r.data.data.scannedAt === null, `${r.status} ${JSON.stringify(r.data).slice(0, 200)}`);
  const h = await call("GET", "/health"), n = await call("GET", "/issuer/status-list/next", null, A.token);
  check("dich vu van song va tuyen khac van chay", svc.exitCode === null && h.status === 200 && n.status === 200, `exit=${svc.exitCode} ${h.status} ${n.status}`);
  await startSvc(chain, { interval: 1 });
  check("khoi dong khi chua co bang: luot quet dau loi nhung dich vu khong sap", await until(() => failedScans() >= 1, { timeout: 15000 }), svcLog.slice(-400));
  r = await mine(A);
  check("khoi dong khi chua co bang: len duoc, tuyen don vi unavailable kem indexedRoots", status(r) === "unavailable" && (r.data.data.indexedRoots ?? []).length > 0, `${r.status} ${JSON.stringify(r.data).slice(0, 200)}`);
  apply(DBN, MIGRATION);
  await scanned(null);
  await settled();
  r = await admin();
  check("ap migration khi dang chay: luot sau tu quet lai, status ok, lo la hien lai", status(r) === "ok" && has(items(r), A, z.start, 2, z.root), `${status(r)} ${brief(items(r))}`);
}

try { await main(); }
catch (e) {
  // "fetch failed" don thuan khong noi gi: in nguyen nhan mang va tinh trang tien trinh dich vu.
  const net = e.cause ? `[${e.cause.code ?? e.cause.message}] ` : "";
  const proc = e.svcState ? `[dich vu luc loi: ${e.svcState}] ` : "";
  check("kich ban chay het", false, `${net}${proc}${e.stack ?? e.message}\n${svcLog.slice(-200)}`);
}
finally {
  await stopSvc();
  for (const db of [DBN, DBM]) { try { psql("postgres", ["-c", `DROP DATABASE IF EXISTS ${db} WITH (FORCE)`]); } catch (e) { console.log(`khong xoa duoc ${db}: ${e.message}`); } }
  rmSync(work, { recursive: true, force: true });
}
const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` + (failed.length ? `  — ${failed.length} FAIL` : "  — phat hien lo la dung dac ta"));
process.exit(failed.length ? 1 : 0);
