// Phan ra phi giao dich tren chuoi cho cac lan do (raw/round-*.json). CHI GET fullnode cong khai, tuan tu.
// Dung: EVAL_DATE=2026-12-01 [ROUNDS=7-11] node eval/live/fee-breakdown.mjs
// Nhieu ngay: EVAL_DATES=2026-11-30,2026-12-01 (gop n, ghi them fee-breakdown-all.json o ngay cuoi).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const NODE = process.env.FEE_NODE || "https://testnet.movementnetwork.xyz/v1";
const PAUSE = Number(process.env.FEE_PAUSE_MS || 250);
const dates = (process.env.EVAL_DATES || process.env.EVAL_DATE || "2026-12-01").split(",");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function get(p) {
  for (let k = 0; k < 8; k++) {
    let res;
    try { res = await fetch(NODE + p, { signal: AbortSignal.timeout(30_000) }); }
    catch (e) { if (k === 7) throw e; await sleep(1000 * 2 ** k); continue; }
    if (res.status === 429 || res.status >= 500) {
      const ra = Number(res.headers.get("retry-after"));
      await sleep(Number.isFinite(ra) && ra > 0 ? Math.min(ra * 1000, 20000) : Math.min(1000 * 2 ** k, 20000));
      continue;
    }
    if (!res.ok) throw new Error(`fullnode ${res.status} ${p}`);
    return res.json();
  }
  throw new Error("het lan thu " + p);
}

function roundsOf(date) {
  const dir = path.join(ROOT, "eval", "results", date, "raw");
  let files = fs.readdirSync(dir).filter((f) => /^round-\d+\.json$/.test(f));
  files.sort((a, b) => parseInt(a.slice(6)) - parseInt(b.slice(6)));
  const sel = process.env.ROUNDS;
  if (sel) { const [a, b] = sel.split("-").map(Number); files = files.filter((f) => { const n = parseInt(f.slice(6)); return n >= a && n <= (b ?? a); }); }
  return files.map((f) => ({ round: parseInt(f.slice(6)), data: JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")), date }));
}

const FEE = "0x1::transaction_fee::FeeStatement";
function purposeOf(fn) {
  if (/::vc_anchor::anchor_batch$/.test(fn)) return "used";
  if (/::status_list::revoke$/.test(fn)) return "revoked";
  if (/::status_list::suspend$/.test(fn)) return "suspended";
  if (/::status_list::reinstate$/.test(fn)) return "suspended";
  return null;
}
const isIdx = (a) => Array.isArray(a) && a.length && a.every((x) => /^\d+$/.test(String(x)));

function parse(rec, tx, round, date) {
  const fnFull = tx.payload?.function || "";
  const fn = fnFull.split("::").slice(-2).join("::");
  const fs_ = (tx.events || []).find((e) => e.type === FEE)?.data || {};
  const ch = tx.changes || [];
  const writes = { resource: 0, table: 0, del: 0, total: ch.length };
  for (const c of ch) {
    if (c.type === "write_resource") writes.resource++;
    else if (c.type === "write_table_item") writes.table++;
    else if (/^delete/.test(c.type)) writes.del++;
  }
  let indices = null, issuer = null;
  const ev = (tx.events || []).find((e) => /::VCBatchAnchoredEvent$/.test(e.type) || /::StatusChangedEvent$/.test(e.type));
  if (ev) {
    issuer = ev.data.issuer ?? (/StatusChanged/.test(ev.type) ? tx.payload.arguments[0] : null);
    indices = ev.data.indices || ev.data.changed || null;
  }
  if (!indices) indices = (tx.payload?.arguments || []).find(isIdx) || null;
  if (!issuer && purposeOf(fnFull)) issuer = (tx.payload?.arguments || [])[0] || tx.sender;
  return {
    round, date, name: rec.name, fn, k: rec.k ?? (indices ? indices.length : null), hash: rec.hash,
    version: Number(tx.version), success: !!tx.success, gas_used: Number(tx.gas_used), gas_unit_price: Number(tx.gas_unit_price),
    exec: Number(fs_.execution_gas_units ?? NaN), io: Number(fs_.io_gas_units ?? NaN),
    storage_octas: Number(fs_.storage_fee_octas ?? NaN), refund_octas: Number(fs_.storage_fee_refund_octas ?? NaN),
    total: Number(fs_.total_charge_gas_units ?? NaN), writes,
    _indices: indices ? indices.map(Number) : null, _issuer: issuer, _purpose: purposeOf(fnFull),
  };
}

// ---- thong ke
const med = (a) => { const s = [...a].sort((x, y) => x - y); const n = s.length; return n ? (n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2) : null; };
function ols(X, y) { // X: n x p (co cot hang so tu them), tra {coef, r2, n}
  const n = y.length, p = X[0].length + 1;
  const A = Array.from({ length: p }, () => new Array(p + 1).fill(0));
  const rows = X.map((r) => [1, ...r]);
  for (let i = 0; i < n; i++) for (let a = 0; a < p; a++) { for (let b = 0; b < p; b++) A[a][b] += rows[i][a] * rows[i][b]; A[a][p] += rows[i][a] * y[i]; }
  for (let c = 0; c < p; c++) {
    let m = c; for (let r = c + 1; r < p; r++) if (Math.abs(A[r][c]) > Math.abs(A[m][c])) m = r;
    if (Math.abs(A[m][c]) < 1e-9) return { n, error: "suy bien (cot phu thuoc tuyen tinh)" };
    [A[c], A[m]] = [A[m], A[c]];
    for (let r = 0; r < p; r++) if (r !== c) { const f = A[r][c] / A[c][c]; for (let q = c; q <= p; q++) A[r][q] -= f * A[c][q]; }
  }
  const coef = A.map((r, i) => r[p] / r[i]);
  const my = y.reduce((s, v) => s + v, 0) / n;
  let ssr = 0, sst = 0;
  rows.forEach((r, i) => { const f = r.reduce((s, v, j) => s + v * coef[j], 0); ssr += (y[i] - f) ** 2; sst += (y[i] - my) ** 2; });
  return { n, coef, r2: sst === 0 ? null : 1 - ssr / sst };
}

async function main() {
  const recs = [];
  for (const d of dates) for (const r of roundsOf(d)) for (const t of r.data.tx) if (t.hash) recs.push({ rec: t, round: r.round, date: d });
  console.log(`${recs.length} giao dich can lay (${dates.join(",")})`);
  const rows = [];
  let i = 0;
  for (const { rec, round, date } of recs) {
    const tx = await get(`/transactions/by_hash/${rec.hash}`);
    rows.push(parse(rec, tx, round, date));
    if (++i % 20 === 0) console.log(`  ${i}/${recs.length}`);
    await sleep(PAUSE);
  }
  rows.sort((a, b) => a.version - b.version);
  // chunk moi: theo (issuer, purpose), theo thu tu version
  const seen = new Map(), issuers = new Set();
  for (const r of rows) {
    r.chunksTouched = null; r.chunksNew = null; r.firstForIssuer = null;
    if (!r._purpose || !r._issuer || !r._indices) continue;
    r.firstForIssuer = !issuers.has(r._issuer); issuers.add(r._issuer);
    const key = r._issuer + "|" + r._purpose;
    if (!seen.has(key)) seen.set(key, new Set());
    const S = seen.get(key);
    const ch = new Set(r._indices.map((x) => x >> 11));
    r.chunksTouched = ch.size;
    r.chunksNew = [...ch].filter((c) => !S.has(c)).length;
    if (r.success) ch.forEach((c) => S.add(c));
  }
  // kiem cheo
  const mism = [];
  for (const r of rows) {
    const calc = r.exec + r.io + Math.ceil(r.storage_octas / 100);
    r.crossCheck = { calc, diff: r.total - calc };
    if (r.total !== calc) mism.push({ hash: r.hash, fn: r.fn, k: r.k, total: r.total, calc, diff: r.total - calc });
  }
  const diffHist = {}; for (const r of rows) diffHist[r.crossCheck.diff] = (diffHist[r.crossCheck.diff] || 0) + 1;
  const out = rows.map(({ _indices, _issuer, _purpose, ...r }) => ({ ...r, issuer: _issuer }));
  // tong hop
  const groups = {};
  for (const r of out) { const key = `${r.fn}|${r.k ?? "-"}`; (groups[key] ||= []).push(r); }
  const comp = ["gas_used", "exec", "io", "storage_octas", "refund_octas", "total", "chunksNew"];
  const byFnK = Object.entries(groups).map(([key, g]) => {
    const [fn, k] = key.split("|");
    const o = { fn, k: k === "-" ? null : Number(k), n: g.length };
    for (const c of comp) { const v = g.map((x) => x[c]).filter((x) => x != null && !Number.isNaN(x)); o[c] = v.length ? { p50: med(v), min: Math.min(...v), max: Math.max(...v) } : null; }
    return o;
  }).sort((a, b) => a.fn.localeCompare(b.fn) || (a.k ?? 0) - (b.k ?? 0));
  const reg = (name, sel, xs, ykey) => {
    const g = out.filter((r) => sel(r) && r.success && r[ykey] != null && xs.every((f) => f.get(r) != null));
    if (g.length < xs.length + 2) return { name, n: g.length, error: "khong du mau" };
    return { name, y: ykey, x: ["const", ...xs.map((f) => f.name)], ...ols(g.map((r) => xs.map((f) => f.get(r))), g.map((r) => r[ykey])) };
  };
  const cN = { name: "chunksNew", get: (r) => r.chunksNew }, fF = { name: "firstForIssuer", get: (r) => (r.firstForIssuer == null ? null : +r.firstForIssuer) }, kk = { name: "k", get: (r) => r.k };
  const isA = (r) => r.fn === "vc_anchor::anchor_batch", isR = (r) => r.fn === "status_list::revoke";
  const regressions = [
    reg("anchor_batch: storage_octas ~ chunksNew", isA, [cN], "storage_octas"),
    reg("anchor_batch: storage_octas ~ chunksNew + firstForIssuer", isA, [cN, fF], "storage_octas"),
    reg("revoke: storage_octas ~ chunksNew", isR, [cN], "storage_octas"),
    reg("revoke: storage_octas ~ chunksNew + firstForIssuer", isR, [cN, fF], "storage_octas"),
    reg("anchor_batch: exec ~ k", isA, [kk], "exec"),
    reg("revoke: exec ~ k", isR, [kk], "exec"),
  ];
  const result = { generatedAt: new Date().toISOString(), dates, node: NODE, n: out.length, crossCheck: { formula: "total == exec + io + ceil(storage_octas/100)", mismatches: mism.length, diffHistogram: diffHist, detail: mism }, byFnK, regressions, rows: out };
  const lastDir = path.join(ROOT, "eval", "results", dates[dates.length - 1]);
  const file = path.join(lastDir, dates.length > 1 ? "fee-breakdown-all.json" : "fee-breakdown.json");
  fs.writeFileSync(file, JSON.stringify(result, null, 1));
  console.log("ghi", file);
  console.log("\nfn | k | n | exec p50 | io p50 | storage p50 (min-max) | total p50 | chunksNew p50");
  for (const g of byFnK) console.log(`${g.fn} | ${g.k ?? "-"} | ${g.n} | ${g.exec?.p50} | ${g.io?.p50} | ${g.storage_octas?.p50} (${g.storage_octas?.min}-${g.storage_octas?.max}) | ${g.total?.p50} | ${g.chunksNew?.p50 ?? "-"}`);
  console.log("\nHoi quy:"); for (const r of regressions) console.log(JSON.stringify(r));
  console.log("histogram do lech total-calc:", JSON.stringify(diffHist));
  console.log(`\nKiem cheo total==exec+io+ceil(storage/100): ${mism.length}/${out.length} khong khop`, mism.length ? JSON.stringify(mism.slice(0, 10)) : "");
  const bad = out.filter((r) => !r.success); if (bad.length) console.log("tx that bai:", bad.map((r) => r.hash));
}
main().catch((e) => { console.error(e); process.exit(1); });
