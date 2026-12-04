// BUOC 08 (vong 98): do LAP LAI cac loai giao dich ma 01-round chi chay moi luot mot lan hoac khong chay:
//   authority::renew_issuer, vc_anchor::reissue, status_list::suspend/reinstate ca lo theo k in {1,4,16,64}.
//
//   cd frontend && N=12 ../backend/node_modules/.bin/tsx ../scripts/live-eval/08-extra-tx.mjs
//
// Don vi cap MOI (x2-<stamp>-issuer): bank nap FUND, dang ky DID, admin approve_issuer, neo cac lo de lay chi so (anchor_batch k=1,4,16,64
// va mot lo k=N lam chi so cu cho reissue), roi lap N lan: renew_issuer (admin), suspend+reinstate moi k (admin), reissue (issuer).
// Cuoi cung admin revoke_issuer (khong de lai vai tro song). Goc Merkle la 32 byte ngau nhien (chi do gas).
// Ghi: eval-live/<ngay>/extra/extra-tx-${process.env.RUN ?? "run"}.json (hang giao dich + thong ke n, trung vi, Q1, Q3, CV). Khong dung root.
import { mkdirSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as L from "./lib.mjs";
import { MOD, OUT } from "./config.mjs";
import { median, quantile } from "./stats.mjs";

const N = Number(process.env.N ?? 12);
const FUND = BigInt(process.env.FUND_OCTAS ?? 20_000_000);
const MAX_SPEND = BigInt(process.env.MAX_SPEND_OCTAS ?? 30_000_000); // 0,3 MOVE (bank + admin)
const KS = [1, 4, 16, 64];
const bank = L.walletNamed("bank", { create: false });
const admin = L.walletNamed("admin", { create: false });
if (!bank || !admin) throw new Error("can vi bank va admin (00-prepare.mjs)");
if (!(await L.view(`${MOD.auth}::is_active_admin`, [admin.address]))?.[0]) throw new Error("admin khong con quyen");
const bank0 = await L.balance(bank.address), admin0 = await L.balance(admin.address);
if (admin0 < 20_000_000n) throw new Error("admin < 0,2 MOVE: nap them (topup)");
const rows = [];
const T = async (name, w, fn, args, k = null, maxGas = 100_000) => {
  const t = await L.submit(w, fn, args, { maxGas });
  const row = { name, k, ok: t.ok, gas: t.gas, ms: Math.round(t.ms), msPost: Math.round(t.msPost), hash: t.hash, vm: t.vm, sender: w.address, fn: fn.split("::").slice(1).join("::") };
  rows.push(row);
  console.log(`${t.ok ? "TX  " : "TXERR"} ${name} gas=${t.gas} ms=${row.ms}${t.ok ? "" : " vm=" + t.vm}`);
  if (!t.ok) throw new Error(`${name}: ${t.vm}`);
  const spent = (bank0 - (await L.balance(bank.address))) + (admin0 - (await L.balance(admin.address)));
  if (spent > MAX_SPEND) throw new Error("vuot tran chi " + spent);
  return t;
};

const name = `x2-${L.stamp()}-issuer`;
const w = L.walletNamed(name);
console.log("issuer moi", name, w.address);
await T("bank_transfer(issuer)", bank, "0x1::aptos_account::transfer", [w.address, String(FUND)], null, 20_000);
const reg = await L.registerDidFast(w);
rows.push({ name: "register_did", k: null, ok: reg.tx.ok, gas: reg.tx.gas, ms: Math.round(reg.tx.ms), msPost: Math.round(reg.tx.msPost), hash: reg.tx.hash, vm: reg.tx.vm, sender: w.address, fn: "did_registry::register_did" });
if (!reg.tx.ok) throw new Error("register_did: " + reg.tx.vm);
await T("approve_issuer", admin, `${MOD.auth}::approve_issuer`, [w.address, "7", "0x", "0x", String(Math.floor(Date.now() / 1000) + 3_600)], null, 50_000); // renew_issuer can han khac 0 va chi duoc keo dai (> han cu)
if (!(await L.view(`${MOD.auth}::is_active_issuer`, [w.address]))?.[0]) throw new Error("issuer moi khong active");

let next = 0;
const take = (k) => { const ix = Array.from({ length: k }, (_, i) => next + i); next += k; return ix; };
const root = () => "0x" + randomBytes(32).toString("hex");
const lots = {};
for (const k of KS) { lots[k] = take(k); await T(`anchor_batch(${k})`, w, `${MOD.anchor}::anchor_batch`, [root(), "1", lots[k].map(String)], k, 600_000); await L.sleep(300); }
const oldIdx = take(N); // chi so cu cho reissue
await T(`anchor_batch(${N}) lo chi so cu`, w, `${MOD.anchor}::anchor_batch`, [root(), "1", oldIdx.map(String)], N, 600_000);

const R = (s) => L.utf8Hex(s);
const now = Math.floor(Date.now() / 1000);
for (let i = 0; i < N; i++) {
  await T("authority::renew_issuer", admin, `${MOD.auth}::renew_issuer`, [w.address, String(now + 7200 + 60 * i)], null, 50_000);
  for (const k of KS) {
    await T(`status_list::suspend(${k})`, admin, `${MOD.sl}::suspend`, [w.address, lots[k].map(String), R("do thu: tam ngung lap")], k, 300_000);
    await T(`status_list::reinstate(${k})`, admin, `${MOD.sl}::reinstate`, [w.address, lots[k].map(String), R("do thu: mo lai lap")], k, 300_000);
  }
  const newIdx = take(1)[0];
  await T("vc_anchor::reissue", w, `${MOD.anchor}::reissue`, [root(), "1", String(newIdx), w.address, String(oldIdx[i])], 1, 100_000);
  await L.sleep(300);
}
const rv = [w.address, R("do thu: thu hoi don vi tam")];
await T("authority::revoke_issuer", admin, `${MOD.auth}::revoke_issuer`, rv, null, 100_000);

const cv = (xs) => { const m = xs.reduce((a, b) => a + b, 0) / xs.length; return m === 0 ? 0 : Math.sqrt(xs.reduce((a, b) => a + (b - m) ** 2, 0) / (xs.length - 1 || 1)) / m; };
const st = (xs) => ({ n: xs.length, median: median(xs), q1: quantile(xs, 0.25), q3: quantile(xs, 0.75), iqr: quantile(xs, 0.75) - quantile(xs, 0.25), min: Math.min(...xs), max: Math.max(...xs), cv: cv(xs) });
const groups = {};
for (const r of rows.filter((r) => r.ok)) (groups[r.name] ||= []).push(r);
const stats = Object.fromEntries(Object.entries(groups).map(([k, g]) => [k, { gas: st(g.map((r) => r.gas)), ms: st(g.map((r) => r.ms)) }]));
const bank1 = await L.balance(bank.address), admin1 = await L.balance(admin.address);
mkdirSync(`${OUT}/extra`, { recursive: true });
writeFileSync(`${OUT}/extra/extra-tx-${process.env.RUN ?? "run"}.json`, JSON.stringify({ generatedAt: new Date().toISOString(), N, issuer: w.address, rows, stats, bank: [String(bank0), String(bank1)], admin: [String(admin0), String(admin1)] }, null, 1));
for (const [k, v] of Object.entries(stats)) console.log(k.padEnd(34), "n", v.gas.n, "gas p50", v.gas.median, "IQR", v.gas.iqr, "CV", v.gas.cv.toFixed(3), "| ms p50", v.ms.median, "CV", v.ms.cv.toFixed(2));
console.log(`tx=${rows.length} bank ${Number(bank0) / 1e8} -> ${Number(bank1) / 1e8}; admin ${Number(admin0) / 1e8} -> ${Number(admin1) / 1e8}; node429=${L.nodeStats.n429}`);
