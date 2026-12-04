// BUOC 09 (vong 98): bang giao dich DAY DU cua dot do (hash, ham, nguoi gui, gas, success) + so du truoc/sau + tong gas.
//
//   EVAL_DATE=2026-12-04 LIVE_HOME=... CONTRACT_ADDRESS=0x... node scripts/live-eval/09-txtable.mjs
//
// Nguon: moi tai khoan trong wallets.json (chi dung DIA CHI, khong doc/in khoa) + tai khoan root (cac giao dich tu SINCE tro di)
// + mot so ma bam ghi tay trong EXTRA_HASHES (phan tach bang dau phay). CHI GET fullnode cong khai, tuan tu, co thu lai 429.
// Loc: giao dich cua goi CONTRACT_ADDRESS hoac 0x1::aptos_account::transfer, thoi diem >= SINCE (mac dinh 2026-12-04T04:00:00Z).
// Ghi: eval-live/<ngay>/tx-table.json, tx-table.md, gas-total.json
import { readFileSync, writeFileSync } from "node:fs";
import { OUT, CFG, HOME } from "./config.mjs";

const NODE = CFG.NODE, PKG = CFG.PKG;
const SINCE = Date.parse(process.env.SINCE ?? "2026-12-04T04:00:00Z") * 1000; // micro giay
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function get(p) {
  for (let k = 0; k < 8; k++) {
    let r;
    try { r = await fetch(NODE + p, { signal: AbortSignal.timeout(30_000) }); } catch { await sleep(1500 * (k + 1)); continue; }
    if (r.status === 429 || r.status >= 500) { await sleep(Math.min(2000 * (k + 1), 15000)); continue; }
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(`fullnode ${r.status} ${p}`);
    return r.json();
  }
  throw new Error("het lan thu " + p);
}
const wallets = Object.entries(JSON.parse(readFileSync(`${HOME}/wallets.json`, "utf8"))).map(([name, v]) => ({ name, address: v.address })); // CHI dia chi
const accounts = [...wallets, { name: "ROOT(deployer)", address: CFG.ROOT }];
const rows = new Map();
const add = (t, who) => {
  if (t.type !== "user_transaction" || rows.has(t.hash)) return;
  const fn = String(t.payload?.function ?? "");
  if (!(fn.startsWith(PKG + "::") || fn === "0x1::aptos_account::transfer")) return;
  if (Number(t.timestamp) < SINCE) return;
  rows.set(t.hash, { hash: t.hash, fn: fn.replace(/^0x[0-9a-f]+::/, ""), sender: t.sender, senderName: who, gas: Number(t.gas_used), price: Number(t.gas_unit_price), success: t.success, vm: t.success ? undefined : t.vm_status, version: Number(t.version), ts: Number(t.timestamp) });
};
for (const a of accounts) {
  const acc = await get(`/accounts/${a.address}`); await sleep(120);
  if (!acc) continue;
  const seq = Number(acc.sequence_number);
  for (let start = a.name.startsWith("ROOT") ? Math.max(0, seq - 120) : 0; start < seq; start += 100) {
    const l = await get(`/accounts/${a.address}/transactions?start=${start}&limit=100`); await sleep(120);
    for (const t of l ?? []) add(t, a.name);
  }
}
for (const h of (process.env.EXTRA_HASHES ?? "").split(",").filter(Boolean)) {
  if (!rows.has(h)) { const t = await get(`/transactions/by_hash/${h}`); if (t) add(t, "(them)"); await sleep(120); }
}
const arr = [...rows.values()].sort((a, b) => a.version - b.version);
const gasOctas = arr.reduce((s, r) => s + r.gas * r.price, 0);
const bal = {};
for (const n of ["bank", "admin"]) { const w = wallets.find((x) => x.name === n); if (w) bal[n] = await get(`/accounts/${w.address}/balance/0x1::aptos_coin::AptosCoin`).catch(() => null); }
writeFileSync(`${OUT}/tx-table.json`, JSON.stringify(arr, null, 1));
const byFn = {};
for (const r of arr) { const o = (byFn[r.fn] ||= { n: 0, fail: 0, octas: 0 }); o.n++; o.octas += r.gas * r.price; if (!r.success) o.fail++; }
writeFileSync(`${OUT}/gas-total.json`, JSON.stringify({ n: arr.length, failed: arr.filter((r) => !r.success).length, gasOctas, gasMOVE: gasOctas / 1e8, byFn, firstTs: arr[0]?.ts, lastTs: arr.at(-1)?.ts }, null, 1));
let md = "| # | hash | ham | nguoi gui | gas_used | success |\n|---|---|---|---|---|---|\n";
arr.forEach((r, i) => { md += `| ${i + 1} | ${r.hash} | ${r.fn} | ${r.senderName} ${r.sender.slice(0, 10)}.. | ${r.gas} | ${r.success}${r.success ? "" : " vm=" + String(r.vm).slice(-60)} |\n`; });
writeFileSync(`${OUT}/tx-table.md`, md);
console.log(`n=${arr.length} fail=${arr.filter((r) => !r.success).length} gas=${(gasOctas / 1e8).toFixed(6)} MOVE`);
