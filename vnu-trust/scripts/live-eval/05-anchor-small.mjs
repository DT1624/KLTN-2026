// BUOC 05: neo lo NHO tren don vi cap DA CO dai bit (f=0), gui giao dich THAT bang vi cua cac luot 7-11.
//
//   cd frontend && EVAL_DATE=2026-12-01 ../backend/node_modules/.bin/tsx ../scripts/live-eval/05-anchor-small.mjs
//
// Muc dich: mo hinh gas 64 + 21,6k + 385c + 3112f thieu diem (k=1, f=0) vi moi lo k=1 da do deu la lo dau tien cua don vi.
// Bien: PLAN (mac dinh "1x10,2x3,4x3,8x2,1n2": <k>x<so lan> voi chunk co san c=0; "<k>n<so lan>" = lo mo chunk moi c=1),
//   MAX_TX (20), MAX_SPEND_OCTAS (10000000 = 0,1 MOVE), DRY=1 (chi mo phong, khong gui).
// An toan: chi dung vi issuer cua luot cu (khong dung deployer/root); mo phong truoc moi giao dich; dung khi tong chi > tran.
// Ghi: eval-live/<ngay>/extra/anchor-small.json. Goc Merkle la 32 byte ngau nhien (chi do gas, khong co ban ghi o dich vu).
import { mkdirSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as L from "./lib.mjs";
import { MOD, OUT } from "./config.mjs";
import { median, quantile } from "./stats.mjs";

const NEW = process.env.NEW_ISSUER === "1";
const MAX_TX = Number(process.env.MAX_TX ?? (NEW ? 25 : 20));
const MAX_SPEND = BigInt(process.env.MAX_SPEND_OCTAS ?? (NEW ? 15_000_000 : 10_000_000));
const FUND = BigInt(process.env.FUND_OCTAS ?? 3_000_000);
const DRY = process.env.DRY === "1";
const plan = [];
for (const part of (process.env.PLAN ?? "1x10,2x3,4x3,8x2,1n2").split(",")) {
  const m = /^(\d+)([xn])(\d+)$/.exec(part.trim());
  if (!m) throw new Error("PLAN sai: " + part);
  for (let i = 0; i < Number(m[3]); i++) plan.push({ k: Number(m[1]), newChunk: m[2] === "n" });
}
if (NEW) plan.unshift({ k: 1, newChunk: true, f: 1 }); // lo dau cua don vi moi: tao IssuerList + chunk dau (f=1, c=1)
if (plan.length > MAX_TX) throw new Error(`PLAN co ${plan.length} giao dich > MAX_TX=${MAX_TX}`);
const FEE = "0x1::transaction_fee::FeeStatement";
const model = (k, c, f) => 64 + 21.6 * k + 385 * c + 3112 * f; // (i) phuong trinh gop
const model2 = (k, c) => 398 + 18.2 * k + 65.4 * c + Math.max(0, 327 * c - 254); // (ii) cong thuc thanh phan
const fmt = (b) => (Number(b) / 1e8).toFixed(6) + " MOVE";
const bitAt = (bits, i) => (bits[i >> 3] & (0x80 >> (i & 7))) !== 0;

const bank = L.walletNamed("bank", { create: false });
if (!bank) throw new Error("chua co vi bank");
const bankBefore = await L.balance(bank.address);
if (bankBefore < 20_000_000n) throw new Error(`bank chi con ${fmt(bankBefore)} (< 0,2 MOVE)`);

// don vi: cu (mac dinh) hoac MOI (NEW_ISSUER=1, theo T1-T4 cua 01-round.mjs; cuoi cung admin revoke_issuer nhu T11)
const units = [];
let admin = null, adminBefore = 0n, newUnit = null, setup = [];
if (NEW) {
  admin = L.walletNamed("admin", { create: false });
  if (!admin) throw new Error("chua co vi admin");
  adminBefore = await L.balance(admin.address);
  if (adminBefore < 5_000_000n) throw new Error(`admin chi con ${fmt(adminBefore)}`);
  if (!(await L.view(`${MOD.auth}::is_active_admin`, [admin.address]))?.[0]) throw new Error("admin khong con quyen");
  const name = `x1-${L.stamp()}-issuer`;
  const w = L.walletNamed(name); // luu khoa NGAY truoc khi nap tien
  const regArgs = () => { const doc = L.didDocOf(w); return [L.utf8Hex(w.did), L.utf8Hex(L.fakeCid()), L.sha3_256Hex(doc)]; };
  console.log(`issuer moi ${name} ${w.address}`);
  // mo phong ca chuoi truoc khi nap: approve_issuer can DID cua issuer nen chi mo phong duoc register/approve sau khi co DID; o day mo phong buoc dau.
  if (DRY) {
    console.log("DRY: se (1) bank->issuer", fmt(FUND), "(2) register_did (3) admin approve_issuer (4) plan", plan.length, "giao dich (5) admin revoke_issuer");
    console.log("DRY: so du bank", fmt(bankBefore), "admin", fmt(adminBefore), "- khong gui gi, dung.");
    mkdirSync(`${OUT}/extra`, { recursive: true });
    writeFileSync(`${OUT}/extra/anchor-small-dry.json`, JSON.stringify({ dry: true, newIssuer: name, address: w.address, plan, bankBefore: String(bankBefore), adminBefore: String(adminBefore) }, null, 1));
    process.exit(0);
  }
  const rec = (label, t) => { setup.push({ step: label, hash: t.hash, ok: t.ok, gas: t.gas, vm: t.vm }); console.log(`setup ${label} ok=${t.ok} gas=${t.gas} ${t.hash}`); if (!t.ok) throw new Error(`${label}: ${t.vm}`); };
  rec("bank_transfer(issuer)", await L.fundFrom(bank, w, FUND));
  const rs = await L.simulate(w, `${MOD.did}::register_did`, regArgs());
  if (!rs.ok) throw new Error("mo phong register_did: " + rs.vm);
  rec("register_did", (await L.registerDidFast(w)).tx);
  const as = await L.simulate(admin, `${MOD.auth}::approve_issuer`, [w.address, "7", "0x", "0x", "0"]);
  if (!as.ok) throw new Error("mo phong approve_issuer: " + as.vm);
  rec("approve_issuer", await L.submit(admin, `${MOD.auth}::approve_issuer`, [w.address, "7", "0x", "0x", "0"], { maxGas: 50_000 }));
  if (!(await L.view(`${MOD.auth}::is_active_issuer`, [w.address]))?.[0]) throw new Error("issuer moi khong active sau approve");
  newUnit = w;
  units.push({ name, w, used: new Uint8Array(16384), chunks: new Array(64).fill(false), bal: await L.balance(w.address), next: new Map() });
} else {
const cands = L.listWallets().filter((w) => /^r(7|8|9|10|11)-\d+-issuer$/.test(w.name)).sort((a, b) => parseInt(a.name.slice(1)) - parseInt(b.name.slice(1)));
for (const c of cands) {
  const w = L.walletNamed(c.name, { create: false });
  const active = (await L.view(`${MOD.auth}::is_active_issuer`, [w.address]))?.[0];
  const meta = await L.view(`${MOD.sl}::get_list_meta`, [w.address]);
  const hasList = meta?.[0] === true;
  const used = hasList ? L.parseStatusListHex((await L.view(`${MOD.sl}::get_status_list`, [w.address, 2]))?.[0]) : null;
  const bal = await L.balance(w.address);
  console.log(`${c.name} ${w.address} active=${active} hasList=${hasList} usedCount=${meta?.[1]} bal=${fmt(bal)}`);
  if (active === true && hasList && used) {
    const chunks = [];
    for (let ch = 0; ch < 64; ch++) chunks.push(used.subarray(ch * 256, ch * 256 + 256).some((b) => b !== 0));
    units.push({ name: c.name, w, used, chunks, bal, next: new Map() });
  }
}
}
if (!units.length) { console.log("KHONG don vi cu nao con quyen/dai bit: dung."); process.exit(2); }

/** Chon k chi so tu do tang dan: newChunk=false -> trong chunk da co du lieu; true -> chunk con trong (tao chunk moi). */
function pick(u, k, newChunk) {
  const want = (ch) => (newChunk ? !u.chunks[ch] : u.chunks[ch]);
  for (let ch = 0; ch < 64; ch++) {
    if (!want(ch)) continue;
    const out = [];
    for (let i = ch * 2048; i < (ch + 1) * 2048 && out.length < k; i++) if (!bitAt(u.used, i) && !(u.taken?.has(i))) out.push(i);
    if (out.length === k) return { indices: out, chunk: ch };
  }
  return null;
}

const rows = [];
let spent = 0n, stop = null;
for (let n = 0; n < plan.length; n++) {
  const { k, newChunk } = plan[n]; const f = plan[n].f ?? 0;
  const u = units[n % units.length];
  const sel = pick(u, k, newChunk);
  if (!sel) { stop = `khong chon duoc ${k} chi so (newChunk=${newChunk}) cho ${u.name}`; break; }
  const args = ["0x" + randomBytes(32).toString("hex"), "1", sel.indices.map(String)];
  const fn = `${MOD.anchor}::anchor_batch`;
  const sim = await L.simulate(u.w, fn, args);
  if (!sim.ok) { stop = `mo phong that bai ${u.name} k=${k}: ${sim.vm}`; break; }
  const spentAll = NEW ? (bankBefore - (await L.balance(bank.address))) + (adminBefore - (await L.balance(admin.address))) : spent;
  if (spentAll + BigInt(sim.gas) * 100n * 2n > MAX_SPEND) { stop = "sap vuot tran chi"; break; }
  const balB = await L.balance(u.w.address);
  let t = null, txj = null;
  if (!DRY) {
    t = await L.submit(u.w, fn, args, { maxGas: 20_000 });
    txj = await L.txByHash(t.hash);
  }
  const balA = DRY ? balB : await L.balance(u.w.address);
  const cost = balB - balA; spent += cost;
  const fs = (txj?.events ?? []).find((e) => e.type === FEE)?.data ?? {};
  const c = newChunk ? 1 : 0;
  const row = {
    n: n + 1, unit: u.name, issuer: u.w.address, k, f, c, chunk: sel.chunk, indices: sel.indices, simGas: sim.gas,
    hash: t?.hash ?? null, success: t ? t.ok : null, vm: t?.vm ?? null, version: t ? Number(t.version) : null,
    gas_used: t?.gas ?? null, gas_unit_price: txj ? Number(txj.gas_unit_price) : null,
    exec: Number(fs.execution_gas_units ?? NaN), io: Number(fs.io_gas_units ?? NaN),
    storage_octas: Number(fs.storage_fee_octas ?? NaN), refund_octas: Number(fs.storage_fee_refund_octas ?? NaN),
    total_charge_gas_units: Number(fs.total_charge_gas_units ?? NaN),
    modelGas: model(k, c, f), model2Gas: model2(k, c), costOctas: String(cost), balBefore: String(balB), balAfter: String(balA),
  };
  rows.push(row);
  console.log(`#${row.n} k=${k} c=${c} ${u.name.split("-")[0]} gas=${row.gas_used} sim=${sim.gas} model=${row.modelGas.toFixed(0)} model2=${row.model2Gas.toFixed(0)} f=${f} exec=${row.exec} io=${row.io} stor=${row.storage_octas} ok=${row.success} cost=${fmt(cost)} spent=${fmt(spent)} ${row.hash}`);
  if (t && !t.ok) { stop = `giao dich that bai: ${t.vm}`; break; }
  if (!DRY) { // cap nhat trang thai cuc bo
    for (const i of sel.indices) { u.used[i >> 3] |= 0x80 >> (i & 7); }
    u.chunks[sel.chunk] = true;
  }
  if (spentAll > MAX_SPEND) { stop = "tong chi vuot tran"; break; }
  await L.sleep(1200);
}
let revokeTx = null;
if (NEW && newUnit) { // giong T11: khong de lai vai tro con song
  const args = [newUnit.address, L.utf8Hex("do thu: do gas, thu hoi don vi tam")];
  const sm = await L.simulate(admin, `${MOD.auth}::revoke_issuer`, args);
  if (sm.ok) { const t = await L.submit(admin, `${MOD.auth}::revoke_issuer`, args, { maxGas: 100_000 }); revokeTx = { hash: t.hash, ok: t.ok, gas: t.gas, vm: t.vm }; }
  else revokeTx = { ok: false, vm: "mo phong that bai: " + sm.vm };
  console.log("revoke_issuer", JSON.stringify(revokeTx));
}
const adminAfter = NEW ? await L.balance(admin.address) : null;
const ok = rows.filter((r) => r.success);
const summarize = (xs) => ({ n: xs.length, median: median(xs), q1: quantile(xs, 0.25), q3: quantile(xs, 0.75), min: Math.min(...xs), max: Math.max(...xs) });
const byK = {};
for (const r of ok) (byK[`k=${r.k},c=${r.c},f=${r.f}`] ||= []).push(r);
const summary = Object.fromEntries(Object.entries(byK).map(([key, g]) => [key, {
  gas_used: summarize(g.map((r) => r.gas_used)), exec: summarize(g.map((r) => r.exec)), io: summarize(g.map((r) => r.io)),
  storage_octas: summarize(g.map((r) => r.storage_octas)), model_i: g[0].modelGas, model_ii: g[0].model2Gas, medianMinusModel_i: median(g.map((r) => r.gas_used)) - g[0].modelGas, medianMinusModel_ii: median(g.map((r) => r.gas_used)) - g[0].model2Gas,
}]));
const bankAfter = await L.balance(bank.address);
const out = { generatedAt: new Date().toISOString(), dry: DRY, plan: process.env.PLAN ?? "default", units: units.map((u) => ({ name: u.name, address: u.w.address, balBefore: String(u.bal) })),
  stop, newIssuer: NEW, setup, revokeTx, adminBefore: String(adminBefore), adminAfter: adminAfter == null ? null : String(adminAfter), spentOctas: String(spent), totalSpentOctas: String((bankBefore - bankAfter) + (adminAfter == null ? 0n : adminBefore - adminAfter)), bankBefore: String(bankBefore), bankAfter: String(bankAfter), formula: "64 + 21.6k + 385c + 3112f", summary, rows };
mkdirSync(`${OUT}/extra`, { recursive: true });
writeFileSync(`${OUT}/extra/anchor-small${DRY ? "-dry" : ""}.json`, JSON.stringify(out, null, 1));
console.log("\nTOM TAT", JSON.stringify(summary, null, 1));
console.log(`stop=${stop} tx=${rows.length} ok=${ok.length} spent=${fmt(spent)} bank ${fmt(bankBefore)} -> ${fmt(bankAfter)} node429=${L.nodeStats.n429}`);
process.exit(ok.length === rows.length && rows.length > 0 ? 0 : 1);
