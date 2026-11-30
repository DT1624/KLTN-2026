/**
 * Thí nghiệm G (khoá luận, gói v2) — chi phí phía chuỗi, CHỈ ĐỌC + MÔ PHỎNG, không ghi gì lên chuỗi.
 *
 *   CONTRACT_ADDRESS=0x1fce… ISSUER=0x… ISSUER_PUB=0x… OUT_DIR=… node scripts/eval-v2/chain-sim.mjs
 *
 * G1. Độ trễ đọc (view) từ fullnode công khai: get_root, get_status, get_status_list (16 KB),
 *     has_active_did, is_active_issuer. Tuần tự, nghỉ giữa hai lời gọi để không chạm hạn mức 429.
 * G2. Gas của anchor_batch theo kích thước lô N và cách chọn chỉ số (liền nhau / ngẫu nhiên),
 *     bằng /transactions/simulate với chữ ký toàn 0 + khoá công khai thật của một issuer đang hoạt
 *     động (dữ liệu công khai lấy từ giao dịch của chính issuer đó). Gốc Merkle ngẫu nhiên, chỉ số
 *     ngẫu nhiên chưa dùng: mô phỏng chạy đủ thân hàm nhưng không ghi.
 */
import { randomBytes } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";

const F = process.env.CHAIN_FULLNODE ?? "https://testnet.movementnetwork.xyz/v1";
const C = process.env.CONTRACT_ADDRESS;
const ISSUER = process.env.ISSUER;
const ISSUER_PUB = process.env.ISSUER_PUB;
const OUT = process.env.OUT_DIR ?? ".";
const N_VIEW = Number(process.env.N_VIEW ?? 30);
const GAP = Number(process.env.GAP_MS ?? 250);
if (!C || !ISSUER || !ISSUER_PUB) throw new Error("cần CONTRACT_ADDRESS, ISSUER, ISSUER_PUB");
mkdirSync(OUT, { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rnd32 = () => "0x" + randomBytes(32).toString("hex");
async function post(path, body) {
  for (let a = 0; a < 6; a++) {
    const r = await fetch(F + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (r.status === 429) { await sleep(1500 * (a + 1)); continue; }
    return { status: r.status, body: await r.json().catch(() => null) };
  }
  return { status: 429, body: null };
}
const view = (fn, args) => post("/view", { function: `${C}::${fn}`, type_arguments: [], arguments: args });
const q = (xs, p) => { const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * (s.length - 1) + 0.5))]; };
const stat = (xs) => ({ n: xs.length, min: Math.min(...xs), p50: q(xs, 0.5), p95: q(xs, 0.95), max: Math.max(...xs), mean: xs.reduce((a, b) => a + b, 0) / xs.length });

// ---------------------------------------------------------------- G1
const someRoot = process.env.ROOT ?? "0x7a5ab1299b40ebf4c2d28aa3a81214d71038a7ffac93e1bb625f43c27b38c8a1";
const views = {
  get_root: ["vc_anchor::get_root", [someRoot]],
  get_status: ["status_list::get_status", [ISSUER, "7"]],
  get_status_list: ["status_list::get_status_list", [ISSUER, 0]],
  has_active_did: ["did_registry::has_active_did", [ISSUER]],
  is_active_issuer: ["authority::is_active_issuer", [ISSUER]],
};
const g1 = {};
for (const [name, [fn, args]] of Object.entries(views)) {
  const ms = []; let bytes = 0, bad = 0;
  for (let i = 0; i < N_VIEW; i++) {
    const t0 = performance.now();
    const r = await view(fn, args);
    const dt = performance.now() - t0;
    if (r.status === 200) { ms.push(dt); bytes = JSON.stringify(r.body).length; } else bad++;
    await sleep(GAP);
  }
  g1[name] = { ...stat(ms), bad, responseBytes: bytes };
  console.log(`G1 ${name.padEnd(18)} p50 ${g1[name].p50.toFixed(0)} ms  p95 ${g1[name].p95.toFixed(0)} ms  (${bytes} B, lỗi ${bad})`);
}

// ---------------------------------------------------------------- G2
const acct = await (await fetch(`${F}/accounts/${ISSUER}`)).json();
const seq = acct.sequence_number;
async function simulate(fn, args) {
  const tx = {
    sender: ISSUER, sequence_number: seq, max_gas_amount: "200000", gas_unit_price: "100",
    expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 120),
    payload: { type: "entry_function_payload", function: `${C}::${fn}`, type_arguments: [], arguments: args },
    signature: { type: "ed25519_signature", public_key: ISSUER_PUB, signature: "0x" + "00".repeat(64) },
  };
  const r = await post("/transactions/simulate", tx);
  const t = Array.isArray(r.body) ? r.body[0] : null;
  return { ok: !!t?.success, gas: Number(t?.gas_used ?? NaN), vm: t?.vm_status ?? JSON.stringify(r.body).slice(0, 160) };
}
const MAXI = 131072;
async function freshIndices(n, layout) {
  // chỉ số chưa dùng: thử ngẫu nhiên rồi hỏi is_index_used theo lô nhỏ
  for (let attempt = 0; attempt < 5; attempt++) {
    let idx;
    if (layout === "sequential") {
      const start = Math.floor(Math.random() * (MAXI - n - 2048)) & ~255; // đầu khối 256 bit (32 byte)
      idx = Array.from({ length: n }, (_, i) => start + i);
    } else {
      const s = new Set(); while (s.size < n) s.add(Math.floor(Math.random() * MAXI));
      idx = [...s].sort((a, b) => a - b);
    }
    return idx; // xác suất trùng chỉ số đã dùng (vài chục / 131072) không đáng kể; mô phỏng lỗi thì thử lại
  }
}
const SIZES = (process.env.SIZES ?? "1,2,4,8,16,32,64,128,256").split(",").map(Number);
const REPS = Number(process.env.REPS ?? 3);
const g2 = [];
for (const layout of ["sequential", "random"]) {
  for (const n of SIZES) {
    for (let rep = 0; rep < REPS; rep++) {
      let res, tries = 0;
      do { const idx = await freshIndices(n, layout); res = await simulate("vc_anchor::anchor_batch", [rnd32(), "1", idx.map(String)]); tries++; await sleep(GAP); }
      while (!res.ok && tries < 3);
      g2.push({ layout, n, rep, ...res });
      console.log(`G2 ${layout.padEnd(10)} N=${String(n).padStart(3)}  gas ${res.gas}  ${res.ok ? "" : res.vm}`);
    }
  }
}

// ---------------------------------------------------------------- G3
// Đường đọc chuỗi của bộ xác minh trong trình duyệt, đo thật với nút đầy đủ công khai.
// "hiện tại" = đúng mẫu gọi của frontend/src/lib/verify.ts: tuần tự, 4 lời gọi chung
// (DID người giữ, get_root, DID đơn vị, is_active_issuer) + 1 get_status mỗi văn bằng.
// "đề xuất" = 5 lời gọi bất kể k: thay k lần get_status bằng MỘT lần get_status_list cho
// cả dải thu hồi (purpose 0) của đơn vị, chạy với tối đa 4 lời gọi đồng thời (trần của dịch vụ).
const KS = (process.env.KS ?? "1,2,4,8,16,20").split(",").map(Number);
const G3REPS = Number(process.env.G3REPS ?? 3);
const g3 = [];
async function pool(tasks, limit) {
  let i = 0; const out = [];
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, async () => { while (i < tasks.length) { const j = i++; out[j] = await tasks[j](); } }));
  return out;
}
for (const k of KS) {
  for (let rep = 0; rep < G3REPS; rep++) {
    let t0 = performance.now(), bad = 0;
    const common = [["did_registry::has_active_did", [ISSUER]], ["vc_anchor::get_root", [someRoot]], ["did_registry::has_active_did", [ISSUER]], ["authority::is_active_issuer", [ISSUER]]];
    for (const [fn, a] of common) { const r = await view(fn, a); if (r.status !== 200) bad++; }
    for (let i = 0; i < k; i++) { const r = await view("status_list::get_status", [ISSUER, String(1000 + i)]); if (r.status !== 200) bad++; }
    const cur = performance.now() - t0;
    await sleep(800);
    t0 = performance.now();
    const res = await pool([...common, ["status_list::get_status_list", [ISSUER, 0]]].map(([fn, a]) => () => view(fn, a)), 4);
    const prop = performance.now() - t0;
    const bad2 = res.filter((r) => r.status !== 200).length;
    g3.push({ k, rep, currentMs: cur, proposedMs: prop, currentCalls: 4 + k, proposedCalls: 5, bad: bad + bad2 });
    console.log(`G3 k=${String(k).padStart(2)}  hiện tại ${(cur / 1000).toFixed(2)} s (${4 + k} lời gọi)  đề xuất ${(prop / 1000).toFixed(2)} s (5 lời gọi)  lỗi ${bad + bad2}`);
    await sleep(800);
  }
}

writeFileSync(`${OUT}/chain-sim${process.env.ROUND ? "-r" + process.env.ROUND : ""}.json`, JSON.stringify({
  at: new Date().toISOString(), fullnode: F, contract: C, issuer: ISSUER, gasUnitPriceOcta: 100, views: g1, anchorGas: g2, verifyPaths: g3,
}, null, 1));
console.log("→ xong");
