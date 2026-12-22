// Thăm dò đa chữ ký (nhiệm vụ 145.6) trên CHUỖI GIẢ LẬP Ở MÁY. Chỉ nhận nút 127.0.0.1.
//   node tests/tools/multisig-spike.mjs multisig  <thư mục localnet> <thư mục fixture>
//   node tests/tools/multisig-spike.mjs gas       <thư mục localnet> <tệp ra>
// Khoá ví thử sinh tại chỗ, ghi vào <thư mục localnet>/spike-keys.json (xoá cùng nút).
import { createRequire } from "node:module";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const req = createRequire(fileURLToPath(new URL("../../frontend/package.json", import.meta.url)));
const { ed25519 } = req("@noble/curves/ed25519");
const { sha3_256 } = req("@noble/hashes/sha3");

const [cmd, DIR, OUT] = process.argv.slice(2);
const env = readFileSync(join(DIR, "chain.env"), "utf8");
const pick = (k) => env.match(new RegExp(`^${k}=(\\S+)`, "m"))[1];
const NODE = pick("CHAIN_FULLNODE");
const PKG = pick("CONTRACT_ADDRESS");
if (!/^http:\/\/127\.0\.0\.1:\d+\/v1$/.test(NODE)) throw new Error("Chỉ chạy với nút trên máy");

const hex = (b) => "0x" + Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const authKey = (pub) => hex(sha3_256(Uint8Array.from([...pub, 0])));
const keyOf = (priv) => ({ priv, pub: ed25519.getPublicKey(priv) });
const newKey = () => keyOf(ed25519.utils.randomPrivateKey());
const pad = (a) => "0x" + a.replace(/^0x/, "").padStart(64, "0");

async function rawCall(path, body) {
  const r = await fetch(NODE + path, body === undefined ? undefined
    : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const text = await r.text();
  let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, ok: r.ok, body: j, text };
}
async function call(path, body) {
  const r = await rawCall(path, body);
  if (!r.ok) throw Object.assign(new Error(`${r.status}: ${r.text}`), { resp: r });
  return r.body;
}
const view = (fn, args) => call("/view", { function: fn, type_arguments: [], arguments: args });
const seqOf = async (a) => (await call(`/accounts/${a}`)).sequence_number;

// ---- BCS tối thiểu cho MultisigTransactionPayload::EntryFunction ----
const uleb = (n) => { const o = []; while (n >= 0x80) { o.push((n & 0x7f) | 0x80); n >>= 7; } o.push(n); return o; };
const str = (s) => { const b = [...Buffer.from(s)]; return [...uleb(b.length), ...b]; };
/** args: mảng byte BCS của từng tham số (đã tuần tự hoá). */
function bcsEntry(fnId, argBytes) {
  const [addr, mod, fn] = fnId.split("::");
  const out = [0, ...unhex(pad(addr)), ...str(mod), ...str(fn), 0, ...uleb(argBytes.length)];
  for (const a of argBytes) out.push(...uleb(a.length), ...a);
  return Uint8Array.from(out);
}
const bAddr = (a) => [...unhex(pad(a))];

/** Gửi giao dịch bất kỳ; trả {t (giao dịch đã xác nhận), submit (phản hồi gửi)} hoặc ném lỗi có resp. */
async function sendPayload(sender, key, payload, { maxGas = "2000000", encodeOut } = {}) {
  const sequence_number = await seqOf(sender);
  const tx = {
    sender, sequence_number, max_gas_amount: maxGas, gas_unit_price: "100",
    expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 120), payload,
  };
  const enc = await rawCall("/transactions/encode_submission", tx);
  if (encodeOut) { encodeOut.body = tx; encodeOut.resp = enc; }
  if (!enc.ok) throw Object.assign(new Error(`encode_submission ${enc.status}: ${enc.text}`), { resp: enc, stage: "encode" });
  const toSign = unhex(enc.body);
  const sub = await rawCall("/transactions", {
    ...tx, signature: { type: "ed25519_signature", public_key: hex(key.pub), signature: hex(ed25519.sign(toSign, key.priv)) },
  });
  if (!sub.ok) throw Object.assign(new Error(`submit ${sub.status}: ${sub.text}`), { resp: sub, stage: "submit" });
  const { hash } = sub.body;
  for (let i = 0; i < 150; i++) {
    const r = await rawCall(`/transactions/by_hash/${hash}`);
    if (r.ok && r.body.type !== "pending_transaction") return { t: r.body, raw: r.text, hash, submit: sub };
    await sleep(200);
  }
  throw new Error("Giao dịch không được xác nhận " + hash);
}
const entry = (fn, args) => ({ type: "entry_function_payload", function: fn, type_arguments: [], arguments: args });
const send = (sender, key, fn, args, o) => sendPayload(sender, key, entry(fn, args), o);
const mustOk = (r, what) => { if (!r.t.success) throw new Error(`${what}: ${r.t.vm_status}`); return r; };

async function fund(address) {
  const raw = readFileSync(join(DIR, "node", "mint.key"));
  const mint = keyOf(Uint8Array.from(raw.subarray(raw.length - 32)));
  const r = await send("0x" + "a550c18".padStart(64, "0"), mint, "0x1::aptos_account::transfer", [address, "100000000000"]);
  if (!r.t.success) throw new Error("Cấp gas hỏng: " + r.t.vm_status);
}
async function newWallet() { const k = newKey(); const a = authKey(k.pub); await fund(a); return { ...k, addr: a }; }
const rootKey = () => { const k = keyOf(unhex(readFileSync(join(DIR, "root.key"), "utf8").trim())); return { ...k, addr: readFileSync(join(DIR, "root.address"), "utf8").trim() }; };
const cid = (n) => "b" + "a".repeat(58 - String(n).length) + String(n).replace(/[0189]/g, "b");   // CIDv1 giả: b + 58 ký tự [a-z2-7]
const didDoc = () => [hex(Buffer.from("x")), "", ""];

async function registerDid(w, n) {
  const did = hex(Buffer.from("did:vnu:" + w.addr));
  return send(w.addr, w, `${PKG}::did_registry::register_did`,
    [did, hex(Buffer.from("bafkreicecff3ebjgtmmi2ddmqs4ytrswan44yqhmoctexyozenyzzofcom")), hex(new Uint8Array(32).fill(n % 250 + 1))]);
}
const save = (dir, name, content) => {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, name), typeof content === "string" ? content : JSON.stringify(content, null, 2) + "\n");
  console.log("  đã lưu", join(dir, name));
};
const short = (o) => JSON.stringify(o).slice(0, 700);

// ======================================================= A. ĐA CHỮ KÝ
async function multisig() {
  const FIX = OUT;
  const root = rootKey();
  const [o1, o2, o3, outsider, noDid] = [await newWallet(), await newWallet(), await newWallet(), await newWallet(), await newWallet()];
  writeFileSync(join(DIR, "spike-keys.json"), JSON.stringify({ o1, o2, o3, outsider }, (k, v) => v instanceof Uint8Array ? hex(v) : v));
  console.log("Chủ sở hữu:", o1.addr, o2.addr, o3.addr);

  // 1. tạo multisig 2/3 (địa chỉ suy từ view get_next_multisig_account_address của chủ 1)
  const msAddr = (await view("0x1::multisig_account::get_next_multisig_account_address", [o1.addr]))[0];
  let r = mustOk(await send(o1.addr, o1, "0x1::multisig_account::create_with_owners",
    [[o2.addr, o3.addr], "2", [], []]), "create_with_owners");
  console.log("Multisig 2/3:", msAddr, "gas", r.t.gas_used);
  console.log("owners:", short(await view("0x1::multisig_account::owners", [msAddr])),
    "sigs_required:", short(await view("0x1::multisig_account::num_signatures_required", [msAddr])));
  save(FIX, "00-create-with-owners.json", JSON.parse(r.raw));

  // 2. root đề cử, rồi accept_root qua multisig
  mustOk(await send(root.addr, root, `${PKG}::authority::propose_root`, [msAddr]), "propose_root");
  console.log("get_root_admin trước:", short(await view(`${PKG}::authority::get_root_admin`, [])));

  const acceptBcs = bcsEntry(`${PKG}::authority::accept_root`, []);
  const create = mustOk(await send(o1.addr, o1, "0x1::multisig_account::create_transaction", [msAddr, hex(acceptBcs)]), "create_transaction");
  save(FIX, "01-create-transaction-accept-root.json", JSON.parse(create.raw));
  console.log("  create gas", create.t.gas_used, "events:", create.t.events.map((e) => e.type).join(", "));
  const pend = await view("0x1::multisig_account::get_pending_transactions", [msAddr]);
  save(FIX, "02-view-pending-transactions.json", pend);
  const seq = pend[0][0] ? "1" : "1";
  const appr = mustOk(await send(o2.addr, o2, "0x1::multisig_account::approve_transaction", [msAddr, seq]), "approve");
  save(FIX, "03-approve-transaction.json", JSON.parse(appr.raw));
  console.log("  can_be_executed:", short(await view("0x1::multisig_account::can_be_executed", [msAddr, seq])));

  // execute: không kèm payload (dùng payload đã lưu) — chủ 3
  const encExec = {};
  const exec = await sendPayload(o3.addr, o3, { type: "multisig_payload", multisig_address: msAddr }, { encodeOut: encExec });
  mustOk(exec, "execute");
  save(FIX, "04-execute-accept-root.json", JSON.parse(exec.raw));
  save(FIX, "04b-execute-encode-submission-no-payload.json", { request: encExec.body, response_status: encExec.resp.status, response: encExec.resp.body });
  const rootNow = await view(`${PKG}::authority::get_root_admin`, []);
  console.log("get_root_admin sau:", short(rootNow), "== multisig?", rootNow[0] === msAddr);
  console.log("  R1 payload của execute:", short(exec.t.payload));
  console.log("  R1 events execute:", exec.t.events.map((e) => e.type).join(", "));

  // 4. R3: grant_admin tới địa chỉ chưa có DID (multisig đang là root => qua assert_root, abort ở assert_owner_active)
  const bad = bcsEntry(`${PKG}::authority::grant_admin`, [bAddr(noDid.addr)]);
  const c3 = mustOk(await send(o1.addr, o1, "0x1::multisig_account::create_transaction", [msAddr, hex(bad)]), "create bad");
  save(FIX, "10-create-transaction-grant-admin-no-did.json", JSON.parse(c3.raw));
  // 6a. execute khi chưa đủ phiếu (mới 1/2) — kỳ vọng bị từ chối
  const encShort = {};
  let early;
  try {
    const x = await sendPayload(o3.addr, o3, { type: "multisig_payload", multisig_address: msAddr }, { encodeOut: encShort });
    early = { accepted: true, success: x.t.success, vm_status: x.t.vm_status };
  } catch (e) { early = { accepted: false, stage: e.stage, status: e.resp?.status, body: e.resp?.body }; }
  console.log("  [6b] execute chưa đủ phiếu:", short(early));
  save(FIX, "21-error-execute-not-enough-votes.json", early);
  // 6a. chủ không thuộc danh sách approve
  const seq3 = (await view("0x1::multisig_account::next_sequence_number", [msAddr]))[0] - 1;
  console.log("  seq của giao dịch xấu:", seq3);
  let notOwner;
  try {
    const x = await send(outsider.addr, outsider, "0x1::multisig_account::approve_transaction", [msAddr, String(seq3)]);
    notOwner = { accepted: true, success: x.t.success, vm_status: x.t.vm_status, hash: x.hash };
  } catch (e) { notOwner = { accepted: false, stage: e.stage, status: e.resp?.status, body: e.resp?.body }; }
  console.log("  [6a] không phải chủ approve:", short(notOwner));
  save(FIX, "20-error-approve-by-non-owner.json", notOwner);

  const ap3 = mustOk(await send(o2.addr, o2, "0x1::multisig_account::approve_transaction", [msAddr, String(seq3)]), "approve bad");
  const ex3 = await sendPayload(o1.addr, o1, { type: "multisig_payload", multisig_address: msAddr });
  save(FIX, "11-approve-grant-admin-no-did.json", JSON.parse(ap3.raw));
  save(FIX, "12-execute-grant-admin-no-did.json", JSON.parse(ex3.raw));
  console.log("  [R3] success:", ex3.t.success, "vm_status:", ex3.t.vm_status);
  console.log("  [R3] events:", ex3.t.events.map((e) => e.type).join(", "));
  console.log("  [R3] payload:", short(ex3.t.payload));
  console.log("  [R3] gas:", ex3.t.gas_used);
  const pend2 = await view("0x1::multisig_account::get_pending_transactions", [msAddr]);
  console.log("  pending sau execute lỗi:", short(pend2));

  // 5. R2: encode_submission với multisig_payload kèm transaction_payload tường minh
  const encR2 = {};
  const c5 = mustOk(await send(o1.addr, o1, "0x1::multisig_account::create_transaction", [msAddr, hex(bad)]), "create R2");
  const seq5 = String((await view("0x1::multisig_account::next_sequence_number", [msAddr]))[0] - 1);
  mustOk(await send(o2.addr, o2, "0x1::multisig_account::approve_transaction", [msAddr, seq5]), "approve R2");
  const withPayload = {
    type: "multisig_payload", multisig_address: msAddr,
    transaction_payload: { type: "entry_function_payload", function: `${PKG}::authority::grant_admin`, type_arguments: [], arguments: [noDid.addr] },
  };
  const ex5 = await sendPayload(o3.addr, o3, withPayload, { encodeOut: encR2 });
  console.log("  [R2] encode_submission status", encR2.resp.status, "hex", String(encR2.resp.body).slice(0, 80) + "…");
  save(FIX, "30-encode-submission-multisig-with-payload.json", { request: encR2.body, response_status: encR2.resp.status, response_hex: encR2.resp.body });
  save(FIX, "31-execute-with-explicit-payload.json", JSON.parse(ex5.raw));
  console.log("  [R2] giao dịch có payload tường minh: success", ex5.t.success, ex5.t.vm_status, "payload:", short(ex5.t.payload));

  // R2 phụ: payload không khớp đề xuất thì sao (ghi cho đầy đủ)
  writeFileSync(join(DIR, "spike-ms.json"), JSON.stringify({ msAddr, o1: o1.addr, o2: o2.addr, o3: o3.addr }));
  save(FIX, "99-summary.json", { multisig: msAddr, owners: [o1.addr, o2.addr, o3.addr], threshold: 2, package: PKG, root_after: rootNow[0] });
}

// ======================================================= B. GAS MỐC
const stats = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
  return { n: s.length, median: m, min: s[0], max: s[s.length - 1] };
};
function fee(t) {
  const e = (t.events ?? []).find((x) => x.type === "0x1::transaction_fee::FeeStatement");
  return e ? { execution: Number(e.data.execution_gas_units), io: Number(e.data.io_gas_units), storage_fee_octas: Number(e.data.storage_fee_octas), storage_refund_octas: Number(e.data.storage_fee_refund_octas), total_charge: Number(e.data.total_charge_gas_units) } : null;
}
async function gas() {
  const root = rootKey();
  const raw = {};
  const rec = (name, r) => {
    if (!r.t.success) throw new Error(`${name}: ${r.t.vm_status}`);
    (raw[name] ??= []).push({ hash: r.hash, gas_used: Number(r.t.gas_used), fee: fee(r.t) });
  };
  const ROUNDS = 3;
  const rootBytes = (n) => hex(sha3_256(Buffer.from("root" + n + Date.now() + Math.random())));
  const range = (a, b) => Array.from({ length: b - a }, (_, i) => String(a + i));
  let n = 0;
  const newIssuer = async () => {
    const w = await newWallet();
    rec("register_did", await registerDid(w, ++n));
    rec("approve_issuer (root cấp, mask=3)", await send(root.addr, root, `${PKG}::authority::approve_issuer`, [w.addr, "3", "", "", "0"]));
    return w;
  };
  const anchor = async (w, idx, name) => {
    const rt = rootBytes(++n);
    rec(name, await send(w.addr, w, `${PKG}::vc_anchor::anchor_batch`, [rt, "1", idx]));
    return rt;
  };
  for (let r = 0; r < ROUNDS; r++) {
    console.log("lượt", r + 1);
    // Đơn vị A: k=1
    const A = await newIssuer();
    await anchor(A, ["0"], "anchor_batch k=1, lô đầu của đơn vị (tạo danh sách)");
    await anchor(A, ["1"], "anchor_batch k=1, lô thứ hai (cùng khối)");
    await anchor(A, ["2048"], "anchor_batch k=1, sang khối used mới");
    // Đơn vị B: k=256, rồi thu hồi
    const B = await newIssuer();
    await anchor(B, range(0, 256), "anchor_batch k=256, lô đầu của đơn vị (tạo danh sách)");
    await anchor(B, range(256, 512), "anchor_batch k=256, lô thứ hai (cùng khối)");
    await anchor(B, range(2048, 2304), "anchor_batch k=256, sang khối used mới");
    const rt4 = await anchor(B, range(4096, 4352), "anchor_batch k=256, khối used mới thứ hai (dùng cho admin_revoke_root)");
    const rv = (idx, name, w = B) => send(w.addr, w, `${PKG}::status_list::revoke`, [B.addr, idx, "0x78"]).then((x) => rec(name, x));
    await rv(["0"], "status_list::revoke 1 chỉ số, khối revoked mới");
    await rv(["1"], "status_list::revoke 1 chỉ số, khối revoked đã có");
    await rv(range(2048, 2304), "status_list::revoke 256 chỉ số, khối revoked mới");
    await rv(range(256, 512), "status_list::revoke 256 chỉ số, khối revoked đã có");
    rec("vc_anchor::admin_revoke_root lô 256 (root, khối revoked mới)", await send(root.addr, root, `${PKG}::vc_anchor::admin_revoke_root`, [rt4, "0x78"]));
  }
  const table = Object.fromEntries(Object.entries(raw).map(([k, v]) => {
    const g = stats(v.map((x) => x.gas_used));
    const f = v.filter((x) => x.fee);
    return [k, { ...g, storage_fee_octas: f.length ? stats(f.map((x) => x.fee.storage_fee_octas)) : null,
      storage_refund_octas: f.length ? stats(f.map((x) => x.fee.storage_refund_octas)) : null,
      execution_gas_units: f.length ? stats(f.map((x) => x.fee.execution)) : null,
      io_gas_units: f.length ? stats(f.map((x) => x.fee.io)) : null }];
  }));
  writeFileSync(OUT, JSON.stringify({ package: PKG, gas_unit_price: 100, rounds: ROUNDS, summary: table, raw }, null, 2) + "\n");
  for (const [k, v] of Object.entries(table))
    console.log(`${k.padEnd(78)} n=${v.n} gas p50=${v.median} [${v.min}–${v.max}]` + (v.storage_fee_octas ? ` storage_fee p50=${v.storage_fee_octas.median} octas, exec=${v.execution_gas_units.median} io=${v.io_gas_units.median}` : ""));
}

// ======================================================= A (tiếp). Lỗi và R2 — chạy sau `multisig` (dùng lại khoá đã ghi)
// Phát hiện ở lượt đầu: người THỰC THI tự động bỏ một phiếu duyệt (sự kiện Vote), nên chủ 3 thực thi
// đề xuất mới 1 phiếu của chủ 1 lại đủ 2/2. Ca "chưa đủ phiếu" phải để chính chủ đã đề xuất thực thi.
async function multisig2() {
  const FIX = OUT;
  const K = JSON.parse(readFileSync(join(DIR, "spike-keys.json"), "utf8"));
  const w = (o) => ({ ...o, priv: unhex(o.priv), pub: unhex(o.pub) });
  const [o1, o2, o3, outsider] = [w(K.o1), w(K.o2), w(K.o3), w(K.outsider)];
  const { msAddr } = JSON.parse(readFileSync(join(DIR, "spike-ms.json"), "utf8"));
  const noDid = await newWallet();
  const bad = bcsEntry(`${PKG}::authority::grant_admin`, [bAddr(noDid.addr)]);
  const nextSeq = async () => String((await view("0x1::multisig_account::next_sequence_number", [msAddr]))[0]);

  // 6b. đề xuất 1 phiếu (chủ 1), chính chủ 1 thực thi
  const seqA = await nextSeq();
  mustOk(await send(o1.addr, o1, "0x1::multisig_account::create_transaction", [msAddr, hex(bad)]), "create A");
  console.log("  can_be_executed (1 phiếu):", short(await view("0x1::multisig_account::can_be_executed", [msAddr, seqA])));
  let early;
  try {
    const x = await sendPayload(o1.addr, o1, { type: "multisig_payload", multisig_address: msAddr });
    early = { accepted: true, success: x.t.success, vm_status: x.t.vm_status, hash: x.hash };
  } catch (e) { early = { accepted: false, stage: e.stage, status: e.resp?.status, body: e.resp?.body }; }
  console.log("  [6b] execute 1/2 phiếu (chủ đã đề xuất):", short(early));
  save(FIX, "21-error-execute-not-enough-votes.json", early);

  // 6c. người ngoài danh sách chủ thực thi (đề xuất A còn đó, 1 phiếu)
  let outsiderExec;
  try {
    const x = await sendPayload(outsider.addr, outsider, { type: "multisig_payload", multisig_address: msAddr });
    outsiderExec = { accepted: true, success: x.t.success, vm_status: x.t.vm_status };
  } catch (e) { outsiderExec = { accepted: false, stage: e.stage, status: e.resp?.status, body: e.resp?.body }; }
  console.log("  [6c] execute bởi người ngoài:", short(outsiderExec));
  save(FIX, "22-error-execute-by-non-owner.json", outsiderExec);

  // 6d. approve một giao dịch không tồn tại (đã ghi ở lượt đầu: ETRANSACTION_NOT_FOUND); thêm approve lần hai của cùng chủ
  let again;
  try {
    const x = await send(o1.addr, o1, "0x1::multisig_account::approve_transaction", [msAddr, seqA]);
    again = { accepted: true, success: x.t.success, vm_status: x.t.vm_status };
  } catch (e) { again = { accepted: false, stage: e.stage, status: e.resp?.status, body: e.resp?.body }; }
  console.log("  [6d] chủ 1 approve lần hai:", short(again));
  save(FIX, "23-approve-twice-by-same-owner.json", again);

  // R2: chủ 2 duyệt đề xuất A (đủ 2), chủ 3 thực thi với transaction_payload tường minh
  mustOk(await send(o2.addr, o2, "0x1::multisig_account::approve_transaction", [msAddr, seqA]), "approve A");
  const encR2 = {};
  const withPayload = {
    type: "multisig_payload", multisig_address: msAddr,
    transaction_payload: { type: "entry_function_payload", function: `${PKG}::authority::grant_admin`, type_arguments: [], arguments: [noDid.addr] },
  };
  const ex = await sendPayload(o3.addr, o3, withPayload, { encodeOut: encR2 });
  console.log("  [R2] encode_submission status", encR2.resp.status, "hex", String(encR2.resp.body).slice(0, 90) + "…");
  save(FIX, "30-encode-submission-multisig-with-payload.json", { request: encR2.body, response_status: encR2.resp.status, response_hex: encR2.resp.body });
  save(FIX, "31-execute-with-explicit-payload.json", JSON.parse(ex.raw));
  console.log("  [R2] success", ex.t.success, ex.t.vm_status, "payload:", short(ex.t.payload), "events:", ex.t.events.map((e) => e.type).join(", "));
  // R2 phụ: payload tường minh KHÁC đề xuất
  const seqB = await nextSeq();
  mustOk(await send(o1.addr, o1, "0x1::multisig_account::create_transaction", [msAddr, hex(bad)]), "create B");
  mustOk(await send(o2.addr, o2, "0x1::multisig_account::approve_transaction", [msAddr, seqB]), "approve B");
  let mism;
  try {
    const x = await sendPayload(o3.addr, o3, {
      type: "multisig_payload", multisig_address: msAddr,
      transaction_payload: { type: "entry_function_payload", function: `${PKG}::authority::propose_root`, type_arguments: [], arguments: [noDid.addr] },
    });
    mism = { accepted: true, success: x.t.success, vm_status: x.t.vm_status };
  } catch (e) { mism = { accepted: false, stage: e.stage, status: e.resp?.status, body: e.resp?.body }; }
  console.log("  [R2b] payload tường minh KHÁC đề xuất:", short(mism));
  save(FIX, "32-execute-explicit-payload-mismatch.json", mism);
}

await ({ multisig, multisig2, gas }[cmd] ?? (() => { throw new Error("Lệnh lạ: " + cmd); }))();
