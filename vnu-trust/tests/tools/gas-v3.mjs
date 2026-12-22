// Do gas hop dong v3 + chup phan hoi that (fixture) tren CHUAN GIA LAP O MAY (145.13). Chi nhan nut 127.0.0.1.
//   node tests/tools/gas-v3.mjs gas      <thu muc localnet> <tep ra gas-v3.json>
//   node tests/tools/gas-v3.mjs fixtures <thu muc localnet> <thu muc ra tests/fixtures/v3-chain>
//   node tests/tools/gas-v3.mjs views    <thu muc localnet> <tep ra>     (gas view: 16 goc x lo 1024 da thu hoi, 64 goc)
// Khoa vi thu sinh tai cho; khong ghi khoa ra tep fixture. Khung theo 145.6 (multisig-spike.mjs).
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
if (!/^http:\/\/127\.0\.0\.1:\d+\/v1$/.test(NODE)) throw new Error("Chi chay voi nut tren may");

const hex = (b) => "0x" + Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const authKey = (pub) => hex(sha3_256(Uint8Array.from([...pub, 0])));
const keyOf = (priv) => ({ priv, pub: ed25519.getPublicKey(priv) });
const newKey = () => keyOf(ed25519.utils.randomPrivateKey());
const CID = "bafkreicecff3ebjgtmmi2ddmqs4ytrswan44yqhmoctexyozenyzzofcom";   // CIDv1 dung dang (b + 58 ky tu [a-z2-7])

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
const seqOf = async (a) => (await call(`/accounts/${a}`)).sequence_number;

async function sendPayload(sender, key, payload, { maxGas = "2000000" } = {}) {
  const sequence_number = await seqOf(sender);
  const tx = {
    sender, sequence_number, max_gas_amount: maxGas, gas_unit_price: "100",
    expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 120), payload,
  };
  const enc = await rawCall("/transactions/encode_submission", tx);
  if (!enc.ok) throw Object.assign(new Error(`encode_submission ${enc.status}: ${enc.text}`), { resp: enc });
  const sub = await rawCall("/transactions", {
    ...tx, signature: { type: "ed25519_signature", public_key: hex(key.pub), signature: hex(ed25519.sign(unhex(enc.body), key.priv)) },
  });
  if (!sub.ok) throw Object.assign(new Error(`submit ${sub.status}: ${sub.text}`), { resp: sub });
  const { hash } = sub.body;
  for (let i = 0; i < 300; i++) {
    const r = await rawCall(`/transactions/by_hash/${hash}`);
    if (r.ok && r.body.type !== "pending_transaction") return { t: r.body, hash, raw: r.body };
    await sleep(200);
  }
  throw new Error("Giao dich khong duoc xac nhan " + hash);
}
const send = (w, fn, args, o) =>
  sendPayload(w.addr, w, { type: "entry_function_payload", function: fn, type_arguments: [], arguments: args }, o);
const ok = (r, what) => { if (!r.t.success) throw new Error(`${what}: ${r.t.vm_status}`); return r; };
const M = (mod, fn) => `${PKG}::${mod}::${fn}`;

async function fund(address) {
  const raw = readFileSync(join(DIR, "node", "mint.key"));
  const mint = keyOf(Uint8Array.from(raw.subarray(raw.length - 32)));
  const r = await sendPayload("0x" + "a550c18".padStart(64, "0"), mint,
    { type: "entry_function_payload", function: "0x1::aptos_account::transfer", type_arguments: [], arguments: [address, "100000000000"] });
  if (!r.t.success) throw new Error("Cap gas hong: " + r.t.vm_status);
}
async function newWallet() { const k = newKey(); const a = authKey(k.pub); await fund(a); return { ...k, addr: a }; }
const rootKey = () => { const k = keyOf(unhex(readFileSync(join(DIR, "root.key"), "utf8").trim())); return { ...k, addr: readFileSync(join(DIR, "root.address"), "utf8").trim() }; };
const rnd = (() => { let n = 0; return () => hex(sha3_256(Buffer.from("goc" + (++n) + Date.now() + Math.random()))); })();
const range = (a, b) => Array.from({ length: b - a }, (_, i) => String(a + i));
const registerDid = (w) => send(w, M("did_registry", "register_did"),
  [hex(Buffer.from("did:vnu:" + w.addr)), hex(Buffer.from(CID)), hex(new Uint8Array(32).fill(7))]);
const approve = (by, w, mask, deleg = false) => send(by, M("authority", "approve_issuer"),
  [w.addr, String(mask), deleg ? hex(Buffer.from(CID)) : "0x", deleg ? hex(new Uint8Array(32).fill(9)) : "0x", "0"]);
const anchor = (w, root, start, count) => send(w, M("vc_anchor", "anchor_batch"), [root, "1", String(start), String(count)]);

const stats = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
  return { n: s.length, median: m, min: s[0], max: s[s.length - 1] };
};
function fee(t) {
  const e = (t.events ?? []).find((x) => x.type === "0x1::transaction_fee::FeeStatement");
  return e ? { execution: Number(e.data.execution_gas_units), io: Number(e.data.io_gas_units), storage_fee_octas: Number(e.data.storage_fee_octas), storage_refund_octas: Number(e.data.storage_fee_refund_octas), total_charge: Number(e.data.total_charge_gas_units) } : null;
}

// ======================================================= GAS
async function gas() {
  const root = rootKey();
  const raw = {};
  const rec = (name, r) => { ok(r, name); (raw[name] ??= []).push({ hash: r.hash, gas_used: Number(r.t.gas_used), fee: fee(r.t) }); };
  const ROUNDS = 3;
  const newIssuer = async () => {
    const w = await newWallet();
    rec("register_did", await registerDid(w));
    rec("approve_issuer (root cap, mask=3)", await approve(root, w, 3));
    return w;
  };
  for (let r = 0; r < ROUNDS; r++) {
    console.log("luot", r + 1);
    // A: count=1, revoke_one / suspend_one
    const A = await newIssuer();
    rec("anchor_batch count=1, lo dau cua don vi (tao danh sach)", await anchor(A, rnd(), 0, 1));
    rec("anchor_batch count=1, lo sau", await anchor(A, rnd(), 1, 1));
    ok(await anchor(A, rnd(), 2, 1), "A3");
    ok(await anchor(A, rnd(), 3, 1), "A4");
    rec("revoke_one, khoi revoked moi", await send(A, M("status_list", "revoke_one"), [A.addr, "0", 0]));
    rec("revoke_one, khoi revoked da co", await send(A, M("status_list", "revoke_one"), [A.addr, "1", 0]));
    rec("suspend_one (khoi suspended moi)", await send(A, M("status_list", "suspend_one"), [A.addr, "2", 0]));
    // B: count=256, revoke_many 256
    const B = await newIssuer();
    rec("anchor_batch count=256, lo dau cua don vi (tao danh sach)", await anchor(B, rnd(), 0, 256));
    rec("anchor_batch count=256, lo sau", await anchor(B, rnd(), 256, 256));
    rec("revoke_many 256 chi so, khoi revoked moi", await send(B, M("status_list", "revoke_many"), [B.addr, range(0, 256), 0]));
    rec("revoke_many 256 chi so, khoi revoked da co", await send(B, M("status_list", "revoke_many"), [B.addr, range(256, 512), 0]));
    // C: count=1024, revoke_root lo 1024
    const C = await newIssuer();
    rec("anchor_batch count=1024, lo dau cua don vi (tao danh sach)", await anchor(C, rnd(), 0, 1024));
    const rc2 = rnd();
    rec("anchor_batch count=1024, lo sau", await anchor(C, rc2, 1024, 1024));
    rec("revoke_root lo 1024 (root, khoi revoked moi)", await send(root, M("vc_anchor", "revoke_root"), [rc2, 0]));
    // admin: suspend_admin
    const D = await newWallet();
    ok(await registerDid(D), "did admin");
    ok(await send(root, M("authority", "grant_admin"), [D.addr]), "grant_admin");
    rec("suspend_admin (root tam ngung admin)", await send(root, M("authority", "suspend_admin"), [D.addr, 0]));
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
    console.log(`${k.padEnd(66)} n=${v.n} gas p50=${v.median} [${v.min}-${v.max}]` + (v.storage_fee_octas ? ` storage_fee p50=${v.storage_fee_octas.median} exec=${v.execution_gas_units.median} io=${v.io_gas_units.median}` : ""));
}

// ======================================================= GAS VIEW
async function views() {
  const root = rootKey();
  const V = await newWallet();
  ok(await registerDid(V), "did"); ok(await approve(root, V, 3), "approve");
  const roots = [];
  for (let i = 0; i < 16; i++) { const r = rnd(); roots.push(r); ok(await anchor(V, r, i * 1024, 1024), "anchor " + i); }
  for (const r of roots) ok(await send(root, M("vc_anchor", "revoke_root"), [r, 0]), "revoke_root");
  const holder = await newWallet();
  const out = { package: PKG, cases: {} };
  const run = async (name, fn, args) => {
    const times = [];
    let last;
    for (let i = 0; i < 3; i++) { const t0 = performance.now(); last = await rawCall("/view", { function: fn, type_arguments: [], arguments: args }); times.push(Math.round(performance.now() - t0)); }
    const bodyLen = last.text.length;
    out.cases[name] = { status: last.status, ok: last.ok, ms: times, median_ms: stats(times).median, response_chars: bodyLen,
      error: last.ok ? null : last.text };
    console.log(name.padEnd(70), "HTTP", last.status, "ms", times.join("/"), last.ok ? "chars=" + bodyLen : "LOI: " + last.text.slice(0, 300));
  };
  await run("get_verify_bundle_multi 16 goc x lo 1024 da thu hoi het", M("verifier_view", "get_verify_bundle_multi"), [holder.addr, roots]);
  await run("get_verify_bundle_multi 16 goc (1 goc moi lan, cung don vi)", M("verifier_view", "get_verify_bundle_multi"), [holder.addr, roots.slice(0, 1)]);
  await run("get_batch_status 16 goc x lo 1024 da thu hoi", M("verifier_view", "get_batch_status"), [roots]);
  await run("get_batch_status 64 goc (16 goc lap x4, lo 1024 da thu hoi)", M("verifier_view", "get_batch_status"), [[...roots, ...roots, ...roots, ...roots]]);
  await run("get_status_list 16 KB (revoked)", M("status_list", "get_status_list"), [V.addr, 0]);
  await run("get_verify_bundle_multi 17 goc (vuot gioi han 16, ky vong loi 4005)", M("verifier_view", "get_verify_bundle_multi"), [holder.addr, [...roots, roots[0]]]);
  await run("get_batch_status 65 goc (vuot gioi han 64, ky vong loi 4005)", M("verifier_view", "get_batch_status"), [[...roots, ...roots, ...roots, ...roots, roots[0]]]);
  writeFileSync(OUT, JSON.stringify(out, null, 2) + "\n");
}

// ======================================================= FIXTURES
const save = (name, request, resp, status = 200) => {
  mkdirSync(OUT, { recursive: true });
  writeFileSync(join(OUT, name + ".json"), JSON.stringify({ request, http_status: status, response: resp }, null, 2) + "\n");
  console.log("  luu", name);
};
async function fixtures() {
  const root = rootKey();
  const tx = {};   // ten -> by_hash
  const sendFix = async (name, w, fn, args, mustSucceed = true) => {
    const r = await send(w, fn, args);
    if (mustSucceed) ok(r, name);
    if (!mustSucceed && r.t.success) throw new Error(name + ": mong abort nhung thanh cong");
    const short = fn.split("::").slice(1).join("::");
    save(`tx-${name}`, { function: short, arguments: args, sender_role: w.role ?? "?" }, r.raw);
    return r;
  };
  const mk = async (role, did = true) => { const w = await newWallet(); w.role = role; if (did) ok(await registerDid(w), "did " + role); return w; };
  const [admin1, admin2, admin3, P, I1, I2, I3, C, H] = [
    await mk("admin1"), await mk("admin2"), await mk("admin3"), await mk("issuer_cha"), await mk("issuer1"),
    await mk("issuer2"), await mk("issuer3"), await mk("issuer_con"), await mk("holder")];
  root.role = "root";
  const S = { addr: hex(sha3_256(Buffer.from("nguoi-la-" + Date.now()))) };   // dia chi chua tung xuat hien tren chuoi
  for (const a of [admin1, admin2, admin3]) ok(await send(root, M("authority", "grant_admin"), [a.addr]), "grant");
  await sendFix("suspend_admin", root, M("authority", "suspend_admin"), [admin2.addr, 0]);
  ok(await send(root, M("authority", "suspend_admin"), [admin3.addr, 1]), "suspend admin3");
  await sendFix("reactivate_admin", root, M("authority", "reactivate_admin"), [admin3.addr, 0]);
  await sendFix("approve_issuer", root, M("authority", "approve_issuer"), [I1.addr, "3", "0x", "0x", "0"]);
  ok(await approve(root, I2, 3), "I2"); ok(await approve(root, I3, 3), "I3");
  ok(await approve(root, P, 33, true), "P");                      // mask 1|32: duoc uy quyen
  ok(await send(P, M("authority", "approve_issuer"), [C.addr, "1", hex(Buffer.from(CID)), hex(new Uint8Array(32).fill(9)), "0"]), "C (cha P)");
  await sendFix("suspend_issuer", admin1, M("authority", "suspend_issuer"), [I2.addr, 0]);

  const b1 = rnd(), b2 = rnd(), b3 = rnd(), b4 = rnd(), b5 = rnd();
  await sendFix("anchor_batch", I1, M("vc_anchor", "anchor_batch"), [b1, "1", "0", "4"]);
  ok(await anchor(I1, b2, 4, 3), "b2");
  ok(await anchor(C, b3, 0, 2), "b3");
  await sendFix("revoke_one", I1, M("status_list", "revoke_one"), [I1.addr, "0", 0]);
  await sendFix("suspend_one", I1, M("status_list", "suspend_one"), [I1.addr, "1", 0]);
  ok(await send(I1, M("status_list", "suspend_one"), [I1.addr, "2", 0]), "suspend idx2");
  await sendFix("reinstate_one", root, M("status_list", "reinstate_one"), [I1.addr, "2", 0]);
  await sendFix("revoke_many", I1, M("status_list", "revoke_many"), [I1.addr, ["0", "3", "9999"], 0]);   // 0 da thu hoi, 9999 chua cap: bi bo qua
  await sendFix("reissue", I1, M("vc_anchor", "reissue"), [b4, "1", "7", I1.addr, "2"]);
  ok(await anchor(I1, b5, 8, 2), "b5");
  await sendFix("revoke_root", root, M("vc_anchor", "revoke_root"), [b5, 0]);
  ok(await send(admin1, M("root_hold", "suspend_root"), [b1, 0]), "suspend_root b1");

  // loi that
  await sendFix("error-admin-revoke-one-3025", admin1, M("status_list", "revoke_one"), [I1.addr, "5", 0], false);
  await sendFix("error-start-mismatch-3033", I1, M("vc_anchor", "anchor_batch"), [rnd(), "1", "0", "1"], false);
  ok(await send(admin1, M("trust_window", "add_window"), [I3.addr, "0", "0", 0]), "w1");
  ok(await send(admin1, M("trust_window", "add_window"), [I3.addr, "0", "0", 0]), "w2");
  await sendFix("error-add-window-admin-third-1036", admin1, M("trust_window", "add_window"), [I3.addr, "0", "0", 0], false);

  // view
  const none = rnd();
  const v = async (name, fn, args) => {
    const r = await rawCall("/view", { function: fn, type_arguments: [], arguments: args });
    save(`view-${name}`, { function: fn.split("::").slice(1).join("::"), arguments: args }, r.body, r.status);
  };
  const VV = (f) => M("verifier_view", f);
  for (const [n, a] of [["root", root], ["admin-active", admin1], ["admin-suspended", admin2], ["issuer-active", I1],
    ["issuer-con-co-cha", C], ["issuer-cha", P], ["issuer-suspended", I2], ["nguoi-hoc", H], ["dia-chi-la", S]])
    await v(`get_identity-${n}`, VV("get_identity"), [a.addr]);
  await v("get_overview", VV("get_overview"), []);
  await v("get_roles", VV("get_roles"), [[root.addr, admin1.addr, admin2.addr, I1.addr, C.addr, H.addr, S.addr]]);
  await v("get_batch_status-thu-hoi-tam-ngung-tam-giu-va-goc-la", VV("get_batch_status"), [[b1, b2, b5, none]]);
  await v("get_verify_bundle_multi-2-goc-cung-don-vi-1-goc-khac", VV("get_verify_bundle_multi"), [H.addr, [b1, b2, b3]]);
  await v("get_recipients", VV("get_recipients"), [[H.addr, I1.addr, S.addr]]);
  await v("get_issuer_dashboard", VV("get_issuer_dashboard"), [I1.addr]);
  await v("get_role-issuer", M("authority", "get_role"), [I1.addr]);
  await v("get_role-admin", M("authority", "get_role"), [admin1.addr]);
  await v("get_role-dia-chi-la-loi", M("authority", "get_role"), [S.addr]);
  await v("get_did", M("did_registry", "get_did"), [hex(Buffer.from("did:vnu:" + H.addr))]);
  await v("get_did_by_owner", M("did_registry", "get_did_by_owner"), [H.addr]);
  await v("get_did_by_owner-dia-chi-la-loi", M("did_registry", "get_did_by_owner"), [S.addr]);
  await v("get_root", M("vc_anchor", "get_root"), [b1]);
  await v("get_root-khong-ton-tai", M("vc_anchor", "get_root"), [none]);
  await v("get_list_meta", M("status_list", "get_list_meta"), [I1.addr]);
  await v("next_index", M("status_list", "next_index"), [I1.addr]);
  await v("get_status-da-thu-hoi", M("status_list", "get_status"), [I1.addr, "0"]);
  await v("get_status-tam-ngung", M("status_list", "get_status"), [I1.addr, "1"]);
  await v("get_status-chua-cap", M("status_list", "get_status"), [I1.addr, "500"]);
  await v("get_roles_paginated", M("authority", "get_roles_paginated"), ["0", "5"]);
  await v("get_dids_paginated", M("did_registry", "get_dids_paginated"), ["0", "5"]);
  save("world", { note: "ten -> dia chi/goc cua lan chay nay (khong co khoa)" }, {
    package: PKG, root: root.addr, admin1: admin1.addr, admin2_suspended: admin2.addr, admin3: admin3.addr, issuer_cha: P.addr, issuer1: I1.addr,
    issuer2_suspended: I2.addr, issuer3_cua_so: I3.addr, issuer_con: C.addr, holder: H.addr, stranger: S.addr,
    roots: { b1_thu_hoi_tam_ngung_tam_giu: b1, b2: b2, b3_don_vi_con: b3, b4_cap_lai: b4, b5_da_thu_hoi: b5, khong_ton_tai: none },
  });
}

await ({ gas, views, fixtures }[cmd] ?? (() => { throw new Error("Lenh la: " + cmd); }))();
