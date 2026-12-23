// Do gas hop dong v3 + chup phan hoi that (fixture) tren CHUAN GIA LAP O MAY (145.13). Chi nhan nut 127.0.0.1.
//   node tests/tools/gas-v3.mjs gas      <thu muc localnet> <tep ra gas-v3.json>
//   node tests/tools/gas-v3.mjs fixtures <thu muc localnet> <thu muc ra tests/fixtures/v3-chain>
//   node tests/tools/gas-v3.mjs views    <thu muc localnet> <tep ra>     (gas view: 16 goc x lo 1024 da thu hoi, 64 goc)
//   node tests/tools/gas-v3.mjs gas2     <thu muc localnet> <tep ra>     (P4/A7: khoi revoked moi khi bang da co + multisig; 3 luot; CAN localnet MOI
//                                                                          publish: ca multisig CHUYEN root sang multisig nen chay CUOI, mot lan)
//   node tests/tools/gas-v3.mjs keys     <thu muc localnet> <thu muc ra tests/fixtures/v3-chain>   (JSON that key_history::check_key_at / find_owner_by_key)
// Khoa vi thu sinh tai cho; khong ghi khoa ra tep fixture. Khung theo 145.6 (công cụ khảo sát multisig, đã xoá 23/12/2026).
import { createRequire } from "node:module";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { rotationProof } from "../lib/rotation-proof.mjs";
import { connect, walletFromPriv, entryPayload, multisigPayload, pad64 } from "../../scripts/lib/chain-tx.mjs";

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

// ======================================================= GAS 2 (P4/A7)
// (a) khoi revoked MOI khi bang da co: 6 lo 1024 lien tiep (chi so 0..6143; 1 khoi = 2048 bit nen lo 0,1 cung khoi 0, lo 2,3 khoi 1, lo 4,5 khoi 2);
//     revoke_root lo 0 (bang rong, khoi 0 moi) -> lo 2 (bang da co, khoi 1 moi) -> lo 4 (khoi 2 moi) -> lo 1 (khoi 0 da co).
// (b) multisig 2/3: create_with_owners_then_remove_bootstrapper, create_transaction, approve, thuc thi bao ngoai, reject + execute_rejected,
//     object::transfer truc tiep va qua multisig. Multisig dau tien tro thanh ROOT (propose_root + accept_root qua multisig) => chay cuoi.
async function gas2() {
  const root = rootKey();
  const raw = {};
  const note = {};
  const rec = (name, r) => { ok(r, name); (raw[name] ??= []).push({ hash: r.hash, gas_used: Number(r.t.gas_used), fee: fee(r.t) }); };
  const ROUNDS = 3;
  for (let r = 0; r < ROUNDS; r++) {
    console.log("luot", r + 1, "(khoi revoked)");
    const E = await newWallet();
    ok(await registerDid(E), "did"); ok(await approve(root, E, 3), "approve");
    const bs = [];
    for (let i = 0; i < 6; i++) { const b = rnd(); bs.push(b); ok(await anchor(E, b, i * 1024, 1024), "anchor " + i); }
    rec("revoke_root lo 1024 khoi 0, BANG RONG (khoi revoked dau tien)", await send(root, M("vc_anchor", "revoke_root"), [bs[0], 0]));
    rec("revoke_root lo 1024 khoi 1, bang DA CO khoi 0 (khoi moi)", await send(root, M("vc_anchor", "revoke_root"), [bs[2], 0]));
    rec("revoke_root lo 1024 khoi 2, bang DA CO khoi 0,1 (khoi moi)", await send(root, M("vc_anchor", "revoke_root"), [bs[4], 0]));
    rec("revoke_root lo 1024 khoi 0 DA CO (lo ke tiep cung khoi)", await send(root, M("vc_anchor", "revoke_root"), [bs[1], 0]));
  }
  // ---- multisig
  const c = await connect(join(DIR, "chain.env"), { allow: [
    ...["create_with_owners_then_remove_bootstrapper", "create_transaction", "approve_transaction", "reject_transaction", "execute_rejected_transaction"].map((f) => "0x1::multisig_account::" + f),
    "0x1::object::transfer"] });
  const MA = "0x1::multisig_account::";
  const CORE = "0x1::object::ObjectCore";
  const w = async (n) => { const k = newKey(); const x = walletFromPriv(k.priv, n); await fund(x.address); return x; };
  const first = async (f, a) => (await c.view(f, a))[0];
  const fe = (x) => { const e = (x.events ?? []).find((y) => y.type === "0x1::transaction_fee::FeeStatement"); return e ? fee({ events: [e] }) : null; };
  const recM = (name, x) => {
    if (!x.ok) throw new Error(`${name}: ${x.vm}`);
    (raw[name] ??= []).push({ hash: x.hash, gas_used: x.gas, fee: fe(x) });
  };
  const bootstrapper = await w("boot");
  const rootW = { ...walletFromPriv(root.priv, "root") };
  let M0, o0;
  for (let r = 0; r < ROUNDS; r++) {
    console.log("luot", r + 1, "(multisig)");
    const [c1, c2, c3] = [await w("c1"), await w("c2"), await w("c3")];
    const owners = [c1, c2, c3].map((x) => x.address);
    const ms = pad64(await first(MA + "get_next_multisig_account_address", [bootstrapper.address]));
    recM("multisig: create_with_owners_then_remove_bootstrapper (3 chu, nguong 2)", await c.send(bootstrapper, entryPayload(MA + "create_with_owners_then_remove_bootstrapper", [owners, "2", [], []])));
    if (r === 0) {
      M0 = ms; o0 = [c1, c2, c3];
      recM("authority::propose_root (truc tiep, root hien tai)", await c.send(rootW, entryPayload(M("authority", "propose_root"), [ms])));
    }
    const via = async (ownersW, inner, label, o = {}) => {
      const [a, b, d] = ownersW;
      const msA = o.ms ?? M0;
      const bytes = await c.multisigPayloadBytes(inner);
      const seq = String(await first(MA + "next_sequence_number", [msA]));
      recM(`multisig: create_transaction (${label}, ${bytes.length} byte)`, await c.send(a, entryPayload(MA + "create_transaction", [msA, hex(bytes)])));
      note[`can_be_executed sau create (${label})`] = await first(MA + "can_be_executed", [msA, seq]);
      if (o.noApprove) {   // nguoi thuc thi KHONG phe duyet truoc: framework co tinh phieu cua nguoi thuc thi khong
        const K = "thuc thi khong phe duyet truoc (nguoi thuc thi la chu thu hai)";
        let done = false;
        try {
          const x = await c.send(b, multisigPayload(msA, inner));
          note[K] = x.ok ? "THANH CONG (phieu cua nguoi thuc thi duoc tinh)" : "HONG: " + x.vm;
          if (x.ok) { recM(`multisig: thuc thi bao ngoai KHONG phe duyet truoc (${label})`, x); done = true; }
        } catch (e) { note[K] = "BI TU CHOI: " + String(e.message).slice(0, 160); }
        if (!done) {   // giai phong hang doi (giao dich phai thuc thi theo thu tu)
          await c.send(b, entryPayload(MA + "approve_transaction", [msA, seq]));
          const y = await c.send(d, multisigPayload(msA, inner));
          if (!y.ok) throw new Error("don hang doi: " + y.vm);
        }
        return seq;
      }
      recM(`multisig: approve_transaction (${label})`, await c.send(b, entryPayload(MA + "approve_transaction", [msA, seq])));
      recM(`multisig: thuc thi bao ngoai (${label})`, await c.send(d, multisigPayload(msA, inner)));
      return seq;
    };
    if (r === 0) {
      await via(o0, entryPayload(M("authority", "accept_root"), []), "accept_root");
      note["root sau accept_root = multisig dau"] = pad64(await first(M("authority", "get_root_admin"), [])) === M0;
    }
    // grant_admin cho dia chi co DID (multisig la root)
    const D = await newWallet(); ok(await registerDid(D), "did admin");
    await via(o0, entryPayload(M("authority", "grant_admin"), [D.addr]), "grant_admin");
    // thuc thi khong phe duyet truoc (chi lan dau: de ghi nhan hanh vi)
    if (r === 0) {
      const D2 = await newWallet(); ok(await registerDid(D2), "did admin2");
      await via([o0[0], o0[1], o0[2]], entryPayload(M("authority", "grant_admin"), [D2.addr]), "grant_admin, khong approve", { noApprove: true });
    }
    // reject + execute_rejected: 3 chu, nguong 2 => can 2 phieu tu choi (n - t + 1 = 2); chu de xuat tu dong "approve"
    const D3 = await newWallet(); ok(await registerDid(D3), "did admin3");
    const inner3 = entryPayload(M("authority", "grant_admin"), [D3.addr]);
    const b3 = await c.multisigPayloadBytes(inner3);
    const seq3 = String(await first(MA + "next_sequence_number", [M0]));
    recM("multisig: create_transaction (de bi tu choi)", await c.send(o0[0], entryPayload(MA + "create_transaction", [M0, hex(b3)])));
    recM("multisig: reject_transaction", await c.send(o0[1], entryPayload(MA + "reject_transaction", [M0, seq3])));
    recM("multisig: reject_transaction (phieu thu hai)", await c.send(o0[2], entryPayload(MA + "reject_transaction", [M0, seq3])));
    recM("multisig: execute_rejected_transaction", await c.send(o0[0], entryPayload(MA + "execute_rejected_transaction", [M0])));
    // object::transfer: truc tiep root->multisig, roi qua multisig multisig->root
    const pkg = c.PKG;
    recM("object::transfer goi -> multisig (truc tiep, chu goi)", await c.send(rootW, entryPayload("0x1::object::transfer", [pkg, M0], [CORE])));
    note["ObjectCore.owner sau transfer = multisig"] = pad64((await c.resource(pkg, CORE)).data.owner) === M0;
    await via(o0, entryPayload("0x1::object::transfer", [pkg, rootW.address], [CORE]), "object::transfer ve chu goc");
    note["ObjectCore.owner sau transfer ve = ve goc"] = pad64((await c.resource(pkg, CORE)).data.owner) === rootW.address;
  }
  const table = Object.fromEntries(Object.entries(raw).map(([k, v]) => {
    const g = stats(v.map((x) => x.gas_used)); const f = v.filter((x) => x.fee);
    return [k, { ...g, storage_fee_octas: f.length ? stats(f.map((x) => x.fee.storage_fee_octas)) : null,
      storage_refund_octas: f.length ? stats(f.map((x) => x.fee.storage_refund_octas)) : null,
      execution_gas_units: f.length ? stats(f.map((x) => x.fee.execution)) : null, io_gas_units: f.length ? stats(f.map((x) => x.fee.io)) : null }];
  }));
  writeFileSync(OUT, JSON.stringify({ package: PKG, gas_unit_price: 100, rounds: ROUNDS, notes: note, summary: table, raw }, null, 2) + "\n");
  for (const [k, v] of Object.entries(table))
    console.log(`${k.padEnd(78)} n=${v.n} gas p50=${v.median} [${v.min}-${v.max}]` + (v.storage_fee_octas ? ` storage_fee p50=${v.storage_fee_octas.median} exec=${v.execution_gas_units.median} io=${v.io_gas_units.median}` : ""));
  console.log(JSON.stringify(note, null, 1));
}

// ======================================================= KEY_HISTORY (JSON that cho fake-chain-v3)
async function keys() {
  const sv = async (name, fn, args) => {
    const r = await rawCall("/view", { function: fn, type_arguments: [], arguments: args });
    save(`view-${name}`, { function: fn.split("::").slice(1).join("::"), arguments: args }, r.body, r.status);
    return r;
  };
  const KH = (f) => M("key_history", f);
  const k0 = newKey(), k1 = newKey();
  const a = authKey(k0.pub);
  await fund(a);
  const W = { ...k0, addr: a };
  ok(await registerDid(W), "did");
  const t0 = Math.floor(Date.now() / 1000);
  // chua doi khoa
  await sv("find_owner_by_key-chua-doi-khoa", KH("find_owner_by_key"), [hex(k0.pub)]);
  await sv("find_owner_by_key-sai-do-dai", KH("find_owner_by_key"), ["0x1234"]);
  await sv("check_key_at-chua-doi-khoa-khoa-suy-ra-dia-chi", KH("check_key_at"), [a, hex(k0.pub), String(t0)]);
  await sv("check_key_at-chua-doi-khoa-khoa-khac", KH("check_key_at"), [a, hex(k1.pub), String(t0)]);
  await sv("check_key_at-sai-do-dai-tra-0-khong-abort", KH("check_key_at"), [a, "0x12", String(t0)]);
  // dia chi multisig (khong lich su khoa)
  const c = await connect(join(DIR, "chain.env"), { allow: ["0x1::multisig_account::create_with_owners_then_remove_bootstrapper"] });
  const boot = walletFromPriv(ed25519.utils.randomPrivateKey(), "boot"); await fund(boot.address);
  const own = [walletFromPriv(ed25519.utils.randomPrivateKey()), walletFromPriv(ed25519.utils.randomPrivateKey())];
  const ms = pad64((await c.view("0x1::multisig_account::get_next_multisig_account_address", [boot.address]))[0]);
  const x = await c.send(boot, entryPayload("0x1::multisig_account::create_with_owners_then_remove_bootstrapper", [own.map((o) => o.address), "2", [], []]));
  if (!x.ok) throw new Error("multisig: " + x.vm);
  await sv("get_key_history-dia-chi-multisig", KH("get_key_history"), [ms]);
  await sv("get_current_key-dia-chi-multisig", KH("get_current_key"), [ms]);
  await sv("check_key_at-dia-chi-multisig-khoa-la", KH("check_key_at"), [ms, hex(k1.pub), String(t0)]);
  // doi khoa k0 -> k1 (dung thong diep ky hai khoa, nhu rotation-proof.mjs)
  const sequence = BigInt(await seqOf(a));
  const m = rotationProof({ sequence, address: a, authKey: authKey(k0.pub), newPublicKeyHex: hex(k1.pub) });
  const rot = await send(W, KH("rotate_key"), [hex(k0.pub), hex(k1.pub), hex(ed25519.sign(m, k0.priv)), hex(ed25519.sign(m, k1.priv))]);
  ok(rot, "rotate");
  const h = await sv("get_key_history-sau-doi-khoa", KH("get_key_history"), [a]);
  const tNew = Number(h.body[0][1].from), tOld = Number(h.body[0][0].from);
  console.log("  moc doi khoa", tNew, "khoang dau from =", tOld);
  await sv("find_owner_by_key-khoa-moi-sau-doi", KH("find_owner_by_key"), [hex(k1.pub)]);
  await sv("find_owner_by_key-khoa-cu-sau-doi", KH("find_owner_by_key"), [hex(k0.pub)]);
  await sv("check_key_at-khoa-moi-tai-luc-doi", KH("check_key_at"), [a, hex(k1.pub), String(tNew)]);
  await sv("check_key_at-khoa-cu-truoc-luc-doi", KH("check_key_at"), [a, hex(k0.pub), String(tNew - 1)]);
  await sv("check_key_at-khoa-cu-tai-luc-doi-bien-dong", KH("check_key_at"), [a, hex(k0.pub), String(tNew)]);
  await sv("check_key_at-khoa-cu-sau-luc-doi", KH("check_key_at"), [a, hex(k0.pub), String(tNew + 1000)]);
  await sv("check_key_at-khoa-moi-truoc-luc-doi", KH("check_key_at"), [a, hex(k1.pub), String(tNew - 1)]);
  await sv("check_key_at-khoa-la-sau-doi", KH("check_key_at"), [a, hex(newKey().pub), String(tNew)]);
  await sv("get_current_key-sau-doi", KH("get_current_key"), [a]);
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

await ({ gas, gas2, views, fixtures, keys }[cmd] ?? (() => { throw new Error("Lenh la: " + cmd); }))();
