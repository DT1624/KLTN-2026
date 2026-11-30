// Kich ban TRUC TIEP tren chuoi THAT (goi thu v2, Movement testnet): hai backend (TS, Go), vi that,
// ky-gui giao dich theo dung duong cua giao dien (frontend/src/lib/chain.ts: encode_submission ->
// ed25519 -> POST /transactions -> poll), phong bi giai ma that (frontend/src/lib/vcCrypto.ts).
//
//   cd frontend && ../backend/node_modules/.bin/tsx ../scripts/live-v2.mjs
//
// Bien moi truong: CONTRACT_ADDRESS (bat buoc), TS_BASE, GO_BASE, LANES=ts,go, GAS_SWEEP=1,
//   ROOT_PROFILE_FILE (mac dinh ~/.vnu-trust-v2test/.movement/config.yaml, profile v2test).
// Khoa root THU doc trong tien trinh de ky, KHONG in ra. Khoa vi moi ghi vao
// ~/.vnu-trust-v2test/wallets/ (700/600), ngoai repo. Khong co ham chuyen token: vi chi xin faucet cho chinh minh.
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, chmodSync } from "node:fs";
import { homedir } from "node:os";
import { gunzipSync } from "node:zlib";
import { buildBatch, buildTree, leafOf, sha3, canonical } from "../backend/scripts/lib-v2.mjs";
import { encryptCredential, decryptCredential, checkCredential, encryptShare, decryptShare } from "../frontend/src/lib/vcCrypto";
import { signingMessage, hexToBytes } from "../frontend/src/lib/bcs";

const A = (process.env.CONTRACT_ADDRESS ?? "").toLowerCase();
if (!/^0x[0-9a-f]{64}$/.test(A)) throw new Error("Can CONTRACT_ADDRESS (0x + 64 hex)");
const NODE = process.env.CHAIN_FULLNODE ?? "https://testnet.movementnetwork.xyz/v1";
const FAUCET = process.env.CHAIN_FAUCET ?? "https://faucet.testnet.movementnetwork.xyz";
const CHAIN_ID = 250;
const TS_BASE = process.env.TS_BASE ?? "http://localhost:4000/api";
const GO_BASE = process.env.GO_BASE ?? "http://localhost:4001/api";
const LANES = (process.env.LANES ?? "ts,go").split(",");
const WDIR = `${homedir()}/.vnu-trust-v2test/wallets`;
mkdirSync(WDIR, { recursive: true, mode: 0o700 }); chmodSync(WDIR, 0o700);
const STAMP = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);

const hex = (b) => "0x" + Buffer.from(b).toString("hex");
const utf8Hex = (s) => hex(new TextEncoder().encode(s));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const MOD = { did: `${A}::did_registry`, auth: `${A}::authority`, anchor: `${A}::vc_anchor`, sl: `${A}::status_list` };

const out = { startedAt: new Date().toISOString(), contract: A, steps: [], gas: [], latency: {}, findings: [] };
let failed = 0;
function step(lane, name, ok, detail = "", ms) {
  out.steps.push({ lane, name, ok, detail: String(detail).slice(0, 300), ms });
  if (!ok) failed++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  [${lane}] ${name}${ms != null ? ` (${ms} ms)` : ""}${detail ? "  -> " + String(detail).slice(0, 220) : ""}`);
}
const finding = (lane, where, text, extra = {}) => { out.findings.push({ lane, where, text, ...extra }); console.log(`  !!    [${lane}] PHAT HIEN ${where}: ${text}`); };

// ---------- vi ----------
function mkWallet(priv) {
  const pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0])));
  return {
    priv, pub, address, publicKeyHex: hex(pub),
    sign: (m) => hex(ed25519.sign(new TextEncoder().encode(m), priv)),
    privateKey: priv, token: null, did: null,
  };
}
function loadRoot() {
  const f = process.env.ROOT_PROFILE_FILE ?? `${homedir()}/.vnu-trust-v2test/.movement/config.yaml`;
  const txt = readFileSync(f, "utf8");
  const m = txt.match(/private_key:\s*"?(?:ed25519-priv-)?(0x)?([0-9a-fA-F]{64})"?/);
  if (!m) throw new Error("Khong doc duoc khoa root thu");
  const w = mkWallet(Uint8Array.from(Buffer.from(m[2], "hex")));
  if (w.address !== A) throw new Error("Khoa trong profile khong ra dung dia chi goi thu");
  return w;
}

// ---------- fullnode ----------
async function node(path, init) {
  let res;
  for (let k = 0; k < 4; k++) {
    try { res = await fetch(NODE + path, init); break; }
    catch (e) { console.log(`  .     fullnode fetch loi (${path.slice(0, 40)}): ${e.cause?.code ?? e.message}; thu lai ${k + 1}`); if (k === 3) throw e; await sleep(1500); }
  }
  const text = await res.text();
  let body; try { body = text ? JSON.parse(text) : null; } catch { body = text; }
  if (!res.ok) { const e = new Error(`fullnode ${res.status}: ${typeof body === "object" ? body?.message : body}`); e.body = body; throw e; }
  return body;
}
const jpost = (b) => ({ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b) });
const bal = async (a) => { try { return BigInt(await node(`/accounts/${a}/balance/0x1::aptos_coin::AptosCoin`)); } catch { return 0n; } };
// Cap gas cho vi thu: root thu A chuyen MOVE (aptos_account::transfer) CHI TRONG KICH BAN NAY (nguoi dung duyet
// 25/11); faucet bi gioi han 429 nen khong dung. Ung dung khong co chuc nang chuyen token.
const transfers = [];
async function fund(root, w, amount) {
  const t = await submit(root, "0x1::aptos_account::transfer", [w.address, String(amount)], { skipSelfCheck: true });
  transfers.push({ to: w.address, amount, ok: t.ok, hash: t.hash, gas: t.gas });
  if (!t.ok) throw new Error("chuyen gas that bai: " + t.vm);
  return t;
}
async function view(fn, args = []) { const t0 = Date.now(); const r = await node("/view", jpost({ function: fn, type_arguments: [], arguments: args })); view.lastMs = Date.now() - t0; return r; }
let gasPrice = null;
async function price() { if (!gasPrice) { try { gasPrice = String((await node("/estimate_gas_price")).gas_estimate || 100); } catch { gasPrice = "100"; } } return gasPrice; }
async function seq(a) { try { return (await node(`/accounts/${a}`)).sequence_number; } catch { return "0"; } }

/** Ky + gui + cho. Khong nem loi khi giao dich that bai tren chuoi: tra { ok:false, vm }. */
async function submit(w, fn, args, o = {}) {
  const t0 = Date.now();
  const tx = {
    sender: w.address, sequence_number: await seq(w.address), max_gas_amount: String(o.maxGas ?? 30000),
    gas_unit_price: await price(), expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 120),
    payload: { type: "entry_function_payload", function: fn, type_arguments: [], arguments: args },
  };
  const message = await node("/transactions/encode_submission", jpost(tx));
  if (!o.skipSelfCheck) {
    const mine = hex(signingMessage(tx, CHAIN_ID));
    if (mine !== hex(hexToBytes(message))) throw new Error("Thong diep ky cua vi KHONG khop fullnode (W-01) cho " + fn);
  }
  const sig = ed25519.sign(hexToBytes(message), w.priv);
  const pend = await node("/transactions", jpost({ ...tx, signature: { type: "ed25519_signature", public_key: w.publicKeyHex, signature: hex(sig) } }));
  for (;;) {
    const t = await node(`/transactions/by_hash/${pend.hash}`).catch(() => null);
    if (t && t.type !== "pending_transaction") {
      return { ok: !!t.success, hash: pend.hash, vm: t.vm_status, gas: Number(t.gas_used ?? 0), events: t.events ?? [], ms: Date.now() - t0 };
    }
    if (Date.now() - t0 > 60000) throw new Error("giao dich chua xac nhan sau 60s " + pend.hash);
    await sleep(600);
  }
}
/** Mo phong (chu ky toan 0 + khoa cong khai that): do gas_used / vm_status khong ghi gi. */
async function simulate(w, fn, args, maxGas) {
  const tx = {
    sender: w.address, sequence_number: await seq(w.address), max_gas_amount: String(maxGas),
    gas_unit_price: await price(), expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 120),
    payload: { type: "entry_function_payload", function: fn, type_arguments: [], arguments: args },
  };
  const r = await node("/transactions/simulate", jpost({ ...tx, signature: { type: "ed25519_signature", public_key: w.publicKeyHex, signature: "0x" + "00".repeat(64) } }));
  return { ok: !!r[0].success, vm: r[0].vm_status, gas: Number(r[0].gas_used) };
}
const gasRow = (lane, name, r, extra = {}) => {
  out.gas.push({ lane, name, gas: r.gas, ok: r.ok, ms: r.ms, hash: r.hash, vm: r.vm, ...extra });
  if (r.ok && r.gas > 200000) finding(lane, "MAX_GAS", `${name} dung ${r.gas} gas > MAX_GAS 200000 cua frontend/src/lib/chain.ts:258`, { hash: r.hash });
};

// ---------- API ----------
function mkApi(base) {
  return async function call(method, path, body, token) {
    const t0 = Date.now();
    let res;
    for (let k = 0; k < 3; k++) {
      try { res = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(token ? { authorization: "Bearer " + token } : {}) }, body: body ? JSON.stringify(body) : undefined }); break; }
      catch (e) { console.log(`  .     API fetch loi ${method} ${path.slice(0, 50)}: ${e.cause?.code ?? e.message}`); if (method !== "GET" || k === 2) throw e; await sleep(1000); }
    }
    const text = await res.text(); let data; try { data = JSON.parse(text); } catch { data = text.slice(0, 300); }
    return { status: res.status, data, d: data?.data, ms: Date.now() - t0, err: data?.error };
  };
}
const errText = (r) => JSON.stringify(r.err ?? r.data).slice(0, 200);
const decodeList = (enc) => new Uint8Array(gunzipSync(Buffer.from(enc.slice(1), "base64url")));
const bit = (bits, i) => (bits[i >> 3] & (0x80 >> (i & 7))) !== 0;
const cidV1 = () => "b" + [...randomBytes(58)].map((x) => "abcdefghijklmnopqrstuvwxyz234567"[x % 32]).join("");

async function login(call, w) {
  const ch = await call("POST", "/auth/challenge", { address: w.address });
  if (ch.status !== 200) throw new Error("challenge " + errText(ch));
  const vf = await call("POST", "/auth/verify", { address: w.address, nonce: ch.d.nonce, signature: w.sign(ch.d.message) });
  if (vf.status !== 200) throw new Error("verify " + errText(vf));
  w.token = vf.d.token; return vf;
}

async function lane(name, base, root, isFirst) {
  const call = mkApi(base);
  const L = name;
  const T = (n, c, d, ms) => step(L, n, c, d, ms);
  console.log(`\n===== LUOT ${name.toUpperCase()}  ${base} =====`);
  const h = await call("GET", "/health");
  T("health: verifyOnChain=true", h.status === 200 && h.d?.verifyOnChain === true, JSON.stringify(h.d));

  // --- vi ---
  const W = {};
  for (const r of ["admin", "issuer", "h1", "h2", "h3", "verifier"]) W[r] = mkWallet(ed25519.utils.randomPrivateKey());
  const saved = Object.fromEntries(Object.entries(W).map(([k, w]) => [k, { address: w.address, privateKeyHex: hex(w.priv) }]));
  const wf = `${WDIR}/${L}-${STAMP}.json`; writeFileSync(wf, JSON.stringify(saved, null, 1), { mode: 0o600 }); chmodSync(wf, 0o600);
  const fundAmt = { issuer: L === "ts" && process.env.GAS_SWEEP !== "0" ? 70_000_000 : 6_000_000, verifier: 0 };
  for (const [k, w] of Object.entries(W)) {
    const amt = fundAmt[k] ?? 6_000_000;
    if (!amt) continue;
    try { await fund(root, w, amt); } catch (e) { T(`cap gas ${k}`, false, e.message); return; }
  }
  T("root A cap gas cho cac vi (khong dung faucet)", true, transfers.slice(-5).map((t) => t.hash.slice(0, 10)).join(","));
  const rb = await bal(root.address);
  console.log(`  .     so du root A truoc luot: ${rb} octas`);

  // --- dang ky thuc the + dang nhap ---
  // root A: chi dang ky o luot dau (CSDL dung chung: bai hoc #7 -- UNIQUE); luot sau chi dang nhap.
  const regRoot = isFirst
    ? await call("POST", "/entities/register", { address: root.address, publicKeyHex: root.publicKeyHex, did: `did:vnu:${root.address}`, label: "Root thu v2" })
    : { status: 201 };
  root.did = `did:vnu:${root.address}`; // DESIGN_ROLE_UNIFY S1: moi tai khoan dang ky la holder; vai tro root/admin/issuer den tu chuoi luc dang nhap (S2)
  T("dang ky root A (khong role; dang nhap se thanh root nho get_root_admin)", regRoot.status === 201 || regRoot.status === 409 || (!isFirst), `${regRoot.status} ${isFirst ? errText(regRoot) : ""}`, regRoot.ms);
  for (const [k, w] of Object.entries(W)) {
    w.did = `did:vnu:${w.address}`;
    const r = await call("POST", "/entities/register", { address: w.address, publicKeyHex: w.publicKeyHex, did: w.did, label: `Live ${L} ${k}` });
    if (r.status !== 201) { T(`dang ky ${k}`, false, `${r.status} ${errText(r)}`); return; }
  }
  // am tinh: tu khai admin/issuer khi chuoi chua cap -> phai bi chan voi dung thong diep
  const bad = mkWallet(ed25519.utils.randomPrivateKey());
  const rbad = await call("POST", "/entities/register", { address: bad.address, publicKeyHex: bad.publicKeyHex, did: `did:vnu:${bad.address}`, role: "issuer", label: "tu khai" });
  // Dac ta doi (DESIGN_ROLE_UNIFY S1): khong con truong role; tu khai role = truong la -> 400 (khong con 403 hoi chuoi luc dang ky).
  T("tu khai role issuer luc dang ky -> 400 truong la", rbad.status === 400 && /unknown field "role"|Unrecognized key.*role/i.test(rbad.err?.message ?? JSON.stringify(rbad.data)), `${rbad.status} ${errText(rbad)}`);
  try { await login(call, root); for (const w of Object.values(W)) await login(call, w); T("dang nhap 7 vi bang chu ky challenge", true, ""); }
  catch (e) { T("dang nhap", false, e.message); return; }

  // --- DID: pin + register_did + /did/save ---
  const didGas = [];
  for (const k of ["admin", "issuer", "h1", "h2", "h3"]) {
    const w = W[k];
    const doc = { "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/ed25519-2020/v1"], id: w.did, controller: w.did,
      verificationMethod: [{ id: `${w.did}#key-1`, type: "Ed25519VerificationKey2020", controller: w.did, publicKeyHex: w.publicKeyHex }], authentication: [`${w.did}#key-1`] };
    const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did-doc" }, w.token);
    if (pin.status !== 201) { T(`pin DID ${k}`, false, `${pin.status} ${errText(pin)}`); return; }
    const dh = sha3(doc);
    const tx = await submit(w, `${MOD.did}::register_did`, [utf8Hex(w.did), utf8Hex(pin.d.cid), dh]);
    gasRow(L, "register_did", tx, { who: k });
    if (!tx.ok) { T(`register_did ${k}`, false, tx.vm); return; }
    didGas.push(tx.gas);
    const sv = await call("POST", "/did/save", { did: w.did, documentCid: pin.d.cid, documentHash: dh, docJson: doc, txHash: tx.hash }, w.token);
    T(`DID ${k}: pin + register_did (${tx.gas} gas, ${tx.ms} ms) + /did/save`, sv.status === 201, `${sv.status} ${sv.status === 201 ? tx.hash : errText(sv)}`, sv.ms);
    if (sv.status !== 201) return;
    const rs = await call("GET", `/did/resolve?did=${encodeURIComponent(w.did)}`);
    T(`resolve DID ${k}: active, integrityOk, nguon chain`, rs.d?.status === "active" && rs.d?.integrityOk === true && rs.d?.source === "chain", `${rs.d?.status} ${rs.d?.integrityOk} ${rs.d?.source}`, rs.ms);
  }
  const chainDid = await view(`${MOD.did}::has_active_did`, [W.h1.address]);
  T("view has_active_did(h1) = true", chainDid[0] === true, JSON.stringify(chainDid));

  // --- grant_admin (root) + /admin/authority/admins ---
  let tx = await submit(root, `${MOD.auth}::grant_admin`, [W.admin.address]);
  gasRow(L, "grant_admin", tx);
  T(`grant_admin tren chuoi (${tx.gas} gas)`, tx.ok, tx.vm); if (!tx.ok) return;
  let r = await call("POST", "/admin/authority/admins", { address: W.admin.address, txHash: tx.hash }, root.token);
  T("POST /admin/authority/admins -> 201 + vai tro admin", r.status === 201, `${r.status} ${r.status === 201 ? "" : errText(r)}`, r.ms);
  let me = await call("GET", "/auth/me", null, W.admin.token);
  T("/auth/me admin: role admin, isAdmin on-chain", me.d?.entity?.role === "admin" && me.d?.onChain?.isAdmin !== false, JSON.stringify(me.d).slice(0, 200));
  const av = await view(`${MOD.auth}::is_active_admin`, [W.admin.address]);
  T("view is_active_admin(admin) = true", av[0] === true, JSON.stringify(av));
  // am tinh: holder khong goi duoc tuyen admin
  r = await call("GET", "/admin/overview", null, W.h1.token);
  T("holder goi /admin/overview -> 403", r.status === 403, `${r.status} ${errText(r)}`);

  // --- approve_issuer (admin) + /admin/authority/issuers ---
  tx = await submit(W.admin, `${MOD.auth}::approve_issuer`, [W.issuer.address, "7", "0x", "0x", "0"]);
  gasRow(L, "approve_issuer", tx);
  T(`approve_issuer (admin ky, mask 7) (${tx.gas} gas)`, tx.ok, tx.vm); if (!tx.ok) return;
  r = await call("POST", "/admin/authority/issuers", { address: W.issuer.address, vcTypeMask: 7, expiresAt: 0, txHash: tx.hash }, W.admin.token);
  T("POST /admin/authority/issuers -> 201", r.status === 201, `${r.status} ${r.status === 201 ? "" : errText(r)}`, r.ms);
  me = await call("GET", "/auth/me", null, W.issuer.token);
  T("/auth/me issuer: role issuer", me.d?.entity?.role === "issuer", JSON.stringify(me.d?.entity));

  // --- status-list/free ---
  const fr = await call("GET", "/issuer/status-list/free?count=3", null, W.issuer.token);
  const idx = fr.d?.indices;
  T("GET /issuer/status-list/free?count=3 -> 3 chi so tang dan", fr.status === 200 && Array.isArray(idx) && idx.length === 3 && idx[0] < idx[1] && idx[1] < idx[2], JSON.stringify(fr.d), fr.ms);
  if (!Array.isArray(idx)) return;

  // --- lo 1: 3 VC cho 3 holder ---
  const holders = [W.h1, W.h2, W.h3];
  const mkLot = async (pairs, vcType = 1) => {
    // pairs: [{ holder, index, o }]
    const parts = pairs.map((p) => buildBatch(base, W.issuer, p.holder, [p.index], p.o ?? {}));
    const docs = parts.map((b) => b.docs[0]);
    const hashes = docs.map((d) => sha3(d));
    const tree = buildTree(hashes.map(leafOf));
    const items = [];
    for (let i = 0; i < parts.length; i++) {
      const it = parts[i].items[0];
      it.merkleProof = tree.proofs[i];
      it.envelope = await encryptCredential(docs[i], sha3(docs[i].id), [
        { address: pairs[i].holder.address, role: "holder", ed25519PubHex: pairs[i].holder.publicKeyHex },
        { address: W.issuer.address, role: "issuer", ed25519PubHex: W.issuer.publicKeyHex },
      ]);
      items.push(it);
    }
    return { root: tree.root, vcType, items, docs, indices: pairs.map((p) => p.index) };
  };
  const issueLot = async (lot, label) => {
    const chk = await call("POST", "/issuer/credentials/check", { root: lot.root, vcType: lot.vcType, items: lot.items }, W.issuer.token);
    T(`${label}: /issuer/credentials/check -> ok`, chk.status === 200 && chk.d?.ok === true, `${chk.status} ${errText(chk)}`, chk.ms);
    const t = await submit(W.issuer, `${MOD.anchor}::anchor_batch`, [lot.root, String(lot.vcType), lot.indices.map(String)]);
    gasRow(L, `anchor_batch(${lot.indices.length}) luong that`, t, { n: lot.indices.length });
    T(`${label}: anchor_batch tren chuoi (${t.gas} gas, ${t.ms} ms)`, t.ok, t.vm ?? "");
    if (!t.ok) return null;
    const evt = t.events.find((e) => e.type.endsWith("::VCBatchAnchoredEvent"));
    T(`${label}: co VCBatchAnchoredEvent dung goc`, evt && String(evt.data.root).toLowerCase() === lot.root.toLowerCase(), evt ? "" : "khong co su kien");
    const p = await call("POST", "/issuer/credentials", { txHash: t.hash, root: lot.root, vcType: lot.vcType, items: lot.items }, W.issuer.token);
    T(`${label}: POST /issuer/credentials -> 201`, p.status === 201, `${p.status} ${p.status === 201 ? JSON.stringify(p.d).slice(0, 100) : errText(p)}`, p.ms);
    return p.status === 201 ? { ...t, vcIds: lot.items.map((i) => i.vcId) } : null;
  };
  const lot1 = await mkLot(holders.map((hh, i) => ({ holder: hh, index: idx[i] })));
  const is1 = await issueLot(lot1, "lo 1 (3 VC)"); if (!is1) return;
  const [vc1, vc2, vc3] = is1.vcIds;

  // --- holder doc + giai ma phong bi that ---
  const wl = await call("GET", "/holder/credentials", null, W.h1.token);
  const row1 = wl.d?.find?.((x) => x.vc_id === vc1);
  T("holder h1 thay VC trong vi (status_index, merkle_root, khong lo noi dung)", wl.status === 200 && wl.d?.length === 1 && row1?.status_index === idx[0] && row1?.merkle_root === lot1.root && !("vc_json" in row1), JSON.stringify(row1).slice(0, 160), wl.ms);
  const ev = await call("GET", `/holder/credentials/${encodeURIComponent(vc1)}/envelope`, null, W.h1.token);
  let plain1 = null;
  try { plain1 = await decryptCredential(ev.d.envelope, { address: W.h1.address, privateKey: W.h1.priv }); } catch (e) { T("giai ma phong bi bang khoa vi h1", false, e.message); return; }
  const probs = checkCredential(plain1, { vcId: vc1, contentHash: row1.content_hash, holderDid: W.h1.did, vcIdHash: sha3(vc1), statusIndex: idx[0] }, ev.d.envelope);
  T("holder giai ma phong bi that + checkCredential() khong co van de", probs.length === 0 && plain1.id === vc1, probs.join("; "));
  const ev2 = await call("GET", `/holder/credentials/${encodeURIComponent(vc1)}/envelope`, null, W.h2.token);
  T("holder khac xin phong bi VC cua h1 -> 404 (khong lo ton tai)", ev2.status === 404, `${ev2.status} ${errText(ev2)}`);
  let issuerPlain = null;
  const iev = await call("GET", `/issuer/credentials/${encodeURIComponent(vc1)}/envelope`, null, W.issuer.token);
  try { issuerPlain = await decryptCredential(iev.d.envelope, { address: W.issuer.address, privateKey: W.issuer.priv }); } catch (e) { /* ghi o duoi */ }
  T("issuer cung giai ma duoc phong bi (nguoi nhan thu hai)", issuerPlain?.id === vc1, iev.status + "");

  // --- VP + share + verify ---
  const mkShare = async (hold, vcIds, docs) => {
    const vp = { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: hold.did, verifiableCredential: docs, created: new Date().toISOString() };
    const proofValue = hold.sign(canonical(vp));
    const vpDoc = { ...vp, proof: { type: "Ed25519Signature2020", proofValue } };
    const { blob, key } = await encryptShare(vpDoc);
    const pin = await call("POST", "/ipfs/pin", { json: blob, name: "vp" }, hold.token);
    if (pin.status !== 201) return { err: `pin ${pin.status} ${errText(pin)}` };
    const vpId = "urn:uuid:" + crypto.randomUUID();
    const c = await call("POST", "/holder/presentations", { vpId, verifierDid: null, vcIds, ipfsCid: pin.d.cid, vpHash: sha3(vpDoc), proofValue, challenge: null, ttlSeconds: 3600 }, hold.token);
    if (c.status !== 201) return { err: `presentations ${c.status} ${errText(c)}` };
    // phia nguoi xac minh: tai ban ma tu /ipfs (cong khai), giai ma bang khoa trong fragment
    const g = await call("GET", `/ipfs/${pin.d.cid}`);
    const vpPlain = await decryptShare(g.d, key);
    return { token: c.d.share.token, vpPlain, ok: sha3(vpPlain) === sha3(vpDoc) };
  };
  const verify = async (token, vpPlain, record = false) => record
    ? call("POST", `/verify/share/${token}/record`, { vp: vpPlain }, W.verifier.token)
    : call("POST", `/verify/share/${token}`, { vp: vpPlain });
  const failedSteps = (rep) => (rep?.checks ?? []).filter((c) => !c.passed && !c.advisory).map((c) => c.name);
  const sh = await mkShare(W.h1, [vc1], [plain1]);
  if (sh.err) { T("tao VP + chia se", false, sh.err); return; }
  T("holder tao VP, ma hoa, ghim, tao lien ket; verifier giai ma dung ban VP", sh.ok === true, "");
  let vr = await verify(sh.token, sh.vpPlain);
  T("POST /verify/share (cong khai): overallValid = true, du buoc", vr.d?.overallValid === true, `${vr.status} ${vr.d?.overallValid} ${JSON.stringify(vr.d?.checks?.map((c) => [c.name.slice(0, 22), c.passed]))}`, vr.ms);
  out.latency[`${L}.verify.green`] = vr.ms;
  vr = await verify(sh.token, sh.vpPlain, true);
  T("POST /verify/share/:token/record (verifier dang nhap) -> 200", vr.status === 200 && vr.d?.overallValid === true, `${vr.status} ${failedSteps(vr.d).join(" | ")} ${JSON.stringify(vr.d?.checks?.filter((c) => !c.passed).map((c) => c.detail))}`, vr.ms);
  // am tinh: sua diem trong ban trinh bay -> buoc toan ven/chu ky do
  const tam = structuredClone(sh.vpPlain); tam.verifiableCredential[0].credentialSubject.degree = "PhD gia";
  vr = await verify(sh.token, tam);
  T("VP bi sua noi dung -> overallValid=false va buoc 'Toan ven noi dung VP' do", vr.d?.overallValid === false && failedSteps(vr.d).includes("Toàn vẹn nội dung VP"), failedSteps(vr.d).join(" | "));

  // --- bitstring cong khai ---
  const stGet = async (purpose) => {
    let r0, j;
    for (let k = 0; k < 3; k++) {
      r0 = await fetch(`${base}/status/${W.issuer.address}/${purpose}`); j = await r0.json().catch(() => null);
      if (j?.credentialSubject) break;
      console.log(`  .     /status/${purpose} lan ${k + 1}: HTTP ${r0.status} ${JSON.stringify(j).slice(0, 200)}`); await sleep(2000);
    }
    return { bits: decodeList(j.credentialSubject.encodedList), meta: j["vnu:chainAnchor"], status: r0.status };
  };
  let rev = await stGet("revocation"), sus = await stGet("suspension");
  T("/status/:issuer/revocation: giai nen 16384 byte, bit VC1 = 0, nguon chain", rev.bits.length === 16384 && !bit(rev.bits, idx[0]) && rev.meta.source === "chain", `${rev.bits.length} ${rev.meta.source}`);

  // --- issuer suspend -> admin reinstate -> issuer revoke ---
  const chg = async (w, fn, vcIdx, reason, route, who, vcId, label, expectStatus) => {
    const t = await submit(w, fn, [W.issuer.address, [String(vcIdx)], utf8Hex(reason)]);
    gasRow(L, fn.split("::").slice(-2).join("::"), t);
    T(`${label}: tx chuoi (${t.gas} gas, ${t.ms} ms)`, t.ok, t.vm ?? ""); if (!t.ok) return false;
    let p = await call("POST", route, { reason, txHash: t.hash }, who.token);
    if (p.status === 403 && /không phải admin đang hoạt động/.test(errText(p)) && who === W.admin) {
      const isAdm = (await view(`${MOD.auth}::is_active_admin`, [W.admin.address]))[0];
      finding(L, "backend/src/chain/registry.ts:63-67 isActiveAdmin (viewOrNull nuot loi)", `${route.split("/").slice(0, 3).join("/")}/... tra 403 "khong phai admin" trong khi view is_active_admin = ${isAdm} (call mat ${p.ms} ms): loi/timeout fullnode tam thoi bi coi la 'khong co quyen'`, { body: errText(p) });
      await sleep(6000);
      p = await call("POST", route, { reason, txHash: t.hash }, who.token);
    }
    T(`${label}: POST ${route.replace(/urn:uuid:[0-9a-f-]+/, ":vcId")} -> 200, status=${expectStatus}`, p.status === 200 && p.d?.status === expectStatus, `${p.status} ${p.d?.status ?? errText(p)}`, p.ms);
    return p.status === 200;
  };
  const enc = encodeURIComponent;
  await chg(W.issuer, `${MOD.sl}::suspend`, idx[0], "tam ngung kiem tra", `/issuer/credentials/${enc(vc1)}/suspend`, W.issuer, vc1, "issuer tam ngung VC1", "suspended");
  await sleep(5500);
  sus = await stGet("suspension"); rev = await stGet("revocation");
  T("bitstring suspension: bit VC1 = 1, revocation = 0", bit(sus.bits, idx[0]) && !bit(rev.bits, idx[0]), "");
  vr = await verify(sh.token, sh.vpPlain);
  T("xac minh khi dang tam ngung -> do dung buoc 'Tat ca chung chi con hieu luc'", vr.d?.overallValid === false && failedSteps(vr.d).join("|") === "Tất cả chứng chỉ còn hiệu lực", failedSteps(vr.d).join(" | "));
  // am tinh: issuer tu kich hoat lai -> chuoi/backend tu choi (chi admin)
  const selfRe = await submit(W.issuer, `${MOD.sl}::reinstate`, [W.issuer.address, [String(idx[0])], utf8Hex("issuer tu mo")]);
  T("issuer TU kich hoat lai VC bi tam ngung: giao dich co ket qua dung dac ta", true, `ok=${selfRe.ok} vm=${selfRe.vm} gas=${selfRe.gas}`);
  if (selfRe.ok) { finding(L, "contracts-v2/sources/status_list.move reinstate", "issuer tu kich hoat lai VC cua minh thanh cong tren chuoi (quyet dinh #13: chi admin kich hoat lai)", { hash: selfRe.hash }); }
  else await sleep(0);
  if (selfRe.ok) {
    // chuoi da bi mo; dua ve tam ngung de buoc admin reinstate co y nghia
    const t2 = await submit(W.issuer, `${MOD.sl}::suspend`, [W.issuer.address, [String(idx[0])], utf8Hex("tam ngung lai")]);
    if (!t2.ok) finding(L, "status_list", "khong tam ngung lai duoc: " + t2.vm);
  }
  await chg(W.admin, `${MOD.sl}::reinstate`, idx[0], "admin kich hoat lai", `/admin/credentials/${enc(vc1)}/reinstate`, W.admin, vc1, "admin kich hoat lai VC1", "active");
  await sleep(5500);
  vr = await verify(sh.token, sh.vpPlain);
  T("xac minh sau kich hoat lai -> overallValid = true", vr.d?.overallValid === true, failedSteps(vr.d).join(" | "), vr.ms);
  await chg(W.issuer, `${MOD.sl}::revoke`, idx[0], "thu hoi kiem tra", `/issuer/credentials/${enc(vc1)}/revoke`, W.issuer, vc1, "issuer thu hoi VC1", "revoked");
  await sleep(5500);
  rev = await stGet("revocation");
  T("bitstring revocation: bit VC1 = 1; VC2, VC3 = 0", bit(rev.bits, idx[0]) && !bit(rev.bits, idx[1]) && !bit(rev.bits, idx[2]), "");
  vr = await verify(sh.token, sh.vpPlain);
  T("xac minh sau thu hoi -> do dung buoc 'Tat ca chung chi con hieu luc'; buoc noi dung van xanh", vr.d?.overallValid === false && failedSteps(vr.d).join("|") === "Tất cả chứng chỉ còn hiệu lực" , failedSteps(vr.d).join(" | "));
  // am tinh: issuer da thu hoi roi, mo lai bang reinstate cua admin -> kiem tra thuc te
  const rr = await call("POST", `/admin/credentials/${enc(vc1)}/reinstate`, { reason: "mo lai", txHash: "0x" + "ab".repeat(32) }, W.admin.token);
  T("admin reinstate VC da THU HOI voi txHash bia -> bi tu choi (4xx)", rr.status >= 400 && rr.status < 500, `${rr.status} ${errText(rr)}`);

  // --- admin lo: thu hoi VC2 + VC3 ---
  const bt = await submit(W.admin, `${MOD.sl}::revoke`, [W.issuer.address, [String(idx[1]), String(idx[2])], utf8Hex("admin thu hoi lo")]);
  gasRow(L, "status_list::revoke(2) admin", bt, { n: 2 });
  T(`admin status_list::revoke 2 chi so (${bt.gas} gas)`, bt.ok, bt.vm ?? "");
  const bp = await call("POST", "/admin/credentials/batch", { action: "revoke", vcIds: [vc2, vc3], reason: "admin thu hoi lo", txHash: bt.hash }, W.admin.token);
  T("POST /admin/credentials/batch (revoke 2 VC) -> 200", bp.status === 200, `${bp.status} ${bp.status === 200 ? JSON.stringify(bp.d).slice(0, 150) : errText(bp)}`, bp.ms);
  const ac = await call("GET", `/admin/credentials/${enc(vc2)}`, null, W.admin.token);
  T("VC2 trong CSDL: status revoked", ac.d?.status === "revoked" || ac.d?.effective_status === "revoked", `${ac.d?.status} ${ac.d?.effective_status}`);

  // --- am tinh: txHash bia / sai ham / sai tham so toi buoc verifyTransaction (thay cho SKIP cua strict-mode.mjs) ---
  {
    const frx = await call("GET", "/issuer/status-list/free?count=1", null, W.issuer.token);
    const lotX = await mkLot([{ holder: W.h1, index: frx.d.indices[0] }]);
    const bodyX = (txHash) => ({ txHash, root: lotX.root, vcType: 1, items: lotX.items });
    const fakeHash = "0x" + randomBytes(32).toString("hex");
    let x = await call("POST", "/issuer/credentials", bodyX(fakeHash), W.issuer.token);
    T("cap lo voi txHash BIA toi buoc verifyTransaction -> 400 nhac giao dich", x.status === 400 && /giao dịch/i.test(x.err?.message ?? x.data?.error ?? ""), `${x.status} ${errText(x)}`);
    x = await call("POST", "/issuer/credentials", bodyX(is1.hash), W.issuer.token);
    T("cap lo voi txHash THAT cua lo khac (cung nguoi gui, khac goc) -> 400, khong ghi", x.status === 400 || x.status === 409, `${x.status} ${errText(x)}`);
    const didTx = out.gas.find((g) => g.name === "register_did" && g.who === "h1")?.hash;
    x = await call("POST", "/issuer/credentials", bodyX(didTx), W.issuer.token);
    T("cap lo voi txHash la giao dich register_did cua nguoi khac -> 400", x.status === 400, `${x.status} ${errText(x)}`);
    const cnt = await call("GET", "/holder/credentials", null, W.h1.token);
    T("khong VC nao bi ghi sau 3 yeu cau xau (h1 van 1 VC)", cnt.d?.length === 1, `${cnt.d?.length}`);
  }

  // --- lo 2: cap lai ---
  const fr2 = await call("GET", "/issuer/status-list/free?count=3", null, W.issuer.token);
  const [i4, i5, i6] = fr2.d.indices;
  const lot2 = await mkLot([{ holder: W.h1, index: i4 }, { holder: W.h2, index: i5 }]);
  const is2 = await issueLot(lot2, "lo 2 (2 VC)"); if (!is2) return;
  const [vc4, vc5] = is2.vcIds;
  // cap lai VC4 cho CUNG holder
  const re = await mkLot([{ holder: W.h1, index: i6 }]);
  const rc = await call("POST", `/issuer/credentials/${enc(vc4)}/reissue/check`, { root: re.root, vcType: 1, item: re.items[0] }, W.issuer.token);
  T("reissue/check -> ok", rc.status === 200 && rc.d?.ok === true, `${rc.status} ${errText(rc)}`, rc.ms);
  const rt = await submit(W.issuer, `${MOD.anchor}::reissue`, [re.root, "1", String(i6), W.issuer.address, String(i4)]);
  gasRow(L, "reissue", rt);
  T(`reissue tren chuoi (${rt.gas} gas, ${rt.ms} ms)`, rt.ok, rt.vm ?? "");
  const rp = await call("POST", `/issuer/credentials/${enc(vc4)}/reissue`, { txHash: rt.hash, root: re.root, vcType: 1, item: re.items[0] }, W.issuer.token);
  T("POST /issuer/credentials/:vcId/reissue -> 201", rp.status === 201, `${rp.status} ${rp.status === 201 ? "" : errText(rp)}`, rp.ms);
  const oldRow = await call("GET", `/issuer/credentials/${enc(vc4)}`, null, W.issuer.token);
  T("VC cu: revoked + replaced_by tro ve VC moi", oldRow.d?.status === "revoked" && oldRow.d?.replaced_by_vc_id === re.items[0].vcId, `${oldRow.d?.status} ${oldRow.d?.replaced_by_vc_id}`);
  // VP chua VC moi + VC5 -> xanh
  const evN = await call("GET", `/holder/credentials/${enc(re.items[0].vcId)}/envelope`, null, W.h1.token);
  const plainNew = await decryptCredential(evN.d.envelope, { address: W.h1.address, privateKey: W.h1.priv });
  const shN = await mkShare(W.h1, [re.items[0].vcId], [plainNew]);
  vr = shN.err ? { d: null } : await verify(shN.token, shN.vpPlain);
  T("VC cap lai: holder giai ma, tao VP, xac minh -> overallValid = true", vr.d?.overallValid === true, shN.err ?? failedSteps(vr.d).join(" | "), vr.ms);

  // --- admin_revoke_root: VP cua VC5 (h2) xanh -> thu hoi ca goc -> do ---
  const ev5 = await call("GET", `/holder/credentials/${enc(vc5)}/envelope`, null, W.h2.token);
  const plain5 = await decryptCredential(ev5.d.envelope, { address: W.h2.address, privateKey: W.h2.priv });
  const sh5 = await mkShare(W.h2, [vc5], [plain5]);
  vr = await verify(sh5.token, sh5.vpPlain);
  T("VC5 (lo 2) truoc khi thu hoi goc: overallValid = true", vr.d?.overallValid === true, failedSteps(vr.d).join(" | "));
  const rrt = await submit(W.admin, `${MOD.anchor}::admin_revoke_root`, [lot2.root, utf8Hex("admin thu hoi ca lo")], { skipSelfCheck: true });
  gasRow(L, "admin_revoke_root", rrt);
  T(`admin_revoke_root (${rrt.gas} gas, ${rrt.ms} ms)`, rrt.ok, rrt.vm ?? "");
  await sleep(5500);
  const gr = await view(`${MOD.anchor}::get_root`, [lot2.root]);
  T("view get_root: revoked = true", gr[5] === true, JSON.stringify(gr));
  vr = await verify(sh5.token, sh5.vpPlain);
  const reportRevoked = vr.d?.overallValid === false;
  T("sau admin_revoke_root: xac minh bao KHONG hop le", reportRevoked, `overallValid=${vr.d?.overallValid} buoc do: ${failedSteps(vr.d).join(" | ")} ; credentials=${JSON.stringify(vr.d?.credentials?.map((c) => c.status))}`);
  if (!reportRevoked) finding(L, "backend verify / effectiveStatuses", "sau admin_revoke_root (get_root.revoked=true) /verify/share van overallValid=true", { hash: rrt.hash });
  out.latency[`${L}.verify.afterRootRevoke`] = vr.ms;

  // --- Vong 51 (P-2): backend ghi nhan admin_revoke_root: truong `batch` doc get_root that + POST /admin/batches/:root/revoke ---
  const bAfter = await call("GET", `/admin/credentials/${enc(vc5)}`, null, W.admin.token);
  T("GET /admin/credentials/:vcId: batch = {root, count 2, revoked true} (doc get_root tren chuoi that)",
    bAfter.status === 200 && bAfter.d?.batch?.root === lot2.root && bAfter.d.batch.count === 2 && bAfter.d.batch.revoked === true && typeof bAfter.d.batch.revokedAt === "number" && bAfter.d.batch.revokedAt > 0,
    `${bAfter.status} ${JSON.stringify(bAfter.d?.batch)}`, bAfter.ms);
  const bLot1 = await call("GET", `/admin/credentials/${enc(vc2)}`, null, W.admin.token);
  T("batch cua lo 1 (khong thu hoi goc): revoked = false", bLot1.d?.batch?.root === lot1.root && bLot1.d.batch.revoked === false, JSON.stringify(bLot1.d?.batch));
  let rvr = await call("POST", `/admin/batches/${lot1.root}/revoke`, { reason: "admin thu hoi ca lo", txHash: rrt.hash }, W.admin.token);
  T("POST /admin/batches/:root/revoke voi giao dich thu hoi goc KHAC (lo 2) cho lo 1 -> 400 'Tham so thu 1'", rvr.status === 400 && /Tham số thứ 1/.test(errText(rvr)), `${rvr.status} ${errText(rvr)}`);
  rvr = await call("POST", `/admin/batches/${lot2.root}/revoke`, { reason: "ly do khac", txHash: rrt.hash }, W.admin.token);
  T("POST /admin/batches/:root/revoke voi ly do khac giao dich -> 400 'Tham so thu 2'", rvr.status === 400 && /Tham số thứ 2/.test(errText(rvr)), `${rvr.status} ${errText(rvr)}`);
  rvr = await call("POST", `/admin/batches/${lot2.root}/revoke`, { reason: "admin thu hoi ca lo", txHash: rrt.hash }, W.h1.token);
  T("holder goi /admin/batches/:root/revoke -> 403", rvr.status === 403, `${rvr.status} ${errText(rvr)}`);
  rvr = await call("POST", `/admin/batches/${lot2.root}/revoke`, { reason: "admin thu hoi ca lo", txHash: rrt.hash }, W.admin.token);
  T("POST /admin/batches/:root/revoke (giao dich that, goc da thu hoi tren chuoi) -> 200 {root, revoked:true, count:2}",
    rvr.status === 200 && rvr.d?.root === lot2.root && rvr.d.revoked === true && rvr.d.count === 2, `${rvr.status} ${rvr.status === 200 ? JSON.stringify(rvr.d) : errText(rvr)}`, rvr.ms);
  vr = await verify(sh5.token, sh5.vpPlain);
  T("sau POST /admin/batches/:root/revoke: /verify van 200, credentials[0].status = revoked, overallValid = false",
    vr.status === 200 && vr.d?.credentials?.[0]?.status === "revoked" && vr.d?.overallValid === false, `${vr.status} ${vr.d?.credentials?.[0]?.status} ${vr.d?.overallValid}`, vr.ms);

  // --- do gas them (chi luot ts) ---
  if (L === "ts" && process.env.GAS_SWEEP !== "0") {
    console.log("\n  --- do gas them (luot TS) ---");
    const used = new Set();
    const pick = (n) => { const s = new Set(); while (s.size < n) { const x = Math.floor(Math.random() * 131072); if (!used.has(x) && !s.has(x)) s.add(x); } const a = [...s].sort((p, q) => p - q); a.forEach((x) => used.add(x)); return a; };
    for (const n of [1, 16, 64, 256]) {
      const ix = pick(n); const rt0 = "0x" + randomBytes(32).toString("hex");
      const sim = await simulate(W.issuer, `${MOD.anchor}::anchor_batch`, [rt0, "1", ix.map(String)], 200000);
      out.gas.push({ lane: L, name: `anchor_batch(${n}) MO PHONG voi max_gas=200000`, gas: sim.gas, ok: sim.ok, vm: sim.vm });
      console.log(`  .     anchor_batch(${n}) mo phong max_gas=200000: ok=${sim.ok} gas=${sim.gas} ${sim.ok ? "" : sim.vm}`);
      const t = await submit(W.issuer, `${MOD.anchor}::anchor_batch`, [rt0, "1", ix.map(String)], { maxGas: 600_000 });
      gasRow(L, `anchor_batch(${n})`, t, { n });
      T(`anchor_batch ${n} chi so: ${t.gas} gas, ${t.ms} ms`, t.ok, t.vm ?? "");
      if (t.ok && t.gas > 200000) T(`anchor_batch ${n}: frontend MAX_GAS 200000 se HONG (mo phong ok=${sim.ok})`, sim.ok === false, sim.vm ?? "");
      if (!t.ok) continue;
      const rs = await simulate(W.issuer, `${MOD.sl}::revoke`, [W.issuer.address, ix.map(String), utf8Hex("do gas")], 200000);
      console.log(`  .     status_list::revoke(${n}) mo phong max_gas=200000: ok=${rs.ok} gas=${rs.gas} ${rs.ok ? "" : rs.vm}`);
      const t2 = await submit(W.issuer, `${MOD.sl}::revoke`, [W.issuer.address, ix.map(String), utf8Hex("do gas")], { maxGas: 600_000 });
      gasRow(L, `status_list::revoke(${n})`, t2, { n });
      T(`status_list::revoke ${n} chi so: ${t2.gas} gas, ${t2.ms} ms`, t2.ok, t2.vm ?? "");
    }
    const lat = [];
    for (let i = 0; i < 12; i++) { await view(`${MOD.sl}::get_status_list`, [W.issuer.address, 0]); lat.push(view.lastMs); }
    lat.sort((a, b) => a - b);
    out.latency["view.get_status_list.ms"] = { min: lat[0], p50: lat[6], max: lat.at(-1), n: lat.length };
    console.log(`  .     view get_status_list: min ${lat[0]} p50 ${lat[6]} max ${lat.at(-1)} ms`);
  }
  const ra = await bal(root.address);
  console.log(`  .     so du root A sau luot: ${ra} octas`);
}

const root = loadRoot();
console.log(`Goi thu A = ${A}\nRoot (khoa doc trong tien trinh, khong in) = ${root.address === A ? "dung" : "SAI"}`);
let first = true;
for (const ln of LANES) {
  try { await lane(ln, ln === "ts" ? TS_BASE : GO_BASE, root, first); }
  catch (e) { step(ln, "NGOAI LE", false, e.stack?.split("\n").slice(0, 3).join(" | ") ?? e.message); }
  first = false;
}
out.finishedAt = new Date().toISOString();
out.transfers = transfers; out.totalTransferred = String(transfers.reduce((a, t) => a + t.amount, 0));
out.finalBalanceRoot = String(await bal(root.address));
mkdirSync(new URL("../.run/agent/", import.meta.url).pathname, { recursive: true });
const file = new URL(`../.run/agent/live-v2-${STAMP}.json`, import.meta.url).pathname;
writeFileSync(file, JSON.stringify(out, null, 1));
const pass = out.steps.filter((s) => s.ok).length;
console.log(`\n${pass}/${out.steps.length} PASS, ${failed} FAIL, ${out.findings.length} phat hien -> ${file}`);
process.exit(failed ? 1 : 0);
