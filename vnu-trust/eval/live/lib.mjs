// Thu vien do tren HE THONG THAT (Render + Neon + Pinata + Movement testnet).
//
// Chay bang tsx de import duoc ma TypeScript cua giao dien (dung CHINH ma giao dien dung):
//   cd frontend && ../tests/node_modules/.bin/tsx ../eval/live/<tep>.mjs
// KHONG dung Aptos SDK: giao dich BCS hoa qua /transactions/encode_submission, ky bang @noble.
// Khoa rieng chi nam trong bo nho va $LIVE_HOME/ (mac dinh ~/.vnu-trust-prod-9ef9)/wallets.json (700/600, ngoai repo); moi tep ket
// qua deu duoc loc (scrub) khoa/JWT truoc khi ghi.
import { createRequire } from "node:module";
import { performance } from "node:perf_hooks";
import { mkdirSync, writeFileSync, readFileSync, chmodSync } from "node:fs";
import { dirname } from "node:path";
import { randomUUID, randomBytes } from "node:crypto";
import { gunzipSync } from "node:zlib";

import { CFG, MOD, HOME, guardApiBase } from "./config.mjs";
import { quantile } from "./stats.mjs";
import { canonicalize, sha3_256Hex, signMessage } from "../../frontend/src/lib/wallet";
import { signingMessage, hexToBytes } from "../../frontend/src/lib/bcs";
import { buildTree, leafOf } from "../../frontend/src/lib/merkle";
import { verifyPayload } from "../../frontend/src/lib/verify";
import { sealForInbox, decryptCredential, ackSecretOf, ackSecretFromEpk, inboxTagFromEpk, encryptShare, decryptShare, checkCredential } from "../../frontend/src/lib/vcCrypto";
import { vcIdHash } from "../../frontend/src/lib/vcid";
import { createProof, stripProof } from "../../frontend/src/lib/dataIntegrity";
import { presentationPayload } from "../../frontend/src/lib/verify";
import { buildDidDocument } from "../../frontend/src/lib/didProfile";
import { buildApprovalVc } from "../../frontend/src/lib/approvalVc";
import { loadErrorTable, entryPayload } from "../../scripts/lib/chain-tx.mjs";

// @noble nam trong node_modules cua frontend: nap qua createRequire de khong phai chep tep (xem scripts/lib.sh).
const req = createRequire(new URL("../../frontend/package.json", import.meta.url));
const { ed25519 } = req("@noble/curves/ed25519");
const { sha3_256 } = req("@noble/hashes/sha3");

export { CFG, MOD, canonicalize, sha3_256Hex, signMessage, decryptShare, vcIdHash };

// ---------------------------------------------------------------- tien ich
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const now = () => performance.now(); // dong ho don dieu
export const hex = (b) => "0x" + Buffer.from(b).toString("hex");
export const utf8Hex = (s) => hex(new TextEncoder().encode(s));
export const normAddr = (a) => "0x" + String(a ?? "").toLowerCase().replace(/^0x/, "").padStart(64, "0");
export const rms = (x) => Math.round(x);
export const stamp = () => new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
export const MOVE = 100_000_000n; // 1 MOVE = 1e8 octa

function ensureHome() {
  mkdirSync(HOME, { recursive: true, mode: 0o700 });
  chmodSync(HOME, 0o700);
}

// ---------------------------------------------------------------- che bi mat khi ghi tep
const SECRETS = new Set();
const JWT_RE = /eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/g;
/** Dang ky mot bi mat (khoa rieng, JWT, ackSecret, khoa chia se) de khong bao gio lot vao tep ket qua. */
export function secret(s) {
  if (typeof s === "string" && s.length >= 12) { SECRETS.add(s); SECRETS.add(s.replace(/^0x/, "")); }
  return s;
}
export function scrub(text) {
  let s = String(text);
  for (const k of SECRETS) if (k.length >= 12) s = s.split(k).join("[che]");
  return s.replace(JWT_RE, "[jwt]");
}

// ---------------------------------------------------------------- ghi ket qua
export class Rec {
  constructor(file, meta = {}) {
    this.file = file;
    this.data = {
      meta: { startedAt: new Date().toISOString(), api: CFG.API, pkg: CFG.PKG, root: CFG.ROOT, node: process.version, ...meta },
      steps: [], tx: [], calls: [], verify: [], refs: {}, errors: [], cases: [],
    };
    this.n429 = 0;
    this.failed = 0;
  }
  /** Mot buoc kiem: {name, ok, ms, status, msg}; `extra` them truong (k, bytes...). */
  step(name, ok, ms, status, msg = "", extra = {}) {
    const row = { name, ok: !!ok, ms: ms == null ? null : rms(ms), status: status ?? null, msg: scrub(msg).slice(0, 300), ...extra };
    this.data.steps.push(row);
    if (!ok) this.failed++;
    console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${row.ms != null ? ` (${row.ms} ms)` : ""}${row.msg ? `  -> ${row.msg.slice(0, 170)}` : ""}`);
    return row;
  }
  /** Mot giao dich tren chuoi: {name, gas, ms, hash, vm}. `r` la ket qua cua submit(). */
  tx(name, r, extra = {}) {
    const row = { name, ok: r.ok, gas: r.gas, ms: rms(r.ms), msPost: rms(r.msPost), hash: r.hash, vm: r.vm, ...extra };
    if (r.selfCheck === false) row.selfCheck = false;
    this.data.tx.push(row);
    if (!r.ok) this.failed++;
    console.log(`  ${r.ok ? "TX  " : "TXERR"}  ${name}  gas=${r.gas} ms=${row.ms}${r.ok ? "" : "  vm=" + r.vm}`);
    return row;
  }
  /**
   * Mot ca kiem co ma so (bo 03-flows): {id, group, desc, expect, actual, ok, kind?, gas?, ms?}.
   * kind="observe": chi ghi nhan quan sat thuc te, khong tinh dat/hong (ok luu null).
   */
  case(c) {
    const observe = c.kind === "observe";
    const row = {
      id: c.id, group: c.group, desc: c.desc, kind: observe ? "observe" : "check",
      expect: scrub(String(c.expect ?? "")).slice(0, 300), actual: scrub(String(c.actual ?? "")).slice(0, 400),
      ok: observe ? null : !!c.ok, ...(c.gas != null ? { gas: c.gas } : {}), ...(c.ms != null ? { ms: rms(c.ms) } : {}),
    };
    this.data.cases.push(row);
    if (!observe && !row.ok) this.failed++;
    const tail = observe ? `  -> ${row.actual}` : row.ok ? "" : `  -> can: ${row.expect}; duoc: ${row.actual}`;
    console.log(`  ${observe ? "OBS " : row.ok ? "PASS" : "FAIL"}  [${row.id}] ${row.desc}${tail.slice(0, 260)}`);
    return row;
  }
  error(where, e) {
    const msg = scrub(e?.stack?.split("\n").slice(0, 3).join(" | ") ?? String(e)).slice(0, 500);
    this.data.errors.push({ where, msg });
    this.failed++;
    console.log(`  LOI   ${where}: ${msg}`);
  }
  save() {
    this.data.meta.finishedAt = new Date().toISOString();
    this.data.meta.n429 = this.n429;
    this.data.meta.failed = this.failed;
    mkdirSync(dirname(this.file), { recursive: true });
    writeFileSync(this.file, scrub(JSON.stringify(this.data, null, 1)));
    console.log(`\nDa ghi ${this.file}`);
  }
}

// ---------------------------------------------------------------- vi
export function mkWallet(priv, name = "") {
  const pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0])));
  secret(hex(priv));
  // keyPair: de dung duoc signMessage() cua giao dien
  return { name, priv, pub, address, publicKeyHex: hex(pub), did: `did:vnu:${address}`, keyPair: { privateKey: priv }, token: null };
}
export const randomWallet = (name = "") => mkWallet(ed25519.utils.randomPrivateKey(), name);

const WFILE = `${HOME}/wallets.json`;
function readStore() { try { return JSON.parse(readFileSync(WFILE, "utf8")); } catch { return {}; } }
/** Nap vi theo ten tu $LIVE_HOME/ (mac dinh ~/.vnu-trust-prod-9ef9)/wallets.json; chua co thi tao (create) va luu NGAY, truoc khi nap tien. */
export function walletNamed(name, { create = true } = {}) {
  ensureHome();
  const st = readStore();
  if (st[name]) return mkWallet(Uint8Array.from(Buffer.from(st[name].privateKeyHex.replace(/^0x/, ""), "hex")), name);
  if (!create) return null;
  const w = randomWallet(name);
  st[name] = { address: w.address, privateKeyHex: hex(w.priv), createdAt: new Date().toISOString() };
  writeFileSync(WFILE, JSON.stringify(st, null, 1), { mode: 0o600 });
  chmodSync(WFILE, 0o600);
  return w;
}
export function listWallets() { return Object.entries(readStore()).map(([name, v]) => ({ name, address: v.address })); }

// ---------------------------------------------------------------- fullnode
export const nodeStats = { n429: 0, retries: 0 };
const jpost = (b) => ({ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b) });

/** Goi fullnode. GET va /view thu lai (429/5xx/loi mang) co lui; POST giao dich CHI thu lai khi 429 (bi tu choi truoc khi
 *  nut nhan nen khong the gui doi). Aptos testnet an danh: 40.000 compute units / 300 s / IP => CHAIN_GAP_MS gian nhip,
 *  CHAIN_API_KEY (moi truong) gan Authorization: Bearer. */
let lastNodeCall = 0;
export async function node(path, init, o = {}) {
  const retry = o.retry ?? (!init || (init.method ?? "GET") === "GET");
  const max = retry ? 10 : 8;
  const gap = Number(process.env.CHAIN_GAP_MS) > 0 ? Number(process.env.CHAIN_GAP_MS) : 0;
  const key = process.env.CHAIN_API_KEY;
  let lastErr;
  for (let k = 0; k < max; k++) {
    const wait = lastNodeCall + gap - Date.now();
    if (wait > 0) await sleep(wait);
    let res;
    try {
      const headers = key ? { ...init?.headers, authorization: `Bearer ${key}` } : init?.headers;
      res = await fetch(CFG.NODE + path, { ...init, headers, signal: AbortSignal.timeout(30_000) });
    } catch (e) {
      lastNodeCall = Date.now();
      lastErr = e;
      if (!retry || k === max - 1) throw e;
      nodeStats.retries++;
      await sleep(800 * 2 ** k);
      continue;
    }
    lastNodeCall = Date.now();
    if ((res.status === 429 || (retry && res.status >= 500)) && k < max - 1) {
      if (res.status === 429) nodeStats.n429++;
      nodeStats.retries++;
      const ra = Number(res.headers.get("retry-after"));
      const ms = Number.isFinite(ra) && ra > 0 ? Math.min(ra * 1000, 60_000) : Math.min(2000 * 2 ** k, 60_000);
      if (res.status === 429) console.error(`  (429 tu fullnode: cho ${Math.round(ms / 1000)} s roi thu lai)`);
      await sleep(ms);
      continue;
    }
    const text = await res.text();
    let body; try { body = text ? JSON.parse(text) : null; } catch { body = text; }
    if (!res.ok) {
      const e = new Error(`fullnode ${res.status}: ${typeof body === "object" ? body?.message : String(body).slice(0, 120)}`);
      e.status = res.status; e.body = body;
      throw e;
    }
    return body;
  }
  throw lastErr;
}

const viewState = { lastEnd: -Infinity };
/** View co thu lai va khoang nghi >= VIEW_GAP giua hai view. counter: {n, waitMs, rtt[]} de dem. */
export async function view(fn, args = [], o = {}) {
  const gap = o.gap ?? CFG.VIEW_GAP;
  const wait = Math.max(0, viewState.lastEnd + gap - now());
  if (wait > 0) await sleep(wait);
  const t0 = now();
  try {
    return await node("/view", jpost({ function: fn, type_arguments: [], arguments: args }), { retry: true });
  } finally {
    const t1 = now();
    viewState.lastEnd = t1;
    if (o.counter) {
      o.counter.n++; o.counter.waitMs += wait; o.counter.rtt.push(t1 - t0);
      const nm = String(fn).split("::").pop(); // dem theo ten view: verify.ts moi phai goi get_status_list, KHONG goi get_status
      o.counter.by ??= {}; o.counter.by[nm] = (o.counter.by[nm] ?? 0) + 1;
    }
  }
}

export async function balance(a) {
  try { return BigInt(await node(`/accounts/${a}/balance/0x1::aptos_coin::AptosCoin`)); }
  catch (e) { if (e.status >= 400 && e.status < 500) return 0n; throw e; }
}
async function seq(a) {
  try { return (await node(`/accounts/${a}`)).sequence_number; }
  catch (e) { if (e.status >= 400 && e.status < 500) return "0"; throw e; }
}
/** So thu tu hien tai cua vi (de gui lien tiep bang submit(..., {seq})). */
export const seqOf = seq;

/** Thoi diem cua so cai (giay), tu ledger_timestamp cua GET /v1/ - dong ho hop dong dung de so han uy quyen. */
export async function chainNow() {
  const j = await node("/");
  return Math.floor(Number(BigInt(j.ledger_timestamp) / 1_000_000n));
}
/** Giao dich theo ma bam, hoac null neu chua co. */
export async function txByHash(hash) {
  try { return await node(`/transactions/by_hash/${hash}`, undefined, { retry: true }); }
  catch (e) { if (e.status === 404) return null; throw e; }
}
let gasPrice = null;
async function price() {
  if (!gasPrice) { try { gasPrice = String((await node("/estimate_gas_price")).gas_estimate || 100); } catch { gasPrice = "100"; } }
  return gasPrice;
}
/** Han muc gas toi da ma vi con tra noi (de khong bi tu choi vi khong du so du tam giu). */
async function capGas(w, want) {
  const b = await balance(w.address);
  const p = BigInt(await price());
  const afford = Number((b > 1_000_000n ? b - 1_000_000n : 0n) / p);
  return Math.max(1000, Math.min(want, afford));
}

/**
 * Ky + gui + cho xac nhan, giong duong ky cua giao dien. Tra {ok, hash, vm, gas, ms, msPost, events, version}.
 * ms = tu luc bat dau (lay so thu tu, ma hoa, ky) toi khi xac nhan; msPost = tu luc POST /transactions.
 * Giao dich that bai tren chuoi KHONG nem loi (ok=false, vm). Cho toi da 90 s.
 * o.seq: so thu tu dung san (gui lien tiep nhieu giao dich cua mot vi); khong co thi hoi fullnode.
 * accept_root KHONG BAO GIO duoc gui that tu bo do nay (chi mo phong), ke ca qua `via`.
 * v3: o.typeArgs = type_arguments (mac dinh []); o.via = dia chi multisig: gui giao dich THUC THI cua hoi dong,
 * payload multisig_payload LUON kem transaction_payload tuong minh (giong scripts/lib/chain-tx.mjs). Giao dich ngoai cua
 * multisig co the `success` trong khi giao dich ben trong hong => chi tinh ok khi co su kien TransactionExecutionSucceeded
 * va khong co TransactionExecutionFailed (R3); loi ben trong duoc dich ra vm de abortCodeOf() doc duoc.
 */
export async function submit(w, fn, args, o = {}) {
  if (/::accept_root$/.test(fn)) throw new Error("tu choi: bo do khong bao gio gui accept_root that");
  const maxGas = await capGas(w, o.maxGas ?? 50_000);
  const t0 = now();
  const inner = entryPayload(fn, args, o.typeArgs ?? []);
  const tx = {
    sender: w.address, sequence_number: o.seq != null ? String(o.seq) : await seq(w.address), max_gas_amount: String(maxGas),
    gas_unit_price: await price(), expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 120),
    payload: o.via ? { type: "multisig_payload", multisig_address: o.via, transaction_payload: inner } : inner,
  };
  const message = await node("/transactions/encode_submission", jpost(tx), { retry: true });
  // W-01: tu dung lai thong diep ky, so voi fullnode. Lech chi ghi co (khong chan do dac).
  let selfCheck;
  if (!o.skipSelfCheck && !o.via) {
    try { selfCheck = hex(signingMessage(tx, CFG.CHAIN_ID)) === hex(hexToBytes(message)); } catch { selfCheck = null; }
  }
  const sig = ed25519.sign(hexToBytes(message), w.priv);
  const tPost = now();
  const pend = await node("/transactions", jpost({ ...tx, signature: { type: "ed25519_signature", public_key: w.publicKeyHex, signature: hex(sig) } }), { retry: false });
  for (;;) {
    let t = null;
    try { t = await node(`/transactions/by_hash/${pend.hash}`, undefined, { retry: false }); } catch { /* 404 khi chua len so cai */ }
    if (t && t.type !== "pending_transaction") {
      const t1 = now();
      let ok = !!t.success, vm = t.vm_status;
      if (ok && o.via) {
        const evs = t.events ?? [];
        const failed = evs.find((e) => /TransactionExecutionFailed/.test(String(e.type)));
        const good = evs.some((e) => /TransactionExecutionSucceeded/.test(String(e.type)));
        if (!good || failed) {
          ok = false;
          const code = /"error_code":\s*"?(\d+)/.exec(JSON.stringify(failed?.data ?? {}))?.[1];
          vm = `multisig: giao dich ngoai thanh cong nhung ${failed ? "co TransactionExecutionFailed" : "khong co TransactionExecutionSucceeded"}`
            + (code ? ` abort 0x${Number(code).toString(16)}` : "");
        }
      }
      return { ok, hash: pend.hash, vm, gas: Number(t.gas_used ?? 0), events: t.events ?? [], version: t.version, ms: t1 - t0, msPost: t1 - tPost, selfCheck, maxGas };
    }
    if (now() - t0 > 90_000) throw new Error("giao dich chua xac nhan sau 90 s: " + pend.hash);
    await sleep(300);
  }
}

/** Mo phong (chu ky toan 0 + khoa cong khai that): do gas_used, khong ghi gi. */
// Tran gas mo phong ha theo so du (vi thu it tien: fullnode tra INSUFFICIENT_BALANCE truoc khi chay toi abort).
export async function simulate(w, fn, args, maxGas = 200_000, o = {}) {
  const tx = {
    sender: w.address, sequence_number: await seq(w.address), max_gas_amount: String(await capGas(w, maxGas)),
    gas_unit_price: await price(), expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 120),
    payload: entryPayload(fn, args, o.typeArgs ?? []),
  };
  const r = await node("/transactions/simulate", jpost({ ...tx, signature: { type: "ed25519_signature", public_key: w.publicKeyHex, signature: "0x" + "00".repeat(64) } }), { retry: false });
  return { ok: !!r[0].success, vm: r[0].vm_status, gas: Number(r[0].gas_used) };
}

/**
 * Ma abort cua hop dong theo so hex ("0x3e9" -> "NOT_ROOT_ADMIN"); vm_status chi kem ma hex, khong kem ten.
 * v3: SINH LUC CHAY tu contracts-v2/sources/utils/errors.move (cung bang voi decodeAbort cua scripts/lib/chain-tx.mjs),
 * khong chep tay de khong lech so hieu khi hop dong doi. Khong doc duoc tep => bang rong (expectAbort van so ma hex).
 */
export const ABORT = (() => {
  try {
    return Object.fromEntries(Object.entries(loadErrorTable()).map(([n, name]) => ["0x" + Number(n).toString(16), String(name).replace(/^E_/, "")]));
  } catch { return {}; }
})();
/** Ma abort (hex nho nhat o cuoi chuoi) trong vm_status, hoac null. */
export function abortCodeOf(vm) {
  const m = [...String(vm ?? "").matchAll(/0x[0-9a-f]{1,6}(?![0-9a-f])/gi)];
  return m.length ? m[m.length - 1][0].toLowerCase() : null;
}
/**
 * Mo phong va khang dinh giao dich PHAI abort dung ma `hexCode` (vd "0x3ec"). Khong ghi gi len chuoi.
 * Tra {ok, vm, got, name, gas}: ok=true khi mo phong that bai va ma abort cuoi cung bang hexCode.
 * Loi tu fullnode (vd tu choi mo phong) cung tra ok=false kem thong diep, khong nem ra ngoai.
 */
export async function expectAbort(w, fn, args, hexCode, maxGas = 50_000) {
  const want = String(hexCode).toLowerCase();
  let r;
  try { r = await simulate(w, fn, args, maxGas); }
  catch (e) { return { ok: false, vm: `loi mo phong: ${String(e.message).slice(0, 200)}`, got: null, name: null, gas: null, want }; }
  const got = r.ok ? null : abortCodeOf(r.vm);
  return { ok: !r.ok && got === want, vm: r.ok ? "mo phong THANH CONG (khong abort)" : r.vm, got, name: got ? ABORT[got] ?? null : null, gas: r.gas, want };
}

/** Ngan hang cap gas: 0x1::aptos_account::transfer. Chi dung trong bo do nay; ung dung khong co chuc nang chuyen token. */
export async function fundFrom(bank, to, octas) {
  if (process.env.LIVE_DRY_MINT === "1") { // CHI de chay thu tren fullnode gia (tests/fakes/fake-chain-v3-http.mjs): POST /mint, khong co o chuoi that
    if (!/^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//.test(CFG.NODE + "/")) throw new Error("LIVE_DRY_MINT=1 chi duoc dung voi fullnode loopback, nhan " + CFG.NODE);
    const r = await fetch(`${CFG.NODE.replace(/\/v1$/, "")}/mint?address=${to.address}&amount=${octas}`, { method: "POST" });
    if (!r.ok) throw new Error("mint gia that bai: " + r.status);
    return { ok: true, hash: "0x" + "00".repeat(32), vm: "dry mint", gas: 0, events: [], ms: 0, msPost: 0, maxGas: 0 };
  }
  const t = await submit(bank, "0x1::aptos_account::transfer", [to.address, String(octas)], { skipSelfCheck: true, maxGas: 20_000 });
  if (!t.ok) throw new Error("cap gas that bai: " + t.vm);
  return t;
}

// ---------------------------------------------------------------- API cua dich vu
const LAST_CALL = `${HOME}/last-call`;
const LAST_LOGIN = `${HOME}/last-login`;
const readNum = (f) => { try { const n = Number(readFileSync(f, "utf8")); return Number.isFinite(n) ? n : null; } catch { return null; } };
const writeNum = (f, n) => { try { ensureHome(); writeFileSync(f, String(n), { mode: 0o600 }); } catch { /* khong quan trong */ } };
const PREV_CALL = readNum(LAST_CALL); // thoi diem (ms epoch) cua yeu cau API cuoi truoc khi tien trinh nay chay
/** Yeu cau API dau tien cua tien trinh duoc coi la "lanh" neu >= 15 phut khong ai goi. */
export const COLD_AT_START = PREV_CALL == null || Date.now() - PREV_CALL >= 15 * 60_000;
let firstCall = true;

/** Nhan on dinh cho mot yeu cau (bo id/hex/token) de gom mau theo tuyen. */
export function labelOf(method, path) {
  const p = path.split("?")[0]
    .replace(/urn(:|%3A)uuid(:|%3A)[0-9a-fA-F-]+/gi, ":vcId")
    .replace(/0x[0-9a-fA-F]{16,}/g, ":hex")
    .replace(/\/(verify\/share|holder\/shares)\/[^/]+/, "/$1/:token")
    .replace(/\/ipfs\/(?!pin\b)[A-Za-z0-9]{20,}/, "/ipfs/:cid");
  return `${method} ${p}`;
}

/**
 * Tao ham call(method, path, body, token, opts) do ms MOI cuoc goi. 429 tu thu lai (dem, KHONG tinh vao do tre);
 * GET gap 502/503/504 (Render ngu dong) thu lai toi 3 lan. opts: {name, timeout}.
 * Tra {status, data, d, err, ms, bytes, reqBytes, n429}; d = data.data (phong bi {success,data,error}).
 */
export function mkApi(rec) {
  return async function call(method, path, body, token, o = {}) {
    const name = o.name ?? labelOf(method, path);
    const payload = body == null ? undefined : JSON.stringify(body);
    const reqBytes = payload ? Buffer.byteLength(payload) : 0;
    const headers = { ...(payload ? { "content-type": "application/json" } : {}), ...(token ? { authorization: "Bearer " + token } : {}) };
    let n429 = 0, n5xx = 0, last;
    for (let attempt = 0; attempt < 9; attempt++) {
      const t0 = now();
      let res, text;
      try {
        res = await fetch(CFG.API + path, { method, headers, body: payload, signal: AbortSignal.timeout(o.timeout ?? 120_000) });
        text = await res.text();
      } catch (e) {
        if (method !== "GET" || attempt >= 2) throw e;
        await sleep(2000);
        continue;
      }
      const ms = now() - t0;
      if (res.status === 429 && attempt < 8) {
        n429++;
        const ra = Number(res.headers.get("retry-after"));
        await sleep(Math.max(Number.isFinite(ra) ? ra * 1000 : 0, 4000 + 2000 * n429));
        continue;
      }
      if (method === "GET" && [502, 503, 504].includes(res.status) && n5xx < 3) { n5xx++; await sleep(5000); continue; }
      let data; try { data = text ? JSON.parse(text) : null; } catch { data = text.slice(0, 300); }
      const cold = firstCall && COLD_AT_START;
      firstCall = false;
      last = { status: res.status, data, d: data?.data, err: data?.error, ms, bytes: Buffer.byteLength(text), reqBytes, n429 };
      if (rec) {
        rec.n429 += n429;
        rec.data.calls.push({ name, method, status: res.status, ms: Math.round(ms * 10) / 10, bytes: last.bytes, reqBytes, n429, ...(cold ? { cold: true } : {}), ...(n5xx ? { n5xx } : {}) });
      }
      writeNum(LAST_CALL, Date.now());
      return last;
    }
    return last;
  };
}
export const errText = (r) => scrub(JSON.stringify(r?.err ?? r?.data)).slice(0, 220);

/** Doc /status/<issuer>/<purpose>: tra bit (Uint8Array) tu danh sach bit nen gzip + base64url. */
export const decodeList = (enc) => new Uint8Array(gunzipSync(Buffer.from(String(enc).slice(1), "base64url")));
export const bitAt = (bits, i) => (bits[i >> 3] & (0x80 >> (i & 7))) !== 0;

/**
 * Dang nhap bang chu ky nonce, co NHIP: moi lan cach lan truoc >= 6,5 s (dong ho don dieu trong tien trinh,
 * moc thoi gian trong tep giua cac tien trinh) de khong cham tran 20/phut cua /auth/*.
 * Tra {ms (khong tinh thoi gian cho), waitedMs}.
 */
let lastLogin = -Infinity;
export async function login(call, w) {
  const wait1 = Math.max(0, lastLogin + CFG.LOGIN_GAP - now());
  const prev = readNum(LAST_LOGIN);
  const wait2 = prev == null ? 0 : Math.max(0, prev + CFG.LOGIN_GAP - Date.now());
  const waited = Math.max(wait1, wait2);
  if (waited > 0) await sleep(waited);
  lastLogin = now();
  writeNum(LAST_LOGIN, Date.now());
  const ch = await call("POST", "/auth/challenge", { address: w.address }, null, { name: "POST /auth/challenge" });
  if (ch.status !== 200) throw new Error(`challenge ${ch.status} ${errText(ch)}`);
  const vf = await call("POST", "/auth/verify", { address: w.address, nonce: ch.d.nonce, signature: signMessage(w, ch.d.message) }, null, { name: "POST /auth/verify" });
  if (vf.status !== 200) throw new Error(`verify ${vf.status} ${errText(vf)}`);
  w.token = secret(vf.d.token);
  w.role = vf.d.entity?.role;
  return { ms: ch.ms + vf.ms, waitedMs: waited };
}

/** Kiem rao truoc khi lam bat cu dieu gi: dung dich vu Go that, VERIFY_ONCHAIN=true, goc hop dong dung root. */
export async function preflight(call) {
  guardApiBase();
  const h = await call("GET", "/health", null, null, { name: "preflight GET /health" });
  if (h.status !== 200 || h.d?.backend !== "go" || h.d?.verifyOnChain !== true) {
    throw new Error(`/health khong dat (can backend=go, verifyOnChain=true): ${h.status} ${errText(h)}`);
  }
  const ra = await view(`${MOD.auth}::get_root_admin`, []);
  if (normAddr(ra?.[0]) !== normAddr(CFG.ROOT)) {
    throw new Error(`get_root_admin=${ra?.[0]} khac ROOT_ADDRESS=${CFG.ROOT}: sai goi hop dong hoac sai root`);
  }
  return { health: h.d, ms: h.ms, cold: COLD_AT_START };
}

/** Chuoi hex (co/khong 0x) dung 32768 ky tu => Uint8Array(16384); sai gi cung => null (cung quy tac voi chainViews() trong frontend/src/lib/verify.ts). */
export function parseStatusListHex(x) {
  if (typeof x !== "string") return null;
  const h = x.replace(/^0x/, "");
  if (h.length !== 32768 || !/^[0-9a-fA-F]+$/.test(h)) return null;
  return new Uint8Array(Buffer.from(h, "hex"));
}

// ---------------------------------------------------------------- ChainViews cho verifyPayload (khong qua chain.ts/import.meta.env)
export function makeViews(counter = { n: 0, waitMs: 0, rtt: [], by: {} }) {
  const q = (fn, args) => view(fn, args, { counter });
  return {
    async getRoot(root) {
      const r = await q(`${MOD.anchor}::get_root`, [String(root).toLowerCase()]);
      if (!Array.isArray(r) || r.length < 6) return null;
      return { exists: r[0] === true, issuer: String(r[1]), vcType: Number(r[2]), revoked: r[5] === true };
    },
    /**
     * Ca dai bit (16384 byte) cua don vi cap; purpose 0 thu hoi, 1 tam ngung, 2 da dung. purpose gui dang SO (u8 cua view,
     * bai hoc #17). Tra loi khong dung dinh dang (khong phai chuoi hex 32768 ky tu) => null, giong chainViews() cua giao dien.
     */
    async getStatusList(issuer, purpose) {
      const r = await q(`${MOD.sl}::get_status_list`, [issuer, purpose]);
      return parseStatusListHex(Array.isArray(r) ? r[0] : null);
    },
    async hasActiveDid(address) {
      const r = await q(`${MOD.did}::has_active_did`, [address]);
      return Array.isArray(r) && typeof r[0] === "boolean" ? r[0] : null;
    },
    async isActiveIssuer(address) {
      const r = await q(`${MOD.auth}::is_active_issuer`, [address]);
      return Array.isArray(r) && typeof r[0] === "boolean" ? r[0] : null;
    },
    /**
     * Goi hop dong 0xb791 (92-spec C1/F3): verify.ts doi them ChainViews.getRootIndices. Thieu ham nay thi phep "Chi so thuoc dung lo
     * da neo" khong chay duoc va nhom hieu luc luon 'unknown'. Tra [] cho goc chua neo; sai dinh dang => null (giong chainViews()).
     */
    async getRootIndices(root) {
      const r = await q(`${MOD.anchor}::get_root_indices`, [String(root).toLowerCase()]);
      if (!Array.isArray(r) || !Array.isArray(r[0])) return null;
      const out = [];
      for (const x of r[0]) {
        if ((typeof x !== "string" && typeof x !== "number") || !/^\d+$/.test(String(x))) return null;
        out.push(Number(x));
      }
      return out;
    },
    /**
     * Ban ghi phe duyet cua don vi cap (authority::get_info): [approved_by, mask, cid hex, hash hex, expires_at, status].
     * Giai nhu chainViews() cua giao dien: cid = utf8 cua hex, hash ha thuong ("0x" => ""); sai dinh dang => null.
     */
    async getIssuerInfo(address) {
      const r = await q(`${MOD.auth}::get_info`, [address]);
      if (!Array.isArray(r) || r.length < 6) return null;
      const cidHex = String(r[2]).replace(/^0x/, "");
      if (cidHex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(cidHex)) return null;
      const h = String(r[3]).toLowerCase();
      return {
        approvedBy: normAddr(r[0]), vcTypeMask: Number(r[1]),
        cid: Buffer.from(cidHex, "hex").toString("utf8"), hash: h === "0x" ? "" : h,
        expiresAt: Number(r[4]), status: Number(r[5]),
      };
    },
    /** Chung thu phe duyet qua GET /approvals/{cid} (cong khai). 404 => {missing:true}; loi khac => null. */
    async getApprovalDoc(cid) {
      for (let i = 0; i < 3; i++) {
        let res;
        try { res = await fetch(`${CFG.API}/approvals/${encodeURIComponent(cid)}`, { signal: AbortSignal.timeout(60_000) }); }
        catch { await sleep(2000); continue; }
        if (res.status === 404) return { missing: true };
        if ([429, 502, 503, 504].includes(res.status)) { await sleep(4000); continue; }
        if (res.status !== 200) return null;
        let body; try { body = await res.json(); } catch { return null; }
        const doc = body?.data;
        return doc && typeof doc === "object" && !Array.isArray(doc) ? { doc } : null;
      }
      return null;
    },
  };
}

/** Xac minh ba nhom bang CHINH verifyPayload cua giao dien. ms gom ca khoang nghi giua view; netMs thi khong. */
export async function clientVerify(payload) {
  const c = { n: 0, waitMs: 0, rtt: [], by: {} };
  const t0 = now();
  const report = await verifyPayload(payload, makeViews(c));
  const ms = now() - t0;
  return { ms, netMs: ms - c.waitMs, waitMs: c.waitMs, views: c.n, viewsByName: c.by, viewP50: quantile(c.rtt, 0.5), report };
}
/** Ten cac buoc khong dat. includeAdvisory=true tinh ca canh bao ("don vi con duoc tin cay"). */
export function failedChecks(report, includeAdvisory = false) {
  return (report?.checks ?? []).filter((c) => c.passed === false && (includeAdvisory || !c.advisory)).map((c) => `${c.group}:${c.name}`);
}
/** Trang thai tung nhom: green | red | unknown. */
export function groupStates(report, includeAdvisory = true) {
  const out = {};
  for (const g of ["integrity", "issuer", "validity"]) {
    const cs = (report?.checks ?? []).filter((c) => c.group === g && (includeAdvisory || !c.advisory));
    out[g] = cs.some((c) => c.passed === false) ? "red" : cs.some((c) => c.passed === null) ? "unknown" : "green";
  }
  return out;
}

// ---------------------------------------------------------------- DID, van bang, hop thu, chia se
export function didDocOf(w) {
  // Dung CHINH buildDidDocument cua giao dien (Multikey, khong created) de tai lieu DID khop ban that.
  return buildDidDocument({ did: w.did, publicKeyHex: w.publicKeyHex });
}

const iso = (ms) => new Date(ms).toISOString();
/** Mot van bang VC 2.0 co hai muc credentialStatus tro dung danh sach cua don vi cap. */
export function buildVc({ issuer, holderDid, idx, subject = {}, validFrom, validUntil }) {
  const list = (p) => `${CFG.API}/status/${issuer.address}/${p}`;
  const entry = (p) => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
    id: `urn:uuid:${randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
    validFrom: iso(validFrom ?? Date.now() - 86_400_000),
    ...(validUntil != null ? { validUntil: iso(validUntil) } : {}),
    credentialSubject: { id: holderDid, "vnu:fullName": "Nguyen Van A", "vnu:birthDate": "2004-05-17", "vnu:degree": "Cu nhan Khoa hoc May tinh", "vnu:classification": "Gioi", "vnu:graduationYear": 2026, ...subject },
    credentialStatus: [entry("revocation"), entry("suspension")],
  };
}

/**
 * Dung mot lo van bang nhu giao dien: ky tung VC, bam, cay Merkle, niem phong hop thu mu (ma hoa that).
 * holderOf(i) -> vi nguoi nhan VC thu i. Tra {root, vcType, indices, docs, items, holders, buildMs}.
 * Tuy chon (mili giay epoch): validFrom, validUntil (trong noi dung VC), issuedAt, expiresAt (trong muc gui len may chu;
 * expiresAt phai sau issuedAt). subject: truong them cho credentialSubject.
 */
export async function buildLot({ issuer, holderOf, indices, vcType = 1, subject = {}, validFrom, validUntil, issuedAt, expiresAt }) {
  const t0 = now();
  const bare = indices.map((idx, i) => buildVc({ issuer, holderDid: holderOf(i).did, idx, subject, validFrom, validUntil }));
  // Ky Data Integrity eddsa-jcs-2022 nhu vcBuild.buildCredential (frontend/src/lib/dataIntegrity.ts);
  // contentHash (la Merkle) tinh tren VC CHUA proof, VC niem phong mang proof nhung.
  const docs = bare.map((d) => createProof(d, { wallet: issuer, purpose: "assertionMethod", created: d.validFrom }));
  const sigs = docs.map((d) => d.proof.proofValue);
  const hashes = bare.map((d) => sha3_256Hex(stripProof(d)));
  const { root, proofs } = buildTree(hashes.map(leafOf));
  const items = [];
  for (let i = 0; i < docs.length; i++) {
    const h = holderOf(i);
    const sealed = await sealForInbox(docs[i], vcIdHash(docs[i].id), [
      { address: h.address, role: "holder", ed25519PubHex: h.publicKeyHex },
      { address: issuer.address, role: "issuer", ed25519PubHex: issuer.publicKeyHex },
    ]);
    secret(sealed.ackSecret);
    items.push({
      vcId: docs[i].id, statusIndex: indices[i], contentHash: hashes[i], proofValue: sigs[i], merkleProof: proofs[i],
      envelope: sealed.envelope, inboxTag: sealed.inboxTag, ackHash: sealed.ackHash,
      issuedAt: iso(issuedAt ?? Date.now() - 60_000), expiresAt: expiresAt != null ? iso(expiresAt) : null,
    });
  }
  return { root, vcType, indices, docs, items, holders: docs.map((_, i) => holderOf(i).address), buildMs: now() - t0 };
}

/** Muc bang chung cho makePayload() tu mot VC cua lo vua dung (khong qua hop thu) - dung khi chi can xac minh. */
export function entryOfLot(lot, i, issuer) {
  return {
    plain: lot.docs[i],
    meta: {
      vcId: lot.docs[i].id, issuerAddress: issuer.address, vcType: lot.vcType, statusIndex: lot.indices[i],
      merkleRoot: lot.root, merkleProof: lot.items[i].merkleProof, proofValue: lot.items[i].proofValue,
    },
  };
}

/**
 * Phia ISSUER mo phong bi cua mot van bang do chinh minh cap (issuer la nguoi nhan role "issuer" cua phong bi):
 * lay GET /issuer/credentials/:vcId/envelope roi giai ma bang khoa rieng. Dung khi cap lai cho vi moi (mat khoa).
 */
export async function issuerOpenCredential(call, issuer, vcId) {
  const r = await call("GET", `/issuer/credentials/${encodeURIComponent(vcId)}/envelope`, null, issuer.token, { name: "GET /issuer/credentials/:vcId/envelope" });
  if (r.status !== 200 || !r.d?.envelope) throw new Error(`envelope ${r.status} ${errText(r)}`);
  return decryptCredential(r.d.envelope, { address: issuer.address, privateKey: issuer.priv });
}

// ---------------------------------------------------------------- DID nhanh (khong ghim Pinata)
const B32 = "abcdefghijklmnopqrstuvwxyz234567";
/** CID gia dung hinh dang CIDv1: "b" + 58 ky tu [a-z2-7] (hop dong chi kiem do dai 10..128; may chu kiem hinh dang). */
export function fakeCid() {
  let s = "b";
  for (const x of randomBytes(58)) s += B32[x & 31];
  return s;
}
/** register_did voi CID gia, cho cac vi chi can co DID ACTIVE de nhan vai tro. Tra {tx, cid, docHash, doc}. */
export async function registerDidFast(w, o = {}) {
  const cid = o.cid ?? fakeCid();
  const doc = didDocOf(w);
  const docHash = sha3_256Hex(doc);
  const tx = await submit(w, `${MOD.did}::register_did`, [utf8Hex(w.did), utf8Hex(cid), docHash], { maxGas: o.maxGas ?? 50_000, skipSelfCheck: true });
  return { tx, cid, docHash, doc };
}

/** Con tro cuoi cua hop thu (seq lon nhat hien co) de chi quet phan moi. */
export async function inboxEnd(call) {
  let after = 0;
  for (let guard = 0; guard < 200; guard++) {
    const r = await call("GET", `/inbox/scan?after=${after}&limit=500`, null, null, { name: "GET /inbox/scan (cursor)" });
    const items = r.d?.items ?? [];
    if (r.status !== 200 || !items.length) return after;
    const next = Number(r.d.next);
    after = Number.isFinite(next) && next > after ? next : items[items.length - 1].seq;
    if (items.length < 500) return after;
  }
  return after;
}

/**
 * Holder quet hop thu tu `cursor.after`, mo phong bi cua minh (tu dan the tu khoa rieng + epk), giai ma, kiem, ack.
 * Dung khi da thu `expect` muc cua minh hoac het `timeoutMs`. maxProcess: chi xu ly (tai/giai ma/ack) toi da ngan nay muc.
 * Tra {found, processed, firstSeenMs (tu `since`), allSeenMs, problems[], items[{vcId, tag, msGet, msDecrypt, msAck}]}.
 */
export async function syncHolder(call, w, vault, cursor, { expect, since, timeoutMs = 90_000, maxProcess = Infinity }) {
  const key = { address: w.address, privateKey: w.priv };
  const mine = new Map(); // tag -> {seq, epk} da thay
  const done = new Set();
  const out = { found: 0, processed: 0, firstSeenMs: null, allSeenMs: null, problems: [], items: [] };
  while (now() - since < timeoutMs) {
    const r = await call("GET", `/inbox/scan?after=${cursor.after}&limit=500`, null, null, { name: "GET /inbox/scan" });
    const items = (r.status === 200 ? r.d?.items : null) ?? [];
    for (const it of items) {
      if (inboxTagFromEpk(it.epk, key) === it.tag && !mine.has(it.tag)) {
        mine.set(it.tag, { seq: it.seq, epk: it.epk });
        if (out.firstSeenMs == null) out.firstSeenMs = now() - since;
      }
    }
    if (items.length) {
      const next = Number(r.d.next);
      const last = items[items.length - 1].seq;
      // Con tro chi tien toi truoc muc cua minh chua xu ly xong; o day xu ly ngay nen tien toi het.
      cursor.after = Number.isFinite(next) && next > cursor.after ? next : last;
    }
    out.found = mine.size;
    if (mine.size >= expect) { out.allSeenMs = now() - since; }
    // Xu ly cac muc da thay, toi da maxProcess.
    // Dac ta doi 03/12/2026 (A1, .run/agent/89-spec.md S1): GET /inbox/{tag} bo; holder tu tinh ackSecret tu epk cua scan
    // (ackSecretFromEpk), mo theo lo POST /inbox/open-batch (<= 50), roi ack theo lo POST /inbox/ack-batch.
    const todo = [...mine].filter(([tag]) => !done.has(tag)).slice(0, Math.max(0, maxProcess - out.processed));
    for (let i = 0; i < todo.length; i += 50) {
      const chunk = todo.slice(i, i + 50).map(([tag, v]) => ({ tag, ackSecret: ackSecretFromEpk(v.epk, key) }));
      for (const c of chunk) done.add(c.tag);
      const g = await call("POST", "/inbox/open-batch", { items: chunk }, null, { name: "POST /inbox/open-batch" });
      if (g.status !== 200) { out.problems.push(`open-batch: ${g.status} ${errText(g)}`); continue; }
      const toAck = [];
      for (const res of g.d?.items ?? []) {
        const tag = res.tag;
        if (res.status !== "ok") { out.problems.push(`open-batch ${tag.slice(0, 10)}: ${res.status}`); continue; }
        const { envelope, meta } = res;
        const ackSecret = ackSecretOf(envelope, key);
        if (!ackSecret) { out.problems.push(`phong bi ${meta?.vcId}: khong mo duoc bang vi nay`); continue; }
        secret(ackSecret);
        const t1 = now();
        let plain;
        try { plain = await decryptCredential(envelope, key); } catch (e) { out.problems.push(`giai ma ${meta?.vcId}: ${e.message}`); continue; }
        const msDecrypt = now() - t1;
        const probs = checkCredential(plain, { vcId: meta.vcId, contentHash: meta.contentHash, holderDid: w.did, vcIdHash: vcIdHash(meta.vcId), statusIndex: meta.statusIndex }, envelope);
        if (probs.length) out.problems.push(`${meta.vcId}: ${probs.join("; ")}`);
        vault.set(meta.vcId, { plain, meta, ok: probs.length === 0 });
        toAck.push({ tag, ackSecret, keep: false });
        out.items.push({ vcId: meta.vcId, tag, msGet: g.ms, msDecrypt, msAck: null });
      }
      if (toAck.length) {
        const a = await call("POST", "/inbox/ack-batch", { items: toAck }, null, { name: "POST /inbox/ack-batch" });
        if (a.status !== 200) out.problems.push(`ack-batch: ${a.status} ${errText(a)}`);
        else for (const res of a.d?.items ?? []) if (res.status !== "ok") out.problems.push(`ack ${res.tag.slice(0, 10)}: ${res.status}`);
        for (const it of out.items) if (it.msAck === null && toAck.some((x) => x.tag === it.tag)) it.msAck = a.ms;
        out.processed += toAck.length;
      }
    }
    if (mine.size >= expect && (out.processed >= Math.min(expect, maxProcess))) break;
    await sleep(600);
  }
  return out;
}

/** Dung SharePayload v2 nhu trang Holder: VP ky boi holder + bang chung lay tu ket (vault) tren thiet bi. */
export async function makePayload(call, holder, entries) {
  const keys = new Map();
  for (const a of new Set(entries.map((e) => e.meta.issuerAddress))) {
    const r = await call("GET", `/entities/by-address/${a}`, null, null, { name: "GET /entities/by-address/:hex" });
    if (r.status !== 200 || !r.d?.public_key_hex) throw new Error(`khong lay duoc khoa cong khai cua ${a}: ${r.status}`);
    keys.set(a, r.d.public_key_hex);
  }
  // VP v2 + proof Data Integrity (authentication) do CHINH presentationPayload cua giao dien dung; bang chung giu nhu cu.
  const payload = presentationPayload(holder, entries.map((e) => ({ vcId: e.plain.id, plain: e.plain, meta: e.meta })), keys);
  return { payload, vpHash: sha3_256Hex(payload.vp), proofValue: payload.holderProof };
}

/** Ma hoa payload bang khoa ngau nhien (khoa chi o `key`, nhu fragment #k=) roi tao lien ket chia se. */
export async function createShare(call, holder, built, ttlSeconds, name = "POST /holder/presentations") {
  const { blob, key } = await encryptShare(built.payload);
  secret(key);
  const r = await call("POST", "/holder/presentations", {
    vpId: `urn:uuid:${randomUUID()}`, verifierDid: null, blob, vpHash: built.vpHash, proofValue: built.proofValue, challenge: null, ttlSeconds,
  }, holder.token, { name });
  return { res: r, token: r.d?.share?.token ?? null, key, expiresAt: r.d?.share?.expiresAt ?? null };
}

/** Do thoi gian CID xuat hien tren gateway Pinata cong khai (toi da maxMs ke tu t0 la moc `now()`). */
export async function pollGateway(cid, t0, { maxMs = 60_000, every = 1500 } = {}) {
  let tries = 0, status = null, n429 = 0;
  while (now() - t0 < maxMs) {
    tries++;
    try {
      const r = await fetch(`${CFG.GATEWAY}/${cid}`, { signal: AbortSignal.timeout(15_000) });
      status = r.status;
      if (r.status === 429) n429++;
      if (r.ok) { await r.arrayBuffer(); return { seen: true, ms: now() - t0, tries, status, n429 }; }
    } catch (e) { status = String(e.cause?.code ?? e.message); }
    await sleep(every);
  }
  return { seen: false, ms: now() - t0, tries, status, n429 };
}

/** Doi bit `idx` cua /status/<issuer>/<purpose> thanh `want`; ms tinh tu moc `since`. Thu moi 1 s, toi da maxMs. */
export async function waitBit(call, issuerAddr, purpose, idx, want, since, maxMs = 90_000) {
  let polls = 0;
  for (;;) {
    polls++;
    const r = await call("GET", `/status/${issuerAddr}/${purpose}`, null, null);
    const enc = r.data?.credentialSubject?.encodedList;
    if (r.status === 200 && enc) {
      const bits = decodeList(enc);
      if (bitAt(bits, idx) === want) return { seen: true, ms: now() - since, polls };
    }
    if (now() - since > maxMs) return { seen: false, ms: now() - since, polls };
    await sleep(1000);
  }
}

/** Do mot khoi, tra [ket qua, ms]. */
export async function timed(fn) { const t0 = now(); const r = await fn(); return [r, now() - t0]; }

// ---------------------------------------------------------------- v3: dich vu local + hoi dong goc + chung thu phe duyet
/** Ghi danh thuc the o dich vu neu chua co (giong giao dien), roi dang nhap ky nonce (co nhip). Tra ket qua login(). */
export async function ensureLogin(call, w, label) {
  const have = (await call("GET", `/entities/by-address/${w.address}`, null, null, { name: "GET /entities/by-address/:hex" })).status === 200;
  if (!have) {
    const r = await call("POST", "/entities/register", { address: w.address, publicKeyHex: w.publicKeyHex, did: w.did, label }, null, { name: "POST /entities/register" });
    if (r.status !== 201) throw new Error(`register ${w.name}: ${r.status} ${errText(r)}`);
  }
  return login(call, w);
}

/** Chung thu phe duyet don vi cap (VC 2.0 ky Data Integrity boi `approver`, did:key); tra {doc, hash} cua buildApprovalVc. */
export function buildApproval(approver, subject, { name, code, mask = 1, expiresAt = 0 }) {
  return buildApprovalVc({
    // vi cua lib.mjs chi co keyPair.privateKey; createProof (vmDidKey) can them publicKeyHex
    wallet: { ...approver, keyPair: { ...approver.keyPair, publicKeyHex: approver.publicKeyHex } },
    subjectAddress: subject.address, subjectDid: subject.did, vcTypeMask: mask, expiresAt, name, code, approvedAt: new Date().toISOString(),
  });
}

/**
 * Ghim chung thu qua dich vu (approver da dang nhap: approver.token), doc lai GET /approvals/<cid> va doi chieu sha3 voi
 * hash se neo. Lech => nem loi TRUOC khi neo. Chua doc lai duoc (Pinata cham) => {verified:false}, nguoi goi tu quyet.
 */
export async function pinApproval(call, approver, built, tag) {
  const pin = await call("POST", "/ipfs/pin", { json: built.doc, name: `delegation-${tag}` }, approver.token, { name: "POST /ipfs/pin" });
  if (pin.status !== 200 && pin.status !== 201) throw new Error(`POST /ipfs/pin: ${pin.status} ${errText(pin)}`);
  const cid = pin.d?.cid;
  if (typeof cid !== "string" || !cid) throw new Error("ghim chung thu: thieu cid");
  let back = null;
  for (let i = 0; i < 8 && !back; i++) {
    const g = await call("GET", `/approvals/${cid}`, null, null, { name: "GET /approvals/:cid" });
    if (g.status === 200 && g.d) back = g.d; else await sleep(3000);
  }
  if (!back) return { cid, verified: false };
  if (sha3_256Hex(back) !== built.hash) throw new Error(`sha3 cua chung thu ghim (${cid}) khac hash neo ${built.hash}: dung, chua neo gi`);
  return { cid, verified: true };
}

const MSIG = "0x1::multisig_account";
/**
 * Hoi dong chay MOT giao dich cua goi: c[0] tao (tu dong phe duyet), c[1..votes-1] phe duyet, `executor` (mac dinh c[1])
 * THUC THI kem payload tuong minh (R3 kiem su kien trong submit). votes = so phieu thuan: 2 = nguong, 3 = du ca ba.
 * `chain` la ket noi cua scripts/lib/chain-tx.mjs (BCS hoa payload bang chinh fullnode). inner = {fn, args, typeArgs?}.
 * Tra {seq, txs: [{fn, label, by, hash, ok, gas, ms, vm, via}], exec}. Giao dich nao hong => nem Error co .txs (bang chung).
 * `pause` (ms): nghi sau moi giao dich de khong don nut cong khai (bai hoc 23).
 */
export async function councilExec(chain, { ms, c, inner, votes = 2, executor, label, maxGas = 200_000, pause = 0 }) {
  const txs = [];
  const run = async (w, fn, args, what, extra = {}) => {
    const r = await submit(w, fn, args, { maxGas, skipSelfCheck: true, ...extra });
    txs.push({ fn: fn.split("::").slice(-2).join("::"), label: what, by: w.name, hash: r.hash, ok: r.ok, gas: r.gas, ms: Math.round(r.ms), vm: r.vm, via: !!extra.via });
    if (!r.ok) throw Object.assign(new Error(`${what} that bai tren chuoi: ${r.vm}`), { txs, tx: r });
    if (pause > 0) await sleep(pause);
    return r;
  };
  const exec = executor ?? c[1];
  const bytes = await chain.multisigPayloadBytes(entryPayload(inner.fn, inner.args, inner.typeArgs ?? []));
  const seq = Number((await view(`${MSIG}::next_sequence_number`, [ms]))[0]);
  await run(c[0], `${MSIG}::create_transaction`, [ms, hex(bytes)], `${label}: ${c[0].name} tao #${seq}`);
  // Nguoi thuc thi tu duoc tinh 1 phieu (do tren localnet, nhu scripts/council-setup.mjs): khong phe duyet thua cho `exec`,
  // moi giao dich thua ton gas. Du phieu = nguoi tao + cac nguoi phe duyet + (exec chua phe duyet ? 1 : 0).
  // Chi bo phieu tuong minh cua exec khi votes <= nguong; votes > nguong (A8a "du 3 phieu") thi giu du phieu tuong minh.
  const need = Number((await view(`${MSIG}::num_signatures_required`, [ms]))[0]);
  const voters = c.slice(1, votes).filter((w) => votes > need || w.name !== exec.name);
  for (const w of voters) await run(w, `${MSIG}::approve_transaction`, [ms, String(seq)], `${label}: ${w.name} phe duyet #${seq}`);
  const have = 1 + voters.length + (c[0].name === exec.name || voters.some((w) => w.name === exec.name) ? 0 : 1);
  if (have < need) throw new Error(`${label}: #${seq} chua du phe duyet de thuc thi (${have}/${need})`);
  const r = await run(exec, inner.fn, inner.args, `${label}: ${exec.name} thuc thi #${seq}`, { via: ms, typeArgs: inner.typeArgs });
  return { seq, txs, exec: r };
}
