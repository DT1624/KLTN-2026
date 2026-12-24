// Thu vien giao dich cho cong cu van hanh (scripts/council-setup.mjs): goi fullnode, dung + ky + mo phong + cho giao dich.
// Giong duong ky cua giao dien (frontend/src/lib/chain.ts): fullnode BCS hoa qua /transactions/encode_submission,
// ky bang @noble, KHONG dung Aptos SDK. Chi dung cho nut 127.0.0.1 (localnet) hoac Aptos testnet (chain_id 2), tren goi
// KHAC production / local / goi thu cu (xem guardPackage). Khong bao gio in khoa.
//
// Quy tac goi fullnode: GET/view/mo phong/encode thu lai khi 429/5xx/loi mang (lui luy thua, tuan tu);
// POST /transactions KHONG tu thu lai (thu lai co the gui doi). Hai loi goi cach nhau >= GAP_MS.
import { createRequire } from "node:module";
import { readFileSync, existsSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const req = createRequire(resolve(REPO, "frontend", "package.json"));
const { ed25519 } = req("@noble/curves/ed25519");
const { sha3_256 } = req("@noble/hashes/sha3");

// Goi KHONG BAO GIO duoc dung o day (production, local, goi dev cu, goi thu v2 cua so do khoa luan).
const FORBIDDEN_PKGS = [
  "0x9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630",
  // 0x4dea68fe… (goi local cu tren Movement) KHONG con o day: tren Aptos testnet chinh dia chi do la GOI DEV (vi local,
  // seq 0 => cung dia chi object), cong cu dev phai dung duoc. Goi production Aptos bi chan qua chain.env (guardPackage).
  "0xd46fca9fb30d449f6b10de20622a8b5586deadf88a7004f37ce2302bcaf2516e",
  "0x1fce8a069d49911a3421d882eff46da74be5c83d08072dc14b96b61cddd4779c",
];

// ---------------------------------------------------------------- tien ich
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const hex = (b) => "0x" + Buffer.from(b).toString("hex");
export const unhex = (h) => Uint8Array.from(Buffer.from(String(h).replace(/^0x/i, ""), "hex"));
export const pad64 = (a) => "0x" + String(a).replace(/^0x/i, "").toLowerCase().padStart(64, "0");
export const addrOfPub = (pub) => hex(sha3_256(Uint8Array.from([...pub, 0])));
export const sha3hex = (bytes) => hex(sha3_256(bytes));

/** Doc tep KEY=VALUE (bo dong chu thich). */
export function parseEnv(file) {
  return Object.fromEntries(readFileSync(file, "utf8").split("\n")
    .filter((l) => l.includes("=") && !l.trimStart().startsWith("#"))
    .map((l) => [l.slice(0, l.indexOf("=")).trim(), l.slice(l.indexOf("=") + 1).trim()]));
}

// ---------------------------------------------------------------- vi
export function walletFromPriv(priv, name = "") {
  const pub = ed25519.getPublicKey(priv);
  return { name, priv, pub, address: addrOfPub(pub), publicKeyHex: hex(pub) };
}
export const newPrivateKey = () => ed25519.utils.randomPrivateKey();
/** Khoa tu tep: chap nhan 0x…, ed25519-priv-0x…, hex tran. Chuoi khoa khong bao gio duoc in. */
export function walletFromKeyFile(file, name = "") {
  let k = readFileSync(file, "utf8").replace(/\s+/g, "");
  if (k.toLowerCase().startsWith("ed25519-priv-")) k = k.slice(13);
  if (k.toLowerCase().startsWith("0x")) k = k.slice(2);
  if (!/^[0-9a-fA-F]{64}$/.test(k)) throw new Error(`tep khoa ${file} khong phai 32 byte hex`);
  const w = walletFromPriv(Uint8Array.from(Buffer.from(k, "hex")), name);
  k = "";
  return w;
}
export function walletFromHex(h, name = "") {
  return walletFromPriv(Uint8Array.from(Buffer.from(String(h).replace(/^0x/i, ""), "hex")), name);
}

// ---------------------------------------------------------------- ma abort
/** Bang ma abort doc luc chay tu errors.move (khong chep tay): {1001: "E_NOT_ROOT_ADMIN", …}. */
export function loadErrorTable() {
  const src = readFileSync(resolve(REPO, "contracts-v2", "sources", "utils", "errors.move"), "utf8");
  const t = {};
  for (const m of src.matchAll(/const (E_\w+):\s*u64\s*=\s*(\d+);/g)) t[Number(m[2])] = m[1];
  return t;
}
/** Dich vm_status: {code, name, text}. Ma la so hex cuoi cung trong chuoi (vm_status chi kem ma, khong kem ten cua ta). */
export function decodeAbort(vm, table = loadErrorTable()) {
  const s = String(vm ?? "");
  const m = [...s.matchAll(/0x[0-9a-f]{1,6}(?![0-9a-f])/gi)];
  const code = /abort/i.test(s) && m.length ? parseInt(m[m.length - 1][0], 16) : null;
  const name = code != null ? (table[code] ?? null) : null;
  return { code, name, text: name ? `${s}  [${name}]` : s };
}

// ---------------------------------------------------------------- rao goi
/**
 * Rao bat buoc truoc moi lenh: nut la 127.0.0.1 hoac chain_id 2 (Aptos testnet; KHONG bao gio chain_id 1 = mainnet); dia chi goi lay tu tep env truyen vao
 * va khac chain.env, chain.local.env va cac goi bi cam. Vi pham => nem loi.
 */
// prodSetup: dia chi goi production duoc mo CO CHU DICH cho buoc lap hoi dong ngay sau publish (bien VNU_PROD_SETUP
// phai trung DUNG dia chi goi trong --env). Chi bo rao "goi trong chain.env"; goi cu trong FORBIDDEN_PKGS van cam,
// va chain.env van khong duoc dung lam --env (dung ban sao, vd .run/prod-v3/chain.env).
export function guardPackage(envPath, env, prodSetup = process.env.VNU_PROD_SETUP) {
  const pkg = env.CONTRACT_ADDRESS;
  if (!/^0x[0-9a-fA-F]{1,64}$/.test(pkg ?? "")) throw new Error(`${envPath}: CONTRACT_ADDRESS khong hop le (${pkg})`);
  const p = pad64(pkg);
  const banned = new Set(FORBIDDEN_PKGS.map(pad64));
  if (banned.has(p)) throw new Error(`tu choi: goi ${p} la goi production/local/cu (khong duoc phep dung o cong cu nay)`);
  const opened = /^0x[0-9a-fA-F]{1,64}$/.test(prodSetup ?? "") && pad64(prodSetup) === p;
  for (const f of ["chain.env", "chain.local.env"]) {
    const fp = resolve(REPO, f);
    if (existsSync(fp)) {
      if (existsSync(envPath) && realpathSync(envPath) === realpathSync(fp)) throw new Error(`tu choi: ${f} khong duoc dung lam --env`);
      const a = parseEnv(fp).CONTRACT_ADDRESS;
      if (a && /^0x[0-9a-fA-F]+$/.test(a) && !(opened && pad64(a) === p)) banned.add(pad64(a));
    }
  }
  if (banned.has(p)) throw new Error(`tu choi: goi ${p} la goi production/local/cu (khong duoc phep dung o cong cu nay; lap hoi dong production: VNU_PROD_SETUP=<dia chi goi>)`);
  return p;
}

// ---------------------------------------------------------------- ket noi
export async function connect(envPath, { allow = [] } = {}) {
  envPath = resolve(envPath);
  if (!existsSync(envPath)) throw new Error(`khong co tep env ${envPath}`);
  const env = parseEnv(envPath);
  const PKG = guardPackage(envPath, env);
  const NODE = (env.CHAIN_FULLNODE ?? "").replace(/\/$/, "");
  if (!NODE) throw new Error(`${envPath}: thieu CHAIN_FULLNODE`);
  const u = new URL(NODE);
  const local = u.hostname === "127.0.0.1" || u.hostname === "localhost";
  // Kiểm tên máy TRƯỚC mọi lời gọi mạng: chỉ localnet hoặc nút Aptos testnet chính thức.
  if (!local && u.hostname !== "api.testnet.aptoslabs.com") throw new Error(`tu choi: nut ${u.hostname} khong duoc phep`);
  const c = new Chain({ envPath, env, PKG, NODE, local, allow });
  const led = await c.get("/");
  c.chainId = Number(led.chain_id);
  if (!local && c.chainId !== 2) throw new Error(`tu choi: nut ${NODE} co chain_id ${led.chain_id}, chi chap nhan 127.0.0.1 hoac 2 (Aptos testnet)`);
  if (env.CHAIN_ID && Number(env.CHAIN_ID) !== c.chainId) throw new Error(`CHAIN_ID trong env (${env.CHAIN_ID}) lech nut (${c.chainId})`);
  return c;
}

class Chain {
  constructor(o) {
    Object.assign(this, o);
    // Nut cong khai gioi han tan suat (bai hoc 23; Aptos testnet an danh: 40.000 compute units / 300 s / IP).
    // CHAIN_GAP_MS de gian nhip cho luong dai (seed, dev-flow) khi khong co CHAIN_API_KEY.
    const g = Number(process.env.CHAIN_GAP_MS);
    this.gapMs = o.local ? 100 : Number.isFinite(g) && g > 0 ? g : 650;
    this.last = 0;
    this.n429 = 0;
    this.priceCache = null;
    this.errTable = loadErrorTable();
  }

  // retry: GET/view/mo phong/encode thu lai khi 429/5xx/loi mang. POST /transactions (retry=false) CHI thu lai khi 429:
  // 429 la bi tu choi TRUOC khi nut nhan giao dich nen gui lai khong the thanh gui doi; 5xx/loi mang thi khong thu lai.
  async #fetch(path, init, retry) {
    const max = retry ? 10 : 8;
    for (let k = 0; k < max; k++) {
      const wait = this.last + this.gapMs - Date.now();
      if (wait > 0) await sleep(wait);
      let res;
      try {
        // Khoá API tuỳ chọn, chỉ từ môi trường tiến trình (không đọc từ tệp env được commit).
        const key = process.env.CHAIN_API_KEY;
        const headers = key ? { ...init?.headers, authorization: `Bearer ${key}` } : init?.headers;
        res = await fetch(this.NODE + path, { ...init, headers, signal: AbortSignal.timeout(30_000) });
      } catch (e) {
        this.last = Date.now();
        if (k === max - 1) throw e;
        await sleep(1000 * 2 ** k);
        continue;
      }
      this.last = Date.now();
      if ((res.status === 429 || (retry && res.status >= 500)) && k < max - 1) {
        if (res.status === 429) this.n429++;
        const ra = Number(res.headers.get("retry-after"));
        const ms = Number.isFinite(ra) && ra > 0 ? Math.min(ra * 1000, 60_000) : Math.min(2000 * 2 ** k, 60_000);
        if (res.status === 429) console.error(`  (429 tu fullnode: cho ${Math.round(ms / 1000)} s roi thu lai)`);
        await sleep(ms);
        continue;
      }
      const text = await res.text();
      let body; try { body = text ? JSON.parse(text) : null; } catch { body = text; }
      if (!res.ok) {
        const e = new Error(`fullnode ${res.status} ${path}: ${typeof body === "object" ? (body?.message ?? JSON.stringify(body).slice(0, 200)) : String(body).slice(0, 200)}`);
        e.status = res.status; e.body = body;
        throw e;
      }
      return body;
    }
  }
  get(path) { return this.#fetch(path, undefined, true); }
  /** POST co thu lai (chi cho yeu cau KHONG ghi: view, simulate, encode_submission). */
  postSafe(path, body) { return this.#fetch(path, jpost(body), true); }
  /** POST giao dich: KHONG thu lai. */
  postOnce(path, body) { return this.#fetch(path, jpost(body), false); }

  async view(fn, args = [], typeArgs = []) {
    return this.postSafe("/view", { function: fn, type_arguments: typeArgs, arguments: args });
  }
  /** Tai khoan hoac null neu chua co (404). */
  async account(a) {
    // SUA (P4/localnet): nut localnet tra 200 + sequence_number 0 cho dia chi CHUA TUNG CO (khong 404), nen
    // "ton tai" phai kiem them: co it nhat mot resource tren dia chi do.
    let acct;
    try { acct = await this.get(`/accounts/${a}`); } catch (e) { if (e.status === 404) return null; throw e; }
    if (String(acct.sequence_number) === "0") {
      const rs = await this.get(`/accounts/${a}/resources?limit=1`);
      if (!Array.isArray(rs) || rs.length === 0) return null;
    }
    return acct;
  }
  async balance(a) {
    try { return BigInt(await this.get(`/accounts/${a}/balance/0x1::aptos_coin::AptosCoin`)); }
    catch (e) { if (e.status >= 400 && e.status < 500) return 0n; throw e; }
  }
  async resource(a, type) {
    try { return await this.get(`/accounts/${a}/resource/${type}`); } catch (e) { if (e.status === 404) return null; throw e; }
  }
  async price() {
    if (!this.priceCache) {
      try { this.priceCache = String((await this.get("/estimate_gas_price")).gas_estimate || 100); } catch { this.priceCache = "100"; }
    }
    return this.priceCache;
  }

  /** Moi ham trong payload phai thuoc goi nay hoac nam trong danh sach cho phep cua lenh (chong goi nham ham). */
  assertAllowed(payload) {
    const inner = payload.type === "multisig_payload" ? payload.transaction_payload : payload;
    if (payload.type === "multisig_payload" && !inner) throw new Error("multisig_payload phai kem transaction_payload tuong minh");
    for (const p of payload.type === "multisig_payload" ? [payload, inner] : [payload]) {
      const fn = p.function;
      if (p.type === "multisig_payload") continue;
      if (!(fn.startsWith(this.PKG + "::") || this.allow.includes(fn))) throw new Error(`tu choi: ham ${fn} khong nam trong danh sach cho phep cua lenh`);
    }
  }

  async #buildTx(w, payload, maxGas) {
    this.assertAllowed(payload);
    const acct = await this.account(w.address) ?? ((await this.balance(w.address)) > 0n ? { sequence_number: "0" } : null);
    if (!acct) throw new Error(`tai khoan ${w.address} chua ton tai tren chuoi (can co gas)`);
    const price = await this.price();
    const bal = await this.balance(w.address);
    const afford = Number((bal > 1_000_000n ? bal - 1_000_000n : 0n) / BigInt(price));
    const cap = Math.max(1000, Math.min(maxGas, afford)); // du so du tam giu, neu khong fullnode bao INSUFFICIENT_BALANCE
    return {
      sender: w.address, sequence_number: acct.sequence_number, max_gas_amount: String(cap),
      gas_unit_price: price, expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 300), payload,
    };
  }

  /** Mo phong (chu ky toan 0 + khoa cong khai that, bai hoc 17). Tra {ok, vm, gas, events, abort}. */
  async simulate(w, payload, { maxGas = 200_000 } = {}) {
    const tx = await this.#buildTx(w, payload, maxGas);
    const r = await this.postSafe("/transactions/simulate", {
      ...tx, signature: { type: "ed25519_signature", public_key: w.publicKeyHex, signature: "0x" + "00".repeat(64) },
    });
    const s = Array.isArray(r) ? r[0] : r;
    return { ok: !!s.success, vm: s.vm_status, gas: Number(s.gas_used ?? 0), events: s.events ?? [], abort: s.success ? null : decodeAbort(s.vm_status, this.errTable) };
  }

  /**
   * Ky + gui + cho. multisig=true: giao dich ben trong co the that bai dang sau `success` cua giao dich ngoai,
   * nen DOI su kien TransactionExecutionSucceeded va khong co …Failed (R3).
   * Tra {ok, hash, vm, gas, events, abort, ms}.
   */
  async send(w, payload, { maxGas = 200_000, timeoutMs = 120_000 } = {}) {
    const tx = await this.#buildTx(w, payload, maxGas);
    const message = await this.postSafe("/transactions/encode_submission", tx);
    const sig = ed25519.sign(unhex(message), w.priv);
    const t0 = Date.now();
    const pend = await this.postOnce("/transactions", {
      ...tx, signature: { type: "ed25519_signature", public_key: w.publicKeyHex, signature: hex(sig) },
    });
    for (;;) {
      let t = null;
      try { t = await this.get(`/transactions/by_hash/${pend.hash}`); } catch (e) { if (e.status !== 404) throw e; }
      if (t && t.type !== "pending_transaction") {
        const ev = (t.events ?? []).map((e) => String(e.type));
        let ok = !!t.success;
        let vm = t.vm_status;
        if (ok && payload.type === "multisig_payload") {
          const good = ev.some((x) => /TransactionExecutionSucceeded/.test(x));
          const bad = ev.some((x) => /TransactionExecutionFailed/.test(x));
          if (!good || bad) { ok = false; vm = `multisig: giao dich ngoai thanh cong nhung ${bad ? "co TransactionExecutionFailed" : "khong co TransactionExecutionSucceeded"}`; }
        }
        return { ok, hash: pend.hash, vm, gas: Number(t.gas_used ?? 0), events: t.events ?? [], abort: ok ? null : decodeAbort(vm, this.errTable), ms: Date.now() - t0 };
      }
      if (Date.now() - t0 > timeoutMs) throw new Error("giao dich chua xac nhan: " + pend.hash);
      await sleep(Math.max(this.gapMs, 600));
    }
  }

  /**
   * Ma BCS cua MultisigTransactionPayload::EntryFunction cho `inner` (dung cho create_transaction):
   * lay tu thong diep ky cua CHINH fullnode (RawTransaction = tien to 32 + sender 32 + seq 8 + tag 2 + EntryFunction + 25 byte duoi)
   * roi them tien to enum 0x00. Khong tu cai BCS.
   */
  async multisigPayloadBytes(inner) {
    this.assertAllowed(inner);
    const msg = unhex(await this.postSafe("/transactions/encode_submission", {
      sender: "0x1", sequence_number: "0", max_gas_amount: "1000", gas_unit_price: "100",
      expiration_timestamp_secs: "4000000000", payload: inner,
    }));
    const prefix = sha3_256(new TextEncoder().encode("APTOS::RawTransaction"));
    if (!Buffer.from(msg.subarray(0, 32)).equals(Buffer.from(prefix))) throw new Error("encode_submission: tien to RawTransaction la");
    if (msg[72] !== 2) throw new Error(`encode_submission: loai payload ${msg[72]} (can 2 = EntryFunction)`);
    const body = msg.subarray(73, msg.length - 25);
    return Uint8Array.from([0, ...body]);
  }
}

const jpost = (b) => ({ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b) });

// ---------------------------------------------------------------- payload
export const entryPayload = (fn, args = [], typeArgs = []) => ({ type: "entry_function_payload", function: fn, type_arguments: typeArgs, arguments: args });
/** multisig_payload LUON kem transaction_payload (khong dung dang chi co hash tren duong thuc thi). */
export const multisigPayload = (ms, inner) => ({ type: "multisig_payload", multisig_address: ms, transaction_payload: inner });
