// Fullnode GIA v3 cho bo test trinh duyet (thay fullnode gia v2 da xoa 23/12/2026).
// Dung engine co trang thai cua tests/fakes/fake-chain-v3.mjs (luat quyen, ma abort, multisig, su kien, view v3 theo JSON that)
// va them cac tuyen ma GIAO DIEN goi nhung engine khong co:
//   POST /v1/transactions/encode_submission   BCS RawTransaction nhu fullnode that (entry_function_payload, multisig_payload co/khong payload)
//   POST /v1/transactions                     nhan JSON da ky: dung lai thong diep, KIEM CHU KY Ed25519 that, khoa xac thuc, so thu tu, han, so du gas
//   GET  /v1/transactions/(wait_)by_hash/{h}  giao dich da ap he qua (engine)
//   POST /v1/mint?address&amount              faucet gas       GET /v1/accounts/{a}  GET /v1/accounts/{a}/balance/...
//   GET  /v1/estimate_gas_price               POST /v1/view (chuyen tiep engine; dem theo mod::name)
//   dieu khien (chi bo test): GET /v1/__txs, POST /v1/__ctl, /__seed {issuer,root,vcType,start,count | indices}, /__hold, /__successor,
//   /__rotate, /__council {action: info|propose|approve|execute|round, ...}
// Chay doc lap:  CONTRACT_ADDRESS=0x.. PORT=4189 tests/node_modules/.bin/tsx tests/fakes/fake-chain-v3-http.mjs
//   (CONTRACT_ADDRESS mac dinh = REAL_PKG cua engine, giong scripts/test.sh).
//
// Luat rieng cua bo thu (KHONG phai luat cua chuoi): thuc thi multisig KHONG kem transaction_payload bi tu choi o POST /transactions
//   (docs/THIET-KE-V3.md muc 9, R1: giao dien LUON thuc thi kem payload). encode_submission van nhan ca hai dang (R2).
//
// Nguon chuoi loi THAT: tests/fixtures/multisig/{22,21,32}.json (NOT_MULTISIG_OWNER 32, ...INSUFFICIENT_APPROVALS 34, ...PAYLOAD_DOES_NOT_MATCH 40),
//   frontend/tests/support/real-fullnode-errors.ts (encode_submission voi ham/module thieu). CHUA CO FIXTURE (dang theo bang StatusCode cua Aptos,
//   dung dang "Invalid transaction: Type: Validation Code: <TEN>" da do cho INVALID_AUTH_KEY/NOT_MULTISIG_OWNER): INVALID_SIGNATURE,
//   SEQUENCE_NUMBER_TOO_OLD/NEW, INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE, SENDING_ACCOUNT_DOES_NOT_EXIST, TRANSACTION_EXPIRED,
//   loi tham so cua encode_submission.
import http from "node:http";
import { pathToFileURL } from "node:url";
import { createHash } from "node:crypto";
import { ed25519 } from "../../frontend/node_modules/@noble/curves/ed25519.js";
import { privateKeyFromMnemonic } from "../../frontend/src/lib/mnemonic.ts";
import { startFakeChain, REAL_PKG, ENTRY, MS_ENTRY, MODULES, norm, shortAddr, BadArgs, FakeUnsupported } from "./fake-chain-v3.mjs";
import { COUNCIL_MNEMONICS, COUNCIL_THRESHOLD, COUNCIL_ADDRESS, PORTS } from "./config.mjs";

const sha3 = (...p) => { const h = createHash("sha3-256"); for (const x of p) h.update(x); return h.digest(); };
const hexBuf = (h) => Buffer.from(String(h).replace(/^0x/i, ""), "hex");
export const addrOfPub = (pub) => "0x" + sha3(Buffer.from(pub), Buffer.from([0])).toString("hex");

// ---------------- BCS RawTransaction (khong dung SDK) ----------------
export class BadPayload extends Error {}
const uleb = (n) => { const o = []; let v = n; do { let b = v & 0x7f; v >>>= 7; if (v) b |= 0x80; o.push(b); } while (v); return Buffer.from(o); };
const u64le = (v) => { const x = BigInt(v); if (x < 0n || x >= 1n << 64n) throw new BadPayload(`u64 ngoai khoang: ${v}`); const b = Buffer.alloc(8); b.writeBigUInt64LE(x); return b; };
const strBcs = (s) => Buffer.concat([uleb(Buffer.byteLength(s)), Buffer.from(s)]);
const addrBcs = (a) => { const c = String(a).replace(/^0x/i, "").toLowerCase(); if (!/^[0-9a-f]{1,64}$/.test(c)) throw new BadPayload(`dia chi khong hop le: ${a}`); return Buffer.from(c.padStart(64, "0"), "hex"); };
const bytesBcs = (h) => { const c = String(h).replace(/^0x/i, ""); if (c.length % 2 || !/^[0-9a-fA-F]*$/.test(c)) throw new BadPayload(`vector<u8> khong phai hex: ${String(h).slice(0, 24)}`); const b = Buffer.from(c, "hex"); return Buffer.concat([uleb(b.length), b]); };
function argBcs(t, v) {
  if (t === "address") return addrBcs(v);
  if (t === "u8") { const n = Number(v); if (!Number.isInteger(n) || n < 0 || n > 255) throw new BadPayload(`u8 ngoai khoang: ${v}`); return Buffer.from([n]); }
  if (t === "u64") return u64le(v);
  if (t === "bool") return Buffer.from([v ? 1 : 0]);
  if (t === "vector<u8>") return bytesBcs(v);
  const arr = () => { if (!Array.isArray(v)) throw new BadPayload(`${t} phai la mang`); return v; };
  if (t === "vector<u64>") return Buffer.concat([uleb(arr().length), ...v.map(u64le)]);
  if (t === "vector<address>") return Buffer.concat([uleb(arr().length), ...v.map(addrBcs)]);
  if (t === "vector<string>") return Buffer.concat([uleb(arr().length), ...v.map((s) => strBcs(String(s)))]);
  if (t === "vector<vector<u8>>") return Buffer.concat([uleb(arr().length), ...v.map(bytesBcs)]);
  throw new BadPayload(`kieu tham so chua ho tro: ${t}`);
}
/** Giai ten ham -> {addr, mod, name, sig}. Ham/module thieu: lop MissingTarget (de dung thong diep that). */
export class MissingTarget extends Error { constructor(kind, addr, mod, name) { super(kind); this.kind = kind; this.addr = addr; this.mod = mod; this.name = name; } }
/** Ham coin cua framework ma fullnode gia xu ly CO TRANG THAI (so du): 0x1::aptos_account::transfer(to, amount). Dung cho voi gas phia Go. */
const COIN_ENTRY = { "aptos_account::transfer": ["address", "u64"] };
function resolveFn(fnStr, contract) {
  const [a, mod, name, ...rest] = String(fnStr ?? "").split("::");
  if (!a || !mod || !name || rest.length) throw new BadPayload(`ten ham khong hop le: ${fnStr}`);
  const addr = norm(a);
  if (addr === norm("0x1")) { const sig = MS_ENTRY[`${mod}::${name}`] ?? COIN_ENTRY[`${mod}::${name}`]; if (!sig) throw new MissingTarget("fn", addr, mod, name); return { addr, mod, name, sig }; }
  if (addr !== contract || !MODULES.has(mod)) throw new MissingTarget("mod", addr, mod, name);
  const sig = ENTRY[`${mod}::${name}`]; if (!sig) throw new MissingTarget("fn", addr, mod, name);
  return { addr, mod, name, sig };
}
/** EntryFunction (khong co tien to bien the). */
function entryFunctionBcs(p, contract) {
  if (p?.type !== "entry_function_payload") throw new BadPayload(`payload khong phai entry_function_payload: ${p?.type}`);
  const { addr, mod, name, sig } = resolveFn(p.function, contract);
  if ((p.type_arguments ?? []).length) throw new BadPayload("ham entry khong co tham so kieu");
  const args = p.arguments ?? [];
  if (args.length !== sig.length) throw new BadPayload(`${mod}::${name} can ${sig.length} tham so, nhan ${args.length}`);
  return Buffer.concat([addr.length ? hexBuf(addr) : Buffer.alloc(0), strBcs(mod), strBcs(name), uleb(0), uleb(args.length),
    ...args.map((x, i) => { const b = argBcs(sig[i], x); return Buffer.concat([uleb(b.length), b]); })]);
}
/** TransactionPayload: 2 = EntryFunction; 3 = Multisig{address, Option<MultisigTransactionPayload::EntryFunction(0)>}. */
export function payloadBcs(p, contract, mutant) {
  if (p?.type === "entry_function_payload") return Buffer.concat([Buffer.from([2]), entryFunctionBcs(p, contract)]);
  if (p?.type === "multisig_payload") {
    const head = Buffer.concat([Buffer.from([mutant === "ms-variant" ? 2 : 3]), addrBcs(p.multisig_address)]);
    if (p.transaction_payload === undefined || p.transaction_payload === null) return Buffer.concat([head, Buffer.from([0])]);
    return Buffer.concat([head, Buffer.from([1, 0]), entryFunctionBcs(p.transaction_payload, contract)]);
  }
  throw new BadPayload(`loai payload chua ho tro: ${p?.type}`);
}
/** Thong diep can ky = SHA3-256("APTOS::RawTransaction") || BCS(RawTransaction). */
export function signingMessageV3(tx, chainId, contract, mutant) {
  for (const k of ["sender", "sequence_number", "max_gas_amount", "gas_unit_price", "expiration_timestamp_secs"]) if (tx[k] === undefined) throw new BadPayload(`thieu truong ${k}`);
  return Buffer.concat([sha3(Buffer.from("APTOS::RawTransaction")), addrBcs(tx.sender), u64le(tx.sequence_number), payloadBcs(tx.payload, norm(contract), mutant),
    u64le(tx.max_gas_amount), u64le(tx.gas_unit_price), u64le(tx.expiration_timestamp_secs), Buffer.from([Number(chainId)])]);
}

// ---------------- hoi dong (root = multisig) ----------------
export function councilMembers() {
  return COUNCIL_MNEMONICS.map((m, i) => {
    const priv = privateKeyFromMnemonic(m); const pub = ed25519.getPublicKey(priv);
    return { index: i, mnemonic: m, priv, pub, address: addrOfPub(pub) };
  });
}

// ---------------- gia tri that cua loi ----------------
const INVALID_TX = (name, code) => ({ message: `Invalid transaction: Type: Validation Code: ${name}`, error_code: "vm_error", vm_error_code: code });
const VM = { INVALID_SIGNATURE: 1, INVALID_AUTH_KEY: 2, SEQUENCE_NUMBER_TOO_OLD: 3, SEQUENCE_NUMBER_TOO_NEW: 4, INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE: 5, TRANSACTION_EXPIRED: 6, SENDING_ACCOUNT_DOES_NOT_EXIST: 7 };
const FEE = 10000n; // 100 gas * 100 octa: dung gia tri engine in o su kien Withdraw

// Giu ban fetch goc: ben dung (vd. frontend/tests) co the thay globalThis.fetch sau khi nap tep nay.
const rawFetch = globalThis.fetch;

export async function startFakeChainV3Http(opts = {}) {
  const contract = norm(opts.contract ?? REAL_PKG);
  const chainId = Number(opts.chainId ?? 2);
  const mutant = opts.mutant ?? null; // chi cho tu kiem (fake-chain-v3-http.check.mjs)
  const members = councilMembers();
  const council = opts.council === false ? null : norm(opts.councilAddress ?? COUNCIL_ADDRESS);
  const rootAddr = opts.root ? norm(opts.root) : council;
  const chain = await startFakeChain({ port: 0, contract, root: rootAddr, now: opts.now, addrForm: opts.addrForm });
  const W = () => chain.world;
  const ctl = { failViews: false, hangViews: false, hangMs: 30000, badEncode: false, failTx: false, ledgerAhead: 0, allowMsNoPayload: false, roleVersionSkew: 0 };
  const clock = opts.clock ?? "real"; // "real": gio chuoi = gio may + ledgerAhead; "engine": engine tu tang (kiem thu tat dinh)
  const syncClock = () => { if (clock === "real") W().now = Math.floor(Date.now() / 1000) + Number(ctl.ledgerAhead); };
  const accounts = new Map(); // dia chi day du -> {exists, balance}
  const acct = (a) => { a = norm(a); if (!accounts.has(a)) accounts.set(a, { exists: false, balance: 0n }); return accounts.get(a); };
  const S = { log: [], faucetMints: 0, viewCalls: {}, unsupported: new Set() };
  const out = (a) => (opts.addrForm === "long" ? norm(a) : shortAddr(a));
  if (council) {
    chain.createMultisig({ owners: members.map((m) => m.address), threshold: Number(opts.councilThreshold ?? COUNCIL_THRESHOLD), address: council });
    acct(council).exists = true;
    for (const m of members) { const a = acct(m.address); a.exists = true; a.balance = 10n ** 9n; }
  }
  const authOf = (a) => W().chainAuth.get(norm(a)) ?? norm(a);
  const seqOf = (a) => W().seq.get(norm(a)) ?? 0;
  const msOf = (a) => W().ms.get(norm(a));

  const cors = { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "GET,POST,OPTIONS" };
  const send = (res, code, body) => { res.writeHead(code, { "content-type": "application/json", ...cors }); res.end(body === undefined ? "" : JSON.stringify(body)); };
  const readBody = (req) => new Promise((ok) => { let d = ""; req.on("data", (c) => (d += c)); req.on("end", () => ok(d)); });
  const encodeMissing = (e) => {
    const inner = e.kind === "mod"
      ? `Module ModuleId { address: ${shortAddr(e.addr).replace(/^0x/, "")}, name: Identifier("${e.mod}") } can't be found`
      : `could not find entry function by ${shortAddr(e.addr)}::${e.mod}::${e.name}`;
    return { message: "The given transaction is invalid: Failed to parse transaction payload: " + inner, error_code: "invalid_input", vm_error_code: null };
  };
  const invalidInput = (m) => ({ message: "The given transaction is invalid: Failed to parse transaction payload: " + m, error_code: "invalid_input", vm_error_code: null });

  /** Chu ky / khoa xac thuc / han / so thu tu / so du. Tra {status, body} neu loi. */
  function admit(t, msg) {
    const sig = t.signature ?? {}; const sender = norm(t.sender);
    if (sig.type !== "ed25519_signature") return { status: 400, body: { message: "fake-chain-v3-http: chi nhan ed25519_signature", error_code: "invalid_input", vm_error_code: null } };
    let pub, sg;
    try { pub = hexBuf(sig.public_key); sg = hexBuf(sig.signature); } catch { return { status: 400, body: INVALID_TX("INVALID_SIGNATURE", VM.INVALID_SIGNATURE) }; }
    if (mutant !== "no-sig-check") {
      let good = false; try { good = pub.length === 32 && sg.length === 64 && ed25519.verify(sg, msg, pub); } catch { good = false; }
      if (!good) return { status: 400, body: INVALID_TX("INVALID_SIGNATURE", VM.INVALID_SIGNATURE) };
    }
    const a = acct(sender);
    if (!a.exists) return { status: 400, body: INVALID_TX("SENDING_ACCOUNT_DOES_NOT_EXIST", VM.SENDING_ACCOUNT_DOES_NOT_EXIST) };
    if (addrOfPub(pub) !== authOf(sender)) return { status: 400, body: INVALID_TX("INVALID_AUTH_KEY", VM.INVALID_AUTH_KEY) };
    // JSON THAT (validation-errors.mjs, localnet): o buoc GUI loi la "Submitted transaction invalid': …" (encode_submission moi la "'UserTransactionRequest' invalid: …")
    if (Number(t.expiration_timestamp_secs) <= W().now) return { status: 400, body: { message: `Submitted transaction invalid': Expiration time for transaction is in the past, ${t.expiration_timestamp_secs}`, error_code: "invalid_input", vm_error_code: null } };
    if (mutant !== "no-seq-check") {
      const want = seqOf(sender), got = Number(t.sequence_number);
      if (got < want) return { status: 400, body: INVALID_TX("SEQUENCE_NUMBER_TOO_OLD", VM.SEQUENCE_NUMBER_TOO_OLD) };
      if (got > want) return { status: 400, body: INVALID_TX("SEQUENCE_NUMBER_TOO_NEW", VM.SEQUENCE_NUMBER_TOO_NEW) };
    }
    // Aptos testnet that (mo phong 24/12/2026): max_gas 5000 bi tu choi ngay, giao dich dau cua mot vi can toi 10.335 don vi.
    if (Number(t.max_gas_amount) < 10335) return { status: 400, body: { message: "Invalid transaction: Type: Validation Code: MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS", error_code: "vm_error", vm_error_code: 14 } };
    if (a.balance < BigInt(t.max_gas_amount) * BigInt(t.gas_unit_price)) return { status: 400, body: INVALID_TX("INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE", VM.INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE) };
    return null;
  }

  function logTx(t, r) {
    const p = t.payload; const tx = chain.txs.get(r.hash);
    let fn, args, effective = norm(t.sender), success = tx.success, vm = tx.vm_status;
    if (p.type === "multisig_payload") {
      const inner = p.transaction_payload; effective = norm(p.multisig_address);
      fn = inner ? String(inner.function).split("::").slice(1).join("::") : "multisig_account::execute"; args = inner?.arguments ?? [];
      const ok = tx.events.some((e) => e.type === "0x1::multisig_account::TransactionExecutionSucceeded");
      const failed = tx.events.find((e) => e.type === "0x1::multisig_account::TransactionExecutionFailed");
      success = ok && !failed; vm = failed ? `inner abort ${failed.data.execution_error.error_code} @ ${failed.data.execution_error.abort_location}` : vm;
    } else { fn = String(p.function).split("::").slice(1).join("::"); args = p.arguments ?? []; }
    S.log.push({ fn, entry: fn, coded: false, sender: effective, by: norm(t.sender), via: p.type === "multisig_payload" ? "multisig" : "direct", success, vm, args, hash: r.hash });
  }

  /** 0x1::aptos_account::transfer: tru gui (so chuyen + phi), cong nhan (tao tai khoan neu chua co), tang seq. Het tien => abort THAT cua fungible_asset
   *  (do bang /transactions/simulate tren Aptos testnet): phi van bi tru, so chuyen khong doi. Phi co dinh FEE nhu cac giao dich khac (that: theo gas dung). */
  const INSUFFICIENT_COIN = "Move abort in 0x1::fungible_asset: EINSUFFICIENT_BALANCE(0x10004): Insufficient balance to withdraw or transfer.";
  function applyTransfer(t, sender, p) {
    const to = norm(String(p.arguments[0])); const amount = BigInt(p.arguments[1]);
    const a = acct(sender); const fee = mutant === "no-fee" ? 0n : FEE;
    const ok = a.balance - fee >= amount;
    const store = (x) => out(sha3(Buffer.from(x)).toString("hex"));
    const events = ok ? [
      { type: "0x1::fungible_asset::Withdraw", data: { amount: String(amount), store: store(sender) } },
      { type: "0x1::fungible_asset::Deposit", data: { amount: String(amount), store: store(to) } },
    ] : [];
    const hash = chain.record(sender, p, ok, ok ? "Executed successfully" : INSUFFICIENT_COIN, events);
    const tx = chain.txs.get(hash);
    tx.sequence_number = String(t.sequence_number); tx.max_gas_amount = String(t.max_gas_amount); tx.gas_unit_price = String(t.gas_unit_price);
    tx.expiration_timestamp_secs = String(t.expiration_timestamp_secs);
    tx.signature = { public_key: t.signature.public_key, signature: t.signature.signature, type: "ed25519_signature" };
    a.balance -= fee; if (ok) { a.balance -= amount; const r = acct(to); r.exists = true; if (mutant !== "no-credit") r.balance += amount; }
    logTx(t, { hash });
    return { status: 202, body: { hash, sender: out(sender), sequence_number: String(t.sequence_number), type: "pending_transaction", payload: p } };
  }

  function postTransaction(t) {
    let msg;
    try { msg = signingMessageV3(t, chainId, contract, mutant); } catch (e) {
      if (e instanceof MissingTarget) return { status: 400, body: encodeMissing(e) };
      if (e instanceof BadPayload) return { status: 400, body: invalidInput(e.message) };
      throw e;
    }
    const rej = admit(t, msg); if (rej) return rej;
    if (ctl.failTx) return { status: 503, body: { message: "fake-chain-v3-http: failTx", error_code: "internal_error" } };
    const p = t.payload;
    if (p.type === "multisig_payload" && (p.transaction_payload === undefined || p.transaction_payload === null) && !ctl.allowMsNoPayload) {
      return { status: 400, body: { message: "fake-chain-v3-http: luat R1 cua bo thu (docs/THIET-KE-V3.md muc 9): giao dien phai thuc thi multisig KEM transaction_payload", error_code: "invalid_input", vm_error_code: null } };
    }
    const sender = norm(t.sender);
    if (p.type === "entry_function_payload" && COIN_ENTRY[String(p.function).split("::").slice(1).join("::")] && norm(String(p.function).split("::")[0]) === norm("0x1")) return applyTransfer(t, sender, p);
    let r;
    try { r = chain.submit(sender, p, mutant === "no-effect" && p.type === "entry_function_payload" ? { dry: true } : {}); }
    catch (e) {
      if (e instanceof BadArgs) return { status: 400, body: invalidInput(e.message) };
      if (e instanceof FakeUnsupported) { S.unsupported.add(e.message); return { status: 400, body: { message: "MOCK_UNSUPPORTED: " + e.message, error_code: "invalid_input", vm_error_code: null } }; }
      throw e;
    }
    if (!r.accepted) return { status: r.status, body: r.body };
    const tx = chain.txs.get(r.hash);
    tx.sequence_number = String(t.sequence_number); tx.max_gas_amount = String(t.max_gas_amount); tx.gas_unit_price = String(t.gas_unit_price);
    tx.expiration_timestamp_secs = String(t.expiration_timestamp_secs);
    tx.signature = { public_key: t.signature.public_key, signature: t.signature.signature, type: "ed25519_signature" };
    tx.payload = p;
    const a = acct(sender); if (mutant !== "no-fee") a.balance -= FEE;
    logTx(t, r);
    return { status: 202, body: { hash: r.hash, sender: out(sender), sequence_number: String(t.sequence_number), type: "pending_transaction", payload: p } };
  }

  async function viewProxy(res, rawBody, b) {
    const [pk, mod, name] = String(b.function ?? "").split("::"); const key = `${mod}::${name}`;
    S.viewCalls[key] = (S.viewCalls[key] ?? 0) + 1;
    const hang = ctl.hangViews === true || (Array.isArray(ctl.hangViews) && ctl.hangViews.includes(name));
    if (hang) { await new Promise((r) => setTimeout(r, ctl.hangMs)); return res.destroy(); }
    if (ctl.failViews === true || (Array.isArray(ctl.failViews) && ctl.failViews.includes(name))) return send(res, 500, { message: "fake-chain-v3-http: fullnode loi noi bo (failViews)", error_code: "internal_error" });
    if (b.function === "0x1::account::originating_address") { // khoa xac thuc -> dia chi, chi co sau khi doi khoa (chua co fixture cho dang tra ve)
      const ak = String(b.arguments?.[0] ?? "").toLowerCase(); const hit = [...W().chainAuth].find(([, v]) => v === ak);
      return send(res, 200, [{ vec: hit ? [out(hit[0])] : [] }]);
    }
    const r = await rawFetch(chain.base + "/view", { method: "POST", body: rawBody });
    let text = await r.text();
    // ctl.roleVersionSkew: gia lap quyen doi tren chuoi sau khi ho so DID da ghi (e2e 5.2g/5.2h): get_role.version + skew
    if (r.status === 200 && Number(ctl.roleVersionSkew) && key === "authority::get_role") {
      const j = JSON.parse(text); if (j[0]?.version !== undefined) { j[0].version = String(BigInt(j[0].version) + BigInt(ctl.roleVersionSkew)); text = JSON.stringify(j); }
    }
    res.writeHead(r.status, { "content-type": "application/json", ...cors }); res.end(text);
  }

  const mintHash = () => "0x" + sha3(Buffer.from("mint" + S.faucetMints)).toString("hex");
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://x"); const p = url.pathname.replace(/^\/v1/, "");
    if (req.method === "OPTIONS") return send(res, 204);
    syncClock();
    try {
      let m;
      if (req.method === "GET" && (p === "/" || p === "")) { const r = await rawFetch(chain.base + "/"); res.writeHead(r.status, { "content-type": "application/json", ...cors }); return res.end(await r.text()); }
      if (req.method === "GET" && p === "/estimate_gas_price") return send(res, 200, { gas_estimate: 100, deprioritized_gas_estimate: 100, prioritized_gas_estimate: 100 });
      if (req.method === "GET" && p === "/__txs") return send(res, 200, { log: S.log, faucetMints: S.faucetMints, viewCalls: S.viewCalls, engineCalls: Object.fromEntries(chain.state.calls), unsupported: [...S.unsupported], ctl });
      if (req.method === "POST" && p === "/__ctl") { Object.assign(ctl, JSON.parse(await readBody(req))); return send(res, 200, ctl); }
      if (req.method === "POST" && p === "/__seed") return send(res, ...seed(JSON.parse(await readBody(req))));
      if (req.method === "POST" && p === "/__hold") {
        const b = JSON.parse(await readBody(req)); const root = String(b.root).toLowerCase();
        if (b.held === false) W().holds.delete(root); else W().holds.set(root, { by: W().root, at: W().now, reason_code: Number(b.code ?? 0) });
        return send(res, 200, { ok: true, held: W().holds.size });
      }
      if (req.method === "POST" && p === "/__successor") { const b = JSON.parse(await readBody(req)); W().successor.set(norm(b.issuer), norm(b.successor)); W().twRoster++; return send(res, 200, { ok: true }); }
      if (req.method === "POST" && p === "/__rotate") { const b = JSON.parse(await readBody(req)); W().chainAuth.set(norm(b.address), addrOfPub(hexBuf(b.publicKeyHex))); return send(res, 200, { ok: true }); }
      if (req.method === "POST" && p === "/__didseed") { // {addresses:[0x..]}: dang ky DID dang hoat dong cho nhieu dia chi (khong ky; tuong duong register_did da thanh cong)
        const b = JSON.parse(await readBody(req)); const toHex = (t) => "0x" + Buffer.from(t).toString("hex"); let n = 0; const bad = [];
        for (const a of b.addresses ?? []) {
          const addr = norm(a); const cid = "b" + createHash("sha256").update(addr).digest("base64").replace(/[^A-Za-z0-9]/g, "").toLowerCase().replace(/[018-9]/g, "a").padEnd(58, "a").slice(0, 58).replace(/[^a-z2-7]/g, "b");
          const r = chain.submit(addr, { type: "entry_function_payload", function: `${chain.C}::did_registry::register_did`, type_arguments: [], arguments: [toHex(`did:vnu:${addr}`), toHex(cid), "0x" + sha3(Buffer.from(addr)).toString("hex")] });
          if (r.accepted && chain.txs.get(r.hash).success) n++; else bad.push([addr, r.body?.message ?? chain.txs.get(r.hash)?.vm_status]);
        }
        return send(res, bad.length ? 400 : 200, { ok: n, bad: bad.slice(0, 3) });
      }
      if (req.method === "POST" && p === "/__council") return send(res, ...councilCtl(JSON.parse(await readBody(req))));
      if (req.method === "GET" && (m = p.match(/^\/accounts\/(0x[0-9a-fA-F]+)$/))) {
        const a = acct(m[1]); if (!a.exists) return send(res, 404, { message: "Account not found", error_code: "account_not_found" });
        return send(res, 200, { sequence_number: String(seqOf(m[1])), authentication_key: authOf(m[1]) });
      }
      if (req.method === "GET" && (m = p.match(/^\/accounts\/(0x[0-9a-fA-F]+)\/transactions$/))) {
        chain.state.calls.set("account_transactions", (chain.state.calls.get("account_transactions") ?? 0) + 1);
        const q = url.searchParams;
        for (const k of ["start", "limit"]) if (q.has(k) && !/^\d+$/.test(q.get(k))) return send(res, 400, invalidInput(`${k} phai la so khong am`));
        return send(res, 200, chain.accountTxs(m[1], q.has("start") ? Number(q.get("start")) : undefined, q.has("limit") ? Number(q.get("limit")) : 25));
      }
      if (req.method === "GET" && (m = p.match(/^\/accounts\/(0x[0-9a-fA-F]+)\/balance\//))) {
        // Aptos testnet THAT (do 24/12/2026): tai khoan chua co => 200 voi "0" (khong phai 404)
        return send(res, 200, String(acct(m[1]).balance));
      }
      if (req.method === "POST" && p === "/mint") {
        const q = url.searchParams; const a = acct(q.get("address")); a.exists = true; a.balance += BigInt(q.get("amount") ?? 0); S.faucetMints++;
        return send(res, 200, [mintHash()]);
      }
      if (req.method === "POST" && p === "/view") { const raw = await readBody(req); return await viewProxy(res, raw, JSON.parse(raw)); }
      if (req.method === "POST" && p === "/transactions/encode_submission") {
        const t = JSON.parse(await readBody(req));
        let msg;
        try { msg = signingMessageV3(t, chainId, contract, mutant); } catch (e) {
          if (e instanceof MissingTarget) return send(res, 400, encodeMissing(e));
          if (e instanceof BadPayload) return send(res, 400, invalidInput(e.message));
          throw e;
        }
        if (ctl.badEncode) msg[msg.length - 3] ^= 0xff; // W-01: tra ve thong diep KHAC giao dich dang gui
        return send(res, 200, "0x" + msg.toString("hex"));
      }
      if (req.method === "POST" && p === "/transactions") { const r = postTransaction(JSON.parse(await readBody(req))); return send(res, r.status, r.body); }
      if (req.method === "GET" && (m = p.match(/^\/transactions\/(?:wait_)?by_hash\/(0x[0-9a-fA-F]+)$/))) {
        const t = chain.txs.get(m[1].toLowerCase());
        return t ? send(res, 200, t) : send(res, 404, { message: "Transaction not found by Transaction hash", error_code: "transaction_not_found", vm_error_code: null });
      }
      return send(res, 404, { message: `fake-chain-v3-http: khong co tuyen ${req.method} ${p}`, error_code: "web_framework_error" });
    } catch (e) { console.error("fake-chain-v3-http loi:", e); send(res, 500, { message: String(e.message) }); }
  });

  /** Gieo mot lo da neo (nhu anchor_batch thanh cong, khong kiem quyen, KHONG buoc start == next_index; next_index = max). */
  function seed(b) {
    const w = W(); const root = String(b.root).toLowerCase(); const issuer = norm(b.issuer);
    let { start, count } = b;
    if (b.indices) { const ix = b.indices.map(Number); start = ix[0]; count = ix.length; if (ix.some((v, i) => v !== start + i)) return [400, { message: "seed: indices phai lien tiep (v3: lo theo dai start,count)" }]; }
    start = Number(start); count = Number(count);
    if (!/^0x[0-9a-f]{64}$/.test(root) || w.roots.has(root)) return [400, { message: "seed: goc sai hoac da co" }];
    if (!(count > 0 && count <= 1024) || !(start >= 0) || start + count > 131072) return [400, { message: "seed: dai chi so sai" }];
    let l = w.lists.get(issuer); if (!l) { l = { next_index: 0, revoked: new Set(), suspended: new Set(), rc: 0, sc: 0, version: 0, updated_at: 0 }; w.lists.set(issuer, l); }
    l.next_index = Math.max(l.next_index, start + count); l.version++; l.updated_at = w.now;
    w.roots.set(root, { issuer, vc_type: Number(b.vcType), start, count, anchored_at: w.now, revoked: false, revoked_at: 0, revoked_by: norm("0x0"), reason: 0 });
    return [200, { ok: true, start, count }];
  }

  /** Hoi dong cho e2e (khong qua chu ky; dung chain.submit nhu thanh vien da ky). */
  function councilCtl(b) {
    if (!council) return [400, { message: "khong co hoi dong" }];
    const who = (i) => members[Number(i ?? 0)].address;
    const ms = msOf(council);
    const asEntry = (fn, args) => ({ type: "entry_function_payload", function: `${chain.C}::${fn}`, type_arguments: [], arguments: args });
    const sub = (sender, payload) => { const r = chain.submit(sender, payload); if (!r.accepted) return { error: r.body }; return { hash: r.hash, tx: chain.txs.get(r.hash) }; };
    switch (b.action) {
      case "info": return [200, { council, threshold: ms.threshold, members: members.map((x) => ({ index: x.index, address: x.address, mnemonic: x.mnemonic })), next: ms.next, last: ms.last }];
      case "seed-proposal": { // {payload: 0x.., by}: de xuat voi payload tuy y (ham la), bo qua kiem payload
        const seq = chain.seedProposal(council, who(b.by), b.payload); return [200, { sequence: seq }];
      }
      case "reject": { const r = sub(who(b.by), { type: "entry_function_payload", function: "0x1::multisig_account::reject_transaction", type_arguments: [], arguments: [council, String(b.sequence)] }); return r.error ? [400, r] : [200, { hash: r.hash }]; }
      case "propose": { // {fn, args, by}
        const r = sub(who(b.by), { type: "entry_function_payload", function: "0x1::multisig_account::create_transaction", type_arguments: [], arguments: [council, chain.bcsEntry(b.fn, b.args)] });
        return r.error ? [400, r] : [200, { sequence: ms.next - 1, hash: r.hash }];
      }
      case "approve": { const r = sub(who(b.by), { type: "entry_function_payload", function: "0x1::multisig_account::approve_transaction", type_arguments: [], arguments: [council, String(b.sequence)] }); return r.error ? [400, r] : [200, { hash: r.hash }]; }
      case "execute": { // {fn, args, by}: luon kem payload (R1)
        const r = sub(who(b.by ?? 0), { type: "multisig_payload", multisig_address: council, transaction_payload: asEntry(b.fn, b.args) });
        if (r.error) return [400, r];
        const ok = r.tx.events.some((e) => e.type === "0x1::multisig_account::TransactionExecutionSucceeded");
        return [200, { hash: r.hash, executed: ok }];
      }
      case "round": { // de xuat (thanh vien 0) -> phieu (thanh vien 1) -> thuc thi (thanh vien 2); tra executed
        const pr = councilCtl({ action: "propose", fn: b.fn, args: b.args, by: 0 }); if (pr[0] !== 200) return pr;
        const ap = councilCtl({ action: "approve", sequence: pr[1].sequence, by: 1 }); if (ap[0] !== 200) return ap;
        return councilCtl({ action: "execute", fn: b.fn, args: b.args, by: 2 });
      }
      default: return [400, { message: "action khong biet: " + b.action }];
    }
  }

  server.keepAliveTimeout = 120_000; server.headersTimeout = 125_000; // nhu ban v2 cu: tranh ERR_EMPTY_RESPONSE do dong ket noi nhan roi
  await new Promise((ok, fail) => server.once("error", fail).listen(opts.port ?? 0, opts.host ?? "127.0.0.1", ok));
  const port = server.address().port;
  return {
    port, base: `http://127.0.0.1:${port}/v1`, url: `http://127.0.0.1:${port}`, contract, chainId, chain, members, council, ctl, S,
    seed, councilCtl, accounts, acct,
    close: async () => { await new Promise((ok) => { server.closeAllConnections?.(); server.close(ok); }); await chain.close(); },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const contract = (process.env.CONTRACT_ADDRESS || REAL_PKG).toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(contract)) { console.error("CONTRACT_ADDRESS sai"); process.exit(1); }
  const f = await startFakeChainV3Http({ port: Number(process.env.PORT ?? PORTS.chain), contract, chainId: Number(process.env.CHAIN_ID ?? 2), addrForm: process.env.MOCK_ADDR_FORM });
  console.log(`fake-chain-v3-http :${f.port} council=${f.council} contract=${contract}`);
}
