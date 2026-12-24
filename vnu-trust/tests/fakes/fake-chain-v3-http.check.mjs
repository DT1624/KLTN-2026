// RUNNER: tsx   (fake-chain-v3-http.mjs import mnemonic.ts cua giao dien)
// Tu kiem fullnode gia v3 cho e2e trinh duyet (tests/fakes/fake-chain-v3-http.mjs).
//   tests/node_modules/.bin/tsx tests/fakes/fake-chain-v3-http.check.mjs
// Doi chieu voi nguon DOC LAP:
//   - encode_submission: tung byte voi tests/fixtures/multisig/30 (multisig co payload) va 04b (khong payload), chain id 4 nhu localnet do duoc;
//   - loi multisig: nguyen van body cua fixture 22 (32), 21 (34), 32 (40);
//   - vm_status abort: "Move abort in <goi>::did_registry: 0x7d7" (2007 = DID_ALREADY_EXISTS) theo fixture v3-chain/tx-error-*.
// Sau do chay lai bo ca tren cac fake bi LAM HONG co y (mutant); moi mutant phai lam it nhat mot ca dung y do.
import { readFileSync } from "node:fs";
import { ed25519 } from "../../frontend/node_modules/@noble/curves/ed25519.js";
import { startFakeChainV3Http, signingMessageV3, addrOfPub } from "./fake-chain-v3-http.mjs";
import { norm, hexOf } from "./fake-chain-v3.mjs";

const FX = new URL("../fixtures/", import.meta.url);
const jf = (d, f) => JSON.parse(readFileSync(new URL(`${d}/${f}`, FX), "utf8"));
const hexb = (h) => Buffer.from(String(h).replace(/^0x/, ""), "hex");
const j = (r) => r.json();
const post = async (b, p, body) => { const r = await fetch(b + p, { method: "POST", headers: { "content-type": "application/json" }, body: typeof body === "string" ? body : JSON.stringify(body) }); const text = await r.text(); let json; try { json = JSON.parse(text); } catch { json = text; } return { status: r.status, json }; };
const get = async (b, p) => { const r = await fetch(b + p); const text = await r.text(); let json; try { json = JSON.parse(text); } catch { json = text; } return { status: r.status, json }; };
const view = async (f, fn, args) => (await post(f.base, "/view", { function: `${f.chain.C}::${fn}`, arguments: args })).json;
const keyOf = (label) => { const priv = sha3seed(label); return { priv, pub: ed25519.getPublicKey(priv) }; };
import { createHash } from "node:crypto";
const sha3seed = (l) => createHash("sha3-256").update("vnu-e2e-check/" + l).digest();
const addrOf = (k) => addrOfPub(k.pub);
const entry = (f, fn, args) => ({ type: "entry_function_payload", function: fn.includes("::0x") || fn.startsWith("0x") ? fn : `${f.chain.C}::${fn}`, type_arguments: [], arguments: args });

/** Dung giao dich da ky nhu giao dien: lay so thu tu -> encode_submission -> ky -> JSON. */
async function build(f, key, payload, o = {}) {
  const sender = o.sender ?? addrOf(key);
  const acc = await get(f.base, `/accounts/${sender}`);
  const tx = { sender, sequence_number: String(o.seq ?? acc.json.sequence_number ?? 0), max_gas_amount: String(o.maxGas ?? 200000), gas_unit_price: "100",
    expiration_timestamp_secs: String(o.exp ?? Math.floor(Date.now() / 1000) + 120), payload };
  const enc = await post(f.base, "/transactions/encode_submission", tx);
  if (enc.status !== 200) return { tx, enc };
  const msg = hexb(enc.json);
  const signer = o.signWith ?? key;
  return { tx, enc, msg, signed: { ...tx, signature: { type: "ed25519_signature", public_key: "0x" + Buffer.from(o.claimPub ?? signer.pub).toString("hex"), signature: "0x" + Buffer.from(ed25519.sign(o.signMsg ?? msg, signer.priv)).toString("hex") } } };
}
const send = async (f, key, payload, o) => { const b = await build(f, key, payload, o); if (!b.signed) return { enc: b.enc }; const r = await post(f.base, "/transactions", b.signed); return { ...r, b }; };
const byHash = async (f, h) => (await get(f.base, `/transactions/by_hash/${h}`)).json;
const accountOf = async (f, a) => (await get(f.base, `/accounts/${a}`));
const balanceOf = async (f, a) => BigInt((await get(f.base, `/accounts/${a}/balance/0x1::aptos_coin::AptosCoin`)).json);

const mint = (f, a, n) => post(f.base, `/mint?address=${a}&amount=${n}`, "");
const CID = hexOf("b" + "a".repeat(58));
const regDid = (f, a) => entry(f, "did_registry::register_did", [hexOf("did:vnu:" + norm(a)), CID, "0x" + "ab".repeat(32)]);

async function suite(mutant, quiet) {
  const R = [];
  const check = (name, ok, detail = "") => { R.push({ name, ok: !!ok, detail }); if (!quiet) console.log(`${ok ? "  PASS" : "  FAIL"}  ${name}${detail ? "  -> " + String(detail).slice(0, 220) : ""}`); };
  const eq = (name, got, exp) => check(name, JSON.stringify(got) === JSON.stringify(exp), `${JSON.stringify(got)?.slice(0, 160)} vs ${JSON.stringify(exp)?.slice(0, 160)}`);

  // ============ A. encode_submission = tung byte fixture (goi cu 0x4d18.., chain id 4) ============
  const f30 = jf("multisig", "30-encode-submission-multisig-with-payload.json"), f04b = jf("multisig", "04b-execute-encode-submission-no-payload.json");
  const FXPKG = f30.request.payload.transaction_payload.function.split("::")[0];
  const f4 = await startFakeChainV3Http({ contract: FXPKG, chainId: 4, council: false, mutant, clock: "engine" });
  try {
    const e30 = await post(f4.base, "/transactions/encode_submission", f30.request);
    check("A1 encode multisig CO payload == fixture 30 (tung byte)", e30.status === f30.response_status && e30.json === f30.response_hex, e30.status === 200 ? `${String(e30.json).slice(0, 60)}... vs ${f30.response_hex.slice(0, 60)}...` : JSON.stringify(e30.json));
    const e04 = await post(f4.base, "/transactions/encode_submission", f04b.request);
    check("A2 encode multisig KHONG payload == fixture 04b (tung byte)", e04.status === f04b.response_status && e04.json === f04b.response, String(e04.json).slice(0, 80));
    let pure = null; try { pure = "0x" + signingMessageV3(f30.request, 4, FXPKG).toString("hex"); } catch (e) { pure = String(e); }
    check("A3 ham thuan signingMessageV3 == fixture 30", pure === f30.response_hex);
    // dang entry_function_payload: tien to bien the 2 roi dung EntryFunction cua fixture (cung doan byte voi nhanh co payload cua multisig)
    const ef = { ...f30.request, payload: f30.request.payload.transaction_payload };
    const eE = await post(f4.base, "/transactions/encode_submission", ef);
    const H = f30.response_hex.slice(2); const marker = "03" + f30.request.payload.multisig_address.slice(2) + "0100"; const mi = H.indexOf(marker);
    const entryFn = H.slice(mi + marker.length, H.length - 25 * 2); const expE = "0x" + H.slice(0, mi) + "02" + entryFn + H.slice(H.length - 25 * 2);
    check("A4 encode entry_function_payload = dau fixture + 02 + dung EntryFunction cua fixture 30 + duoi fixture", mi > 0 && eE.json === expE, String(eE.json).slice(0, 80));
    const bad = await post(f4.base, "/transactions/encode_submission", { ...f30.request, payload: { type: "entry_function_payload", function: `${FXPKG}::authority::khong_co_ham`, type_arguments: [], arguments: [] } });
    eq("A5 ham thieu -> 400 dung chuoi that (real-fullnode-errors)", [bad.status, bad.json.message, bad.json.error_code],
      [400, `The given transaction is invalid: Failed to parse transaction payload: could not find entry function by 0x${FXPKG.replace(/^0x0*/, "")}::authority::khong_co_ham`, "invalid_input"]);
    const badm = await post(f4.base, "/transactions/encode_submission", { ...f30.request, payload: { type: "entry_function_payload", function: `${FXPKG}::khong_co_module::x`, type_arguments: [], arguments: [] } });
    check("A6 module thieu -> 400 dung chuoi that", badm.status === 400 && badm.json.message === `The given transaction is invalid: Failed to parse transaction payload: Module ModuleId { address: ${FXPKG.replace(/^0x0*/, "")}, name: Identifier("khong_co_module") } can't be found`, badm.json.message);
  } finally { await f4.close(); }

  // ============ B. luong co trang thai, chain id 2 (Aptos testnet), hoi dong 2/3 ============
  const f = await startFakeChainV3Http({ mutant });
  try {
    const C = f.chain.C; const [m0, m1, m2] = f.members;
    const user = keyOf("user"), other = keyOf("other"), cand = keyOf("cand-ok"), cand2 = keyOf("cand-nodid");
    const U = addrOf(user);

    // ---- faucet + tai khoan ----
    eq("B1 tai khoan chua co -> 404 account_not_found", [(await accountOf(f, U)).status, (await accountOf(f, U)).json.error_code], [404, "account_not_found"]);
    const mi = await mint(f, U, 100_000_000);
    const bal0 = await balanceOf(f, U);
    check("B2 mint tao tai khoan + so du", mi.status === 200 && bal0 === 100_000_000n && (await accountOf(f, U)).json.sequence_number === "0" && (await accountOf(f, U)).json.authentication_key === norm(U), `bal=${bal0}`);
    eq("B3 estimate_gas_price", (await get(f.base, "/estimate_gas_price")).json.gas_estimate, 100);

    // ---- chu ky / khoa / so thu tu / han / so du ----
    const seq0 = (await accountOf(f, U)).json.sequence_number;
    const p1 = regDid(f, U);
    // (a) chu ky cua thong diep KHAC (ky giao dich da bi doi tham so)
    const tamper = await send(f, user, p1, { signMsg: signingMessageV3({ ...(await build(f, user, p1)).tx, payload: regDid(f, addrOf(other)) }, 2, f.contract) });
    eq("B4a chu ky khong khop thong diep -> INVALID_SIGNATURE (1)", [tamper.status, tamper.json.message, tamper.json.error_code, tamper.json.vm_error_code], [400, "Invalid transaction: Type: Validation Code: INVALID_SIGNATURE", "vm_error", 1]);
    // (b) khoa cong khai khai bao khong phai khoa ky
    const wrongPub = await send(f, user, p1, { claimPub: other.pub });
    eq("B4b khoa cong khai khong khop chu ky -> INVALID_SIGNATURE", [wrongPub.status, wrongPub.json.vm_error_code], [400, 1]);
    // (c) chu ky hop le nhung khoa khong phai khoa xac thuc cua tai khoan
    const wrongKey = await send(f, user, p1, { signWith: other });
    eq("B4c ky bang khoa khac (khai dung khoa do) -> INVALID_AUTH_KEY (2)", [wrongKey.status, wrongKey.json.message, wrongKey.json.vm_error_code], [400, "Invalid transaction: Type: Validation Code: INVALID_AUTH_KEY", 2]);
    const noAcc = await send(f, other, p1, { sender: addrOf(keyOf("chua-co-tai-khoan")), seq: 0 });
    check("B4d nguoi gui chua co tai khoan -> SENDING_ACCOUNT_DOES_NOT_EXIST", noAcc.status === 400 && /SENDING_ACCOUNT_DOES_NOT_EXIST/.test(noAcc.json?.message ?? ""), JSON.stringify(noAcc.json));
    check("B4e giao dich bi tu choi khong doi so thu tu, so du, trang thai", (await accountOf(f, U)).json.sequence_number === seq0 && (await balanceOf(f, U)) === bal0 && (await view(f, "did_registry::has_did", [U]))[0] === false);
    const tooNew = await send(f, user, p1, { seq: 5 }); const tooOld0 = await send(f, user, p1, { exp: 1000 });
    eq("B5a so thu tu qua moi -> SEQUENCE_NUMBER_TOO_NEW (4)", [tooNew.status, tooNew.json.message, tooNew.json.vm_error_code], [400, "Invalid transaction: Type: Validation Code: SEQUENCE_NUMBER_TOO_NEW", 4]);
    check("B5b qua han -> 400 'Expiration time for transaction is in the past'", tooOld0.status === 400 && /Expiration time for transaction is in the past, 1000/.test(tooOld0.json?.message ?? ""), tooOld0.json?.message);
    const poor = keyOf("poor"); await mint(f, addrOf(poor), 1000);
    const noFunds = await send(f, poor, regDid(f, addrOf(poor)));
    eq("B5c so du < max_gas*gia -> INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE (5)", [noFunds.status, noFunds.json.message, noFunds.json.vm_error_code], [400, "Invalid transaction: Type: Validation Code: INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE", 5]);

    // ---- giao dich hop le ap he qua ----
    const ok1 = await send(f, user, p1, { seq: 0 });
    const t1 = ok1.json?.hash ? await byHash(f, ok1.json.hash) : null;
    check("B6a register_did: 202 + by_hash success, chu ky va khoa luu dung", ok1.status === 202 && t1?.success === true && t1.vm_status === "Executed successfully" && t1.signature.public_key === "0x" + Buffer.from(user.pub).toString("hex") && t1.sequence_number === "0", JSON.stringify(ok1.json).slice(0, 120));
    const did = await view(f, "did_registry::get_did_by_owner", [U]);
    check("B6b he qua ap vao trang thai: get_did_by_owner tra DID vua dang ky", did?.[0]?.did_string === hexOf("did:vnu:" + norm(U)), JSON.stringify(did).slice(0, 120));
    check("B6c so thu tu = 1, so du giam dung 10000 (phi), xuat hien trong nhat ky __txs", (await accountOf(f, U)).json.sequence_number === "1" && (await balanceOf(f, U)) === bal0 - 10000n && (await get(f.base, "/__txs")).json.log.some((l) => l.fn === "did_registry::register_did" && l.success && l.sender === U), `bal=${await balanceOf(f, U)}`);
    // abort: dang ky lai
    const again = await send(f, user, p1);
    const t2 = again.json?.hash ? await byHash(f, again.json.hash) : null;
    eq("B7a abort 2007: success=false, vm_status that 'Move abort in <goi>::did_registry: 0x7d7'", [t2?.success, t2?.vm_status], [false, `Move abort in ${C}::did_registry: 0x7d7`]);
    check("B7b abort khong doi trang thai chuoi, van tinh phi + so thu tu", (await view(f, "did_registry::total_dids", []))[0] === "1" && (await accountOf(f, U)).json.sequence_number === "2" && (await balanceOf(f, U)) === bal0 - 20000n, `total=${(await view(f, "did_registry::total_dids", []))[0]}`);

    // ---- 0x1::aptos_account::transfer co trang thai (voi gas phia Go). Abort/so du khong chuyen tai khoan chua co do tren Aptos testnet 24/12/2026 ----
    const rcv = addrOf(keyOf("nhan-gas")); const balU = await balanceOf(f, U); const seqU = Number((await accountOf(f, U)).json.sequence_number);
    eq("D0 so du tai khoan chua co = 200 '0' (Aptos that), khong phai 404", [(await get(f.base, `/accounts/${rcv}/balance/0x1::aptos_coin::AptosCoin`)).status, (await get(f.base, `/accounts/${rcv}/balance/0x1::aptos_coin::AptosCoin`)).json], [200, "0"]);
    const xfer = (to, n) => entry(f, "0x1::aptos_account::transfer", [to, String(n)]);
    const tr = await send(f, user, xfer(rcv, 5_000_000)); const trT = tr.json?.hash ? await byHash(f, tr.json.hash) : null;
    check("D1 transfer: 202 + success 'Executed successfully'", tr.status === 202 && trT?.success === true && trT.vm_status === "Executed successfully", JSON.stringify(tr.json)?.slice(0, 160));
    check("D2 transfer tru gui (so chuyen + phi 10000), cong nhan, tao tai khoan nhan, tang seq", (await balanceOf(f, U)) === balU - 5_000_000n - 10000n && (await balanceOf(f, rcv)) === 5_000_000n && (await accountOf(f, rcv)).status === 200 && Number((await accountOf(f, U)).json.sequence_number) === seqU + 1, `gui=${await balanceOf(f, U)} nhan=${await balanceOf(f, rcv)}`);
    const balU2 = await balanceOf(f, U);
    const tr2 = await send(f, user, xfer(rcv, 10n ** 15n)); const tr2T = tr2.json?.hash ? await byHash(f, tr2.json.hash) : null;
    eq("D3 het tien: abort THAT cua fungible_asset (success=false, vm_status nguyen van)", [tr2.status, tr2T?.success, tr2T?.vm_status], [202, false, "Move abort in 0x1::fungible_asset: EINSUFFICIENT_BALANCE(0x10004): Insufficient balance to withdraw or transfer."]);
    check("D4 abort: van tinh phi + tang seq, nguoi nhan khong doi", (await balanceOf(f, U)) === balU2 - 10000n && (await balanceOf(f, rcv)) === 5_000_000n && Number((await accountOf(f, U)).json.sequence_number) === seqU + 2);
    const viewMiss = await post(f.base, "/view", { function: "0x1::multisig_account::khong_co_ham", type_arguments: [], arguments: [] });
    eq("D5 view ham thieu: chuoi THAT cua Aptos 'could not find view function by'", [viewMiss.status, viewMiss.json], [400, { message: "could not find view function by 0x1::multisig_account::khong_co_ham", error_code: "invalid_input", vm_error_code: null }]);

    // ---- hoi dong multisig 2/3 ----
    const info = (await post(f.base, "/__council", { action: "info" })).json;
    check("C1 hoi dong 2/3 dung o goc: owners / nguong / get_root_admin", JSON.stringify((await post(f.base, "/view", { function: "0x1::multisig_account::owners", arguments: [info.council] })).json[0]) === JSON.stringify(f.members.map((m) => shortOf(m.address))) && (await view(f, "authority::get_root_admin", []))[0] === shortOf(info.council) && info.threshold === 2);
    for (const k of [cand, cand2]) await mint(f, addrOf(k), 100_000_000);
    await send(f, cand, regDid(f, addrOf(cand)), { seq: 0 });
    const asMember = (m) => ({ priv: m.priv, pub: m.pub });
    const mk = (m) => asMember(m);
    const grant = (a) => entry(f, "authority::grant_admin", [a]);
    const propose = (m, p) => send(f, mk(m), entry(f, "0x1::multisig_account::create_transaction", [info.council, f.chain.bcsEntry("authority::grant_admin", p)]));
    const ms = () => f.chain.world.ms.get(info.council);
    const pr = await propose(m0, [addrOf(cand)]);
    check("C2 create_transaction (ky that) -> de xuat #1 co 1 phieu cua nguoi tao", pr.status === 202 && ms().txs.get(1)?.votes.get(norm(m0.address)) === true, JSON.stringify(pr.json).slice(0, 120));
    check("C3 get_pending_transactions thay de xuat", (await post(f.base, "/view", { function: "0x1::multisig_account::get_pending_transactions", arguments: [info.council] })).json[0].length === 1);
    const ap = await send(f, mk(m1), entry(f, "0x1::multisig_account::approve_transaction", [info.council, "1"]));
    check("C4 approve_transaction (nguoi khac) -> 202 + su kien Vote", ap.status === 202 && (await byHash(f, ap.json.hash)).events.some((e) => e.type === "0x1::multisig_account::Vote" && e.data.approved === true), JSON.stringify(ap.json).slice(0, 100));
    // R1 + R2
    const noPay = { type: "multisig_payload", multisig_address: info.council };
    const encNo = await build(f, mk(m2), noPay);
    check("C5a (R2) encode_submission nhan multisig KHONG payload: byte bien the 03 + dia chi + 00", encNo.enc.status === 200 && encNo.enc.json.includes("03" + info.council.slice(2) + "00" ) , String(encNo.enc.json).slice(0, 60));
    const rNo = await send(f, mk(m2), noPay);
    check("C5b (R1) thuc thi multisig KHONG payload bi tu choi o POST /transactions (luat bo thu)", rNo.status === 400 && /R1/.test(rNo.json?.message ?? "") && ms().last === 0, JSON.stringify(rNo.json).slice(0, 140));
    // sai payload -> 40 (fixture 32 nguyen van)
    const mism = await send(f, mk(m2), { type: "multisig_payload", multisig_address: info.council, transaction_payload: entry(f, "authority::propose_root", [addrOf(cand)]) });
    eq("C6 thuc thi kem payload KHAC de xuat == body fixture 32 (code 40)", [mism.status, mism.json], [jf("multisig", "32-execute-explicit-payload-mismatch.json").status, jf("multisig", "32-execute-explicit-payload-mismatch.json").body]);
    // nguoi ngoai
    const outsider = keyOf("outsider"); await mint(f, addrOf(outsider), 100_000_000);
    const nonOwner = await send(f, outsider, { type: "multisig_payload", multisig_address: info.council, transaction_payload: grant(addrOf(cand)) });
    eq("C7 nguoi ngoai thuc thi == body fixture 22 (code 32)", [nonOwner.status, nonOwner.json], [400, jf("multisig", "22-error-execute-by-non-owner.json").body]);
    // thuc thi dung
    const ex = await send(f, mk(m2), { type: "multisig_payload", multisig_address: info.council, transaction_payload: grant(addrOf(cand)) });
    const tx = ex.json?.hash ? await byHash(f, ex.json.hash) : null;
    check("C8a thuc thi dung payload, du phieu -> TransactionExecutionSucceeded, khong co ...Failed", ex.status === 202 && tx?.events.some((e) => e.type === "0x1::multisig_account::TransactionExecutionSucceeded") && !tx.events.some((e) => e.type === "0x1::multisig_account::TransactionExecutionFailed"), JSON.stringify(ex.json).slice(0, 140));
    check("C8b he qua len trang thai: is_active_admin(cand) = true; nhat ky ghi nguoi tac dong = hoi dong", (await view(f, "authority::is_active_admin", [addrOf(cand)]))[0] === true && (await get(f.base, "/__txs")).json.log.some((l) => l.fn === "authority::grant_admin" && l.sender === info.council && l.by === norm(m2.address) && l.success));
    // nguong: nguoi tao tu thuc thi => thieu phieu (fixture 21)
    await propose(m0, [addrOf(cand2)]);
    const lonely = await send(f, mk(m0), { type: "multisig_payload", multisig_address: info.council, transaction_payload: grant(addrOf(cand2)) });
    eq("C9 chi 1 phieu (nguoi tao tu thuc thi) == body fixture 21 (code 34)", [lonely.status, lonely.json], [400, jf("multisig", "21-error-execute-not-enough-votes.json").body]);
    // R3: ham ben trong abort (cand2 chua co DID) -> giao dich success:true, su kien Failed
    await send(f, mk(m1), entry(f, "0x1::multisig_account::approve_transaction", [info.council, "2"]));
    const inner = await send(f, mk(m2), { type: "multisig_payload", multisig_address: info.council, transaction_payload: grant(addrOf(cand2)) });
    const ti = inner.json?.hash ? await byHash(f, inner.json.hash) : null;
    const failedEv = ti?.events.find((e) => e.type === "0x1::multisig_account::TransactionExecutionFailed");
    check("C10 (R3) ham ben trong abort 2006: success:true nhung co ...ExecutionFailed, khong co ...Succeeded, trang thai khong doi", ti?.success === true && failedEv?.data.execution_error.error_code === "2006" && !ti.events.some((e) => e.type === "0x1::multisig_account::TransactionExecutionSucceeded") && (await view(f, "authority::is_active_admin", [addrOf(cand2)]))[0] === false, JSON.stringify(failedEv?.data).slice(0, 140));
    check("C11 __txs danh dau lan thuc thi that bai (success=false)", (await get(f.base, "/__txs")).json.log.filter((l) => l.fn === "authority::grant_admin" && l.sender === info.council).map((l) => l.success).join() === "true,false");
    // vong day du qua cong dieu khien
    const cand3 = keyOf("cand3"); await mint(f, addrOf(cand3), 100_000_000); await send(f, cand3, regDid(f, addrOf(cand3)), { seq: 0 });
    const rd = await post(f.base, "/__council", { action: "round", fn: "authority::grant_admin", args: [addrOf(cand3)] });
    check("C12 __council round (de xuat -> phieu -> thuc thi) ap he qua", rd.json.executed === true && (await view(f, "authority::is_active_admin", [addrOf(cand3)]))[0] === true, JSON.stringify(rd.json).slice(0, 120));

    // ---- gieo lo + dem view ----
    const issuer = addrOf(keyOf("iss")); const root = "0x" + "cd".repeat(32);
    const sd = await post(f.base, "/__seed", { issuer, root, vcType: 16, start: 0, count: 300 });
    const bs = await view(f, "verifier_view::get_batch_status", [[root]]);
    check("D1 __seed theo dai (start,count): get_batch_status thay lo, next_index tang", sd.status === 200 && bs?.[0]?.[0]?.exists === true && bs[0][0].count === "300" && bs[0][0].start === "0" && (await view(f, "status_list::next_index", [issuer]))[0] === "300", JSON.stringify(bs).slice(0, 140));
    check("D2 viewCalls dem theo mod::name", (await get(f.base, "/__txs")).json.viewCalls["verifier_view::get_batch_status"] === 1);
    const hold = await post(f.base, "/__hold", { root, code: 4 });
    check("D3 __hold: lo bi tam giu hien held=true", hold.status === 200 && (await view(f, "root_hold::is_root_suspended", [root]))[0] === true);
    const who = addrOf(cand3); // da gui dung MOT giao dich (register_did) o tren
    const hist = await get(f.base, `/accounts/${who}/transactions?start=0&limit=25`), none = await get(f.base, `/accounts/${who}/transactions?start=1&limit=25`);
    check("D7 lich su giao dich cua tai khoan: cung JSON nhu by_hash; start >= seq => []", hist.status === 200 && hist.json.length === 1 && hist.json[0].sequence_number === "0" && JSON.stringify(hist.json[0]) === JSON.stringify(await byHash(f, hist.json[0].hash)) && JSON.stringify(none.json) === "[]", JSON.stringify(hist.json).slice(0, 140));
    check("D8 lich su giao dich duoc dem", (await get(f.base, "/__txs")).json.engineCalls.account_transactions === 2);
    // CORS cho trinh duyet
    check("D4 CORS: OPTIONS 204 + allow-origin *", (await fetch(f.base + "/transactions", { method: "OPTIONS" })).status === 204 && (await fetch(f.base + "/view", { method: "POST", body: JSON.stringify({ function: `${C}::did_registry::total_dids`, arguments: [] }) })).headers.get("access-control-allow-origin") === "*");
  } finally { await f.close(); }
  return R;
}
const shortOf = (a) => "0x" + (String(a).replace(/^0x/, "").replace(/^0+/, "") || "0");

// ---------------- chay ----------------
console.log("== Ca do tren fake chuan ==");
const base = await suite(null, false);
let bad = base.filter((r) => !r.ok).length;
console.log(`-- ${base.length - bad}/${base.length} ca dat tren fake chuan`);

// Mutant: lam hong fake mot cho co y; PHAI co it nhat mot ca (dung ten mong doi) chuyen do.
const MUTANTS = [
  ["no-sig-check", /^B4a|^B4b/, "bo kiem chu ky Ed25519"],
  ["ms-variant", /^A1|^A2|^A3/, "sai byte bien the multisig (3 -> 2) trong BCS"],
  ["no-effect", /^B6b|^B7b|^C8b/, "khong ap he qua len trang thai (giao dich chay thu roi hoan tac)"],
  ["no-seq-check", /^B5a/, "bo kiem so thu tu"],
  ["no-fee", /^B6c|^B7b/, "khong tru phi gas"],
  ["no-credit", /^D2/, "transfer khong cong tien cho nguoi nhan"],
];
console.log("== Mutant cua fake ==");
const results = [];
for (const [mu, expect, why] of MUTANTS) {
  const r = await suite(mu, true);
  const failed = r.filter((x) => !x.ok);
  const caught = failed.some((x) => expect.test(x.name));
  results.push(caught);
  console.log(`${caught ? "  PASS" : "  FAIL"}  mutant "${mu}" (${why}): ${failed.length} ca do; ca bat dung y: ${failed.filter((x) => expect.test(x.name)).map((x) => x.name.split(" ")[0]).join(",") || "KHONG"}  -> ${failed[0]?.name.slice(0, 80) ?? "(khong ca nao do)"}`);
}
const nbad = bad + results.filter((x) => !x).length;
console.log(nbad === 0 ? `TAT CA DAT (${base.length} ca + ${MUTANTS.length} mutant bi bat)` : `CO ${nbad} LOI`);
console.log(`${base.length + MUTANTS.length - nbad}/${base.length + MUTANTS.length} DAT`);   // dong cuoi test.sh doc de dem ca
process.exit(nbad ? 1 : 0);
