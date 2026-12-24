// A6 (P4): chup LOI VALIDATION THAT cua fullnode, khong ton phi (giao dich bi tu choi truoc khi thuc thi) de fullnode gia
// (tests/fakes/fake-chain-v3.mjs, tests/fakes/fake-chain-v3-http.mjs) tra DUNG chuoi that (bai hoc 31).
//
//   node tests/tools/validation-errors.mjs --env <tep chain env> (--key-file <tep khoa> | --wallets <tep vi> --name <ten vi>) [--out <tep json>]
//
// Chay duoc tren localnet (127.0.0.1) va testnet (Aptos testnet, chain_id 2): rao NHU scripts/lib/chain-tx.mjs (connect -> guardPackage:
// tep env KHAC chain.env / chain.local.env, goi KHAC 0x9ef9… / 0x4dea… / 0xd46f… / 0x1fce…). Khoa chi doc tu tep, KHONG in.
// Mac dinh --key-file = <thu muc cua --env>/root.key (localnet).
//
// Ca (G = gui that, bi tu choi truoc thuc thi => khong ton phi; S = chi mo phong):
//   G1 chu ky hong            -> INVALID_SIGNATURE
//   G2 so thu tu cu           -> SEQUENCE_NUMBER_TOO_OLD   (can tai khoan da co >= 1 giao dich; khong thi bo qua, ghi ro)
//   G3 het han                -> TRANSACTION_EXPIRED
//   E1 encode_submission han o qua khu -> loi invalid_input (khong phai vm_error)
//   G4 khoa cong khai khong khop khoa xac thuc cua tai khoan -> INVALID_AUTH_KEY
//   S1 so thu tu moi          -> SEQUENCE_NUMBER_TOO_NEW   (gui that se nam cho trong mempool, khong bi tu choi => chi mo phong)
//   S2 thieu so du phi        -> INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE
//   S3 tai khoan khong ton tai-> SENDING_ACCOUNT_DOES_NOT_EXIST (chuoi nao tra 404/200 khac thi ghi nhan nguyen van)
// Giao dich dung: aptos_account::transfer(chinh vi gui, 0) — neu nhung ca G bi chap nhan ngoai y muon, hau qua = phi gas nho, khong chuyen gia tri.
// Ket qua in nguyen van (HTTP, error_code, vm_error_code, message); ca "khong khop" ky vong => THAT BAI (tu chung minh).
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { connect, walletFromKeyFile, walletFromHex, walletFromPriv, newPrivateKey, pad64, hex, unhex } from "../../scripts/lib/chain-tx.mjs";

const req = createRequire(new URL("../../frontend/package.json", import.meta.url));
const { ed25519 } = req("@noble/curves/ed25519");

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : d; };
const die = (m) => { console.error("LOI: " + m); process.exit(2); };
const ENV = opt("--env");
if (!ENV) die("can --env <tep chain env>");

const c = await connect(ENV).catch((e) => die(String(e.message ?? e).slice(0, 300)));
let w;
if (opt("--wallets")) {
  const st = JSON.parse(readFileSync(opt("--wallets"), "utf8"));
  const e = st[opt("--name")];
  if (!e?.privateKeyHex) die("thieu vi " + opt("--name") + " trong tep vi");
  w = walletFromHex(e.privateKeyHex, opt("--name"));
} else {
  const kf = opt("--key-file", join(dirname(resolve(ENV)), "root.key"));
  if (!existsSync(kf)) die("khong co tep khoa " + kf);
  w = walletFromKeyFile(kf, "validation");
}
console.log(`nut ${c.NODE} chain_id ${c.chainId}; goi ${c.PKG}; vi gui ${w.address}`);
const acct = await c.account(w.address);
const seq = acct ? BigInt(acct.sequence_number) : 0n;
const bal = await c.balance(w.address);
const price = await c.price();
console.log(`so thu tu hien tai ${seq}, so du ${bal} octas, gia gas ${price}`);

const payload = { type: "entry_function_payload", function: "0x1::aptos_account::transfer", type_arguments: [], arguments: [w.address, "0"] };
const now = () => Math.floor(Date.now() / 1000);
const mk = (o = {}) => ({
  sender: w.address, sequence_number: String(seq), max_gas_amount: "2000", gas_unit_price: price,
  expiration_timestamp_secs: String(now() + 120), payload, ...o,
});
const sigOf = (tx, key) => c.postSafe("/transactions/encode_submission", tx).then((m) => hex(ed25519.sign(unhex(m), key)));
const zeroSig = (pub) => ({ type: "ed25519_signature", public_key: pub, signature: "0x" + "00".repeat(64) });

/** Gui that, tra {status, body}; nhan ca thanh cong lan that bai (khong nem). */
async function submit(tx, sig) {
  try { const b = await c.postOnce("/transactions", { ...tx, signature: sig }); return { status: 202, body: b }; }
  catch (e) { return { status: e.status ?? 0, body: e.body ?? String(e.message) }; }
}
async function simulate(tx, pub) {
  try { const b = await c.postSafe("/transactions/simulate", { ...tx, signature: zeroSig(pub) }); return { status: 200, body: b }; }
  catch (e) { return { status: e.status ?? 0, body: e.body ?? String(e.message) }; }
}
const vmOf = (r) => Array.isArray(r.body) ? String(r.body[0]?.vm_status ?? "") : String(r.body?.message ?? r.body ?? "");

const out = [];
let failed = 0, skipped = 0;
function report(id, mode, what, expect, r, extra = "") {
  const text = vmOf(r);
  const ok = expect.test(text) && !(r.status === 202);
  const rec = { id, mode, what, expect: String(expect), http_status: r.status, error_code: r.body?.error_code ?? null, vm_error_code: r.body?.vm_error_code ?? null, message: text, ok, extra };
  out.push(rec);
  if (!ok) failed++;
  console.log(`${ok ? "  DAT " : "  HONG"} ${id} [${mode}] ${what}\n        HTTP ${r.status}  error_code=${rec.error_code} vm_error_code=${rec.vm_error_code}\n        ${text.slice(0, 220)}${extra ? "\n        " + extra : ""}`);
}
const skip = (id, mode, what, why) => { skipped++; out.push({ id, mode, what, skipped: why }); console.log(`  BO QUA ${id} [${mode}] ${what}: ${why}`); };
const pub = w.publicKeyHex;
const goodSig = async (tx) => ({ type: "ed25519_signature", public_key: pub, signature: await sigOf(tx, w.priv) });

// G1 chu ky hong: ky bang khoa KHAC nhung khai public_key cua vi
{
  const tx = mk();
  const other = newPrivateKey();
  report("G1", "gui", "chu ky hong (ky bang khoa khac)", /INVALID_SIGNATURE/, await submit(tx, { type: "ed25519_signature", public_key: pub, signature: await sigOf(tx, other) }));
}
// G2 so thu tu cu
if (seq >= 1n) {
  const tx = mk({ sequence_number: String(seq - 1n) });
  report("G2", "gui", `so thu tu cu (${seq - 1n} < ${seq})`, /SEQUENCE_NUMBER_TOO_OLD/, await submit(tx, await goodSig(tx)));
} else skip("G2", "gui", "so thu tu cu", "tai khoan chua co giao dich nao (so thu tu 0): khong co so cu de dung");
// G3 het han: encode_submission tu choi han o QUA KHU, nen ky voi han gan (+4 giay) roi cho qua han moi gui
{
  const tx = mk({ expiration_timestamp_secs: String(now() + 4) });
  const sig = await goodSig(tx);
  await new Promise((r) => setTimeout(r, 12_000)); // vai khoi tren localnet (thoi gian khoi chay theo dong ho nut) / testnet
  // THAT (localnet 11/2026): HTTP 400 invalid_input "Submitted transaction invalid': Expiration time for transaction is in the past, <thoi diem>", KHONG phai
  // vm_error TRANSACTION_EXPIRED nhu ghi ban dau; TRANSACTION_EXPIRED (neu co) la khi het han luc cho trong mempool. Chap nhan ca hai, in nguyen van.
  report("G3", "gui", "het han (ky voi han +4 giay, gui sau 12 giay)", /Expiration time for transaction is in the past|TRANSACTION_EXPIRED/, await submit(tx, sig));
}
// E1 encode_submission voi han o qua khu (loi cua chinh encode, truoc ca chu ky)
{
  let r;
  try { await c.postSafe("/transactions/encode_submission", mk({ expiration_timestamp_secs: String(now() - 120) })); r = { status: 200, body: "chap nhan" }; }
  catch (e) { r = { status: e.status ?? 0, body: e.body ?? String(e.message) }; }
  report("E1", "encode", "encode_submission voi thoi diem het han o qua khu", /Expiration time for transaction is in the past/, r);
}
// G4 khoa cong khai khong khop khoa xac thuc
{
  const tx = mk();
  const k2 = newPrivateKey();
  const w2 = walletFromPriv(k2);
  report("G4", "gui", "khoa cong khai khong khop khoa xac thuc cua tai khoan", /INVALID_AUTH_KEY/, await submit(tx, { type: "ed25519_signature", public_key: w2.publicKeyHex, signature: await sigOf(tx, k2) }));
}
// S1 so thu tu moi
report("S1", "mo phong", `so thu tu moi (${seq + 10n} > ${seq})`, /SEQUENCE_NUMBER_TOO_NEW/, await simulate(mk({ sequence_number: String(seq + 10n) }), pub));
// S2 thieu so du: tran gas x gia > so du. max_gas bi chan o 2.000.000 don vi (MAX_GAS_UNITS_EXCEEDS_MAX_GAS_UNITS_BOUND), nen tang GIA gas
// (gia co tran rieng: neu vuot, in nguyen van loi do va bo sang S2b = ghost co so du 0 o S3).
{
  const maxGas = 1_000_000n;
  const p = bal / maxGas + 1n;
  report("S2", "mo phong", `thieu so du phi (tran ${maxGas} x gia ${p} > so du ${bal})`, /INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE/, await simulate(mk({ max_gas_amount: String(maxGas), gas_unit_price: String(p) }), pub));
}
// S3 tai khoan khong ton tai: dia chi ngau nhien chua tung co
{
  const ghost = walletFromPriv(newPrivateKey());
  const tx = mk({ sender: ghost.address, sequence_number: "0" });
  report("S3", "mo phong", "tai khoan khong ton tai (dia chi moi, so du 0)", /SENDING_ACCOUNT_DOES_NOT_EXIST|INSUFFICIENT_BALANCE|ACCOUNT_DOES_NOT_EXIST/, await simulate(tx, ghost.publicKeyHex),
    `(tai khoan duoc ${(await c.account(ghost.address)) ? "CO resource tren chuoi" : "khong co resource (localnet tra 200 seq 0, testnet 404)"})`);
}

console.log(`\n${out.length - failed - skipped} dat, ${failed} hong, ${skipped} bo qua (nut ${c.NODE}, chain_id ${c.chainId})`);
if (opt("--out")) {
  writeFileSync(opt("--out"), JSON.stringify({ chain_id: c.chainId, package: c.PKG, cases: out }, null, 2) + "\n");
  console.log("da ghi " + opt("--out"));
}
process.exit(failed ? 1 : 0);
