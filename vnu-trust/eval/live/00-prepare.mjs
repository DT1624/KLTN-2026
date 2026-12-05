// BUOC 0: chuan bi vi ngan hang (bank) va vi quan tri (admin) cho bo do tren he thong that.
//
//   cd frontend && ../tests/node_modules/.bin/tsx ../eval/live/00-prepare.mjs [co]
//
//   (khong co)       tao/nap vi bank + admin, in dia chi va LENH nguoi dung chay de nap tien cho bank
//   --faucet-test    goi faucet DUNG MOT LAN cho mot vi moi rieng, ghi ket qua (raw/faucet-test.json)
//   --fund           doi bank co so du, cap gas cho admin, admin dang ky thuc the + ghim DID doc + register_did + /did/save;
//                    in LENH grant_admin cho nguoi dung chay (script KHONG co khoa root)
//   --check-admin    kiem is_active_admin(admin) tren chuoi va /auth/me tra vai tro admin
//
// Khoa chi nam o $LIVE_HOME/ (mac dinh ~/.vnu-trust-prod-9ef9)/wallets.json (700/600); khong in khoa ra man hinh.
import { existsSync } from "node:fs";
import * as L from "./lib.mjs";
import { CFG, MOD, RAW } from "./config.mjs";

const mode = process.argv.includes("--faucet-test") ? "faucet-test"
  : process.argv.includes("--fund") ? "fund"
  : process.argv.includes("--check-admin") ? "check-admin" : "info";

const cmdBank = (addr) =>
  `cd ~/.vnu-trust-deployer && movement account transfer --account ${addr} --amount 800000000 --profile deployer --url ${CFG.NODE} --assume-yes`;
const cmdGrant = (addr) =>
  `cd ~/.vnu-trust-deployer && movement move run --function-id ${CFG.PKG}::authority::grant_admin --args address:${addr} --profile deployer --url ${CFG.NODE} --assume-yes`;
const fmt = (b) => (Number(b) / 1e8).toFixed(4) + " MOVE";

const rec = new L.Rec(`${RAW}/prepare-${mode}.json`, { script: "00-prepare", mode });
const call = L.mkApi(rec);

async function main() {
  if (mode === "faucet-test") return faucetTest();
  await L.preflight(call);
  rec.step("preflight: /health go + verifyOnChain=true + get_root_admin == ROOT", true, null, 200);

  if (mode === "info") return info();
  if (mode === "fund") return fund();
  return checkAdmin();
}

function info() {
  const bank = L.walletNamed("bank");
  const admin = L.walletNamed("admin");
  console.log(`\nVi bank : ${bank.address}`);
  console.log(`Vi admin: ${admin.address}`);
  return Promise.all([L.balance(bank.address), L.balance(admin.address)]).then(([b, a]) => {
    console.log(`So du bank: ${fmt(b)}; admin: ${fmt(a)}`);
    console.log(`\nLENH NGUOI DUNG CHAY (nap 8 MOVE cho bank):\n  ${cmdBank(bank.address)}\n`);
    console.log("Sau do chay lai voi --fund.");
    rec.data.refs = { bank: bank.address, admin: admin.address };
  });
}

async function faucetTest() {
  const file = `${RAW}/faucet-test.json`;
  if (existsSync(file) && process.env.FORCE !== "1") {
    throw new Error(`${file} da co: faucet chi duoc goi MOT lan (FORCE=1 de ghi de, se goi lai).`);
  }
  const w = L.walletNamed(`faucettest-${L.stamp()}`);
  const amount = 100_000_000;
  // Dung dung cach frontend/src/lib/chain.ts faucet(): POST {faucet}/mint?amount=&address=
  const before = await L.balance(w.address);
  const t0 = L.now();
  let status = null, body = "", err = null;
  try {
    const r = await fetch(`${CFG.FAUCET}/mint?amount=${amount}&address=${w.address}`, { method: "POST", signal: AbortSignal.timeout(60_000) });
    status = r.status; body = (await r.text()).slice(0, 300);
  } catch (e) { err = String(e.cause?.code ?? e.message); }
  const ms = L.now() - t0;
  let after = before, msToBalance = null;
  if (status != null && status < 300) {
    for (let i = 0; i < 43; i++) { // ~30 s
      after = await L.balance(w.address);
      if (after > before) { msToBalance = L.now() - t0; break; }
      await L.sleep(700);
    }
  }
  rec.data.refs = { faucet: CFG.FAUCET, address: w.address, amount, balanceBefore: String(before), balanceAfter: String(after), httpStatus: status, body, error: err, msToBalance: msToBalance == null ? null : L.rms(msToBalance) };
  rec.step("faucet POST /mint (mot lan)", status != null && status < 300, ms, status, err ?? body);
  rec.step("so du len sau faucet", after > before, msToBalance, null, `${fmt(before)} -> ${fmt(after)}`);
}

async function fund() {
  const bank = L.walletNamed("bank", { create: false });
  if (!bank) throw new Error("Chua co vi bank: chay 00-prepare.mjs (khong co co) truoc.");
  const admin = L.walletNamed("admin");
  const need = BigInt(Math.round(Number(process.env.MIN_BANK_MOVE ?? 3) * 1e8));
  const waitMin = Number(process.env.WAIT_MIN ?? 15);

  // 1) doi bank co tien (nguoi dung chay lenh nap)
  const tWait = L.now();
  let b = await L.balance(bank.address);
  while (b < need) {
    if (L.now() - tWait > waitMin * 60_000) throw new Error(`Bank ${bank.address} con ${fmt(b)} < ${fmt(need)} sau ${waitMin} phut. Chay lenh nap:\n  ${cmdBank(bank.address)}`);
    console.log(`  .  doi bank (${fmt(b)} / can ${fmt(need)}) ...`);
    await L.sleep(10_000);
    b = await L.balance(bank.address);
  }
  rec.step("bank co so du", true, null, null, fmt(b));

  // 2) gas cho admin (0,3 MOVE) neu con thieu
  const ab = await L.balance(admin.address);
  if (ab < 25_000_000n) {
    const t = await L.fundFrom(bank, admin, 30_000_000);
    rec.tx("bank_transfer(admin 0.3 MOVE)", t);
  } else rec.step("admin da du gas", true, null, null, fmt(ab));

  // 3) dang ky thuc the (409 = da co) + dang nhap
  const reg = await call("POST", "/entities/register", { address: admin.address, publicKeyHex: admin.publicKeyHex, did: admin.did, label: "Quan tri vien do thu" });
  rec.step("admin: POST /entities/register", reg.status === 201 || reg.status === 409, reg.ms, reg.status, L.errText(reg));
  const lg = await L.login(call, admin);
  rec.step("admin: dang nhap", true, lg.ms, 200, `cho nhip ${L.rms(lg.waitedMs)} ms`);

  // 4) DID: ghim Pinata that -> register_did -> /did/save (bo qua neu da dang ky tren chuoi)
  const has = await L.view(`${MOD.did}::has_active_did`, [admin.address]);
  if (has?.[0] === true) {
    const rs = await call("GET", `/did/resolve?did=${encodeURIComponent(admin.did)}`);
    rec.step("admin: DID da active tren chuoi", true, rs.ms, rs.status, `resolve: ${rs.d?.status ?? L.errText(rs)} (neu 404 thi /did/save chua chay: xoa tay va chay lai)`);
  } else {
    const doc = L.didDocOf(admin);
    const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did-doc" }, admin.token, { name: "POST /ipfs/pin (DID doc)" });
    rec.step("admin: ghim DID doc (Pinata)", pin.status === 201 && !!pin.d?.cid, pin.ms, pin.status, pin.d?.cid ?? L.errText(pin));
    if (pin.status !== 201) throw new Error("khong ghim duoc DID doc");
    const dh = L.sha3_256Hex(doc);
    const t = await L.submit(admin, `${MOD.did}::register_did`, [L.utf8Hex(admin.did), L.utf8Hex(pin.d.cid), dh], { maxGas: 50_000 });
    rec.tx("register_did", t, { who: "admin" });
    if (!t.ok) throw new Error("register_did that bai: " + t.vm);
    const sv = await call("POST", "/did/save", { did: admin.did, documentCid: pin.d.cid, documentHash: dh, docJson: doc, txHash: t.hash }, admin.token);
    rec.step("admin: POST /did/save", sv.status === 201, sv.ms, sv.status, L.errText(sv));
  }

  rec.data.refs = { bank: bank.address, admin: admin.address };
  console.log(`\nXong chuan bi. LENH NGUOI DUNG CHAY (cap quyen admin; script khong co khoa root):\n  ${cmdGrant(admin.address)}\n`);
  console.log("Sau do chay: 00-prepare.mjs --check-admin");
}

async function checkAdmin() {
  const admin = L.walletNamed("admin", { create: false });
  if (!admin) throw new Error("Chua co vi admin: chay 00-prepare.mjs truoc.");
  const v = await L.view(`${MOD.auth}::is_active_admin`, [admin.address]);
  rec.step("view is_active_admin(admin)", v?.[0] === true, null, null, JSON.stringify(v));
  const lg = await L.login(call, admin);
  rec.step("admin: dang nhap", true, lg.ms, 200, `vai tro trong JWT: ${admin.role}`);
  const me = await call("GET", "/auth/me", null, admin.token);
  rec.step("/auth/me admin: role admin (resolveRole theo chuoi)", me.status === 200 && me.d?.entity?.role === "admin" && me.d?.onChain?.isActiveAdmin === true,
    me.ms, me.status, `role=${me.d?.entity?.role} onChain.isActiveAdmin=${me.d?.onChain?.isActiveAdmin}`);
  const ov = await call("GET", "/admin/overview", null, admin.token);
  rec.step("GET /admin/overview voi token admin", ov.status === 200, ov.ms, ov.status, L.errText(ov));
  if (v?.[0] !== true) console.log(`\nChua la admin tren chuoi. LENH NGUOI DUNG CHAY:\n  ${cmdGrant(admin.address)}\n`);
}

let code = 0;
try { await main(); } catch (e) { rec.error("main", e); }
rec.save();
code = rec.failed ? 1 : 0;
process.exit(code);
