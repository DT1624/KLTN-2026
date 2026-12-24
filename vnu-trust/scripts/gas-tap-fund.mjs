#!/usr/bin/env node
// CONG CU VAN HANH: nap APT cho vi VOI GAS cua dich vu (POST /api/gas/drip) tu mot vi nguon. San pham khong co chuc nang
// chuyen token; lenh nay chi cap gas cho vi voi cua chinh du an (Aptos testnet khong co faucet API de tu nap).
//
//   node scripts/gas-tap-fund.mjs --key-file <tep khoa hex, quyen 600> --to <dia chi voi> --amount-apt <so APT> [--env <tep chuoi>] [--go]
//   make gas-tap-fund KEY_FILE=<tep> TO=<dia chi> AMOUNT_APT=<so> [GO=1]
//
// MAC DINH CHI MO PHONG (khong gui gi). Co --go moi gui giao dich that (0x1::aptos_account::transfer).
// --env: tep chi lay CHAIN_FULLNODE (mac dinh <repo>/chain.env); khong can goi da publish. Rao nut/chain_id cua
// scripts/lib/chain-tx.mjs van ap dung (chi 127.0.0.1 hoac Aptos testnet chain_id 2; KHONG bao gio mainnet).
// Khoa chi doc tu tep, KHONG bao gio in. Tep khoa phai khong co quyen cho nhom/nguoi khac.
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { REPO, connect, entryPayload, pad64, parseEnv, walletFromKeyFile } from "./lib/chain-tx.mjs";

const argv = process.argv.slice(2);
const GO = argv.includes("--go");
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : d; };
const die = (m) => { console.error("LỖI: " + m); process.exit(1); };
const apt = (b) => (Number(b) / 1e8).toFixed(4) + " APT";
const MAX_APT = 1000n; // trần một lần, chống gõ nhầm

const KEY = opt("--key-file");
const TO = opt("--to");
const AMOUNT = opt("--amount-apt");
const ENV = resolve(opt("--env", join(REPO, "chain.env")));
if (!KEY || !TO || !AMOUNT) die("cần --key-file <tệp khoá> --to <địa chỉ vòi> --amount-apt <số APT> (xem đầu tệp)");
if (!existsSync(KEY)) die(`không có tệp khoá ${KEY}`);
if (statSync(KEY).mode & 0o077) die(`tệp khoá ${KEY} phải có quyền 600 (chmod 600)`);
if (!/^0x[0-9a-fA-F]{1,64}$/.test(TO)) die(`--to không đúng dạng địa chỉ: ${TO}`);
const m = /^(\d+)(?:\.(\d{1,8}))?$/.exec(AMOUNT);
if (!m) die(`--amount-apt không hợp lệ: ${AMOUNT} (số thập phân, tối đa 8 chữ số sau dấu chấm)`);
const octas = BigInt(m[1]) * 100_000_000n + BigInt((m[2] ?? "").padEnd(8, "0"));
if (octas <= 0n) die("--amount-apt phải > 0");
if (octas > MAX_APT * 100_000_000n) die(`--amount-apt vượt trần ${MAX_APT} APT một lần`);
if (!existsSync(ENV)) die(`không có tệp chuỗi ${ENV}`);

// connect() đòi tệp env có CONTRACT_ADDRESS hợp lệ (rào gói); việc chuyển APT không cần gói nào, nên dựng tệp tạm
// chỉ có nút + chain id + địa chỉ giả 0x1 (không trùng gói cấm). Hàm duy nhất được phép: aptos_account::transfer.
const src = parseEnv(ENV);
if (!src.CHAIN_FULLNODE) die(`${ENV} thiếu CHAIN_FULLNODE`);
const dir = mkdtempSync(join(tmpdir(), "gas-tap-"));
let rc = 0;
try {
  const tmp = join(dir, "chain.env");
  writeFileSync(tmp, `CONTRACT_ADDRESS=0x1\nCHAIN_FULLNODE=${src.CHAIN_FULLNODE}\n${src.CHAIN_ID ? `CHAIN_ID=${src.CHAIN_ID}\n` : ""}`, { mode: 0o600 });
  const fn = "0x1::aptos_account::transfer";
  const chain = await connect(tmp, { allow: [fn] });
  const w = walletFromKeyFile(KEY, "nguon");
  const to = pad64(TO);
  if (to === w.address) throw new Error("ví nguồn và ví vòi trùng nhau");

  const b0 = await chain.balance(w.address);
  const t0 = await chain.balance(to);
  console.log(`mạng: ${chain.NODE} (chain id ${chain.chainId})`);
  console.log(`nguồn ${w.address}: ${apt(b0)}`);
  console.log(`vòi   ${to}: ${apt(t0)}`);
  console.log(`chuyển ${AMOUNT} APT (${octas} octas)`);
  if (b0 < octas + 5_000_000n) throw new Error(`số dư nguồn ${apt(b0)} không đủ (cần ${AMOUNT} APT + dự phòng gas 0,05 APT)`);

  const payload = entryPayload(fn, [to, String(octas)]);
  const s = await chain.simulate(w, payload, { maxGas: 20_000 });
  console.log(`[mô phỏng] ${s.ok ? "đạt" : "ABORT " + s.abort.text} gas=${s.gas}`);
  if (!s.ok) { rc = 2; } else if (!GO) {
    console.log("(khô) chưa gửi gì; thêm --go để gửi thật.");
  } else {
    const r = await chain.send(w, payload, { maxGas: 20_000 });
    console.log(`[gửi] ${r.ok ? "thành công" : "HỎNG"} gas=${r.gas} ${r.hash}`);
    if (!r.ok) { console.error("DỪNG: " + (r.abort?.text ?? r.vm)); rc = 2; }
    else {
      console.log(`nguồn sau: ${apt(await chain.balance(w.address))}`);
      console.log(`vòi   sau: ${apt(await chain.balance(to))}`);
    }
  }
} catch (e) {
  console.error("LỖI: " + String(e.message ?? e));
  rc = 1;
} finally {
  rmSync(dir, { recursive: true, force: true });
}
process.exit(rc);
