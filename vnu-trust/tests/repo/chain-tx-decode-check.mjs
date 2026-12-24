// Kiem decodeAbort (scripts/lib/chain-tx.mjs) voi vm_status DANG APTOS co TEN LOI: "Move abort in <goi>::<mod>: E_TEN(0x<ma>): <mo ta>".
// Nguon: chuoi that do bang POST /v1/transactions/simulate (chu ky 0) tren Aptos testnet, hoan thien nguoi gui co so du < so chuyen:
//   "Move abort in 0x1::fungible_asset: EINSUFFICIENT_BALANCE(0x10004): Insufficient balance to withdraw or transfer."
// Ten ma cua goi lay tu contracts-v2/sources/utils/errors.move (nguon doc lap), khong chep tay.
//   cd tests && node repo/chain-tx-decode-check.mjs
import { suite } from "../lib/harness.mjs";
import { decodeAbort, loadErrorTable } from "../../scripts/lib/chain-tx.mjs";

const t = suite({ tier: "repo", name: "chain-tx-decode" });
const table = loadErrorTable();
const PKG = "0x" + "ab".repeat(32);
const [code, name] = Object.entries(table).map(([c, n]) => [Number(c), n]).find(([c]) => c === 1001) ?? [];
t.check("errors.move co ma 1001 (nguon doi chieu)", code === 1001 && /^E_/.test(name ?? ""), String(name));

const withName = decodeAbort(`Move abort in ${PKG}::authority: ${name}(0x${code.toString(16)}): `, table);
t.check("dang Aptos co ten, mo ta rong: ma = 1001, ten = ten trong errors.move", withName.code === 1001 && withName.name === name, JSON.stringify(withName));
const withDesc = decodeAbort(`Move abort in ${PKG}::authority: ${name}(0x${code.toString(16)}): Chi root moi goi duoc`, table);
t.check("dang Aptos co ten + mo ta chu: van lay dung ma 1001", withDesc.code === 1001 && withDesc.name === name, JSON.stringify(withDesc));
const old = decodeAbort(`Move abort in ${PKG}::authority: 0x${code.toString(16)}`, table);
t.check("dang Movement chi co ma hex: ma = 1001", old.code === 1001 && old.name === name, JSON.stringify(old));
const real = decodeAbort("Move abort in 0x1::fungible_asset: EINSUFFICIENT_BALANCE(0x10004): Insufficient balance to withdraw or transfer.", table);
t.check("abort THAT cua framework (Aptos): code = 0x10004 = 65540, khong co ten trong bang cua goi", real.code === 65540 && real.name === null, JSON.stringify(real));
const ok = decodeAbort("Executed successfully", table);
t.check("khong phai abort: code null", ok.code === null && ok.name === null, JSON.stringify(ok));
t.finish();
