// Kiem readableVmStatus (src/lib/chain.ts): nguoi dung cuoi khong duoc thay "Move abort in 0x...::authority: 0x3eb".
//   ../backend/node_modules/.bin/tsx scripts/vmstatus-check.ts
// Dac ta (e2e pha 1, ca 3.5): thong diep = <cau tieng Viet> (ma loi N); khong lo dia chi 64 hex; chuoi la -> "Giao dich that bai: <rut gon>".
// Ky vong lay tu bang ABORT_MESSAGES (nguon: contracts-v2/sources/utils/errors.move) va tu dac ta, khong tu ket qua ham.
// chain.ts doc import.meta.env o cap module: bien dich bang esbuild voi import.meta.env = {} (nhu pending-check.ts).
import { buildSync } from "esbuild";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const bundled = buildSync({
  entryPoints: [resolve(here, "../src/lib/chain.ts")],
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": "{}" },
}).outputFiles[0].text;
const { readableVmStatus, ABORT_MESSAGES } = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as typeof import("../src/lib/chain");

const PKG = "0x162ce175219a893486017e7f6cb62ac8907a15afb07b304238a02b34ea94541e";
let pass = 0, total = 0;
const check = (name: string, got: string, want: string | ((g: string) => boolean)) => {
  total++;
  const ok = typeof want === "string" ? got === want : want(got);
  if (ok) pass++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok ? "" : `  -> nhan: ${JSON.stringify(got)}`}`);
};
const inputs: string[] = [];
const run = (name: string, raw: string, want: string | ((g: string) => boolean)) => {
  inputs.push(raw);
  check(name, readableVmStatus(raw), want);
};

run("1. abort hex tran (0x3eb) -> admin da ton tai", `Move abort in ${PKG}::authority: 0x3eb`, "Địa chỉ này đã là admin (mã lỗi 1003)");
run("2. abort co ten loi", `Move abort in ${PKG}::authority: E_ALREADY_ADMIN(0x3eb): `, "Địa chỉ này đã là admin (mã lỗi 1003)");
for (const k of Object.keys(ABORT_MESSAGES)) {
  const code = Number(k);
  run(`3. ma ${code} trong bang`, `Move abort in ${PKG}::authority: 0x${code.toString(16)}`, `${ABORT_MESSAGES[code]} (mã lỗi ${code})`);
}
run("4. module goi, ma ngoai bang (0x270f)", `Move abort in ${PKG}::status_list: 0x270f`, "Giao dịch bị chuỗi từ chối (status_list, mã lỗi 9999)");
run("5a. thieu gas", "INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE", "Không đủ gas — bấm “Nhận token” rồi thử lại");
run("5b. sequence cu", "SEQUENCE_NUMBER_TOO_OLD", "Số thứ tự giao dịch đã cũ — thử lại");
const FW = "Move abort in 0x0000000000000000000000000000000000000000000000000000000000000001::coin: 0x10006";
run("6a. chuoi la: tien to", FW, (g) => g.startsWith("Giao dịch thất bại: "));
run("6b. chuoi la: khong lo dia chi day du", FW, (g) => !g.includes("0x" + "0".repeat(63) + "1"));
run("6c. chuoi la: dia chi rut gon 0x0000...0001", FW, (g) => g.includes("0x0000…0001") || g.includes("0x0000...0001"));
run("6d. chuoi la: khong dich nham bang (0x10006)", FW, (g) => !Object.values(ABORT_MESSAGES).some((m) => g.includes(m)));
inputs.forEach((raw, i) => {
  const out = readableVmStatus(raw);
  total++;
  const ok = !/Move abort/.test(out) && !/0x[0-9a-f]{20,}/i.test(out);
  if (ok) pass++;
  else console.log(`  FAIL  7. bat bien #${i} (${raw.slice(0, 40)}...) -> ${JSON.stringify(out)}`);
});
console.log(`  (7. bat bien kiem tren ${inputs.length} dau vao)`);
console.log(`${pass}/${total} PASS`);
process.exit(pass === total ? 0 : 1);
