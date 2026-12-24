// Kiem readableVmStatus (src/lib/chain.ts): nguoi dung cuoi khong duoc thay "Move abort in 0x...::authority: 0x3eb".
//   ../tests/node_modules/.bin/tsx tests/vmstatus-check.ts
// Gói v3: bỏ phần isFunctionMissing / runWithReason (đã xoá khỏi mã), thêm mã v3 (1024, 1036-1038, 3033, 3034, 4005), kiểm mã đã bỏ (3021, 3024, 4006).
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
const chainMod = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as typeof import("../src/lib/chain");
const { readableVmStatus, ABORT_MESSAGES, moveAbortCode } = chainMod;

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

// 8. Bang nhan nhat ky kiem toan (constants.ts AUDIT_ACTION) doi chieu voi NGUON Go (backend-go/internal/services/audit.go): moi khoa giao dien phai la mot hanh dong
// ma Go that su ghi (khong khoa go sai chinh ta nhu 'did.updat' => trang Nhat ky hien ten tho), va hanh dong ho so DID co nhan dung (A11, 122).
// Luong: trang Quan tri / Nhat ky. Nguon doc lap: chuoi hang `Audit* = "..."` trong audit.go. (Hanh dong Go chua co nhan thi giao dien hien chinh ten hanh dong: khong phai loi.)
{
  const { readFileSync } = await import("node:fs");
  const { AUDIT_ACTION } = await import("../src/lib/constants");
  const goSrc = readFileSync(resolve(here, "../../backend-go/internal/services/audit.go"), "utf8");
  const goActions = new Set([...goSrc.matchAll(/\bAudit\w+\s*=\s*"([a-z_.]+)"/g)].map((m) => m[1]!));
  const stale = Object.keys(AUDIT_ACTION).filter((k) => !goActions.has(k));
  total++; if (stale.length === 0 && goActions.size >= 20) pass++; else console.log(`  FAIL  8a. khoa AUDIT_ACTION khong co o Go: ${stale.join(", ")} (Go co ${goActions.size} hanh dong)`);
  console.log(`  ${stale.length === 0 ? "PASS" : "FAIL"}  8a. moi khoa AUDIT_ACTION (${Object.keys(AUDIT_ACTION).length}) la hanh dong Go co that (Go: ${goActions.size} hanh dong)`);
  const du = AUDIT_ACTION["did.update"];
  total++; const ok8b = goActions.has("did.update") && du?.label === "Cập nhật hồ sơ DID" && du.group === "did"; if (ok8b) pass++;
  console.log(`  ${ok8b ? "PASS" : "FAIL"}  8b. 'did.update': Go ghi, nhan 'Cập nhật hồ sơ DID', nhom did${ok8b ? "" : "  -> " + JSON.stringify(du)}`);
  total++; const labels = Object.values(AUDIT_ACTION).map((v) => v.label); const ok8c = labels.every((l) => l.trim() !== "") && new Set(labels).size === labels.length; if (ok8c) pass++;
  console.log(`  ${ok8c ? "PASS" : "FAIL"}  8c. nhan khong rong va khong trung giua cac hanh dong (${labels.length} nhan)`);
}

// 9. Ma moi cua goi nang cap: trust_window 1030-1035, root_hold / ma ly do 3030-3032. Cau chu mong doi viet tay tu dac ta; ma doi chieu errors.move.
{
  const { readFileSync } = await import("node:fs");
  const errs = readFileSync(resolve(here, "../../contracts-v2/sources/utils/errors.move"), "utf8");
  const want: [number, string, string, string][] = [
    [1030, "E_WINDOW_INVALID_RANGE", "trust_window", "Khoảng thời gian cửa sổ không hợp lệ: bắt đầu không được ở tương lai, kết thúc phải sau bắt đầu (và không quá hiện tại khi đóng)"],
    [1031, "E_WINDOW_LIMIT_REACHED", "trust_window", "Đơn vị này đã có tối đa 8 cửa sổ bất tín nhiệm"],
    [1032, "E_WINDOW_NOT_FOUND", "trust_window", "Không có cửa sổ bất tín nhiệm với chỉ số này"],
    [1033, "E_WINDOW_NOT_OPEN", "trust_window", "Cửa sổ này đã đóng, không đóng lại được"],
    [1034, "E_WINDOW_ISSUER_NO_ROLE", "trust_window", "Địa chỉ này chưa từng có vai trò đơn vị cấp"],
    [1035, "E_SUCCESSOR_INVALID", "trust_window", "Đơn vị kế nhiệm không hợp lệ: trùng chính nó hoặc tạo vòng"],
    [3030, "E_ROOT_ALREADY_SUSPENDED", "root_hold", "Gốc Merkle này đã bị tạm ngưng"],
    [3031, "E_ROOT_NOT_SUSPENDED", "root_hold", "Gốc Merkle này đang không bị tạm ngưng"],
    [3032, "E_INVALID_REASON_CODE", "root_hold", "Mã lý do không hợp lệ (0 đến 8)"],
    // Gói v3: ma moi (errors.move la nguon; cau chu viet tay tu dac ta v3).
    [1024, "E_ADMIN_NOT_SUSPENDED", "authority", "Quản trị viên này đang không bị tạm ngưng"],
    [1036, "E_WINDOW_ADMIN_LIMIT", "trust_window", "Quản trị viên chỉ mở được tối đa 2 cửa sổ bất tín nhiệm cho mỗi đơn vị — phần còn lại dành cho root"],
    [1037, "E_SUCCESSOR_OLD_NO_ROLE", "trust_window", "Đơn vị cũ chưa từng có vai trò đơn vị cấp bằng"],
    [1038, "E_SUCCESSOR_EXISTS", "trust_window", "Đơn vị cũ đã có đơn vị kế nhiệm — chỉ root mới ghi đè được"],
    [3033, "E_START_MISMATCH", "vc_anchor", "Chỉ số bắt đầu của lô không khớp chỉ số kế tiếp của đơn vị (có lô khác vừa được neo) — tải lại rồi cấp lại"],
    [3034, "E_VC_NOT_SUSPENDED", "status_list", "Văn bằng này đang không bị tạm ngưng"],
    [4005, "E_RESULT_TOO_LARGE", "verifier_view", "Kết quả quá lớn — dùng bản phân trang"],
  ];
  for (const [code, name, mod, msg] of want) {
    const inMove = new RegExp(`${name}\\s*:\\s*u64\\s*=\\s*${code}\\b`).test(errs);
    total++; if (inMove) pass++; console.log(`  ${inMove ? "PASS" : "FAIL"}  9. errors.move co ${name} = ${code}`);
    const raw = `Move abort in ${PKG}::${mod}: 0x${code.toString(16)}`;
    total++; const okc = moveAbortCode(raw) === code; if (okc) pass++; console.log(`  ${okc ? "PASS" : "FAIL"}  9. moveAbortCode nhan module ${mod}, ma ${code}`);
    run(`9. ${mod} ma ${code} dich dung`, raw, `${msg} (mã lỗi ${code})`);
  }
  run("9. module trust_window, ma ngoai bang (0x270f) -> ten module", `Move abort in ${PKG}::trust_window: 0x270f`, "Giao dịch bị chuỗi từ chối (trust_window, mã lỗi 9999)");
  run("9. module root_hold, ma ngoai bang (0x270f) -> ten module", `Move abort in ${PKG}::root_hold: 0x270f`, "Giao dịch bị chuỗi từ chối (root_hold, mã lỗi 9999)");
}

// 10. Gói v3 BỎ: 3021 (E_INDEX_USED), 3024, 4006 và mọi đường "rơi về hàm cũ". Mã bỏ không được còn câu dịch cũ; hàm đã xoá không còn xuất.
{
  const { readFileSync } = await import("node:fs");
  const errs = readFileSync(resolve(here, "../../contracts-v2/sources/utils/errors.move"), "utf8");
  const t = (name: string, ok: boolean, d = "") => { total++; if (ok) pass++; console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok ? "" : "  -> " + d}`); };
  for (const [code, mod] of [[3021, "status_list"], [3024, "status_list"], [4006, "status_list"]] as const) {
    t(`10. ${code} không còn trong errors.move (const ... u64 = ${code})`, !new RegExp(`u64\\s*=\\s*${code}\\b`).test(errs));
    t(`10. ${code} không còn trong ABORT_MESSAGES`, !(code in ABORT_MESSAGES), String(ABORT_MESSAGES[code]));
    const g = readableVmStatus(`Move abort in ${PKG}::${mod}: 0x${code.toString(16)}`);
    t(`10. ${code} bị chuỗi từ chối ⇒ nói chung chung theo module, không dịch theo nghĩa cũ`, g === `Giao dịch bị chuỗi từ chối (${mod}, mã lỗi ${code})`, g);
  }
  t("10. chain.ts không còn xuất isFunctionMissing", !("isFunctionMissing" in chainMod), "còn xuất");
  t("10. reasonBody(5) chỉ còn { reasonCode: 5 } (API nhận đúng một trong reason | reasonCode; v3 gửi mã)", JSON.stringify((chainMod as any).reasonBody(5)) === '{"reasonCode":5}', JSON.stringify((chainMod as any).reasonBody(5)));
  const src = buildSync({ entryPoints: [resolve(here, "../src/hooks/useChain.ts")], bundle: true, format: "esm", platform: "node", write: false, define: { "import.meta.env": "{}" } }).outputFiles[0].text;
  const hook = (await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"))) as Record<string, unknown>;
  t("10. hooks/useChain.ts không còn runWithReason (không còn thử hàm *_coded rồi rơi về hàm cũ)", !("runWithReason" in hook), Object.keys(hook).join(","));
  // Mọi mã trong errors.move: bảng dịch KHÔNG có mã thừa (đã bỏ khỏi Move) và mọi mã Move đều có câu dịch.
  // Thêm mã mới ở errors.move mà quên dịch ⇒ đỏ ở đây. (1007 E_ISSUER_NOT_SUSPENDED và 4004 E_INVALID_PAGE từng thiếu câu dịch; 145.55 đã thêm.)
  const moveCodes = new Map([...errs.matchAll(/const\s+(E_\w+)\s*:\s*u64\s*=\s*(\d+)/g)].map((m) => [Number(m[2]), m[1]!]));
  const stale = Object.keys(ABORT_MESSAGES).map(Number).filter((k) => !moveCodes.has(k));
  t(`10. mọi mã trong ABORT_MESSAGES (${Object.keys(ABORT_MESSAGES).length}) có trong errors.move`, stale.length === 0 && moveCodes.size >= 60, stale.join(","));
  const untranslated = [...moveCodes.keys()].filter((k) => !(k in ABORT_MESSAGES)).sort((a, b) => a - b);
  t("10. mọi mã errors.move đều có câu dịch (không còn mã nào chưa dịch)", untranslated.length === 0, JSON.stringify(untranslated.map((k) => `${k}:${moveCodes.get(k)}`)));
  // 1007 / 4004: câu dịch phải nói đúng nghĩa của hằng (E_ISSUER_NOT_SUSPENDED: đơn vị không đang bị tạm ngưng; E_INVALID_PAGE: cỡ trang) và đi qua readableVmStatus.
  const g1007 = readableVmStatus(`Move abort in ${PKG}::authority: 0x${(1007).toString(16)}`), g4004 = readableVmStatus(`Move abort in ${PKG}::did_registry: 0x${(4004).toString(16)}`);
  t("10. 1007 có câu dịch riêng, nói 'không bị tạm ngưng', kèm (mã lỗi 1007), không rơi về câu chung theo module", /không bị tạm ngưng/.test(g1007) && g1007.endsWith("(mã lỗi 1007)") && !/bị chuỗi từ chối/.test(g1007), g1007);
  t("10. 4004 có câu dịch riêng, nói về cỡ trang, kèm (mã lỗi 4004)", /Cỡ trang/.test(g4004) && g4004.endsWith("(mã lỗi 4004)") && !/bị chuỗi từ chối/.test(g4004), g4004);
  // 4005 từ verifier_view (view get_recipients / get_verify_bundle_multi quá cỡ): mã hex 0xfa5 = 4005
  t("10. verifier_view abort 0xfa5 ⇒ moveAbortCode = 4005 (chỉ nhận module của gói)", moveAbortCode(`Move abort in ${PKG}::verifier_view: 0xfa5`) === 4005 && (0xfa5 === 4005), String(moveAbortCode(`Move abort in ${PKG}::verifier_view: 0xfa5`)));
  t("10. … và có tên lỗi ở giữa: 'E_RESULT_TOO_LARGE(0xfa5)' cũng ra 4005", moveAbortCode(`Move abort in ${PKG}::verifier_view: E_RESULT_TOO_LARGE(0xfa5): x`) === 4005);
  // Aptos testnet (đo 24/12/2026, simulate chữ ký 0): vm_status abort CÓ TÊN LỖI + mô tả: "Move abort in <gói>::<mod>: E_TÊN(0x<mã>): <mô tả>".
  // Tên/mã lấy từ errors.move (nguồn độc lập), không chép tay.
  const rootName = moveCodes.get(1001)!;
  t("10. Aptos: 'E_TÊN(0x3e9): ' (mô tả rỗng) ⇒ moveAbortCode = 1001 và dịch đúng câu của 1001", moveAbortCode(`Move abort in ${PKG}::authority: ${rootName}(0x3e9): `) === 1001 && readableVmStatus(`Move abort in ${PKG}::authority: ${rootName}(0x3e9): `) === `${ABORT_MESSAGES[1001]} (mã lỗi 1001)`, readableVmStatus(`Move abort in ${PKG}::authority: ${rootName}(0x3e9): `));
  t("10. Aptos: có mô tả chữ sau mã ⇒ vẫn ra 1001", moveAbortCode(`Move abort in ${PKG}::authority: ${rootName}(0x3e9): Only root can call`) === 1001);
  const REAL_COIN = "Move abort in 0x1::fungible_asset: EINSUFFICIENT_BALANCE(0x10004): Insufficient balance to withdraw or transfer.";
  t("10. Aptos THẬT: abort của fungible_asset (hết tiền khi chuyển) ⇒ moveAbortCode = null (không dịch bằng bảng của gói, dù 0x10004 là số)", moveAbortCode(REAL_COIN) === null);
  t("10. … readableVmStatus của nó nói thiếu gas/số dư, không dùng câu của gói", /gas/i.test(readableVmStatus(REAL_COIN)) && !Object.values(ABORT_MESSAGES).some((m) => readableVmStatus(REAL_COIN).includes(m)), readableVmStatus(REAL_COIN));
  t("10. … readableVmStatus dịch 4005 đúng câu, không 'Giao dịch bị chuỗi từ chối'", readableVmStatus(`Move abort in ${PKG}::verifier_view: 0xfa5`) === "Kết quả quá lớn — dùng bản phân trang (mã lỗi 4005)");
  // Module lạ hoặc của framework (0x1) ⇒ KHÔNG dịch theo bảng của gói (mã trùng số với mã của framework không được dịch nhầm).
  const ZERO1 = "0x0000000000000000000000000000000000000000000000000000000000000001";
  t("10. module lạ (coin, multisig_account, unknown) ở 0x1 hoặc gói ⇒ moveAbortCode = null", [`Move abort in ${ZERO1}::coin: 0x3eb`, `Move abort in ${ZERO1}::multisig_account: 0x3eb`, `Move abort in ${PKG}::unknown_mod: 0x3eb`, `Move abort in 0x1::account: 0xfa5`].every((x) => moveAbortCode(x) === null), JSON.stringify([`${ZERO1}::coin`].map((x) => moveAbortCode(`Move abort in ${x}: 0x3eb`))));
  t("10. … và readableVmStatus của chúng là 'Giao dịch thất bại: …' (không có câu của gói, không lộ địa chỉ dài)", [`Move abort in ${ZERO1}::coin: 0x3eb`, `Move abort in ${PKG}::unknown_mod: 0x3eb`].every((x) => { const g = readableVmStatus(x); return g.startsWith("Giao dịch thất bại: ") && !/Địa chỉ này đã là admin/.test(g) && !/0x[0-9a-f]{20,}/i.test(g); }));
  const dup = Object.values(ABORT_MESSAGES).filter((m, i, a) => a.indexOf(m) !== i);
  t("10. không hai mã dùng cùng một câu dịch", dup.length === 0, dup.join(" | "));
}
console.log(`${pass}/${total} PASS`);
process.exit(pass === total ? 0 : 1);
