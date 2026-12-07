// Kiem readableVmStatus (src/lib/chain.ts): nguoi dung cuoi khong duoc thay "Move abort in 0x...::authority: 0x3eb".
//   ../tests/node_modules/.bin/tsx tests/vmstatus-check.ts
// Dac ta (e2e pha 1, ca 3.5): thong diep = <cau tieng Viet> (ma loi N); khong lo dia chi 64 hex; chuoi la -> "Giao dich that bai: <rut gon>".
// Ky vong lay tu bang ABORT_MESSAGES (nguon: contracts-v2/sources/utils/errors.move) va tu dac ta, khong tu ket qua ham.
// chain.ts doc import.meta.env o cap module: bien dich bang esbuild voi import.meta.env = {} (nhu pending-check.ts).
import { buildSync } from "esbuild";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { moduleMissingBody, functionMissingBody, encodeMissingBody } from "./real-fullnode-errors";

const here = dirname(fileURLToPath(import.meta.url));
const bundled = buildSync({
  entryPoints: [resolve(here, "../src/lib/chain.ts")],
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": "{}" },
}).outputFiles[0].text;
const { readableVmStatus, ABORT_MESSAGES, isFunctionMissing, moveAbortCode, view } = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as typeof import("../src/lib/chain");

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

// 10. isFunctionMissing: CHI "goi chua co ham/module" (ChainError that, qua view() voi fetch gia) => true; abort Move, 429, loi mang, loi khac => false.
{
  const realFetch = globalThis.fetch;
  const reply = (status: number, body: unknown) => { globalThis.fetch = (async () => new Response(typeof body === "string" ? body : JSON.stringify(body), { status })) as typeof fetch; };
  const errFor = async (): Promise<unknown> => { try { await view("0x1::m::f", []); } catch (e) { return e; } return null; };
  const cases: [string, number, unknown, boolean][] = [
    // Thong diep THAT do tren fullnode Movement (HTTP 400, error_code "invalid_input", vm_error_code null). Nguyen van, chi doi dia chi goi.
    ["THAT (1) view toi module chua co", 400, moduleMissingBody("verifier_view"), true],
    ["THAT (1) module trust_window", 400, moduleMissingBody("trust_window"), true],
    ["THAT (2) view toi ham chua co", 400, functionMissingBody("status_list", "khong_co_ham"), true],
    ["THAT (3) encode_submission + (1) root_hold", 400, encodeMissingBody(moduleMissingBody("root_hold")), true],
    ["THAT (3) encode_submission + (2) status_list::revoke_coded", 400, encodeMissingBody(functionMissingBody("status_list", "revoke_coded")), true],
    ["THAT: Account not found by Address(0x1) (KHONG phai thieu ham)", 404, { message: "Account not found by Address(0x1) and Ledger version(123)", error_code: "account_not_found", vm_error_code: null }, false],
    ["THAT: Resource not found", 404, { message: "Resource not found by Address(0x1), Struct tag(0x1::coin::CoinStore) and Ledger version(1)", error_code: "resource_not_found", vm_error_code: null }, false],
    ["THAT: abort Move cua ham co that (invalid_input)", 400, { message: `Move abort in ${PKG}::status_list: ECODE(0x3ea)`, error_code: "invalid_input", vm_error_code: 4016 }, false],
    ["400 function_not_found", 400, { message: "Function not found: 0x1::verifier_view::get_issuer_snapshot", error_code: "function_not_found" }, true],
    ["404 module_not_found", 404, { message: "Module not found", error_code: "module_not_found" }, true],
    ["400 FUNCTION_RESOLUTION_FAILURE trong vm_status", 400, { message: "Simulation failed", vm_error_code: 1, vm_status: "FUNCTION_RESOLUTION_FAILURE" }, true],
    ["400 LINKER_ERROR", 400, { message: "x", vm_status: "LINKER_ERROR" }, true],
    ["400 'Failed to find function'", 400, { message: "Failed to find function get_x in module" }, true],
    ["400 abort Move cua ham co that (E_NOT_ADMIN)", 400, { message: `Move abort in ${PKG}::authority: E_NOT_ADMIN(0x3ea)`, vm_status: `Move abort in ${PKG}::authority: 0x3ea` }, false],
    ["400 abort Move 3030 root_hold", 400, { message: `Move abort in ${PKG}::root_hold: 0xbd6` }, false],
    ["429 rate limit", 429, { message: "Too many requests" }, false],
    ["500 loi may chu, kem chu module not found", 500, { message: "module not found upstream" }, false],
    ["403 chan", 403, { message: "forbidden" }, false],
  ];
  for (const [name, st, body, want] of cases) {
    reply(st, body);
    const e = await errFor();
    total++; const ok = isFunctionMissing(e) === want && (e as Error)?.name === "ChainError"; if (ok) pass++;
    console.log(`  ${ok ? "PASS" : "FAIL"}  10. ${name} -> isFunctionMissing = ${want}${ok ? "" : "  (nhan " + isFunctionMissing(e) + ", " + (e as Error)?.name + ")"}`);
  }
  globalThis.fetch = (async () => { throw new TypeError("Failed to fetch"); }) as typeof fetch;
  { const e = await errFor(); total++; const ok = isFunctionMissing(e) === false && e instanceof Error; if (ok) pass++; console.log(`  ${ok ? "PASS" : "FAIL"}  10. loi mang (khong ket noi duoc fullnode) -> false`); }
  globalThis.fetch = realFetch;
  const plain: [string, unknown][] = [["Error thuong chua chu 'module not found'", new Error("module not found")], ["TypeError", new TypeError("Failed to fetch")], ["chuoi", "function not found"], ["null", null], ["undefined", undefined], ["doi tuong gia", { name: "ChainError", message: "module_not_found", status: 404 }]];
  for (const [name, e] of plain) { total++; const ok = isFunctionMissing(e) === false; if (ok) pass++; console.log(`  ${ok ? "PASS" : "FAIL"}  10. ${name} -> false (chi nhan ChainError that)`); }
}

// 11. runWithReason (hooks/useChain.ts): thu ham *_coded truoc; CHI khi "thieu ham" moi roi ve ham cu; abort Move cua ham co that => tra nguyen loi, KHONG goi ham cu.
// Giao dich gia {runDetailed} ghi lai loi goi (khong React, khong mang). Moi ca nap ban bundle MOI vi co `codedMissing` nho trong module (sau lan dau thieu ham, cac lan sau di thang ham cu).
{
  const src = buildSync({
    entryPoints: [resolve(here, "../src/hooks/useChain.ts")],
    bundle: true, format: "esm", platform: "node", write: false,
    define: { "import.meta.env": "{}" },
  }).outputFiles[0].text;
  let n = 0;
  const fresh = async () => (await import(`data:text/javascript;base64,` + Buffer.from(src + `\n//${n++}`).toString("base64"))) as typeof import("../src/hooks/useChain");
  type Res = { ok: boolean; abortCode?: number; vmStatus?: string; missing?: boolean; result?: unknown };
  const mkTx = (script: Res[]) => {
    const calls: Array<{ fn: string; args: unknown }> = [];
    const tx = { runDetailed: async (o: { fn: string; args: unknown; index?: (out: unknown) => Promise<unknown> }) => {
      calls.push({ fn: o.fn, args: o.args });
      const r = script[Math.min(calls.length - 1, script.length - 1)]!;
      if (r.ok && o.index) return { ok: true, result: await o.index({ hash: "0xabc" }) };
      return r;
    } };
    return { tx: tx as never, calls };
  };
  const o = (index?: (out: unknown, coded: boolean) => Promise<unknown>) => ({ coded: { fn: "m::f_coded", args: ["a", 4] }, legacy: { fn: "m::f", args: ["a", "Gian lận"] }, index: index as never });
  const t = (name: string, ok: boolean, d = "") => { total++; if (ok) pass++; console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok ? "" : "  -> " + d}`); };
  let M = await fresh(); let m = mkTx([{ ok: true }]);
  let r = await M.runWithReason(m.tx, o());
  t("11a coded thanh cong => chi goi ham coded (1 loi goi), khong goi ham cu", r.ok === true && m.calls.length === 1 && m.calls[0]!.fn === "m::f_coded" && JSON.stringify(m.calls[0]!.args) === JSON.stringify(["a", 4]), JSON.stringify(m.calls));
  M = await fresh(); m = mkTx([{ ok: false, missing: true }, { ok: true }]);
  r = await M.runWithReason(m.tx, o());
  t("11b coded thieu ham (missing) => goi ham cu voi doi so cu (ly do = nhan), ket qua cua lan 2", r.ok === true && m.calls.length === 2 && m.calls[1]!.fn === "m::f" && JSON.stringify(m.calls[1]!.args) === JSON.stringify(["a", "Gian lận"]), JSON.stringify(m.calls));
  M = await fresh(); m = mkTx([{ ok: false, abortCode: 1003, vmStatus: "Move abort in 0x1::authority: 0x3eb" }]);
  r = await M.runWithReason(m.tx, o());
  t("11c coded abort Move (co ma, khong missing) => KHONG goi ham cu; tra nguyen abortCode 1003", r.ok === false && r.abortCode === 1003 && m.calls.length === 1, JSON.stringify([r, m.calls.length]));
  M = await fresh(); m = mkTx([{ ok: false }]);
  r = await M.runWithReason(m.tx, o());
  t("11d coded loi khac (khong ma, khong missing: vi du mang) => KHONG goi ham cu", r.ok === false && m.calls.length === 1, JSON.stringify(m.calls));
  M = await fresh(); m = mkTx([{ ok: false, missing: true }, { ok: false, abortCode: 1003 }]);
  r = await M.runWithReason(m.tx, o());
  t("11e coded thieu ham, ham cu abort => tra loi cua ham cu (abortCode 1003), dung 2 loi goi", r.ok === false && r.abortCode === 1003 && m.calls.length === 2, JSON.stringify([r, m.calls.length]));
  M = await fresh(); m = mkTx([{ ok: false, missing: true }, { ok: true }, { ok: true }]);
  await M.runWithReason(m.tx, o());
  const m2 = mkTx([{ ok: true }]);
  await M.runWithReason(m2.tx, o());
  t("11f da gap thieu ham 1 lan: lan sau di thang ham cu (khong thu coded lai)", m2.calls.length === 1 && m2.calls[0]!.fn === "m::f", JSON.stringify(m2.calls));
  M = await fresh(); const seen: boolean[] = []; m = mkTx([{ ok: true }]);
  await M.runWithReason(m.tx, o(async (_out, coded) => { seen.push(coded); return 1; }));
  M = await fresh(); m = mkTx([{ ok: false, missing: true }, { ok: true }]);
  await M.runWithReason(m.tx, o(async (_out, coded) => { seen.push(coded); return 1; }));
  t("11g index nhan co coded: true khi dung ham coded, false khi dung ham cu", JSON.stringify(seen) === JSON.stringify([true, false]), JSON.stringify(seen));
}
console.log(`${pass}/${total} PASS`);
process.exit(pass === total ? 0 : 1);
