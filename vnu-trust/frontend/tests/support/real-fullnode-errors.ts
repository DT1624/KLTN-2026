// v3: giao diện không còn nhánh "gói cũ thiếu hàm" (isFunctionMissing, runWithReason đã xoá khỏi src; vmstatus-check.ts kiểm chúng không còn xuất).
// Tệp này chỉ còn để các fullnode giả (pending-scale-check, verify-*, tests/fakes/fake-chain-v3-http.mjs) trả ĐÚNG chuỗi lỗi thật khi một
// module/hàm không tồn tại (bài học 31), không phục vụ logic rơi về hàm cũ.
// Thong diep LOI THAT cua fullnode Movement khi goi "chua co module/ham" (do tren fullnode that, chi doc, goi production
// chua co module moi): HTTP 400, error_code "invalid_input", vm_error_code null. Dung chung cho cac fullnode gia de ca
// duong "goi chua nang cap" di qua dung chuoi that, khong phai chuoi tu dat (truoc day "module_not_found" khong giong that).
export const REAL_PKG_HEX = "9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630";
/** (1) view toi module chua co. */
export const moduleMissingBody = (mod: string) => ({
  message: `Module ModuleId { address: ${REAL_PKG_HEX}, name: Identifier("${mod}") } can't be found`,
  error_code: "invalid_input", vm_error_code: null,
});
/** (2) view toi ham chua co trong module da co. */
export const functionMissingBody = (mod: string, name: string) => ({
  message: `could not find entry function by 0x${REAL_PKG_HEX}::${mod}::${name}`,
  error_code: "invalid_input", vm_error_code: null,
});
/** (3) encode_submission: bao (1) hoac (2) trong thong diep cua giao dich. */
export const encodeMissingBody = (inner: { message: string }) => ({
  message: "The given transaction is invalid: Failed to parse transaction payload: " + inner.message,
  error_code: "invalid_input", vm_error_code: null,
});
/** Tu "pkg::mod::ham" suy ra thong diep that: module nam trong `missingModules` => (1), nguoc lai (2). */
export const missingBodyFor = (fn: string, missingModules: string[] = []) => {
  const [, mod = "", name = ""] = fn.split("::");
  return missingModules.includes(mod) ? moduleMissingBody(mod) : functionMissingBody(mod, name);
};
