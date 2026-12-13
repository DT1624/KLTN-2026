/**
 * Khôi phục ví từ 12 từ hay khoá riêng: khoá này thuộc tài khoản nào. Đổi khoá giữ nguyên địa chỉ, nên phải hỏi chuỗi
 * (module key_history, rồi bảng của framework) thay vì suy địa chỉ từ khoá.
 *
 * Gói chưa có module (production hiện nay): quy tắc cũ, địa chỉ = SHA3-256(khoá ‖ 0x00). Chỉ quay về khi fullnode báo thiếu
 * hàm; mọi lỗi khác được ném ra.
 */
import { CHAIN, VIEW, chainConfigured, isFunctionMissing, view } from "./chain";
import { lookupEntity } from "./auth";
import { settleRotation } from "./keyRotation";
import { REPLACED_KEY, addressFromPublicKeyHex, listKeystores } from "./wallet";

type ViewFn = (fn: string, args: unknown[]) => Promise<unknown[]>;
const chainView: ViewFn = (fn, args) => view<unknown[]>(fn, args);
const norm = (a: string) => "0x" + a.replace(/^0x/i, "").toLowerCase().padStart(64, "0");

/** `isCurrent`: chuỗi (hoặc gói cũ) xác nhận khoá đang điều khiển tài khoản; false: khoá đã bị thay. */
export interface KeyAccount { address: string; isCurrent: boolean }

/** Chuỗi trả lời khoá công khai này thuộc địa chỉ nào. Khoá chưa có trong lịch sử thì hỏi thêm framework: có thể đã đổi ngoài hệ thống. */
export async function accountOfKey(publicKeyHex: string, viewFn: ViewFn = chainView): Promise<KeyAccount> {
  const native = norm(addressFromPublicKeyHex(publicKeyHex));
  let r: unknown[];
  try {
    r = await viewFn(VIEW.findOwnerByKey, [publicKeyHex]);
  } catch (e) {
    if (isFunctionMissing(e)) return { address: native, isCurrent: true };
    throw e;
  }
  const [inHistory, owner, isCurrent] = r ?? [];
  if (typeof inHistory !== "boolean" || typeof owner !== "string" || typeof isCurrent !== "boolean") {
    throw new Error("Không đọc được tài khoản của khoá này trên chuỗi");
  }
  if (inHistory) return { address: norm(owner), isCurrent };
  try {
    const o = (await viewFn("0x1::account::originating_address", [native]))?.[0] as { vec?: unknown[] } | undefined;
    const origin = o?.vec?.[0];
    if (typeof origin === "string") return { address: norm(origin), isCurrent: true };
  } catch (e) {
    if (!isFunctionMissing(e)) throw e;
  }
  return { address: native, isCurrent };
}

/** Gói trên chuỗi có chức năng đổi khoá không. Chỉ "thiếu hàm" mới là không; lỗi khác được ném ra. */
export async function rotationSupported(publicKeyHex: string, viewFn: ViewFn = chainView): Promise<boolean> {
  if (!chainConfigured()) return false;
  try {
    await viewFn(VIEW.findOwnerByKey, [publicKeyHex]);
    return true;
  } catch (e) {
    if (isFunctionMissing(e)) return false;
    throw e;
  }
}

/**
 * Tài khoản để khôi phục bằng khoá này; ném lỗi nói rõ lý do khi không được khôi phục. `undefined` = không hỏi được chuỗi
 * nhưng máy chủ ghi đúng khoá này cho địa chỉ suy ra từ nó (tài khoản chưa đổi khoá): khôi phục như trước.
 */
export async function accountToRestore(publicKeyHex: string, viewFn: ViewFn = chainView): Promise<KeyAccount | undefined> {
  if (!chainConfigured()) return undefined;
  // Khoá mới của lần đổi khoá dở trên chính máy này: chưa lên chuỗi thì nó chưa điều khiển ví nào.
  const rotating = (await listKeystores()).find((k) => k.next?.publicKeyHex === publicKeyHex);
  if (rotating && await settleRotation(rotating.address) === "pending") {
    throw new Error(`Đây là khoá mới của ví ${rotating.address.slice(0, 10)}…, lần đổi khoá chưa xong. Hãy mở ví đó bằng mật khẩu để làm tiếp`);
  }
  let account: KeyAccount;
  try {
    account = await accountOfKey(publicKeyHex, viewFn);
  } catch {
    const native = norm(addressFromPublicKeyHex(publicKeyHex));
    const known = await lookupEntity(native);
    if (known?.public_key_hex.toLowerCase() === publicKeyHex.toLowerCase()) return undefined;
    throw new Error(`Chưa hỏi được chuỗi khoá này thuộc tài khoản nào (${new URL(CHAIN.fullnode).host}). Hãy thử lại sau`);
  }
  if (!account.isCurrent) throw new Error(REPLACED_KEY);
  return account;
}
