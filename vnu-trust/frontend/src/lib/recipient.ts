/**
 * Kiểm người nhận với chuỗi trước khi niêm phong văn bằng cho họ (M-1 / A2 chuyển từ máy chủ sang trình duyệt đơn vị cấp, GĐ4:
 * máy chủ không còn biết người nhận).
 *
 * Một lô có tới 256 người nhận mà nút công khai giới hạn tần suất, nên chỉ HAI lời gọi mỗi người: bản ghi DID (có sẵn cả chuỗi DID
 * lẫn trạng thái) và khoá xác thực hiện hành. Không dùng `get_verify_bundle_with_keys`: nó không trả chuỗi DID nên vẫn cần lời gọi
 * thứ hai, còn ở gói chưa có hàm đó thì thành ba.
 */
import { VIEW, accountAuthKey, view } from "./chain";

export const NO_CHAIN_CHECK = "Không kiểm được DID người nhận trên chuỗi";
const DID_ACTIVE = 1; // did_registry.move DID_STATUS_ACTIVE
const RETRY_WAIT_MS = [300, 700, 1500];
const normAddr = (a: string) => "0x" + a.trim().replace(/^0x/i, "").toLowerCase().padStart(64, "0");
const utf8OfHex = (h: string) =>
  new TextDecoder().decode(Uint8Array.from((h.replace(/^0x/i, "").match(/../g) ?? []).map((x) => parseInt(x, 16))));

/** Nút bận (429) hoặc rớt mạng thoáng qua thì thử lại; lỗi khác ném ngay. */
async function withRetry<T>(read: () => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await read();
    } catch (e) {
      const busy = (e as { status?: unknown }).status === 429 || /429|rate.?limit|Không kết nối được fullnode/i.test((e as Error).message);
      if (!busy || attempt >= RETRY_WAIT_MS.length) throw e;
      await new Promise((ok) => setTimeout(ok, RETRY_WAIT_MS[attempt]! + Math.floor(Math.random() * 100)));
    }
  }
}

/** `get_did_by_owner` abort E_OWNER_NOT_EXISTS (2006 = 0x7d6): ví chưa từng đăng ký DID. Lỗi khác thì KHÔNG phải. */
const isNoDid = (e: unknown): boolean =>
  (e as { status?: unknown }).status === 400 && /ABORTED, sub_status: Some\(2006\)|abort.*\b0x7d6\b/i.test((e as Error).message);

/** `authKey`: khoá xác thực hiện hành của người nhận, cho `sealCredential`; null = chế độ không có chuỗi. */
export type RecipientCheck = { problem: string } | { problem: null; authKey: string | null };

/**
 * DID khai cho người nhận phải đúng là DID đang hoạt động của ví đó. Chuỗi không trả lời ⇒ CHẶN bằng NO_CHAIN_CHECK, không bao giờ
 * coi là đạt. Không `live` (VERIFY_ONCHAIN=false, chế độ diễn tập): chỉ kiểm định dạng; danh bạ do sealCredential kiểm.
 */
export async function checkRecipient(r: { holderAddress: string; holderDid: string }, live: boolean): Promise<RecipientCheck> {
  const addr = r.holderAddress.trim();
  const did = r.holderDid.trim();
  if (!did.includes(":") || normAddr(did.slice(did.lastIndexOf(":") + 1)) !== normAddr(addr)) {
    return { problem: "DID người nhận phải kết thúc bằng địa chỉ ví người nhận" };
  }
  if (!live) return { problem: null, authKey: null };
  const noDid = { problem: "Người nhận chưa có DID đang hoạt động trên chuỗi" };
  try {
    const rec = (await withRetry(() => view<[{ did_string?: unknown; status?: unknown }]>(VIEW.getDidByOwner, [addr])))?.[0];
    if (typeof rec?.did_string !== "string" || typeof rec.status !== "number") return { problem: NO_CHAIN_CHECK };
    if (rec.status !== DID_ACTIVE) return noDid;
    if (utf8OfHex(rec.did_string) !== did) return { problem: "DID khai cho người nhận không khớp DID đã đăng ký cho ví này trên chuỗi" };
    return { problem: null, authKey: await withRetry(() => accountAuthKey(addr)) };
  } catch (e) {
    return isNoDid(e) ? noDid : { problem: NO_CHAIN_CHECK };
  }
}
