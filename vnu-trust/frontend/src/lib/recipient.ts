/**
 * Kiểm người nhận với chuỗi trước khi niêm phong văn bằng cho họ (M-1 / A2 chuyển từ máy chủ sang trình duyệt đơn vị cấp, GĐ4:
 * máy chủ không còn biết người nhận).
 *
 * Gói v3: một lời gọi `verifier_view::get_recipients` cho tối đa 64 người nhận (DID đang hoạt động, chuỗi DID, khoá xác thực
 * hiện hành), nên lô N người tốn ⌈N/64⌉ lời gọi thay vì 2N. Các cụm đọc TUẦN TỰ vì nút công khai giới hạn tần suất.
 */
import { VIEW, view } from "./chain";

export const NO_CHAIN_CHECK = "Không kiểm được DID người nhận trên chuỗi";
/** Giới hạn của `get_recipients`: vượt ⇒ abort 4005. */
export const RECIPIENTS_PER_CALL = 64;
const RETRY_WAIT_MS = [300, 700, 1500];
const normAddr = (a: string) => "0x" + a.trim().replace(/^0x/i, "").toLowerCase().padStart(64, "0");
const utf8OfHex = (h: string) =>
  new TextDecoder().decode(Uint8Array.from((h.replace(/^0x/i, "").match(/../g) ?? []).map((x) => parseInt(x, 16))));

/** Nút bận (429) hoặc rớt mạng thoáng qua thì thử lại; lỗi khác ném ngay. */
export async function withRetry<T>(read: () => Promise<T>): Promise<T> {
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

/** `authKey`: khoá xác thực hiện hành của người nhận, cho `sealCredential`; null = chế độ không có chuỗi. */
export type RecipientCheck = { problem: string } | { problem: null; authKey: string | null };

interface ChainRecipient { addr?: unknown; auth_key?: unknown; did_active?: unknown; did_string?: unknown }

/**
 * Kiểm cả danh sách người nhận (cùng thứ tự đầu vào). DID khai cho người nhận phải đúng là DID đang hoạt động của ví đó.
 * Chuỗi không trả lời ⇒ CHẶN bằng NO_CHAIN_CHECK ở các dòng của cụm đó, không bao giờ coi là đạt. Không `live`
 * (VERIFY_ONCHAIN=false, chế độ diễn tập): chỉ kiểm định dạng; danh bạ do sealCredential kiểm.
 * Địa chỉ trùng nhau chỉ hỏi chuỗi một lần.
 */
export async function checkRecipients(
  rs: { holderAddress: string; holderDid: string }[], live: boolean,
  onProgress?: (done: number, total: number) => void,
): Promise<RecipientCheck[]> {
  const out: (RecipientCheck | null)[] = rs.map((r) => {
    const addr = r.holderAddress.trim();
    const did = r.holderDid.trim();
    if (!did.includes(":") || normAddr(did.slice(did.lastIndexOf(":") + 1)) !== normAddr(addr)) {
      return { problem: "DID người nhận phải kết thúc bằng địa chỉ ví người nhận" };
    }
    return live ? null : { problem: null, authKey: null };
  });
  if (!live) return out as RecipientCheck[];

  const need = [...new Set(rs.filter((_, i) => out[i] === null).map((r) => normAddr(r.holderAddress)))];
  const found = new Map<string, ChainRecipient>();
  const unread = new Set<string>();
  for (let i = 0; i < need.length; i += RECIPIENTS_PER_CALL) {
    const chunk = need.slice(i, i + RECIPIENTS_PER_CALL);
    try {
      const rows = (await withRetry(() => view<[ChainRecipient[]]>(VIEW.getRecipients, [chunk])))?.[0];
      if (!Array.isArray(rows)) throw new Error("get_recipients trả sai dạng");
      for (const row of rows) if (typeof row?.addr === "string") found.set(normAddr(row.addr), row);
      // Thiếu mục cho một địa chỉ đã hỏi = không đọc được (không phải "chưa có DID").
      for (const a of chunk) if (!found.has(a)) unread.add(a);
    } catch {
      for (const a of chunk) unread.add(a);
    }
    onProgress?.(Math.min(i + RECIPIENTS_PER_CALL, need.length), need.length);
  }

  const noDid = { problem: "Người nhận chưa có DID đang hoạt động trên chuỗi" };
  return rs.map((r, i) => {
    if (out[i]) return out[i]!;
    const a = normAddr(r.holderAddress);
    const rec = found.get(a);
    if (unread.has(a) || !rec) return { problem: NO_CHAIN_CHECK };
    if (typeof rec.did_active !== "boolean" || typeof rec.did_string !== "string" || typeof rec.auth_key !== "string"
      || !/^0x[0-9a-f]{64}$/i.test(rec.auth_key)) return { problem: NO_CHAIN_CHECK };
    if (!rec.did_active) return noDid;
    if (utf8OfHex(rec.did_string) !== r.holderDid.trim()) {
      return { problem: "DID khai cho người nhận không khớp DID đã đăng ký cho ví này trên chuỗi" };
    }
    return { problem: null, authKey: rec.auth_key.toLowerCase() };
  });
}

/** Một người nhận (cấp lại): một lời gọi `get_recipients`. */
export async function checkRecipient(r: { holderAddress: string; holderDid: string }, live: boolean): Promise<RecipientCheck> {
  return (await checkRecipients([r], live))[0]!;
}
