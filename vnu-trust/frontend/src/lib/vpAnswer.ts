/**
 * Phía NGƯỜI HỌC của yêu cầu xác minh: nhận diện bên hỏi và dựng trả lời. Thuần (không đụng `import.meta.env`), chạy được
 * dưới tsx; lời gọi chuỗi đi qua `ChainViews` truyền vào.
 */
import { presentationPayload, type ChainViews, type IssuerKeys, type PresentItem, type SharePayload } from "./verify";
import { addressOfAud, requestProblem, type SignedRequest } from "./vpRequest";
import { approvedName } from "./didProfile";
import { attributeNames } from "./selectiveDisclosure";
import type { UnlockedWallet } from "./wallet";

/** Tiết lộ chọn lọc: nhận văn bằng đã mở và danh sách thuộc tính bên hỏi muốn xem, trả bản sẽ gửi đi. Không truyền ⇒ gửi nguyên văn bằng. */
export type SelectDisclosure = (item: PresentItem, fields: string[] | undefined) => Record<string, unknown>;

/** Lựa chọn ban đầu của người học: đúng phần văn bằng này có trong số thuộc tính được hỏi; yêu cầu không nêu thì không lộ gì. */
export const requestedNames = (vc: Record<string, unknown>, fields: string[] | undefined): string[] =>
  attributeNames(vc).filter((n) => fields?.includes(n));

/**
 * Bản trình bày trả lời ĐÚNG yêu cầu này (domain = DID bên hỏi, challenge = mã một lần); yêu cầu không dùng được thì ném lỗi.
 * `askerKey` = `AskerInfo.authKey`.
 */
export function buildAnswer(
  wallet: UnlockedWallet, items: PresentItem[], issuerKeys: IssuerKeys, signed: SignedRequest,
  opts: { select?: SelectDisclosure; now?: number; askerKey?: string | null } = {},
): SharePayload {
  const problem = requestProblem(signed, opts.now, opts.askerKey);
  // Hết hạn theo giờ máy này không chặn: đồng hồ có thể lệch, máy chủ từ chối khi nộp (410).
  if (problem && problem.code !== "expired") throw new Error(problem.text);
  if (items.length === 0) throw new Error("Chưa chọn văn bằng nào.");
  const { req } = signed;
  const sent = opts.select ? items.map((it) => ({ ...it, plain: opts.select!(it, req.fields) })) : items;
  return presentationPayload(wallet, sent, issuerKeys, undefined, { domain: req.aud, challenge: req.nonce });
}

export interface AskerInfo {
  address: string;
  /** DID bên hỏi có đăng ký và đang hoạt động trên chuỗi không; null = không đọc được chuỗi. */
  didActive: boolean | null;
  /** Khoá xác thực hiện hành; undefined = gói chưa có đổi khoá, null = không đọc được chuỗi. Cho `requestProblem`. */
  authKey?: string | null;
  /** Tên và mã trong chứng thư phê duyệt, CHỈ khi chứng thư khớp băm trên chuỗi và đơn vị đang hoạt động. */
  name?: string;
  code?: string;
}

/** Gốc không có thật: hỏi gói gọn mà chỉ cần phần đơn vị và khoá. */
const NO_ROOT = "0x" + "0".repeat(64);

/** Tra bên hỏi trên chuỗi, một lời gọi gộp khi gói có đổi khoá. Chỉ đơn vị được phê duyệt mới có tên kiểm được; còn lại người học phải tự đối chiếu DID. */
export async function lookupAsker(aud: string, views: ChainViews): Promise<AskerInfo> {
  const address = addressOfAud(aud);
  const safe = <T>(p: Promise<T | null> | undefined): Promise<T | null> => (p ? p.catch(() => null) : Promise.resolve(null));
  const b = await safe(views.getVerifyBundle?.(address, address, NO_ROOT));
  const bundle = b && !("missing" in b) ? b : null;
  // Gói chưa có hàm gộp: ba lời gọi lẻ như trước. Không đọc được thì khoá cũng là "chưa kiểm được".
  const authKey = bundle ? bundle.holderAuthKey : b === null && views.getVerifyBundle ? null : undefined;
  const [didActive, active] = bundle ? [bundle.holderDidActive, bundle.issuer.active]
    : await Promise.all([safe(views.hasActiveDid(address)), safe(views.isActiveIssuer(address))]);
  const base = { address, didActive, authKey };
  if (active !== true) return base;
  const info = bundle ? bundle.issuer.info : await safe(views.getIssuerInfo?.(address));
  const d = info && info.cid !== "" ? await safe(views.getApprovalDoc?.(info.cid)) : null;
  if (!info || !d || "missing" in d) return base;
  return { ...base, ...await approvedName(d.doc, address, info, async (by) => safe(views.getDidKey?.(by)), views) };
}
