/**
 * Phía NGƯỜI HỌC của yêu cầu xác minh: nhận diện bên hỏi và dựng trả lời. Thuần (không đụng `import.meta.env`), chạy được
 * dưới tsx; lời gọi chuỗi đi qua `ChainViews` truyền vào.
 */
import { presentationPayload, type ChainViews, type PresentItem, type SharePayload } from "./verify";
import { addressOfAud, requestProblem, type SignedRequest } from "./vpRequest";
import { approvalDocProblem } from "./didProfile";
import { approvalNameOf } from "./approvalVc";
import { attributeNames } from "./selectiveDisclosure";
import type { UnlockedWallet } from "./wallet";

/** Tiết lộ chọn lọc: nhận văn bằng đã mở và danh sách thuộc tính bên hỏi muốn xem, trả bản sẽ gửi đi. Không truyền ⇒ gửi nguyên văn bằng. */
export type SelectDisclosure = (item: PresentItem, fields: string[] | undefined) => Record<string, unknown>;

/** Lựa chọn ban đầu của người học: đúng phần văn bằng này có trong số thuộc tính được hỏi; yêu cầu không nêu thì không lộ gì. */
export const requestedNames = (vc: Record<string, unknown>, fields: string[] | undefined): string[] =>
  attributeNames(vc).filter((n) => fields?.includes(n));

/** Bản trình bày trả lời ĐÚNG yêu cầu này (domain = DID bên hỏi, challenge = mã một lần); yêu cầu không dùng được thì ném lỗi. */
export function buildAnswer(
  wallet: UnlockedWallet, items: PresentItem[], issuerKeys: Map<string, string>, signed: SignedRequest,
  opts: { select?: SelectDisclosure; now?: number } = {},
): SharePayload {
  const problem = requestProblem(signed, opts.now);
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
  /** Tên và mã trong chứng thư phê duyệt, CHỈ khi chứng thư khớp băm trên chuỗi và đơn vị đang hoạt động. */
  name?: string;
  code?: string;
}

/** Tra bên hỏi trên chuỗi. Chỉ đơn vị được phê duyệt mới có tên kiểm được; còn lại người học phải tự đối chiếu DID. */
export async function lookupAsker(aud: string, views: ChainViews): Promise<AskerInfo> {
  const address = addressOfAud(aud);
  const safe = <T>(p: Promise<T | null> | undefined): Promise<T | null> => (p ? p.catch(() => null) : Promise.resolve(null));
  const [didActive, active] = await Promise.all([safe(views.hasActiveDid(address)), safe(views.isActiveIssuer(address))]);
  if (active !== true) return { address, didActive };
  const info = await safe(views.getIssuerInfo?.(address));
  const d = info && info.cid !== "" ? await safe(views.getApprovalDoc?.(info.cid)) : null;
  if (!info || !d || "missing" in d) return { address, didActive };
  // Như checkIssuerName của verify.ts: chứng thư ký bằng did:key tự mang khoá, dạng `#key-1` cần khoá từ DID của người phê duyệt.
  const vm = (d.doc.proof as { verificationMethod?: unknown } | undefined)?.verificationMethod;
  const selfCertified = typeof vm === "string" && vm.startsWith("did:key:");
  const key = selfCertified ? undefined : (await safe(views.getDidKey?.(info.approvedBy))) ?? undefined;
  if (approvalDocProblem(d.doc, address, info, key) !== null) return { address, didActive };
  return { address, didActive, ...approvalNameOf(d.doc) };
}
