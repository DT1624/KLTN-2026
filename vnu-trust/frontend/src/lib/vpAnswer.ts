/**
 * Phía NGƯỜI HỌC của yêu cầu xác minh: nhận diện bên hỏi và dựng trả lời. Thuần (không đụng `import.meta.env`), chạy được
 * dưới tsx; lời gọi chuỗi đi qua `ChainViews` truyền vào.
 */
import { presentationPayload, type ChainViews, type IssuerKeys, type PresentItem, type SharePayload } from "./verify";
import { addressOfAud, requestProblem, type SignedRequest, type VpRequest } from "./vpRequest";
import { approvedName } from "./didProfile";
import { attributeNames, credentialContent, disclosedSubject } from "./selectiveDisclosure";
import { GPA_COMMIT } from "./catalog";
import { openingOf, proveGpaAtLeast, type GpaProofEntry } from "./gpaProof";
import { sha3_256Hex, type UnlockedWallet } from "./wallet";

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
  return presentationPayload(wallet, sent, issuerKeys, undefined, { domain: req.aud, challenge: req.nonce }, gpaProofsFor(req, items, sent));
}

/**
 * Bằng chứng cho từng mốc GPA được hỏi, trên văn bằng gửi cam kết mà không gửi điểm. Giá trị mở lấy từ bản đầy đủ (`full`),
 * bản gửi đi đã không còn. Điểm thấp hơn mốc thì không lập được nên bỏ qua: bên hỏi thấy "chưa đáp ứng".
 */
function gpaProofsFor(req: VpRequest, full: PresentItem[], sent: PresentItem[]): GpaProofEntry[] {
  const marks = [...new Set((req.conditions ?? []).flatMap((c) => (c.field === "gpa" ? [c.value] : [])))];
  if (marks.length === 0) return [];
  return sent.flatMap((s, i) => {
    const subj = disclosedSubject(s.plain);
    const open = openingOf(full[i]!.plain);
    const vcId = s.plain.id;
    if (!open || typeof vcId !== "string" || subj[GPA_COMMIT] === undefined || subj["vnu:gpa"] !== undefined) return [];
    const ctx = { contentHash: sha3_256Hex(credentialContent(s.plain)), vcId, aud: req.aud, nonce: req.nonce };
    return marks.filter((t) => open.g >= t).map((t) => ({ vcId, proof: proveGpaAtLeast({ ...open, t, ctx }) }));
  });
}

// Mốc GPA đã đáp cho từng bên hỏi, nhớ trên thiết bị: hỏi nhiều mốc thì khoanh được điểm.
const GPA_ASKED_PREFIX = "vnu-gpa-asked:";
function askedMap(store: Pick<Storage, "getItem">, address: string): Record<string, number[]> {
  try {
    const m = JSON.parse(store.getItem(GPA_ASKED_PREFIX + address.toLowerCase()) ?? "{}") as unknown;
    return typeof m === "object" && m !== null ? (m as Record<string, number[]>) : {};
  } catch {
    return {};
  }
}
export function askedGpaMarks(store: Pick<Storage, "getItem">, address: string, aud: string): number[] {
  const m = askedMap(store, address)[aud];
  return Array.isArray(m) ? m.filter((t) => Number.isInteger(t)) : [];
}
export function rememberGpaMarks(store: Pick<Storage, "getItem" | "setItem">, address: string, aud: string, marks: number[]): void {
  if (marks.length === 0) return;
  const all = { ...askedMap(store, address), [aud]: [...new Set([...askedGpaMarks(store, address, aud), ...marks])] };
  try { store.setItem(GPA_ASKED_PREFIX + address.toLowerCase(), JSON.stringify(all)); } catch { /* chế độ riêng tư có thể chặn */ }
}

export interface AskerInfo {
  address: string;
  /** DID bên hỏi có đăng ký và đang hoạt động trên chuỗi không; null = không đọc được chuỗi. */
  didActive: boolean | null;
  /** Khoá xác thực hiện hành; null = không đọc được chuỗi. Cho `requestProblem`. */
  authKey?: string | null;
  /** Tên và mã trong chứng thư phê duyệt, CHỈ khi chứng thư khớp băm trên chuỗi và đơn vị đang hoạt động. */
  name?: string;
  code?: string;
}

/** Tra bên hỏi trên chuỗi: một lời gọi get_identity (DID, quyền cấp, khoá hiện hành), thêm get_role chỉ khi là đơn vị đang hoạt động. Chỉ đơn vị được phê duyệt mới có tên kiểm được; còn lại người học phải tự đối chiếu DID. */
export async function lookupAsker(aud: string, views: ChainViews): Promise<AskerInfo> {
  const address = addressOfAud(aud);
  const safe = <T>(p: Promise<T | null> | undefined): Promise<T | null> => (p ? p.catch(() => null) : Promise.resolve(null));
  const id = await safe(views.getIdentity?.(address));
  // Không đọc được thì DID và khoá đều là "chưa kiểm được".
  const base = { address, didActive: id ? id.didActive : null, authKey: id ? id.authKey : null };
  if (!id || !id.issuerActive) return base;
  const info = await safe(views.getIssuerInfo?.(address));
  const d = info && info.cid !== "" ? await safe(views.getApprovalDoc?.(info.cid)) : null;
  if (!info || !d || "missing" in d) return base;
  return { ...base, ...await approvedName(d.doc, address, info, async (by) => safe(views.getDidKey?.(by)), views) };
}
