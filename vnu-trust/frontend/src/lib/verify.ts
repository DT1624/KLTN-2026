/**
 * XÁC MINH TRONG TRÌNH DUYỆT, KHÔNG CẦN MÁY CHỦ
 * (docs/DESIGN_HOLDER_CUSTODY.md, Phụ lục C, mục C1-C2).
 *
 * Người xác minh nhận một `SharePayload` (đã giải mã bằng khoá trong `#k=`) rồi tự kiểm:
 * chữ ký, cây Merkle, rồi hỏi thẳng chuỗi. `passed: null` nghĩa là chuỗi không trả lời —
 * KHÔNG BAO GIỜ được coi là đạt (bài học #6).
 *
 * Phần `verifyPayload` không đụng `import.meta.env`, để chạy được dưới tsx (Node). Tầng
 * chuỗi (`chain.ts`) chỉ được nạp động bên trong `chainViews()`.
 */
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, verifySignature, type UnlockedWallet } from "./wallet";
import { createProof, stripProof, verifyProof as verifyDI } from "./dataIntegrity";
import { checkDisclosures, credentialContent, disclosedSubject, OPENINGS_KEY, stripDisclosures, stripOpenings } from "./selectiveDisclosure";
import { GPA_COMMIT } from "./catalog";
import { GPA_PROOFS_KEY, verifyGpaAtLeast, type GpaClaim, type GpaProofEntry } from "./gpaProof";
import { leafOf, verifyProof } from "./merkle";
import { approvalCheckWithCouncil, approverPastKeys, keyFromVerificationMethod } from "./didProfile";
import { approvalNameOf } from "./approvalVc";
import { CHECK_NAMES, type CheckId } from "./checks";
import { maskLabel, reasonLabel } from "./constants";
import { hexToBytes } from "./bcs";
import { checkAnswer, type AnswerContext } from "./vpRequest";

export interface SharePayload {
  v: 2;
  vp: Record<string, unknown>;
  holderProof: string;
  holderPublicKeyHex: string;
  evidence: Array<{
    vcId: string;
    issuerAddress: string;
    issuerPublicKeyHex: string;
    vcType: number;
    statusIndex: number;
    merkleRoot: string;
    merkleProof: string[];
    proofValue: string;
  }>;
}

/** Một văn bằng đã giải mã kèm siêu dữ liệu trong két, để dựng bản trình bày. */
export interface PresentItem {
  vcId: string;
  plain: Record<string, unknown>;
  meta: {
    issuerAddress: string; vcType: number; statusIndex: number | null;
    merkleRoot: string | null; merkleProof: string[] | null | undefined; proofValue: string;
  };
}

/** Mã dùng một lần cho bản trình bày: 16 byte ngẫu nhiên, base64url không đệm (22 ký tự). */
export function newChallenge(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Dựng bản trình bày do CHÍNH ví này ký, kèm bằng chứng lấy từ két (không từ máy chủ). Dùng cho chia sẻ,
 * và để người học tự chạy `verifyPayload` trên văn bằng đang chờ nhận. `issuerKeys`: khoá công khai theo địa
 * chỉ đơn vị cấp (`issuerKeyCandidates`; verifyPayload tự kiểm khoá với chuỗi nên không cần tin nguồn). Đơn vị đã đổi khoá
 * thì có nhiều khoá: mỗi văn bằng đi kèm đúng khoá đã ký nó, bên xác minh mới là nơi xét khoá đó có hiệu lực lúc neo.
 */
export type IssuerKeys = Map<string, string | readonly string[]>;

export function presentationPayload(
  wallet: UnlockedWallet, items: PresentItem[], issuerKeys: IssuerKeys, created: string = new Date().toISOString(),
  audience?: { domain?: string; challenge?: string },
  /** Bằng chứng "GPA từ mốc" (chỉ khi trả lời yêu cầu); vào bản trình bày TRƯỚC khi ký. */
  gpaProofs?: GpaProofEntry[],
): SharePayload {
  const signerOf = (x: PresentItem): string => {
    const k = issuerKeys.get(x.meta.issuerAddress) ?? "";
    return typeof k === "string" ? k : k.find((y) => issuerSignatureProblem(x.plain, y, x.meta.proofValue) === null) ?? k[0] ?? "";
  };
  // VP mới: @context credentials/v2, không còn "created" ở thân (thời điểm nằm trong proof), proof authentication.
  const vp = createProof({
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiablePresentation"],
    holder: wallet.did,
    // Giá trị mở cam kết là bí mật: không đường nào đưa nó vào bản trình bày.
    verifiableCredential: items.map((x) => stripOpenings(x.plain)),
    ...(gpaProofs?.length ? { [GPA_PROOFS_KEY]: gpaProofs } : {}),
  }, { wallet, purpose: "authentication", created, domain: audience?.domain, challenge: audience?.challenge });
  return {
    v: 2,
    vp,
    holderProof: (vp.proof as { proofValue: string }).proofValue,
    holderPublicKeyHex: wallet.publicKeyHex,
    evidence: items.map(({ vcId, plain, meta: m }, i) => ({
      vcId: typeof plain.id === "string" ? plain.id : vcId,
      issuerAddress: m.issuerAddress,
      issuerPublicKeyHex: signerOf(items[i]!),
      vcType: m.vcType,
      statusIndex: m.statusIndex ?? -1,
      merkleRoot: m.merkleRoot ?? "",
      merkleProof: m.merkleProof ?? [],
      proofValue: m.proofValue,
    })),
  };
}

/** Chữ ký đơn vị cấp trên văn bằng với đúng khoá này: null = đúng, còn lại là lý do ("" khi bản cũ không nêu được lý do). */
function issuerSignatureProblem(vc: Record<string, unknown>, publicKeyHex: string, proofValue: string): string | null {
  try {
    // VC có "proof" ⇒ BẮT BUỘC Data Integrity và evidence.proofValue phải trùng proof.proofValue.
    if (isObj(vc.proof) && vc.proof.type === "DataIntegrityProof") {
      const r = verifyDI(stripDisclosures(vc), publicKeyHex, { purpose: "assertionMethod", controllerDid: typeof vc.issuer === "string" ? vc.issuer : "" });
      if (!r.ok) return r.reason ?? "";
      return proofValue === vc.proof.proofValue ? null : "proofValue trong bằng chứng không trùng proof.proofValue của văn bằng.";
    }
    return verifySignature(publicKeyHex, canonicalize(credentialContent(vc)), proofValue) ? null : "";
  } catch {
    return "";
  }
}

/**
 * Các khoá mà đơn vị cấp có thể đã ký văn bằng: khoá hiện hành theo danh bạ, thêm các khoá cũ theo chuỗi. Chỉ hỏi chuỗi khi khoá
 * danh bạ không suy ra địa chỉ, tức là đơn vị đã đổi khoá. Không đọc được lịch sử ⇒ ném lỗi, không dựng bản trình bày sai khoá.
 */
export async function issuerKeyCandidates(
  address: string, directoryKey: string, views: Pick<ChainViews, "getKeyHistory"> = chainViews(),
): Promise<string[]> {
  if (normAddr(addressFromPublicKeyHex(directoryKey)) === normAddr(address)) return [directoryKey];
  const past = (await views.getKeyHistory?.(address)) ?? null;
  if (past === null) throw new Error("Không đọc được lịch sử khoá của đơn vị cấp trên chuỗi, thử lại sau");
  return [...new Set([directoryKey.toLowerCase(), ...past])];
}

/** Trạng thái một lô (verifier_view::BatchStatus): bản ghi neo, tạm giữ gốc và lát bit CHỈ phủ dải của lô. */
export interface BatchStatus {
  exists: boolean; issuer: string; vcType: number; start: number; count: number; anchoredAt: number;
  revoked: boolean; revokedAt: number; revokedBy: string; reasonCode: number;
  held: boolean; heldBy: string; heldAt: number; heldReason: number;
  /**
   * ceil(count/8) byte, bit j = chỉ số start+j, bit cao trước (MSB-first). null = sai dạng hoặc sai độ dài
   * ⇒ không đọc được, không bao giờ coi là "chưa thu hồi".
   */
  revokedBits: Uint8Array | null;
  suspendedBits: Uint8Array | null;
}

/** Một gốc trong get_verify_bundle_multi: lô + cửa sổ bất tín nhiệm và khoá của đơn vị cấp tại thời điểm neo. */
export interface RootBundle {
  batch: BatchStatus;
  /** true = thời điểm neo KHÔNG nằm trong cửa sổ bất tín nhiệm; gốc chưa neo ⇒ true (không dùng). */
  validAtAnchor: boolean;
  /** u64 dạng chuỗi (gốc chưa neo hoặc không khớp: 18446744073709551615). */
  windowIndex: string;
  /** false = khoá suy ra địa chỉ (chưa có lịch sử đổi khoá). */
  issuerKeyHasHistory: boolean;
  /** Khoá của đơn vị cấp lúc neo: 0 không biết, 1 chắc chắn, 2 không chắc (đổi khoá ngoài hệ thống). */
  issuerKeyStatus: 0 | 1 | 2;
  /** Khoá công khai (hex 0x) lúc neo; "0x" khi không có lịch sử hoặc không biết. */
  issuerKey: string;
}

/** Một đơn vị cấp trong get_verify_bundle_multi (mỗi đơn vị một lần, chỉ đơn vị của gốc ĐÃ neo). */
export interface IssuerBundleInfo {
  issuer: string;
  didActive: boolean;
  roleExists: boolean;
  /** Đang cấp được ngay lúc này (authority::is_active_issuer). */
  active: boolean;
  roleStatus: number;
  vcTypeMask: number;
  expiresAt: number;
  approvedBy: string;
  parent: string;
  /** Chứng thư uỷ quyền; null khi không giải mã được UTF-8 (phép tên ⇒ chưa kiểm được). "" = chưa có. */
  delegationCid: string | null;
  /** Băm chứng thư; "" khi chưa có. */
  delegationHash: string;
  windowCount: number;
  /** Đơn vị kế nhiệm bước đầu; "" nếu không có. */
  successor: string;
}

/** verifier_view::get_verify_bundle_multi: người giữ + tối đa 16 gốc (`roots` đúng thứ tự đầu vào) + đơn vị cấp của chúng. */
export interface VerifyBundleMulti {
  holderDidActive: boolean;
  holderKeyState: number;
  /** Khoá xác thực hiện hành của người giữ = SHA3-256(khoá đang dùng ‖ 0x00), dạng 0x + 64 hex thường. */
  holderAuthKey: string;
  roots: RootBundle[];
  issuers: IssuerBundleInfo[];
  /** Chỉ có khi bộ đọc bật đối chiếu hai nút. "diverged" ⇒ KHÔNG được dùng dữ liệu kèm theo. */
  sources?: ChainSources;
}

/** Mức đối chiếu của một lượt đọc: hai nút khớp, chỉ một nút trả lời, hay hai nút lệch nhau. */
export type ChainSources = "two" | "single" | "diverged";

/** authority::get_role: bản ghi vai trò của một địa chỉ (phê duyệt đơn vị cấp). */
export interface RoleInfo { approvedBy: string; vcTypeMask: number; cid: string; hash: string; expiresAt: number; status: number }

/** verifier_view::get_identity (phần bên hỏi cần): DID, quyền cấp, khoá xác thực hiện hành. */
export interface IdentityInfo { didActive: boolean; issuerActive: boolean; authKey: string; sources?: ChainSources }

/**
 * Giới hạn mỗi lời gọi (vượt ⇒ chuỗi abort 4005): bên gọi tự chia cụm, `getBundleMulti`/`getBatchStatus` không chia hộ.
 * m lô ⇒ ⌈m/16⌉ lời gọi gói gọn + ⌈m/64⌉ lời gọi trạng thái, không phụ thuộc số văn bằng.
 */
export const BUNDLE_CHUNK = 16;
export const BATCH_CHUNK = 64;
export const chunked = <T,>(xs: readonly T[], n: number): T[][] => {
  const out: T[][] = [];
  for (let i = 0; i < xs.length; i += n) out.push(xs.slice(i, i + n));
  return out;
};

/** Gốc Merkle chuẩn hoá (thường, có 0x, 64 hex); sai dạng ⇒ null. */
export const rootKey = (r: unknown): string | null =>
  typeof r === "string" && /^(0x)?[0-9a-fA-F]{64}$/.test(r) ? "0x" + r.replace(/^0x/, "").toLowerCase() : null;

export interface ChainViews {
  /** Gói gọn cho bên xác minh: người giữ + ≤ 16 gốc (đã chuẩn hoá, `roots` rỗng vẫn trả thông tin người giữ); null ⇒ không đọc được. */
  getBundleMulti(holder: string, roots: string[]): Promise<VerifyBundleMulti | null>;
  /** Trạng thái ≤ 64 lô, đúng thứ tự đầu vào, gốc chưa neo ⇒ exists=false; null ⇒ không đọc được. */
  getBatchStatus(roots: string[]): Promise<BatchStatus[] | null>;
  /** Mọi khoá (hex thường) một địa chỉ từng dùng theo key_history; [] = chưa đổi lần nào; null ⇒ không đọc được. Tuỳ chọn. */
  getKeyHistory?(address: string): Promise<string[] | null>;
  /** Một lời gọi cho DID + quyền cấp + khoá hiện hành (tra bên hỏi). null ⇒ không đọc được. Tuỳ chọn. */
  getIdentity?(address: string): Promise<IdentityInfo | null>;
  /** authority::get_role của một địa chỉ; không có vai trò hoặc không đọc được ⇒ null. Tuỳ chọn. */
  getIssuerInfo?(address: string): Promise<RoleInfo | null>;
  /** trust_window::get_successor: địa chỉ kế nhiệm, "" nếu không có. Chỉ để theo các bước kế nhiệm sau bước đầu (bước đầu nằm trong gói gọn). Tuỳ chọn. */
  getSuccessor?(issuer: string): Promise<string | null>;
  /** Chứng thư phê duyệt (GET /api/approvals/{cid}); 404 ⇒ { missing: true }; lỗi khác ⇒ null. Tuỳ chọn. */
  getApprovalDoc?(cid: string): Promise<{ doc: Record<string, unknown> } | { missing: true } | null>;
  /** Khoá công khai (hex) trong DID Document của một địa chỉ (GET /api/did/by-address); không lấy được ⇒ null. Tuỳ chọn: thiếu thì chứng thư dạng VC mới ở trạng thái "chưa kiểm được". */
  getDidKey?(address: string): Promise<string | null>;
  /**
   * Thành viên hiện tại của tài khoản multisig (view `owners`, địa chỉ chuẩn hoá). "single" = chuỗi trả ĐÚNG lỗi "không phải multisig"
   * (ví đơn); mọi lỗi khác ⇒ null (không đọc được). Chỉ hỏi khi chứng thư phê duyệt do khoá không thuộc `approvedBy` ký. Tuỳ chọn.
   */
  getMultisigOwners?(address: string): Promise<string[] | "single" | null>;
  /** Không dùng trong xác minh; cho các trang khác (Issuer, danh sách trạng thái có chữ ký). */
  hasActiveDid?(address: string): Promise<boolean | null>;
  /** Cả dải bit 16384 byte của đơn vị cấp (purpose 0 thu hồi, 1 tạm ngưng); chỉ để ký danh sách trạng thái. */
  getStatusList?(issuer: string, purpose: 0 | 1): Promise<Uint8Array | null>;
}

export type CheckGroup = "integrity" | "issuer" | "validity";
/**
 * Một dữ kiện chi tiết của phép kiểm, CHỈ để hiển thị (không ảnh hưởng kết luận). Lấy từ dữ liệu đã có trong
 * lượt xác minh, không gọi thêm chuỗi. `kind`: hex = chuỗi khoá/địa chỉ/băm; time = ngày giờ ISO.
 */
export interface CheckFact { label: string; value: string; kind?: "hex" | "time" }
export interface ClientCheck {
  group: CheckGroup;
  /** Mã ổn định (checks.ts): mọi so sánh dùng mã, `name` chỉ để hiển thị. */
  id: CheckId;
  name: string;
  passed: boolean | null;
  detail: string;
  advisory?: boolean;
  vcId?: string;
  facts?: CheckFact[];
  /** Mã lý do khi không đạt, để phân biệt các trường hợp trong một phép gộp: "expired" | "not-yet-valid". */
  code?: string;
  /**
   * Phạm vi của phép kiểm, để giao diện gộp các phép lặp giữa nhiều văn bằng (cùng đơn vị, cùng lô).
   * Mỗi văn bằng vẫn được phát đủ phép (vcId giữ nguyên) để authentic/kiểm thử cũ không đổi.
   */
  scope: CheckScope;
  /** issuer: địa chỉ đơn vị chuẩn hoá; batch: `${gốc Merkle thường}|${địa chỉ đơn vị}`; còn lại không có. */
  scopeKey?: string;
}
export type CheckScope = "presentation" | "issuer" | "batch" | "credential";
export type VcState =
  | "valid" | "tampered" | "unauthorized" | "unknown" | "wrong-holder"
  | "revoked" | "suspended" | "expired" | "not-yet-valid" | "invalid";
/** `check` = phép quyết định trạng thái (vắng khi hợp lệ), để bản tiếng Anh giải thích đúng phép đó. */
export interface VcStatus { state: VcState; label: string; reason: string; check?: ClientCheck }
export interface ClientReport {
  overallValid: boolean | null;
  checks: ClientCheck[];
  /** Loại văn bằng lấy từ CHUỖI (root.vcType), không phải từ bằng chứng do người giữ tự khai. */
  vcTypeByVcId: Record<string, number>;
  /** Thời điểm neo (giây Unix, từ chuỗi) theo vcId; chỉ để hiển thị, không ảnh hưởng kết luận. */
  anchoredAtByVcId?: Record<string, number>;
  /** Kết quả kiểm bằng chứng "GPA từ mốc" theo vcId, chỉ cho mốc mà yêu cầu của mình hỏi; `ok: false` = bằng chứng hỏng. */
  gpaProofsByVcId?: Record<string, GpaClaim[]>;
  /**
   * Nội dung văn bằng có xác thực không, theo vcId: true khi MỌI phép kiểm chính (không tính tham khảo) của
   * nhóm toàn vẹn và nhóm đơn vị cấp cho văn bằng đó đều đạt, VÀ mọi phép toàn vẹn của cả bản trình bày đều đạt.
   * Có phép không đạt ⇒ false; còn phép chuỗi chưa trả lời ⇒ null. Giao diện chỉ hiện nội dung khi true.
   * Không xét nhóm hiệu lực: văn bằng đã thu hồi vẫn là nội dung thật của đơn vị cấp.
   */
  authenticByVcId: Record<string, boolean | null>;
  /** Tên (và mã) đơn vị cấp theo địa chỉ chuẩn hoá; chỉ chứa đơn vị qua phép kiểm "Tên đơn vị cấp đã được phê duyệt". Chỉ để hiển thị. */
  issuerNameByAddress: Record<string, { name: string; code?: string }>;
  /** Trạng thái tổng hợp của từng văn bằng (chỉ xét phép chính của văn bằng đó và của bản trình bày). Chỉ để hiển thị. */
  statusByVcId: Record<string, VcStatus>;
}

/**
 * Trạng thái một văn bằng từ phép chính của nó (`own`) và phép của cả bản trình bày (`vp`), theo thứ tự ưu tiên cố định:
 * toàn vẹn sai > sai đơn vị > chưa kiểm được > sai người giữ > thu hồi > tạm ngưng > hết hạn > chưa hiệu lực > hiệu lực khác.
 * Phép tham khảo (advisory) bị bỏ qua để không đổi kết luận.
 */
export function statusOf(own: ClientCheck[], vp: ClientCheck[]): VcStatus {
  const all = [...own, ...vp].filter((c) => !c.advisory);
  const ownC = own.filter((c) => !c.advisory);
  const pick = (f: (c: ClientCheck) => boolean) => all.find(f);
  const res = (state: VcState, label: string, c?: ClientCheck): VcStatus => ({ state, label, reason: c?.detail ?? "", ...(c ? { check: c } : {}) });
  const named = (id: CheckId, p: boolean) => (c: ClientCheck) => c.id === id && c.passed === p;

  let c = pick((x) => x.group === "integrity" && x.passed === false);
  if (c) return res("tampered", "Bị sửa hoặc bằng chứng sai", c);
  c = ownC.find((x) => x.group === "issuer" && x.passed === false);
  // Neo trong cửa sổ bất tín nhiệm: cùng trạng thái "unauthorized", nhãn nói rõ lý do.
  if (c) return res("unauthorized", c.code === "issuer-untrusted-window" ? "Đơn vị cấp không được tin cậy khi cấp" : "Không do đơn vị có quyền cấp", c);
  c = pick((x) => (x.group === "integrity" || x.group === "issuer") && x.passed === null);
  if (c) return res("unknown", "Chưa kiểm được với chuỗi", c);
  c = pick(named("vc-subject", false));
  if (c) return res("wrong-holder", "Không cấp cho người trình bày", c);
  c = pick((x) => x.passed === false && (x.id === "vc-not-revoked" || x.id === "root-not-revoked"));
  if (c) return res("revoked", "Đã bị thu hồi", c);
  c = pick(named("vc-not-suspended", false));
  if (c) return res("suspended", "Đang bị tạm ngưng", c);
  c = pick((x) => x.passed === false && x.code === "root-held");
  if (c) return res("suspended", "Lô đang tạm ngưng", c);
  c = pick((x) => x.passed === false && x.code === "expired");
  if (c) return res("expired", "Đã hết hạn", c);
  c = pick((x) => x.passed === false && x.code === "not-yet-valid");
  if (c) return res("not-yet-valid", "Chưa tới ngày hiệu lực", c);
  c = pick((x) => x.passed === false && x.code === "request-mismatch");
  if (c) return res("invalid", "Không trả lời đúng yêu cầu", c);
  c = pick((x) => x.group === "validity" && x.passed === false);
  if (c) return res("invalid", "Không còn hiệu lực", c);
  c = pick((x) => x.group === "validity" && x.passed === null);
  if (c) return res("unknown", "Chưa kiểm được với chuỗi", c);
  return res("valid", "Hợp lệ");
}

/** Gộp trạng thái các phép kiểm: có false ⇒ false; còn null ⇒ null; còn lại true. Danh sách rỗng ⇒ false. */
const combine = (xs: ClientCheck[]): boolean | null =>
  xs.length === 0 || xs.some((c) => c.passed === false) ? false : xs.some((c) => c.passed === null) ? null : true;

// Tên loại VC theo bit vcType (khớp constants.move). Chép từ vcBuild.ts (vcKindOf + TYPE_NAME):
// không import vcBuild vì nó kéo theo backend.ts/import.meta.env.
const typeNameOf = (vcType: number): string =>
  vcType === 8 ? "VNUTranscriptCredential" : vcType === 16 ? "VNUMicroCredential" : "VNUDegreeCredential";

/** Địa chỉ chuẩn hoá: thường, có 0x, đủ 64 hex. */
const normAddr = (a: unknown): string => {
  if (typeof a !== "string") return "";
  const h = a.toLowerCase().replace(/^0x/, "");
  return "0x" + h.padStart(64, "0");
};

/** Địa chỉ ở đuôi một DID `did:vnu:<addr>` hoặc dạng cũ `did:vnu:<role>:<addr>`; không đúng dạng thì chuỗi rỗng. */
const didAddress = (did: unknown): string =>
  typeof did === "string" && did.includes(":") ? normAddr(did.slice(did.lastIndexOf(":") + 1)) : "";

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const DI_LABEL = "W3C Data Integrity (eddsa-jcs-2022)";
const LEGACY_LABEL = "Chữ ký tách rời (bản cũ)";

const triState = (v: boolean | null, ok: string, bad: string, unknown: string): { passed: boolean | null; detail: string } =>
  v === null ? { passed: null, detail: unknown } : v ? { passed: true, detail: ok } : { passed: false, detail: bad };

/**
 * Gộp nhiều điều kiện con thành một phép: có false ⇒ false (detail nêu mọi điều kiện hỏng, lỗi cục bộ nằm trước
 * vì false thắng null); còn null ⇒ null; còn lại true. Điều kiện null chưa có `unknown` thì dùng `bad`.
 */
const mergeParts = (
  parts: Array<{ ok: boolean | null; bad: string; unknown?: string }>,
  okDetail: string,
): { passed: boolean | null; detail: string } => {
  const failed = parts.filter((x) => x.ok === false);
  if (failed.length > 0) return { passed: false, detail: failed.map((x) => x.bad).join(" ") };
  const unk = parts.find((x) => x.ok === null);
  if (unk) return { passed: null, detail: unk.unknown ?? unk.bad };
  return { passed: true, detail: okDetail };
};

/** Chỉ số nằm trong dải [start, start+count) của lô đã neo (lô chưa neo: count = 0 nên không có chỉ số nào). */
export function inBatch(b: BatchStatus, index: number): boolean {
  return b.exists && Number.isInteger(index) && index >= b.start && index < b.start + b.count;
}

/**
 * Thu hồi / tạm ngưng của một chỉ số, đọc từ lát bit của CHÍNH lô (bit index-start, MSB-first). Chỉ số ngoài lô, hoặc lát
 * sai độ dài ≠ ceil(count/8) ⇒ null (không đọc được, không bao giờ là "sạch"). Gọi `inBatch` trước để phân biệt hai trường hợp.
 */
export function bitsAt(b: BatchStatus, index: number): { revoked: boolean; suspended: boolean } | null {
  if (!inBatch(b, index)) return null;
  const n = Math.ceil(b.count / 8);
  const rev = b.revokedBits, sus = b.suspendedBits;
  if (!rev || !sus || rev.length !== n || sus.length !== n) return null;
  const j = index - b.start;
  const at = (x: Uint8Array) => (x[j >> 3]! & (0x80 >> (j & 7))) !== 0;
  return { revoked: at(rev), suspended: at(sus) };
}

/**
 * Trạng thái các lô theo gốc Merkle (khoá chuẩn hoá bằng `rootKey`): ⌈m/64⌉ lời gọi cho m gốc khác nhau, không phụ thuộc số
 * văn bằng. Gốc sai dạng, cụm không đọc được hoặc trả sai số phần tử ⇒ null cho các gốc đó (không bao giờ là "còn hiệu lực").
 */
export async function readBatchStatuses(
  views: Pick<ChainViews, "getBatchStatus">, roots: readonly string[],
): Promise<Map<string, BatchStatus | null>> {
  const out = new Map<string, BatchStatus | null>();
  const keys: string[] = [];
  for (const r of roots) {
    const k = rootKey(r);
    if (k === null) out.set(String(r).toLowerCase(), null);
    else if (!out.has(k)) { out.set(k, null); keys.push(k); }
  }
  await Promise.all(chunked(keys, BATCH_CHUNK).map(async (c) => {
    const r = await views.getBatchStatus(c).catch(() => null);
    if (r === null || !Array.isArray(r) || r.length !== c.length) return;
    c.forEach((k, i) => out.set(k, r[i] ?? null));
  }));
  return out;
}

/**
 * Két: chuỗi chưa trả lời được trạng thái của `unknown` văn bằng (có đủ gốc Merkle + chỉ số) ⇒ tự hỏi lại sau bao lâu.
 * `fetches` = số lần đã hỏi xong (dataUpdateCount). Giãn cách tăng dần, tối đa 3 lần thử lại rồi dừng (còn nút "Kiểm lại").
 * Nút công khai hay trả 429 ngay sau một giao dịch (pha 8 demo 09/12: cả 3 văn bằng "Chưa kiểm được" 15 s sau khi cấp lại).
 */
export const STATUS_RETRY_MS = [5_000, 15_000, 30_000] as const;
export function statusRetryDelay(unknown: number, fetches: number): number | false {
  if (unknown <= 0 || fetches < 1 || fetches > STATUS_RETRY_MS.length) return false;
  return STATUS_RETRY_MS[fetches - 1]!;
}

export async function verifyPayload(
  p: SharePayload, views: ChainViews, now: number = Date.now(),
  ctx?: { verifierDid?: string; seenChallenges?: Map<string, number> | Set<string>; request?: AnswerContext },
): Promise<ClientReport> {
  const checks: ClientCheck[] = [];
  const vcTypeByVcId: Record<string, number> = {};
  const anchoredAtByVcId: Record<string, number> = {};
  const add = (
    group: CheckGroup,
    id: CheckId,
    passed: boolean | null,
    detail: string,
    extra?: { advisory?: boolean; vcId?: string; facts?: CheckFact[]; scope?: CheckScope; scopeKey?: string; code?: string },
  ) => {
    const { scope, scopeKey, ...rest } = extra ?? {};
    // Mặc định: có vcId ⇒ credential, không ⇒ presentation; phép issuer/batch truyền tường minh.
    checks.push({
      group, id, name: CHECK_NAMES[id], passed, detail, ...rest,
      scope: scope ?? (rest.vcId !== undefined ? "credential" : "presentation"),
      ...(scopeKey !== undefined ? { scopeKey } : {}),
    });
  };
  // Dữ kiện hiển thị: bỏ mục rỗng; giây Unix > 0 đổi sang ISO.
  const hex = (label: string, value: unknown): CheckFact[] =>
    typeof value === "string" && value !== "" ? [{ label, value, kind: "hex" }] : [];
  const txt = (label: string, value: unknown): CheckFact[] =>
    value !== undefined && value !== null && value !== "" ? [{ label, value: String(value) }] : [];
  const time = (label: string, value: unknown): CheckFact[] => {
    const ms = typeof value === "number" ? (value > 0 ? value * 1000 : NaN) : typeof value === "string" ? Date.parse(value) : NaN;
    return Number.isNaN(ms) ? [] : [{ label, value: new Date(ms).toISOString(), kind: "time" }];
  };

  // Gọi view an toàn: ném lỗi cũng coi là null (chuỗi không trả lời).
  const safe = <T>(f: () => Promise<T | null>): Promise<T | null> => Promise.resolve().then(f).catch(() => null);

  const vp = isObj(p?.vp) ? p.vp : {};
  const holderDid = typeof vp.holder === "string" ? vp.holder : "";
  const holderAddr = didAddress(holderDid);
  const vcs: unknown[] = Array.isArray(vp.verifiableCredential) ? vp.verifiableCredential : [];
  const evs: unknown[] = Array.isArray(p?.evidence) ? p.evidence : [];

  // Gói gọn (verifier_view::get_verify_bundle_multi): ⌈m/16⌉ lời gọi cho m gốc KHÁC NHAU của cả bản trình bày (kể cả khi
  // có nhiều văn bằng mỗi lô), mỗi cụm trả luôn người giữ, đơn vị cấp, lát bit của lô, cửa sổ và khoá lúc neo. Mọi phép bên dưới
  // chỉ đọc từ đây, không gọi thêm view. Cụm không đọc được ⇒ các gốc trong cụm thiếu ⇒ phép liên quan là null (không bao giờ đạt).
  const ADDR_RE = /^0x[0-9a-f]{64}$/;
  const bundleOf = new Map<string, RootBundle>();
  const issuerOf = new Map<string, IssuerBundleInfo>();
  // Khoá xác thực hiện hành của người giữ: null = chưa đọc được; undefined = DID người giữ không cho ra địa chỉ dùng được.
  let holderAuth: string | null | undefined;
  let holderDidActive: boolean | null = null;
  // Mức đối chiếu của các lượt đọc; rỗng khi không bật nút phụ (không thêm phép kiểm nào).
  const sources = new Set<ChainSources>();
  if (ADDR_RE.test(holderAddr)) {
    holderAuth = null;
    const roots = [...new Set(evs.flatMap((e) => { const k = isObj(e) ? rootKey(e.merkleRoot) : null; return k === null ? [] : [k]; }))];
    const parts = chunked(roots, BUNDLE_CHUNK);
    if (parts.length === 0) parts.push([]); // không có gốc nào vẫn cần khoá hiện hành của người giữ
    const got = await Promise.all(parts.map((c) => safe(() => views.getBundleMulti(holderAddr, c))));
    for (let i = 0; i < parts.length; i++) {
      const r = got[i];
      if (r?.sources) sources.add(r.sources);
      // Hai nút lệch nhau: không nạp gói này, mọi phép dựa vào nó ra "chưa kiểm được".
      if (r?.sources === "diverged") continue;
      if (!r || r.roots.length !== parts[i]!.length) continue;
      if (holderAuth === null) { holderAuth = r.holderAuthKey; holderDidActive = r.holderDidActive; }
      parts[i]!.forEach((k, j) => bundleOf.set(k, r.roots[j]!));
      for (const is of r.issuers) issuerOf.set(normAddr(is.issuer), is);
    }
  }
  // Gói của một gốc; null = chuỗi không trả lời (hoặc gốc sai dạng).
  const rootOf = (r: unknown): RootBundle | null => {
    const k = rootKey(r);
    return k === null ? null : bundleOf.get(k) ?? null;
  };

  // Theo chuỗi kế nhiệm tối đa 5 bước, dừng khi lặp hoặc hết; bước đầu lấy từ gói gọn, các bước sau (hiếm) hỏi getSuccessor
  // nếu có. Đơn vị không có trong gói ⇒ null; lỗi giữa chừng ⇒ phần đã biết.
  const successorCache = new Map<string, Promise<string[] | null>>();
  const getSuccessors = (a: string) => {
    let v = successorCache.get(a);
    if (!v) {
      successorCache.set(a, (v = safe(async () => {
        const info = issuerOf.get(a);
        if (!info) return null;
        const out: string[] = [];
        const seen = new Set<string>([a]);
        let next = info.successor;
        for (let i = 0; i < 5; i++) {
          const n = normAddr(next);
          if (next === "" || /^0x0*$/.test(n) || seen.has(n)) break;
          seen.add(n);
          out.push(n);
          if (i === 4 || !views.getSuccessor) break;
          const r = await views.getSuccessor(n).catch(() => null);
          if (r === null) break;
          next = r;
        }
        return out;
      })));
    }
    return v;
  };

  // Đệm theo CID (chứng thư phê duyệt): mỗi thứ chỉ hỏi một lần trong lượt xác minh.
  const docCache = new Map<string, Promise<Awaited<ReturnType<NonNullable<ChainViews["getApprovalDoc"]>>>>>();
  const getDoc = (cid: string) => {
    let v = docCache.get(cid);
    if (!v) docCache.set(cid, (v = safe(async () => views.getApprovalDoc!(cid))));
    return v;
  };
  const keyCache = new Map<string, Promise<string | null>>();
  const getKey = (a: string) => {
    let v = keyCache.get(a);
    if (!v) keyCache.set(a, (v = safe(async () => views.getDidKey!(a))));
    return v;
  };
  const issuerNameByAddress: Record<string, { name: string; code?: string }> = {};
  // Phép kiểm tên theo đúng thứ tự quyết định của đặc tả; chỉ đơn vị đạt mới vào issuerNameByAddress.
  const FORMER_SIGNER = "Người ký chứng thư không thuộc hội đồng phê duyệt hiện tại";
  const checkIssuerName = async (addr: string): Promise<{ passed: boolean | null; detail: string; facts: CheckFact[]; code?: string }> => {
    const bi = issuerOf.get(addr);
    // Chưa có vai trò, hoặc chứng thư không giải mã được ⇒ chưa kiểm được (như get_info cũ).
    if (!bi || !bi.roleExists || bi.delegationCid === null) {
      return { passed: null, detail: "Không đọc được chuỗi để kiểm chứng thư phê duyệt đơn vị cấp.", facts: [] };
    }
    const info = { cid: bi.delegationCid, hash: bi.delegationHash, approvedBy: bi.approvedBy };
    const idFacts = [...txt("CID chứng thư", info.cid), ...hex("Băm chứng thư (theo chuỗi)", info.hash)];
    const bad = (detail: string) => ({ passed: false as const, detail, facts: idFacts });
    if (info.cid === "" || info.hash === "") return bad("Đơn vị cấp chưa có chứng thư phê duyệt ghi tên trên chuỗi.");
    const d = await getDoc(info.cid);
    if (d === null) return { passed: null, detail: "Không tải được chứng thư phê duyệt để đối chiếu.", facts: idFacts };
    if ("missing" in d) return bad("Không tìm thấy chứng thư phê duyệt có băm đã neo trên chuỗi.");
    const doc = d.doc;
    // Dạng VC mới có chữ ký: cần khoá của người phê duyệt (tự chứng thực qua địa chỉ suy từ khoá). Không lấy được ⇒ null.
    let approverKey: string | undefined;
    const proofVm = isObj(doc.proof) ? doc.proof.verificationMethod : undefined;
    const selfCertified = typeof proofVm === "string" && proofVm.startsWith("did:key:");
    // Chứng thư did:key tự mang khoá trong proof: không cần DID của người phê duyệt, không gọi getDidKey.
    if (Array.isArray(doc.type) && !selfCertified) {
      const k = views.getDidKey ? await getKey(info.approvedBy) : null;
      if (k === null) return { passed: null, detail: "Không lấy được khoá của người phê duyệt để kiểm chữ ký chứng thư.", facts: idFacts };
      approverKey = k;
    }
    const past = await approverPastKeys(doc, info.approvedBy, approverKey, views);
    if (past === null) return { passed: null, detail: "Không đọc được lịch sử khoá của người phê duyệt để kiểm chứng thư.", facts: idFacts };
    // Người phê duyệt có thể là hội đồng (multisig): chỉ hỏi thành viên khi khoá ký không thuộc approvedBy (ví đơn không tốn thêm lời gọi).
    const r = await approvalCheckWithCouncil(doc, addr, { hash: info.hash, approvedBy: info.approvedBy }, approverKey, past, views);
    if (r.unread) return { passed: null, detail: "Không đọc được thành viên hội đồng phê duyệt để kiểm người ký chứng thư.", facts: idFacts };
    if (r.problem) return bad(r.problem);
    const { name: nm, code } = approvalNameOf(doc);
    const name = nm ?? "";
    issuerNameByAddress[addr] = code ? { name, code } : { name };
    return {
      passed: true,
      detail: `Chứng thư phê duyệt khớp bản băm trên chuỗi: ${name}${code ? ` (${code})` : ""}.${r.formerSigner ? ` ${FORMER_SIGNER}.` : ""}`,
      // Người ký đã rời hội đồng: vẫn đạt (chứng thư ký lúc họ còn trong hội đồng) nhưng nêu cảnh báo, đánh mã để giao diện/kiểm thử nhận ra.
      ...(r.formerSigner ? { code: "approver-left-council" } : {}),
      facts: [
        ...txt("Tên đơn vị", name), ...txt("Mã đơn vị", code),
        ...hex("Người phê duyệt (theo chuỗi)", info.approvedBy), ...time("Thời điểm phê duyệt", doc.approvedAt ?? doc.validFrom),
        ...idFacts,
      ],
    };
  };

  // ---------- người giữ văn bằng ----------
  // VP có "proof" ⇒ BẮT BUỘC đường Data Integrity (không rơi về đường cũ); không có ⇒ chữ ký tách rời cũ.
  const vpHasProof = isObj(vp.proof) && vp.proof.type === "DataIntegrityProof";
  let holderSigOk = false;
  let holderSigWhy = "";
  try {
    if (vpHasProof) {
      const r = verifyDI(vp, p.holderPublicKeyHex, { purpose: "authentication", controllerDid: holderDid });
      holderSigOk = r.ok && p.holderProof === (vp.proof as Record<string, unknown>).proofValue;
      holderSigWhy = r.ok ? "holderProof không trùng proof.proofValue của bản trình bày." : (r.reason ?? "");
    } else {
      holderSigOk = verifySignature(p.holderPublicKeyHex, canonicalize(stripProof(vp)), p.holderProof);
    }
  } catch {
    holderSigOk = false;
  }
  let holderKeyAddr = "";
  try {
    holderKeyAddr = normAddr(addressFromPublicKeyHex(p.holderPublicKeyHex));
  } catch {
    holderKeyAddr = "";
  }
  // Người trình bày ký "bây giờ" nên chỉ khoá HIỆN HÀNH trên chuỗi được tính: khoá cũ có thể đã lộ.
  const holderKeyOk = holderKeyAddr === "" ? false : holderAuth === null ? null : holderKeyAddr === (holderAuth ?? holderAddr);
  const holderCheck = mergeParts([
    {
      ok: holderSigOk,
      bad: vpHasProof && holderSigWhy ? `Chữ ký người trình bày không đạt: ${holderSigWhy}` : "Chữ ký người trình bày không khớp nội dung bản trình bày.",
    },
    {
      ok: holderKeyOk,
      bad: holderAuth && holderAuth !== holderAddr
        ? "Khoá ký không phải khoá hiện hành của người trình bày: họ đã đổi khoá, cần tạo lại bản trình bày."
        : "Khoá công khai không khớp DID người trình bày.",
      unknown: "Không đọc được chuỗi để kiểm khoá hiện hành của người trình bày.",
    },
  ], "Chữ ký đúng và khoá khớp DID người trình bày.");
  add("integrity", "holder-signature", holderCheck.passed, holderCheck.detail,
    { facts: [
      ...hex("Khoá công khai người giữ", p?.holderPublicKeyHex), ...txt("Thuật toán chữ ký", "Ed25519"),
      ...txt("Dạng chữ ký", vpHasProof ? DI_LABEL : LEGACY_LABEL),
      ...hex("Địa chỉ suy ra từ khoá", holderKeyAddr), ...hex("Địa chỉ trong DID", holderAddr),
      ...(holderAuth && holderAuth !== holderAddr ? hex("Khoá xác thực hiện hành (theo chuỗi)", holderAuth) : []),
    ] });

  const structCheck = mergeParts([
    { ok: vcs.length > 0, bad: "Bản trình bày không có văn bằng nào." },
    { ok: evs.length === vcs.length, bad: `Có ${vcs.length} văn bằng nhưng ${evs.length} bằng chứng.` },
  ], `Bản trình bày có ${vcs.length} văn bằng, mỗi văn bằng có một bằng chứng.`);
  add("integrity", "vp-structure", structCheck.passed, structCheck.detail);

  // DID người trình bày còn hoạt động (một lần cho cả bản trình bày)
  if (ADDR_RE.test(holderAddr)) {
    const t = triState(holderDidActive, "DID người trình bày đang hoạt động trên chuỗi.",
      "DID người trình bày không còn hoạt động trên chuỗi.", "Không đọc được chuỗi để kiểm DID người trình bày.");
    add("validity", "holder-did-active", t.passed, t.detail, { facts: hex("DID người giữ", holderDid) });
  } else {
    add("validity", "holder-did-active", false, "Không rút được địa chỉ từ DID người trình bày.");
  }

  // "Dành cho" và mã dùng một lần: chỉ để tham khảo (advisory), không vào kết luận. Chữ ký đã phủ cả hai;
  // bản chuyển tiếp vẫn đúng chữ ký nên đây chỉ là cảnh báo, không phải bằng chứng chống chuyển tiếp.
  if (vpHasProof) {
    const pr = vp.proof as Record<string, unknown>;
    const domain = typeof pr.domain === "string" && pr.domain !== "" ? pr.domain : "";
    const challenge = typeof pr.challenge === "string" && pr.challenge !== "" ? pr.challenge : "";
    if (domain !== "" && /^did:/.test(domain) && ctx?.verifierDid) {
      const same = domain.toLowerCase() === ctx.verifierDid.toLowerCase();
      add("validity", "vp-audience", same,
        same ? `Bản trình bày ghi dành cho ${domain}.` : `Bản trình bày ghi dành cho ${domain}, không phải DID của bạn.`,
        same ? { advisory: true } : { advisory: true, code: "audience-mismatch" });
    }
    if (challenge !== "" && ctx?.seenChallenges) {
      const seen = ctx.seenChallenges instanceof Map ? ctx.seenChallenges.get(challenge) : ctx.seenChallenges.has(challenge) ? 0 : undefined;
      const reused = seen !== undefined;
      add("validity", "vp-challenge-unused", !reused,
        reused
          ? `Mã này đã được xác minh trên thiết bị này${seen ? ` lúc ${new Date(seen).toISOString()}` : ""}.`
          : "Mã dùng một lần chưa từng thấy trên thiết bị này.",
        reused ? { advisory: true, code: "challenge-reused" } : { advisory: true });
    }
  }

  // Đang mở trả lời cho yêu cầu của chính bên xác minh: phép CHÍNH (khác hai phép tham khảo ở trên).
  if (ctx?.request) {
    // Chưa kiểm được khoá người trình bày với chuỗi thì phép này cũng chưa kiểm được, không phải là trả lời sai.
    const r = checkAnswer(vp, vpHasProof && holderCheck.passed !== false, ctx.request, now);
    if (r.passed && holderCheck.passed === null) add("validity", "request-answered", null, holderCheck.detail);
    else add("validity", "request-answered", r.passed, r.detail, r.passed ? {} : { code: "request-mismatch" });
  }

  // Bằng chứng GPA: chỉ kiểm khi đang mở trả lời cho yêu cầu của mình, và chỉ mốc yêu cầu hỏi (đỡ tính).
  const askedGpa = [...new Set((ctx?.request?.conditions ?? []).flatMap((c) => (c.field === "gpa" ? [c.value] : [])))];
  const gpaEntries: unknown[] = Array.isArray(vp[GPA_PROOFS_KEY]) ? (vp[GPA_PROOFS_KEY] as unknown[]) : [];
  const gpaProofsByVcId: Record<string, GpaClaim[]> = {};

  // ---------- từng văn bằng ----------
  for (let i = 0; i < vcs.length; i++) {
    const vc = vcs[i];
    const ev = evs[i];
    if (!isObj(vc) || !isObj(ev)) {
      add("integrity", "vc-structure", false, `Văn bằng thứ ${i + 1} hoặc bằng chứng của nó sai cấu trúc.`);
      continue;
    }
    const vcId = typeof vc.id === "string" ? vc.id : `#${i + 1}`;
    const ex = { vcId };
    const e = ev as unknown as SharePayload["evidence"][number];

    // integrity
    const idOk = e.vcId === vc.id && typeof vc.id === "string";
    let merkleOk = false;
    let contentHash = "";
    try {
      contentHash = sha3_256Hex(credentialContent(vc));
      merkleOk = verifyProof(leafOf(contentHash), e.merkleProof, e.merkleRoot);
    } catch {
      merkleOk = false;
    }
    const proofCheck = mergeParts([
      { ok: idOk, bad: "Mã văn bằng không trùng mã trong bằng chứng." },
      { ok: merkleOk, bad: "Bằng chứng Merkle không dẫn tới gốc: nội dung đã bị sửa." },
    ], "Nội dung khớp gốc Merkle đã neo.");
    add("integrity", "vc-merkle", proofCheck.passed, proofCheck.detail,
      { ...ex, facts: [
        ...hex("Mã văn bằng", vc.id), ...hex("Mã trong bằng chứng", e.vcId),
        ...hex("Mã băm nội dung (SHA3-256)", contentHash), ...hex("Gốc Merkle", e.merkleRoot),
        ...(Array.isArray(e.merkleProof) ? txt("Số tầng bằng chứng", e.merkleProof.length) : []),
      ] });

    // Các mục thuộc tính nằm ngoài phần băm và ký của văn bằng nên phải khớp danh sách băm đã ký (phép CHÍNH).
    const checkedSd = checkDisclosures(vc);
    // Giá trị mở cam kết là bí mật của người học: bản trình bày còn mang nó thì không nhận.
    const sd = Object.hasOwn(vc, OPENINGS_KEY)
      ? { ...checkedSd, problem: `Văn bằng gửi kèm giá trị mở cam kết (${OPENINGS_KEY}), thứ không được có trong bản trình bày.` }
      : checkedSd;
    // Cam kết lấy từ mục đã khớp băm; ngữ cảnh lấy từ YÊU CẦU của mình, không lấy từ bằng chứng.
    if (ctx?.request && typeof vc.id === "string") {
      const commit = sd.problem === null ? disclosedSubject(vc)[GPA_COMMIT] : undefined;
      for (const t of askedGpa) {
        const mine = gpaEntries.filter((x): x is GpaProofEntry => isObj(x) && x.vcId === vcId && isObj(x.proof) && x.proof.t === t);
        if (mine.length === 0) continue;
        const ok = mine.length === 1 && verifyGpaAtLeast(mine[0]!.proof,
          { commit, t, ctx: { contentHash, vcId, aud: ctx.request.aud, nonce: ctx.request.nonce } });
        (gpaProofsByVcId[vcId] ??= []).push({ t, ok });
      }
    }
    if (sd.selective || sd.problem) {
      add("integrity", "vc-disclosures", sd.problem === null,
        sd.problem ?? `Mọi thuộc tính được tiết lộ khớp băm đơn vị cấp đã ký; ${sd.hidden} thuộc tính không được tiết lộ.`,
        { ...ex, facts: sd.problem ? [] : [...txt("Số thuộc tính được tiết lộ", sd.disclosed), ...txt("Số thuộc tính không được tiết lộ", sd.hidden)] });
    }

    // issuer
    const issuerAddr = normAddr(e.issuerAddress);
    // Phạm vi để giao diện gộp: theo đơn vị cấp, theo lô (gốc Merkle + đơn vị).
    const exI = { ...ex, scope: "issuer" as const, scopeKey: issuerAddr };
    const exB = { ...ex, scope: "batch" as const, scopeKey: `${String(e.merkleRoot).toLowerCase()}|${issuerAddr}` };
    const vcHasProof = isObj(vc.proof) && vc.proof.type === "DataIntegrityProof";
    const sigWhy = issuerSignatureProblem(vc, e.issuerPublicKeyHex, e.proofValue);
    let keyAddr = "";
    try {
      keyAddr = normAddr(addressFromPublicKeyHex(e.issuerPublicKeyHex));
    } catch {
      keyAddr = "";
    }
    const vcIssuerAddr = didAddress(vc.issuer);
    // Khoá đơn vị cấp xét tại THỜI ĐIỂM NEO (họ có thể đã đổi khoá sau đó), theo khoá lúc neo mà gói gọn trả về.
    // Chưa có lịch sử: khoá phải suy ra địa chỉ. Có lịch sử: khoá phải đúng khoá lúc neo (chắc chắn hoặc "không chắc" + cảnh báo).
    // Gốc chưa neo thì không có mốc thời gian: địa chỉ suy từ khoá. Chuỗi không trả lời ⇒ null.
    const rb = rootOf(e.merkleRoot);
    const root = rb === null ? null : rb.batch;
    const keyHex = (k: unknown) => (typeof k === "string" ? k.toLowerCase().replace(/^0x/, "") : "");
    let keyOk: boolean | null;
    let keyUncertain = false;
    if (keyAddr === "" || issuerAddr !== vcIssuerAddr) keyOk = false;
    else if (rb === null) keyOk = null;
    else if (!rb.batch.exists) keyOk = keyAddr === issuerAddr;
    else if (!rb.issuerKeyHasHistory) {
      keyOk = keyAddr === issuerAddr;
      keyUncertain = keyOk && rb.issuerKeyStatus === 2;
      // Đổi khoá NGOÀI key_history (xoay auth key bằng framework) rồi neo: chuỗi trả (không lịch sử, status 2, khoá []).
      // Khoá ký không suy ra địa chỉ thì so với auth key HIỆN HÀNH của đơn vị (chỉ nhánh hiếm này, +1 lời gọi): khớp ⇒ đạt
      // kèm cảnh báo "issuer-key-uncertain"; lệch ⇒ không đạt; không đọc được ⇒ chưa kiểm được (null). Status 1 thì giữ: phải suy ra địa chỉ.
      if (!keyOk && rb.issuerKeyStatus === 2 && views.getIdentity) {
        const id = await safe(() => views.getIdentity!(issuerAddr));
        if (id?.sources) sources.add(id.sources);
        if (id === null || id.sources === "diverged") keyOk = null;
        else if (normAddr(id.authKey) === keyAddr) { keyOk = true; keyUncertain = true; }
      }
    } else {
      keyOk = rb.issuerKeyStatus !== 0 && keyHex(rb.issuerKey) !== "" && keyHex(rb.issuerKey) === keyHex(e.issuerPublicKeyHex);
      keyUncertain = keyOk && rb.issuerKeyStatus === 2;
    }
    const sigCheck = mergeParts([
      { ok: sigWhy === null, bad: sigWhy ? `Chữ ký đơn vị cấp không đạt: ${sigWhy}` : "Chữ ký đơn vị cấp không khớp nội dung văn bằng." },
      {
        ok: keyOk,
        bad: rb !== null && rb.batch.exists && rb.issuerKeyHasHistory && keyAddr === issuerAddr && issuerAddr === vcIssuerAddr
          ? "Khoá ký không phải khoá của đơn vị cấp tại thời điểm neo: đơn vị đã đổi khoá trước đó."
          : "Khoá đơn vị cấp không khớp địa chỉ trong bằng chứng hoặc văn bằng.",
        unknown: "Không đọc được chuỗi để kiểm khoá của đơn vị cấp tại thời điểm neo.",
      },
    ], keyAddr === issuerAddr ? "Chữ ký đúng và khoá khớp địa chỉ đơn vị cấp." : "Chữ ký đúng và khoá là khoá của đơn vị cấp tại thời điểm neo.");
    add("issuer", "issuer-signature", sigCheck.passed, sigCheck.detail,
      { ...ex, facts: [
        ...hex("Khoá công khai đơn vị cấp", e.issuerPublicKeyHex), ...txt("Thuật toán chữ ký", "Ed25519"),
        ...txt("Dạng chữ ký", vcHasProof ? DI_LABEL : LEGACY_LABEL),
        ...hex("Địa chỉ suy ra từ khoá", keyAddr), ...hex("Địa chỉ trong bằng chứng", issuerAddr),
        ...hex("Địa chỉ trong DID đơn vị cấp", vcIssuerAddr),
      ] });
    if (keyUncertain && sigCheck.passed) {
      add("issuer", "issuer-key-time", false,
        "Đơn vị cấp từng đổi khoá ngoài hệ thống nên không chắc khoá này còn dùng lúc neo. Gốc Merkle vẫn do đúng địa chỉ của đơn vị neo.",
        { ...exI, advisory: true, code: "issuer-key-uncertain" });
    }

    let anchoredByIssuer = false;
    if (root === null) {
      const d = "Không đọc được chuỗi để kiểm gốc Merkle.";
      add("issuer", "root-anchored", null, d, exB);
      add("issuer", "vc-type", null, d, ex);
    } else if (!root.exists) {
      add("issuer", "root-anchored", false, "Gốc Merkle không có trên chuỗi: văn bằng chưa từng được neo.", exB);
      add("issuer", "vc-type", false, "Không kiểm được vì gốc Merkle không có trên chuỗi.", ex);
    } else {
      const who = normAddr(root.issuer) === issuerAddr;
      anchoredByIssuer = who;
      add("issuer", "root-anchored", who,
        who ? "Gốc Merkle đã được đơn vị cấp neo trên chuỗi." : "Gốc Merkle do một địa chỉ khác neo, không phải đơn vị cấp ghi trong văn bằng.",
        { ...exB, facts: [
          ...hex("Gốc Merkle", e.merkleRoot), ...(root.count > 0 ? txt("Số văn bằng trong lô", root.count) : []),
          ...hex("Người neo (theo chuỗi)", normAddr(root.issuer)), ...time("Thời điểm neo", root.anchoredAt),
        ] });
      const types = Array.isArray(vc.type) ? vc.type : [];
      vcTypeByVcId[vcId] = Number(root.vcType);
      if (typeof root.anchoredAt === "number" && root.anchoredAt > 0) anchoredAtByVcId[vcId] = root.anchoredAt;
      const nameOk = types.includes(typeNameOf(Number(root.vcType)));
      const evOk = Number(e.vcType) === Number(root.vcType);
      const kindOk = nameOk && evOk;
      add("issuer", "vc-type", kindOk,
        kindOk ? "Loại văn bằng khớp loại đã khai khi neo."
          : !evOk ? "Loại văn bằng người giữ khai trong bằng chứng khác loại đã neo trên chuỗi."
            : "Loại văn bằng trong nội dung khác loại đã khai khi neo gốc.",
        { ...ex, facts: [
          ...txt("Loại đã neo (theo chuỗi)", maskLabel(Number(root.vcType))),
          ...(evOk ? [] : txt("Loại người giữ khai", maskLabel(Number(e.vcType)))),
        ] });
    }

    // Cửa sổ bất tín nhiệm tại thời điểm neo (phép CHÍNH), đọc từ gói gọn; chỉ khi gốc đã neo và có mốc thời gian.
    // Chuỗi không trả lời ⇒ phép Gốc/Loại ở trên đã là null, không thêm phép này.
    if (issuerAddr && rb !== null && rb.batch.exists && rb.batch.anchoredAt > 0) {
      const w = rb.validAtAnchor;
      add("issuer", "issuer-window", w,
        w ? "Thời điểm neo gốc Merkle không nằm trong cửa sổ bất tín nhiệm nào của đơn vị cấp."
          : "Gốc Merkle được neo trong một cửa sổ bất tín nhiệm của đơn vị cấp: đơn vị không được tin cậy lúc cấp.",
        { ...exB, ...(w ? {} : { code: "issuer-untrusted-window" }), facts: time("Thời điểm neo", rb.batch.anchoredAt) });
    }

    if (issuerAddr) {
      // Thông tin đơn vị chỉ có trong gói gọn khi gốc đã neo (do chính địa chỉ này neo): thiếu ⇒ không có gì để nói về họ.
      const bi = issuerOf.get(issuerAddr);
      const didActive = bi ? bi.didActive : rb === null ? null : false;
      const trusted = bi ? bi.active : rb === null ? null : false;
      // Đơn vị kế nhiệm (tham khảo): chỉ thêm dữ kiện, không ảnh hưởng kết luận.
      const succ = bi ? await getSuccessors(issuerAddr) : null;
      const t = bi || rb === null
        ? mergeParts([
          { ok: trusted, bad: "Đơn vị cấp đã bị tạm ngưng hoặc thu hồi quyền; văn bằng đã cấp trước đó vẫn có thể còn hiệu lực.", unknown: "Không đọc được chuỗi để kiểm đơn vị cấp." },
          { ok: didActive, bad: "DID đơn vị cấp không còn hoạt động trên chuỗi; văn bằng đã neo trước đó vẫn có thể hợp lệ.", unknown: "Không đọc được chuỗi để kiểm đơn vị cấp." },
        ], "Đơn vị cấp còn quyền và DID còn hoạt động.")
        : { passed: false as boolean | null, detail: "Không có thông tin đơn vị cấp trên chuỗi: gốc Merkle chưa neo hoặc do địa chỉ khác neo." };
      add("issuer", "issuer-trusted", t.passed, t.detail, {
        advisory: true, ...exI,
        ...(succ && succ.length > 0
          ? { facts: succ.map((s, k): CheckFact => ({ label: k === 0 ? "Đơn vị kế nhiệm" : "Kế nhiệm tiếp theo", value: s, kind: "hex" })) }
          : {}),
      });
      // Tên đơn vị: chỉ kiểm khi gốc do đúng địa chỉ này neo (khi đó gói gọn có thông tin đơn vị). Là phép tham khảo:
      // tên do chứng thư phê duyệt khai, không quyết định tính hợp lệ.
      if (anchoredByIssuer && typeof views.getApprovalDoc === "function") {
        const n = await checkIssuerName(issuerAddr);
        add("issuer", "issuer-name", n.passed, n.detail, { advisory: true, ...exI, facts: n.facts, ...(n.code ? { code: n.code } : {}) });
      }
    } else {
      add("issuer", "issuer-trusted", false, "Không rút được địa chỉ đơn vị cấp.", ex);
    }

    // validity
    if (root === null) {
      add("validity", "root-not-revoked", null, "Không đọc được chuỗi để kiểm gốc Merkle.", exB);
    } else {
      add("validity", "root-not-revoked", root.exists ? !root.revoked : false,
        !root.exists ? "Gốc Merkle không có trên chuỗi." : root.revoked ? "Gốc Merkle đã bị thu hồi: cả lô văn bằng mất hiệu lực." : "Gốc Merkle chưa bị thu hồi.",
        { ...exB, facts: root.exists && root.revoked ? time("Thời điểm thu hồi", root.revokedAt) : [] });
    }

    // Gốc Merkle bị tạm giữ (root_hold, từ gói gọn): phép CHÍNH. Chuỗi không trả lời ⇒ null;
    // gốc không có trên chuỗi thì phép khác đã báo, không thêm.
    if (root === null) {
      add("validity", "root-not-held", null, "Không đọc được chuỗi để kiểm tạm ngưng gốc Merkle.", exB);
    } else if (root.exists) {
      const reason = reasonLabel(root.heldReason);
      add("validity", "root-not-held", !root.held,
        root.held
          ? `Gốc Merkle đang bị tạm ngưng${root.heldAt > 0 ? ` từ ${new Date(root.heldAt * 1000).toISOString()}` : ""}, lý do: ${reason}.`
          : "Gốc Merkle không bị tạm ngưng.",
        { ...exB,
          ...(root.held ? { code: "root-held" } : {}),
          facts: root.held
            ? [...time("Thời điểm tạm ngưng", root.heldAt), ...hex("Người tạm ngưng (theo chuỗi)", normAddr(root.heldBy)), ...txt("Lý do", reason)]
            : [] });
    }

    const sIdx = Number(e.statusIndex);
    // Chỉ số phải nằm trong dải [start, start+count) của lô đã neo; thu hồi / tạm ngưng đọc từ lát bit của chính lô (bit sIdx-start).
    const inRange = root === null ? null : inBatch(root, sIdx);
    const st = root !== null && inRange ? bitsAt(root, sIdx) : null;
    const cs = Array.isArray(vc.credentialStatus) ? vc.credentialStatus : [];
    const idxOk = cs.length > 0 && cs.every((s) => isObj(s) && Number(s.statusListIndex) === Number(e.statusIndex));
    const idxCheck = mergeParts([
      { ok: inRange, bad: "Chỉ số trạng thái không thuộc lô đã neo.", unknown: "Không đọc được chuỗi để kiểm chỉ số trạng thái." },
      { ok: idxOk, bad: "Chỉ số trạng thái trong văn bằng khác bằng chứng, hoặc văn bằng thiếu thông tin trạng thái." },
    ], "Chỉ số trạng thái thuộc lô đã neo và khớp bằng chứng.");
    add("validity", "status-index", idxCheck.passed, idxCheck.detail,
      { ...ex, facts: [
        ...txt("Chỉ số trạng thái", Number.isInteger(sIdx) ? sIdx : undefined),
        ...(root !== null && root.exists && root.count > 0
          ? [...txt("Số chỉ số của lô (theo chuỗi)", root.count), ...txt("Dải chỉ số của lô", `${root.start}-${root.start + root.count - 1}`)]
          : []),
      ] });

    // Gốc chưa neo: các phép trên đã không đạt, không có lát bit để đọc nên không thêm hai phép dưới.
    if (root !== null && !root.exists) {
      // không thêm phép nào
    } else if (st === null) {
      const d = root !== null && inRange === false
        ? "Chỉ số trạng thái nằm ngoài lô đã neo nên không đọc được trạng thái."
        : "Không đọc được chuỗi để kiểm trạng thái văn bằng.";
      add("validity", "vc-not-revoked", null, d, ex);
      add("validity", "vc-not-suspended", null, d, ex);
    } else {
      add("validity", "vc-not-revoked", !st.revoked,
        st.revoked ? "Văn bằng đã bị thu hồi." : "Văn bằng chưa bị thu hồi.", ex);
      add("validity", "vc-not-suspended", !st.suspended,
        st.suspended ? "Văn bằng đang bị tạm ngưng." : "Văn bằng không bị tạm ngưng.", ex);
    }

    const from = typeof vc.validFrom === "string" ? Date.parse(vc.validFrom) : NaN;
    const fromOk = !Number.isNaN(from) && from <= now;
    let untilOk = true;
    if (vc.validUntil !== undefined) {
      const until = typeof vc.validUntil === "string" ? Date.parse(vc.validUntil) : NaN;
      untilOk = !Number.isNaN(until) && now < until;
    }
    const timeCheck = mergeParts([
      { ok: fromOk, bad: "Chưa tới ngày hiệu lực (hoặc ngày không hợp lệ)." },
      { ok: untilOk, bad: "Văn bằng đã hết hạn (hoặc ngày hết hạn không hợp lệ)." },
    ], "Văn bằng đang trong thời hạn hiệu lực.");
    // code giữ phân biệt hết hạn / chưa hiệu lực cho statusOf (hết hạn ưu tiên như trước).
    add("validity", "vc-dates", timeCheck.passed, timeCheck.detail,
      { ...ex, ...(!untilOk ? { code: "expired" } : !fromOk ? { code: "not-yet-valid" } : {}),
        facts: [...time("Bắt đầu hiệu lực", vc.validFrom), ...time("Hết hạn", vc.validUntil)] });

    const subj = isObj(vc.credentialSubject) ? vc.credentialSubject.id : undefined;
    const subjOk = typeof subj === "string" && subj === holderDid && subj !== vc.issuer;
    add("validity", "vc-subject", subjOk,
      subjOk ? "Chủ thể văn bằng chính là người trình bày và khác đơn vị cấp." : "Chủ thể văn bằng không phải người trình bày, hoặc trùng với đơn vị cấp.",
      { ...ex, facts: [...hex("DID chủ thể văn bằng", subj), ...hex("DID người trình bày", holderDid)] });
  }

  // Đối chiếu hai nút: phát theo từng văn bằng để lệch nhau thì không văn bằng nào được coi là thật (nội dung, trạng thái).
  if (sources.size > 0) {
    const ids = [...new Set(checks.flatMap((c) => (c.vcId !== undefined ? [c.vcId] : [])))];
    for (const vcId of ids.length > 0 ? ids : [undefined]) {
      const of = vcId === undefined ? {} : { vcId };
      if (sources.has("diverged")) {
        add("issuer", "chain-sources", null, "Hai nguồn lệch nhau: hai nút chuỗi trả dữ liệu khác nhau nên không dùng dữ liệu đó. Hãy thử lại sau.", of);
      } else if (sources.has("single")) {
        add("issuer", "chain-sources", true, "Chỉ đối chiếu được một nguồn: một trong hai nút chuỗi không trả lời.", { ...of, advisory: true, code: "single-source" });
      } else {
        add("issuer", "chain-sources", true, "Hai nguồn xác nhận: hai nút chuỗi trả cùng dữ liệu.", { ...of, advisory: true });
      }
    }
  }

  const core = checks.filter((c) => !c.advisory);
  const overallValid: boolean | null = core.some((c) => c.passed === false)
    ? false
    : core.some((c) => c.passed === null)
      ? null
      : true;
  // Nội dung chỉ được coi là xác thực khi bản trình bày nguyên vẹn (chữ ký và khoá người giữ, đủ bằng chứng,
  // cấu trúc) và văn bằng đó qua hết phép toàn vẹn + đơn vị cấp. Phép không gắn vcId ở nhóm toàn vẹn là của cả VP.
  const vpIntegrity = combine(core.filter((c) => c.group === "integrity" && c.vcId === undefined));
  const authenticByVcId: Record<string, boolean | null> = {};
  for (const id of new Set(core.filter((c) => c.vcId !== undefined).map((c) => c.vcId!))) {
    const own = combine(core.filter((c) => c.vcId === id && (c.group === "integrity" || c.group === "issuer")));
    authenticByVcId[id] = vpIntegrity === false || own === false ? false : vpIntegrity === null || own === null ? null : true;
  }
  // Trạng thái từng văn bằng: phép của chính nó + phép của cả bản trình bày (không vcId).
  const vpCore = core.filter((c) => c.vcId === undefined);
  const statusByVcId: Record<string, VcStatus> = {};
  for (const id of new Set(core.filter((c) => c.vcId !== undefined).map((c) => c.vcId!))) {
    statusByVcId[id] = statusOf(core.filter((c) => c.vcId === id), vpCore);
  }
  return { overallValid, checks, vcTypeByVcId, anchoredAtByVcId, authenticByVcId, issuerNameByAddress, statusByVcId, gpaProofsByVcId };
}

/**
 * Xác minh nhiều bản trình bày độc lập, dùng chung một ChainViews. Mục nào xong thì giao ngay qua onResult;
 * mục ném lỗi thì không onResult mà báo qua onError (không ảnh hưởng mục khác): bên gọi phải coi là "chưa kiểm
 * được", không bao giờ là đạt.
 */
export async function verifyMany(
  items: { id: string; payload: SharePayload }[],
  views: ChainViews,
  now: number,
  onResult?: (id: string, report: ClientReport) => void,
  onError?: (id: string, error: unknown) => void,
  /** Ngữ cảnh chung cho mọi mục (bên đang kiểm, mã đã thấy), như verifyPayload. */
  ctx?: Parameters<typeof verifyPayload>[3],
): Promise<void> {
  await Promise.all(items.map(async (it) => {
    let rep: ClientReport;
    try {
      rep = await verifyPayload(it.payload, views, now, ctx);
    } catch (e) {
      onError?.(it.id, e);
      return;
    }
    try { onResult?.(it.id, rep); } catch { /* lỗi của bên nhận kết quả không được làm hỏng mục khác */ }
  }));
}

// Cầu dao và suất đồng thời dùng chung CẢ MODULE (cho nút chính; nút phụ đối chiếu có trần và cầu dao riêng ở chain.ts): mỗi lần xác minh/làm mới dựng
// `chainViews()` mới nhưng cùng nhịp tới một nút, nên nếu mỗi instance tự giữ thì 429 ở trang này không cản trang khác.
// Tối đa 3 lời gọi view đồng thời (nút công khai giới hạn tần suất).
const MAX_INFLIGHT = 3;
let inflight = 0;
const waiting: Array<() => void> = [];
let chainDown = false; // mức mềm: vừa bị chặn (429/mạng), lời gọi đến sau vẫn dò một lần
let hardDownUntil = 0; // mức cứng: nút treo (lỗi chậm), không dò lại tới mốc này (performance.now)
const HARD_DOWN_MS = 15_000; // treo xong thì sau ngần này được dò lại: bộ nhớ module sống suốt phiên, không được kẹt vĩnh viễn
let tripEpoch = 0; // tăng mỗi lần cầu dao chuyển từ tắt sang bật
const hardDown = () => performance.now() < hardDownUntil;
const acquire = (): Promise<void> =>
  inflight < MAX_INFLIGHT ? (inflight++, Promise.resolve()) : new Promise<void>((ok) => waiting.push(ok));
const release = () => {
  const next = waiting.shift();
  if (next) next(); // chuyển nguyên suất cho người chờ
  else inflight--;
};
/** Đặt lại cầu dao (kiểm thử, hoặc người dùng bấm "Kiểm lại"): không đụng suất đồng thời đang chạy. */
export function resetChainBreaker(): void {
  chainDown = false;
  hardDownUntil = 0;
}

type ViewKey = "getVerifyBundleMulti" | "getBatchStatus" | "getKeyHistory" | "getIdentity" | "getRole" | "getSuccessor"
  | "hasActiveDid" | "getStatusList" | "multisigOwners";
/** Dấu nội bộ của `call`: fullnode đã trả lời DỨT KHOÁT (không phải lỗi hạ tầng) rằng điều được hỏi không tồn tại. */
const DEFINITE_NO: unknown[] = [];
/**
 * Lỗi thật của fullnode khi `multisig_account::owners` hỏi một địa chỉ không có tài nguyên multisig (ví đơn): HTTP 400, error_code
 * "invalid_input", MISSING_DATA, "Failed to borrow global resource from <đúng địa chỉ, 64 hex không 0x>", module multisig_account
 * (cùng bản dịch với backend-go/internal/chain/multisig.go, fixture tests/fixtures/multisig/40). Lỗi khác KHÔNG phải "ví đơn".
 */
const isNotMultisigError = (addr: string) => (e: unknown): boolean => {
  const x = e as { status?: unknown; detail?: unknown; message?: unknown } | null;
  const det = x?.detail;
  const d = isObj(det) ? det : null;
  const msg = typeof x?.message === "string" ? x.message : "";
  return x?.status === 400 && d?.error_code === "invalid_input" && msg.includes("major_status: MISSING_DATA")
    && msg.includes(`Failed to borrow global resource from ${addr.toLowerCase().replace(/^0x/, "")}"`)
    && msg.includes('Identifier("multisig_account")');
};
const sleep = (ms: number) => new Promise<void>((ok) => setTimeout(ok, ms));
const RETRY_WAIT_MS = [300, 700, 1500];
const FAST_FAIL_MS = 2000; // lỗi đến sau mốc này coi là nút treo, không thử lại
// Thử lại khi 429 (mã HTTP chain.ts gắn vào ChainError, hoặc thông điệp) và lỗi mạng; abort Move / 4xx khác / hết giờ thì không.
const retryable = (e: unknown): boolean => {
  // Mã HTTP do chain.ts gắn vào ChainError: 429 luôn thử lại, kể cả khi thông điệp không nhắc "429".
  if ((e as { status?: unknown } | null)?.status === 429) return true;
  const m = e instanceof Error ? e.message : String(e);
  return /429|too many|rate.?limit|Không kết nối được fullnode|failed to fetch|networkerror/i.test(m);
};
const call = async (pick: ViewKey, args: unknown[], definiteNo?: (e: unknown) => boolean, version?: string): Promise<unknown[] | null> => {
  try {
    const c = await import("./chain");
    if (!c.chainConfigured()) return null;
    const fn = c.VIEW[pick];
    for (let attempt = 0; ; attempt++) {
      if (hardDown()) return null; // nút treo: không xếp hàng vô ích
      const myEpoch = tripEpoch;
      await acquire();
      // Hai mức cầu dao: treo (cứng) thì mỗi lần dò tốn >= FAST_FAIL_MS nên không dò lại trong lúc đó;
      // lỗi nhanh (mềm) thì dò rẻ: chỉ bỏ lời gọi đã xếp hàng khi bật, lời gọi đến sau vẫn được thử.
      // Trả suất lại đúng một lần (chưa vào try/finally).
      if (hardDown() || (chainDown && tripEpoch !== myEpoch)) { release(); return null; }
      const t0 = performance.now(); // đồng hồ đơn điệu: giờ máy bị chỉnh không đổi phân loại nhanh/chậm
      try {
        const r = await c.view<unknown[]>(fn, args, version);
        chainDown = false; // nút đã trả lời: các lời gọi sau thử lại bình thường
        hardDownUntil = 0;
        return Array.isArray(r) ? r : null;
      } catch (e) {
        // Nút đã trả lời dứt khoát (vd. "không phải multisig"): không phải chuỗi hỏng, không thử lại, không bật cầu dao.
        if (definiteNo?.(e)) { chainDown = false; hardDownUntil = 0; return DEFINITE_NO; }
        // Chỉ thử lại lỗi đến NHANH (429, bị chặn CORS). Lỗi sau một lần treo lâu là nút không trả lời:
        // thử lại sẽ nhân thời gian chờ của người xác minh.
        const slow = performance.now() - t0 > FAST_FAIL_MS;
        const retry = retryable(e);
        // Cầu dao: một lời gọi hết lượt thử mà vẫn lỗi retryable, hoặc nút treo ⇒ chuỗi bị chặn.
        if (slow || (retry && attempt >= RETRY_WAIT_MS.length)) {
          if (!chainDown) tripEpoch++;
          chainDown = true;
          if (slow) hardDownUntil = performance.now() + HARD_DOWN_MS;
        }
        if (chainDown || !retry || attempt >= RETRY_WAIT_MS.length) return null;
      } finally {
        release();
      }
      await sleep(RETRY_WAIT_MS[attempt]! + Math.floor(Math.random() * 100));
      if (chainDown) return null; // lời gọi khác đã kết luận chuỗi bị chặn: không gọi thêm
    }
  } catch {
    return null;
  }
};

/** Dạng tất định để so hai câu trả lời đã phân tích: khoá sắp xếp, byte thành mảng số. */
const stable = (x: unknown): string => JSON.stringify(x, (_k, v: unknown) =>
  v instanceof Uint8Array ? Array.from(v) : isObj(v) ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, v[k]])) : v);
/** Hai nút chênh quá ngần này (giây) thì không đọc lại ở phiên bản cũ hơn: nút báo chậm sẽ che được việc thu hồi. */
const MAX_LEDGER_SKEW_S = 60;

/**
 * Một lượt đọc quyết định kết luận. Bật đối chiếu và có nút phụ thì hỏi song song cả hai; lệch nhau vì trễ khối là bình
 * thường nên hỏi lại cả hai ở CÙNG phiên bản sổ cái (bản nhỏ hơn). Một nút im lặng ⇒ dùng nút kia. Không bật ⇒ đúng một
 * lời gọi như thường, không gắn `sources`.
 */
const readChecked = async <T extends object>(
  cross: boolean, pick: ViewKey, args: unknown[], parse: (r: unknown[]) => T | null,
): Promise<(T & { sources?: ChainSources }) | null> => {
  const read = (r: unknown[] | null) => (r === null ? null : parse(r));
  const c = cross ? await import("./chain").catch(() => null) : null;
  if (!c || !c.secondaryEnabled() || !c.chainConfigured()) return read(await call(pick, args));
  const both = (version?: string) => Promise.all([
    call(pick, args, undefined, version).then(read),
    c.secondaryView(c.VIEW[pick], args, version).then(read),
  ]);
  const [a, b] = await both();
  if (a === null || b === null) {
    const one = a ?? b;
    return one === null ? null : { ...one, sources: "single" };
  }
  if (stable(a) === stable(b)) return { ...a, sources: "two" };
  const [ha, hb] = await Promise.all([c.ledgerHead(), c.secondaryLedgerHead()]);
  if (ha && hb && Math.abs(ha.timestamp - hb.timestamp) <= MAX_LEDGER_SKEW_S) {
    const [a2, b2] = await both(BigInt(ha.version) < BigInt(hb.version) ? ha.version : hb.version);
    if (a2 !== null && b2 !== null && stable(a2) === stable(b2)) return { ...a2, sources: "two" };
  }
  return { ...a, sources: "diverged" };
};

/** u64/u8 của view: chuỗi số hoặc số nguyên không âm; sai dạng ⇒ null. */
const uint = (x: unknown): number | null =>
  (typeof x === "string" || typeof x === "number") && /^\d+$/.test(String(x)) ? Number(x) : null;
const hexBytes = (x: unknown): Uint8Array | null => {
  if (typeof x !== "string" || !/^0x([0-9a-fA-F]{2})*$/.test(x)) return null;
  const out = new Uint8Array((x.length - 2) / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(x.slice(2 + i * 2, 4 + i * 2), 16);
  return out;
};
const AUTH_RE = /^0x[0-9a-f]{64}$/i;
/** Địa chỉ trả về của view (0x0 = không có) ⇒ chuẩn hoá; "" khi là địa chỉ 0. */
const optAddr = (x: unknown): string => {
  const a = normAddr(x);
  return /^0x0*$/.test(a) ? "" : a;
};

/** Lát bit phải đúng ceil(count/8) byte; sai ⇒ null (không đọc được). */
const parseBits = (x: unknown, count: number): Uint8Array | null => {
  const b = hexBytes(x);
  return b !== null && b.length === Math.ceil(count / 8) ? b : null;
};
const parseBatch = (b: unknown): BatchStatus | null => {
  // Sai dạng bất kỳ trường nào ⇒ null (không đạt), không đoán.
  if (!isObj(b) || typeof b.exists !== "boolean" || typeof b.revoked !== "boolean" || typeof b.held !== "boolean") return null;
  const n = {
    vcType: uint(b.vc_type), start: uint(b.start), count: uint(b.count), anchoredAt: uint(b.anchored_at),
    revokedAt: uint(b.revoked_at), reasonCode: uint(b.reason_code), heldAt: uint(b.held_at), heldReason: uint(b.held_reason),
  };
  if (Object.values(n).some((v) => v === null) || typeof b.issuer !== "string" || typeof b.revoked_by !== "string" || typeof b.held_by !== "string") return null;
  const count = n.count!;
  return {
    exists: b.exists, issuer: b.issuer, vcType: n.vcType!, start: n.start!, count, anchoredAt: n.anchoredAt!,
    revoked: b.revoked, revokedAt: n.revokedAt!, revokedBy: b.revoked_by, reasonCode: n.reasonCode!,
    held: b.held, heldBy: b.held_by, heldAt: n.heldAt!, heldReason: n.heldReason!,
    revokedBits: parseBits(b.revoked_bits, count), suspendedBits: parseBits(b.suspended_bits, count),
  };
};
const parseRootBundle = (x: unknown): RootBundle | null => {
  if (!isObj(x) || typeof x.valid_at_anchor !== "boolean" || typeof x.issuer_key_has_history !== "boolean") return null;
  const batch = parseBatch(x.batch);
  const st = uint(x.issuer_key_status);
  // u64::MAX (không có cửa sổ) vượt số an toàn của JS: giữ dạng chuỗi.
  const wi = (typeof x.window_index === "string" || typeof x.window_index === "number") && /^\d+$/.test(String(x.window_index))
    ? String(x.window_index) : null;
  if (!batch || wi === null || (st !== 0 && st !== 1 && st !== 2) || hexBytes(x.issuer_key) === null) return null;
  return {
    batch, validAtAnchor: x.valid_at_anchor, windowIndex: wi,
    issuerKeyHasHistory: x.issuer_key_has_history, issuerKeyStatus: st, issuerKey: String(x.issuer_key).toLowerCase(),
  };
};
const parseIssuerBundle = (x: unknown): IssuerBundleInfo | null => {
  if (!isObj(x) || typeof x.did_active !== "boolean" || typeof x.role_exists !== "boolean" || typeof x.active !== "boolean") return null;
  const n = { roleStatus: uint(x.role_status), vcTypeMask: uint(x.vc_type_mask), expiresAt: uint(x.expires_at) };
  if (Object.values(n).some((v) => v === null) || typeof x.issuer !== "string" || typeof x.approved_by !== "string"
    || typeof x.parent !== "string" || typeof x.successor !== "string" || !Array.isArray(x.windows)
    || hexBytes(x.delegation_vc_cid) === null || hexBytes(x.delegation_vc_hash) === null) return null;
  let cid: string | null;
  try {
    cid = new TextDecoder("utf-8", { fatal: true }).decode(hexToBytes(String(x.delegation_vc_cid)));
  } catch {
    cid = null;
  }
  const h = String(x.delegation_vc_hash).toLowerCase();
  return {
    issuer: normAddr(x.issuer), didActive: x.did_active, roleExists: x.role_exists, active: x.active,
    roleStatus: n.roleStatus!, vcTypeMask: n.vcTypeMask!, expiresAt: n.expiresAt!,
    approvedBy: normAddr(x.approved_by), parent: optAddr(x.parent), delegationCid: cid, delegationHash: h === "0x" ? "" : h,
    windowCount: x.windows.length, successor: optAddr(x.successor),
  };
};
const parseBundle = (w: unknown): VerifyBundleMulti | null => {
  if (!isObj(w) || typeof w.holder_did_active !== "boolean" || !Array.isArray(w.roots) || !Array.isArray(w.issuers)) return null;
  const state = uint(w.holder_key_state);
  if (state === null || typeof w.holder_auth_key !== "string" || !AUTH_RE.test(w.holder_auth_key)) return null;
  const roots: RootBundle[] = [];
  for (const x of w.roots) { const r = parseRootBundle(x); if (r === null) return null; roots.push(r); }
  const issuers: IssuerBundleInfo[] = [];
  for (const x of w.issuers) { const r = parseIssuerBundle(x); if (r === null) return null; issuers.push(r); }
  return { holderDidActive: w.holder_did_active, holderKeyState: state, holderAuthKey: w.holder_auth_key.toLowerCase(), roots, issuers };
};

/**
 * Bọc `view()` của chain.ts. Không cấu hình chuỗi hoặc lỗi mạng ⇒ null, không ném.
 * `crossCheck`: đối chiếu gói gọn và khoá đơn vị cấp với nút phụ (bên XÁC MINH bật; nhận văn bằng và các trang khác không).
 */
export function chainViews(opts: { crossCheck?: boolean } = {}): Required<ChainViews> {
  const cross = opts.crossCheck === true;
  // Gom theo khoá trong một instance: các lời gọi song song cùng đối số dùng chung một Promise.
  const listMemo = new Map<string, Promise<Uint8Array | null>>();
  const didMemo = new Map<string, Promise<boolean | null>>();
  const docMemo = new Map<string, Promise<Awaited<ReturnType<NonNullable<ChainViews["getApprovalDoc"]>>>>>();
  const keyMemo = new Map<string, Promise<string | null>>();
  const ownersMemo = new Map<string, Promise<string[] | "single" | null>>();
  const hashArgsOf = async (roots: string[]) => { const { hashArg } = await import("./chain"); return roots.map((r) => hashArg(r)); };
  const historyMemo = new Map<string, Promise<string[] | null>>();
  const bundleMemo = new Map<string, Promise<VerifyBundleMulti | null>>();
  const batchMemo = new Map<string, Promise<BatchStatus[] | null>>();
  const identityMemo = new Map<string, Promise<IdentityInfo | null>>();
  const roleMemo = new Map<string, Promise<RoleInfo | null>>();
  const succMemo = new Map<string, Promise<string | null>>();
  const memo = <T,>(m: Map<string, Promise<T | null>>, k: string, make: () => Promise<T | null>): Promise<T | null> => {
    let v = m.get(k);
    if (!v) {
      v = make();
      m.set(k, v);
      const mine = v;
      void mine.then((x) => { if (x === null && m.get(k) === mine) m.delete(k); }); // không đệm null: lần sau thử lại
    }
    return v;
  };
  return {
    getBundleMulti(holder, roots) {
      // Vượt giới hạn thì chuỗi abort 4005: bên gọi phải chia cụm (BUNDLE_CHUNK), ở đây không chia hộ để số lời gọi đo được.
      return memo(bundleMemo, `${holder.toLowerCase()}|${roots.join(",")}`, async () => {
        let args: string[];
        try {
          args = await hashArgsOf(roots);
        } catch {
          return null;
        }
        return readChecked(cross, "getVerifyBundleMulti", [holder, args], (r) => {
          const b = parseBundle(r[0]);
          return b !== null && b.roots.length === roots.length ? b : null;
        });
      });
    },
    getBatchStatus(roots) {
      return memo(batchMemo, roots.join(","), async () => {
        let args: string[];
        try {
          args = await hashArgsOf(roots);
        } catch {
          return null;
        }
        const r = await call("getBatchStatus", [args]);
        if (r === null || !Array.isArray(r[0]) || r[0].length !== roots.length) return null;
        const out: BatchStatus[] = [];
        for (const x of r[0] as unknown[]) { const b = parseBatch(x); if (b === null) return null; out.push(b); }
        return out;
      });
    },
    getStatusList(issuer, purpose) {
      const k = issuer.toLowerCase() + ":" + purpose;
      let v = listMemo.get(k);
      if (!v) {
        v = (async () => {
          // purpose là u8 của view: gửi dạng số (bài học #17).
          const r = await call("getStatusList", [issuer, purpose]);
          if (!r || typeof r[0] !== "string") return null;
          const h = r[0].replace(/^0x/, "");
          if (h.length !== 32768 || !/^[0-9a-fA-F]+$/.test(h)) return null;
          const out = new Uint8Array(16384);
          for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
          return out;
        })();
        listMemo.set(k, v);
        void v.then((x) => { if (x === null && listMemo.get(k) === v) listMemo.delete(k); });
      }
      return v;
    },
    hasActiveDid(address) {
      const k = address.toLowerCase();
      let v = didMemo.get(k);
      if (!v) {
        v = (async () => {
          const r = await call("hasActiveDid", [address]);
          return r && typeof r[0] === "boolean" ? r[0] : null;
        })();
        didMemo.set(k, v);
        void v.then((x) => { if (x === null && didMemo.get(k) === v) didMemo.delete(k); });
      }
      return v;
    },
    getIdentity(address) {
      return memo(identityMemo, address.toLowerCase(), () => readChecked(cross, "getIdentity", [address], (r) => {
        const w = r[0];
        if (!isObj(w) || typeof w.did_active !== "boolean" || typeof w.issuer_active !== "boolean"
          || typeof w.auth_key !== "string" || !AUTH_RE.test(w.auth_key)) return null;
        return { didActive: w.did_active, issuerActive: w.issuer_active, authKey: w.auth_key.toLowerCase() };
      }));
    },
    getIssuerInfo(address) {
      // Chưa có vai trò ⇒ chuỗi abort 2006: cũng null (bên gọi chỉ hỏi khi đã biết đơn vị đang hoạt động).
      return memo(roleMemo, address.toLowerCase(), async () => {
        const r = await call("getRole", [address]);
        const w = r?.[0];
        if (!isObj(w)) return null;
        const n = { mask: uint(w.vc_type_mask), exp: uint(w.expires_at) };
        if (n.mask === null || n.exp === null || typeof w.approved_by !== "string" || typeof w.status !== "number"
          || hexBytes(w.delegation_vc_cid) === null || hexBytes(w.delegation_vc_hash) === null) return null;
        let cid: string;
        try {
          cid = new TextDecoder("utf-8", { fatal: true }).decode(hexToBytes(String(w.delegation_vc_cid)));
        } catch {
          return null;
        }
        const h = String(w.delegation_vc_hash).toLowerCase();
        return { approvedBy: normAddr(w.approved_by), vcTypeMask: n.mask, cid, hash: h === "0x" ? "" : h, expiresAt: n.exp, status: w.status };
      });
    },
    getKeyHistory(address) {
      return memo(historyMemo, address.toLowerCase(), async () => {
        const r = await call("getKeyHistory", [address]);
        if (r === null) return null;
        const rows: unknown[] | null = Array.isArray(r[0]) ? r[0] : null;
        const keys = rows?.map((p) => (isObj(p) && typeof p.public_key === "string" && /^0x[0-9a-f]{64}$/i.test(p.public_key) ? p.public_key.toLowerCase() : ""));
        return keys && keys.every((k) => k !== "") ? keys : null;
      });
    },
    getMultisigOwners(address) {
      const a = normAddr(address);
      return memo(ownersMemo, a, async () => {
        const r = await call("multisigOwners", [a], isNotMultisigError(a));
        if (r === null) return null;
        if (r === DEFINITE_NO) return "single" as const;
        const o = r[0];
        // Danh sách rỗng hay phần tử sai dạng không xác nhận được hội đồng ⇒ không đọc được (không bao giờ thành "đạt").
        return Array.isArray(o) && o.length > 0 && o.every((x) => typeof x === "string") ? o.map((x) => normAddr(x)) : null;
      });
    },
    getSuccessor(issuer) {
      return memo(succMemo, issuer.toLowerCase(), async () => {
        const r = await call("getSuccessor", [issuer]);
        return r && typeof r[0] === "string" ? optAddr(r[0]) : null;
      });
    },
    getApprovalDoc(cid) {
      let v = docMemo.get(cid);
      if (!v) {
        v = (async () => {
          try {
            const { api } = await import("./api");
            const d = await api.getAnonymous<unknown>("/approvals/" + encodeURIComponent(cid));
            return isObj(d) ? { doc: d } : null;
          } catch (e) {
            return (e as { status?: unknown } | null)?.status === 404 ? { missing: true as const } : null;
          }
        })();
        docMemo.set(cid, v);
        void v.then((x) => { if (x === null && docMemo.get(cid) === v) docMemo.delete(cid); });
      }
      return v;
    },
    getDidKey(address) {
      const k = address.toLowerCase();
      let v = keyMemo.get(k);
      if (!v) {
        v = (async () => {
          try {
            const { api } = await import("./api");
            const d = await api.getAnonymous<{ document?: unknown }>("/did/by-address/" + encodeURIComponent(address));
            const vms = isObj(d?.document) ? d.document.verificationMethod : undefined;
            return Array.isArray(vms) ? keyFromVerificationMethod(vms[0]) : null;
          } catch {
            return null;
          }
        })();
        keyMemo.set(k, v);
        void v.then((x) => { if (x === null && keyMemo.get(k) === v) keyMemo.delete(k); });
      }
      return v;
    },
  };
}
