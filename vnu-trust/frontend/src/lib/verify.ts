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
import { checkDisclosures, credentialContent, stripDisclosures } from "./selectiveDisclosure";
import { leafOf, verifyProof } from "./merkle";
import { approvalDocProblem, approverPastKeys, keyFromVerificationMethod } from "./didProfile";
import { approvalNameOf } from "./approvalVc";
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
    verifiableCredential: items.map((x) => x.plain),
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
  return isMissing(past) ? [directoryKey] : [...new Set([directoryKey.toLowerCase(), ...past])];
}

/**
 * "Gói trên chuỗi chưa có hàm/module này" (chưa nâng cấp): khác lỗi mạng (null). Bộ xác minh gặp nó thì rơi về
 * đường cũ (phép lẻ) hoặc không thêm phép mới; KHÔNG bao giờ coi là "chuỗi không trả lời".
 */
export interface ChainMissing { missing: true }

/** Ảnh chụp đơn vị cấp (verifier_view::get_issuer_snapshot): thay hasActiveDid + isActiveIssuer + getInfo + 3 dải bit. */
export interface IssuerSnapshot {
  didActive: boolean;
  roleExists: boolean;
  /** Đang cấp được ngay lúc này (authority::is_active_issuer). */
  active: boolean;
  /** Như getIssuerInfo; null khi chưa có vai trò hoặc chứng thư không giải mã được. */
  info: { approvedBy: string; vcTypeMask: number; cid: string; hash: string; expiresAt: number; status: number } | null;
  /** Dải bit (16384 byte); null khi sai độ dài, coi như không đọc được (như getStatusList). */
  used: Uint8Array | null;
  revoked: Uint8Array | null;
  suspended: Uint8Array | null;
}

/** Ảnh chụp lô (verifier_view::get_batch_snapshot): thay getRoot + getRootIndices, kèm cờ tạm giữ gốc. */
export interface BatchSnapshot {
  exists: boolean; issuer: string; vcType: number; count: number; anchoredAt: number;
  revoked: boolean; revokedAt: number;
  /** null khi sai dạng, coi như không đọc được (như getRootIndices). */
  indices: number[] | null;
  held: boolean; heldBy: string; heldAt: number; heldReason: number;
}

/** Gói gọn cho bên xác minh (verifier_view::get_verify_bundle): thay snapshot đơn vị + snapshot lô + hasActiveDid(người giữ) + issuerValidAt + getSuccessor. */
export interface VerifyBundle {
  issuer: IssuerSnapshot;
  batch: BatchSnapshot;
  holderDidActive: boolean;
  /** Cửa sổ bất tín nhiệm tại thời điểm neo: true = KHÔNG nằm trong cửa sổ; gốc chưa neo ⇒ true (không dùng). */
  validAtAnchor: boolean;
  /** u64 dạng chuỗi (gốc chưa neo hoặc không khớp: 18446744073709551615). */
  windowIndex: string;
  /** Đơn vị kế nhiệm bước đầu; "" nếu không có. */
  successor: string;
  /**
   * Hai trường khoá (get_verify_bundle_with_keys); không có = gói chưa có đổi khoá, địa chỉ luôn suy từ khoá.
   * issuerKeyStatus: khoá đơn vị cấp hỏi kèm có phải khoá của họ lúc neo: 0 không, 1 có, 2 không chắc (đã đổi khoá ngoài hệ thống).
   */
  issuerKeyStatus?: 0 | 1 | 2;
  /** Khoá xác thực hiện hành của người giữ = SHA3-256(khoá đang dùng ‖ 0x00). */
  holderAuthKey?: string;
}

export interface ChainViews {
  /** Gói gọn theo (đơn vị cấp khai trong bằng chứng, người giữ, gốc); { missing } ⇒ gói chưa có, dùng đường cũ; null ⇒ không đọc được. `issuerKey`: khoá đơn vị cấp cần hỏi kèm. Tuỳ chọn. */
  getVerifyBundle?(issuer: string, holder: string, root: string, issuerKey?: string): Promise<VerifyBundle | ChainMissing | null>;
  /** Mọi khoá (hex thường) một địa chỉ từng dùng theo key_history; [] = chưa đổi lần nào; { missing } ⇒ gói chưa có; null ⇒ không đọc được. Tuỳ chọn. */
  getKeyHistory?(address: string): Promise<string[] | ChainMissing | null>;
  /** Ảnh chụp đơn vị cấp; { missing } ⇒ gói chưa có, dùng các phép lẻ; null ⇒ không đọc được. Tuỳ chọn. */
  getIssuerSnapshot?(issuer: string): Promise<IssuerSnapshot | ChainMissing | null>;
  /** Ảnh chụp lô theo gốc Merkle; { missing } ⇒ dùng getRoot + getRootIndices; null ⇒ không đọc được. Tuỳ chọn. */
  getBatchSnapshot?(root: string): Promise<BatchSnapshot | ChainMissing | null>;
  /** trust_window::issuer_valid_at: true = thời điểm `t` KHÔNG nằm trong cửa sổ bất tín nhiệm. { missing } ⇒ không có phép này. Tuỳ chọn. */
  issuerValidAt?(issuer: string, t: number): Promise<boolean | ChainMissing | null>;
  /** trust_window::get_successor: địa chỉ kế nhiệm, "" nếu không có. { missing } ⇒ không có. Tuỳ chọn. */
  getSuccessor?(issuer: string): Promise<string | ChainMissing | null>;
  getRoot(root: string): Promise<{
    exists: boolean; issuer: string; vcType: number; revoked: boolean; anchoredAt?: number;
    /** Số văn bằng trong lô và thời điểm thu hồi gốc (giây Unix, 0 = chưa); cùng lời gọi get_root, chỉ để hiển thị. */
    count?: number; revokedAt?: number;
  } | null>;
  /** Cả dải bit trạng thái (16384 byte) của đơn vị cấp; purpose 0 thu hồi, 1 tạm ngưng, 2 đã dùng. */
  getStatusList(issuer: string, purpose: 0 | 1 | 2): Promise<Uint8Array | null>;
  hasActiveDid(address: string): Promise<boolean | null>;
  isActiveIssuer(address: string): Promise<boolean | null>;
  /** Mọi chỉ số trạng thái của một lô đã neo (vc_anchor::get_root_indices); gốc chưa neo ⇒ []; không đọc được ⇒ null. Đối số chỉ có gốc. */
  getRootIndices(root: string): Promise<number[] | null>;
  /** authority::get_info của một địa chỉ (phê duyệt đơn vị cấp); không đọc được ⇒ null. Tuỳ chọn: thiếu thì bỏ phép kiểm tên. */
  getIssuerInfo?(address: string): Promise<{
    approvedBy: string; vcTypeMask: number; cid: string; hash: string; expiresAt: number; status: number;
  } | null>;
  /** Chứng thư phê duyệt (GET /api/approvals/{cid}); 404 ⇒ { missing: true }; lỗi khác ⇒ null. Tuỳ chọn. */
  getApprovalDoc?(cid: string): Promise<{ doc: Record<string, unknown> } | { missing: true } | null>;
  /** Khoá công khai (hex) trong DID Document của một địa chỉ (GET /api/did/by-address); không lấy được ⇒ null. Tuỳ chọn: thiếu thì chứng thư dạng VC mới ở trạng thái "chưa kiểm được". */
  getDidKey?(address: string): Promise<string | null>;
}

export type CheckGroup = "integrity" | "issuer" | "validity";
/**
 * Một dữ kiện chi tiết của phép kiểm, CHỈ để hiển thị (không ảnh hưởng kết luận). Lấy từ dữ liệu đã có trong
 * lượt xác minh, không gọi thêm chuỗi. `kind`: hex = chuỗi khoá/địa chỉ/băm; time = ngày giờ ISO.
 */
export interface CheckFact { label: string; value: string; kind?: "hex" | "time" }
export interface ClientCheck {
  group: CheckGroup;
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
export interface VcStatus { state: VcState; label: string; reason: string }
export interface ClientReport {
  overallValid: boolean | null;
  checks: ClientCheck[];
  /** Loại văn bằng lấy từ CHUỖI (root.vcType), không phải từ bằng chứng do người giữ tự khai. */
  vcTypeByVcId: Record<string, number>;
  /** Thời điểm neo (giây Unix, từ chuỗi) theo vcId; chỉ để hiển thị, không ảnh hưởng kết luận. */
  anchoredAtByVcId?: Record<string, number>;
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
  const res = (state: VcState, label: string, c?: ClientCheck): VcStatus => ({ state, label, reason: c?.detail ?? "" });
  const named = (n: string, p: boolean) => (c: ClientCheck) => c.name === n && c.passed === p;

  let c = pick((x) => x.group === "integrity" && x.passed === false);
  if (c) return res("tampered", "Bị sửa hoặc bằng chứng sai", c);
  c = ownC.find((x) => x.group === "issuer" && x.passed === false);
  // Neo trong cửa sổ bất tín nhiệm: cùng trạng thái "unauthorized", nhãn nói rõ lý do.
  if (c) return res("unauthorized", c.code === "issuer-untrusted-window" ? "Đơn vị cấp không được tin cậy khi cấp" : "Không do đơn vị có quyền cấp", c);
  c = pick((x) => (x.group === "integrity" || x.group === "issuer") && x.passed === null);
  if (c) return res("unknown", "Chưa kiểm được với chuỗi", c);
  c = pick(named("Văn bằng cấp cho đúng người giữ", false));
  if (c) return res("wrong-holder", "Không cấp cho người trình bày", c);
  c = pick((x) => x.passed === false && (x.name === "Văn bằng chưa bị thu hồi" || x.name === "Gốc Merkle chưa bị thu hồi"));
  if (c) return res("revoked", "Đã bị thu hồi", c);
  c = pick(named("Văn bằng không bị tạm ngưng", false));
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
const isMissing = (x: unknown): x is ChainMissing => isObj(x) && x.missing === true;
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

/**
 * Đọc trạng thái (đã dùng / thu hồi / tạm ngưng) của một chỉ số bằng CẢ dải bit của đơn vị cấp
 * (không đọc theo chỉ số, nên fullnode không biết chỉ số nào đang được kiểm). Mỗi (đơn vị cấp, purpose)
 * chỉ một lời gọi trong đời reader. Bất kỳ dải nào không đọc được, hoặc chỉ số ngoài [0,131071] ⇒ null.
 */
const MAX_STATUS_INDEX = 131071;
const bitAt = (b: Uint8Array, i: number): boolean => (b[i >> 3]! & (0x80 >> (i & 7))) !== 0;
/** Trạng thái của một chỉ số từ ba dải bit (dùng chung cho đường cũ và ảnh chụp); thiếu dải hoặc chỉ số sai ⇒ null. */
function statusFromLists(
  lRev: Uint8Array | null, lSus: Uint8Array | null, lUsed: Uint8Array | null, index: number,
): { used: boolean; revoked: boolean; suspended: boolean } | null {
  const idxValid = Number.isInteger(index) && index >= 0 && index <= MAX_STATUS_INDEX;
  return lRev && lSus && lUsed && idxValid && lRev.length > index >> 3 && lSus.length > index >> 3 && lUsed.length > index >> 3
    ? { used: bitAt(lUsed, index), revoked: bitAt(lRev, index), suspended: bitAt(lSus, index) }
    : null;
}

export function statusReader(
  views: ChainViews,
): (issuer: string, index: number) => Promise<{ used: boolean; revoked: boolean; suspended: boolean } | null> {
  const listCache = new Map<string, Promise<Uint8Array | null>>();
  const getList = (a: string, purpose: 0 | 1 | 2) => {
    const k = `${a.toLowerCase()}|${purpose}`;
    let v = listCache.get(k);
    if (!v) listCache.set(k, (v = views.getStatusList(a, purpose).catch(() => null)));
    return v;
  };
  return async (issuer, index) => {
    const [lRev, lSus, lUsed] = await Promise.all([getList(issuer, 0), getList(issuer, 1), getList(issuer, 2)]);
    return statusFromLists(lRev, lSus, lUsed, index);
  };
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
    name: string,
    passed: boolean | null,
    detail: string,
    extra?: { advisory?: boolean; vcId?: string; facts?: CheckFact[]; scope?: CheckScope; scopeKey?: string; code?: string },
  ) => {
    const { scope, scopeKey, ...rest } = extra ?? {};
    // Mặc định: có vcId ⇒ credential, không ⇒ presentation; phép issuer/batch truyền tường minh.
    checks.push({
      group, name, passed, detail, ...rest,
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
  const rootCache = new Map<string, Promise<Awaited<ReturnType<ChainViews["getRoot"]>>>>();
  const indicesCache = new Map<string, Promise<number[] | null>>();
  const didCache = new Map<string, Promise<boolean | null>>();
  const issuerCache = new Map<string, Promise<boolean | null>>();
  const safe = <T>(f: () => Promise<T | null>): Promise<T | null> => f().catch(() => null);
  // Ảnh chụp (nếu ChainViews có): 1 lời gọi/đơn vị và 1 lời gọi/lô thay cho các phép lẻ. "legacy" = không có hoặc gói
  // chưa có hàm ⇒ dùng đường cũ y như trước; null = chuỗi không trả lời ⇒ mọi giá trị suy ra là null (như đường cũ).
  const issuerSnapCache = new Map<string, Promise<IssuerSnapshot | null | "legacy">>();
  const batchSnapCache = new Map<string, Promise<BatchSnapshot | null | "legacy">>();
  const getIssuerSnap = (a: string) => {
    let v = issuerSnapCache.get(a);
    if (!v) {
      issuerSnapCache.set(a, (v = (async () => {
        if (typeof views.getIssuerSnapshot !== "function") return "legacy" as const;
        const r = await safe(async () => views.getIssuerSnapshot!(a));
        if (r === null) return null;
        return isMissing(r) ? ("legacy" as const) : r;
      })()));
    }
    return v;
  };
  const getBatchSnap = (r: string) => {
    const k = r.toLowerCase();
    let v = batchSnapCache.get(k);
    if (!v) {
      batchSnapCache.set(k, (v = (async () => {
        if (typeof views.getBatchSnapshot !== "function") return "legacy" as const;
        const b = await safe(async () => views.getBatchSnapshot!(r));
        if (b === null) return null;
        return isMissing(b) ? ("legacy" as const) : b;
      })()));
    }
    return v;
  };
  const getRoot = (r: string) => {
    let v = rootCache.get(r);
    if (!v) {
      rootCache.set(r, (v = safe(async () => {
        const b = await getBatchSnap(r);
        if (b === "legacy") return views.getRoot(r);
        return b === null ? null : {
          exists: b.exists, issuer: b.issuer, vcType: b.vcType, revoked: b.revoked, anchoredAt: b.anchoredAt,
          count: b.count, revokedAt: b.revokedAt,
        };
      })));
    }
    return v;
  };
  const getIndices = (r: string) => {
    let v = indicesCache.get(r);
    if (!v) {
      indicesCache.set(r, (v = safe(async () => {
        const b = await getBatchSnap(r);
        return b === "legacy" ? views.getRootIndices(r) : b === null ? null : b.indices;
      })));
    }
    return v;
  };
  const hasDid = (a: string) => {
    let v = didCache.get(a);
    if (!v) didCache.set(a, (v = safe(() => views.hasActiveDid(a))));
    return v;
  };
  const isIssuer = (a: string) => {
    let v = issuerCache.get(a);
    if (!v) issuerCache.set(a, (v = safe(() => views.isActiveIssuer(a))));
    return v;
  };
  // Cùng hai câu hỏi nhưng cho ĐƠN VỊ CẤP: lấy từ ảnh chụp nếu có (người giữ vẫn dùng hasDid: không cần cả dải bit).
  const issuerDid = async (a: string): Promise<boolean | null> => {
    const s = await getIssuerSnap(a);
    return s === "legacy" ? hasDid(a) : s === null ? null : s.didActive;
  };
  const issuerActive = async (a: string): Promise<boolean | null> => {
    const s = await getIssuerSnap(a);
    return s === "legacy" ? isIssuer(a) : s === null ? null : s.active;
  };
  // Cửa sổ bất tín nhiệm tại thời điểm t và chuỗi kế nhiệm: chỉ hỏi khi ChainViews có; "missing" = gói chưa có.
  const validAtCache = new Map<string, Promise<boolean | null | "missing">>();
  const getValidAt = (a: string, t: number) => {
    const k = `${a}|${t}`;
    let v = validAtCache.get(k);
    if (!v) {
      validAtCache.set(k, (v = safe(async () => {
        const r = await views.issuerValidAt!(a, t);
        return r === null ? null : isMissing(r) ? ("missing" as const) : r;
      })));
    }
    return v;
  };
  const successorCache = new Map<string, Promise<string[] | null>>();
  // Theo chuỗi kế nhiệm tối đa 5 bước, dừng khi lặp hoặc hết; lỗi ở bước đầu ⇒ null, lỗi giữa chừng ⇒ phần đã biết.
  // Bước kế nhiệm đầu tiên lấy từ gói gọn (nếu có): null = gói không đọc được ⇒ coi như lỗi ở bước đầu.
  const firstSucc = new Map<string, string | null>();
  const getSuccessors = (a: string) => {
    let v = successorCache.get(a);
    if (!v) {
      successorCache.set(a, (v = safe(async () => {
        const out: string[] = [];
        const seen = new Set<string>([normAddr(a)]);
        let cur = a;
        for (let i = 0; i < 5; i++) {
          const r = i === 0 && firstSucc.has(a) ? (firstSucc.get(a) ?? null) : await views.getSuccessor!(cur).catch(() => null);
          if (r === null) return out.length > 0 ? out : null;
          if (isMissing(r) || r === "") break;
          const n = normAddr(r);
          if (/^0x0*$/.test(n) || seen.has(n)) break;
          seen.add(n);
          out.push(n);
          cur = n;
        }
        return out;
      })));
    }
    return v;
  };

  // Đệm theo địa chỉ (get_info) và theo CID (chứng thư phê duyệt): mỗi thứ chỉ hỏi một lần trong lượt xác minh.
  const infoCache = new Map<string, Promise<Awaited<ReturnType<NonNullable<ChainViews["getIssuerInfo"]>>>>>();
  const docCache = new Map<string, Promise<Awaited<ReturnType<NonNullable<ChainViews["getApprovalDoc"]>>>>>();
  const getInfo = (a: string) => {
    let v = infoCache.get(a);
    if (!v) {
      infoCache.set(a, (v = safe(async () => {
        const s = await getIssuerSnap(a);
        return s === "legacy" ? views.getIssuerInfo!(a) : s === null ? null : s.info;
      })));
    }
    return v;
  };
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
  const checkIssuerName = async (addr: string): Promise<{ passed: boolean | null; detail: string; facts: CheckFact[] }> => {
    const info = await getInfo(addr);
    if (info === null) return { passed: null, detail: "Không đọc được chuỗi để kiểm chứng thư phê duyệt đơn vị cấp.", facts: [] };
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
    const problem = approvalDocProblem(doc, addr, { hash: info.hash, approvedBy: info.approvedBy }, approverKey, past);
    if (problem) return bad(problem);
    const { name: nm, code } = approvalNameOf(doc);
    const name = nm ?? "";
    issuerNameByAddress[addr] = code ? { name, code } : { name };
    return {
      passed: true,
      detail: `Chứng thư phê duyệt khớp bản băm trên chuỗi: ${name}${code ? ` (${code})` : ""}.`,
      facts: [
        ...txt("Tên đơn vị", name), ...txt("Mã đơn vị", code),
        ...hex("Người phê duyệt (theo chuỗi)", info.approvedBy), ...time("Thời điểm phê duyệt", doc.approvedAt ?? doc.validFrom),
        ...idFacts,
      ],
    };
  };

  // Một reader cho cả lượt xác minh: đệm dải bit theo (đơn vị cấp, purpose).
  const readStatusLegacy = statusReader(views);
  const readStatus = async (issuer: string, index: number) => {
    const s = await getIssuerSnap(issuer);
    if (s === "legacy") return readStatusLegacy(issuer, index);
    return s === null ? null : statusFromLists(s.revoked, s.suspended, s.used, index);
  };

  const vp = isObj(p?.vp) ? p.vp : {};
  const holderDid = typeof vp.holder === "string" ? vp.holder : "";
  const holderAddr = didAddress(holderDid);
  const vcs: unknown[] = Array.isArray(vp.verifiableCredential) ? vp.verifiableCredential : [];
  const evs: unknown[] = Array.isArray(p?.evidence) ? p.evidence : [];

  // Gói gọn (nếu ChainViews có): 1 lời gọi/(đơn vị, người giữ, gốc), kết quả được GIEO vào các đệm lẻ ở trên
  // (ảnh chụp đơn vị, ảnh chụp lô, DID người giữ, cửa sổ, kế nhiệm bước đầu) nên không gọi lại view lẻ.
  // Thiếu hàm / gói chưa có / đối số không dùng được ⇒ không gieo gì, đường snapshot → cũ chạy như trước.
  // null (không đọc được) ⇒ gieo null: mọi giá trị suy ra là null, không bao giờ đạt. Chỉ gieo khi đệm chưa có.
  const ADDR_RE = /^0x[0-9a-f]{64}$/;
  const ROOT_RE = /^(0x)?[0-9a-fA-F]{64}$/;
  const bundleCache = new Map<string, Promise<VerifyBundle | null | "legacy">>();
  const seed = <T,>(m: Map<string, Promise<T>>, k: string, val: T) => { if (!m.has(k)) m.set(k, Promise.resolve(val)); };
  // Khoá xác thực hiện hành của người giữ; undefined = gói chưa có đổi khoá. primeBundle trả trạng thái khoá đơn vị cấp lúc neo.
  let holderAuth: string | null | undefined;
  const bundleable = (issuer: string, root: unknown): root is string =>
    typeof root === "string" && ADDR_RE.test(issuer) && ADDR_RE.test(holderAddr) && ROOT_RE.test(root);
  const primeBundle = async (issuer: string, root: unknown, issuerKey: unknown): Promise<0 | 1 | 2 | null | undefined> => {
    if (typeof views.getVerifyBundle !== "function" || !bundleable(issuer, root)) return undefined;
    const key = typeof issuerKey === "string" && ROOT_RE.test(issuerKey) ? "0x" + issuerKey.replace(/^0x/, "").toLowerCase() : "0x";
    const k = `${issuer}|${root.toLowerCase()}|${key}`;
    let v = bundleCache.get(k);
    if (!v) {
      bundleCache.set(k, (v = (async () => {
        const r = await safe(async () => views.getVerifyBundle!(issuer, holderAddr, root, key));
        if (r === null) return null;
        return isMissing(r) ? ("legacy" as const) : r;
      })()));
    }
    const b = await v;
    if (b === "legacy") return undefined;
    if (!didCache.has(holderAddr)) holderAuth = b === null ? null : b.holderAuthKey;
    seed(issuerSnapCache, issuer, b === null ? null : b.issuer);
    seed(batchSnapCache, root.toLowerCase(), b === null ? null : b.batch);
    seed(didCache, holderAddr, b === null ? null : b.holderDidActive);
    if (!firstSucc.has(issuer)) firstSucc.set(issuer, b === null ? null : b.successor);
    // Cửa sổ chỉ xét khi gốc tồn tại và có thời điểm neo (khớp điều kiện ở phép kiểm bên dưới).
    if (b !== null && b.batch.exists && b.batch.anchoredAt > 0) seed(validAtCache, `${issuer}|${b.batch.anchoredAt}`, b.validAtAnchor);
    return b === null ? null : b.issuerKeyStatus;
  };
  // Lần đầu gọi trước phép kiểm người trình bày (gói gọn trả luôn DID và khoá hiện hành của họ). Lấy bằng chứng ĐẦU TIÊN hỏi được:
  // nếu chỉ xét evs[0] thì cố ý làm hỏng nó là khoá cũ của người trình bày lọt qua theo quy tắc cũ.
  const ev0 = evs.find((e): e is Record<string, unknown> => isObj(e) && bundleable(normAddr(e.issuerAddress), e.merkleRoot));
  if (ev0) await primeBundle(normAddr(ev0.issuerAddress), ev0.merkleRoot, ev0.issuerPublicKeyHex);
  // Không có bằng chứng nào để hỏi gói gọn thì khoá hiện hành là CHƯA BIẾT, không phải "gói cũ": quy tắc cũ sẽ nhận khoá đã bị thay.
  else if (typeof views.getVerifyBundle === "function" && ADDR_RE.test(holderAddr)) holderAuth = null;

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
  add("integrity", "Chữ ký người trình bày", holderCheck.passed, holderCheck.detail,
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
  add("integrity", "Cấu trúc bản trình bày", structCheck.passed, structCheck.detail);

  // DID người trình bày còn hoạt động (một lần cho cả bản trình bày)
  if (holderAddr) {
    const t = triState(await hasDid(holderAddr), "DID người trình bày đang hoạt động trên chuỗi.",
      "DID người trình bày không còn hoạt động trên chuỗi.", "Không đọc được chuỗi để kiểm DID người trình bày.");
    add("validity", "DID người trình bày còn hoạt động", t.passed, t.detail, { facts: hex("DID người giữ", holderDid) });
  } else {
    add("validity", "DID người trình bày còn hoạt động", false, "Không rút được địa chỉ từ DID người trình bày.");
  }

  // "Dành cho" và mã dùng một lần: chỉ để tham khảo (advisory), không vào kết luận. Chữ ký đã phủ cả hai;
  // bản chuyển tiếp vẫn đúng chữ ký nên đây chỉ là cảnh báo, không phải bằng chứng chống chuyển tiếp.
  if (vpHasProof) {
    const pr = vp.proof as Record<string, unknown>;
    const domain = typeof pr.domain === "string" && pr.domain !== "" ? pr.domain : "";
    const challenge = typeof pr.challenge === "string" && pr.challenge !== "" ? pr.challenge : "";
    if (domain !== "" && /^did:/.test(domain) && ctx?.verifierDid) {
      const same = domain.toLowerCase() === ctx.verifierDid.toLowerCase();
      add("validity", "Bản trình bày dành cho bên xác minh này", same,
        same ? `Bản trình bày ghi dành cho ${domain}.` : `Bản trình bày ghi dành cho ${domain}, không phải DID của bạn.`,
        same ? { advisory: true } : { advisory: true, code: "audience-mismatch" });
    }
    if (challenge !== "" && ctx?.seenChallenges) {
      const seen = ctx.seenChallenges instanceof Map ? ctx.seenChallenges.get(challenge) : ctx.seenChallenges.has(challenge) ? 0 : undefined;
      const reused = seen !== undefined;
      add("validity", "Mã dùng một lần chưa được dùng", !reused,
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
    if (r.passed && holderCheck.passed === null) add("validity", "Bản trình bày đáp ứng đúng yêu cầu", null, holderCheck.detail);
    else add("validity", "Bản trình bày đáp ứng đúng yêu cầu", r.passed, r.detail, r.passed ? {} : { code: "request-mismatch" });
  }

  // ---------- từng văn bằng ----------
  for (let i = 0; i < vcs.length; i++) {
    const vc = vcs[i];
    const ev = evs[i];
    if (!isObj(vc) || !isObj(ev)) {
      add("integrity", "Cấu trúc văn bằng và bằng chứng", false, `Văn bằng thứ ${i + 1} hoặc bằng chứng của nó sai cấu trúc.`);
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
    add("integrity", "Văn bằng khớp gốc Merkle", proofCheck.passed, proofCheck.detail,
      { ...ex, facts: [
        ...hex("Mã văn bằng", vc.id), ...hex("Mã trong bằng chứng", e.vcId),
        ...hex("Mã băm nội dung (SHA3-256)", contentHash), ...hex("Gốc Merkle", e.merkleRoot),
        ...(Array.isArray(e.merkleProof) ? txt("Số tầng bằng chứng", e.merkleProof.length) : []),
      ] });

    // Các mục thuộc tính nằm ngoài phần băm và ký của văn bằng nên phải khớp danh sách băm đã ký (phép CHÍNH).
    const sd = checkDisclosures(vc);
    if (sd.selective || sd.problem) {
      add("integrity", "Thuộc tính được tiết lộ khớp văn bằng", sd.problem === null,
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
    // Khoá đơn vị cấp xét tại THỜI ĐIỂM NEO (họ có thể đã đổi khoá sau đó). Gói chưa có đổi khoá, hoặc gốc chưa neo nên không có
    // mốc thời gian: quy tắc cũ, địa chỉ suy từ khoá.
    const keyStatus = await primeBundle(issuerAddr, e.merkleRoot, e.issuerPublicKeyHex);
    const root = await getRoot(e.merkleRoot);
    const keyOk = keyAddr === "" || issuerAddr !== vcIssuerAddr ? false
      : keyStatus === undefined || (root !== null && !root.exists) ? keyAddr === issuerAddr
        : keyStatus === null ? null : keyStatus !== 0;
    const sigCheck = mergeParts([
      { ok: sigWhy === null, bad: sigWhy ? `Chữ ký đơn vị cấp không đạt: ${sigWhy}` : "Chữ ký đơn vị cấp không khớp nội dung văn bằng." },
      {
        ok: keyOk,
        bad: keyStatus === 0 && keyAddr === issuerAddr && root?.exists
          ? "Khoá ký không phải khoá của đơn vị cấp tại thời điểm neo: đơn vị đã đổi khoá trước đó."
          : "Khoá đơn vị cấp không khớp địa chỉ trong bằng chứng hoặc văn bằng.",
        unknown: "Không đọc được chuỗi để kiểm khoá của đơn vị cấp tại thời điểm neo.",
      },
    ], keyAddr === issuerAddr ? "Chữ ký đúng và khoá khớp địa chỉ đơn vị cấp." : "Chữ ký đúng và khoá là khoá của đơn vị cấp tại thời điểm neo.");
    add("issuer", "Chữ ký của đơn vị cấp", sigCheck.passed, sigCheck.detail,
      { ...ex, facts: [
        ...hex("Khoá công khai đơn vị cấp", e.issuerPublicKeyHex), ...txt("Thuật toán chữ ký", "Ed25519"),
        ...txt("Dạng chữ ký", vcHasProof ? DI_LABEL : LEGACY_LABEL),
        ...hex("Địa chỉ suy ra từ khoá", keyAddr), ...hex("Địa chỉ trong bằng chứng", issuerAddr),
        ...hex("Địa chỉ trong DID đơn vị cấp", vcIssuerAddr),
      ] });
    if (keyStatus === 2 && sigCheck.passed) {
      add("issuer", "Thời điểm dùng khoá của đơn vị cấp được ghi nhận", false,
        "Đơn vị cấp từng đổi khoá ngoài hệ thống nên không chắc khoá này còn dùng lúc neo. Gốc Merkle vẫn do đúng địa chỉ của đơn vị neo.",
        { ...exI, advisory: true, code: "issuer-key-uncertain" });
    }

    let anchoredByIssuer = false;
    if (root === null) {
      const d = "Không đọc được chuỗi để kiểm gốc Merkle.";
      add("issuer", "Gốc Merkle do đơn vị cấp neo trên chuỗi", null, d, exB);
      add("issuer", "Loại văn bằng khớp loại đã neo", null, d, ex);
    } else if (!root.exists) {
      add("issuer", "Gốc Merkle do đơn vị cấp neo trên chuỗi", false, "Gốc Merkle không có trên chuỗi: văn bằng chưa từng được neo.", exB);
      add("issuer", "Loại văn bằng khớp loại đã neo", false, "Không kiểm được vì gốc Merkle không có trên chuỗi.", ex);
    } else {
      const who = normAddr(root.issuer) === issuerAddr;
      anchoredByIssuer = who;
      add("issuer", "Gốc Merkle do đơn vị cấp neo trên chuỗi", who,
        who ? "Gốc Merkle đã được đơn vị cấp neo trên chuỗi." : "Gốc Merkle do một địa chỉ khác neo, không phải đơn vị cấp ghi trong văn bằng.",
        { ...exB, facts: [
          ...hex("Gốc Merkle", e.merkleRoot), ...(Number(root.count) > 0 ? txt("Số văn bằng trong lô", Number(root.count)) : []),
          ...hex("Người neo (theo chuỗi)", normAddr(root.issuer)), ...time("Thời điểm neo", root.anchoredAt),
        ] });
      const types = Array.isArray(vc.type) ? vc.type : [];
      vcTypeByVcId[vcId] = Number(root.vcType);
      if (typeof root.anchoredAt === "number" && root.anchoredAt > 0) anchoredAtByVcId[vcId] = root.anchoredAt;
      const nameOk = types.includes(typeNameOf(Number(root.vcType)));
      const evOk = Number(e.vcType) === Number(root.vcType);
      const kindOk = nameOk && evOk;
      add("issuer", "Loại văn bằng khớp loại đã neo", kindOk,
        kindOk ? "Loại văn bằng khớp loại đã khai khi neo."
          : !evOk ? "Loại văn bằng người giữ khai trong bằng chứng khác loại đã neo trên chuỗi."
            : "Loại văn bằng trong nội dung khác loại đã khai khi neo gốc.",
        { ...ex, facts: [
          ...txt("Loại đã neo (theo chuỗi)", maskLabel(Number(root.vcType))),
          ...(evOk ? [] : txt("Loại người giữ khai", maskLabel(Number(e.vcType)))),
        ] });
    }

    // Cửa sổ bất tín nhiệm tại thời điểm neo (phép CHÍNH). Gói chưa có trust_window ⇒ không thêm phép;
    // chuỗi không trả lời ⇒ null. Cần thời điểm neo từ chuỗi (root.anchoredAt > 0).
    if (issuerAddr && root !== null && root.exists && typeof views.issuerValidAt === "function"
      && typeof root.anchoredAt === "number" && root.anchoredAt > 0) {
      const w = await getValidAt(issuerAddr, root.anchoredAt);
      if (w !== "missing") {
        add("issuer", "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo", w,
          w === null ? "Không đọc được chuỗi để kiểm cửa sổ bất tín nhiệm của đơn vị cấp."
            : w ? "Thời điểm neo gốc Merkle không nằm trong cửa sổ bất tín nhiệm nào của đơn vị cấp."
              : "Gốc Merkle được neo trong một cửa sổ bất tín nhiệm của đơn vị cấp: đơn vị không được tin cậy lúc cấp.",
          { ...exB, ...(w === false ? { code: "issuer-untrusted-window" } : {}), facts: time("Thời điểm neo", root.anchoredAt) });
      }
    }

    if (issuerAddr) {
      const didActive = await issuerDid(issuerAddr);
      const trusted = await issuerActive(issuerAddr);
      // Đơn vị kế nhiệm (tham khảo): chỉ thêm dữ kiện, không ảnh hưởng kết luận.
      const succ = typeof views.getSuccessor === "function" ? await getSuccessors(issuerAddr) : null;
      const t = mergeParts([
        { ok: trusted, bad: "Đơn vị cấp đã bị tạm ngưng hoặc thu hồi quyền; văn bằng đã cấp trước đó vẫn có thể còn hiệu lực.", unknown: "Không đọc được chuỗi để kiểm đơn vị cấp." },
        { ok: didActive, bad: "DID đơn vị cấp không còn hoạt động trên chuỗi; văn bằng đã neo trước đó vẫn có thể hợp lệ.", unknown: "Không đọc được chuỗi để kiểm đơn vị cấp." },
      ], "Đơn vị cấp còn quyền và DID còn hoạt động.");
      add("issuer", "Đơn vị cấp còn được tin cậy", t.passed, t.detail, {
        advisory: true, ...exI,
        ...(succ && succ.length > 0
          ? { facts: succ.map((s, k): CheckFact => ({ label: k === 0 ? "Đơn vị kế nhiệm" : "Kế nhiệm tiếp theo", value: s, kind: "hex" })) }
          : {}),
      });
      // Tên đơn vị: chỉ hỏi get_info khi gốc do đúng địa chỉ này neo (địa chỉ chưa từng có vai trò thì view abort,
      // sẽ bị hiểu nhầm là chuỗi hỏng). Là phép tham khảo: tên do chứng thư phê duyệt khai, không quyết định tính hợp lệ.
      if (anchoredByIssuer && typeof views.getIssuerInfo === "function" && typeof views.getApprovalDoc === "function") {
        const n = await checkIssuerName(issuerAddr);
        add("issuer", "Tên đơn vị cấp đã được phê duyệt", n.passed, n.detail, { advisory: true, ...exI, facts: n.facts });
      }
    } else {
      add("issuer", "Đơn vị cấp còn được tin cậy", false, "Không rút được địa chỉ đơn vị cấp.", ex);
    }

    // validity
    if (root === null) {
      add("validity", "Gốc Merkle chưa bị thu hồi", null, "Không đọc được chuỗi để kiểm gốc Merkle.", exB);
    } else {
      add("validity", "Gốc Merkle chưa bị thu hồi", root.exists ? !root.revoked : false,
        !root.exists ? "Gốc Merkle không có trên chuỗi." : root.revoked ? "Gốc Merkle đã bị thu hồi: cả lô văn bằng mất hiệu lực." : "Gốc Merkle chưa bị thu hồi.",
        { ...exB, facts: root.exists && root.revoked ? time("Thời điểm thu hồi", root.revokedAt) : [] });
    }

    // Gốc Merkle bị tạm giữ (root_hold, từ ảnh chụp lô): phép CHÍNH. Gói chưa có (đường cũ) ⇒ không thêm phép;
    // chuỗi không trả lời ⇒ null; gốc không có trên chuỗi thì phép khác đã báo, không thêm.
    const heldSnap = await getBatchSnap(e.merkleRoot);
    if (heldSnap === null) {
      add("validity", "Gốc Merkle không bị tạm ngưng", null, "Không đọc được chuỗi để kiểm tạm ngưng gốc Merkle.", exB);
    } else if (heldSnap !== "legacy" && heldSnap.exists) {
      const reason = reasonLabel(heldSnap.heldReason);
      add("validity", "Gốc Merkle không bị tạm ngưng", !heldSnap.held,
        heldSnap.held
          ? `Gốc Merkle đang bị tạm ngưng${heldSnap.heldAt > 0 ? ` từ ${new Date(heldSnap.heldAt * 1000).toISOString()}` : ""}, lý do: ${reason}.`
          : "Gốc Merkle không bị tạm ngưng.",
        { ...exB,
          ...(heldSnap.held ? { code: "root-held" } : {}),
          facts: heldSnap.held
            ? [...time("Thời điểm tạm ngưng", heldSnap.heldAt), ...hex("Người tạm ngưng (theo chuỗi)", normAddr(heldSnap.heldBy)), ...txt("Lý do", reason)]
            : [] });
    }

    const sIdx = Number(e.statusIndex);
    const st = await readStatus(issuerAddr, sIdx);
    // Chỉ số phải thuộc đúng lô đã neo: đọc cả danh sách chỉ số của gốc (không gửi chỉ số nào cho nút), kiểm cục bộ.
    const rootIdx = await getIndices(e.merkleRoot);
    const cs = Array.isArray(vc.credentialStatus) ? vc.credentialStatus : [];
    const idxOk = cs.length > 0 && cs.every((s) => isObj(s) && Number(s.statusListIndex) === Number(e.statusIndex));
    const idxCheck = mergeParts([
      { ok: st === null ? null : st.used, bad: "Chỉ số trạng thái chưa từng được cấp trên chuỗi.", unknown: "Không đọc được chuỗi để kiểm chỉ số trạng thái." },
      { ok: rootIdx === null ? null : rootIdx.includes(sIdx), bad: "Chỉ số trạng thái không thuộc lô đã neo.", unknown: "Không đọc được chuỗi để kiểm chỉ số trạng thái." },
      { ok: idxOk, bad: "Chỉ số trạng thái trong văn bằng khác bằng chứng, hoặc văn bằng thiếu thông tin trạng thái." },
    ], "Chỉ số trạng thái đã được cấp, thuộc lô đã neo và khớp bằng chứng.");
    add("validity", "Chỉ số trạng thái hợp lệ", idxCheck.passed, idxCheck.detail,
      { ...ex, facts: [
        ...txt("Chỉ số trạng thái", Number.isInteger(sIdx) ? sIdx : undefined),
        ...(rootIdx === null ? [] : txt("Số chỉ số của lô (theo chuỗi)", rootIdx.length)),
      ] });

    if (st === null) {
      const d = "Không đọc được chuỗi để kiểm trạng thái văn bằng.";
      add("validity", "Văn bằng chưa bị thu hồi", null, d, ex);
      add("validity", "Văn bằng không bị tạm ngưng", null, d, ex);
    } else {
      add("validity", "Văn bằng chưa bị thu hồi", !st.revoked,
        st.revoked ? "Văn bằng đã bị thu hồi." : "Văn bằng chưa bị thu hồi.", ex);
      add("validity", "Văn bằng không bị tạm ngưng", !st.suspended,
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
    add("validity", "Văn bằng trong thời hạn hiệu lực", timeCheck.passed, timeCheck.detail,
      { ...ex, ...(!untilOk ? { code: "expired" } : !fromOk ? { code: "not-yet-valid" } : {}),
        facts: [...time("Bắt đầu hiệu lực", vc.validFrom), ...time("Hết hạn", vc.validUntil)] });

    const subj = isObj(vc.credentialSubject) ? vc.credentialSubject.id : undefined;
    const subjOk = typeof subj === "string" && subj === holderDid && subj !== vc.issuer;
    add("validity", "Văn bằng cấp cho đúng người giữ", subjOk,
      subjOk ? "Chủ thể văn bằng chính là người trình bày và khác đơn vị cấp." : "Chủ thể văn bằng không phải người trình bày, hoặc trùng với đơn vị cấp.",
      { ...ex, facts: [...hex("DID chủ thể văn bằng", subj), ...hex("DID người trình bày", holderDid)] });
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
  return { overallValid, checks, vcTypeByVcId, anchoredAtByVcId, authenticByVcId, issuerNameByAddress, statusByVcId };
}

const toU = (x: unknown): number => Number(x);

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
): Promise<void> {
  await Promise.all(items.map(async (it) => {
    let rep: ClientReport;
    try {
      rep = await verifyPayload(it.payload, views, now);
    } catch (e) {
      onError?.(it.id, e);
      return;
    }
    try { onResult?.(it.id, rep); } catch { /* lỗi của bên nhận kết quả không được làm hỏng mục khác */ }
  }));
}

/** Bọc `view()` của chain.ts. Không cấu hình chuỗi hoặc lỗi mạng ⇒ null, không ném. */
export function chainViews(): ChainViews {
  // Tối đa 3 lời gọi view đồng thời tới fullnode (nút công khai giới hạn tần suất).
  const MAX_INFLIGHT = 3;
  let inflight = 0;
  const waiting: Array<() => void> = [];
  let chainDown = false; // cầu dao của instance này (một lần xác minh)
  let hardDown = false; // mức cứng: nút treo (lỗi chậm), không dò lại
  let tripEpoch = 0; // tăng mỗi lần cầu dao chuyển từ tắt sang bật
  const acquire = (): Promise<void> =>
    inflight < MAX_INFLIGHT ? (inflight++, Promise.resolve()) : new Promise<void>((ok) => waiting.push(ok));
  const release = () => {
    const next = waiting.shift();
    if (next) next(); // chuyển nguyên suất cho người chờ
    else inflight--;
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
  // `onMissing`: gọi khi fullnode báo gói chưa có hàm/module này (không phải lỗi mạng: nút vẫn trả lời, không bật cầu dao).
  const call = async (
    pick: "getRoot" | "getStatusList" | "hasActiveDid" | "isActiveIssuer" | "getRootIndices" | "getInfo"
      | "getIssuerSnapshot" | "getBatchSnapshot" | "issuerValidAt" | "getSuccessor" | "getVerifyBundle" | "getVerifyBundleWithKeys" | "getKeyHistory",
    args: unknown[],
    onMissing?: (e: Error) => void,
  ): Promise<unknown[] | null> => {
    try {
      const c = await import("./chain");
      if (!c.chainConfigured()) return null;
      // Dùng VIEW.getStatusList nếu chain.ts đã khai; chưa thì dựng tên từ VIEW.getStatus (cùng module status_list).
      const V = c.VIEW as Record<string, string>;
      const fn = pick === "getStatusList" ? (V.getStatusList ?? V.getStatus!.replace(/::get_status$/, "::get_status_list")) : V[pick]!;
      for (let attempt = 0; ; attempt++) {
        if (hardDown) return null; // nút treo: không xếp hàng vô ích
        const myEpoch = tripEpoch;
        await acquire();
        // Hai mức cầu dao: treo (cứng) thì mỗi lần dò tốn >= FAST_FAIL_MS nên không dò lại trong lượt;
        // lỗi nhanh (mềm) thì dò rẻ: chỉ bỏ lời gọi đã xếp hàng khi bật, lời gọi đến sau vẫn được thử.
        // Trả suất lại đúng một lần (chưa vào try/finally).
        if (hardDown || (chainDown && tripEpoch !== myEpoch)) { release(); return null; }
        const t0 = performance.now(); // đồng hồ đơn điệu: giờ máy bị chỉnh không đổi phân loại nhanh/chậm
        try {
          const r = await c.view<unknown[]>(fn, args);
          chainDown = false; // nút đã trả lời: các lời gọi sau thử lại bình thường
          hardDown = false;
          return Array.isArray(r) ? r : null;
        } catch (e) {
          if (onMissing && c.isFunctionMissing(e)) {
            chainDown = false; // nút đã trả lời (400/404): chuỗi không "chết"
            onMissing(e as Error);
            return null;
          }
          // Chỉ thử lại lỗi đến NHANH (429, bị chặn CORS). Lỗi sau một lần treo lâu là nút không trả lời:
          // thử lại sẽ nhân thời gian chờ của người xác minh.
          const slow = performance.now() - t0 > FAST_FAIL_MS;
          const retry = retryable(e);
          // Cầu dao: một lời gọi hết lượt thử mà vẫn lỗi retryable, hoặc nút treo ⇒ chuỗi bị chặn.
          if (slow || (retry && attempt >= RETRY_WAIT_MS.length)) {
            if (!chainDown) tripEpoch++;
            chainDown = true;
            if (slow) hardDown = true;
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
  // Gom getRoot theo gốc trong một instance: các lời gọi song song cùng gốc dùng chung một Promise.
  const rootMemo = new Map<string, Promise<Awaited<ReturnType<ChainViews["getRoot"]>>>>();
  const indicesMemo = new Map<string, Promise<number[] | null>>();
  const listMemo = new Map<string, Promise<Uint8Array | null>>();
  const didMemo = new Map<string, Promise<boolean | null>>();
  const issuerMemo = new Map<string, Promise<boolean | null>>();
  const infoMemo = new Map<string, Promise<Awaited<ReturnType<NonNullable<ChainViews["getIssuerInfo"]>>>>>();
  const docMemo = new Map<string, Promise<Awaited<ReturnType<NonNullable<ChainViews["getApprovalDoc"]>>>>>();
  const keyMemo = new Map<string, Promise<string | null>>();
  const hashArgOf = async (hex: string) => (await import("./chain")).hashArg(hex);
  // Hàm mới (ảnh chụp, cửa sổ, kế nhiệm): gói chưa nâng cấp ⇒ { missing }; nhớ trong instance để khỏi hỏi lại.
  const missingPicks = new Set<string>();
  const callM = async (pick: Parameters<typeof call>[0], args: unknown[]): Promise<unknown[] | null | ChainMissing> => {
    if (missingPicks.has(pick)) return { missing: true };
    let missing = false;
    const r = await call(pick, args, (e) => {
      missing = true;
      // Thiếu cả module thì hàm gộp bản trước cũng không có: khỏi hỏi thêm một lần.
      if (pick === "getVerifyBundleWithKeys" && /can't be found/.test(e.message)) missingPicks.add("getVerifyBundle");
    });
    if (missing) { missingPicks.add(pick); return { missing: true }; }
    return r;
  };
  const historyMemo = new Map<string, Promise<string[] | ChainMissing | null>>();
  const bundleMemo = new Map<string, Promise<VerifyBundle | ChainMissing | null>>();
  const issuerSnapMemo = new Map<string, Promise<IssuerSnapshot | ChainMissing | null>>();
  const batchSnapMemo = new Map<string, Promise<BatchSnapshot | ChainMissing | null>>();
  const validAtMemo = new Map<string, Promise<boolean | ChainMissing | null>>();
  const succMemo = new Map<string, Promise<string | ChainMissing | null>>();
  // Cùng kiểm độ dài 32768 hex như getStatusList: sai ⇒ null.
  const bitsFromHex = (x: unknown): Uint8Array | null => {
    if (typeof x !== "string") return null;
    const h = x.replace(/^0x/, "");
    if (h.length !== 32768 || !/^[0-9a-fA-F]+$/.test(h)) return null;
    const out = new Uint8Array(16384);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
    return out;
  };
  // Phân tích ảnh chụp, dùng chung cho get_issuer_snapshot / get_batch_snapshot và hai trường lồng trong gói gọn.
  const parseIssuerSnap = (s: unknown): IssuerSnapshot | null => {
    // Sai dạng ⇒ null (không đạt), không đoán.
    if (!isObj(s) || typeof s.did_active !== "boolean" || typeof s.role_exists !== "boolean" || typeof s.active !== "boolean") return null;
    let info: IssuerSnapshot["info"] = null;
    if (s.role_exists) {
      try {
        const cid = new TextDecoder("utf-8", { fatal: true }).decode(hexToBytes(String(s.delegation_vc_cid)));
        const h = String(s.delegation_vc_hash).toLowerCase();
        info = {
          approvedBy: normAddr(String(s.approved_by)), vcTypeMask: toU(s.vc_type_mask), cid, hash: h === "0x" ? "" : h,
          expiresAt: toU(s.expires_at), status: toU(s.status),
        };
      } catch {
        info = null;
      }
    }
    return {
      didActive: s.did_active, roleExists: s.role_exists, active: s.active, info,
      used: bitsFromHex(s.used), revoked: bitsFromHex(s.revoked), suspended: bitsFromHex(s.suspended),
    };
  };
  const parseBatchSnap = (b: unknown): BatchSnapshot | null => {
    if (!isObj(b) || typeof b.exists !== "boolean" || typeof b.revoked !== "boolean" || typeof b.held !== "boolean") return null;
    // vector<u64> = mảng chuỗi số nguyên không âm; sai dạng ⇒ indices null (như getRootIndices).
    let indices: number[] | null = null;
    if (Array.isArray(b.indices) && (b.indices as unknown[]).every((x) => (typeof x === "string" || typeof x === "number") && /^\d+$/.test(String(x)))) {
      indices = (b.indices as unknown[]).map((x) => Number(x));
    }
    return {
      exists: b.exists, issuer: String(b.issuer), vcType: toU(b.vc_type), count: toU(b.count), anchoredAt: toU(b.anchored_at),
      revoked: b.revoked, revokedAt: toU(b.revoked_at), indices,
      held: b.held, heldBy: String(b.held_by), heldAt: toU(b.held_at), heldReason: toU(b.held_reason),
    };
  };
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
    getRoot(root) {
      const k = root.toLowerCase();
      let v = rootMemo.get(k);
      if (!v) {
        v = (async () => {
          let arg: string;
          try {
            arg = await hashArgOf(root);
          } catch {
            return null;
          }
          const r = await call("getRoot", [arg]);
          if (!r || r.length < 6) return null;
          return {
            exists: r[0] === true, issuer: String(r[1]), vcType: toU(r[2]), revoked: r[5] === true, anchoredAt: toU(r[4]),
            count: toU(r[3]), revokedAt: r.length > 6 ? toU(r[6]) : 0,
          };
        })();
        rootMemo.set(k, v);
        // Không đệm kết quả null: lần hỏi sau (ví dụ tải lại) được thử lại.
        void v.then((x) => { if (x === null && rootMemo.get(k) === v) rootMemo.delete(k); });
      }
      return v;
    },
    getRootIndices(root) {
      const k = root.toLowerCase();
      let v = indicesMemo.get(k);
      if (!v) {
        v = (async () => {
          let arg: string;
          try {
            arg = await hashArgOf(root);
          } catch {
            return null;
          }
          const r = await call("getRootIndices", [arg]);
          // vector<u64> = mảng chuỗi số nguyên không âm trong phần tử đầu; sai dạng ⇒ null (không đạt).
          if (!r || !Array.isArray(r[0])) return null;
          const out: number[] = [];
          for (const x of r[0] as unknown[]) {
            if ((typeof x !== "string" && typeof x !== "number") || !/^\d+$/.test(String(x))) return null;
            out.push(Number(x));
          }
          return out;
        })();
        indicesMemo.set(k, v);
        void v.then((x) => { if (x === null && indicesMemo.get(k) === v) indicesMemo.delete(k); });
      }
      return v;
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
    isActiveIssuer(address) {
      const k = address.toLowerCase();
      let v = issuerMemo.get(k);
      if (!v) {
        v = (async () => {
          const r = await call("isActiveIssuer", [address]);
          return r && typeof r[0] === "boolean" ? r[0] : null;
        })();
        issuerMemo.set(k, v);
        void v.then((x) => { if (x === null && issuerMemo.get(k) === v) issuerMemo.delete(k); });
      }
      return v;
    },
    getIssuerInfo(address) {
      const k = address.toLowerCase();
      let v = infoMemo.get(k);
      if (!v) {
        v = (async () => {
          const r = await call("getInfo", [address]);
          if (!r || r.length < 6) return null;
          let cid: string;
          try {
            cid = new TextDecoder("utf-8", { fatal: true }).decode(hexToBytes(String(r[2])));
          } catch {
            return null;
          }
          const h = String(r[3]).toLowerCase();
          return {
            approvedBy: normAddr(String(r[0])), vcTypeMask: toU(r[1]), cid, hash: h === "0x" ? "" : h,
            expiresAt: toU(r[4]), status: toU(r[5]),
          };
        })();
        infoMemo.set(k, v);
        void v.then((x) => { if (x === null && infoMemo.get(k) === v) infoMemo.delete(k); });
      }
      return v;
    },
    getIssuerSnapshot(issuer) {
      return memo(issuerSnapMemo, issuer.toLowerCase(), async () => {
        const r = await callM("getIssuerSnapshot", [issuer]);
        if (r === null || isMissing(r)) return r;
        return parseIssuerSnap(r[0]);
      });
    },
    getBatchSnapshot(root) {
      return memo(batchSnapMemo, root.toLowerCase(), async () => {
        let arg: string;
        try {
          arg = await hashArgOf(root);
        } catch {
          return null;
        }
        const r = await callM("getBatchSnapshot", [arg]);
        if (r === null || isMissing(r)) return r;
        return parseBatchSnap(r[0]);
      });
    },
    getKeyHistory(address) {
      return memo(historyMemo, address.toLowerCase(), async () => {
        const r = await callM("getKeyHistory", [address]);
        if (r === null || isMissing(r)) return r;
        const rows: unknown[] | null = Array.isArray(r[0]) ? r[0] : null;
        const keys = rows?.map((p) => (isObj(p) && typeof p.public_key === "string" && /^0x[0-9a-f]{64}$/i.test(p.public_key) ? p.public_key.toLowerCase() : ""));
        return keys && keys.every((k) => k !== "") ? keys : null;
      });
    },
    getVerifyBundle(issuer, holder, root, issuerKey = "0x") {
      return memo(bundleMemo, `${issuer.toLowerCase()}|${holder.toLowerCase()}|${root.toLowerCase()}|${issuerKey}`, async () => {
        let arg: string;
        try {
          arg = await hashArgOf(root);
        } catch {
          return null;
        }
        let keys: Pick<VerifyBundle, "issuerKeyStatus" | "holderAuthKey"> = {};
        let b: unknown;
        const k = await callM("getVerifyBundleWithKeys", [issuer, holder, arg, issuerKey]);
        if (k === null) return null;
        if (isMissing(k)) {
          const r = await callM("getVerifyBundle", [issuer, holder, arg]);
          if (r === null || isMissing(r)) return r;
          b = r[0];
        } else {
          const w = k[0];
          const st = isObj(w) ? Number(w.issuer_key_status) : NaN;
          if (!isObj(w) || (st !== 0 && st !== 1 && st !== 2) || typeof w.holder_auth_key !== "string" || !/^0x[0-9a-f]{64}$/i.test(w.holder_auth_key)) return null;
          keys = { issuerKeyStatus: st, holderAuthKey: w.holder_auth_key.toLowerCase() };
          b = w.bundle;
        }
        // Sai dạng bất kỳ phần nào ⇒ null (không đạt), không đoán.
        if (!isObj(b) || typeof b.holder_did_active !== "boolean" || typeof b.valid_at_anchor !== "boolean"
          || (typeof b.window_index !== "string" && typeof b.window_index !== "number") || !/^\d+$/.test(String(b.window_index))
          || typeof b.successor !== "string") return null;
        const issuerSnap = parseIssuerSnap(b.issuer);
        const batch = parseBatchSnap(b.batch);
        if (issuerSnap === null || batch === null) return null;
        const succ = normAddr(b.successor);
        return {
          issuer: issuerSnap, batch, holderDidActive: b.holder_did_active, validAtAnchor: b.valid_at_anchor,
          windowIndex: String(b.window_index), successor: /^0x0*$/.test(succ) ? "" : succ, ...keys,
        };
      });
    },
    issuerValidAt(issuer, t) {
      return memo(validAtMemo, `${issuer.toLowerCase()}|${t}`, async () => {
        // t là u64: gửi dạng chuỗi (bài học #17).
        const r = await callM("issuerValidAt", [issuer, String(t)]);
        if (r === null || isMissing(r)) return r;
        return typeof r[0] === "boolean" ? r[0] : null;
      });
    },
    getSuccessor(issuer) {
      return memo(succMemo, issuer.toLowerCase(), async () => {
        const r = await callM("getSuccessor", [issuer]);
        if (r === null || isMissing(r)) return r;
        if (typeof r[0] !== "string") return null;
        const a = normAddr(r[0]);
        return /^0x0*$/.test(a) ? "" : a;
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
