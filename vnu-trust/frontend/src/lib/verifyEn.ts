/**
 * Bản tiếng Anh của kết quả xác minh. Chỉ dịch NHÃN và câu giải thích, không dịch dữ liệu đơn vị cấp đã ký.
 *
 * Câu giải thích dựng từ mã phép kiểm + kết quả, không dịch từng câu tiếng Việt: hai ngôn ngữ đọc cùng một `ClientCheck` nên
 * kết luận không thể khác nhau. Chỗ thiếu bản dịch (nhãn lạ) hiện nguyên văn tiếng Việt, không bỏ trống.
 */
import { CLASSIFICATION_RANKS, GPA_COMMIT, GPA_MARKS, gpaClaimName, gpaMarkOf, thresholdOf } from "./catalog";
import type { CheckId } from "./checks";
import type { ClientCheck, VcState } from "./verify";

interface CheckText { name: string; pass: string; fail: string; unknown: string; codes?: Record<string, string> }
const NO_CHAIN = "The blockchain did not answer, so this could not be checked.";

export const CHECKS_EN: Record<CheckId, CheckText> = {
  "holder-signature": { name: "Presenter's signature", pass: "The signature is valid and the key matches the presenter's DID.",
    fail: "The signature does not match this presentation, or it was not made with the presenter's current key.", unknown: "The blockchain did not answer, so the presenter's current key could not be checked." },
  "vp-structure": { name: "Presentation structure", pass: "Every credential in the presentation comes with its evidence.",
    fail: "The presentation is empty, or the number of credentials and pieces of evidence differs.", unknown: "This could not be checked." },
  "holder-did-active": { name: "Presenter's DID is active", pass: "The presenter's DID is active on the blockchain.",
    fail: "The presenter's DID is not active on the blockchain, or is not usable.", unknown: NO_CHAIN },
  "vp-audience": { name: "Presentation addressed to you", pass: "The presentation names your DID as the recipient.",
    fail: "The presentation names a different recipient.", unknown: "This could not be checked." },
  "vp-challenge-unused": { name: "One-time code not used before", pass: "This one-time code has not been seen on this device.",
    fail: "This one-time code was already verified on this device.", unknown: "This could not be checked." },
  "request-answered": { name: "Presentation answers your request", pass: "The presenter signed for your DID with the one-time code of your request, in time.",
    fail: "The presentation does not answer your request: wrong recipient, wrong one-time code, invalid signature, or too late.", unknown: "The blockchain did not answer, so the presenter's current key could not be checked." },
  "vc-structure": { name: "Credential and evidence structure", pass: "The credential and its evidence are well formed.",
    fail: "The credential or its evidence is malformed.", unknown: "This could not be checked." },
  "vc-merkle": { name: "Credential matches the Merkle root", pass: "The content matches the anchored Merkle root.",
    fail: "The evidence does not lead to the Merkle root: the content was changed, or the evidence belongs to another credential.", unknown: "This could not be checked." },
  "vc-disclosures": { name: "Disclosed attributes match the credential", pass: "Every disclosed attribute matches a hash signed by the issuer.",
    fail: "A disclosed attribute does not match the hashes signed by the issuer.", unknown: "This could not be checked." },
  "issuer-signature": { name: "Issuer's signature", pass: "The signature is valid and was made with the issuer's key.",
    fail: "The signature does not match the credential, or the key is not the issuer's key at the time of anchoring.", unknown: "The blockchain did not answer, so the issuer's key at the time of anchoring could not be checked." },
  "issuer-key-time": { name: "Issuer's key period is on record", pass: "The period in which the issuer used this key is on record.",
    fail: "The issuer once changed keys outside this system, so it is uncertain whether this key was still in use at the time of anchoring. The Merkle root was still anchored by the issuer's own address.", unknown: NO_CHAIN },
  "root-anchored": { name: "Merkle root anchored by the issuer", pass: "The issuer anchored this Merkle root on the blockchain.",
    fail: "The Merkle root is not on the blockchain, or was anchored by a different address.", unknown: NO_CHAIN },
  "vc-type": { name: "Credential type matches the anchored type", pass: "The credential type matches the type declared when anchoring.",
    fail: "The credential type differs from the anchored type, or the Merkle root is not on the blockchain.", unknown: NO_CHAIN },
  "issuer-window": { name: "Issuer was trusted when anchoring", pass: "The Merkle root was not anchored during any distrust window of the issuer.",
    fail: "The Merkle root was anchored during a distrust window: the issuer was not trusted at the time of issuance.", unknown: NO_CHAIN },
  "issuer-trusted": { name: "Issuer is still trusted", pass: "The issuer still holds issuing rights and its DID is active.",
    fail: "The issuer is currently suspended, revoked, inactive or unknown on the blockchain. Credentials issued earlier may still be valid.", unknown: NO_CHAIN },
  "issuer-name": { name: "Issuer's name is approved", pass: "The approval certificate matches its hash on the blockchain.",
    fail: "There is no approval certificate that matches the blockchain, so the issuer's name is unconfirmed.", unknown: "The approval certificate, or the approver's key, could not be read.",
    codes: { "approver-left-council": "The approval certificate matches its hash on the blockchain. Its signer is no longer a member of the approving council." } },
  "root-not-revoked": { name: "Merkle root not revoked", pass: "The Merkle root has not been revoked.",
    fail: "The Merkle root was revoked, which invalidates the whole batch, or is not on the blockchain.", unknown: NO_CHAIN },
  "root-not-held": { name: "Merkle root not on hold", pass: "The Merkle root is not on hold.", fail: "The whole batch is temporarily on hold.", unknown: NO_CHAIN },
  "status-index": { name: "Status index is valid", pass: "The status index belongs to the anchored batch and matches the evidence.",
    fail: "The status index is outside the anchored batch, or differs from the evidence.", unknown: NO_CHAIN },
  "vc-not-revoked": { name: "Credential not revoked", pass: "The credential has not been revoked.", fail: "The credential has been revoked.", unknown: "The credential's status could not be read." },
  "vc-not-suspended": { name: "Credential not suspended", pass: "The credential is not suspended.", fail: "The credential is currently suspended.", unknown: "The credential's status could not be read." },
  "vc-dates": { name: "Credential within its validity period", pass: "The credential is within its validity period.", fail: "The credential is outside its validity period.", unknown: "This could not be checked.",
    codes: { expired: "The credential has expired, or its expiry date is invalid.", "not-yet-valid": "The credential is not valid yet, or its start date is invalid." } },
  "vc-subject": { name: "Credential issued to the presenter", pass: "The subject of the credential is the presenter, and is not the issuer.",
    fail: "The subject of the credential is not the presenter, or is the issuer itself.", unknown: "This could not be checked." },
  "chain-sources": { name: "Cross-check of two blockchain sources", pass: "Two sources confirm the same blockchain data.",
    fail: "The two blockchain sources disagree.", unknown: "The two blockchain sources disagree, so their data was not used. Please try again later.",
    codes: { "single-source": "Only one source: one of the two blockchain nodes did not answer." } },
};

export const checkNameEn = (c: ClientCheck): string => CHECKS_EN[c.id].name;
export function checkDetailEn(c: ClientCheck): string {
  const t = CHECKS_EN[c.id];
  return (c.code !== undefined && t.codes?.[c.code]) || (c.passed === true ? t.pass : c.passed === false ? t.fail : t.unknown);
}

/** Nhãn trạng thái. Khoá là nhãn tiếng Việt của `statusOf` (một trạng thái có thể có nhiều nhãn). */
export const STATUS_EN: Record<string, string> = {
  "Bị sửa hoặc bằng chứng sai": "Altered, or wrong evidence",
  "Đơn vị cấp không được tin cậy khi cấp": "Issuer was not trusted at issuance",
  "Không do đơn vị có quyền cấp": "Not issued by an authorised issuer",
  "Chưa kiểm được với chuỗi": "Not checked with the blockchain yet",
  "Không cấp cho người trình bày": "Not issued to the presenter",
  "Đã bị thu hồi": "Revoked",
  "Đang bị tạm ngưng": "Suspended",
  "Lô đang tạm ngưng": "Batch on hold",
  "Đã hết hạn": "Expired",
  "Chưa tới ngày hiệu lực": "Not valid yet",
  "Không trả lời đúng yêu cầu": "Does not answer the request",
  "Không còn hiệu lực": "No longer valid",
  "Hợp lệ": "Valid",
};

const FACTS_EN: Record<string, string> = {
  "Khoá công khai người giữ": "Holder's public key", "Thuật toán chữ ký": "Signature algorithm", "Dạng chữ ký": "Signature format",
  "Địa chỉ suy ra từ khoá": "Address derived from the key", "Địa chỉ trong DID": "Address in the DID",
  "Khoá xác thực hiện hành (theo chuỗi)": "Current authentication key (on chain)", "DID người giữ": "Holder's DID",
  "Mã văn bằng": "Credential ID", "Mã trong bằng chứng": "ID in the evidence", "Mã băm nội dung (SHA3-256)": "Content hash (SHA3-256)",
  "Gốc Merkle": "Merkle root", "Số tầng bằng chứng": "Proof depth",
  "Số thuộc tính được tiết lộ": "Attributes disclosed", "Số thuộc tính không được tiết lộ": "Attributes not disclosed",
  "Khoá công khai đơn vị cấp": "Issuer's public key", "Địa chỉ trong bằng chứng": "Address in the evidence", "Địa chỉ trong DID đơn vị cấp": "Address in the issuer's DID",
  "Số văn bằng trong lô": "Credentials in the batch", "Người neo (theo chuỗi)": "Anchored by (on chain)", "Thời điểm neo": "Anchored at",
  "Loại đã neo (theo chuỗi)": "Anchored type (on chain)", "Loại người giữ khai": "Type claimed by the holder",
  "Đơn vị kế nhiệm": "Successor", "Kế nhiệm tiếp theo": "Next successor",
  "CID chứng thư": "Certificate CID", "Băm chứng thư (theo chuỗi)": "Certificate hash (on chain)", "Tên đơn vị": "Issuer name", "Mã đơn vị": "Issuer code",
  "Người phê duyệt (theo chuỗi)": "Approved by (on chain)", "Thời điểm phê duyệt": "Approved at",
  "Thời điểm thu hồi": "Revoked at", "Thời điểm tạm ngưng": "On hold since", "Người tạm ngưng (theo chuỗi)": "Put on hold by (on chain)", "Lý do": "Reason",
  "Chỉ số trạng thái": "Status index", "Số chỉ số của lô (theo chuỗi)": "Indices in the batch (on chain)", "Dải chỉ số của lô": "Index range of the batch",
  "Bắt đầu hiệu lực": "Valid from", "Hết hạn": "Expires", "DID chủ thể văn bằng": "Credential subject's DID", "DID người trình bày": "Presenter's DID",
};
/** Giá trị do chính bộ xác minh sinh ra (loại, lý do, dạng chữ ký); mọi giá trị khác giữ nguyên. */
const VALUES_EN: Record<string, string> = {
  "Bằng cử nhân": "Bachelor's degree", "Bằng thạc sĩ": "Master's degree", "Bằng tiến sĩ": "Doctoral degree", "Bảng điểm": "Academic transcript",
  "Chứng chỉ ngắn hạn": "Micro-credential", "Chứng chỉ uỷ quyền": "Delegation certificate",
  "Khác": "Other", "Lộ khoá": "Key compromised", "Sai dữ liệu": "Incorrect data", "Chủ văn bằng yêu cầu": "Requested by the holder", "Gian lận": "Fraud",
  "Cấp lại": "Reissued", "Quyết định quản trị": "Administrative decision", "Lệnh pháp lý": "Legal order",
  "Chữ ký tách rời (bản cũ)": "Detached signature (old format)",
};
const VALUE_LABELS = new Set(["Loại đã neo (theo chuỗi)", "Loại người giữ khai", "Lý do", "Dạng chữ ký"]);
export const factLabelEn = (label: string): string => FACTS_EN[label] ?? label;
export const factValueEn = (label: string, value: string): string =>
  !VALUE_LABELS.has(label) ? value : label === "Lý do" && value === "Hết hạn" ? "Expired" : value.split(", ").map((v) => VALUES_EN[v] ?? v).join(", ");
/** Nhãn loại văn bằng lấy từ chuỗi. */
export const typeLabelEn = (label: string): string => VALUES_EN[label] ?? label;

const FIELDS_EN: Record<string, string> = {
  "vnu:fullName": "Full name", "vnu:dateOfBirth": "Date of birth", "vnu:birthDate": "Date of birth", "vnu:studentId": "Student ID",
  "vnu:degree": "Degree", "vnu:degreeName": "Degree name", "vnu:majorCode": "Major code", "vnu:major": "Major", "vnu:faculty": "Faculty or school",
  "vnu:graduationYear": "Graduation year", "vnu:classification": "Classification", "vnu:gpa": "Grade point average (GPA)",
  "vnu:totalCredits": "Total credits", "vnu:certificateName": "Certificate name", "vnu:result": "Result", "vnu:courses": "Courses",
  ...Object.fromEntries(GPA_MARKS.map((m) => [gpaClaimName(m), `GPA ${(m / 100).toFixed(2)} or above`])),
  [GPA_COMMIT]: "GPA commitment (used for proofs)",
};
const RANKS_EN: Record<string, string> = { "Xuất sắc": "Excellent", "Giỏi": "Very good", "Khá": "Good", "Trung bình": "Average" };
/** Nhãn thuộc tính; giá trị xếp loại trong nhãn khẳng định giữ cả chữ gốc vì đó là chữ của đơn vị cấp. */
export function fieldLabelEn(key: string, label: string): string {
  const r = thresholdOf(key);
  return r ? `Classification "${r.value}" (${RANKS_EN[r.value]}) or above` : FIELDS_EN[key] ?? label;
}
export const fieldValueEn = (key: string, value: string): string =>
  key === GPA_COMMIT ? "Included, does not reveal the grade"
    : thresholdOf(key) || gpaMarkOf(key) !== null ? (value === "Đạt" ? "Met" : value === "Không đạt" ? "Not met" : value) : value;

/** "2 of 3 credentials valid · 1 revoked". */
export function summarizeStatesEn(status: Record<string, { state: VcState; label: string }>): string {
  const all = Object.values(status);
  if (all.length === 0) return "";
  const others = new Map<string, number>();
  for (const s of all) if (s.state !== "valid") others.set(s.label, (others.get(s.label) ?? 0) + 1);
  const parts = [`${all.filter((s) => s.state === "valid").length} of ${all.length} credentials valid`];
  for (const [label, n] of others) parts.push(`${n} ${(STATUS_EN[label] ?? label).toLowerCase()}`);
  return parts.join(" · ");
}

/** Câu chung theo mã trạng thái: thông điệp của máy chủ chỉ có tiếng Việt. */
export const apiErrorEn = (status: number): string =>
  status === 404 ? "This link does not exist." : status === 410 ? "This link has expired, or the holder has withdrawn it. Its content was deleted from the server."
    : status === 429 ? "Too many requests. Please wait a moment and try again." : status === 400 ? "This link is not valid."
      : status >= 500 ? "The server is not available right now. Please try again later." : "The server could not process this request.";

export const EN_TABLES = { FACTS_EN, VALUES_EN, FIELDS_EN, RANKS_EN, ranks: CLASSIFICATION_RANKS };
