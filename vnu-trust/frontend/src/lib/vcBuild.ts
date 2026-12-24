/**
 * Dựng văn bằng lược đồ v2 (gói `vc_anchor` + `status_list`, 25/11/2026).
 *
 * Khác bản v1:
 *  - mọi VC mang `credentialStatus` gồm HAI mục W3C BitstringStatusListEntry (thu hồi và
 *    tạm ngưng) trỏ tới cùng một chỉ số bit trong danh sách của đơn vị cấp;
 *  - thuộc tính theo LOẠI: văn bằng (không có GPA), bảng điểm, chứng chỉ vi mô; mỗi thuộc tính là một mục
 *    tiết lộ chọn lọc (selectiveDisclosure.ts), `credentialSubject` chỉ mang DID và các giá trị băm;
 *  - `contentHash` = SHA3-256 của nội dung văn bằng (bỏ `proof`, bỏ `vnu:disclosures`) tuần tự hoá tất định
 *    (bất biến #5) và là LÁ của cây Merkle của lô — chuỗi chỉ giữ gốc.
 */
import { sha3_256Hex, type UnlockedWallet } from "./wallet";
import { createProof } from "./dataIntegrity";
import { getBackend } from "./backend";
import { credentialNaming } from "./vcDisplay";
import { concealSubject, DISCLOSURES_KEY, OPENINGS_KEY } from "./selectiveDisclosure";
import { classificationThresholds, GPA_COMMIT, gpaThresholds, gpaTo100, MAJOR_CODE_RE, type CatalogView } from "./catalog";
import { commitGpa } from "./gpaProof";

export type VcKind = "degree" | "transcript" | "micro";

/** Bit loại văn bằng (khớp constants.move): 1/2/4 văn bằng, 8 bảng điểm, 16 chứng chỉ vi mô. */
export const vcKindOf = (vcType: number): VcKind =>
  vcType === 8 ? "transcript" : vcType === 16 ? "micro" : "degree";

const TYPE_NAME: Record<VcKind, string> = {
  degree: "VNUDegreeCredential",
  transcript: "VNUTranscriptCredential",
  micro: "VNUMicroCredential",
};

/** Một dòng người nhận trong lô. Chỉ các trường hợp với loại văn bằng được dùng. */
export interface RecipientForm {
  holderAddress: string; holderDid: string; fullName: string;
  // văn bằng
  dateOfBirth: string; studentId: string; majorCode: string; major: string; faculty: string; year: string; classification: string;
  // bảng điểm (dùng thêm fullName, studentId)
  gpa: string; totalCredits: string; courses: string;
  // chứng chỉ vi mô (dùng thêm fullName)
  certificateName: string; result: string;
}

export const emptyRecipient = (): RecipientForm => ({
  holderAddress: "", holderDid: "", fullName: "",
  dateOfBirth: "", studentId: "", majorCode: "", major: "", faculty: "", year: "", classification: "",
  gpa: "", totalCredits: "", courses: "",
  certificateName: "", result: "",
});

// Xếp loại không nằm ở đây: bắt buộc với bậc đại học, được trống với sau đại học (xem recipientProblem).
const REQUIRED: Record<VcKind, (keyof RecipientForm)[]> = {
  degree: ["fullName", "dateOfBirth", "studentId", "majorCode", "major", "faculty", "year"],
  transcript: ["fullName", "studentId", "gpa", "totalCredits"],
  micro: ["fullName", "certificateName", "result"],
};

/** Tuỳ chọn kiểm thêm một dòng người nhận. Không truyền = bậc đại học, chỉ kiểm dạng. */
export interface RecipientCheckOpts {
  /** Văn bằng sau đại học (thạc sĩ, tiến sĩ): được bỏ trống xếp loại. */
  postgrad?: boolean;
  /** Danh mục đã đọc được; thành phần `null` = không đọc được ⇒ bỏ kiểm thuộc danh mục, chỉ kiểm dạng. */
  catalog?: CatalogView;
}

/** Bit loại văn bằng sau đại học (2 thạc sĩ, 4 tiến sĩ). */
export const isPostgrad = (vcType: number): boolean => vcType === 2 || vcType === 4;

/** Câu báo lỗi nếu dòng chưa đủ thông tin, `null` nếu dùng được. */
export function recipientProblem(kind: VcKind, r: RecipientForm, opts: RecipientCheckOpts = {}): string | null {
  if (!/^0x[0-9a-fA-F]{1,64}$/.test(r.holderAddress.trim())) return "Địa chỉ ví người nhận chưa đúng dạng 0x…";
  if (r.holderDid.trim().length < 8) return "Thiếu DID người nhận";
  if (REQUIRED[kind].some((k) => r[k].trim() === "")) return "Còn trường bắt buộc chưa điền";
  // Năm tốt nghiệp: đúng 4 chữ số, 1950..năm sau (chặn gõ đè kiểu "20262026").
  if (kind === "degree") {
    const y = r.year.trim();
    if (!/^\d{4}$/.test(y) || Number(y) < 1950 || Number(y) > new Date().getFullYear() + 1) return "Năm tốt nghiệp phải là 4 chữ số (ví dụ 2026)";
    // Mã ngành đúng 7 chữ số; đọc được danh mục (và có mục) thì phải thuộc danh mục của đơn vị cấp.
    const code = r.majorCode.trim();
    if (!MAJOR_CODE_RE.test(code)) return "Mã ngành phải đúng 7 chữ số";
    const majors = opts.catalog?.majors;
    if (majors && majors.length > 0 && !majors.some((m) => m.code === code)) return `Mã ngành ${code} không có trong danh mục ngành của đơn vị cấp`;
    // Xếp loại: đúng một giá trị trong danh mục; sau đại học được trống.
    const c = r.classification.trim();
    if (c === "") {
      if (!opts.postgrad) return "Còn trường bắt buộc chưa điền";
    } else {
      const list = opts.catalog?.classifications;
      if (list && !list.includes(c)) return `Xếp loại "${c}" không thuộc danh mục (${list.join(", ")})`;
    }
  }
  return null;
}

/** Học phần: mỗi dòng `tên; tín chỉ; điểm`. Dòng trống bị bỏ. */
function parseCourses(text: string): { name: string; credits: string; grade: string }[] {
  return text.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
    const [name = "", credits = "", grade = ""] = l.split(";").map((x) => x.trim());
    return { name, credits, grade };
  });
}

/** Thuộc tính của người nhận theo loại, theo thứ tự biểu mẫu; mỗi khoá thành một mục tiết lộ chọn lọc. */
function buildAttributes(kind: VcKind, r: RecipientForm): Record<string, unknown> {
  const t = (s: string) => s.trim();
  const base = { "vnu:fullName": t(r.fullName) };
  if (kind === "degree") {
    return {
      ...base,
      "vnu:dateOfBirth": t(r.dateOfBirth),
      "vnu:studentId": t(r.studentId),
      "vnu:majorCode": t(r.majorCode),
      "vnu:major": t(r.major),
      "vnu:faculty": t(r.faculty),
      "vnu:graduationYear": t(r.year),
      // Sau đại học được bỏ trống: không ghi trường rỗng (bộ yêu cầu xác minh coi "không có" là không có).
      ...(t(r.classification) !== "" ? { "vnu:classification": t(r.classification), ...classificationThresholds(t(r.classification)) } : {}),
    };
  }
  if (kind === "transcript") {
    const courses = parseCourses(r.courses);
    return {
      ...base,
      "vnu:studentId": t(r.studentId),
      "vnu:gpa": t(r.gpa),
      ...gpaThresholds(r.gpa),
      "vnu:totalCredits": t(r.totalCredits),
      ...(courses.length ? { "vnu:courses": courses } : {}),
    };
  }
  return { ...base, "vnu:certificateName": t(r.certificateName), "vnu:result": t(r.result) };
}

/** Điền lại biểu mẫu từ chủ thể văn bằng đã giải mã (`disclosedSubject`, cấp lại). Thiếu trường thì để trống. */
export function recipientFromSubject(
  subj: Record<string, unknown>, holderAddress: string, holderDid: string,
): RecipientForm {
  const s = (k: string) => (subj[k] == null ? "" : String(subj[k]));
  const courses = Array.isArray(subj["vnu:courses"])
    ? (subj["vnu:courses"] as { name?: unknown; credits?: unknown; grade?: unknown }[])
      .map((c) => `${String(c.name ?? "")}; ${String(c.credits ?? "")}; ${String(c.grade ?? "")}`).join("\n")
    : "";
  return {
    holderAddress, holderDid,
    fullName: s("vnu:fullName"), dateOfBirth: s("vnu:dateOfBirth"), studentId: s("vnu:studentId"),
    majorCode: s("vnu:majorCode"), major: s("vnu:major"), faculty: s("vnu:faculty"), year: s("vnu:graduationYear"),
    classification: s("vnu:classification"),
    gpa: s("vnu:gpa"), totalCredits: s("vnu:totalCredits"), courses,
    certificateName: s("vnu:certificateName"), result: s("vnu:result"),
  };
}

// credentialTitle / credentialDescription đã dời sang vcDisplay.ts (thuần, chạy được dưới tsx).

/**
 * URL gốc công khai của backend đang chọn — nơi `GET /status/:issuer/:purpose` trả danh
 * sách trạng thái. Đường tương đối (proxy của Vite) thì thêm `location.origin`.
 */
export function statusBase(): string {
  const b = getBackend().base;
  return /^https?:\/\//i.test(b) ? b : `${location.origin}${b}`;
}

const statusEntry = (issuerAddress: string, purpose: "revocation" | "suspension", idx: number) => {
  const list = `${statusBase()}/status/${issuerAddress}/${purpose}`;
  return {
    id: `${list}#${idx}`,
    type: "BitstringStatusListEntry",
    statusPurpose: purpose,
    statusListIndex: String(idx),
    statusListCredential: list,
  };
};

export interface BuiltCredential {
  vcId: string;
  issuedAt: string;
  expiresIso: string | null;
  vc: Record<string, unknown>;
  contentHash: string;
  proofValue: string;
}

/** Trường muối của văn bằng và độ dài (byte) — Mục 3.5.4 khoá luận. */
export const SALT_FIELD = "vnu:salt";
export const SALT_BYTES = 16;
/** 16 byte ngẫu nhiên an toàn mật mã, mã base64url không đệm (22 ký tự). */
export function newSalt(): string {
  const b = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  let bin = "";
  for (const x of b) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Dựng nội dung văn bằng và các giá trị gửi backend. Dùng chung cho cấp theo lô và cấp
 * lại; văn bằng cấp lại mang thêm `vnu:replaces` trỏ về văn bằng cũ.
 */
export function buildCredential(
  wallet: UnlockedWallet,
  vcType: number,
  r: RecipientForm,
  statusIndex: number,
  expiresAt: string,
  replaces: string | null,
): BuiltCredential {
  const kind = vcKindOf(vcType);
  const vcId = `urn:uuid:${crypto.randomUUID()}`;
  const issuedAt = new Date().toISOString();
  const expiresIso = expiresAt ? new Date(expiresAt).toISOString() : null;
  if (expiresIso && expiresIso <= issuedAt) throw new Error("Thời điểm hết hạn phải sau thời điểm cấp");

  // Không chứa thuộc tính nào của người nhận (người học có thể giấu) và không ghi tên đơn vị tự khai
  // (tên đơn vị lấy từ chứng thư phê duyệt khi xác minh).
  const { name: credName, description: credDescription } = credentialNaming(vcType);
  // Cam kết GPA là một thuộc tính được đơn vị cấp ký; giá trị mở đi riêng. Mỗi lần cấp (kể cả cấp lại) sinh r mới.
  const g = kind === "transcript" ? gpaTo100(r.gpa) : null;
  const sealed = g === null ? null : { g, ...commitGpa(g) };
  const { credentialSubject, disclosures } = concealSubject(
    r.holderDid.trim(), { ...buildAttributes(kind, r), ...(sealed ? { [GPA_COMMIT]: sealed.commit } : {}) }, newSalt);

  const vc: Record<string, unknown> = {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      { vnu: "https://vnu.edu.vn/credentials/v2#" },
    ],
    id: vcId,
    type: ["VerifiableCredential", TYPE_NAME[kind]],
    // VC Data Model 2.0 "Names and Descriptions": tự mô tả, nằm trong phần băm và ký.
    name: credName,
    description: credDescription,
    issuer: wallet.did,
    validFrom: issuedAt,
    credentialSubject,
    credentialStatus: [
      statusEntry(wallet.address, "revocation", statusIndex),
      statusEntry(wallet.address, "suspension", statusIndex),
    ],
  };
  if (expiresIso) vc.validUntil = expiresIso;
  if (replaces) vc["vnu:replaces"] = replaces;
  // Muối riêng của từng văn bằng (128 bit, base64url), nằm trong phần băm và ký, không hiển thị trên giao diện.
  // Chặn tấn công dò trên giá trị băm: kẻ không cầm văn bằng không biết muối, kể cả bạn cùng lô giữ lá anh em
  // trong bằng chứng Merkle, và cả lô một văn bằng (gốc = lá). Cấp lại luôn sinh muối mới.
  vc[SALT_FIELD] = newSalt();

  // contentHash và chữ ký tính trên VC CHƯA có proof và CHƯA có các mục thuộc tính; cả hai gắn vào bản niêm phong sau khi ký.
  const secured = createProof(vc, { wallet, purpose: "assertionMethod", created: issuedAt });
  return {
    vcId, issuedAt, expiresIso,
    vc: { ...secured, [DISCLOSURES_KEY]: disclosures, ...(sealed ? { [OPENINGS_KEY]: { [GPA_COMMIT]: { g: sealed.g, r: sealed.r } } } : {}) },
    contentHash: sha3_256Hex(vc),
    proofValue: (secured.proof as { proofValue: string }).proofValue,
  };
}
