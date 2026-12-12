/**
 * Trình bày nội dung `credentialSubject` của một văn bằng cho bên xác minh.
 *
 * Thuần (không đụng `import.meta.env`) để chạy được dưới tsx. Chỉ dựng dữ liệu hiển thị; việc
 * QUYẾT ĐỊNH có hiện hay không thuộc `ClientReport.authenticByVcId` (verify.ts).
 *
 * Trường biết tên hiện theo thứ tự cố định, nhãn trùng biểu mẫu cấp (Issuer.tsx). Trường lạ
 * (không có trong biểu mẫu hiện tại) vẫn hiện, nhãn là tên trường gốc, để bên xác minh không bị
 * giấu phần nào của nội dung đã được đơn vị cấp ký.
 */
import { maskLabel } from "./constants";

export interface SubjectRow { key: string; label: string; value: string }
export interface CourseRow { name: string; credits: string; grade: string }
export interface SubjectView {
  rows: SubjectRow[];
  /** Học phần (bảng điểm); rỗng nếu không có. */
  courses: CourseRow[];
}

const LABELS: Array<[string, string]> = [
  ["vnu:fullName", "Họ và tên"],
  ["vnu:dateOfBirth", "Ngày sinh"],
  ["vnu:birthDate", "Ngày sinh"],
  ["vnu:studentId", "Mã sinh viên"],
  ["vnu:degree", "Văn bằng"],
  ["vnu:degreeName", "Tên văn bằng"],
  ["vnu:major", "Ngành"],
  ["vnu:faculty", "Khoa hoặc trường"],
  ["vnu:graduationYear", "Năm tốt nghiệp"],
  ["vnu:classification", "Xếp loại"],
  ["vnu:gpa", "Điểm trung bình (GPA)"],
  ["vnu:totalCredits", "Tổng số tín chỉ"],
  ["vnu:certificateName", "Tên chứng chỉ"],
  ["vnu:result", "Kết quả"],
];
const KNOWN = new Map(LABELS);

/** Nhãn tiếng Việt của một thuộc tính `vnu:…`; không biết thì trả nguyên tên. */
export const fieldLabel = (key: string): string => (key === "vnu:courses" ? "Danh sách học phần" : KNOWN.get(key) ?? key);

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

/** Giá trị vô hướng thành chuỗi; đối tượng/mảng lạ thì tuần tự hoá JSON để không mất dữ liệu. */
const show = (v: unknown): string =>
  typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : JSON.stringify(v);

/** Ngày dạng YYYY-MM-DD hiện theo kiểu Việt Nam (dd/mm/yyyy); dạng khác giữ nguyên. */
const showDate = (v: string): string => {
  const m = v.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  return m ? `${m[3]}/${m[2]}/${m[1]}` : v;
};

export function subjectView(vc: unknown): SubjectView {
  const subj = isObj(vc) && isObj(vc.credentialSubject) ? vc.credentialSubject : {};
  const rows: SubjectRow[] = [];
  for (const [key, label] of LABELS) {
    const v = subj[key];
    if (v === undefined || v === null || v === "") continue;
    const s = show(v);
    rows.push({ key, label, value: key === "vnu:dateOfBirth" || key === "vnu:birthDate" ? showDate(s) : s });
  }
  for (const [key, v] of Object.entries(subj)) {
    if (key === "id" || key === "vnu:courses" || KNOWN.has(key) || v === undefined || v === null || v === "") continue;
    rows.push({ key, label: key, value: show(v) });
  }
  const courses: CourseRow[] = Array.isArray(subj["vnu:courses"])
    ? (subj["vnu:courses"] as unknown[]).filter(isObj).map((c) => ({
      name: show(c.name ?? ""), credits: show(c.credits ?? ""), grade: show(c.grade ?? ""),
    }))
    : [];
  return { rows, courses };
}

/** Họ tên ghi trong văn bằng (`vnu:fullName`), rỗng nếu không có. */
export function subjectName(vc: unknown): string {
  const subj = isObj(vc) && isObj(vc.credentialSubject) ? vc.credentialSubject : {};
  return typeof subj["vnu:fullName"] === "string" ? subj["vnu:fullName"].trim() : "";
}

/**
 * Tiêu đề hiển thị của một văn bằng đã giải mã. `trusted` = true (đã xác thực) thì ưu tiên `name`
 * do đơn vị cấp ký; chưa xác thực thì không hiện bất cứ chữ nào do người trình bày khai
 * (ngành, tên chứng chỉ, name): chỉ nhãn loại lấy từ chuỗi.
 */
export function credentialTitle(plain: Record<string, unknown> | null, vcType: number, trusted = false): string {
  if (trusted && typeof plain?.name === "string" && plain.name.trim() !== "") return plain.name;
  if (!trusted) return maskLabel(vcType);
  return vaultTitle(plain, vcType);
}

/** Tiêu đề trong két: dữ liệu của chính người giữ (đã kiểm khi lưu), nên hiện thêm ngành/tên chứng chỉ để phân biệt các văn bằng cùng loại. */
export function vaultTitle(plain: Record<string, unknown> | null, vcType: number): string {
  const subj = plain?.credentialSubject as Record<string, unknown> | undefined;
  const extra = vcType === 8 ? null : vcType === 16 ? subj?.["vnu:certificateName"] : subj?.["vnu:major"];
  return extra ? `${maskLabel(vcType)}: ${String(extra)}` : maskLabel(vcType);
}

/**
 * `name` và `description` ghi vào văn bằng khi cấp. Chỉ dùng dữ liệu của chính biểu mẫu (không có tên đơn vị
 * tự khai: tên đơn vị chỉ đáng tin khi lấy từ chứng thư phê duyệt trên chuỗi). Bit loại như vcKindOf (vcBuild.ts):
 * 8 bảng điểm, 16 chứng chỉ vi mô, còn lại văn bằng.
 */
export function credentialNaming(
  vcType: number, subject: { fullName: string; major?: string; certificateName?: string },
): { name: string; description: string } {
  const extra = (vcType === 8 ? "" : vcType === 16 ? subject.certificateName ?? "" : subject.major ?? "").trim();
  const name = extra ? `${maskLabel(vcType)} — ${extra}` : maskLabel(vcType);
  return { name, description: `${name} cấp cho ${subject.fullName.trim()}.` };
}

/** Mô tả một dòng của văn bằng đã xác thực; chưa xác thực hoặc không có thì `null`. */
export function credentialDescription(plain: Record<string, unknown> | null, trusted: boolean): string | null {
  return trusted && typeof plain?.description === "string" && plain.description.trim() !== "" ? plain.description : null;
}
