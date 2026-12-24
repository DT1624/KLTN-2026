/**
 * Danh mục (T2): xếp loại cố định có thứ bậc và danh mục ngành do từng đơn vị cấp quản lý.
 * Hợp đồng API: docs/API.md ("Danh mục"); kiểm ở backend-go/internal/handlers/catalog.go.
 *
 * Không dùng React; `backend.ts` đọc `import.meta.env?.` có dấu hỏi nên chạy được dưới tsx như vcBuild.ts.
 */
import { api } from "./api";

export interface Classification { value: string; rank: number }
export interface Major { code: string; name: string }

/** Danh mục ngành tối đa 200 mục, mã đúng 7 chữ số, tên 2..200 ký tự (khớp catalog.go). */
export const MAX_MAJORS = 200;
export const MAJOR_CODE_RE = /^\d{7}$/;
export const MAJOR_NAME_MIN = 2;
export const MAJOR_NAME_MAX = 200;
/** Trần `limit` của GET /issuers/{a}/majors. */
const MAJORS_PAGE = 100;

/**
 * Thứ bậc xếp loại CỐ ĐỊNH, nguồn duy nhất cho phép so điều kiện "xếp loại từ ... trở lên" (requestMatch). Không lấy thứ bậc từ
 * máy chủ: dịch vụ không được quyết định văn bằng nào đạt điều kiện của bên hỏi. Thứ tự từ cao xuống thấp.
 */
export const CLASSIFICATION_RANKS: Classification[] = [
  { value: "Xuất sắc", rank: 4 }, { value: "Giỏi", rank: 3 }, { value: "Khá", rank: 2 }, { value: "Trung bình", rank: 1 },
];
/** Tên cũ của hằng trên (còn dùng làm danh sách hiển thị khi không đọc được `/catalog/classifications`). */
export const FALLBACK_CLASSIFICATIONS: Classification[] = CLASSIFICATION_RANKS;

/** Tên mục khẳng định ký sẵn "xếp loại từ bậc `rank` trở lên": người học mở mục này thay cho xếp loại thật. */
export const thresholdName = (rank: number): string => `vnu:classificationGte${rank}`;
/** Bậc của một mục khẳng định, `null` nếu tên không phải mục khẳng định. */
export const thresholdOf = (name: string): Classification | null => CLASSIFICATION_RANKS.find((r) => thresholdName(r.rank) === name) ?? null;
/**
 * Các mục khẳng định ghi vào văn bằng có xếp loại này. Luôn đủ MỌI bậc, kể cả bậc không đạt (`false`): văn bằng công khai số lượng băm,
 * bỏ mục `false` thì đếm số băm là biết xếp loại. Xếp loại ngoài thứ bậc ⇒ không có mục nào (không so được).
 */
export function classificationThresholds(value: string): Record<string, boolean> {
  const have = CLASSIFICATION_RANKS.find((r) => r.value === value);
  return have ? Object.fromEntries(CLASSIFICATION_RANKS.map((r) => [thresholdName(r.rank), have.rank >= r.rank])) : {};
}

/** Mốc GPA (thang 4, nhân 100) được đơn vị cấp ký sẵn trên bảng điểm. So sánh luôn bằng số nguyên. */
export const GPA_MARKS = [200, 250, 320, 360] as const;
/** Thuộc tính mang cam kết Pedersen của GPA, dùng cho bằng chứng mốc bất kỳ (gpaProof.ts). */
export const GPA_COMMIT = "vnu:gpaCommit";
export const gpaClaimName = (mark: number): string => `vnu:gpaGte${mark}`;
export const gpaMarkOf = (name: string): number | null => GPA_MARKS.find((m) => gpaClaimName(m) === name) ?? null;
/** "3,2" hay "3.20" → 320. Ghép chuỗi thay vì nhân số thực; dạng khác hoặc quá 4,00 ⇒ null (không đoán). */
export function gpaTo100(value: string): number | null {
  const m = /^([0-4])(?:[.,](\d{1,2}))?$/.exec(value.trim());
  if (!m) return null;
  const n = Number(m[1]! + (m[2] ?? "").padEnd(2, "0"));
  return n > 400 ? null : n;
}
export const formatGpa = (t: number): string => `${Math.floor(t / 100)},${String(t % 100).padStart(2, "0")}`;
/** Luôn đủ MỌI mốc kể cả `false`, cùng lý do như classificationThresholds; GPA không đọc được ⇒ không có mục nào. */
export function gpaThresholds(value: string): Record<string, boolean> {
  const g = gpaTo100(value);
  return g === null ? {} : Object.fromEntries(GPA_MARKS.map((m) => [gpaClaimName(m), g >= m]));
}

/** Ảnh chụp danh mục dùng để kiểm một dòng người nhận; `null` = không đọc được (chỉ kiểm dạng). */
export interface CatalogView {
  classifications: string[] | null;
  majors: Major[] | null;
}

/** Xếp loại từ cao xuống thấp. */
export const sortClassifications = (c: Classification[]): Classification[] => [...c].sort((a, b) => b.rank - a.rank);

export const fetchClassifications = () => api.getAnonymous<Classification[]>("/catalog/classifications");

/** Toàn bộ danh mục ngành của một đơn vị (≤ 200 mục, đọc theo trang 100). */
export async function fetchMajors(address: string): Promise<Major[]> {
  const out: Major[] = [];
  for (let offset = 0; ; offset += MAJORS_PAGE) {
    const p = await api.getAnonymous<{ items: Major[]; total: number }>(
      `/issuers/${encodeURIComponent(address)}/majors?limit=${MAJORS_PAGE}&offset=${offset}`);
    out.push(...p.items);
    if (p.items.length === 0 || out.length >= p.total) return out;
  }
}

/** PUT /issuer/majors: thay TOÀN BỘ danh mục của người đang đăng nhập. */
export async function saveMajors(majors: Major[]): Promise<{ count: number }> {
  const data = await api.put<{ count: number } | undefined>("/issuer/majors", { majors });
  return data ?? { count: majors.length };
}

/** Lỗi của danh sách ngành đang soạn (đúng luật máy chủ, để báo trước khi gửi); `null` nếu ổn. */
export function majorsProblem(majors: Major[]): string | null {
  if (majors.length > MAX_MAJORS) return `Tối đa ${MAX_MAJORS} ngành`;
  const seen = new Set<string>();
  for (let i = 0; i < majors.length; i++) {
    const m = majors[i]!;
    if (!MAJOR_CODE_RE.test(m.code)) return `Dòng ${i + 1}: mã ngành phải đúng 7 chữ số`;
    const n = [...m.name.trim()].length;
    if (n < MAJOR_NAME_MIN || n > MAJOR_NAME_MAX) return `Dòng ${i + 1}: tên ngành dài ${MAJOR_NAME_MIN}..${MAJOR_NAME_MAX} ký tự`;
    if (seen.has(m.code)) return `Dòng ${i + 1}: mã ngành ${m.code} bị trùng`;
    seen.add(m.code);
  }
  return null;
}
