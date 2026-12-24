/**
 * Nhập danh sách người nhận từ tệp CSV (T4) hoặc Excel .xlsx (24/12/2026), chạy hoàn toàn trong trình duyệt: tệp không gửi đi đâu.
 * Hai định dạng chỉ khác khâu đọc tệp; từ bản ghi trở đi dùng chung một đường kiểm (`parseRecipientRecords`).
 *
 * Thuần (không React, không mạng) nên chạy được dưới tsx. Luật kiểm từng dòng dùng chung `recipientProblem` của
 * vcBuild.ts (cùng luật với biểu mẫu nhập tay, gồm danh mục ngành/xếp loại); ở đây chỉ thêm phần riêng của tệp:
 * ánh xạ cột, ngày sinh, người nhận trùng, trần số dòng.
 */
import {
  emptyRecipient, recipientProblem, vcKindOf,
  type RecipientCheckOpts, type RecipientForm, type VcKind,
} from "./vcBuild";
import { gpaTo100 } from "./catalog";
import { writeXlsx, type SheetRecord } from "./xlsx";

/** Số dòng tối đa của một tệp = số văn bằng tối đa của một lô (MAX_BATCH_ITEMS ở issueBatch.ts; không import để giữ module thuần). */
export const CSV_MAX_ROWS = 1024;
/** Tệp quá lớn thì không đọc (1024 dòng chỉ cỡ vài trăm KB; chặn tệp nhầm). */
export const CSV_MAX_BYTES = 4 * 1024 * 1024;

export type CsvDelimiter = "," | ";";

// ---------- Tách CSV (RFC 4180) ----------

export interface CsvRecord { /** Dòng vật lý (từ 1) nơi bản ghi bắt đầu. */ line: number; cells: string[] }

/** Dấu phân cách = `;` nếu dòng đầu (ngoài ngoặc kép) có nhiều `;` hơn `,`, còn lại là `,`. */
function detectDelimiter(src: string): CsvDelimiter {
  let inQ = false, commas = 0, semis = 0;
  for (const ch of src) {
    if (ch === '"') inQ = !inQ;
    else if (!inQ) {
      if (ch === "\n" || ch === "\r") break;
      if (ch === ",") commas++;
      else if (ch === ";") semis++;
    }
  }
  return semis > commas ? ";" : ",";
}

/**
 * Tách văn bản CSV: bỏ BOM, tự nhận `,`/`;`, ngoặc kép có `""`, ô được phép chứa dấu phân cách và xuống dòng.
 * Dòng trống bị bỏ. Ngoặc kép chưa đóng ⇒ `error` (các bản ghi trả về không dùng được).
 */
export function parseCsv(text: string): { records: CsvRecord[]; delimiter: CsvDelimiter; error: string | null } {
  const src = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const delimiter = detectDelimiter(src);
  const records: CsvRecord[] = [];
  let cells: string[] = [];
  let cell = "";
  let inQ = false, atCellStart = true;
  let line = 1, recLine = 1;
  const endCell = () => { cells.push(cell.replace(/\r\n?/g, "\n")); cell = ""; atCellStart = true; };
  const endRecord = () => {
    endCell();
    if (cells.some((c) => c.trim() !== "")) records.push({ line: recLine, cells });
    cells = [];
  };
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]!;
    if (inQ) {
      if (ch === '"') {
        if (src[i + 1] === '"') { cell += '"'; i++; } else inQ = false;
      } else { if (ch === "\n") line++; cell += ch; }
      continue;
    }
    if (ch === '"' && atCellStart) { inQ = true; atCellStart = false; continue; }
    if (ch === delimiter) { endCell(); continue; }
    if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && src[i + 1] === "\n") i++;
      endRecord();
      line++;
      recLine = line;
      continue;
    }
    cell += ch;
    atCellStart = false;
  }
  if (inQ) return { records: [], delimiter, error: `Dấu ngoặc kép mở ở dòng ${recLine} không được đóng` };
  if (cell !== "" || cells.length > 0) endRecord();
  return { records, delimiter, error: null };
}

/**
 * Thoát một ô khi ghi CSV, dùng chung cho mọi tệp xuất. Ô mà bảng tính sẽ hiểu là công thức (bắt đầu bằng = + - @, kể cả sau
 * khoảng trắng, hoặc bằng TAB/CR) được thêm ' phía trước; bọc ngoặc kép nếu có dấu phân cách, ngoặc kép hoặc xuống dòng.
 */
export const csvCell = (s: string, d: CsvDelimiter = ","): string => {
  const v = /^\s*[=+\-@]|^[\t\r]/.test(s) ? `'${s}` : s;
  return v.includes(d) || /["\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
};

// ---------- Cột ----------

/** Bỏ dấu, hạ chữ thường, chỉ giữ chữ-số: "Địa chỉ ví" ≡ "dia chi vi" ≡ "diachivi". */
export const headerKey = (s: string): string =>
  s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[đĐ]/g, "d").toLowerCase().replace(/[^a-z0-9]/g, "");

/** Tên cột chấp nhận cho từng trường (tiếng Việt có dấu/không dấu và tên kỹ thuật); phần tử đầu là nhãn trong CSV mẫu. */
const ALIASES: Record<keyof RecipientForm, string[]> = {
  holderAddress: ["Địa chỉ ví người nhận", "Địa chỉ ví", "Ví người nhận", "Ví", "holderAddress", "address"],
  holderDid: ["DID người nhận", "DID", "holderDid"],
  fullName: ["Họ và tên", "Họ tên", "Tên người nhận", "fullName", "name"],
  dateOfBirth: ["Ngày sinh", "dateOfBirth", "birthDate", "dob"],
  studentId: ["Mã sinh viên", "MSSV", "Mã SV", "studentId"],
  majorCode: ["Mã ngành", "majorCode"],
  major: ["Tên ngành", "Ngành", "major"],
  faculty: ["Khoa hoặc trường", "Khoa", "Trường", "faculty"],
  year: ["Năm tốt nghiệp", "Năm", "year", "graduationYear"],
  classification: ["Xếp loại", "classification"],
  gpa: ["GPA", "Điểm trung bình", "gpa"],
  totalCredits: ["Tổng tín chỉ", "Tín chỉ", "totalCredits"],
  courses: ["Học phần", "Danh sách học phần", "courses"],
  certificateName: ["Tên chứng chỉ", "Chứng chỉ", "certificateName"],
  result: ["Kết quả", "result"],
};

const COMMON: (keyof RecipientForm)[] = ["holderAddress", "holderDid", "fullName"];
/** Cột dùng theo loại, đúng thứ tự biểu mẫu (và thứ tự trong CSV mẫu). */
const KIND_COLS: Record<VcKind, (keyof RecipientForm)[]> = {
  degree: [...COMMON, "dateOfBirth", "studentId", "majorCode", "major", "faculty", "year", "classification"],
  transcript: [...COMMON, "studentId", "gpa", "totalCredits", "courses"],
  micro: [...COMMON, "certificateName", "result"],
};
/** Cột không bắt buộc có mặt: học phần của bảng điểm; xếp loại của bậc sau đại học (xem requiredCols). */
const requiredCols = (kind: VcKind, postgrad: boolean): (keyof RecipientForm)[] =>
  KIND_COLS[kind].filter((k) => k !== "courses" && !(k === "classification" && postgrad));

const labelOf = (k: keyof RecipientForm) => ALIASES[k][0]!;

const KEY_TO_FIELD = new Map<string, keyof RecipientForm>();
for (const f of Object.keys(ALIASES) as (keyof RecipientForm)[]) for (const a of ALIASES[f]) KEY_TO_FIELD.set(headerKey(a), f);

// ---------- Kiểm và ánh xạ ----------

export interface CsvRowResult {
  /** Dòng của tệp (từ 1; dòng tiêu đề là 1). */
  line: number;
  form: RecipientForm;
  problems: string[];
}

export interface CsvParseResult {
  rows: CsvRowResult[];
  /** Lỗi chung của tệp (thiếu cột, quá trần, sai định dạng…): có lỗi chung thì `rows` rỗng. */
  general: string[];
  /** Cảnh báo, không chặn dòng nào (khác `problems`): dòng vẫn cấp được. */
  warnings: string[];
  /** Tiêu đề cột không dùng (lạ, hoặc của loại văn bằng khác): bỏ qua, chỉ báo. */
  ignoredColumns: string[];
  delimiter: CsvDelimiter;
}

export interface CsvParseOpts {
  vcType: number;
  /** Danh mục + sau đại học, truyền thẳng cho recipientProblem. */
  check?: RecipientCheckOpts;
  /** Địa chỉ ví người nhận đã có trong lô (để bắt trùng với dòng nhập tay). */
  existingAddresses?: string[];
  /** Bảng ghép mã sinh viên (chữ thường) → ví (pairing.ts): có thì tệp được bỏ cột địa chỉ và DID, điền theo mã sinh viên. */
  pairs?: Map<string, { address: string; did: string }>;
}

const normAddr = (a: string) => "0x" + a.trim().replace(/^0x/i, "").toLowerCase().padStart(64, "0");

/** Ngày sinh: nhận `YYYY-MM-DD` hoặc `DD/MM/YYYY`, đổi về dạng ISO; `null` nếu không phải ngày có thật trong quá khứ. */
export function normalizeDate(s: string): string | null {
  const t = s.trim();
  let y: number, m: number, d: number;
  let mt = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(t);
  if (mt) { y = +mt[1]!; m = +mt[2]!; d = +mt[3]!; } else {
    mt = /^(\d{1,2})\/(\d{1,2})\/(\d{4})$/.exec(t);
    if (!mt) return null;
    d = +mt[1]!; m = +mt[2]!; y = +mt[3]!;
  }
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) return null;
  if (y < 1900 || dt.getTime() > Date.now()) return null;
  return `${String(y).padStart(4, "0")}-${String(m).padStart(2, "0")}-${String(d).padStart(2, "0")}`;
}

/** Đưa xếp loại gõ khác hoa-thường/dấu về đúng giá trị trong danh mục; không khớp thì giữ nguyên (recipientProblem sẽ báo). */
function canonicalClassification(v: string, list: string[] | null | undefined): string {
  const t = v.trim();
  if (!list || t === "") return t;
  if (list.includes(t)) return t;
  const hit = list.filter((c) => headerKey(c) === headerKey(t));
  return hit.length === 1 ? hit[0]! : t;
}

/**
 * Đọc CSV → danh sách người nhận có kiểm lỗi từng dòng. Dòng đầu là tiêu đề. Cột lạ bị bỏ qua (báo trong `ignoredColumns`);
 * thiếu cột bắt buộc của loại văn bằng, tiêu đề lặp, hoặc quá {@link CSV_MAX_ROWS} dòng là lỗi chung.
 */
export function parseRecipientsCsv(text: string, o: CsvParseOpts): CsvParseResult {
  const { records, delimiter, error } = parseCsv(text);
  if (error) return { rows: [], general: [error], warnings: [], ignoredColumns: [], delimiter };
  return parseRecipientRecords(records, o, delimiter);
}

/** Phần chung của CSV và Excel: ánh xạ tiêu đề và kiểm từng dòng. */
export function parseRecipientRecords(records: (CsvRecord & Partial<SheetRecord>)[], o: CsvParseOpts, delimiter: CsvDelimiter = ","): CsvParseResult {
  const kind = vcKindOf(o.vcType);
  const postgrad = !!o.check?.postgrad;
  if (records.length === 0) return { rows: [], general: ["Tệp trống"], warnings: [], ignoredColumns: [], delimiter };

  // Tiêu đề → trường.
  const header = records[0]!.cells;
  const colField: (keyof RecipientForm | null)[] = [];
  const ignored: string[] = [];
  const seen = new Map<keyof RecipientForm, string>();
  const general: string[] = [];
  const accepted = new Set(KIND_COLS[kind]);
  if (o.pairs?.size) accepted.add("studentId"); // chứng chỉ không có trường này nhưng vẫn dùng để tra ví
  for (const raw of header) {
    const f = KEY_TO_FIELD.get(headerKey(raw)) ?? null;
    if (!f || !accepted.has(f)) { colField.push(null); if (raw.trim()) ignored.push(raw.trim()); continue; }
    const prev = seen.get(f);
    if (prev !== undefined) general.push(`Hai cột cùng chỉ "${labelOf(f)}": "${prev}" và "${raw.trim()}"`);
    seen.set(f, raw.trim());
    colField.push(f);
  }
  const pairs = seen.has("studentId") && o.pairs?.size ? o.pairs : null;
  const byPair = (k: keyof RecipientForm) => pairs !== null && (k === "holderAddress" || k === "holderDid");
  const missing = requiredCols(kind, postgrad).filter((k) => !seen.has(k) && !byPair(k)).map(labelOf);
  if (missing.length) general.push(`Thiếu cột bắt buộc: ${missing.join(", ")}`);

  const data = records.slice(1);
  if (data.length === 0) general.push("Tệp chỉ có dòng tiêu đề, chưa có người nhận nào");
  if (data.length > CSV_MAX_ROWS) general.push(`Tệp có ${data.length} dòng, quá trần ${CSV_MAX_ROWS} dòng của một lô — hãy chia tệp`);
  if (general.length) return { rows: [], general, warnings: [], ignoredColumns: ignored, delimiter };

  const firstLineOf = new Map<string, number>();
  const existing = new Set((o.existingAddresses ?? []).filter((a) => a.trim() !== "").map(normAddr));
  const rows: CsvRowResult[] = data.map((rec) => {
    const form = emptyRecipient();
    const problems: string[] = [];
    colField.forEach((f, i) => { if (f) form[f] = (rec.cells[i] ?? "").trim(); });
    if (rec.cells.length > colField.length && rec.cells.slice(colField.length).some((c) => c.trim() !== "")) {
      problems.push("Có nhiều ô hơn số cột của tiêu đề (dấu phân cách nằm trong giá trị mà chưa bọc ngoặc kép?)");
    }
    // Riêng Excel: ô lỗi, và mã sinh viên lưu dạng số (Excel đã bỏ số 0 đầu nếu có, không đoán lại được).
    for (const e of rec.errors ?? []) if (colField[e.col]) problems.push(`Ô "${labelOf(colField[e.col]!)}" đang báo lỗi ${e.text}`);
    if ((rec.numeric ?? []).some((c) => colField[c] === "studentId")) {
      problems.push("Mã sinh viên đang là ô số nên có thể đã mất số 0 ở đầu. Hãy định dạng cột này thành Văn bản rồi nhập lại mã");
    }
    if (kind === "degree") {
      const iso = normalizeDate(form.dateOfBirth);
      if (form.dateOfBirth !== "") {
        if (iso) form.dateOfBirth = iso;
        else problems.push("Ngày sinh phải là ngày có thật, dạng 2003-05-17 hoặc 17/05/2003");
      }
      form.classification = canonicalClassification(form.classification, o.check?.catalog?.classifications);
    }
    const pair = pairs?.get(form.studentId.toLowerCase());
    if (pair) {
      // Tệp ghi ví khác với ví sinh viên đã tự ký xác nhận: không tự chọn bên nào.
      if (form.holderAddress !== "" && normAddr(form.holderAddress) !== pair.address) problems.push(`Địa chỉ ví khác với ví mà mã sinh viên ${form.studentId} đã ghép`);
      else { form.holderAddress = pair.address; if (form.holderDid === "") form.holderDid = pair.did; }
    } else if (pairs && form.studentId !== "" && form.holderAddress === "") problems.push(`Mã sinh viên ${form.studentId} chưa ghép với ví nào`);
    const blanks = requiredCols(kind, postgrad).filter((k) => form[k] === "").map(labelOf);
    if (blanks.length) problems.push(`Thiếu giá trị: ${blanks.join(", ")}`);
    const p = recipientProblem(kind, form, o.check);
    if (p && !(blanks.length && p === "Còn trường bắt buộc chưa điền")) problems.push(p);

    if (form.holderAddress !== "" && /^0x[0-9a-fA-F]{1,64}$/.test(form.holderAddress)) {
      const a = normAddr(form.holderAddress);
      const first = firstLineOf.get(a);
      if (first !== undefined) problems.push(`Người nhận trùng với dòng ${first}`);
      else if (existing.has(a)) problems.push("Người nhận đã có trong lô");
      if (first === undefined) firstLineOf.set(a, rec.line);
    }
    return { line: rec.line, form, problems };
  });
  // Cùng điều kiện với gợi ý ở ô nhập tay (RecipientFields); gộp một câu để tệp nhiều dòng không thành danh sách dài.
  const badGpa = rows.filter((r) => r.form.gpa !== "" && gpaTo100(r.form.gpa) === null).map((r) => r.line);
  const warnings = badGpa.length
    ? [`Dòng ${badGpa.join(", ")}: không đọc được điểm theo thang 4, văn bằng sẽ không chứng minh được ngưỡng GPA.`]
    : [];
  return { rows, general: [], warnings, ignoredColumns: ignored, delimiter };
}

// ---------- CSV mẫu ----------

/**
 * CSV mẫu theo loại văn bằng: BOM (Excel đọc đúng tiếng Việt), tiêu đề đúng nhãn biểu mẫu, một dòng ví dụ cố ý KHÔNG hợp lệ
 * (địa chỉ/DID giữ chỗ) để nhập nhầm tệp mẫu không tạo ra văn bằng. Dấu phân cách `;` (Excel tiếng Việt), bộ đọc vẫn nhận `,`.
 */
export function csvTemplate(vcType: number, o: { postgrad?: boolean; sampleMajorCode?: string; delimiter?: CsvDelimiter } = {}): string {
  const d = o.delimiter ?? ";";
  return "\ufeff" + templateRows(vcType, o).map((r) => r.map((c) => csvCell(c, d)).join(d)).join("\r\n") + "\r\n";
}

/** Tệp Excel mẫu: cùng nội dung CSV mẫu, mọi cột định dạng Văn bản. */
export const xlsxTemplate = (vcType: number, o: { postgrad?: boolean; sampleMajorCode?: string } = {}): Uint8Array<ArrayBuffer> =>
  writeXlsx("Người nhận", templateRows(vcType, o));

function templateRows(vcType: number, o: { postgrad?: boolean; sampleMajorCode?: string }): string[][] {
  const kind = vcKindOf(vcType);
  const cols = KIND_COLS[kind];
  const sample: Record<keyof RecipientForm, string> = {
    holderAddress: "0x(địa chỉ ví 64 ký tự hex)", holderDid: "did:vnu:0x(địa chỉ ví)", fullName: "Nguyễn Văn A",
    dateOfBirth: "2003-05-17", studentId: "21020123", majorCode: o.sampleMajorCode ?? "7480201", major: "Công nghệ thông tin",
    faculty: "Trường Đại học Công nghệ", year: String(new Date().getFullYear()), classification: o.postgrad ? "" : "Giỏi",
    gpa: "3.40", totalCredits: "130", courses: "Giải tích 1; 3; 8.5\nCấu trúc dữ liệu; 3; 9.0",
    certificateName: "Chứng chỉ ví dụ", result: "Đạt",
  };
  return [cols.map(labelOf), cols.map((k) => sample[k])];
}
