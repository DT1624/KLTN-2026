/**
 * Đọc và ghi .xlsx tối thiểu, chạy hoàn toàn trong trình duyệt (và dưới tsx): .xlsx là ZIP + XML, trình duyệt có sẵn
 * `DecompressionStream` nên không cần thư viện. Chỉ đọc phần cần cho danh sách người nhận: chuỗi, số, ngày, đúng/sai, giá trị đã lưu của
 * công thức. Kết quả cùng dạng bản ghi với CSV để đi qua cùng bộ kiểm (csvImport.ts).
 *
 * Tệp là dữ liệu không tin cậy: giới hạn kích thước SAU giải nén (chống tệp nén bom), từ chối XML có DOCTYPE, không theo liên kết ngoài.
 */

/** Tổng kích thước tối đa của các phần được giải nén. */
export const XLSX_MAX_INFLATED = 32 * 1024 * 1024;
const MAX_COLS = 256;

export interface SheetRecord {
  /** Số dòng trong trang tính (từ 1). */
  line: number;
  cells: string[];
  /** Cột (từ 0) mà ô là SỐ chứ không phải văn bản: Excel đã bỏ mất số 0 đầu nếu có. */
  numeric: number[];
  /** Ô đang báo lỗi Excel (#N/A, #REF!…): cột và nội dung. */
  errors: { col: number; text: string }[];
}
export interface Sheet { name: string; records: SheetRecord[] }

export const isZip = (b: Uint8Array): boolean => b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04;
/** Khung OLE2: .xls đời cũ, hoặc .xlsx có đặt mật khẩu. */
export const isOle = (b: Uint8Array): boolean => b[0] === 0xd0 && b[1] === 0xcf && b[2] === 0x11 && b[3] === 0xe0;

const BROKEN = "Tệp Excel hỏng hoặc không đúng định dạng .xlsx";

// ---------- ZIP ----------

interface Entry { method: number; csize: number; offset: number }

function zipEntries(b: Uint8Array): Map<string, Entry> {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let e = -1;
  for (let i = b.length - 22; i >= 0 && i >= b.length - 22 - 0xffff; i--) if (v.getUint32(i, true) === 0x06054b50) { e = i; break; }
  if (e < 0) throw new Error(BROKEN);
  const n = v.getUint16(e + 10, true);
  let p = v.getUint32(e + 16, true);
  const out = new Map<string, Entry>();
  for (let i = 0; i < n; i++) {
    if (p + 46 > b.length || v.getUint32(p, true) !== 0x02014b50) throw new Error(BROKEN);
    const nameLen = v.getUint16(p + 28, true);
    const name = new TextDecoder().decode(b.subarray(p + 46, p + 46 + nameLen));
    if (v.getUint16(p + 8, true) & 1) throw new Error("Tệp Excel có mật khẩu. Hãy bỏ mật khẩu rồi chọn lại.");
    out.set(name.replace(/^\//, "").toLowerCase(), { method: v.getUint16(p + 10, true), csize: v.getUint32(p + 20, true), offset: v.getUint32(p + 42, true) });
    p += 46 + nameLen + v.getUint16(p + 30, true) + v.getUint16(p + 32, true);
  }
  return out;
}

/** Giải nén từng phần, trừ dần vào một hạn mức chung; đếm byte THẬT chảy ra chứ không tin kích thước ghi trong tệp. */
function reader(b: Uint8Array, entries: Map<string, Entry>, maxBytes: number) {
  let left = maxBytes;
  return async (name: string): Promise<string | null> => {
    const e = entries.get(name.toLowerCase());
    if (!e) return null;
    const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
    if (e.offset + 30 > b.length || v.getUint32(e.offset, true) !== 0x04034b50) throw new Error(BROKEN);
    const from = e.offset + 30 + v.getUint16(e.offset + 26, true) + v.getUint16(e.offset + 28, true);
    const raw = b.slice(from, from + e.csize);
    if (raw.length !== e.csize || (e.method !== 0 && e.method !== 8)) throw new Error(BROKEN);
    const stream = new Blob([raw]).stream();
    const rd = (e.method === 8 ? stream.pipeThrough(new DecompressionStream("deflate-raw")) : stream).getReader();
    const dec = new TextDecoder();
    let text = "";
    for (;;) {
      let part: ReadableStreamReadResult<Uint8Array>;
      try { part = await rd.read() as ReadableStreamReadResult<Uint8Array>; } catch { throw new Error(BROKEN); }
      if (part.done) break;
      left -= part.value.length;
      if (left < 0) { void rd.cancel().catch(() => {}); throw new Error("Tệp Excel quá lớn sau khi giải nén. Hãy xoá bớt trang tính, ảnh hoặc chia tệp."); }
      text += dec.decode(part.value, { stream: true });
    }
    text += dec.decode();
    if (/<!DOCTYPE/i.test(text)) throw new Error("Tệp Excel có khai báo không được phép (DOCTYPE).");
    return text;
  };
}

// ---------- XML ----------

const ENT: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };
const unxml = (s: string): string => s.replace(/&(?:#x([0-9a-f]{1,6})|#(\d{1,7})|(\w+));/gi, (all, h?: string, d?: string, n?: string) => {
  if (n) return ENT[n] ?? all;
  const c = h ? parseInt(h, 16) : Number(d);
  return c <= 0x10ffff ? String.fromCodePoint(c) : all;
});
/** Excel ghi ký tự điều khiển dạng `_x000D_`. */
const cellText = (s: string): string => unxml(s).replace(/_x([0-9A-F]{4})_/gi, (_a, h: string) => String.fromCharCode(parseInt(h, 16))).replace(/\r\n?/g, "\n");

type Tok = { open: string; attrs: Record<string, string>; empty: boolean } | { close: string } | { text: string };
/** Duyệt XML theo thẻ, bỏ tiền tố không gian tên. Đủ cho tài liệu OOXML; không dựng cây. */
function* scan(xml: string): Generator<Tok> {
  const re = /<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!\[CDATA\[([\s\S]*?)\]\]>|<(\/?)([^\s<>/]+)((?:[^<>"']|"[^"]*"|'[^']*')*)>/g;
  let last = 0;
  for (let m = re.exec(xml); m; m = re.exec(xml)) {
    if (m.index > last) yield { text: xml.slice(last, m.index) };
    last = re.lastIndex;
    if (m[1] !== undefined) { yield { text: m[1].replace(/&/g, "&amp;") }; continue; }
    if (!m[3]) continue;
    const name = m[3].replace(/^.*:/, "");
    if (m[2]) { yield { close: name }; continue; }
    const attrs: Record<string, string> = {};
    for (const a of m[4]!.matchAll(/([^\s=]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) attrs[a[1]!] = unxml(a[2] ?? a[3] ?? "");
    yield { open: name, attrs, empty: m[4]!.endsWith("/") };
  }
}

/** Thuộc tính của mọi thẻ `name`. */
const tags = (xml: string, name: string): Record<string, string>[] =>
  [...scan(xml)].flatMap((t) => ("open" in t && t.open === name ? [t.attrs] : []));

function sharedStrings(xml: string | null): string[] {
  const out: string[] = [];
  if (!xml) return out;
  let cur = "", inT = false, phonetic = false;
  for (const t of scan(xml)) {
    if ("open" in t) {
      if (t.open === "si") { cur = ""; if (t.empty) out.push(""); }
      else if (t.open === "rPh") phonetic = !t.empty;
      else if (t.open === "t") inT = !t.empty && !phonetic;
    } else if ("close" in t) {
      if (t.close === "si") out.push(cellText(cur));
      else if (t.close === "rPh") phonetic = false;
      else if (t.close === "t") inT = false;
    } else if (inT) cur += t.text;
  }
  return out;
}

const BUILTIN_DATE = (id: number) => (id >= 14 && id <= 17) || id === 22 || (id >= 27 && id <= 36) || (id >= 50 && id <= 58);
/** Chỉ số kiểu ô (`s`) nào là ngày. */
function dateStyles(xml: string | null): Set<number> {
  const out = new Set<number>();
  if (!xml) return out;
  const custom = new Set(tags(xml, "numFmt")
    .filter((a) => /[yd]/i.test((a.formatCode ?? "").replace(/"[^"]*"|\\.|\[[^\]]*\]/g, "").replace(/general/gi, "")))
    .map((a) => Number(a.numFmtId)));
  let inXfs = false, i = 0;
  for (const t of scan(xml)) {
    if ("open" in t && t.open === "cellXfs") inXfs = !t.empty;
    else if ("close" in t && t.close === "cellXfs") inXfs = false;
    else if (inXfs && "open" in t && t.open === "xf") { const id = Number(t.attrs.numFmtId ?? 0); if (BUILTIN_DATE(id) || custom.has(id)) out.add(i); i++; }
  }
  return out;
}

/** Số sê-ri của Excel thành `YYYY-MM-DD`. Hệ 1900 có ngày 29/02/1900 không có thật nên trước mốc 60 lệch một ngày. */
function serialToIso(n: number, date1904: boolean): string | null {
  const day = Math.floor(n) + (date1904 ? 1462 : n < 60 ? 1 : 0);
  const d = new Date(Date.UTC(1899, 11, 30) + day * 86_400_000);
  return n >= 1 && Number.isFinite(d.getTime()) && d.getUTCFullYear() <= 9999 ? d.toISOString().slice(0, 10) : null;
}

const colOf = (ref: string): number => {
  let n = 0;
  for (const ch of /^[A-Z]+/i.exec(ref)?.[0].toUpperCase() ?? "") n = n * 26 + ch.charCodeAt(0) - 64;
  return n - 1;
};

function sheetRecords(xml: string, strings: string[], dates: Set<number>, date1904: boolean): SheetRecord[] {
  const out: SheetRecord[] = [];
  let line = 0, col = -1, rec: SheetRecord | null = null;
  let type = "", style = 0, val = "", inline = "", grab: "v" | "t" | null = null, phonetic = false;
  const put = () => {
    if (!rec || col < 0 || col >= MAX_COLS) return;
    let s = "";
    if (type === "s") s = val === "" ? "" : strings[Number(val)] ?? "";
    else if (type === "inlineStr") s = cellText(inline);
    else if (type === "b") s = val === "1" ? "TRUE" : "FALSE";
    else if (type === "e") { s = cellText(val); rec.errors.push({ col, text: s }); }
    else if (type === "str" || type === "d") s = cellText(val);
    else if (val.trim() !== "") {
      const n = Number(val);
      if (!Number.isFinite(n)) s = val;
      else if (dates.has(style)) s = serialToIso(n, date1904) ?? String(n);
      else {
        // Excel lưu số thực nhị phân (3.4200000000000004): chỉ bỏ sai số, giá trị thật có 3 chữ số thập phân giữ nguyên.
        const r = Math.round(n * 100) / 100;
        s = String(Math.abs(n - r) < 1e-6 ? r : n);
        rec.numeric.push(col);
      }
    }
    while (rec.cells.length < col) rec.cells.push("");
    rec.cells[col] = s;
  };
  for (const t of scan(xml)) {
    if ("open" in t) {
      if (t.open === "row") { line = Number(t.attrs.r) || line + 1; col = -1; rec = { line, cells: [], numeric: [], errors: [] }; }
      else if (t.open === "c" && rec) {
        col = t.attrs.r ? colOf(t.attrs.r) : col + 1;
        type = t.attrs.t ?? "n"; style = Number(t.attrs.s ?? 0); val = ""; inline = ""; grab = null;
      } else if (t.open === "rPh") phonetic = !t.empty;
      else if (t.open === "v") grab = t.empty ? null : "v";
      else if (t.open === "t") grab = t.empty || phonetic ? null : "t";
    } else if ("close" in t) {
      if (t.close === "c") put();
      else if (t.close === "row") { if (rec && rec.cells.some((c) => c.trim() !== "")) out.push(rec); rec = null; }
      else if (t.close === "rPh") phonetic = false;
      else if (t.close === "v" || t.close === "t") grab = null;
    } else if (grab === "v") val += t.text;
    else if (grab === "t") inline += t.text;
  }
  return out;
}

/** Đọc mọi trang tính đang hiện. Tệp không dùng được thì ném lỗi có câu dành cho người dùng. */
export async function readXlsx(bytes: Uint8Array, o: { maxInflated?: number } = {}): Promise<Sheet[]> {
  if (isOle(bytes)) throw new Error("Đây là tệp Excel đời cũ (.xls) hoặc có mật khẩu. Hãy lưu lại thành .xlsx không mật khẩu, hoặc CSV.");
  if (!isZip(bytes)) throw new Error(BROKEN);
  const entries = zipEntries(bytes);
  if (entries.has("xl/vbaproject.bin")) throw new Error("Tệp Excel có macro (.xlsm). Hãy lưu lại thành .xlsx hoặc CSV.");
  const read = reader(bytes, entries, o.maxInflated ?? XLSX_MAX_INFLATED);
  const book = await read("xl/workbook.xml");
  const rels = await read("xl/_rels/workbook.xml.rels");
  if (!book || !rels) throw new Error(BROKEN);
  const target = new Map(tags(rels, "Relationship").filter((r) => r.TargetMode !== "External").map((r) => [r.Id ?? "", r.Target ?? ""]));
  const date1904 = tags(book, "workbookPr").some((a) => a.date1904 === "1" || a.date1904 === "true");
  const strings = sharedStrings(await read("xl/sharedStrings.xml"));
  const dates = dateStyles(await read("xl/styles.xml"));
  const out: Sheet[] = [];
  for (const s of tags(book, "sheet")) {
    if (s.state === "hidden" || s.state === "veryHidden") continue;
    const id = Object.entries(s).find(([k]) => /:id$/.test(k))?.[1] ?? "";
    const path = target.get(id);
    if (!path) continue;
    const xml = await read(path.startsWith("/") ? path.slice(1) : `xl/${path}`);
    if (xml !== null) out.push({ name: s.name ?? "", records: sheetRecords(xml, strings, dates, date1904) });
  }
  if (out.length === 0) throw new Error("Tệp Excel không có trang tính nào đọc được");
  return out;
}

// ---------- Ghi (tệp mẫu) ----------

const CRC = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc32 = (b: Uint8Array): number => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 255]! ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const esc = (s: string): string => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const colName = (i: number): string => (i >= 26 ? colName(Math.floor(i / 26) - 1) : "") + String.fromCharCode(65 + (i % 26));

/** Một trang tính toàn văn bản. Cả cột được định dạng Văn bản để Excel không đổi mã số và ngày người dùng gõ vào. */
export function writeXlsx(sheetName: string, rows: string[][]): Uint8Array<ArrayBuffer> {
  const head = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n';
  const main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main", rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
  const pkg = "http://schemas.openxmlformats.org/package/2006", ct = "application/vnd.openxmlformats-officedocument.spreadsheetml";
  const width = Math.max(1, ...rows.map((r) => r.length));
  const body = rows.map((r, i) => `<row r="${i + 1}">${r.map((c, j) => `<c r="${colName(j)}${i + 1}" s="1" t="inlineStr"><is><t xml:space="preserve">${esc(c)}</t></is></c>`).join("")}</row>`).join("");
  const files: [string, string][] = [
    ["[Content_Types].xml", `${head}<Types xmlns="${pkg}/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="${ct}.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="${ct}.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="${ct}.styles+xml"/></Types>`],
    ["_rels/.rels", `${head}<Relationships xmlns="${pkg}/relationships"><Relationship Id="rId1" Type="${rel}/officeDocument" Target="xl/workbook.xml"/></Relationships>`],
    ["xl/workbook.xml", `${head}<workbook xmlns="${main}" xmlns:r="${rel}"><sheets><sheet name="${esc(sheetName)}" sheetId="1" r:id="rId1"/></sheets></workbook>`],
    ["xl/_rels/workbook.xml.rels", `${head}<Relationships xmlns="${pkg}/relationships"><Relationship Id="rId1" Type="${rel}/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="${rel}/styles" Target="styles.xml"/></Relationships>`],
    ["xl/styles.xml", `${head}<styleSheet xmlns="${main}"><fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/></cellXfs></styleSheet>`],
    ["xl/worksheets/sheet1.xml", `${head}<worksheet xmlns="${main}"><cols><col min="1" max="${width}" width="24" style="1" customWidth="1"/></cols><sheetData>${body}</sheetData></worksheet>`],
  ];
  const enc = new TextEncoder();
  const u16 = (n: number) => [n & 255, (n >>> 8) & 255], u32 = (n: number) => [...u16(n & 0xffff), ...u16(n >>> 16)];
  const chunks: Uint8Array[] = [], central: Uint8Array[] = [];
  let at = 0;
  for (const [name, text] of files) {
    const nm = enc.encode(name), data = enc.encode(text);
    // Lưu không nén (method 0), cờ 0x0800 = tên UTF-8, ngày cố định 01/01/2020 để tệp mẫu tất định.
    const common = [...u16(20), ...u16(0x0800), ...u16(0), ...u16(0), ...u16(0x5021), ...u32(crc32(data)), ...u32(data.length), ...u32(data.length), ...u16(nm.length), ...u16(0)];
    const local = Uint8Array.from([...u32(0x04034b50), ...common, ...nm]);
    central.push(Uint8Array.from([...u32(0x02014b50), ...u16(20), ...common, ...u16(0), ...u16(0), ...u16(0), ...u32(0), ...u32(at), ...nm]));
    chunks.push(local, data);
    at += local.length + data.length;
  }
  const csize = central.reduce((n, c) => n + c.length, 0);
  chunks.push(...central, Uint8Array.from([...u32(0x06054b50), ...u16(0), ...u16(0), ...u16(files.length), ...u16(files.length), ...u32(csize), ...u32(at), ...u16(0)]));
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let p = 0;
  for (const c of chunks) { out.set(c, p); p += c.length; }
  return out;
}
