// Cảnh báo GPA khi nhập danh sách người nhận (csvImport.ts, trường `warnings`) và làm sạch số thực của Excel (xlsx.ts).
// Kỳ vọng viết theo đặc tả: cảnh báo KHÔNG chặn dòng; chỉ bỏ sai số nhị phân, giá trị có 3 chữ số thập phân giữ nguyên.
//   cd frontend && ../tests/node_modules/.bin/tsx tests/gpa-import-check.ts
import { parseRecipientsCsv, parseRecipientRecords } from "../src/lib/csvImport";
import { readXlsx } from "../src/lib/xlsx";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail: unknown = "") => {
  if (ok) pass++; else fail++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail !== "" ? `  -> ${JSON.stringify(detail)}` : ""}`);
};
const WARN = (lines: string) => `Dòng ${lines}: không đọc được điểm theo thang 4, văn bằng sẽ không chứng minh được ngưỡng GPA.`;
const addr = (i: number) => "0x" + i.toString(16).padStart(64, "0");
const transcript = (gpas: string[], o: { badLine?: number } = {}) => ["Địa chỉ ví;DID;Họ tên;MSSV;GPA;Tổng tín chỉ",
  ...gpas.map((g, i) => `${o.badLine === i ? "sai-dia-chi" : addr(i + 1)};did:vnu:${addr(i + 1)};Người ${i};2202${i};"${g}";130`)].join("\n");
const parse = (text: string, vcType = 8) => parseRecipientsCsv(text, { vcType });

console.log("== Cảnh báo");
{
  const r = parse(transcript(["3.4", "8.5", "3,456", "3,42", "4.5", "4", "abc"]));
  check("GPA 8.5, 3,456, 4.5, abc: đúng MỘT cảnh báo, nêu đúng số dòng của tệp", r.warnings.length === 1 && r.warnings[0] === WARN("3, 4, 6, 8"), r.warnings);
  check("… không chặn: không lỗi chung, problems rỗng ở mọi dòng, đủ dòng, giữ nguyên chữ đã ghi",
    r.general.length === 0 && r.rows.length === 7 && r.rows.every((x) => x.problems.length === 0) && r.rows[1]!.form.gpa === "8.5" && r.rows[2]!.form.gpa === "3,456", r.rows.map((x) => x.problems));
  check("3.4, 3,42, 4, 3.20, 0, 4.00: không cảnh báo", parse(transcript(["3.4", "3,42", "4", "3.20", "0", "4.00"])).warnings.length === 0);
  const blank = parse(transcript(["", "  "]));
  check("GPA trống: không cảnh báo (đã có lỗi thiếu giá trị)", blank.warnings.length === 0 && blank.rows.every((x) => x.problems.some((p) => p.includes("GPA"))), [blank.warnings, blank.rows.map((x) => x.problems)]);
  const degree = "Địa chỉ ví;DID;Họ tên;Ngày sinh;MSSV;Mã ngành;Tên ngành;Khoa;Năm tốt nghiệp;Xếp loại;GPA\n"
    + `${addr(1)};did:vnu:${addr(1)};A;2003-05-17;21020123;7480201;CNTT;ĐHCN;2026;Giỏi;8.5`;
  const d = parse(degree, 1);
  check("văn bằng đại học có cột GPA: cột bị bỏ qua, không cảnh báo", d.warnings.length === 0 && d.ignoredColumns.includes("GPA") && d.rows.length === 1 && d.rows[0]!.problems.length === 0, d);
  const mixed = parse(transcript(["8.5", "3.0", "9"], { badLine: 0 }));
  check("dòng có lỗi khác mà GPA cũng sai: vẫn được liệt kê", mixed.warnings[0] === WARN("2, 4") && mixed.rows[0]!.problems.length > 0, [mixed.warnings, mixed.rows[0]!.problems]);
  check("tệp hỏng (thiếu cột): không cảnh báo, không dòng", (() => { const x = parse("GPA\n8.5"); return x.general.length > 0 && x.warnings.length === 0 && x.rows.length === 0; })());
}

console.log("== Excel: số thực nhị phân");
/** ZIP không nén, đủ cho bộ đọc .xlsx. */
function zip(files: Record<string, string>): Uint8Array {
  const enc = new TextEncoder(), parts: Uint8Array[] = [], central: Uint8Array[] = [];
  let offset = 0;
  const le = (n: number, len: number) => Uint8Array.from({ length: len }, (_, i) => (n >>> (8 * i)) & 255);
  const cat = (...a: Uint8Array[]) => { const out = new Uint8Array(a.reduce((s, x) => s + x.length, 0)); let p = 0; for (const x of a) { out.set(x, p); p += x.length; } return out; };
  const table = Uint32Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
  const crc = (d: Uint8Array) => (d.reduce((c, b) => table[(c ^ b) & 255]! ^ (c >>> 8), 0xffffffff) ^ 0xffffffff) >>> 0;
  for (const [name, text] of Object.entries(files)) {
    const n = enc.encode(name), d = enc.encode(text), c = crc(d);
    const local = cat(le(0x04034b50, 4), le(20, 2), le(0, 2), le(0, 2), le(0, 4), le(c, 4), le(d.length, 4), le(d.length, 4), le(n.length, 2), le(0, 2), n, d);
    central.push(cat(le(0x02014b50, 4), le(20, 2), le(20, 2), le(0, 2), le(0, 2), le(0, 4), le(c, 4), le(d.length, 4), le(d.length, 4), le(n.length, 2), le(0, 2), le(0, 2), le(0, 2), le(0, 2), le(0, 4), le(offset, 4), n));
    parts.push(local); offset += local.length;
  }
  const cd = cat(...central);
  return cat(...parts, cd, le(0x06054b50, 4), le(0, 2), le(0, 2), le(central.length, 2), le(central.length, 2), le(cd.length, 4), le(offset, 4), le(0, 2));
}
const col = (i: number) => String.fromCharCode(65 + i);
async function sheet(rows: (string | { v: string; s?: number })[][]) {
  const data = rows.map((r, y) => `<row r="${y + 1}">${r.map((c, x) => typeof c === "string"
    ? `<c r="${col(x)}${y + 1}" t="inlineStr"><is><t>${c}</t></is></c>` : `<c r="${col(x)}${y + 1}"${c.s !== undefined ? ` s="${c.s}"` : ""}><v>${c.v}</v></c>`).join("")}</row>`).join("");
  return (await readXlsx(zip({
    "xl/workbook.xml": '<workbook xmlns:r="x"><sheets><sheet name="S" r:id="r1"/></sheets></workbook>',
    "xl/_rels/workbook.xml.rels": '<Relationships><Relationship Id="r1" Target="worksheets/sheet1.xml"/></Relationships>',
    "xl/styles.xml": '<styleSheet><cellXfs count="2"><xf numFmtId="0"/><xf numFmtId="14"/></cellXfs></styleSheet>',
    "xl/worksheets/sheet1.xml": `<worksheet><sheetData>${data}</sheetData></worksheet>`,
  })))[0]!.records;
}
{
  const cases: [string, string][] = [["3.4200000000000004", "3.42"], ["3.4199999999999999", "3.42"], ["3.2000000000000002", "3.2"], ["3.425", "3.425"], ["3.421", "3.421"],
    ["3.4200000000000001E0", "3.42"], ["38124", "38124"], ["5", "5"], ["4.0099999999999998", "4.01"], ["0.001", "0.001"], ["-1.5", "-1.5"], ["136", "136"]];
  const recs = await sheet([cases.map(([v]) => ({ v }))]);
  cases.forEach(([v, want], i) => check(`<v>${v}</v> ⇒ "${want}"`, recs[0]!.cells[i] === want, recs[0]!.cells[i]));
  const date = await sheet([[{ v: "36662", s: 1 }, { v: "36662" }]]);
  check("ô định dạng ngày không đổi; cùng số ở ô thường vẫn là số", date[0]!.cells[0] === "2000-05-16" && date[0]!.cells[1] === "36662", date[0]!.cells);
  const x = await sheet([["Địa chỉ ví", "DID", "Họ tên", "MSSV", "GPA", "Tổng tín chỉ"],
    [addr(1), `did:vnu:${addr(1)}`, "A", "22028334", { v: "3.4200000000000004" }, { v: "130" }],
    [addr(2), `did:vnu:${addr(2)}`, "B", "22028335", { v: "3.425" }, { v: "130" }]]);
  const r = parseRecipientRecords(x, { vcType: 8 });
  check("nhập từ Excel: 3.4200000000000004 thành 3.42 không cảnh báo; 3.425 giữ nguyên và được cảnh báo ở dòng 3",
    r.rows[0]!.form.gpa === "3.42" && r.rows[1]!.form.gpa === "3.425" && r.warnings.join() === WARN("3") && r.rows.every((y) => y.problems.length === 0), [r.rows.map((y) => y.form.gpa), r.warnings, r.rows.map((y) => y.problems)]);
}

console.log(`\nnhập GPA: ${pass}/${pass + fail} đạt`);
process.exit(fail ? 1 : 0);
