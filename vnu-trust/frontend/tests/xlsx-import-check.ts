// Nhập người nhận từ Excel (src/lib/xlsx.ts + csvImport.ts), thuần, không mạng.
// Tệp thật: fixtures/nguoi-nhan-libreoffice*.xlsx do LibreOffice lưu từ fixtures/nguoi-nhan.csv (bản thứ hai mở theo mặc định nên mã sinh viên
// thành ô số, mất số 0 đầu). Phần còn lại dựng ZIP + XML tay để đặt từng bẫy.
import { readFileSync } from "node:fs";
import { crc32, deflateRawSync } from "node:zlib";
import { CSV_MAX_ROWS, csvTemplate, parseCsv, parseRecipientRecords, parseRecipientsCsv, xlsxTemplate } from "../src/lib/csvImport";
import { readXlsx, writeXlsx } from "../src/lib/xlsx";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail: unknown = "") => { ok ? pass++ : fail++; if (!ok) console.log(`  FAIL  ${name}  -> ${JSON.stringify(detail)}`); };
const fx = (n: string) => new Uint8Array(readFileSync(new URL(`./fixtures/${n}`, import.meta.url)));
const fails = async (b: Uint8Array, re: RegExp, o = {}) => { try { await readXlsx(b, o); return "khong loi"; } catch (e) { return re.test((e as Error).message) ? "" : (e as Error).message; } };

function zip(files: Record<string, string>, o: { flag?: number } = {}): Uint8Array {
  const out: Buffer[] = [], cen: Buffer[] = []; let at = 0;
  for (const [name, text] of Object.entries(files)) {
    const d = Buffer.from(text), z = deflateRawSync(d), n = Buffer.from(name), h = Buffer.alloc(26);
    h.writeUInt16LE(20, 0); h.writeUInt16LE(o.flag ?? 0, 2); h.writeUInt16LE(8, 4); h.writeUInt32LE(crc32(d), 10); h.writeUInt32LE(z.length, 14);
    h.writeUInt32LE(0, 18); /* cỡ thật cố ý ghi 0: bộ đọc không được tin */ h.writeUInt16LE(n.length, 22);
    const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); h.copy(c, 6); c.writeUInt32LE(at, 42);
    const l = Buffer.concat([Buffer.from([0x50, 0x4b, 3, 4]), h, n, z]); out.push(l); cen.push(Buffer.concat([c, n])); at += l.length;
  }
  const cd = Buffer.concat(cen), e = Buffer.alloc(22); e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(cen.length, 8); e.writeUInt16LE(cen.length, 10); e.writeUInt32LE(cd.length, 12); e.writeUInt32LE(at, 16);
  return new Uint8Array(Buffer.concat([...out, cd, e]));
}
const R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const book = (sheets: string, pr = "") => `<workbook xmlns:r="${R}">${pr}<sheets>${sheets}</sheets></workbook>`;
const one = '<sheet name="A" sheetId="1" r:id="r1"/>';
const rels = '<Relationships><Relationship Id="r1" Target="worksheets/sheet1.xml"/><Relationship Id="r2" Target="/xl/worksheets/s2.xml"/></Relationships>';
const wb = (data: string, more: Record<string, string> = {}) => zip({ "xl/workbook.xml": book(one), "xl/_rels/workbook.xml.rels": rels, "xl/worksheets/sheet1.xml": `<worksheet><sheetData>${data}</sheetData></worksheet>`, ...more });
const cells = async (data: string, more: Record<string, string> = {}) => (await readXlsx(wb(data, more)))[0]!.records;

console.log("== Tệp thật và cùng đường kiểm với CSV");
const csv = parseRecipientsCsv(readFileSync(new URL("./fixtures/nguoi-nhan.csv", import.meta.url), "utf8"), { vcType: 1 });
check("CSV đối chứng: 3 dòng hợp lệ, mã giữ số 0 đầu", csv.rows.length === 3 && csv.rows.every((r) => r.problems.length === 0) && csv.rows[0]!.form.studentId === "02000001", csv);
const lo = await readXlsx(fx("nguoi-nhan-libreoffice.xlsx"));
check("tệp LibreOffice: kết quả giống hệt CSV cùng nội dung", JSON.stringify(parseRecipientRecords(lo[0]!.records, { vcType: 1 }).rows) === JSON.stringify(csv.rows), lo);
const lost = parseRecipientRecords((await readXlsx(fx("nguoi-nhan-libreoffice-mat-so-0.xlsx")))[0]!.records, { vcType: 1 });
check("mã sinh viên thành ô số: mọi dòng báo lỗi, không dòng nào nhập được", lost.rows.length === 3 && lost.rows.every((r) => r.problems.length === 1 && /Mã sinh viên đang là ô số/.test(r.problems[0]!)), lost.rows);
for (const t of [1, 8, 16]) {
  const s = await readXlsx(xlsxTemplate(t)), c = parseCsv(csvTemplate(t)).records;
  check(`tệp mẫu loại ${t}: cùng nội dung CSV mẫu, không ô số, dòng ví dụ không nhập được`, JSON.stringify(s[0]!.records.map((r) => r.cells)) === JSON.stringify(c.map((r) => r.cells))
    && s[0]!.records.every((r) => r.numeric.length === 0) && parseRecipientRecords(s[0]!.records, { vcType: t }).rows[0]!.problems.length > 0, s);
}
check("ghi rồi đọc lại: ký tự đặc biệt, khoảng trắng, quá 26 cột", await (async () => {
  const row = ["<a&\"b'>", "  giữ  ", "dòng 1\ndòng 2", ...Array.from({ length: 30 }, (_, i) => `c${i}`)];
  return JSON.stringify((await readXlsx(writeXlsx("T&T", [row])))[0]) === JSON.stringify({ name: "T&T", records: [{ line: 1, cells: row, numeric: [], errors: [] }] });
})());

console.log("== Ngày");
const styles = '<styleSheet><numFmts><numFmt numFmtId="164" formatCode="dd/mm/yyyy"/><numFmt numFmtId="165" formatCode="0.00&quot; day&quot;"/><numFmt numFmtId="166" formatCode="[Red]General"/></numFmts><cellStyleXfs><xf numFmtId="14"/></cellStyleXfs><cellXfs><xf numFmtId="0"/><xf numFmtId="14"/><xf numFmtId="164"/><xf numFmtId="165"/><xf numFmtId="166"/></cellXfs></styleSheet>';
{
  const [r] = await cells('<row r="1"><c r="A1" s="1"><v>38124</v></c><c r="B1" s="2"><v>38124.75</v></c><c r="C1" s="3"><v>38124</v></c><c r="D1" s="4"><v>5</v></c><c r="E1"><v>38124</v></c><c r="F1" s="1"><v>1</v></c><c r="G1" s="1"><v>61</v></c></row>', { "xl/styles.xml": styles });
  check("ô ngày (mã có sẵn và tự đặt) thành YYYY-MM-DD; chữ 'day' trong ngoặc kép và [Red] không phải ngày", JSON.stringify(r!.cells) === '["2004-05-17","2004-05-17","38124","5","38124","1900-01-01","1900-03-01"]' && r!.numeric.join() === "2,3,4", r);
  const d4 = await readXlsx(zip({ "xl/workbook.xml": book(one, '<workbookPr date1904="1"/>'), "xl/_rels/workbook.xml.rels": rels, "xl/styles.xml": styles, "xl/worksheets/sheet1.xml": '<worksheet><sheetData><row r="1"><c r="A1" s="1"><v>36662</v></c></row></sheetData></worksheet>' }));
  check("hệ ngày 1904 (Excel trên máy Mac đời cũ)", d4[0]!.records[0]!.cells[0] === "2004-05-17", d4);
}
console.log("== Ô");
{
  const ss = '<sst><si><t>Nguyễn</t></si><si><r><t>Văn </t></r><r><t>B</t></r><rPh><t>PHIEN AM</t></rPh></si><si/></sst>';
  const r = await cells('<row r="3"><c r="A3" t="s"><v>0</v></c><c r="C3" t="s"><v>1</v></c><c r="D3" t="str"><f>A1&amp;B1</f><v>kết quả</v></c><c r="E3" t="b"><v>1</v></c><c r="F3" t="e"><v>#N/A</v></c><c r="G3"><v>3.4000000000000004</v></c><c r="H3" t="inlineStr"><is><t>x_x000D_y &#x1EAF; &lt;b&gt;</t></is></c></row><row r="4"><c r="A4"/></row><x:row r="9"><x:c r="A9"><x:v>7</x:v></x:c></x:row>', { "xl/sharedStrings.xml": ss });
  // 24/12/2026 (B1): ô số của Excel được bỏ sai số nhị phân (3.4000000000000004 thành 3.4) để GPA đọc được theo thang 4; ca riêng ở gpa-import-check.
  check("chuỗi dùng chung, chữ nhiều định dạng, bỏ phiên âm, giá trị công thức, đúng/sai, ô trống xen giữa, thực thể", JSON.stringify(r[0]!.cells) === JSON.stringify(["Nguyễn", "", "Văn B", "kết quả", "TRUE", "#N/A", "3.4", "x\ny ắ <b>"]), r[0]);
  check("dòng trống bỏ qua, số dòng là số dòng trong Excel, chịu tiền tố không gian tên", r.length === 2 && r[0]!.line === 3 && r[1]!.line === 9 && r[1]!.cells[0] === "7", r);
  check("ô lỗi được ghi nhận", JSON.stringify(r[0]!.errors) === '[{"col":5,"text":"#N/A"}]');
  const p = parseRecipientRecords([{ line: 1, cells: csvHeader() }, { ...r[0]!, errors: [{ col: 2, text: "#N/A" }] }], { vcType: 1 });
  check("ô lỗi thành lỗi dòng, nêu tên cột", p.rows[0]!.problems.some((x) => x === 'Ô "Họ và tên" đang báo lỗi #N/A'), p.rows[0]);
}
function csvHeader() { return parseCsv(csvTemplate(1)).records[0]!.cells; }

console.log("== Trang tính và tệp không nhận");
{
  const s2 = '<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>hai</t></is></c></row></sheetData></worksheet>';
  const m = await readXlsx(zip({ "xl/workbook.xml": book('<sheet name="Ẩn" r:id="r1" state="hidden"/><sheet name="Danh sách" r:id="r2"/>'), "xl/_rels/workbook.xml.rels": rels, "xl/worksheets/sheet1.xml": s2, "xl/worksheets/s2.xml": s2 }));
  check("bỏ trang tính ẩn, đọc đường dẫn tuyệt đối, giữ tên", m.length === 1 && m[0]!.name === "Danh sách" && m[0]!.records[0]!.cells[0] === "hai", m);
}
const ok = '<row r="1"><c r="A1"><v>1</v></c></row>';
check(".xls cũ hoặc có mật khẩu", await fails(Uint8Array.from([0xd0, 0xcf, 0x11, 0xe0, 0, 0]), /\.xls\) hoặc có mật khẩu/) === "");
check("có macro (.xlsm)", await fails(wb(ok, { "xl/vbaProject.bin": "x" }), /macro/) === "");
check("mục ZIP đặt mật khẩu", await fails(zip({ "xl/workbook.xml": "x" }, { flag: 1 }), /mật khẩu/) === "");
check("XML có DOCTYPE", await fails(wb('<!DOCTYPE a [<!ENTITY b "c">]>' + ok), /DOCTYPE/) === "");
check("ZIP không phải Excel, tệp cụt, dữ liệu nén hỏng: báo hỏng, không treo", await fails(zip({ "a.txt": "x" }), /hỏng/) === "" && await fails(wb(ok).slice(0, 60), /hỏng/) === ""
  && await fails((() => { const b = wb(ok); b.fill(0xff, 45, 70); return b; })(), /hỏng/) === "");
{
  const bomb = wb(ok + " ".repeat(5_000_000)), t = performance.now();
  check("tệp nén bom: dừng theo byte thật chảy ra dù tệp khai cỡ 0", bomb.length < 20_000 && await fails(bomb, /quá lớn sau khi giải nén/, { maxInflated: 1_000_000 }) === "" && await fails(bomb, /./) === "khong loi", [bomb.length, performance.now() - t]);
}
{
  const rows = Array.from({ length: CSV_MAX_ROWS + 2 }, (_, i) => `<row r="${i + 1}"><c r="A${i + 1}" t="inlineStr"><is><t>${i ? "x" : "h"}</t></is></c></row>`).join("");
  const p = parseRecipientRecords(await cells(rows), { vcType: 16 });
  check("quá trần 1024 dòng: lỗi chung, bảo chia tệp", p.rows.length === 0 && p.general.some((g) => /quá trần 1024 dòng/.test(g)), p.general);
}
console.log(`nhập Excel: ${pass}/${pass + fail} đạt`);
if (fail) process.exit(1);
