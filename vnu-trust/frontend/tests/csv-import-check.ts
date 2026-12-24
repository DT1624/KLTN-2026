// Nhập người nhận từ CSV (src/lib/csvImport.ts), thuần, không mạng:
//   ../tests/node_modules/.bin/tsx tests/csv-import-check.ts
// Kỳ vọng tính tay: RFC 4180 (ô có ngoặc kép chứa dấu phân cách/xuống dòng, "" là một ngoặc kép), BOM bị bỏ, dấu phân cách tự nhận
// theo dòng đầu, tiêu đề có/không dấu đều ánh xạ, luật từng dòng = recipientProblem (cùng luật biểu mẫu), trần 1024 dòng,
// CSV mẫu có dòng ví dụ CỐ Ý không hợp lệ (nhập nhầm tệp mẫu không tạo văn bằng).
import { CSV_MAX_ROWS, csvTemplate, headerKey, normalizeDate, parseCsv, parseRecipientsCsv } from "../src/lib/csvImport";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => { if (ok) pass++; else fail++; console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`); };
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

const A = (n: number) => "0x" + n.toString(16).padStart(64, "0");
const HEAD = "Địa chỉ ví người nhận,DID người nhận,Họ và tên,Ngày sinh,Mã sinh viên,Mã ngành,Tên ngành,Khoa hoặc trường,Năm tốt nghiệp,Xếp loại";
const YEAR = String(new Date().getFullYear());
const line = (n: number, o: Partial<Record<string, string>> = {}) =>
  [A(n), `did:vnu:${A(n)}`, o.name ?? `Nguyen Van ${n}`, o.dob ?? "2003-05-17", o.sid ?? String(21000000 + n), o.code ?? "7480201", "CNTT", "UET", o.year ?? YEAR, o.cls ?? "Giỏi"].join(",");
const csv = (...rows: string[]) => [HEAD, ...rows].join("\n");
const CHECK = { catalog: { classifications: ["Xuất sắc", "Giỏi", "Khá", "Trung bình"], majors: null } } as const;
const P = (t: string, o: Record<string, unknown> = {}) => parseRecipientsCsv(t, { vcType: 1, ...o } as never);

// ===== A. parseCsv (RFC 4180) =====
console.log("A. Tách CSV");
{
  let r = parseCsv("a,b,c\n1,2,3\n");
  check("A1 cơ bản: 2 bản ghi × 3 ô; dấu phân cách ','; dòng vật lý 1 và 2", same(r.records.map((x) => x.cells), [["a", "b", "c"], ["1", "2", "3"]]) && r.delimiter === "," && r.records[1]!.line === 2 && r.error === null);
  r = parseCsv('a,"x,y","say ""hi"""\n');
  check('A2 ô trong ngoặc kép chứa dấu phẩy và "" ⇒ x,y và say "hi"', same(r.records[0]!.cells, ["a", "x,y", 'say "hi"']), JSON.stringify(r.records));
  r = parseCsv('a,"dòng 1\ndòng 2",c\nd,e,f\n');
  check("A3 ô chứa xuống dòng: một bản ghi, dòng vật lý của bản ghi kế tiếp = 3", r.records.length === 2 && r.records[0]!.cells[1] === "dòng 1\ndòng 2" && r.records[1]!.line === 3, JSON.stringify(r.records.map((x) => x.line)));
  r = parseCsv("a;b;c\n1;2;3");
  check("A4 tự nhận ';' khi dòng đầu nhiều ';' hơn ','; không có xuống dòng cuối vẫn đủ bản ghi", r.delimiter === ";" && same(r.records[1]!.cells, ["1", "2", "3"]));
  r = parseCsv('"a,b";c;d\n1;2;3');
  check("A5 dấu ',' nằm trong ngoặc kép không tính khi nhận dấu phân cách ⇒ ';'", r.delimiter === ";" && r.records[0]!.cells[0] === "a,b");
  r = parseCsv("\ufeffa,b\r\n1,2\r\n");
  check("A6 BOM bị bỏ; CRLF; ô đầu là 'a' (không dính BOM)", r.records[0]!.cells[0] === "a" && r.records.length === 2 && r.records[1]!.cells[1] === "2");
  r = parseCsv("a,b\n\n   ,  \n1,2\n\n");
  check("A7 dòng trống và dòng chỉ có khoảng trắng bị bỏ", r.records.length === 2 && r.records[1]!.line === 4, JSON.stringify(r.records.map((x) => x.line)));
  r = parseCsv('a,"chưa đóng\n1,2');
  check("A8 ngoặc kép chưa đóng ⇒ error nêu dòng mở (2→ dòng 1), không có bản ghi", r.records.length === 0 && /ngoặc kép mở ở dòng 1 không được đóng/.test(r.error ?? ""), String(r.error));
  r = parseCsv('a,b"c,d\n');
  check("A9 ngoặc kép giữa ô (không ở đầu ô) là ký tự thường", r.records[0]!.cells[1] === 'b"c' && r.error === null);
  r = parseCsv("a\rb\r1\r");
  check("A10 CR đơn (Mac cũ) cũng là xuống dòng", r.records.length === 3);
  r = parseCsv("a,b\n1,\n");
  check("A11 ô cuối rỗng giữ lại (2 ô)", same(r.records[1]!.cells, ["1", ""]));
  check("A12 chuỗi rỗng ⇒ 0 bản ghi, không lỗi", parseCsv("").records.length === 0 && parseCsv("").error === null);
}

// ===== B. Tiêu đề, ánh xạ =====
console.log("B. Ánh xạ tiêu đề");
{
  check("B1 headerKey bỏ dấu, hoa/thường, ký tự lạ; 'đ' ⇒ 'd'", headerKey("Địa chỉ ví") === "diachivi" && headerKey("DIA-CHI vi") === "diachivi" && headerKey("Đ") === "d");
  const h2 = "dia chi vi,did,ho ten,ngay sinh,mssv,ma nganh,nganh,khoa,nam,xep loai"; // ĐÚNG: không dấu, tên rút gọn
  const rA = P(h2.replace("nam,", "Năm tốt nghiệp,") + "\n" + line(1).replace(/^/, ""));
  check("B2 tiêu đề không dấu / rút gọn ('dia chi vi','did','ho ten','mssv','ma nganh','nganh','khoa','xep loai') ánh xạ đúng; không lỗi chung", rA.general.length === 0 && rA.rows.length === 1 && rA.rows[0]!.problems.length === 0 && rA.rows[0]!.form.studentId === "21000001" && rA.rows[0]!.form.holderAddress === A(1), JSON.stringify(rA.general.concat(rA.rows[0]?.problems ?? [])));
  const rT = P("holderAddress,holderDid,fullName,dateOfBirth,studentId,majorCode,major,faculty,graduationYear,classification\n" + line(2));
  check("B3 tên kỹ thuật (holderAddress, majorCode, graduationYear…) ánh xạ đúng", rT.general.length === 0 && rT.rows[0]!.problems.length === 0 && rT.rows[0]!.form.year === YEAR, JSON.stringify(rT.general.concat(rT.rows[0]?.problems ?? [])));
  const rO = P("Họ và tên;Địa chỉ ví;DID;Ngày sinh;MSSV;Mã ngành;Ngành;Khoa;Năm;Xếp loại\n" + `Tran B;${A(3)};did:vnu:${A(3)};17/05/2003;21000003;7480201;CNTT;UET;${YEAR};Khá`);
  check("B4 thứ tự cột tuỳ ý + dấu ';' + ngày dạng 17/05/2003 ⇒ đổi sang ISO 2003-05-17", rO.delimiter === ";" && rO.rows[0]!.problems.length === 0 && rO.rows[0]!.form.dateOfBirth === "2003-05-17" && rO.rows[0]!.form.fullName === "Tran B", JSON.stringify(rO.rows[0]));
  const rX = P(HEAD + ",Ghi chú,Cột lạ\n" + line(4) + ",abc,xyz");
  check("B5 cột lạ bị bỏ qua và báo trong ignoredColumns, dòng vẫn hợp lệ", same(rX.ignoredColumns, ["Ghi chú", "Cột lạ"]) && rX.rows[0]!.problems.length === 0, JSON.stringify(rX.ignoredColumns));
  const rK = P("Địa chỉ ví,DID,Họ tên,Tên chứng chỉ,Kết quả\n" + `${A(5)},did:vnu:${A(5)},X,CC,Đạt`);
  check("B6 cột của loại khác (văn bằng đại học: 'Tên chứng chỉ', 'Kết quả') bị bỏ qua, thiếu cột bắt buộc ⇒ lỗi chung", rK.general.some((g) => /^Thiếu cột bắt buộc: .*Ngày sinh/.test(g)) && rK.ignoredColumns.includes("Tên chứng chỉ") && rK.rows.length === 0, JSON.stringify(rK.general));
  const rM = P("Địa chỉ ví,DID,Họ tên,Tên chứng chỉ,Kết quả\n" + `${A(5)},did:vnu:${A(5)},Nguyen X,Chung chi A,Đạt`, { vcType: 16 });
  check("B7 chứng chỉ vi mô (vcType 16): đúng 5 cột là đủ", rM.general.length === 0 && rM.rows.length === 1 && rM.rows[0]!.problems.length === 0, JSON.stringify(rM.general.concat(rM.rows[0]?.problems ?? [])));
  const rD = P("Địa chỉ ví,Ví,DID,Họ tên,Ngày sinh,MSSV,Mã ngành,Ngành,Khoa,Năm,Xếp loại\n" + line(6));
  check("B8 hai tiêu đề cùng chỉ một trường (Địa chỉ ví, Ví) ⇒ lỗi chung 'Hai cột cùng chỉ'", rD.general.some((g) => /Hai cột cùng chỉ "Địa chỉ ví người nhận": "Địa chỉ ví" và "Ví"/.test(g)) && rD.rows.length === 0, JSON.stringify(rD.general));
}

// ===== C. Lỗi chung của tệp =====
console.log("C. Lỗi chung");
{
  check("C1 tệp trống ⇒ 'Tệp trống'", same(P("").general, ["Tệp trống"]) && P("").rows.length === 0 && same(P("\n\n  \n").general, ["Tệp trống"]));
  check("C2 chỉ có tiêu đề ⇒ lỗi chung, không có hàng", P(HEAD).general.some((g) => /chỉ có dòng tiêu đề/.test(g)) && P(HEAD).rows.length === 0);
  const miss = P("Họ và tên,Ngày sinh\nA,2003-05-17");
  check("C3 thiếu cột ⇒ liệt kê ĐỦ cột còn thiếu bằng nhãn biểu mẫu (không phải tên kỹ thuật)", miss.general.some((g) => g.startsWith("Thiếu cột bắt buộc: ") && ["Địa chỉ ví người nhận", "DID người nhận", "Mã sinh viên", "Mã ngành", "Tên ngành", "Khoa hoặc trường", "Năm tốt nghiệp", "Xếp loại"].every((c) => g.includes(c))), JSON.stringify(miss.general));
  const big = (n: number) => csv(...Array.from({ length: n }, (_, i) => line(i + 1)));
  const r1024 = P(big(CSV_MAX_ROWS)), r1025 = P(big(CSV_MAX_ROWS + 1));
  check("C4 trần: 1024 dòng ⇒ nhận đủ 1024; 1025 ⇒ lỗi chung 'quá trần 1024 dòng', không hàng", CSV_MAX_ROWS === 1024 && r1024.general.length === 0 && r1024.rows.length === 1024 && r1024.rows.every((x) => x.problems.length === 0) && r1025.rows.length === 0 && r1025.general.some((g) => /Tệp có 1025 dòng, quá trần 1024/.test(g)), `${r1024.rows.length} ${r1025.general}`);
  check("C5 ngoặc kép chưa đóng ⇒ lỗi chung, không hàng", P(HEAD + '\n"abc,def').general.some((g) => /ngoặc kép mở ở dòng 2/.test(g)));
  const post = P("Địa chỉ ví,DID,Họ tên,Ngày sinh,MSSV,Mã ngành,Ngành,Khoa,Năm\n" + `${A(7)},did:vnu:${A(7)},Nguyen,2003-05-17,21000007,7480201,CNTT,UET,${YEAR}`, { vcType: 2, check: { postgrad: true } });
  check("C6 sau đại học (vcType 2, postgrad): KHÔNG cần cột Xếp loại; hàng hợp lệ", post.general.length === 0 && post.rows[0]!.problems.length === 0, JSON.stringify(post.general.concat(post.rows[0]?.problems ?? [])));
  const notPost = P("Địa chỉ ví,DID,Họ tên,Ngày sinh,MSSV,Mã ngành,Ngành,Khoa,Năm\n" + `${A(7)},did:vnu:${A(7)},Nguyen,2003-05-17,21000007,7480201,CNTT,UET,${YEAR}`);
  check("C6b đại học: thiếu cột Xếp loại ⇒ lỗi chung (đối chứng của C6)", notPost.general.some((g) => /Thiếu cột bắt buộc: Xếp loại/.test(g)));
}

// ===== D. Lỗi từng dòng =====
console.log("D. Lỗi từng dòng");
{
  const r = P(csv(line(1), line(2, { dob: "31/02/2003" }), line(3, { code: "123" }), line(4, { cls: "Siêu" }), line(5, { year: "20260" }), line(6, { name: "" })), { check: CHECK });
  const pr = (i: number) => r.rows[i]!.problems.join(" | ");
  check("D1 dòng hợp lệ không lỗi; dòng của tệp tính từ 1 (tiêu đề) ⇒ dòng dữ liệu đầu là 2", pr(0) === "" && r.rows.map((x) => x.line).join() === "2,3,4,5,6,7");
  check("D2 ngày sinh không có thật (31/02) ⇒ 'Ngày sinh phải là ngày có thật…'", /Ngày sinh phải là ngày có thật, dạng 2003-05-17 hoặc 17\/05\/2003/.test(pr(1)), pr(1));
  check("D3 mã ngành 3 chữ số ⇒ 'Mã ngành phải đúng 7 chữ số' (luật dùng chung recipientProblem)", /Mã ngành phải đúng 7 chữ số/.test(pr(2)), pr(2));
  check("D4 xếp loại ngoài danh mục ⇒ nêu danh mục", /Xếp loại "Siêu" không thuộc danh mục \(Xuất sắc, Giỏi, Khá, Trung bình\)/.test(pr(3)), pr(3));
  check("D5 năm 5 chữ số ⇒ 'Năm tốt nghiệp phải là 4 chữ số'", /Năm tốt nghiệp phải là 4 chữ số/.test(pr(4)), pr(4));
  check("D6 thiếu họ tên ⇒ 'Thiếu giá trị: Họ và tên' (một câu, không lặp 'Còn trường bắt buộc chưa điền')", pr(5) === "Thiếu giá trị: Họ và tên", pr(5));
  const rc = P(csv(line(1, { cls: "gioi" }), line(2, { cls: "KHÁ" }), line(3, { cls: "Xuat sac" })), { check: CHECK });
  check("D7 xếp loại gõ khác hoa/thường/dấu đưa về đúng giá trị danh mục (Giỏi, Khá, Xuất sắc); không lỗi", rc.rows.map((x) => x.form.classification).join() === "Giỏi,Khá,Xuất sắc" && rc.rows.every((x) => x.problems.length === 0), JSON.stringify(rc.rows.map((x) => x.form.classification)));
  const rd = P(csv(line(1), line(2, { cls: "Giỏi" }).replace(A(2), A(1)), line(3).replace(A(3), A(1).toUpperCase().replace("0X", "0x"))));
  check("D8 trùng người nhận: dòng 3 'trùng với dòng 2' (so địa chỉ chuẩn hoá, hoa/thường), dòng 4 cũng trỏ về dòng 2; dòng đầu sạch", rd.rows[0]!.problems.length === 0 && rd.rows[1]!.problems.some((p) => p === "Người nhận trùng với dòng 2") && rd.rows[2]!.problems.some((p) => p === "Người nhận trùng với dòng 2"), JSON.stringify(rd.rows.map((x) => x.problems)));
  const re = P(csv(line(1), line(2)), { existingAddresses: [A(2), "  ", A(9)] });
  check("D9 trùng với dòng nhập tay (existingAddresses) ⇒ 'Người nhận đã có trong lô'; chuỗi trống trong danh sách không gây lỗi", re.rows[0]!.problems.length === 0 && same(re.rows[1]!.problems, ["Người nhận đã có trong lô"]), JSON.stringify(re.rows.map((x) => x.problems)));
  const rx = P(csv(line(1) + ",thua,them"));
  check("D10 nhiều ô hơn số cột (ô thừa có chữ) ⇒ nhắc bọc ngoặc kép; ô thừa rỗng thì không lỗi", rx.rows[0]!.problems.some((p) => /nhiều ô hơn số cột/.test(p)) && P(csv(line(1) + ",,")).rows[0]!.problems.length === 0);
  const rq = P(csv(`${A(1)},did:vnu:${A(1)},"Nguyen, Van ""A""",2003-05-17,21000001,7480201,CNTT,UET,${YEAR},Giỏi`));
  check('D11 họ tên trong ngoặc kép chứa dấu phẩy và "" ⇒ Nguyen, Van "A"', rq.rows[0]!.form.fullName === 'Nguyen, Van "A"' && rq.rows[0]!.problems.length === 0);
  const rb = P("\ufeff" + csv(line(1)));
  check("D12 BOM đầu tệp: tiêu đề đầu vẫn nhận ra (không dính U+FEFF)", rb.general.length === 0 && rb.rows.length === 1);
  const rw = P(csv(line(1).replace("2003-05-17", "  2003-05-17  ").replace("Nguyen Van 1", "  Nguyen Van 1 ")));
  check("D13 khoảng trắng đầu/cuối ô bị cắt", rw.rows[0]!.form.fullName === "Nguyen Van 1" && rw.rows[0]!.form.dateOfBirth === "2003-05-17" && rw.rows[0]!.problems.length === 0);
  const rn = P(csv(line(1, { dob: "2999-01-01" }), line(2, { dob: "1800-01-01" }), line(3, { dob: "" })));
  check("D14 ngày sinh tương lai / trước 1900 ⇒ lỗi; ô ngày sinh trống ⇒ 'Thiếu giá trị: Ngày sinh' (không báo 'ngày có thật')", /ngày có thật/.test(rn.rows[0]!.problems.join()) && /ngày có thật/.test(rn.rows[1]!.problems.join()) && same(rn.rows[2]!.problems, ["Thiếu giá trị: Ngày sinh"]), JSON.stringify(rn.rows.map((x) => x.problems)));
  const cat = P(csv(line(1, { code: "7480202" })), { check: { catalog: { classifications: null, majors: [{ code: "7480201", name: "CNTT" }] } } });
  check("D15 danh mục ngành của đơn vị có mục: mã ngoài danh mục ⇒ 'không có trong danh mục ngành'", /Mã ngành 7480202 không có trong danh mục ngành của đơn vị cấp/.test(cat.rows[0]!.problems.join()));
  const nocat = P(csv(line(1, { code: "7480202" })), { check: { catalog: { classifications: null, majors: [] } } });
  check("D16 danh mục rỗng ⇒ chỉ kiểm dạng (7 chữ số), mã hợp dạng được nhận", nocat.rows[0]!.problems.length === 0);
}

// ===== E. normalizeDate =====
console.log("E. normalizeDate");
{
  check("E1 ISO và dd/mm/yyyy ⇒ ISO; 1-2 chữ số được đệm 0", normalizeDate("2003-05-17") === "2003-05-17" && normalizeDate("17/05/2003") === "2003-05-17" && normalizeDate("7/5/2003") === "2003-05-07" && normalizeDate("2003-5-7") === "2003-05-07");
  check("E2 ngày không có thật (30/02, 31/04, 2023-02-29) ⇒ null; năm nhuận 2024-02-29 ⇒ hợp lệ", normalizeDate("30/02/2003") === null && normalizeDate("31/04/2003") === null && normalizeDate("2023-02-29") === null && normalizeDate("2024-02-29") === "2024-02-29");
  check("E3 tương lai, trước 1900, chữ, dạng mm/dd/yy ⇒ null", normalizeDate("2999-01-01") === null && normalizeDate("1899-12-31") === null && normalizeDate("hôm qua") === null && normalizeDate("05/17/03") === null && normalizeDate("") === null);
}

// ===== F. CSV mẫu =====
console.log("F. CSV mẫu");
{
  const t = csvTemplate(1);
  check("F1 mẫu bắt đầu bằng BOM (Excel đọc đúng tiếng Việt), dùng ';' và CRLF, 2 dòng (tiêu đề + ví dụ)", t.charCodeAt(0) === 0xfeff && t.split("\r\n").filter(Boolean).length === 2 && t.split("\r\n")[0]!.split(";").length === 10);
  const rt = P(t);
  check("F2 mẫu đọc lại được: không lỗi chung; tiêu đề chính là nhãn biểu mẫu (không cột bị bỏ qua)", rt.general.length === 0 && rt.ignoredColumns.length === 0 && rt.delimiter === ";" && rt.rows.length === 1, JSON.stringify(rt.general));
  check("F3 dòng ví dụ CỐ Ý không hợp lệ: địa chỉ giữ chỗ bị báo ⇒ nhập nhầm tệp mẫu không tạo văn bằng", rt.rows[0]!.problems.some((p) => /Địa chỉ ví người nhận chưa đúng dạng 0x/.test(p)), JSON.stringify(rt.rows[0]!.problems));
  for (const [vt, n] of [[8, 7], [16, 5]] as const) {
    const x = P(csvTemplate(vt), { vcType: vt });
    check(`F4 mẫu vcType ${vt}: ${n} cột, đọc lại không lỗi chung, không cột bị bỏ`, x.general.length === 0 && x.ignoredColumns.length === 0 && csvTemplate(vt).split("\r\n")[0]!.replace(/^\ufeff/, "").split(";").length === n, JSON.stringify(x.general));
  }
  const pg = csvTemplate(2, { postgrad: true, sampleMajorCode: "8480101" });
  check("F5 mẫu sau đại học: xếp loại ví dụ để trống, mã ngành mẫu theo tham số", /;8480101;/.test(pg) && P(pg, { vcType: 2, check: { postgrad: true } }).general.length === 0);
  check("F6 mẫu dấu ',' tuỳ chọn: ô chứa dấu phẩy được bọc ngoặc kép, đọc lại vẫn đủ 10 cột", (() => { const c = csvTemplate(1, { delimiter: "," }); return parseCsv(c).delimiter === "," && parseCsv(c).records[0]!.cells.length === 10 && parseCsv(c).records[1]!.cells.length === 10; })());
  const tr = csvTemplate(8);
  check("F7 mẫu bảng điểm: ô 'Học phần' có xuống dòng được bọc ngoặc kép, đọc lại thành MỘT bản ghi", parseCsv(tr).records.length === 2 && parseCsv(tr).records[1]!.cells.at(-1)!.includes("\n"));
}

console.log(`\n${fail === 0 ? "TAT CA DAT" : "CO LOI"}: ${pass}/${pass + fail}`);
process.exit(fail === 0 ? 0 : 1);
