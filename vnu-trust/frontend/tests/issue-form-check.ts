// Vong 144 (gop y video demo 10/12/2026):
//  (a) o loai van bang cua trang cap chi hien loai don vi duoc phep (mat na tren chuoi) — truoc day luon du 5 loai,
//      mac dinh "Bang cu nhan" ke ca voi don vi chi duoc cap chung chi;
//  (b) nam tot nghiep khong dien san, phai dung 4 chu so (demo tung go de thanh "20262026");
//  (c) ket tu hoi lai chuoi khi chua co trang thai (nut cong khai tra 429 ngay sau giao dich).
//   ../tests/node_modules/.bin/tsx tests/issue-form-check.ts
// Gia tri ky vong lay tu bang bit trong contracts-v2/sources/utils/constants.move (1 cu nhan, 2 thac si, 4 tien si,
// 8 bang diem, 16 chung chi, 32 uy quyen) va tu mat na thuc te cua bo demo (IS1 = 59, IS2 = 16, IS3 = 24).
import { issuableTypesFor } from "../src/lib/constants";
import { emptyRecipient, isPostgrad, recipientProblem } from "../src/lib/vcBuild";
import { MAJOR_CODE_RE } from "../src/lib/catalog";
import { statusRetryDelay, STATUS_RETRY_MS } from "../src/lib/verify";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, d = "") => { if (ok) pass++; else fail++; console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && d ? "  -> " + d : ""}`); };
const bits = (m: number | null) => issuableTypesFor(m).types.map((t) => t.bit).join(",");

// (a) loc theo mat na
check("IS2 mat na 16: chi Chung chi ngan han", bits(16) === "16" && issuableTypesFor(16).filtered, bits(16));
check("IS3 mat na 24: Bang diem + Chung chi", bits(24) === "8,16", bits(24));
check("IS1 mat na 59 (co bit uy quyen 32): bo bit 32, con 1,2,8,16", bits(59) === "1,2,8,16", bits(59));
check("mat na 16: loai dau tien (mac dinh o chon) KHONG phai Bang cu nhan", issuableTypesFor(16).types[0]!.bit === 16);
check("chua doc duoc (null): hien du 5 loai, khong danh dau da loc", bits(null) === "1,2,4,8,16" && !issuableTypesFor(null).filtered, bits(null));
check("undefined: hien du 5 loai", bits(undefined as unknown as null) === "1,2,4,8,16");
check("mat na chi co bit uy quyen / ban ghi quan tri (0): hien du, khong bao gio rong", bits(32) === "1,2,4,8,16" && bits(0) === "1,2,4,8,16");
check("khong bao gio hien Chung chi uy quyen", !issuableTypesFor(63).types.some((t) => t.bit === 32), bits(63));

// (b) nam tot nghiep
const yNow = new Date().getFullYear();
check("form trong: nam KHONG dien san", emptyRecipient().year === "", emptyRecipient().year);
const deg = (year: string) => recipientProblem("degree", {
  ...emptyRecipient(), holderAddress: "0xabc", holderDid: "did:vnu:0xabc", fullName: "Nguyen Van A", dateOfBirth: "2004-01-01",
  studentId: "22028334", majorCode: "7480201", major: "CNTT", faculty: "UET", classification: "Gioi", year,
}); // v3 (T3): them majorCode — bat buoc voi van bang, 7 chu so; truoc day thieu truong nay nen moi ca nam deu do "Con truong bat buoc"
check("nam trong: thieu truong bat buoc", deg("") === "Còn trường bắt buộc chưa điền", String(deg("")));
check("nam '20262026' (go de): tu choi", /Năm tốt nghiệp/.test(String(deg("20262026"))), String(deg("20262026")));
check("nam '26': tu choi", deg("26") !== null);
check("nam '1949': tu choi", deg("1949") !== null);
check(`nam ${yNow + 2}: tu choi`, deg(String(yNow + 2)) !== null);
check(`nam ${yNow}: hop le`, deg(String(yNow)) === null, String(deg(String(yNow))));
check("nam ' 2024 ' (khoang trang): hop le", deg(" 2024 ") === null, String(deg(" 2024 ")));
check("bang diem khong doi nam", recipientProblem("transcript", {
  ...emptyRecipient(), holderAddress: "0xabc", holderDid: "did:vnu:0xabc", fullName: "A", studentId: "1", gpa: "3", totalCredits: "100",
}) === null);

// (d) v3 T3/T2: ma nganh + xep loai theo danh muc + sau dai hoc (kiem cung luat voi bieu mau nhap tay)
const base = {
  ...emptyRecipient(), holderAddress: "0xabc", holderDid: "did:vnu:0xabc", fullName: "Nguyen Van A", dateOfBirth: "2004-01-01",
  studentId: "22028334", majorCode: "7480201", major: "CNTT", faculty: "UET", classification: "Giỏi", year: String(yNow),
};
const P = (o: Record<string, string>, opts: Parameters<typeof recipientProblem>[2] = {}) => recipientProblem("degree", { ...base, ...o }, opts);
const CAT = { classifications: ["Xuất sắc", "Giỏi", "Khá", "Trung bình"], majors: [{ code: "7480201", name: "CNTT" }, { code: "7480202", name: "ATTT" }] };
check("MAJOR_CODE_RE: dung 7 chu so", MAJOR_CODE_RE.test("7480201") && !MAJOR_CODE_RE.test("748020") && !MAJOR_CODE_RE.test("74802011") && !MAJOR_CODE_RE.test("748020a") && !MAJOR_CODE_RE.test(" 7480201"));
check("ma nganh hop le + xep loai hop le => null (doi chung)", P({}) === null && P({}, { catalog: CAT }) === null);
check("ma nganh 6 chu so => 'Mã ngành phải đúng 7 chữ số'", P({ majorCode: "748020" }) === "Mã ngành phải đúng 7 chữ số");
check("ma nganh 8 chu so / chu / co khoang trang trong => cung loi", ["74802011", "74802ab", "7480 201"].every((c) => P({ majorCode: c }) === "Mã ngành phải đúng 7 chữ số"));
check("ma nganh co khoang trang hai dau => duoc cat roi kiem (hop le)", P({ majorCode: " 7480201 " }) === null);
check("ma nganh trong => 'Con truong bat buoc' (kiem truoc luat 7 chu so)", P({ majorCode: "" }) === "Còn trường bắt buộc chưa điền");
check("danh muc nganh CO muc: ma ngoai danh muc => 'không có trong danh mục ngành của đơn vị cấp'", P({ majorCode: "7480203" }, { catalog: CAT }) === "Mã ngành 7480203 không có trong danh mục ngành của đơn vị cấp");
check("danh muc nganh RONG: nhap tay, chi kiem dang (ma bat ky 7 chu so duoc)", P({ majorCode: "7480203" }, { catalog: { classifications: null, majors: [] } }) === null);
check("danh muc nganh null (khong doc duoc): chi kiem dang", P({ majorCode: "7480203" }, { catalog: { classifications: null, majors: null } }) === null && P({ majorCode: "7480203" }, {}) === null);
check("xep loai ngoai danh muc => nêu danh muc theo thu tu", P({ classification: "Siêu" }, { catalog: CAT }) === 'Xếp loại "Siêu" không thuộc danh mục (Xuất sắc, Giỏi, Khá, Trung bình)');
check("xep loai: so khop CHINH XAC (khac hoa/thuong/dau bi tu choi; viec chuan hoa lam o CSV/giao dien, khong phai o luat kiem)", P({ classification: "gioi" }, { catalog: CAT }) !== null && P({ classification: "giỏi" }, { catalog: CAT }) !== null);
check("xep loai khong co danh muc (null): moi gia tri khong rong deu qua", P({ classification: "Bất kỳ" }, { catalog: { classifications: null, majors: null } }) === null);
check("dai hoc: xep loai trong => 'Con truong bat buoc'", P({ classification: "" }) === "Còn trường bắt buộc chưa điền" && P({ classification: "  " }, { catalog: CAT }) === "Còn trường bắt buộc chưa điền");
check("sau dai hoc (postgrad): xep loai TRONG duoc phep", P({ classification: "" }, { postgrad: true }) === null && P({ classification: "" }, { postgrad: true, catalog: CAT }) === null);
check("sau dai hoc: xep loai CO gia tri van phai thuoc danh muc", P({ classification: "Siêu" }, { postgrad: true, catalog: CAT }) !== null && P({ classification: "Giỏi" }, { postgrad: true, catalog: CAT }) === null);
check("sau dai hoc van bat buoc ma nganh", P({ majorCode: "", classification: "" }, { postgrad: true }) === "Còn trường bắt buộc chưa điền" && P({ majorCode: "12", classification: "" }, { postgrad: true }) === "Mã ngành phải đúng 7 chữ số");
check("isPostgrad: bit 2 (thac si) va 4 (tien si) la sau dai hoc; 1/8/16 khong", isPostgrad(2) && isPostgrad(4) && !isPostgrad(1) && !isPostgrad(8) && !isPostgrad(16));
check("bang diem va chung chi khong doi hoi ma nganh / xep loai (khong anh huong boi luat van bang)", recipientProblem("transcript", { ...emptyRecipient(), holderAddress: "0xabc", holderDid: "did:vnu:0xabc", fullName: "A", studentId: "1", gpa: "3", totalCredits: "100" }, { catalog: CAT }) === null
  && recipientProblem("micro", { ...emptyRecipient(), holderAddress: "0xabc", holderDid: "did:vnu:0xabc", fullName: "A", certificateName: "CC", result: "Đạt" }, { catalog: CAT }) === null);
check("thu tu kiem: dia chi sai truoc, roi DID, roi truong bat buoc, roi nam, roi ma nganh, roi xep loai", recipientProblem("degree", { ...base, holderAddress: "xyz", year: "1", majorCode: "1", classification: "?" }) === "Địa chỉ ví người nhận chưa đúng dạng 0x…"
  && P({ holderDid: "d" }) === "Thiếu DID người nhận" && P({ year: "1", majorCode: "1", classification: "Siêu" }, { catalog: CAT })!.startsWith("Năm tốt nghiệp") && P({ majorCode: "1", classification: "Siêu" }, { catalog: CAT }) === "Mã ngành phải đúng 7 chữ số");

// (c) tu hoi lai trang thai
check("co van bang chua co trang thai, lan hoi 1 -> cho 5 s", statusRetryDelay(2, 1) === STATUS_RETRY_MS[0] && STATUS_RETRY_MS[0] === 5000);
check("lan 2 -> 15 s, lan 3 -> 30 s (gian cach tang)", statusRetryDelay(1, 2) === 15000 && statusRetryDelay(1, 3) === 30000);
check("het 3 lan thu lai -> dung", statusRetryDelay(1, 4) === false);
check("khong co van bang thieu trang thai -> khong hoi lai", statusRetryDelay(0, 1) === false);
check("chua hoi lan nao -> khong hen gio", statusRetryDelay(3, 0) === false);

console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
process.exit(fail === 0 ? 0 : 1);
