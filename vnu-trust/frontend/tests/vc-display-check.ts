// Kiem src/lib/vcDisplay.ts: credentialSubject -> dong co nhan tieng Viet (trang xac minh, muc cho nhan).
//   ../tests/node_modules/.bin/tsx tests/vc-display-check.ts
// Gia tri ky vong viet tay tu bieu mau cap (Issuer.tsx) va tu cac cong cu tao VC trong repo (eval/live/lib.mjs buildVc:
// vnu:birthDate, vnu:degree; tests/api/full-flow.mjs: vnu:degreeName), khong lay tu vcDisplay.ts.
import { fieldLabel, credentialDescription, credentialNaming, credentialTitle, vaultTitle, subjectName, subjectView } from "../src/lib/vcDisplay";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, d = "") => { if (ok) pass++; else fail++; console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && d ? "  -> " + d : ""}`); };
const row = (v: ReturnType<typeof subjectView>, label: string) => v.rows.find((r) => r.label === label)?.value;

const degree = subjectView({ credentialSubject: {
  id: "did:vnu:0xabc", "vnu:fullName": "Nguyễn Văn A", "vnu:dateOfBirth": "2004-03-12", "vnu:studentId": "22028334",
  "vnu:major": "Công nghệ thông tin", "vnu:faculty": "Trường ĐH Công nghệ", "vnu:graduationYear": "2026", "vnu:classification": "Giỏi",
} });
check("van bang: du 7 dong theo dung thu tu bieu mau",
  degree.rows.map((r) => r.label).join("|") === "Họ và tên|Ngày sinh|Mã sinh viên|Ngành|Khoa hoặc trường|Năm tốt nghiệp|Xếp loại", degree.rows.map((r) => r.label).join("|"));
check("ngay sinh YYYY-MM-DD -> dd/mm/yyyy", row(degree, "Ngày sinh") === "12/03/2004", row(degree, "Ngày sinh"));
check("khong hien id cua chu the", !degree.rows.some((r) => r.value === "did:vnu:0xabc"));

const live = subjectView({ credentialSubject: { "vnu:fullName": "Nguyen Van A", "vnu:birthDate": "2004-05-17", "vnu:degree": "Cu nhan Khoa hoc May tinh", "vnu:graduationYear": 2026, "vnu:degreeName": "Cử nhân CNTT" } });
check("vnu:birthDate -> 'Ngày sinh' (dd/mm/yyyy)", row(live, "Ngày sinh") === "17/05/2004", JSON.stringify(live.rows));
check("vnu:degree -> 'Văn bằng'", row(live, "Văn bằng") === "Cu nhan Khoa hoc May tinh");
check("vnu:degreeName -> 'Tên văn bằng'", row(live, "Tên văn bằng") === "Cử nhân CNTT");
check("so (graduationYear: 2026) hien thanh chuoi", row(live, "Năm tốt nghiệp") === "2026");
check("khong con nhan la tieng Anh 'vnu:' cho cac truong da biet", !live.rows.some((r) => r.label.startsWith("vnu:")), JSON.stringify(live.rows.map((r) => r.label)));

const tr = subjectView({ credentialSubject: { "vnu:fullName": "B", "vnu:gpa": "3.42", "vnu:totalCredits": "136",
  "vnu:courses": [{ name: "Giải tích 1", credits: "3", grade: "8.5" }, { name: "Đại số", credits: "4", grade: "9" }] } });
check("bang diem: GPA, tong tin chi", row(tr, "Điểm trung bình (GPA)") === "3.42" && row(tr, "Tổng số tín chỉ") === "136");
check("bang diem: 2 hoc phan, dung ten/tin chi/diem", tr.courses.length === 2 && tr.courses[0]!.name === "Giải tích 1" && tr.courses[1]!.grade === "9");
check("hoc phan khong lap lai thanh dong", !tr.rows.some((r) => r.key === "vnu:courses"));

const micro = subjectView({ credentialSubject: { "vnu:certificateName": "ATTT", "vnu:result": "Đạt" } });
check("chung chi: ten + ket qua", row(micro, "Tên chứng chỉ") === "ATTT" && row(micro, "Kết quả") === "Đạt");

const odd = subjectView({ credentialSubject: { "vnu:fullName": "C", "x:extra": "y", "vnu:obj": { a: 1 }, "vnu:empty": "" } });
check("truong la van hien, nhan = ten goc; doi tuong -> JSON; rong bi bo",
  row(odd, "x:extra") === "y" && row(odd, "vnu:obj") === '{"a":1}' && !odd.rows.some((r) => r.key === "vnu:empty"), JSON.stringify(odd.rows));
check("VC khong co credentialSubject -> rong, khong nem", subjectView({}).rows.length === 0 && subjectView(null).courses.length === 0);
check("subjectName lay vnu:fullName (cat khoang trang)", subjectName({ credentialSubject: { "vnu:fullName": "  Trần B " } }) === "Trần B" && subjectName({}) === "");

// Tieu de/mo ta: chi dung name/description khi da xac thuc (trusted). Bit loai: 8 bang diem, 16 chung chi vi mo, con lai van bang.
// DAC TA DOI 122 (A1): chua xac thuc => CHI nhan loai (maskLabel, nhan viet tay tu VC_TYPES), khong kem nganh/ten chung chi/name
// vi moi chu do nguoi trinh bay khai. Ky vong viet tay: bit 1 "Bằng cử nhân", 8 "Bảng điểm", 16 "Chứng chỉ ngắn hạn".
// Luong: hien the van bang chua xac thuc. Rao: credentialTitle `if (!trusted) return maskLabel(vcType)`.
const withName = { name: "Bằng Cử nhân CNTT", description: "Mô tả một dòng", credentialSubject: { "vnu:major": "CNTT", "vnu:certificateName": "ATTT" } };
const oldDegree = credentialTitle({ credentialSubject: withName.credentialSubject }, 1, true);
check("tieu de (A1): khong trusted -> chi nhan loai 'Bằng cử nhân', khong nganh, khong name", credentialTitle(withName, 1, false) === "Bằng cử nhân", credentialTitle(withName, 1, false));
check("tieu de (A1): mac dinh (khong tham so trusted) = nhan loai", credentialTitle(withName, 1) === "Bằng cử nhân");
check("tieu de: trusted -> dung name", credentialTitle(withName, 1, true) === "Bằng Cử nhân CNTT", credentialTitle(withName, 1, true));
check("tieu de: name rong/khoang trang -> kieu cu", credentialTitle({ ...withName, name: "  " }, 1, true) === oldDegree && credentialTitle({ ...withName, name: "" }, 1, true) === oldDegree);
check("tieu de: name khong phai chuoi -> kieu cu", credentialTitle({ ...withName, name: 5 }, 1, true) === oldDegree);
check("tieu de: van bang cu co ': ngành'", oldDegree.endsWith(": CNTT"), oldDegree);
check("tieu de: bang diem (8) khong trusted = 'Bảng điểm', khong kem nganh", credentialTitle(withName, 8, false) === "Bảng điểm");
check("tieu de (A1): chung chi (16) khong trusted = 'Chứng chỉ ngắn hạn', khong kem ten chung chi", credentialTitle(withName, 16, false) === "Chứng chỉ ngắn hạn", credentialTitle(withName, 16, false));
check("tieu de: chung chi (16) trusted, khong name -> kem ten chung chi", credentialTitle({ credentialSubject: withName.credentialSubject }, 16, true) === "Chứng chỉ ngắn hạn: ATTT");
check("tieu de: plain null -> nhan loai, khong nem", credentialTitle(null, 1, true) === credentialTitle(null, 1, false));
// vaultTitle (123.4): tieu de trong ket = du lieu cua chinh nguoi giu, hien them nganh/ten chung chi de phan biet cac van bang cung loai; KHONG phu thuoc name/trusted.
const subjOnly = { credentialSubject: withName.credentialSubject };
check("vaultTitle: bang diem (8) chi nhan, khong kem nganh", vaultTitle(withName, 8) === "Bảng điểm", vaultTitle(withName, 8));
check("vaultTitle: chung chi (16) = 'nhan: ten chung chi'", vaultTitle(withName, 16) === "Chứng chỉ ngắn hạn: ATTT", vaultTitle(withName, 16));
check("vaultTitle: van bang = 'nhan: nganh', bo qua name", vaultTitle(withName, 1) === "Bằng cử nhân: CNTT", vaultTitle(withName, 1));
check("vaultTitle: thieu nganh / plain null -> chi nhan", vaultTitle({ credentialSubject: {} }, 1) === "Bằng cử nhân" && vaultTitle(null, 1) === "Bằng cử nhân" && vaultTitle(null, 16) === "Chứng chỉ ngắn hạn");
check("credentialTitle trusted khong name = vaultTitle (moi loai)", [1, 8, 16].every((t) => credentialTitle(subjOnly, t, true) === vaultTitle(subjOnly, t)));
check("mo ta: khong trusted -> null du co description", credentialDescription(withName, false) === null);
check("mo ta: trusted -> dung description", credentialDescription(withName, true) === "Mô tả một dòng");
check("mo ta: rong/thieu/khong phai chuoi/plain null -> null", credentialDescription({ ...withName, description: " " }, true) === null && credentialDescription({ credentialSubject: {} }, true) === null && credentialDescription({ description: 3 }, true) === null && credentialDescription(null, true) === null);

// credentialNaming: name/description nam trong phan ky nen nguoi hoc khong giau duoc => chi neu loai van bang (ky vong viet tay).
for (const [bit, label] of [[1, "Bằng cử nhân"], [8, "Bảng điểm"], [16, "Chứng chỉ ngắn hạn"]] as const) {
  const n = credentialNaming(bit);
  check(`naming: bit ${bit} chi nhan loai, khong nhan du lieu bieu mau`,
    n.name === label && n.description === `${label}. Người học chọn từng thuộc tính để tiết lộ.` && credentialNaming.length === 1, JSON.stringify(n));
}

// v3 (T3): "Mã ngành" (vnu:majorCode) nằm giữa "Mã sinh viên" và "Ngành" (thứ tự biểu mẫu cấp: ... Mã sinh viên, Mã ngành, Tên ngành, Khoa ...)
const deg2 = subjectView({ credentialSubject: {
  id: "did:vnu:0xabc", "vnu:fullName": "Nguyễn Văn A", "vnu:dateOfBirth": "2004-03-12", "vnu:studentId": "22028334", "vnu:majorCode": "7480201",
  "vnu:major": "Công nghệ thông tin", "vnu:faculty": "Trường ĐH Công nghệ", "vnu:graduationYear": "2026", "vnu:classification": "Giỏi",
} });
check("van bang v3: 8 dong, 'Mã ngành' ngay truoc 'Ngành'", deg2.rows.map((r) => r.label).join("|") === "Họ và tên|Ngày sinh|Mã sinh viên|Mã ngành|Ngành|Khoa hoặc trường|Năm tốt nghiệp|Xếp loại", deg2.rows.map((r) => r.label).join("|"));
check("ma nganh hien nguyen van (chuoi so khong bi doi sang so, giu so 0 dau neu co)", row(deg2, "Mã ngành") === "7480201" && row(subjectView({ credentialSubject: { "vnu:majorCode": "0480201" } }), "Mã ngành") === "0480201");
check("ma nganh dang so (7480201) cung hien thanh chuoi", row(subjectView({ credentialSubject: { "vnu:majorCode": 7480201 } }), "Mã ngành") === "7480201");
check("fieldLabel: majorCode -> 'Mã ngành'; hoc phan; truong la tra nguyen ten", fieldLabel("vnu:majorCode") === "Mã ngành" && fieldLabel("vnu:courses") === "Danh sách học phần" && fieldLabel("vnu:xyz") === "vnu:xyz" && fieldLabel("vnu:classification") === "Xếp loại");
check("khong co majorCode (van bang cu) => khong co dong 'Mã ngành', khong nem", !subjectView({ credentialSubject: { "vnu:fullName": "A", "vnu:major": "CNTT" } }).rows.some((r) => r.label === "Mã ngành"));
check("hotfix 144: nam tot nghiep dang so hay chuoi deu hien 4 chu so; khong bi them dau cach/phay", row(subjectView({ credentialSubject: { "vnu:graduationYear": 2026 } }), "Năm tốt nghiệp") === "2026" && row(subjectView({ credentialSubject: { "vnu:graduationYear": "2026" } }), "Năm tốt nghiệp") === "2026");

console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
process.exit(fail === 0 ? 0 : 1);
