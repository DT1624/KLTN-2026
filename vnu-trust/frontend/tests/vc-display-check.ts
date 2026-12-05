// Kiem src/lib/vcDisplay.ts: credentialSubject -> dong co nhan tieng Viet (trang xac minh, muc cho nhan).
//   ../tests/node_modules/.bin/tsx tests/vc-display-check.ts
// Gia tri ky vong viet tay tu bieu mau cap (Issuer.tsx) va tu cac cong cu tao VC trong repo (eval/live/lib.mjs buildVc:
// vnu:birthDate, vnu:degree; tests/api/full-flow.mjs: vnu:degreeName), khong lay tu vcDisplay.ts.
import { subjectName, subjectView } from "../src/lib/vcDisplay";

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

console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
process.exit(fail === 0 ? 0 : 1);
