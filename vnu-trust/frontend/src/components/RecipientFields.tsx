import { useId } from "react";
import type { RecipientForm, VcKind } from "../lib/vcBuild";
import { FALLBACK_CLASSIFICATIONS, gpaTo100, MAJOR_CODE_RE } from "../lib/catalog";
import { useClassifications, useIssuerMajors } from "../hooks/useCatalog";
import { useWallet } from "../hooks/useWallet";
import { Field } from "./ui";

/** Xếp loại: chọn từ danh mục của hệ thống (cao → thấp); sau đại học được để trống. */
function ClassificationPick({ value, postgrad, onChange }: { value: string; postgrad: boolean; onChange: (v: string) => void }) {
  const id = useId();
  const q = useClassifications();
  // Không đọc được danh mục thì dùng bản dự phòng cố định và nói rõ; không để người dùng gõ tự do.
  const list = q.data ?? FALLBACK_CLASSIFICATIONS;
  const unknown = value !== "" && !list.some((c) => c.value === value);
  return (
    <div>
      <label className="label" htmlFor={id}>Xếp loại{!postgrad && <> <span aria-hidden="true">*</span></>}</label>
      <select id={id} className="input" value={value} required={!postgrad} onChange={(e) => onChange(e.target.value)}>
        <option value="">{postgrad ? "Không xếp loại" : "Chọn xếp loại"}</option>
        {unknown && <option value={value}>{value} (không thuộc danh mục)</option>}
        {list.map((c) => <option key={c.value} value={c.value}>{c.value}</option>)}
      </select>
      {q.isError && <p className="text-sm text-muted mt-1">Không đọc được danh mục xếp loại từ máy chủ, đang dùng danh sách dự phòng.</p>}
    </div>
  );
}

/**
 * Ngành: chọn mã trong danh mục của đơn vị đang ký (điền luôn tên). Danh mục trống hoặc không đọc được thì cho nhập
 * tay mã 7 chữ số + tên (chỉ kiểm dạng); khi đã có danh mục, mã ngoài danh mục bị `recipientProblem` từ chối.
 */
function MajorPick({ row, onChange }: { row: RecipientForm; onChange: (k: keyof RecipientForm, v: string) => void }) {
  const id = useId();
  const { wallet } = useWallet();
  const q = useIssuerMajors(wallet?.address);
  const majors = q.data ?? [];
  if (!q.isSuccess || majors.length === 0) {
    const code = row.majorCode.trim();
    return (
      <>
        <Field label="Mã ngành" value={row.majorCode} required mono placeholder="7480201"
          onChange={(v) => onChange("majorCode", v)}
          hint={code !== "" && !MAJOR_CODE_RE.test(code) ? "Mã ngành phải đúng 7 chữ số."
            : q.isError ? "Không đọc được danh mục ngành của đơn vị, chỉ kiểm dạng mã."
              : q.isSuccess ? "Đơn vị chưa lập danh mục ngành (tạo ở mục Danh mục ngành); tạm nhập tay." : undefined} />
        <Field label="Ngành" value={row.major} required placeholder="Công nghệ thông tin" onChange={(v) => onChange("major", v)} />
      </>
    );
  }
  const unknown = row.majorCode !== "" && !majors.some((m) => m.code === row.majorCode);
  return (
    <div>
      <label className="label" htmlFor={id}>Ngành <span aria-hidden="true">*</span></label>
      <select id={id} className="input" value={row.majorCode} required
        onChange={(e) => {
          const m = majors.find((x) => x.code === e.target.value);
          onChange("majorCode", e.target.value);
          onChange("major", m?.name ?? "");
        }}>
        <option value="">Chọn ngành</option>
        {unknown && <option value={row.majorCode}>{row.majorCode} (không có trong danh mục)</option>}
        {majors.map((m) => <option key={m.code} value={m.code}>{m.code} — {m.name}</option>)}
      </select>
    </div>
  );
}

/**
 * Trường nhập của một dòng người nhận, theo loại văn bằng. Dùng chung cho cấp lô, cấp lại và nhập danh sách.
 * `postgrad`: văn bằng thạc sĩ/tiến sĩ, xếp loại được để trống.
 */
export default function RecipientFields({ kind, row, onChange, hintAddress, postgrad }: {
  kind: VcKind; row: RecipientForm; onChange: (k: keyof RecipientForm, v: string) => void; hintAddress?: string; postgrad?: boolean;
}) {
  const coursesId = useId();
  const f = (k: keyof RecipientForm, label: string, extra?: { placeholder?: string; type?: string; mono?: boolean; hint?: string }) => (
    <Field label={label} value={row[k]} required onChange={(v) => onChange(k, v)} {...extra} />
  );
  return (
    <div className="grid md:grid-cols-2 gap-4">
      <Field label="Địa chỉ ví người nhận" value={row.holderAddress} mono required placeholder="0x…"
        onChange={(v) => onChange("holderAddress", v)}
        hint={hintAddress ?? "Người nhận phải đã đăng ký DID, nếu chưa thì sổ đăng ký từ chối."} />
      <Field label="DID người nhận" value={row.holderDid} mono required placeholder="did:vnu:0x…"
        onChange={(v) => onChange("holderDid", v)} />
      {f("fullName", "Họ và tên")}
      {kind === "degree" && (
        <>
          {f("dateOfBirth", "Ngày sinh", { type: "date" })}
          {f("studentId", "Mã sinh viên", { placeholder: "21020123" })}
          <MajorPick row={row} onChange={onChange} />
          {f("faculty", "Khoa hoặc trường", { placeholder: "Trường Đại học Công nghệ" })}
          {f("year", "Năm tốt nghiệp", { placeholder: String(new Date().getFullYear()) })}
          <ClassificationPick value={row.classification} postgrad={!!postgrad} onChange={(v) => onChange("classification", v)} />
        </>
      )}
      {kind === "transcript" && (
        <>
          {f("studentId", "Mã sinh viên", { placeholder: "21020123" })}
          {f("gpa", "Điểm trung bình (GPA)", {
            placeholder: "3.42",
            hint: row.gpa.trim() !== "" && gpaTo100(row.gpa) === null ? "Không đọc được điểm theo thang 4, văn bằng sẽ không chứng minh được ngưỡng GPA." : undefined,
          })}
          {f("totalCredits", "Tổng số tín chỉ", { placeholder: "136" })}
          <div className="md:col-span-2">
            <label className="label" htmlFor={coursesId}>
              Học phần (tuỳ chọn, mỗi dòng: tên học phần; tín chỉ; điểm)
            </label>
            <textarea id={coursesId} className="input" rows={3} value={row.courses}
              placeholder={"Giải tích 1; 3; 8.5"} onChange={(e) => onChange("courses", e.target.value)} />
          </div>
        </>
      )}
      {kind === "micro" && (
        <>
          {f("certificateName", "Tên chứng chỉ", { placeholder: "An toàn thông tin cơ bản" })}
          {f("result", "Kết quả", { placeholder: "Đạt" })}
        </>
      )}
    </div>
  );
}
