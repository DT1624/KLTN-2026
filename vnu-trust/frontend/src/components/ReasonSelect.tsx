import { useId } from "react";
import { REASON_CODES } from "../lib/chain";
import { Req } from "./ui";

/**
 * Chọn mã lý do (P-06: chuỗi chỉ ghi mã u8, không ghi văn bản tự do). Mặc định chưa chọn (`null`):
 * nơi dùng tắt nút ký cho tới khi người dùng chọn.
 */
export default function ReasonSelect({ value, onChange, label = "Lý do", disabled }: {
  value: number | null;
  onChange: (code: number | null) => void;
  label?: string;
  disabled?: boolean;
}) {
  const id = "rs-" + useId();
  return (
    <div>
      <label className="label" htmlFor={id}>{label} <Req /></label>
      <select id={id} className="input" value={value === null ? "" : String(value)} disabled={disabled}
        onChange={(e) => onChange(e.target.value === "" ? null : Number(e.target.value))}>
        <option value="">Chọn lý do…</option>
        {REASON_CODES.map((r) => <option key={r.code} value={r.code}>{r.label}</option>)}
      </select>
    </div>
  );
}
