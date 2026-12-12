import { subjectView } from "../lib/vcDisplay";
import { Row } from "./ui";

/** Ngày giờ ISO → ngày kiểu Việt Nam; không hợp lệ thì null. */
const viDate = (x: unknown): string | null => {
  const t = typeof x === "string" ? Date.parse(x) : NaN;
  return Number.isNaN(t) ? null : new Date(t).toLocaleDateString("vi-VN");
};

/**
 * Thuộc tính của một văn bằng: dòng có nhãn + bảng học phần + ngày hết hạn + số thuộc tính không được tiết lộ.
 * Chỉ trình bày; nơi gọi tự quyết có được hiện hay không (nội dung đã được kiểm chữ ký chưa).
 */
export default function CredentialFields({ vc }: { vc: Record<string, unknown> }) {
  const { rows, courses, hidden } = subjectView(vc);
  const until = viDate(vc.validUntil);
  return (
    <>
      <dl className="space-y-2">
        {rows.map((r) => (
          <Row key={r.key} label={r.label}>{r.label === r.key ? <span className="hex">{r.value}</span> : r.value}</Row>
        ))}
        {until && <Row label="Hết hạn">{until}</Row>}
      </dl>
      {courses.length > 0 && (
        <div className="mt-3 overflow-x-auto">
          <table className="table">
            <thead><tr><th>Học phần</th><th>Tín chỉ</th><th>Điểm</th></tr></thead>
            <tbody>
              {courses.map((c, k) => <tr key={k}><td>{c.name}</td><td>{c.credits}</td><td>{c.grade}</td></tr>)}
            </tbody>
          </table>
        </div>
      )}
      {hidden > 0 && <p className="mt-2 text-sm text-muted">{hidden} thuộc tính không được tiết lộ.</p>}
    </>
  );
}
