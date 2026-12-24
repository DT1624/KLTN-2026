import { subjectView } from "../lib/vcDisplay";
import { fieldLabelEn, fieldValueEn } from "../lib/verifyEn";
import { Row } from "./ui";
import { useT } from "../hooks/useLang";

/**
 * Thuộc tính của một văn bằng: dòng có nhãn + bảng học phần + ngày hết hạn + số thuộc tính không được tiết lộ.
 * Chỉ trình bày; nơi gọi tự quyết có được hiện hay không (nội dung đã được kiểm chữ ký chưa).
 */
export default function CredentialFields({ vc }: { vc: Record<string, unknown> }) {
  const { rows, courses, hidden } = subjectView(vc);
  const { t, date } = useT();
  const untilMs = typeof vc.validUntil === "string" ? Date.parse(vc.validUntil) : NaN;
  const until = Number.isNaN(untilMs) ? null : date(untilMs);
  return (
    <>
      <dl className="space-y-2">
        {rows.map((r) => (
          <Row key={r.key} label={t(r.label, fieldLabelEn(r.key, r.label))}>{r.label === r.key ? <span className="hex">{r.value}</span> : t(r.value, fieldValueEn(r.key, r.value))}</Row>
        ))}
        {until && <Row label={t("Hết hạn", "Expires")}>{until}</Row>}
      </dl>
      {courses.length > 0 && (
        <div className="mt-3 overflow-x-auto">
          <table className="table">
            <thead><tr><th>{t("Học phần", "Course")}</th><th>{t("Tín chỉ", "Credits")}</th><th>{t("Điểm", "Grade")}</th></tr></thead>
            <tbody>
              {courses.map((c, k) => <tr key={k}><td>{c.name}</td><td>{c.credits}</td><td>{c.grade}</td></tr>)}
            </tbody>
          </table>
        </div>
      )}
      {hidden > 0 && <p className="mt-2 text-sm text-muted">{t(`${hidden} thuộc tính không được tiết lộ.`, `${hidden} ${hidden === 1 ? "attribute" : "attributes"} not disclosed.`)}</p>}
    </>
  );
}
