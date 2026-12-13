import { maskLabel } from "../lib/constants";
import type { FieldState, RequestMatch as Match, TypeState } from "../lib/requestMatch";
import { fieldLabel } from "../lib/vcDisplay";
import { Alert, Badge, Section } from "./ui";

const TYPE_BADGE: Record<TypeState, { tone: "ok" | "bad" | "warn"; text: string }> = {
  received: { tone: "ok", text: "Đã nhận" }, missing: { tone: "bad", text: "Thiếu" }, unknown: { tone: "warn", text: "Chưa kiểm được" },
};
const FIELD_BADGE: Record<FieldState, { tone: "ok" | "bad" | "warn"; text: string }> = {
  given: { tone: "ok", text: "Đã đưa" }, withheld: { tone: "bad", text: "Người học không đưa" },
  unclear: { tone: "warn", text: "Không thấy trong phần đã nhận" },
  absent: { tone: "bad", text: "Văn bằng đã nhận không có" }, unknown: { tone: "warn", text: "Chưa kiểm được" },
};

/** Đối chiếu câu trả lời với yêu cầu: một dòng kết luận, rồi từng loại và từng thuộc tính đã hỏi. Không nói về tính thật của văn bằng. */
export default function RequestMatch({ match }: { match: Match }) {
  const rows = [
    ...match.types.map((t) => ({ key: `t${t.bit}`, label: maskLabel(t.bit), ...TYPE_BADGE[t.state] })),
    ...match.fields.map((f) => ({ key: f.name, label: fieldLabel(f.name), ...FIELD_BADGE[f.state] })),
  ];
  return (
    <Section title="Đối chiếu với yêu cầu">
      {match.state === true
        ? <Alert tone="ok" title="Đáp ứng đủ yêu cầu">Đúng người nhận, đúng mã một lần, mọi văn bằng gửi về đều hợp lệ và đủ những gì bạn hỏi.</Alert>
        : (
          <Alert tone={match.state === false ? "bad" : "warn"} title={match.state === false ? "Chưa đáp ứng đủ yêu cầu" : "Chưa đối chiếu xong"}>
            <ul className="space-y-1">{match.problems.map((p) => <li key={p}>{p}</li>)}</ul>
          </Alert>
        )}
      {match.noContent && <div className="mt-4"><Alert tone="warn">Bạn không hỏi thuộc tính nào nên không có nội dung.</Alert></div>}
      {rows.length > 0 && (
        <ul className="mt-4 border-t border-rule">
          {rows.map((r) => (
            <li key={r.key} className="flex flex-wrap items-center justify-between gap-2 border-b border-rule py-2 last:border-b-0">
              <span>{r.label}</span><Badge tone={r.tone}>{r.text}</Badge>
            </li>
          ))}
        </ul>
      )}
      <p className="mt-4 text-sm text-muted">Kết quả chỉ hiện ở đây, tải lại trang là mất.</p>
    </Section>
  );
}
