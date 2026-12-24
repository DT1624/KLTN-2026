import type { ReactNode } from "react";

/** Thẻ một biểu đồ: tiêu đề, một con số tổng, và bảng số gập sẵn cho người không đọc được hình. */
export function ChartCard({ title, controls, total, totalNote, note, table, children }: {
  title: string;
  controls?: ReactNode;
  total?: string;
  totalNote?: string;
  note?: string;
  table: { head: string[]; rows: string[][] };
  children: ReactNode;
}) {
  return (
    <section className="sheet p-4 sm:p-5 min-w-0">
      {/* Không có nút chọn hay số tổng ở giữa thì tiêu đề tự chừa khoảng, kẻo dính vào biểu đồ. */}
      <h3 className={`text-base font-semibold text-ink ${!controls && total === undefined ? "mb-2" : ""}`}>{title}</h3>
      {controls && <div className="my-2">{controls}</div>}
      {total !== undefined && (
        <p className="mb-2 text-sm text-muted">
          <span className="text-2xl font-bold text-ink">{total}</span> {totalNote}
        </p>
      )}
      {children}
      {note && <p className="mt-2 text-xs text-muted">{note}</p>}
      <details className="mt-2">
        <summary className="link cursor-pointer text-sm py-3">Xem bảng số</summary>
        <div className="max-h-64 overflow-auto" tabIndex={0} role="region" aria-label={`Bảng số: ${title}`}>
          <table className="w-full text-xs tabular-nums">
            <thead>
              <tr>{table.head.map((h) => <th key={h} scope="col" className="border border-rule px-2 py-1 text-left font-medium text-ink-2">{h}</th>)}</tr>
            </thead>
            <tbody>
              {table.rows.map((row, i) => (
                <tr key={i}>{row.map((c, j) => <td key={j} className="border border-rule px-2 py-1">{c}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </section>
  );
}
