import type { ReactNode } from "react";
import { formatNumber } from "../../lib/metrics";
import { Column, Plot, XLabels } from "./Plot";

const ROW = 52;
const PLOT = 28;

/** Mỗi loại một hàng cột nhỏ, thang riêng (đỉnh ghi ở đầu hàng) để loại ít không bị loại nhiều đè mất. */
export function SmallMultiples({ rows, xLabels, label, tooltip }: {
  rows: { key: string; name: string; values: number[] }[];
  xLabels: string[];
  label: string;
  tooltip: (i: number) => ReactNode;
}) {
  const height = rows.length * ROW + 20;
  return (
    <Plot count={xLabels.length} height={height} left={0} label={label} tooltip={tooltip}>
      {(g) => (
        <>
          {g.index != null && <rect x={g.step * g.index} y={0} width={g.step} height={rows.length * ROW} className="fill-tint" />}
          {rows.map((r, n) => {
            const max = Math.max(0, ...r.values);
            const sum = r.values.reduce((s, v) => s + v, 0);
            const base = (n + 1) * ROW - 4;
            return (
              <g key={r.key}>
                <text x={0} y={n * ROW + 14} className="fill-ink text-sm font-medium">{r.name}</text>
                <text x={g.width - 4} y={n * ROW + 14} textAnchor="end" className="fill-muted text-xs tabular-nums">
                  {sum === 0 ? "không có" : `tổng ${formatNumber(sum)}, đỉnh ${formatNumber(max)}`}
                </text>
                <line x1={0} x2={g.width} y1={base} y2={base} className="stroke-rule" strokeWidth={1} />
                {r.values.map((v, i) => (
                  <Column key={i} x={g.x(i)} step={g.step} base={base} height={max ? (v / max) * PLOT : 0} className="fill-primary" />
                ))}
              </g>
            );
          })}
          <XLabels g={g} labels={xLabels} y={height - 4} />
        </>
      )}
    </Plot>
  );
}
