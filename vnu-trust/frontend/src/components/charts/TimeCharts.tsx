import type { ReactNode } from "react";
import { segments } from "../../lib/metrics";
import { Column, Plot, XLabels, YAxis } from "./Plot";

const HEIGHT = 168;
const TOP = 16;
const BASE = 144;
const scale = (max: number) => (v: number) => BASE - (v / max) * (BASE - TOP);

interface Common {
  label: string;
  xLabels: string[];
  max: number;
  tooltip: (i: number) => ReactNode;
}

/** Cột số lượng theo thời gian, một trục. */
export function ColumnChart({ values, label, xLabels, max, tooltip }: Common & { values: number[] }) {
  const y = scale(max);
  return (
    <Plot count={values.length} height={HEIGHT} label={label} tooltip={tooltip}>
      {(g) => (
        <>
          <YAxis g={g} max={max} y={y} />
          {g.index != null && <rect x={g.left + g.step * g.index} y={TOP} width={g.step} height={BASE - TOP} className="fill-tint" />}
          {values.map((v, i) => (
            <Column key={i} x={g.x(i)} step={g.step} base={BASE} height={BASE - y(v)} className="fill-primary" />
          ))}
          <XLabels g={g} labels={xLabels} y={HEIGHT - 6} />
        </>
      )}
    </Plot>
  );
}

/** Đường theo thời gian, đứt ở chỗ không có dữ liệu; `hollow` đánh dấu điểm mẫu nhỏ. */
export function LineChart({ values, label, xLabels, max, tooltip, tone, threshold, hollow, unit }: Common & {
  values: (number | null)[];
  tone: "primary" | "son";
  threshold?: { value: number; label: string };
  hollow?: boolean[];
  /** Đơn vị ghi sau nhãn trục đứng; chỉ dùng loại ngắn để vừa lề trái. */
  unit?: string;
}) {
  const y = scale(max);
  const stroke = tone === "son" ? "stroke-son" : "stroke-primary";
  const fill = tone === "son" ? "fill-son" : "fill-primary";
  return (
    <Plot count={values.length} height={HEIGHT} label={label} tooltip={tooltip}>
      {(g) => {
        const at = (i: number) => `${g.x(i)} ${y(values[i] ?? 0)}`;
        const chosen = g.index == null ? null : values[g.index];
        return (
          <>
            <YAxis g={g} max={max} y={y} unit={unit} />
            {threshold && (
              <line x1={g.left} x2={g.width} y1={y(threshold.value)} y2={y(threshold.value)}
                className="stroke-ink-2" strokeWidth={1.5} strokeDasharray="6 4" />
            )}
            {segments(values).map((run) => run.length > 1
              ? <path key={run[0]} d={`M${run.map(at).join("L")}`} fill="none" className={stroke}
                  strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
              : <circle key={run[0]} cx={g.x(run[0]!)} cy={y(values[run[0]!] ?? 0)} r={3} className={fill} />)}
            {values.map((v, i) => hollow?.[i] && v != null && v > 0
              ? <circle key={i} cx={g.x(i)} cy={y(v)} r={4} className={`fill-sheet ${stroke}`} strokeWidth={2} />
              : null)}
            {/* Vẽ sau đường dữ liệu, viền màu thẻ: đường đi qua không cắt chữ. */}
            {threshold && (
              <text x={g.left + 4} y={y(threshold.value) - 5} className="fill-ink-2 stroke-sheet text-xs"
                strokeWidth={4} strokeLinejoin="round" paintOrder="stroke">{threshold.label}</text>
            )}
            {g.index != null && (
              <>
                <line x1={g.x(g.index)} x2={g.x(g.index)} y1={TOP} y2={BASE} className="stroke-pencil" strokeWidth={1} />
                {chosen != null && <circle cx={g.x(g.index)} cy={y(chosen)} r={4} className={`${fill} stroke-sheet`} strokeWidth={2} />}
              </>
            )}
            <XLabels g={g} labels={xLabels} y={HEIGHT - 6} />
          </>
        );
      }}
    </Plot>
  );
}
