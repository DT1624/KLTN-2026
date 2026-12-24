import { useLayoutEffect, useRef, useState } from "react";
import type { KeyboardEvent, PointerEvent, ReactNode } from "react";
import { formatAxis } from "../../lib/metrics";

/** Khung chung của biểu đồ SVG: đo bề ngang thật (chữ không bị co theo viewBox), con trỏ chọn ô, chú giải nổi. */

export interface Geom {
  width: number;
  left: number;
  /** Bề ngang một ô. */
  step: number;
  /** Tâm ô thứ i. */
  x: (i: number) => number;
  index: number | null;
}

const TIP_WIDTH = 190;
const RIGHT = 4;

export function Plot({ count, height, left = 40, label, tooltip, children }: {
  count: number;
  height: number;
  left?: number;
  label: string;
  tooltip: (i: number) => ReactNode;
  children: (g: Geom) => ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(300);
  const [picked, setPicked] = useState<number | null>(null);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => setWidth(el.clientWidth || 300);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const step = Math.max(0, width - left - RIGHT) / Math.max(1, count);
  const x = (i: number) => left + step * (i + 0.5);
  const clamp = (i: number) => Math.min(count - 1, Math.max(0, i));
  // Đổi khoảng thời gian làm số ô đổi: chỉ số cũ phải kẹp lại.
  const index = picked == null || count === 0 ? null : clamp(picked);

  const point = (e: PointerEvent<HTMLDivElement>) => {
    if (step > 0) setPicked(clamp(Math.floor((e.clientX - e.currentTarget.getBoundingClientRect().left - left) / step)));
  };
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const at = index ?? count - 1;
    const next = e.key === "ArrowLeft" ? clamp(at - 1) : e.key === "ArrowRight" ? clamp(at + 1)
      : e.key === "Home" ? 0 : e.key === "End" ? count - 1 : null;
    if (e.key === "Escape") setPicked(null);
    if (next == null) return;
    e.preventDefault();
    setPicked(next);
  };

  const tipLeft = index == null ? 0
    : Math.max(0, Math.min(width - TIP_WIDTH, x(index) < width / 2 ? x(index) + 10 : x(index) - 10 - TIP_WIDTH));

  return (
    <div ref={ref} className="relative w-full min-w-0">
      <div
        className="overflow-hidden rounded-ctrl touch-pan-y focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary"
        tabIndex={0}
        role="group"
        aria-label={`${label}. Dùng phím mũi tên trái, phải để xem từng mốc.`}
        onPointerMove={point}
        onPointerDown={point}
        // Chạm: nhấc ngón tay cũng phát pointerleave, nên chỉ đóng khi là chuột.
        onPointerLeave={(e) => { if (e.pointerType === "mouse") setPicked(null); }}
        onFocus={() => setPicked((p) => p ?? count - 1)}
        onBlur={() => setPicked(null)}
        onKeyDown={onKeyDown}
      >
        <svg width={width} height={height} className="block" aria-hidden="true">
          {children({ width, left, step, x, index })}
        </svg>
      </div>
      <div role="status" aria-live="polite">
        {index != null && (
          <div className="pointer-events-none absolute top-0 z-10 rounded-ctrl border border-rule bg-sheet px-3 py-2 text-sm text-ink-2 shadow-raised"
            style={{ left: tipLeft, width: Math.min(TIP_WIDTH, width) }}>
            {tooltip(index)}
          </div>
        )}
      </div>
    </div>
  );
}

/** Ba vạch lưới và nhãn trục đứng duy nhất. */
export function YAxis({ g, max, y, unit }: { g: Geom; max: number; y: (v: number) => number; unit?: string }) {
  return (
    <g>
      {[0, max / 2, max].map((v) => (
        <g key={v}>
          <line x1={g.left} x2={g.width} y1={y(v)} y2={y(v)} className="stroke-rule" strokeWidth={1} />
          <text x={g.left - 6} y={y(v) + 4} textAnchor="end" className="fill-muted text-xs tabular-nums">{formatAxis(v)}{unit}</text>
        </g>
      ))}
    </g>
  );
}

/** Nhãn trục ngang: đầu, giữa, cuối. */
export function XLabels({ g, labels, y }: { g: Geom; labels: string[]; y: number }) {
  const n = labels.length;
  if (!n) return null;
  const marks = [
    { i: 0, x: g.left, anchor: "start" as const },
    ...(n > 2 ? [{ i: Math.floor((n - 1) / 2), x: g.x(Math.floor((n - 1) / 2)), anchor: "middle" as const }] : []),
    ...(n > 1 ? [{ i: n - 1, x: g.width, anchor: "end" as const }] : []),
  ];
  return (
    <g>
      {marks.map((m) => (
        <text key={m.i} x={m.x} y={y} textAnchor={m.anchor} className="fill-muted text-xs tabular-nums">{labels[m.i]}</text>
      ))}
    </g>
  );
}

/** Cột chân vuông, đầu bo 4px, rộng tối đa 24px, khe 2px. */
export function Column({ x, step, base, height, className }: { x: number; step: number; base: number; height: number; className: string }) {
  if (height <= 0) return null;
  const w = Math.min(24, Math.max(1, step - 2));
  const h = Math.max(2, height);
  const r = Math.min(4, w / 2, h);
  const l = x - w / 2;
  return (
    <path className={className}
      d={`M${l} ${base}V${base - h + r}Q${l} ${base - h} ${l + r} ${base - h}H${l + w - r}Q${l + w} ${base - h} ${l + w} ${base - h + r}V${base}Z`} />
  );
}

/** Dòng trong chú giải nổi: con số đậm trước, tên sau. */
export function TipRow({ value, label }: { value: string; label: string }) {
  return <p><span className="font-semibold text-ink tabular-nums">{value}</span> {label}</p>;
}
