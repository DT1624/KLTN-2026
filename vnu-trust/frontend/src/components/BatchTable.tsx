import { Fragment, type ReactNode } from "react";
import type { BatchSummary } from "../lib/api";
import { maskLabel } from "../lib/constants";
import { Mono } from "./ui";

/** Tình trạng của lô thành một chuỗi ngắn, chỉ liệt kê trạng thái có số > 0 (vd. "118 hiệu lực · 2 tạm ngưng"). */
export function batchStatusText(c: BatchSummary["counts"]): string {
  const parts: [number, string][] = [
    [c.active, "hiệu lực"], [c.suspended, "tạm ngưng"], [c.expired, "hết hạn"],
    [c.revoked, "thu hồi"], [c.unknown, "không rõ"],
  ];
  const s = parts.filter(([n]) => n > 0).map(([n, l]) => `${n.toLocaleString("vi-VN")} ${l}`);
  return s.length ? s.join(" · ") : "—";
}

/**
 * Bảng các lô văn bằng (dùng chung cho đơn vị cấp và quản trị viên). `actions` vẽ nút cuối mỗi dòng;
 * `below` vẽ nội dung mở rộng ngay dưới dòng (khi có).
 */
export default function BatchTable({ items, actions, below }: {
  items: BatchSummary[];
  actions: (b: BatchSummary) => ReactNode;
  below?: (b: BatchSummary) => ReactNode;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="table">
        <thead>
          <tr><th>Thời điểm cấp</th><th>Loại</th><th>Số văn bằng</th><th>Tình trạng</th><th></th></tr>
        </thead>
        <tbody>
          {items.map((b) => {
            const extra = below?.(b);
            return (
              <Fragment key={b.merkleRoot}>
                <tr>
                  <td>
                    {new Date(b.issuedAt).toLocaleString("vi-VN")}
                    <div className="text-xs text-muted"><Mono value={b.merkleRoot} /></div>
                  </td>
                  <td>{b.label || maskLabel(b.vcType)}</td>
                  <td className="tabular-nums">{b.count.toLocaleString("vi-VN")}</td>
                  <td>{batchStatusText(b.counts)}</td>
                  <td className="text-right whitespace-nowrap space-x-1">{actions(b)}</td>
                </tr>
                {extra && <tr><td colSpan={5}>{extra}</td></tr>}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
