// Hàm thuần cho trang xác minh: gộp phép kiểm lặp theo văn bằng và tóm tắt trạng thái.
// Không dùng import.meta.env (chạy được dưới tsx); chỉ nhập kiểu từ verify.ts.
import type { ClientCheck, ClientReport } from "./verify";

/** Một dòng phép kiểm sau khi gộp. `merged` = nhiều văn bằng cùng kết quả và cùng chi tiết, gộp thành một dòng. */
export interface MergedCheck {
  check: ClientCheck;
  /** Các văn bằng mà dòng này áp dụng (rỗng với phép của cả bản trình bày). */
  vcIds: string[];
  merged: boolean;
}

/**
 * Gộp các phép kiểm thuộc `scope` theo khoá (scopeKey, tên). Cùng passed và cùng detail ở mọi văn bằng ⇒ một dòng
 * kèm danh sách văn bằng; khác nhau ⇒ giữ từng dòng riêng (kèm vcId) để không giấu chỗ lệch. Giữ thứ tự xuất hiện.
 */
export function mergeChecks(checks: ClientCheck[], scope: ClientCheck["scope"]): MergedCheck[] {
  const groups = new Map<string, ClientCheck[]>();
  for (const c of checks) {
    if (c.scope !== scope) continue;
    const k = `${c.scopeKey ?? ""}\u0000${c.name}`;
    const g = groups.get(k);
    if (g) g.push(c); else groups.set(k, [c]);
  }
  const out: MergedCheck[] = [];
  for (const g of groups.values()) {
    const first = g[0]!;
    const same = g.every((c) => c.passed === first.passed && c.detail === first.detail && c.advisory === first.advisory);
    if (same) {
      const vcIds = [...new Set(g.flatMap((c) => (c.vcId !== undefined ? [c.vcId] : [])))];
      out.push({ check: first, vcIds, merged: true });
    } else {
      for (const c of g) out.push({ check: c, vcIds: c.vcId !== undefined ? [c.vcId] : [], merged: false });
    }
  }
  return out;
}

/** Nhóm các dòng đã gộp theo scopeKey (đơn vị cấp / lô), giữ thứ tự xuất hiện. */
export function groupByScopeKey(items: MergedCheck[]): Array<{ key: string; items: MergedCheck[] }> {
  const m = new Map<string, MergedCheck[]>();
  for (const it of items) {
    const k = it.check.scopeKey ?? "";
    const g = m.get(k);
    if (g) g.push(it); else m.set(k, [it]);
  }
  return [...m.entries()].map(([key, xs]) => ({ key, items: xs }));
}

/** Dòng tóm tắt đếm theo trạng thái, ví dụ "2/3 văn bằng hợp lệ · 1 đã bị thu hồi". Rỗng khi chưa có văn bằng. */
export function summarizeStates(status: ClientReport["statusByVcId"] | undefined): string {
  const all = Object.values(status ?? {});
  if (all.length === 0) return "";
  const valid = all.filter((s) => s.state === "valid").length;
  const others = new Map<string, number>();
  for (const s of all) {
    if (s.state === "valid") continue;
    others.set(s.label, (others.get(s.label) ?? 0) + 1);
  }
  const parts = [`${valid}/${all.length} văn bằng hợp lệ`];
  for (const [label, n] of others) parts.push(`${n} ${label.charAt(0).toLowerCase()}${label.slice(1)}`);
  return parts.join(" · ");
}
