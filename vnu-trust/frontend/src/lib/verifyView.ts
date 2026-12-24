// Hàm thuần cho trang xác minh: gộp phép kiểm lặp theo văn bằng và tóm tắt trạng thái.
// Không dùng import.meta.env (chạy được dưới tsx); chỉ nhập kiểu từ verify.ts.
import { statusOf, type CheckGroup, type ClientCheck, type ClientReport, type VcStatus } from "./verify";
import { credentialDescription, credentialTitle } from "./vcDisplay";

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

/**
 * Phép kiểm của riêng một văn bằng (credential + đơn vị cấp + lô + tham khảo); phép của cả bản trình bày
 * (scope "presentation") để ở mục Người xuất trình.
 */
export function ownChecksOf(client: ClientReport | null | undefined, id: string): ClientCheck[] {
  return client?.checks.filter((c) => c.vcId === id && c.scope !== "presentation") ?? [];
}

/** Trạng thái một nhóm theo phép chính: false (kèm phép lỗi đầu tiên) > null (kèm phép chưa kiểm được) > true. Nhóm rỗng ⇒ null. */
export function groupOf(checks: ClientCheck[], g: CheckGroup): { s: boolean | null; first?: ClientCheck } {
  const xs = checks.filter((c) => c.group === g && !c.advisory);
  const bad = xs.find((c) => c.passed === false);
  if (bad) return { s: false, first: bad };
  const unk = xs.find((c) => c.passed === null);
  if (unk) return { s: null, first: unk };
  return { s: xs.length === 0 ? null : true };
}

export type ContentNote = "ok" | "unknownIssuer" | "vpOnly" | "notAuthentic";
export type IssuerLine =
  /** Nội dung đã xác thực: `name` là tên đã đối chiếu chứng thư phê duyệt, null nếu chưa có (khi đó hiện địa chỉ `issuer`). */
  | { kind: "verified"; name: string | null; code?: string; issuer: string }
  | { kind: "claimed"; issuer: string };
export interface VcCard {
  /** Phép kiểm của riêng văn bằng (cho chi tiết, lô, tham khảo). */
  own: ClientCheck[];
  status?: VcStatus;
  groups: Array<{ group: CheckGroup; s: boolean | null; first?: ClientCheck }>;
  issuerLine: IssuerLine | null;
  /** Đơn vị kế nhiệm trực tiếp (theo chuỗi), chỉ là thông tin; tên chỉ có khi lượt xác minh này đã đối chiếu chứng thư của đơn vị đó. */
  successor: { address: string; name?: string } | null;
  contentNote: ContentNote;
  title: string;
  description: string | null;
}

const CARD_GROUPS: CheckGroup[] = ["integrity", "issuer", "validity"];

/**
 * Mọi thứ thẻ một văn bằng hiện ra, tính từ báo cáo của bộ xác minh. Tên, mô tả, tên đơn vị chỉ lấy khi
 * `authenticByVcId[id] === true`; chưa xác thực thì chỉ nhãn loại (lấy từ chuỗi) và địa chỉ đơn vị do người trình bày khai.
 */
export function cardOf(client: ClientReport | null | undefined, vc: Record<string, unknown>, id: string): VcCard {
  const own = ownChecksOf(client, id);
  const authentic = client?.authenticByVcId?.[id];
  const trusted = client?.authenticByVcId?.[id] === true;
  const groups = CARD_GROUPS.map((group) => ({ group, ...groupOf(own, group) }));
  const issuer = typeof vc.issuer === "string" ? vc.issuer : "";
  const issuerAddr = own.find((c) => c.scope === "issuer" && c.scopeKey)?.scopeKey;
  const named = trusted && issuerAddr ? client?.issuerNameByAddress?.[issuerAddr] : undefined;
  const issuerLine: IssuerLine | null = !client ? null
    : trusted ? { kind: "verified", name: named?.name ?? null, ...(named?.code ? { code: named.code } : {}), issuer }
      : issuer ? { kind: "claimed", issuer } : null;
  const succ = own.flatMap((c) => c.facts ?? []).find((f) => f.label === "Đơn vị kế nhiệm")?.value;
  const succName = succ ? client?.issuerNameByAddress?.[succ]?.name : undefined;
  // Lỗi chỉ nằm ở phép của bản trình bày: ba nhóm của riêng văn bằng không có phép sai.
  const vpOnly = (["integrity", "issuer"] as CheckGroup[]).every((g) => groupOf(own, g).s !== false);
  const contentNote: ContentNote = trusted ? "ok" : authentic === null ? "unknownIssuer" : vpOnly ? "vpOnly" : "notAuthentic";
  const t = client?.vcTypeByVcId?.[id];
  return {
    own,
    status: client?.statusByVcId?.[id] ? statusOf(own, []) : undefined,
    groups,
    issuerLine,
    successor: succ ? { address: succ, ...(succName ? { name: succName } : {}) } : null,
    contentNote,
    title: t === undefined ? "Văn bằng (chưa xác nhận loại trên chuỗi)" : credentialTitle(vc, t, trusted),
    description: credentialDescription(vc, trusted),
  };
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
