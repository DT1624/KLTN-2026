/**
 * Danh sách vai trò và DID đọc từ CHUỖI qua GET /admin/roster/{kind} (vòng 140).
 *
 * Trước đây trang quản trị lấy danh sách từ chỉ mục ứng dụng còn số đếm lại là bộ đếm "từng cấp" trên
 * chuỗi, nên hai con số lệch nhau và đơn vị bị thu hồi / hết hạn / mất quyền theo đơn vị uỷ quyền biến
 * khỏi danh sách. Nay mọi mục đều hiện, kèm trạng thái thật và lý do; tên chỉ lấy thêm từ chỉ mục.
 */
import { useQuery, keepPreviousData } from "@tanstack/react-query";
import { api } from "./api";
import { PAGE_SIZE } from "./pageSize";

export type RosterKind = "issuers" | "admins" | "dids";
export type Tone = "ok" | "warn" | "bad" | "info" | "muted";

export interface RosterRole {
  address: string;
  status: string;
  approvedBy: string;
  approvedByLabel: string;
  approvedAt: number;
  statusUpdatedAt: number;
  expiresAt: number;
  vcTypeMask: number;
  reason: string;
  version: number;
  label: string;
  did: string;
  registered: boolean;
}

export interface RosterDid {
  owner: string;
  did: string;
  status: string;
  createdAt: number;
  updatedAt: number;
  version: number;
  label: string;
  role: string;
  registered: boolean;
}

export interface RosterPage<T> {
  items: T[];
  /** Số mục sau khi lọc. */
  total: number;
  /** Số mục theo từng trạng thái, kèm "all". */
  counts: Record<string, number>;
}

export interface StatusDef {
  id: string;
  label: string;
  tone: Tone;
  /** Giải thích ngắn hiện dưới nhãn. */
  hint?: string;
}

export const ROSTER_STATUS: Record<RosterKind, StatusDef[]> = {
  issuers: [
    { id: "active", label: "Đang hoạt động", tone: "ok" },
    { id: "suspended", label: "Tạm ngưng", tone: "warn" },
    { id: "expired", label: "Hết hạn", tone: "muted", hint: "Quá hạn uỷ quyền; gia hạn được." },
    { id: "parent_lost", label: "Mất quyền theo đơn vị uỷ quyền", tone: "bad",
      hint: "Đơn vị cấp trên đã bị thu hồi, tạm ngưng hoặc phê duyệt lại nên quyền uỷ quyền cũ không còn." },
    { id: "did_inactive", label: "DID bị khoá hoặc thu hồi", tone: "bad" },
    { id: "revoked", label: "Đã thu hồi", tone: "bad" },
  ],
  admins: [
    { id: "active", label: "Đang hoạt động", tone: "ok" },
    { id: "did_inactive", label: "DID bị khoá hoặc thu hồi", tone: "bad" },
    { id: "revoked", label: "Đã thu hồi", tone: "bad" },
  ],
  dids: [
    { id: "active", label: "Đang hoạt động", tone: "ok" },
    { id: "suspended", label: "Bị khoá", tone: "warn" },
    { id: "revoked", label: "Đã thu hồi", tone: "bad" },
  ],
};

export function statusDef(kind: RosterKind, id: string): StatusDef {
  return ROSTER_STATUS[kind].find((s) => s.id === id) ?? { id, label: id, tone: "muted" };
}

/** Giây Unix → ngày giờ Việt Nam; 0 = không có. */
export function fmtUnix(s: number, withTime = false): string {
  if (!s) return "—";
  const d = new Date(s * 1000);
  return withTime ? d.toLocaleString("vi-VN") : d.toLocaleDateString("vi-VN");
}

/** Một trang danh sách; status "all" = không lọc. */
export function useRoster<T>(kind: RosterKind, status: string, page: number, size = PAGE_SIZE, enabled = true) {
  return useQuery({
    enabled,
    queryKey: ["admin", "roster", kind, status, page, size],
    queryFn: () => api.get<RosterPage<T>>(
      `/admin/roster/${kind}?status=${encodeURIComponent(status)}&limit=${size}&offset=${page * size}`),
    placeholderData: keepPreviousData,
  });
}
