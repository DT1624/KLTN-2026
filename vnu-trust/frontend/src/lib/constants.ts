/**
 * Hằng số dùng chung của giao diện, khớp với `contracts-v2/sources/utils/constants.move`.
 * Gom về một chỗ vì trước đây bảng loại văn bằng bị chép ở cả Admin lẫn Issuer
 * và đã lệch nhau: một bên thiếu bit uỷ quyền.
 */

export interface VcTypeDef {
  bit: number;
  label: string;
  /** Bit uỷ quyền: chỉ root mới cấp được (xem approve_issuer trong authority.move). */
  rootOnly?: boolean;
}

export const VC_TYPES: VcTypeDef[] = [
  { bit: 1, label: "Bằng cử nhân" },
  { bit: 2, label: "Bằng thạc sĩ" },
  { bit: 4, label: "Bằng tiến sĩ" },
  { bit: 8, label: "Bảng điểm" },
  { bit: 16, label: "Chứng chỉ ngắn hạn" },
  { bit: 32, label: "Chứng chỉ uỷ quyền", rootOnly: true },
];

/** Các loại văn bằng thật sự cấp cho người học (không tính chứng chỉ uỷ quyền). */
export const ISSUABLE_VC_TYPES = VC_TYPES.filter((t) => !t.rootOnly);

export const VC_TYPE_DELEGATION = 32;

/** Số chỉ số bit của danh sách trạng thái mỗi đơn vị (khớp status_list.move: 131.072 = 16.384 byte). */
export const STATUS_LIST_SIZE = 131072;

/**
 * Loại văn bằng hiện ở ô chọn của trang cấp, theo mặt nạ quyền trên chuỗi của đơn vị.
 * `mask` null (chưa đọc được / chế độ không chuỗi) hoặc không có bit cấp được nào (ví vừa là quản trị viên: get_role
 * trả bản ghi quản trị) ⇒ hiện đủ, để chuỗi tự từ chối; không bao giờ ẩn hết các loại vì không đọc được.
 */
export function issuableTypesFor(mask: number | null | undefined): { types: VcTypeDef[]; filtered: boolean } {
  if (mask == null) return { types: ISSUABLE_VC_TYPES, filtered: false };
  const types = ISSUABLE_VC_TYPES.filter((t) => (mask & t.bit) !== 0);
  return types.length ? { types, filtered: true } : { types: ISSUABLE_VC_TYPES, filtered: false };
}

/** Gộp các bit thành nhãn đọc được. */
export function maskLabel(mask: number): string {
  const parts = VC_TYPES.filter((t) => (mask & t.bit) !== 0).map((t) => t.label);
  return parts.length ? parts.join(", ") : `Không có quyền nào (mask ${mask})`;
}

/**
 * Mã lý do thu hồi / tạm ngưng / kích hoạt lại (u8, đối chiếu `constants::coded_reason`, tối đa 8).
 * P-06: chuỗi chỉ ghi MÃ này, không ghi văn bản tự do. Đặt ở đây (không ở chain.ts) để verify.ts dùng được
 * mà không kéo `import.meta.env`; chain.ts xuất lại.
 */
export const REASON_CODES: { code: number; label: string }[] = [
  { code: 0, label: "Khác" },
  { code: 1, label: "Lộ khoá" },
  { code: 2, label: "Sai dữ liệu" },
  { code: 3, label: "Chủ văn bằng yêu cầu" },
  { code: 4, label: "Gian lận" },
  { code: 5, label: "Cấp lại" },
  { code: 6, label: "Hết hạn" },
  { code: 7, label: "Quyết định quản trị" },
  { code: 8, label: "Lệnh pháp lý" },
];
export const reasonLabel = (code: number): string => REASON_CODES.find((r) => r.code === code)?.label ?? `Mã ${code}`;

export type Tone = "ok" | "warn" | "bad" | "info" | "muted";

/**
 * Nhãn tiếng Việt cho tên hành động trong nhật ký kiểm toán. Tên hành động do
 * backend quyết định và phải giống hệt nhau ở cả bản TS lẫn bản Go.
 */
export const AUDIT_ACTION: Record<string, { label: string; tone: Tone; group: AuditGroup }> = {
  "did.save": { label: "Ghi nhận DID", tone: "info", group: "did" },
  "did.update": { label: "Cập nhật hồ sơ DID", tone: "info", group: "did" },
  "vc.issue": { label: "Cấp văn bằng", tone: "ok", group: "vc" },
  "vc.revoke": { label: "Thu hồi văn bằng", tone: "bad", group: "vc" },
  "vc.suspend": { label: "Tạm ngưng văn bằng", tone: "warn", group: "vc" },
  "vc.reinstate": { label: "Kích hoạt lại văn bằng", tone: "ok", group: "vc" },
  "share.create": { label: "Tạo liên kết chia sẻ", tone: "info", group: "share" },
  "share.revoke": { label: "Thu hồi liên kết chia sẻ", tone: "warn", group: "share" },
  "authority.grant_admin": { label: "Cấp quyền quản trị viên", tone: "ok", group: "authority" },
  "authority.revoke_admin": { label: "Thu hồi quyền quản trị viên", tone: "bad", group: "authority" },
  "authority.approve_issuer": { label: "Phê duyệt đơn vị cấp bằng", tone: "ok", group: "authority" },
  "authority.issuer_suspended": { label: "Tạm ngưng đơn vị cấp bằng", tone: "warn", group: "authority" },
  "authority.issuer_active": { label: "Kích hoạt lại đơn vị cấp bằng", tone: "ok", group: "authority" },
  "authority.issuer_revoked": { label: "Thu hồi quyền đơn vị cấp bằng", tone: "bad", group: "authority" },
  "authority.propose_root": { label: "Đề cử quản trị gốc", tone: "warn", group: "authority" },
  "authority.accept_root": { label: "Nhận quyền quản trị gốc", tone: "bad", group: "authority" },
  "authority.cancel_root_transfer": { label: "Huỷ đề cử quản trị gốc", tone: "muted", group: "authority" },
};

export type AuditGroup = "did" | "vc" | "share" | "authority";

export const AUDIT_GROUPS: { id: AuditGroup | "all"; label: string }[] = [
  { id: "all", label: "Tất cả" },
  { id: "authority", label: "Cấp quyền" },
  { id: "vc", label: "Văn bằng" },
  { id: "did", label: "Danh tính" },
  { id: "share", label: "Chia sẻ" },
];

export const auditMeta = (action: string) =>
  AUDIT_ACTION[action] ?? { label: action, tone: "muted" as Tone, group: "did" as AuditGroup };
