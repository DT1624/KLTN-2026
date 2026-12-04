import { cfg } from "../config/index.js";

/** Địa chỉ package đã deploy. Cả bốn module nằm cùng một địa chỉ. */
export const PKG = cfg.CONTRACT_ADDRESS;

export const MODULE = {
  didRegistry: `${PKG}::did_registry`,
  authority: `${PKG}::authority`,
  /** Gói v2: neo gốc Merkle theo lô (thay vc_registry). */
  vcAnchor: `${PKG}::vc_anchor`,
  /** Gói v2: bitstring thu hồi / tạm ngưng theo chỉ số. */
  statusList: `${PKG}::status_list`,
} as const;

/**
 * Tên hàm entry — đối chiếu đúng với ABI đã deploy.
 * Gom về một chỗ vì đây chính là nơi đã sinh lỗi ở backend cũ:
 * gọi `vc_registry::issuer_vc` trong khi contract tên là `issue_vc`.
 */
export const ENTRY = {
  registerDid: `${MODULE.didRegistry}::register_did`,
  updateDidDocument: `${MODULE.didRegistry}::update_did_document`,
  suspendOwnDid: `${MODULE.didRegistry}::suspend_own_did`,
  reactivateOwnDid: `${MODULE.didRegistry}::reactivate_own_did`,

  grantAdmin: `${MODULE.authority}::grant_admin`,
  revokeAdmin: `${MODULE.authority}::revoke_admin`,
  approveIssuer: `${MODULE.authority}::approve_issuer`,
  suspendIssuer: `${MODULE.authority}::suspend_issuer`,
  reactivateIssuer: `${MODULE.authority}::reactivate_issuer`,
  revokeIssuer: `${MODULE.authority}::revoke_issuer`,
  // Gia hạn tại chỗ (C5): (issuer: address, expires_at: u64).
  renewIssuer: `${MODULE.authority}::renew_issuer`,

  // Chuyển quyền root là HAI BƯỚC: root đề cử, người nhận tự ký chấp nhận.
  // Hàm `transfer_root` một bước đã bị bỏ — chuyển nhầm sang địa chỉ không ai
  // giữ khoá là khoá chết toàn bộ cây quyền lực (F-00).
  proposeRoot: `${MODULE.authority}::propose_root`,
  acceptRoot: `${MODULE.authority}::accept_root`,
  cancelRootTransfer: `${MODULE.authority}::cancel_root_transfer`,

  adminSuspendDid: `${MODULE.authority}::admin_suspend_did`,
  adminReactivateDid: `${MODULE.authority}::admin_reactivate_did`,
  adminRevokeDid: `${MODULE.authority}::admin_revoke_did`,

  // Gói v2: cấp = neo MỘT gốc Merkle cho lô 1..256 văn bằng; cấp lại là một giao
  // dịch nguyên tử (neo gốc mới + thu hồi chỉ số cũ).
  anchorBatch: `${MODULE.vcAnchor}::anchor_batch`,
  reissue: `${MODULE.vcAnchor}::reissue`,
  // Admin thu hồi CẢ LÔ (gốc Merkle): (root: vector<u8>, reason: vector<u8>).
  adminRevokeRoot: `${MODULE.vcAnchor}::admin_revoke_root`,
  // Trạng thái theo chỉ số, lô 1..256: issuer / issuer cha / admin dùng chung ba hàm này
  // (người được phép do hợp đồng quyết định); kích hoạt lại chỉ admin.
  statusRevoke: `${MODULE.statusList}::revoke`,
  statusSuspend: `${MODULE.statusList}::suspend`,
  statusReinstate: `${MODULE.statusList}::reinstate`,
} as const;

export const VIEW = {
  resolveDid: `${MODULE.didRegistry}::resolve_did`,
  resolveDidByOwner: `${MODULE.didRegistry}::resolve_did_by_owner`,
  hasActiveDid: `${MODULE.didRegistry}::has_active_did`,
  totalDids: `${MODULE.didRegistry}::total_dids`,

  isActiveAdmin: `${MODULE.authority}::is_active_admin`,
  isActiveIssuer: `${MODULE.authority}::is_active_issuer`,
  canDelegate: `${MODULE.authority}::can_delegate`,
  getRootAdmin: `${MODULE.authority}::get_root_admin`,
  getPendingRoot: `${MODULE.authority}::get_pending_root`,
  getInfo: `${MODULE.authority}::get_info`,
  /** Issuer cha của một sub-issuer; @0x0 nếu không được cấp qua uỷ quyền. */
  getDelegator: `${MODULE.authority}::get_delegator`,
  authorityStats: `${MODULE.authority}::stats`,
  getRolesPaginated: `${MODULE.authority}::get_roles_paginated`,

  /** (exists, issuer, vc_type, count, anchored_at, revoked, revoked_at) của một gốc Merkle. */
  getRoot: `${MODULE.vcAnchor}::get_root`,
  rootCount: `${MODULE.vcAnchor}::root_count`,
  /** Bitstring 16384 byte của một issuer; purpose 0 = thu hồi, 1 = tạm ngưng. */
  getStatusList: `${MODULE.statusList}::get_status_list`,
  /** (used, revoked, suspended) của một chỉ số. */
  getStatus: `${MODULE.statusList}::get_status`,
  /** (exists, used, revoked, suspended, version, updated_at). */
  getListMeta: `${MODULE.statusList}::get_list_meta`,

  getDidsPaginated: `${MODULE.didRegistry}::get_dids_paginated`,
} as const;

/** Trạng thái vai trò on-chain — khớp authority.move. */
export const ROLE_STATUS: Record<number, string> = {
  1: "active",
  2: "revoked",
  3: "suspended",
};

/** Địa chỉ rỗng: không có ai đang chờ nhận quyền root. */
export const NO_PENDING_ROOT = "0x" + "0".repeat(64);

/** Bit vc_type — khớp sources/utils/constants.move */
export const VC_TYPE = {
  BACHELOR: 1,
  MASTER: 2,
  PHD: 4,
  TRANSCRIPT: 8,
  MICRO_CRED: 16,
  DELEGATION: 32,
} as const;

export const VC_TYPE_LABEL: Record<number, string> = {
  1: "Bằng cử nhân",
  2: "Bằng thạc sĩ",
  4: "Bằng tiến sĩ",
  8: "Bảng điểm",
  16: "Chứng chỉ ngắn hạn",
  32: "Chứng chỉ ủy quyền",
};

/** Trạng thái on-chain -> nhãn dùng chung với CSDL. */
export const DID_STATUS: Record<number, "active" | "suspended" | "revoked"> = {
  1: "active",
  2: "suspended",
  3: "revoked",
};

/** Gói v2 — khớp status_list.move / vc_anchor.move. */
export const STATUS_LIST_SIZE = 131072; // số chỉ số mỗi danh sách
export const STATUS_LIST_BYTES = STATUS_LIST_SIZE / 8; // 16384 byte
export const MAX_BATCH_ITEMS = 256; // số chỉ số tối đa mỗi lô (neo / thu hồi / tạm ngưng)
export const MAX_MERKLE_PROOF = 20; // số anh em tối đa trong một bằng chứng
/** purpose của get_status_list. */
export const PURPOSE = { revocation: 0, suspension: 1 } as const;
export type PurposeName = keyof typeof PURPOSE;
