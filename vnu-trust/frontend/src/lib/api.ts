/** Lớp gọi API. Token phiên giữ trong bộ nhớ + sessionStorage (không dùng localStorage
 *  để token không sống sót qua việc đóng tab). */
import { getBackend } from "./backend";

/** Đọc lại mỗi lần gọi để bộ chọn backend có hiệu lực ngay. */
const base = () => getBackend().base;
const TOKEN_KEY = "vnu_trust_session";

export const session = {
  get: (): string | null => {
    try {
      return sessionStorage.getItem(TOKEN_KEY);
    } catch {
      return null;
    }
  },
  set: (t: string) => {
    try {
      sessionStorage.setItem(TOKEN_KEY, t);
    } catch { /* chế độ riêng tư có thể chặn */ }
  },
  clear: () => {
    try {
      sessionStorage.removeItem(TOKEN_KEY);
    } catch { /* bỏ qua */ }
  },
};

export class ApiError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(method: string, path: string, body?: unknown, anonymous = false): Promise<T> {
  const token = anonymous ? null : session.get();
  const res = await fetch(base() + path, {
    method,
    headers: {
      ...(body ? { "content-type": "application/json" } : {}),
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });

  const text = await res.text();
  let payload: { success?: boolean; data?: T; error?: string } | string;
  try {
    payload = JSON.parse(text) as { success?: boolean; data?: T; error?: string };
  } catch {
    payload = text;
  }

  if (!res.ok) {
    if (res.status === 401 && !anonymous) session.clear();
    const msg = typeof payload === "object" && payload.error ? payload.error : `Lỗi ${res.status}`;
    throw new ApiError(res.status, msg);
  }
  return (typeof payload === "object" ? (payload.data as T) : (payload as unknown as T));
}

export const api = {
  get: <T>(p: string) => request<T>("GET", p),
  /** Như `get` nhưng KHÔNG kèm phiên đăng nhập: cho tuyến công khai, để máy chủ không biết tài khoản nào đang tra gì. */
  getAnonymous: <T>(p: string) => request<T>("GET", p, undefined, true),
  post: <T>(p: string, b?: unknown) => request<T>("POST", p, b),
  /** Như `post` nhưng KHÔNG gửi kèm phiên đăng nhập: dùng cho tuyến mù, để máy chủ không biết tài khoản nào đang gọi. */
  postAnonymous: <T>(p: string, b: unknown) => request<T>("POST", p, b, true),
  del: <T>(p: string) => request<T>("DELETE", p),
};

// ---------- Kiểu dữ liệu dùng chung ----------

export type Role = "root" | "admin" | "issuer" | "holder" | "verifier";
export type VcStatus = "active" | "suspended" | "expired" | "revoked";

export interface Entity {
  address: string;
  did: string;
  role: Role;
  label: string;
  public_key_hex: string;
  created_at: string;
}

export type EffectiveStatus = VcStatus | "unknown";

export interface Credential {
  vc_id: string;
  issuer_did: string;
  issuer_address: string;
  vc_type: number;
  content_hash: string;
  proof_value: string;
  /**
   * Gói v2: KHÔNG còn on_chain_vc_id / ipfs_cid / vc_id_hash. Chuỗi chỉ biết gốc Merkle
   * của lô và chỉ số bit trong danh sách trạng thái của đơn vị cấp; nội dung nằm trong
   * phong bì mã hoá lấy qua `/…/credentials/:vcId/envelope` (lib/vcStore.ts).
   */
  status_index: number | null;
  merkle_root: string | null;
  merkle_proof: string[] | null;
  anchor_tx_hash: string | null;
  status: VcStatus;
  status_reason: string | null;
  issued_at: string;
  expires_at: string | null;
  tx_hash: string;
  /** C3: văn bằng này thay cho / được thay bằng văn bằng nào (vc_id). */
  replaces_vc_id?: string | null;
  replaced_by_vc_id?: string | null;
  /** `unknown` = không đọc được trạng thái trên chuỗi (không bao giờ coi là còn hiệu lực). */
  effective?: { status: EffectiveStatus; source: "chain" | "db-index" | "db"; drift: boolean };
  /**
   * Chỉ có ở GET /admin/credentials/:vcId. `revoked: null` = không đọc được chuỗi (KHÔNG phải
   * chưa thu hồi); `revokedAt` là giây Unix.
   */
  batch?: { root: string; count: number; revoked: boolean | null; revokedAt: number | null } | null;
}

/** Một lô văn bằng (cùng gốc Merkle): GET /issuer/batches và /admin/issuers/{address}/batches. */
export interface BatchSummary {
  merkleRoot: string; vcType: number; label: string; count: number; issuedAt: string;
  anchorTxHash: string | null; sampleVcId: string;
  counts: { active: number; suspended: number; expired: number; revoked: number; unknown: number };
}
export interface BatchPage { items: BatchSummary[]; total: number }

export interface Presentation {
  vp_id: string;
  holder_did: string;
  verifier_did: string | null;
  ipfs_cid?: string | null;
  created_at: string;
}

/** Hộp thư mù (GĐ4): các tuyến /inbox/* không cần đăng nhập. */
export interface InboxScanItem { seq: number; epk: string; tag: string }
export interface InboxScanResponse { items: InboxScanItem[]; next: number | string | null }
export interface InboxMetaResponse {
  vcId: string; issuerAddress: string; issuerDid: string; vcType: number; issuedAt: string; expiresAt: string | null;
  statusIndex: number | null; merkleRoot: string | null; merkleProof: string[];
  contentHash: string; proofValue: string; anchorTxHash: string | null;
}

/** POST /issuer/credentials/check: 200 kèm MỌI lỗi của lô (lỗi hình dạng/cấp lô vẫn 400). */
export interface BatchProblem { index: number | null; vcId: string | null; message: string }
export interface BatchCheckResponse { ok: boolean; problems: BatchProblem[] }

/** GET /admin/reconcile (409 khi không ở chế độ on-chain). */
export interface ReconcileResponse {
  checked: number;
  drift: Array<{ vcId: string; db: string; chain: string }>;
  unreadable: string[];
}

/** GET /admin/audit/verify. */
export interface AuditVerifyResponse { ok: boolean; checked: number; legacy: number; brokenAt: number | null }

export interface ShareToken {
  token: string;
  vp_id: string;
  ipfs_cid?: string | null;
  expires_at: string;
  revoked_at: string | null;
  view_count: number;
}

export interface ChainStats {
  /** Số địa chỉ TỪNG được cấp (authority::stats, không giảm khi thu hồi). */
  admins: number;
  issuers: number;
  dids: number;
  /** Đang hoạt động, đọc từ danh sách trên chuỗi (vòng 140); null = không đọc được. */
  activeAdmins?: number | null;
  activeIssuers?: number | null;
  activeDids?: number | null;
  credentials: number;
  chainId: number;
  ledgerVersion: string;
  rootAdmin: string;
  contract: string;
}

export interface ResolvedDid {
  did: string;
  source: "chain" | "db-index" | "cache";
  status: string;
  documentCid: string;
  documentHash: string;
  version: number;
  document: unknown;
  integrityOk: boolean | null;
}

export interface VerificationCheck { name: string; passed: boolean; detail: string; advisory?: boolean }

export interface VerificationReport {
  vpId: string;
  holderDid: string;
  overallValid: boolean;
  checks: VerificationCheck[];
  /** replacedBy (C3): văn bằng thay thế — backend chỉ trả khi chuỗi xác nhận liên kết. */
  credentials: Array<{ vcId: string; status: string; issuerDid: string; typeLabel: string; replacedBy?: string | null }>;
  verifiedAt: string;
}
