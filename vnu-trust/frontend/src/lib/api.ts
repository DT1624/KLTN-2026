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
  /** `retryAfter`: giây, từ tiêu đề Retry-After khi trình duyệt đọc được (khác nguồn thì máy chủ phải cho phép). */
  constructor(public readonly status: number, message: string, public readonly retryAfter?: number) {
    super(message);
    this.name = "ApiError";
  }
}

// Máy chủ bận (429/503 kèm Retry-After) thì tự chờ rồi gọi lại. Chỉ GET và hai POST bị chặn ở cửa trước mọi
// hệ quả; POST khác (kể cả auth/verify vì nonce dùng một lần) không bao giờ tự gửi lại.
const RETRIES = 2;
/** Máy chủ bảo đợi lâu hơn mức này (hạn ngạch ngày, trần theo giờ) thì báo lỗi ngay, gọi lại sớm chỉ tốn lượt. */
const MAX_WAIT_S = 10;
const RETRY_POSTS = ["/auth/challenge", "/entities/register"];

let waiting = 0;
const listeners = new Set<() => void>();
const bump = (d: number) => { waiting += d; listeners.forEach((f) => f()); };

/** Đang có lời gọi chờ thử lại hay không, để trạng thái tải nói cho người dùng biết. */
export const retryWait = {
  active: (): boolean => waiting > 0,
  subscribe: (f: () => void) => { listeners.add(f); return () => { listeners.delete(f); }; },
};

async function request<T>(method: string, path: string, body?: unknown, anonymous = false, retry = true): Promise<T> {
  const safe = retry && (method === "GET" || (method === "POST" && RETRY_POSTS.includes(path)));
  let waited = false;
  try {
    for (let attempt = 0; ; attempt++) {
      try {
        return await send<T>(method, path, body, anonymous);
      } catch (e) {
        if (!safe || attempt >= RETRIES || !(e instanceof ApiError) || (e.status !== 429 && e.status !== 503)
          || !e.retryAfter || e.retryAfter > MAX_WAIT_S) throw e;
        if (!waited) { waited = true; bump(1); }
        // Cộng ngẫu nhiên để nhiều máy bị chặn cùng lúc không quay lại cùng lúc.
        const ms = e.retryAfter * 1000 + Math.random() * 1000;
        await new Promise((ok) => setTimeout(ok, ms));
      }
    }
  } finally {
    if (waited) bump(-1);
  }
}

async function send<T>(method: string, path: string, body: unknown, anonymous: boolean): Promise<T> {
  const token = anonymous ? null : session.get();
  // Chưa có phiên thì không gọi mạng: tuyến cần đăng nhập chắc chắn trả 401, chỉ tốn một lượt vô ích.
  if (!anonymous && !token) throw new ApiError(401, "Chưa đăng nhập");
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
    throw new ApiError(res.status, msg, Number(res.headers?.get("retry-after")) || undefined);
  }
  return (typeof payload === "object" ? (payload.data as T) : (payload as unknown as T));
}

export const api = {
  get: <T>(p: string) => request<T>("GET", p),
  /** Như `get` nhưng KHÔNG kèm phiên đăng nhập: cho tuyến công khai, để máy chủ không biết tài khoản nào đang tra gì. */
  getAnonymous: <T>(p: string, o?: { retry?: boolean }) => request<T>("GET", p, undefined, true, o?.retry),
  post: <T>(p: string, b?: unknown) => request<T>("POST", p, b),
  /** Như `post` nhưng KHÔNG gửi kèm phiên đăng nhập: dùng cho tuyến mù, để máy chủ không biết tài khoản nào đang gọi. */
  postAnonymous: <T>(p: string, b: unknown) => request<T>("POST", p, b, true),
  /** Thay toàn bộ tài nguyên (vd. PUT /issuer/majors); cùng cách xử lý lỗi và Bearer như `post`. */
  put: <T>(p: string, b?: unknown) => request<T>("PUT", p, b),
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
  merkleRoot: string; vcType: number; label: string; issuedAt: string;
  /** Dải chỉ số đã đăng ký [start, start+count). `received` = số phong bì đã tải (≤ count). */
  start: number; count: number; received: number;
  anchorTxHash: string | null;
  /** null khi chưa tải mục nào của lô. */
  sampleVcId: string | null;
  /** Đọc từ chuỗi: gốc đang bị tạm giữ / đã thu hồi (false khi offline hoặc không đọc được). */
  held: boolean; revoked: boolean;
  counts: { active: number; suspended: number; expired: number; revoked: number; unknown: number };
}
export interface BatchPage { items: BatchSummary[]; total: number }

// ---------- Cấp lô 2 bước (v3) ----------

/** GET /issuer/status-list/next. */
export interface StatusNext { nextIndex: number }

/** Một mục phong bì của lô (thân POST /issuer/batches/{root}/items). */
export interface BatchItemBody {
  vcId: string; statusIndex: number; contentHash: string; proofValue: string; merkleProof: string[];
  envelope: unknown; inboxTag: string; ackHash: string; issuedAt: string; expiresAt: string | null;
}
/** Bước 1: POST /issuer/batches → 201. */
export interface BatchRegisterBody { txHash: string; root: string; vcType: number; start: number; count: number }
export interface BatchRegisterResponse { root: string; start: number; count: number }
/** Bước 2: POST /issuer/batches/{root}/items → 201 (inserted > 0) hoặc 200 (mọi mục đã có). */
export interface BatchItemsResponse { root: string; inserted: number; unchanged: number }
/** POST /issuer/batches/{root}/items/check: gom mọi lỗi, không ghi. */
export interface BatchItemsCheckResponse extends BatchCheckResponse { new: number; unchanged: number }
/**
 * POST /issuer/batches/check (kiểm khô TRƯỚC khi neo, lô chưa đăng ký): thân {root, vcType, start, count, items[≤128]},
 * trả BatchCheckResponse. `index` của mỗi lỗi tính theo `items` của chính yêu cầu đó.
 */
export interface BatchPreCheckBody { root: string; vcType: number; start: number; count: number; items: BatchItemBody[] }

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

/** Kiểm khô của lô: 200 kèm MỌI lỗi (lỗi hình dạng/cấp lô vẫn 400). */
export interface BatchProblem { index: number | null; vcId: string | null; message: string }
export interface BatchCheckResponse { ok: boolean; problems: BatchProblem[] }

/** GET /admin/reconcile (409 khi không ở chế độ on-chain). */
export interface ReconcileResponse {
  checked: number;
  drift: Array<{ vcId: string; db: string; chain: string }>;
  unreadable: string[];
}

/** GET /admin/chain-alerts và /issuer/chain-alerts: lô có trên chuỗi mà dịch vụ không có trong chỉ mục. */
export type ChainAlertStatus = "ok" | "never_scanned" | "stale" | "failed" | "offline" | "unavailable";
export interface ChainAlertItem {
  issuerAddress: string; issuerLabel?: string;
  /** Dải chỉ số [start, start+count). root/txHash null khi chưa tìm được giao dịch neo. */
  start: number; count: number;
  root: string | null; txHash: string | null; anchoredAt: string | null; firstSeen: string;
}
export interface IndexedRoot { root: string; anchoredAt: string }
export interface ChainAlertsResponse {
  status: ChainAlertStatus;
  scannedAt: string | null;
  items: ChainAlertItem[];
  /** Chỉ ở tuyến đơn vị cấp: các lô của mình theo chỉ mục. */
  indexedRoots?: IndexedRoot[];
}

/** GET /admin/metrics?range=…: số đo vận hành theo ô thời gian. */
export type MetricsRange = "15m" | "1h" | "24h" | "7d" | "30d";
export interface MetricsPoint {
  at: string;
  requests: number; clientErrors: number; limited: number; serverErrors: number;
  /** null khi ô không có lượt đo. */
  p50Ms: number | null; p95Ms: number | null;
  activeWallets: number;
  chainCalls: number; chainErrors: number;
}
/** Số tổng của cả khoảng do máy chủ tính (p50/p95 không tự gộp được ở giao diện). */
export interface MetricsTotals {
  requests: number; clientErrors: number; limited: number; serverErrors: number;
  p50Ms: number | null; p95Ms: number | null;
  peakWallets: number;
  chainCalls: number; chainErrors: number;
}
export interface MetricsDay {
  day: string;
  registered: number; issued: number; revoked: number; verified: number; gasDrips: number;
}
export interface MetricsNow {
  uptimeSec: number;
  /** calls/errors tính trên 15 phút gần nhất. */
  chain: { ok: boolean; calls: number; errors: number; lastOkAt: string | null };
  db: { ok: boolean; sizeBytes: number | null };
  gasTap: { enabled: boolean; balanceOctas: string | null; dripsLeft: number | null; dripsToday: number; dailyMax: number };
  /** null = chưa quét được (KHÔNG phải không có lô lạ). */
  openAlerts: number | null;
}
export interface MetricsResponse {
  status: "ok" | "unavailable";
  generatedAt: string;
  bucketMinutes: number;
  from: string;
  to: string;
  /** Mốc có số đo đầu tiên; muộn hơn `from` nghĩa là phần đầu khoảng chưa được đo. */
  since: string | null;
  totals: MetricsTotals;
  points: MetricsPoint[];
  events: MetricsDay[];
  now: MetricsNow;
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
  /** v3: `credentials` đếm theo chỉ mục; `batches` = số gốc Merkle đã neo (chuỗi, hoặc chỉ mục khi offline). */
  credentialsSource?: "db-index";
  batches?: number;
  batchesSource?: "chain" | "db-index";
  chainId: number;
  ledgerVersion: string;
  /** v3: địa chỉ multisig của hội đồng; null khi chưa có. */
  rootAdmin: string | null;
  /** v3: tăng khi danh sách vai trò đổi (`roster_version`). */
  rosterVersion?: number | string;
  contract: string;
}

/** GET /auth/me (v3: một lời gọi `get_identity`). `*Status`: "" | active | suspended | revoked. */
export interface LiveStatus {
  entity: Entity;
  onChain: {
    hasActiveDid: boolean;
    isActiveAdmin: boolean;
    isActiveIssuer: boolean;
    canDelegate: boolean;
    /** Chính địa chỉ này là root dạng ví đơn. Thành viên hội đồng KHÔNG có cờ này: xem `RootSnapshot.isOwner`. */
    isRoot: boolean;
    adminStatus: "" | "active" | "suspended" | "revoked";
    issuerStatus: "" | "active" | "suspended" | "revoked";
  };
  consistent: boolean;
}

/** GET /authority/root và /admin/authority/root. `owners`/`threshold` null khi root còn là ví đơn hoặc không đọc được. */
export interface RootSnapshot {
  root: string | null;
  rootAdmin: string | null;
  owners: string[] | null;
  threshold: number | null;
  /** Người gọi thuộc hội đồng. */
  isOwner: boolean;
  pendingRoot: string | null;
  callerIsRoot: boolean;
  callerIsPendingRoot: boolean;
  source: string;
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
