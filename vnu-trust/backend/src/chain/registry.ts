import { view, viewOrNull, viewStrict, normalizeAddress } from "./client.js";
import { VIEW, DID_STATUS, ROLE_STATUS, NO_PENDING_ROOT, STATUS_LIST_BYTES } from "./abi.js";
import * as offline from "./offline.js";

/**
 * Fullnode nhận tham số `vector<u8>` dưới dạng CHUỖI HEX, không phải mảng số.
 * Truyền mảng sẽ bị từ chối với "expect string<hex>".
 */
export function utf8ToHex(s: string): string {
  return "0x" + Buffer.from(s, "utf8").toString("hex");
}

/** Bytes on-chain (vector<u8>) trả về dạng "0x..." — đổi về chuỗi UTF-8. */
export function hexToUtf8(hex: string): string {
  const clean = hex.replace(/^0x/, "");
  if (clean.length === 0) return "";
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return new TextDecoder().decode(bytes);
}

export interface OnChainDid {
  did: string;
  documentCid: string;
  documentHash: string;
  status: "active" | "suspended" | "revoked";
  version: number;
}

/** resolve_did trả về (did_string, document_cid, document_hash, status, version). */
function toDid(raw: unknown[]): OnChainDid | null {
  if (!Array.isArray(raw) || raw.length < 5) return null;
  const [didHex, cidHex, hashHex, status, version] = raw as [string, string, string, number, string];
  return {
    did: hexToUtf8(didHex),
    documentCid: hexToUtf8(cidHex),
    documentHash: String(hashHex),
    status: DID_STATUS[Number(status)] ?? "revoked",
    version: Number(version),
  };
}

export async function resolveDidOnChain(did: string): Promise<OnChainDid | null> {
  if (offline.OFFLINE) return offline.resolveDidOffline(did);
  const raw = await viewOrNull<unknown[]>(VIEW.resolveDid, [utf8ToHex(did)]);
  return raw ? toDid(raw) : null;
}

export async function resolveDidByOwner(address: string): Promise<OnChainDid | null> {
  if (offline.OFFLINE) return offline.resolveDidByOwnerOffline(address);
  const raw = await viewOrNull<unknown[]>(VIEW.resolveDidByOwner, [normalizeAddress(address)]);
  return raw ? toDid(raw) : null;
}

export async function hasActiveDid(address: string): Promise<boolean> {
  if (offline.OFFLINE) return offline.hasDidOffline(address);
  const r = await viewStrict<[boolean]>(VIEW.hasActiveDid, [normalizeAddress(address)]);
  return r?.[0] === true;
}

// Các hàm kiểm quyền dưới đây (hasActiveDid, isActiveAdmin, isActiveIssuer, getRootAdmin,
// canDelegate, getPendingRoot, getDelegator) dùng viewStrict: chuỗi trả false khác với
// không đọc được — lỗi fullnode ném 502 chứ không thành false/null.
export async function isActiveAdmin(address: string): Promise<boolean> {
  if (offline.OFFLINE) return offline.isAdminOffline(address);
  const r = await viewStrict<[boolean]>(VIEW.isActiveAdmin, [normalizeAddress(address)]);
  return r?.[0] === true;
}

export async function isActiveIssuer(address: string): Promise<boolean> {
  if (offline.OFFLINE) return offline.isIssuerOffline(address);
  const r = await viewStrict<[boolean]>(VIEW.isActiveIssuer, [normalizeAddress(address)]);
  return r?.[0] === true;
}

export async function getRootAdmin(): Promise<string | null> {
  if (offline.OFFLINE) return offline.rootFromDb();
  const r = await viewStrict<[string]>(VIEW.getRootAdmin, []);
  return r?.[0] ?? null;
}

// ---------- Gói v2: neo gốc Merkle (vc_anchor) và danh sách trạng thái (status_list) ----------

export interface OnChainRoot {
  issuer: string;
  vcType: number;
  count: number;
  anchoredAt: number;
  revoked: boolean;
  revokedAt: number;
}

/**
 * Bản ghi của một gốc Merkle, hoặc null nếu gốc chưa neo (hoặc view lỗi — người gọi
 * coi cả hai là "chưa có", không bao giờ coi là hợp lệ). `root`: 0x + 64 hex.
 */
export async function getRoot(root: string): Promise<OnChainRoot | null> {
  if (offline.OFFLINE) return offline.rootOffline(root);
  const r = await viewOrNull<unknown[]>(VIEW.getRoot, [root]);
  if (!Array.isArray(r) || r.length < 7 || r[0] !== true) return null;
  return {
    issuer: normalizeAddress(String(r[1])),
    vcType: Number(r[2]),
    count: Number(r[3]),
    anchoredAt: Number(r[4]),
    revoked: r[5] === true,
    revokedAt: Number(r[6]),
  };
}

/**
 * Như getRoot nhưng PHÂN BIỆT "chưa neo" (null) với "không đọc được" (ném 502): dùng khi
 * quyết định ghi (V2) hoặc báo trạng thái lô, nơi null không được hiểu là "chưa thu hồi".
 */
export async function getRootStrict(root: string): Promise<OnChainRoot | null> {
  if (offline.OFFLINE) return offline.rootOffline(root);
  const r = await viewStrict<unknown[]>(VIEW.getRoot, [root], "Không đọc được gốc Merkle trên chuỗi, thử lại sau");
  if (!Array.isArray(r) || r.length < 7 || r[0] !== true) return null;
  return {
    issuer: normalizeAddress(String(r[1])),
    vcType: Number(r[2]),
    count: Number(r[3]),
    anchoredAt: Number(r[4]),
    revoked: r[5] === true,
    revokedAt: Number(r[6]),
  };
}

/** Số gốc đã neo: chuỗi `root_count`; offline đếm các gốc khác nhau trong chỉ mục. */
export async function anchoredBatches(): Promise<number> {
  if (offline.OFFLINE) return offline.rootCountOffline();
  const r = await view<[string]>(VIEW.rootCount, []);
  return Number(r[0]);
}

export interface OnChainStatus {
  used: boolean;
  revoked: boolean;
  suspended: boolean;
}

/** (đã cấp, thu hồi, tạm ngưng) của một chỉ số; null khi không đọc được. */
export async function getStatus(issuer: string, index: number): Promise<OnChainStatus | null> {
  if (offline.OFFLINE) return offline.getStatusOffline(issuer, index);
  const r = await viewOrNull<unknown[]>(VIEW.getStatus, [normalizeAddress(issuer), String(index)]);
  if (!Array.isArray(r) || r.length < 3) return null;
  return { used: r[0] === true, revoked: r[1] === true, suspended: r[2] === true };
}

/** "0x…" (view trả vector<u8>) → byte. */
function hexToBytes(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex.replace(/^0x/i, ""), "hex"));
}

/**
 * Bitstring thu hồi (purpose 0), tạm ngưng (1) hoặc "đã dùng" (2) của một issuer — đúng
 * STATUS_LIST_BYTES byte, thứ tự bit theo BSL (xem utils/merkle.ts bitAt). Trả null khi
 * không đọc được hoặc độ dài sai: người gọi KHÔNG được coi null là "không bị thu hồi".
 * Issuer chưa có danh sách → toàn 0.
 */
export async function getStatusList(issuer: string, purpose: 0 | 1 | 2): Promise<Uint8Array | null> {
  if (offline.OFFLINE) return offline.getStatusListOffline(issuer, purpose);
  const r = await viewOrNull<[string]>(VIEW.getStatusList, [normalizeAddress(issuer), purpose]);
  if (!r || typeof r[0] !== "string") return null;
  const bits = hexToBytes(r[0]);
  return bits.length === STATUS_LIST_BYTES ? bits : null;
}

export interface OnChainListMeta {
  exists: boolean;
  used: number;
  revoked: number;
  suspended: number;
  version: number;
  updatedAt: number;
}

export async function getListMeta(issuer: string): Promise<OnChainListMeta | null> {
  if (offline.OFFLINE) return offline.listMetaOffline(issuer);
  const r = await viewOrNull<unknown[]>(VIEW.getListMeta, [normalizeAddress(issuer)]);
  if (!Array.isArray(r) || r.length < 6) return null;
  return {
    exists: r[0] === true,
    used: Number(r[1]),
    revoked: Number(r[2]),
    suspended: Number(r[3]),
    version: Number(r[4]),
    updatedAt: Number(r[5]),
  };
}

export async function authorityStats(): Promise<{ admins: number; issuers: number }> {
  if (offline.OFFLINE) {
    const c = await offline.countsOffline();
    return { admins: c.admins, issuers: c.issuers };
  }
  const r = await view<[string, string]>(VIEW.authorityStats, []);
  return { admins: Number(r[0]), issuers: Number(r[1]) };
}

export async function totalDids(): Promise<number> {
  if (offline.OFFLINE) return (await offline.countsOffline()).dids;
  const r = await view<[string]>(VIEW.totalDids, []);
  return Number(r[0]);
}

/**
 * Số văn bằng trong chỉ mục CSDL. Gói v2 không lưu số văn bằng toàn cục trên chuỗi
 * (chỉ gốc Merkle và bộ đếm theo issuer) nên đây LUÔN là số của chỉ mục, không phải
 * số trên chuỗi — người gọi phải ghi nguồn là "db-index".
 */
export async function indexedCredentials(): Promise<number> {
  return offline.indexedCredentialCount();
}

/** Địa chỉ này có được phép cấp quyền cho issuer khác không (F-02)? */
export async function canDelegate(address: string): Promise<boolean> {
  if (offline.OFFLINE) return offline.canDelegateOffline(address);
  const r = await viewStrict<[boolean]>(VIEW.canDelegate,[normalizeAddress(address)]);
  return r?.[0] === true;
}

/**
 * Địa chỉ đang được đề cử làm root nhưng chưa ký nhận.
 * Trả null khi không có đề cử nào — contract dùng @0x0 cho trạng thái đó.
 */
export async function getPendingRoot(): Promise<string | null> {
  if (offline.OFFLINE) return null;
  const r = await viewStrict<[string]>(VIEW.getPendingRoot, []);
  if (!r?.[0]) return null;
  const addr = normalizeAddress(r[0]);
  return addr === NO_PENDING_ROOT ? null : addr;
}

export interface OnChainRole {
  approvedBy: string;
  vcTypeMask: number;
  delegationVcCid: string;
  delegationVcHash: string;
  expiresAt: number;
  status: string;
}

/**
 * Bản ghi vai trò on-chain của một địa chỉ.
 * `get_info` abort khi địa chỉ chưa từng được cấp vai trò nào — ở đây coi đó
 * là "không có vai trò" thay vì lỗi, vì tầng nghiệp vụ chỉ cần biết có hay không.
 */
export async function getRoleInfo(address: string): Promise<OnChainRole | null> {
  if (offline.OFFLINE) return offline.roleInfoOffline(address);
  const raw = await viewOrNull<unknown[]>(VIEW.getInfo, [normalizeAddress(address)]);
  if (!Array.isArray(raw) || raw.length < 6) return null;
  const [approvedBy, mask, cidHex, hashHex, expiresAt, status] = raw as
    [string, string, string, string, string, number];
  return {
    approvedBy: String(approvedBy),
    vcTypeMask: Number(mask),
    delegationVcCid: hexToUtf8(String(cidHex)),
    delegationVcHash: String(hashHex),
    expiresAt: Number(expiresAt),
    status: ROLE_STATUS[Number(status)] ?? "unknown",
  };
}

/**
 * Issuer cha đã cấp `issuer` qua uỷ quyền, hoặc null nếu issuer do root/admin cấp.
 * Chế độ offline không biết quan hệ uỷ quyền (nó chỉ tồn tại trên chuỗi) nên trả
 * null — tức là KHÔNG ai được coi là cha, thay vì đoán bừa.
 */
export async function getDelegator(issuer: string): Promise<string | null> {
  if (offline.OFFLINE) return null;
  const r = await viewStrict<[string]>(VIEW.getDelegator,[normalizeAddress(issuer)]);
  if (!r?.[0]) return null;
  const addr = normalizeAddress(r[0]);
  return addr === NO_PENDING_ROOT ? null : addr;
}

/**
 * Số VC còn hiệu lực. `issued` (đã cấp trừ đã thu hồi — cận trên, vì bộ đếm không
 * trừ phần đang tạm ngưng) đọc từ `get_list_meta` của issuer; `held` LUÔN từ chỉ mục
 * CSDL vì chuỗi không biết ai giữ văn bằng (gói v2).
 */
export async function liveCounts(
  issuer: string,
  holder: string,
): Promise<{ issued: number; held: number }> {
  if (offline.OFFLINE) return offline.liveCountsOffline(issuer, holder);
  const [meta, held] = await Promise.all([getListMeta(issuer), offline.heldCountFromDb(holder)]);
  return { issued: meta && meta.exists ? Math.max(0, meta.used - meta.revoked) : 0, held };
}
