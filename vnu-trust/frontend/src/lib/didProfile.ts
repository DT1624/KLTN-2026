/**
 * HỒ SƠ DID — dựng tài liệu DID (có khối "vnu:profile") và đối chiếu hồ sơ với chuỗi.
 *
 * Chủ DID tự khai tên/mã; các trường quyền (role, grantedBy, grantedAt, roleVersion,
 * approvalCid) CHỈ lấy từ chuỗi (get_role + get_identity) nên người đọc
 * phải tự đối chiếu lại: chuỗi không trả lời ⇒ "unknown", không bao giờ "match".
 *
 * Không dùng `import.meta.env` ở cấp tệp: `chain.ts` chỉ được nạp động trong hàm,
 * để các hàm dựng/so sánh chạy được dưới tsx. Hàm đọc chuỗi nhận `viewFn` để thay thế khi kiểm thử.
 */
import { hexToBytes } from "./bcs";
import { base58Decode, base58Encode } from "./base58";
import { addressFromPublicKeyHex, sha3_256Hex } from "./wallet";
import { keyFromDidKey, verifyProof } from "./dataIntegrity";
import { approvalNameOf } from "./approvalVc";

export type ViewFn = (fn: string, args: unknown[]) => Promise<unknown[]>;
export type ProfileRole = "admin" | "issuer";
export type GrantedByRole = "root" | "admin" | "issuer";

export interface DidProfile {
  name?: string;
  code?: string;
  role: ProfileRole;
  grantedBy: string;
  grantedByRole: GrantedByRole;
  grantedAt: number;
  roleVersion: number;
  approvalCid?: string;
}

export interface RoleRecord {
  approvedBy: string;
  approvedAt: number;
  version: number;
  vcTypeMask: number;
  delegationCid?: string;
  /** Băm chứng thư uỷ quyền (`delegation_vc_hash`, hex thường 0x…), có sẵn trong RoleRecord nên không cần gọi get_role lần hai. */
  delegationHash?: string;
  expiresAt: number;
  /** 1 = active, 2 = revoked, 3 = suspended (authority.move). */
  status: number;
}

/** Phần dùng được của `verifier_view::get_identity` (MỘT lời gọi thay is_active_admin, is_active_issuer, get_delegator). */
export interface IdentityBrief {
  isRoot: boolean;
  adminActive: boolean;
  issuerActive: boolean;
  /** Đơn vị cấp đã uỷ quyền cho địa chỉ này; null nếu cấp trực tiếp (0x0). */
  parent: string | null;
}

export type ChainFacts = Pick<DidProfile, "role" | "grantedBy" | "grantedAt" | "roleVersion">;
export type CheckState = "match" | "mismatch" | "unknown";
export type ProfileCheck = Record<"role" | "grantedBy" | "grantedAt" | "roleVersion", CheckState>;

const CONTEXT_DID = "https://www.w3.org/ns/did/v1";
const CONTEXT_ED = "https://w3id.org/security/multikey/v1";
const CONTEXT_VNU = { vnu: "https://vnu.edu.vn/ns/did#" };

/** Địa chỉ chuẩn hoá: thường, có 0x, đủ 64 hex. */
export const normAddress = (a: unknown): string => {
  if (typeof a !== "string") return "";
  return "0x" + a.toLowerCase().replace(/^0x/, "").padStart(64, "0");
};

const ZERO_ADDR = normAddress("0x0");

// base58btc dùng chung với dataIntegrity.ts, đặt ở base58.ts.

const cleanHex = (h: string) => h.replace(/^0x/i, "");

/** Khoá Ed25519 (32 byte, hex) → multibase 'z' + base58btc(0xed 0x01 ‖ khoá). */
export function publicKeyMultibase(pubHex: string): string {
  const key = hexToBytes(cleanHex(pubHex));
  if (key.length !== 32) throw new Error("Khoá công khai Ed25519 phải đủ 32 byte");
  const buf = new Uint8Array(34);
  buf[0] = 0xed;
  buf[1] = 0x01;
  buf.set(key, 2);
  return "z" + base58Encode(buf);
}

/** Đọc khoá (hex thường, không 0x) từ một verificationMethod: multibase mới hoặc publicKeyHex cũ; không đọc được ⇒ null. */
export function keyFromVerificationMethod(vm: unknown): string | null {
  if (typeof vm !== "object" || vm === null) return null;
  const v = vm as Record<string, unknown>;
  if (typeof v.publicKeyMultibase === "string" && v.publicKeyMultibase.startsWith("z")) {
    const raw = base58Decode(v.publicKeyMultibase.slice(1));
    if (!raw || raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01) return null;
    return Array.from(raw.slice(2)).map((x) => x.toString(16).padStart(2, "0")).join("");
  }
  if (typeof v.publicKeyHex === "string" && /^(0x)?[0-9a-fA-F]{64}$/.test(v.publicKeyHex)) {
    return cleanHex(v.publicKeyHex).toLowerCase();
  }
  return null;
}

// ---------- Dựng tài liệu ----------

type Json = Record<string, unknown>;

export interface BuildInput {
  did: string;
  publicKeyHex: string;
  created?: string;
  profile?: DidProfile;
  /** Tài liệu hiện hành; có thì id/controller khoá và chỉ đổi biểu diễn khoá. */
  prev?: Json;
}

/** Tài liệu DID dùng chung cho đăng ký (không profile) và cập nhật hồ sơ (có profile). */
export function buildDidDocument(inp: BuildInput): Json {
  const { did, publicKeyHex, profile, prev } = inp;
  const pvm = prev?.verificationMethod;
  const prevVms: Json[] = Array.isArray(pvm) ? (pvm as unknown[]).filter((x): x is Json => typeof x === "object" && x !== null) : [];
  const prevVm = prevVms[0];
  const keyId = typeof prevVm?.id === "string" ? prevVm.id : `${did}#key-1`;
  const keyController = typeof prevVm?.controller === "string" ? prevVm.controller : did;
  const pa = prev?.authentication;
  const pm = prev?.assertionMethod;
  const prevAuth = Array.isArray(pa) ? (pa as unknown[]) : null;
  const prevAssert = Array.isArray(pm) ? (pm as unknown[]) : null;
  const context: unknown[] = [CONTEXT_DID, CONTEXT_ED];
  if (profile) context.push(CONTEXT_VNU);

  const doc: Json = {
    "@context": context,
    id: typeof prev?.id === "string" ? prev.id : did,
    controller: typeof prev?.controller === "string" ? prev.controller : did,
    // Khoá đầu là khoá của ví (đổi sang Multikey); các khoá còn lại của prev được giữ, khoá Ed25519 đổi sang
    // Multikey, khoá không đọc được thì giữ nguyên để không làm mất khoá của chủ DID.
    verificationMethod: [
      {
        id: keyId,
        type: "Multikey",
        controller: keyController,
        publicKeyMultibase: publicKeyMultibase(publicKeyHex),
      },
      ...prevVms.slice(1).map((vm): Json => {
        const k = keyFromVerificationMethod(vm);
        if (!k) return vm;
        const { publicKeyHex: _hex, ...rest } = vm;
        return { ...rest, type: "Multikey", publicKeyMultibase: publicKeyMultibase(k) };
      }),
    ],
    authentication: prevAuth ?? [keyId],
    assertionMethod: prevAssert ?? [keyId],
  };
  // DID Core: created/updated là siêu dữ liệu giải quyết DID, không ghi vào thân tài liệu
  // (doc dựng mới nên các khoá đó của prev tự bị bỏ).
  if (profile) doc["vnu:profile"] = profile;
  return doc;
}

// ---------- Đọc chuỗi ----------

async function defaultView(): Promise<ViewFn> {
  const c = await import("./chain");
  if (!c.chainConfigured()) throw new Error("Chưa cấu hình chuỗi");
  return (fn, args) => c.view<unknown[]>(fn, args);
}

const toNum = (x: unknown): number => Number(typeof x === "string" || typeof x === "number" ? x : 0);

const hexToUtf8 = (h: unknown): string => {
  if (typeof h !== "string") return "";
  const s = cleanHex(h);
  if (!s) return "";
  try {
    return new TextDecoder().decode(hexToBytes(s));
  } catch {
    return "";
  }
};

/** abort "không có vai trò" (E_OWNER_NOT_EXISTS = 2006 = 0x7d6) của view; lỗi mạng/treo thì KHÔNG phải. */
const isNoRoleAbort = (e: unknown): boolean => {
  const x = e as { status?: number; message?: string } | null;
  return x?.status === 400 && /abort|0x7d6|2006/i.test(String(x.message ?? ""));
};

/** get_role: struct RoleRecord. Không có vai trò ⇒ null; lỗi khác (mạng, treo) ⇒ ném. */
export async function readRoleRecord(address: string, viewFn?: ViewFn): Promise<RoleRecord | null> {
  const view = viewFn ?? (await defaultView());
  const fn = viewFn ? "get_role" : (await import("./chain")).VIEW.getRole;
  let r: unknown[];
  try {
    r = await view(fn, [normAddress(address)]);
  } catch (e) {
    if (isNoRoleAbort(e)) return null;
    throw e;
  }
  const o = Array.isArray(r) ? r[0] : null;
  if (typeof o !== "object" || o === null) throw new Error("get_role trả dữ liệu không đúng dạng");
  const s = o as Record<string, unknown>;
  return {
    approvedBy: normAddress(s.approved_by),
    approvedAt: toNum(s.approved_at),
    version: toNum(s.version),
    vcTypeMask: toNum(s.vc_type_mask),
    delegationCid: hexToUtf8(s.delegation_vc_cid) || undefined,
    delegationHash: typeof s.delegation_vc_hash === "string" ? s.delegation_vc_hash.toLowerCase() : undefined,
    expiresAt: toNum(s.expires_at),
    status: toNum(s.status),
  };
}

/**
 * get_identity: quyền hiện hành của một địa chỉ bằng MỘT lời gọi (thay is_active_admin + is_active_issuer + get_delegator).
 * Dữ liệu sai dạng ⇒ ném (không đoán quyền); mạng/treo cũng ném.
 */
export async function readIdentity(address: string, viewFn?: ViewFn): Promise<IdentityBrief> {
  const view = viewFn ?? (await defaultView());
  const fn = viewFn ? "get_identity" : (await import("./chain")).VIEW.getIdentity;
  const r = await view(fn, [normAddress(address)]);
  const o = Array.isArray(r) ? r[0] : null;
  if (typeof o !== "object" || o === null) throw new Error("get_identity trả dữ liệu không đúng dạng");
  const s = o as Record<string, unknown>;
  if (typeof s.admin_active !== "boolean" || typeof s.issuer_active !== "boolean" || typeof s.is_root !== "boolean") {
    throw new Error("get_identity trả dữ liệu không đúng dạng");
  }
  const parent = normAddress(s.parent);
  return {
    isRoot: s.is_root,
    adminActive: s.admin_active,
    issuerActive: s.issuer_active,
    parent: s.parent === undefined || parent === ZERO_ADDR ? null : parent,
  };
}

// ---------- Suy ra hồ sơ từ chuỗi ----------

export interface DeriveInput {
  address: string;
  isActiveAdmin: boolean;
  isActiveIssuer: boolean;
  record: RoleRecord;
  rootAdmin?: string;
  /** get_delegator(address) đã đọc (null/0x0 nếu cấp trực tiếp). */
  delegator?: string | null;
  /** Chứng thư phê duyệt ĐÃ kiểm hash ở nơi gọi. */
  approvalDoc?: { name?: string; code?: string } | null;
  prevProfile?: Partial<DidProfile> | null;
  entityLabel?: string;
}

/**
 * Hồ sơ từ chuỗi. get_role trả bản ghi admin khi admin còn sống, ngược lại bản ghi issuer
 * (authority.move:472-481), nên khi cả hai cùng hoạt động thì role = admin để khớp `record`.
 */
export function deriveProfile(inp: DeriveInput): DidProfile {
  const { record } = inp;
  const role: ProfileRole = inp.isActiveAdmin ? "admin" : inp.isActiveIssuer ? "issuer" : "issuer";
  const grantedBy = normAddress(record.approvedBy);
  // Người uỷ quyền chỉ có nghĩa với đơn vị cấp; bản ghi admin không đọc get_delegator.
  const delegator = role === "issuer" && inp.delegator ? normAddress(inp.delegator) : null;
  const grantedByRole: GrantedByRole =
    inp.rootAdmin && grantedBy === normAddress(inp.rootAdmin)
      ? "root"
      : delegator && delegator !== ZERO_ADDR
        ? "issuer"
        : "admin";
  const name = inp.approvalDoc?.name || inp.prevProfile?.name || inp.entityLabel || undefined;
  const code = inp.approvalDoc?.code || inp.prevProfile?.code || undefined;
  const p: DidProfile = {
    ...(name ? { name } : {}),
    ...(code ? { code } : {}),
    role,
    grantedBy,
    grantedByRole,
    grantedAt: record.approvedAt,
    roleVersion: record.version,
    ...(record.delegationCid ? { approvalCid: record.delegationCid } : {}),
  };
  return p;
}

/** Tài liệu cần cập nhật hồ sơ khi: chưa có profile, quyền lệch chuỗi, hoặc khoá còn dạng publicKeyHex. */
export function needsProfileUpdate(doc: Json | null | undefined, facts: ChainFacts): boolean {
  const p = doc?.["vnu:profile"] as Partial<DidProfile> | undefined;
  if (!p || typeof p !== "object") return true;
  if (p.role !== facts.role || normAddress(p.grantedBy) !== normAddress(facts.grantedBy)) return true;
  if (p.grantedAt !== facts.grantedAt || p.roleVersion !== facts.roleVersion) return true;
  const vms = Array.isArray(doc?.verificationMethod) ? (doc!.verificationMethod as Json[]) : [];
  return vms.some((vm) => typeof vm?.publicKeyHex === "string");
}

/**
 * Quy tắc DUY NHẤT kiểm chứng thư phê duyệt (dùng ở verify.ts và DidProfileView): băm khớp băm đã neo trên chuỗi,
 * đúng loại, dành cho đúng địa chỉ, do đúng người phê duyệt ký, có tên. Trả câu báo lỗi, `null` = chứng thư dùng được.
 */
export function approvalDocProblem(
  doc: Record<string, unknown>,
  addr: string,
  info: { hash: string; approvedBy: string },
  /**
   * Khoá công khai (hex) của người phê duyệt, lấy từ DID của họ. Chỉ dạng VC mới (type mảng) cần: thiếu khoá thì
   * không kiểm được chữ ký nên KHÔNG tính là đạt. Dạng cũ (phẳng, không chữ ký) bỏ qua tham số này.
   */
  approverKeyHex?: string,
  /** Các khoá người phê duyệt từng dùng (`approverPastKeys`), khi khoá ký không suy ra địa chỉ của họ. */
  pastKeys: readonly string[] = [],
  /**
   * Người phê duyệt là hội đồng (tài khoản multisig): thành viên hiện tại (đã chuẩn hoá). Có tham số này thì khoá ký không cần
   * suy ra địa chỉ `approvedBy` (multisig không có khoá); chữ ký vẫn phải đúng theo did:key. Người ký ngoài danh sách vẫn đạt
   * (cảnh báo do `approvalCheckWithCouncil` báo), vì chứng thư ký lúc người đó còn trong hội đồng.
   */
  council?: readonly string[],
): string | null {
  let docHash = "";
  try {
    docHash = sha3_256Hex(doc).toLowerCase();
  } catch {
    docHash = "";
  }
  if (docHash === "" || docHash !== info.hash.toLowerCase()) return "Chứng thư phê duyệt không khớp bản băm trên chuỗi (đã bị sửa).";
  if (Array.isArray(doc.type)) return approvalVcProblem(doc, addr, info, approverKeyHex, pastKeys, council);
  if (doc.type !== "VNUDelegationCredential" || normAddress(doc.subject) !== normAddress(addr)) return "Chứng thư phê duyệt không dành cho đơn vị cấp này.";
  if (normAddress(doc.issuerAddress) !== normAddress(info.approvedBy)) return "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.";
  if (typeof doc.name !== "string" || doc.name.trim() === "") return "Chứng thư phê duyệt không ghi tên đơn vị.";
  return null;
}

/** Phần kiểm riêng của chứng thư dạng VC 2.0 (băm đã khớp chuỗi ở approvalDocProblem). */
function approvalVcProblem(
  doc: Record<string, unknown>,
  addr: string,
  info: { approvedBy: string },
  approverKeyHex: string | undefined,
  pastKeys: readonly string[],
  council?: readonly string[],
): string | null {
  const types = doc.type as unknown[];
  if (!types.includes("VerifiableCredential") || !types.includes("VNUDelegationCredential")) {
    return "Chứng thư phê duyệt không đúng loại.";
  }
  const cs = doc.credentialSubject;
  if (typeof cs !== "object" || cs === null || Array.isArray(cs)) return "Chứng thư phê duyệt không có chủ thể.";
  const subj = cs as Record<string, unknown>;
  if (typeof subj.address !== "string" || normAddress(subj.address) !== normAddress(addr)) {
    return "Chứng thư phê duyệt không dành cho đơn vị cấp này.";
  }
  if (typeof subj.name !== "string" || subj.name.trim() === "") return "Chứng thư phê duyệt không ghi tên đơn vị.";
  // issuer phải là DID của đúng người phê duyệt ghi trên chuỗi.
  const issuer = doc.issuer;
  const m = typeof issuer === "string" ? /^did:vnu:(0x[0-9a-fA-F]{1,64})$/.exec(issuer) : null;
  if (!m || normAddress(m[1]) !== normAddress(info.approvedBy)) return "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.";
  // Chứng thư tự chứng thực (did:key): khoá lấy từ chính proof, không cần DID của người phê duyệt.
  let keyHex = approverKeyHex;
  const vm = didKeyOfProof(doc);
  if (vm !== null) {
    const k = keyFromDidKey(vm);
    if (k === null) return "Khoá trong chứng thư không hợp lệ.";
    if (approverKeyHex && pastKeys.length === 0 && cleanHex(approverKeyHex).toLowerCase() !== k) return "Khoá trong chứng thư khác khoá của người phê duyệt.";
    keyHex = k;
  }
  if (!keyHex) return "Chưa có khoá công khai của người phê duyệt để kiểm chữ ký chứng thư.";
  // Khoá ký phải thuộc về người phê duyệt: địa chỉ suy từ khoá (sha3_256(khoá ‖ 0x00)) bằng approvedBy, hoặc là khoá họ từng
  // dùng theo chuỗi. Không cần xét thời điểm: băm của chứng thư do chính địa chỉ đó neo nên chuỗi đã kiểm khoá lúc phê duyệt.
  const past = pastKeys.map((k) => cleanHex(k).toLowerCase());
  const signer = cleanHex(keyHex).toLowerCase();
  if (!keyDerives(keyHex, info.approvedBy) && !past.includes(signer) && council === undefined) return SIGNER_NOT_APPROVER;
  // Chứng thư #key-1 không nói khoá nào đã ký: tài liệu DID của người phê duyệt nay ghi khoá mới, nên thử cả khoá cũ.
  const tries = vm !== null ? [signer] : [signer, ...past.filter((k) => k !== signer)];
  const rs = tries.map((k) => verifyProof(doc, k, { purpose: "assertionMethod", controllerDid: issuer as string }));
  return rs.some((r) => r.ok) ? null : `Chữ ký chứng thư phê duyệt không hợp lệ (${rs[0]!.reason ?? "không rõ"}).`;
}

/** Câu báo lỗi khi khoá ký không thuộc `approvedBy`: là dấu hiệu để thử tiếp cách "approvedBy là hội đồng". */
export const SIGNER_NOT_APPROVER = "Khoá ký chứng thư không thuộc người phê duyệt ghi trên chuỗi.";

/**
 * `approvalDocProblem` có xét trường hợp người phê duyệt là hội đồng (multisig). Chỉ hỏi chuỗi khi khoá ký KHÔNG thuộc `approvedBy`
 * (ví đơn bình thường không tốn thêm lời gọi): đọc thành viên hiện tại qua `getMultisigOwners`.
 *  - "single" (chuỗi trả đúng lỗi "không phải multisig") ⇒ ví đơn, giữ nguyên kết quả cũ (không đạt).
 *  - đọc được thành viên ⇒ đạt khi băm khớp chuỗi + chữ ký đúng theo did:key; người ký không còn trong hội đồng ⇒ vẫn đạt, `formerSigner`.
 *  - không đọc được ⇒ `unread` (bên gọi trả "chưa kiểm được"), không bao giờ đạt.
 */
export async function approvalCheckWithCouncil(
  doc: Record<string, unknown>, addr: string, info: { hash: string; approvedBy: string },
  approverKeyHex: string | undefined, pastKeys: readonly string[],
  views: { getMultisigOwners?(address: string): Promise<string[] | "single" | null> },
): Promise<{ problem: string | null; unread: boolean; formerSigner: boolean }> {
  const problem = approvalDocProblem(doc, addr, info, approverKeyHex, pastKeys);
  if (problem !== SIGNER_NOT_APPROVER || !views.getMultisigOwners) return { problem, unread: false, formerSigner: false };
  const owners = await views.getMultisigOwners(info.approvedBy).catch(() => null);
  if (owners === null) return { problem, unread: true, formerSigner: false };
  if (owners === "single") return { problem, unread: false, formerSigner: false };
  const members = owners.map((o) => normAddress(o));
  const p2 = approvalDocProblem(doc, addr, info, approverKeyHex, pastKeys, members);
  const vm = didKeyOfProof(doc);
  const key = vm !== null ? keyFromDidKey(vm) : approverKeyHex;
  let signer = "";
  try { signer = key ? normAddress(addressFromPublicKeyHex(key)) : ""; } catch { signer = ""; }
  return { problem: p2, unread: false, formerSigner: p2 === null && !members.includes(signer) };
}

/** Khoá có suy ra đúng địa chỉ này không (tài khoản chưa đổi khoá). */
function keyDerives(keyHex: string, address: string): boolean {
  try { return normAddress(addressFromPublicKeyHex(keyHex)) === normAddress(address); } catch { return false; }
}

/** `did:key:…` trong proof của chứng thư tự mang khoá; dạng khác ⇒ null. */
function didKeyOfProof(doc: Record<string, unknown>): string | null {
  const vm = (doc.proof as { verificationMethod?: unknown } | null | undefined)?.verificationMethod;
  return typeof vm === "string" && vm.startsWith("did:key:") ? vm : null;
}

/**
 * Các khoá người phê duyệt từng dùng, để kiểm chứng thư ký trước hoặc sau khi họ đổi khoá. Chỉ hỏi chuỗi khi khoá ký không suy
 * ra địa chỉ của họ; tài khoản chưa đổi khoá thì không thêm lời gọi nào. null = không đọc được chuỗi.
 */
export async function approverPastKeys(
  doc: Record<string, unknown>, approvedBy: string, approverKeyHex: string | undefined,
  views: { getKeyHistory?(address: string): Promise<string[] | { missing: true } | null> },
): Promise<string[] | null> {
  const vm = didKeyOfProof(doc);
  const key = vm !== null ? keyFromDidKey(vm) : approverKeyHex;
  if (!Array.isArray(doc.type) || !key || keyDerives(key, approvedBy) || !views.getKeyHistory) return [];
  const r = await views.getKeyHistory(approvedBy).catch(() => null);
  return r === null ? null : Array.isArray(r) ? r : [];
}

/**
 * Tên, mã đơn vị trong chứng thư phê duyệt, CHỈ khi chứng thư qua hết `approvalDocProblem`; không đạt hoặc không đọc được ⇒ null.
 */
export async function approvedName(
  doc: Record<string, unknown>, addr: string, info: { hash: string; approvedBy: string },
  didKeyOf: (address: string) => Promise<string | null>,
  views: Parameters<typeof approverPastKeys>[3] & Parameters<typeof approvalCheckWithCouncil>[5],
): Promise<ReturnType<typeof approvalNameOf> | null> {
  // Chứng thư ký bằng did:key tự mang khoá: tài liệu DID của người phê duyệt có thể đã ghi khoá mới, hoặc họ không có DID.
  const needsDid = Array.isArray(doc.type) && didKeyOfProof(doc) === null;
  const key = needsDid ? (await didKeyOf(info.approvedBy)) ?? undefined : undefined;
  const past = await approverPastKeys(doc, info.approvedBy, key, views);
  if (!info.hash || !past) return null;
  // Hội đồng ký: người ký đã rời hội đồng vẫn có tên (cảnh báo chỉ hiện ở bộ xác minh); không đọc được thành viên ⇒ không có tên.
  const r = await approvalCheckWithCouncil(doc, addr, info, key, past, views);
  return r.problem === null ? approvalNameOf(doc) : null;
}

/** Khoá (hex thường, không 0x) ở phần tử đầu của tài liệu DID, là khoá ví; không đọc được ⇒ null. */
export function didDocumentKey(document: unknown): string | null {
  const vms = (document as Json | null | undefined)?.verificationMethod;
  return keyFromVerificationMethod(Array.isArray(vms) ? vms[0] : undefined);
}

/**
 * Các rào TRƯỚC khi ký cập nhật hồ sơ DID, trên dữ liệu vừa đọc lại: trả câu báo lỗi hoặc `null` (được ký).
 * Thứ tự: DID còn hoạt động, tài liệu khớp bản neo, đã tải được tài liệu, khoá khớp ví, quyền trên chuỗi chưa đổi.
 * Tài liệu còn ghi khoá cũ thì chỉ được ký khi `walletIsCurrent`: chuỗi xác nhận khoá ví là khoá hiện hành (ví đã đổi khoá).
 */
export function didUpdateGuards(
  fresh: { status: string; integrityOk: boolean | null | undefined; document: unknown },
  walletPubHex: string,
  rec: RoleRecord | null,
  base: Pick<DidProfile, "roleVersion" | "grantedAt" | "grantedBy"> | null,
  walletIsCurrent = false,
): string | null {
  if (fresh.status !== "active") return "DID không còn hoạt động nên không cập nhật được.";
  if (fresh.integrityOk === false) return "Tài liệu DID hiện hành không khớp bản neo trên chuỗi, không cập nhật.";
  const prev = fresh.document;
  if (typeof prev !== "object" || prev === null || Array.isArray(prev)) {
    return "Chưa tải được tài liệu DID hiện hành; thử lại sau.";
  }
  const oldKey = didDocumentKey(prev);
  if (!oldKey || (oldKey !== cleanHex(walletPubHex).toLowerCase() && !walletIsCurrent)) {
    return "Khoá trong tài liệu DID hiện hành khác khoá của ví này, không ký.";
  }
  // `base` null: chỉ thay khoá, giữ nguyên hồ sơ đang có nên không cần đối chiếu quyền.
  if (base && (!rec || rec.version !== base.roleVersion || rec.approvedAt !== base.grantedAt
    || normAddress(rec.approvedBy) !== normAddress(base.grantedBy))) {
    return "Quyền trên chuỗi vừa thay đổi, hãy tải lại trang rồi thử lại.";
  }
  return null;
}

/**
 * Bao lâu nữa thì đối chiếu lại hồ sơ (ms), hoặc false. `checkProfileAgainstChain` trả "unknown" chứ không ném lỗi, mà nút công khai hay
 * trả 429 ngay sau một giao dịch: hỏi lại tối đa 4 lần, cách 5 s, để nhãn "Chưa kiểm được" không nằm đó tới khi tải lại trang.
 */
export const profileRecheckMs = (c: ProfileCheck | undefined, asked: number): number | false =>
  c?.grantedBy === "unknown" && asked < 5 ? 5000 : false;

/** Đối chiếu từng trường quyền của hồ sơ với chuỗi. Chuỗi lỗi ⇒ unknown, không bao giờ match. */
export async function checkProfileAgainstChain(
  profile: Partial<DidProfile>,
  address: string,
  viewFn?: ViewFn,
): Promise<ProfileCheck> {
  const unknown: ProfileCheck = { role: "unknown", grantedBy: "unknown", grantedAt: "unknown", roleVersion: "unknown" };
  try {
    const addr = normAddress(address);
    const record = await readRoleRecord(addr, viewFn);
    if (!record) return { role: "mismatch", grantedBy: "mismatch", grantedAt: "mismatch", roleVersion: "mismatch" };
    const eq = (ok: boolean): CheckState => (ok ? "match" : "mismatch");
    let role: CheckState = "unknown";
    if (profile.role === "admin" || profile.role === "issuer") {
      const id = await readIdentity(addr, viewFn);
      role = eq(profile.role === "admin" ? id.adminActive : id.issuerActive);
    } else {
      role = "mismatch";
    }
    return {
      role,
      grantedBy: eq(normAddress(profile.grantedBy) === record.approvedBy),
      grantedAt: eq(profile.grantedAt === record.approvedAt),
      roleVersion: eq(profile.roleVersion === record.version),
    };
  } catch {
    return unknown;
  }
}
