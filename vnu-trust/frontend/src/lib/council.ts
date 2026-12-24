/**
 * Hội đồng gốc (multisig `0x1::multisig_account`) — phần THUẦN: mẫu đề xuất, giải mã đề xuất đang chờ, đếm phiếu,
 * và tuyến dịch vụ phải gọi sau khi thực thi. Không gọi chuỗi, không dùng `import.meta.env` (chạy được dưới tsx);
 * địa chỉ gói được truyền vào (`contract`). Phần gọi chuỗi ở `councilChain.ts`.
 *
 * Một quyết định = `create_transaction` (người tạo tự tính 1 phiếu) + các `approve_transaction` + một giao dịch THỰC THI
 * `multisig_payload` mang ĐÚNG payload của đề xuất (giải từ hàng đợi, không dựng lại). Dịch vụ chỉ nhận txHash của
 * giao dịch thực thi (docs/THIET-KE-V3.md mục 2, 9).
 */
import { decodeMultisigPayload, normalizeAddress } from "./bcs";
import { maskLabel, reasonLabel } from "./constants";
import { approvalNameOf } from "./approvalVc";
import { sha3_256Hex } from "./wallet";

export class FormError extends Error {}

// ---------- Bảng lời gọi hội đồng được phép dùng ----------

export type CallKind = "admin" | "issuer" | "did" | "batch" | "window" | "root";
type Fmt = "address" | "reason" | "mask" | "time" | "hash" | "cid" | "number" | "list";
/** `zero`: chữ hiển thị khi giá trị thời gian là 0 (mỗi hàm hiểu 0 một kiểu). */
interface ArgSpec { name: string; fmt: Fmt; zero?: string }
export interface Service { path: string; body: (txHash: string) => Record<string, unknown> }
/** Thông tin phụ chỉ có ở trình duyệt người thực thi, không nằm trên chuỗi (mã văn bằng ↔ chỉ số trạng thái). */
export interface ServiceHint { vcIds?: string[] }
interface CallDef {
  label: string;
  kind: CallKind;
  args: ArgSpec[];
  /** Tuyến dịch vụ ghi chỉ mục sau khi thực thi; null = không có tuyến (chuỗi là nguồn sự thật). */
  service: (args: unknown[], hint: ServiceHint) => Service | null;
}

const A = (name: string, fmt: Fmt, zero?: string): ArgSpec => ({ name, fmt, ...(zero ? { zero } : {}) });
const reasonAt = (a: unknown[], i: number) => Number(a[i]);
const statusRoute = (path: string, st: string, ri: number) => (a: unknown[]): Service => ({
  path: path.replace("{0}", String(a[0])),
  body: (txHash) => ({ status: st, reasonCode: reasonAt(a, ri), txHash }),
});

/** Khoá = `module::hàm` (cùng khoá với ENTRY_PARAMS ở bcs.ts: số và kiểu đối số khớp, có ca kiểm). */
export const CALLS: Record<string, CallDef> = {
  "authority::grant_admin": {
    label: "Cấp quyền quản trị viên", kind: "admin", args: [A("Địa chỉ", "address")],
    service: (a) => ({ path: "/admin/authority/admins", body: (txHash) => ({ address: a[0], txHash }) }),
  },
  "authority::suspend_admin": {
    label: "Tạm ngưng quản trị viên", kind: "admin", args: [A("Địa chỉ", "address"), A("Lý do", "reason")],
    service: statusRoute("/admin/authority/admins/{0}/status", "suspended", 1),
  },
  "authority::reactivate_admin": {
    label: "Kích hoạt lại quản trị viên", kind: "admin", args: [A("Địa chỉ", "address"), A("Lý do", "reason")],
    service: statusRoute("/admin/authority/admins/{0}/status", "active", 1),
  },
  "authority::revoke_admin": {
    label: "Thu hồi quyền quản trị viên", kind: "admin", args: [A("Địa chỉ", "address"), A("Lý do", "reason")],
    service: statusRoute("/admin/authority/admins/{0}/status", "revoked", 1),
  },
  "authority::approve_issuer": {
    label: "Phê duyệt đơn vị cấp bằng có quyền uỷ quyền", kind: "issuer",
    args: [A("Đơn vị cấp", "address"), A("Loại văn bằng", "mask"), A("Chứng thư uỷ quyền (CID)", "cid"),
      A("Băm chứng thư", "hash"), A("Hết hạn", "time", "không hết hạn")],
    service: (a) => ({
      path: "/admin/authority/issuers",
      body: (txHash) => ({ address: a[0], vcTypeMask: Number(a[1]), expiresAt: Number(a[4]), txHash }),
    }),
  },
  "authority::propose_root": {
    label: "Đề cử quản trị gốc mới", kind: "root", args: [A("Địa chỉ được đề cử", "address")],
    service: (a) => ({ path: "/admin/authority/root/propose", body: (txHash) => ({ address: a[0], txHash }) }),
  },
  "authority::cancel_root_transfer": {
    label: "Huỷ đề cử quản trị gốc", kind: "root", args: [],
    service: () => ({ path: "/admin/authority/root/cancel", body: (txHash) => ({ txHash }) }),
  },
  "authority::accept_root": {
    label: "Nhận quyền quản trị gốc", kind: "root", args: [],
    service: () => ({ path: "/authority/root/accept", body: (txHash) => ({ txHash }) }),
  },
  "authority::revoke_did": {
    label: "Thu hồi DID", kind: "did", args: [A("Địa chỉ", "address"), A("Lý do", "reason")],
    service: statusRoute("/admin/dids/{0}/status", "revoked", 1),
  },
  "vc_anchor::revoke_root": {
    label: "Thu hồi cả lô văn bằng", kind: "batch", args: [A("Gốc Merkle của lô", "hash"), A("Lý do", "reason")],
    service: (a) => ({
      path: `/admin/batches/${String(a[0])}/revoke`,
      body: (txHash) => ({ reasonCode: reasonAt(a, 1), txHash }),
    }),
  },
  "status_list::revoke_one": {
    label: "Thu hồi một văn bằng của đơn vị khác", kind: "batch",
    args: [A("Đơn vị cấp", "address"), A("Chỉ số văn bằng", "number"), A("Lý do", "reason")],
    // Chuỗi chỉ biết (đơn vị, chỉ số); tuyến dịch vụ theo mã văn bằng nên cần người thực thi cung cấp (hint).
    service: (a, h) => {
      const id = h.vcIds?.[0];
      return h.vcIds?.length === 1 && id
        ? { path: `/admin/credentials/${encodeURIComponent(id)}/revoke`, body: (txHash) => ({ reasonCode: reasonAt(a, 2), txHash }) }
        : null;
    },
  },
  "status_list::revoke_many": {
    label: "Thu hồi nhiều văn bằng của đơn vị khác", kind: "batch",
    args: [A("Đơn vị cấp", "address"), A("Các chỉ số văn bằng", "list"), A("Lý do", "reason")],
    service: (a, h) => (h.vcIds && h.vcIds.length > 0
      ? { path: "/admin/credentials/batch", body: (txHash) => ({ action: "revoke", vcIds: h.vcIds, reasonCode: reasonAt(a, 2), txHash }) }
      : null),
  },
  "trust_window::add_window": {
    label: "Mở cửa sổ bất tín nhiệm (từ quá khứ)", kind: "window",
    args: [A("Đơn vị cấp", "address"), A("Từ", "time", "bây giờ"), A("Đến", "time", "chưa đóng"), A("Lý do", "reason")],
    service: () => null,
  },
  "trust_window::close_window": {
    label: "Đóng cửa sổ bất tín nhiệm", kind: "window",
    args: [A("Đơn vị cấp", "address"), A("Số thứ tự cửa sổ", "number"), A("Đóng lúc", "time")],
    service: () => null,
  },
  "trust_window::link_successor": {
    label: "Liên kết đơn vị kế nhiệm (ghi đè)", kind: "window",
    args: [A("Đơn vị cũ", "address"), A("Đơn vị kế nhiệm", "address")],
    service: () => null,
  },
};

export const fullFn = (contract: string, short: string): string => `${contract}::${short}`;

/** Tuyến dịch vụ cho một lời gọi đã nhận diện; null = không có (hoặc thiếu thông tin phụ). */
export function serviceFor(short: string, args: unknown[], hint: ServiceHint = {}): Service | null {
  return CALLS[short]?.service(args, hint) ?? null;
}

// ---------- Hiển thị đối số ----------

export const hexText = (hex: string): string => {
  try {
    const c = hex.replace(/^0x/i, "");
    const b = new Uint8Array(c.length / 2);
    for (let i = 0; i < b.length; i++) b[i] = parseInt(c.slice(i * 2, i * 2 + 2), 16);
    return new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch { return hex; }
};

const fmtArg = (s: ArgSpec, v: unknown): string => {
  switch (s.fmt) {
    case "reason": return `${reasonLabel(Number(v))} (mã ${String(v)})`;
    case "mask": return `${maskLabel(Number(v))} (${String(v)})`;
    case "time": return Number(v) === 0 && s.zero ? s.zero : new Date(Number(v) * 1000).toLocaleString("vi-VN");
    case "cid": return hexText(String(v));
    case "list": return Array.isArray(v) ? v.join(", ") : String(v);
    default: return String(v);
  }
};

export interface ArgRow { name: string; value: string; mono: boolean }

/** Đối số dễ đọc của một lời gọi (đã nhận diện). */
export function describeCall(short: string, args: unknown[]): { label: string; rows: ArgRow[] } {
  const def = CALLS[short];
  if (!def) return { label: short, rows: [] };
  return {
    label: def.label,
    rows: def.args.map((s, i) => ({
      name: s.name, value: fmtArg(s, args[i]),
      mono: s.fmt === "address" || s.fmt === "hash",
    })),
  };
}

// ---------- Nhận diện đề xuất đang chờ ----------

export type Recognized =
  | { ok: true; short: string; fn: string; args: unknown[] }
  | { ok: false; why: string };

/**
 * Giải payload của một đề xuất. Chỉ nhận hàm của GÓI NÀY có trong bảng CALLS: hàm lạ, địa chỉ gói lạ, payload hỏng
 * hay đề xuất chỉ có băm (không có payload) đều ra "không nhận diện được" và KHÔNG được thực thi từ giao diện.
 */
export function recognize(payloadHex: string | null, contract: string): Recognized {
  if (!payloadHex) return { ok: false, why: "Đề xuất không kèm nội dung (chỉ có băm)" };
  let d: { fn: string; args: unknown[] };
  try { d = decodeMultisigPayload(payloadHex); } catch (e) { return { ok: false, why: (e as Error).message }; }
  const [addr, mod, name, ...rest] = d.fn.split("::");
  if (!addr || !mod || !name || rest.length) return { ok: false, why: "Tên hàm không hợp lệ" };
  let same = false;
  try { same = normalizeAddress(addr) === normalizeAddress(contract); } catch { same = false; }
  if (!same) return { ok: false, why: "Hàm không thuộc gói hợp đồng của hệ thống này" };
  const short = `${mod}::${name}`;
  if (!CALLS[short]) return { ok: false, why: `Hàm ${short} không nằm trong các việc Hội đồng làm ở giao diện` };
  return { ok: true, short, fn: d.fn, args: d.args };
}

// ---------- Hàng đợi ----------

export const STALE_SECONDS = 7 * 24 * 3600;

export interface QueueItem {
  seq: number;
  creator: string;
  createdAt: number;
  yes: string[];
  no: string[];
  payloadHex: string | null;
  rec: Recognized;
}

/** Số đề xuất đang chờ phải đúng bằng next − 1 − last_resolved; lệch thì không đoán số thứ tự. */
export function assertQueueConsistent(count: number, lastResolved: number, next: number): void {
  if (next - 1 - lastResolved !== count) {
    throw new Error("Hàng đợi đề xuất không khớp số thứ tự trên chuỗi — không hiển thị để tránh bỏ phiếu nhầm đề xuất");
  }
}

/** `raw` = phần tử đầu của kết quả view `get_pending_transactions` (mảng MultisigTransaction); số thứ tự = last_resolved + 1 + vị trí. */
export function parseQueue(raw: unknown, lastResolved: number, contract: string): QueueItem[] {
  const bad = () => new Error("Hàng đợi đề xuất trả về không đúng dạng");
  if (!Array.isArray(raw)) throw bad();
  return raw.map((x, i) => {
    const o = x as Record<string, unknown> | null;
    if (!o || typeof o !== "object") throw bad();
    const votes = (o.votes as { data?: unknown } | undefined)?.data;
    const payloadVec = (o.payload as { vec?: unknown } | undefined)?.vec;
    if (!Array.isArray(votes) || !Array.isArray(payloadVec)) throw bad();
    const yes: string[] = [];
    const no: string[] = [];
    for (const v of votes as { key?: unknown; value?: unknown }[]) {
      try { (v.value === true ? yes : no).push(normalizeAddress(v.key)); } catch { throw bad(); }
    }
    let creator: string;
    try { creator = normalizeAddress(o.creator); } catch { throw bad(); }
    const payloadHex = typeof payloadVec[0] === "string" ? payloadVec[0] : null;
    return {
      seq: lastResolved + 1 + i, creator, createdAt: Number(o.creation_time_secs), yes, no, payloadHex,
      rec: recognize(payloadHex, contract),
    };
  });
}

export interface Voting {
  yes: number;
  no: number;
  /** Số phiếu thuận còn thiếu so với ngưỡng (chưa tính phiếu của chính người thực thi). */
  missing: number;
  myVote: boolean | null;
  isHead: boolean;
  /** Đủ phiếu thuận nếu người xem (là thành viên) thực thi: người thực thi tự bỏ một phiếu thuận (THIET-KE-V3 mục 9). */
  readyForMe: boolean;
  canApprove: boolean;
  canReject: boolean;
  canExecute: boolean;
  rejected: boolean;
  stale: boolean;
}

/**
 * Trạng thái bỏ phiếu. Chuỗi thực thi theo thứ tự: chỉ đề xuất ĐẦU HÀNG (last_resolved + 1) thực thi được.
 * `me` = địa chỉ người xem nếu là thành viên, null nếu không. Hàm lạ/không giải được ⇒ canExecute luôn false.
 */
export function votingOf(item: QueueItem, threshold: number, me: string | null, isHead: boolean, nowSec: number): Voting {
  const myVote = me ? (item.yes.includes(me) ? true : item.no.includes(me) ? false : null) : null;
  const effectiveYes = item.yes.length + (me && myVote !== true ? 1 : 0);
  const readyForMe = effectiveYes >= threshold;
  return {
    yes: item.yes.length, no: item.no.length,
    missing: Math.max(0, threshold - item.yes.length),
    myVote, isHead, readyForMe,
    // Đề xuất không nhận diện được thì không bỏ thuận (chỉ được chống).
    canApprove: me !== null && myVote !== true && item.rec.ok,
    canReject: me !== null && myVote !== false,
    canExecute: me !== null && isHead && item.rec.ok && readyForMe,
    rejected: item.no.length >= threshold,
    stale: nowSec - item.createdAt > STALE_SECONDS,
  };
}

export const missingText = (missing: number): string => (missing === 0 ? "đủ phiếu" : `thiếu ${missing} phiếu`);

/**
 * Đối chiếu chứng thư uỷ quyền (tải từ CID) với đối số đề xuất `approve_issuer` [địa chỉ, mặt nạ, CID, băm, hết hạn]:
 * thành viên bỏ phiếu theo ĐỐI SỐ, nên chứng thư hiển thị cho họ phải đúng là thứ chuỗi sẽ neo (băm) và nói đúng cùng đơn vị,
 * loại văn bằng, hạn. Lệch bất kỳ điều nào ⇒ không cho thuận/thực thi.
 */
export function checkApprovalProposal(
  doc: unknown, args: unknown[],
): { ok: true; name?: string; code?: string } | { ok: false; why: string } {
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) return { ok: false, why: "Không có chứng thư uỷ quyền hợp lệ để đối chiếu" };
  const d = doc as Record<string, unknown>;
  let hash = "";
  try { hash = sha3_256Hex(d).toLowerCase(); } catch { return { ok: false, why: "Không băm được chứng thư uỷ quyền" }; }
  if (hash !== String(args[3] ?? "").toLowerCase()) return { ok: false, why: "Băm chứng thư không khớp băm trong đề xuất" };
  const cs = d.credentialSubject;
  if (typeof cs !== "object" || cs === null || Array.isArray(cs)) return { ok: false, why: "Chứng thư không có thông tin đơn vị (credentialSubject)" };
  const s = cs as Record<string, unknown>;
  let same = false;
  try { same = normalizeAddress(s.address) === normalizeAddress(args[0]); } catch { same = false; }
  if (!same) return { ok: false, why: "Địa chỉ đơn vị trong chứng thư khác địa chỉ trong đề xuất" };
  const num = (v: unknown): bigint | null => {
    if (typeof v === "number") return Number.isInteger(v) && v >= 0 ? BigInt(v) : null;
    return typeof v === "string" && /^\d{1,20}$/.test(v) ? BigInt(v) : null;
  };
  const mask = num(s.vcTypeMask);
  if (mask === null || mask !== num(args[1])) return { ok: false, why: "Loại văn bằng trong chứng thư khác đề xuất" };
  const exp = num(s.expiresAt);
  if (exp === null || exp !== num(args[4])) return { ok: false, why: "Hạn trong chứng thư khác đề xuất" };
  return { ok: true, ...approvalNameOf(d) };
}

// ---------- Mẫu đề xuất (biểu mẫu → lời gọi) ----------

export type FieldKind = "address" | "reason" | "hash" | "text" | "indices" | "datetime" | "mask" | "number";
export interface FieldDef { name: string; label: string; kind: FieldKind; required?: boolean; hint?: string }

export interface BuildCtx {
  /** Giờ hiện tại (giây Unix). */
  now: number;
  /** Dựng + ký + ghim chứng thư uỷ quyền, trả CID và băm (cần ví và dịch vụ nên do giao diện cung cấp). */
  approval?: (i: { address: string; mask: number; expiresAt: number; name: string; code: string }) => Promise<{ cid: string; hash: string }>;
}

export interface Proposal {
  /** `module::hàm` (ghép với địa chỉ gói bằng `fullFn`). */
  fn: string;
  args: unknown[];
  label: string;
  kind: CallKind;
  /** Tuyến dịch vụ sau khi thực thi; null = không có tuyến hoặc cần thông tin phụ lúc thực thi. */
  service: Service | null;
}

export interface TemplateDef {
  key: string;
  label: string;
  hint?: string;
  kind: CallKind;
  fields: FieldDef[];
  build: (v: Record<string, string>, ctx: BuildCtx) => Promise<Proposal> | Proposal;
}

const SKEW = 30;

const addr = (s: string | undefined, label: string): string => {
  try { return normalizeAddress((s ?? "").trim()); } catch { throw new FormError(`${label}: địa chỉ không hợp lệ`); }
};
const reasonOf = (s: string | undefined): number => {
  const n = Number(s);
  if (s === undefined || s === "" || !Number.isInteger(n) || n < 0 || n > 8) throw new FormError("Hãy chọn lý do");
  return n;
};
const timeOf = (s: string | undefined, label: string): number => {
  const t = Math.floor(new Date(s ?? "").getTime() / 1000);
  if (!Number.isFinite(t)) throw new FormError(`${label}: ngày giờ không hợp lệ`);
  return t;
};
const u64Of = (s: string | undefined, label: string): string => {
  const t = (s ?? "").trim();
  if (!/^\d{1,18}$/.test(t)) throw new FormError(`${label}: phải là số nguyên không âm`);
  return String(BigInt(t));
};
const utf8Hex = (s: string): string =>
  "0x" + Array.from(new TextEncoder().encode(s), (b) => b.toString(16).padStart(2, "0")).join("");

const make = (short: string, args: unknown[]): Proposal => {
  const def = CALLS[short]!;
  return { fn: short, args, label: def.label, kind: def.kind, service: def.service(args, {}) };
};

/** Chỉ số văn bằng: số nguyên, tách bằng dấu cách/phẩy/xuống dòng; sắp tăng, bỏ trùng (hợp đồng đòi tăng nghiêm ngặt, ≤ 1024). */
export function parseIndices(s: string | undefined): string[] {
  const parts = (s ?? "").split(/[\s,;]+/).filter(Boolean);
  if (parts.length === 0) throw new FormError("Chưa nhập chỉ số văn bằng");
  const nums = new Set<bigint>();
  for (const p of parts) {
    if (!/^\d{1,18}$/.test(p)) throw new FormError(`Chỉ số không hợp lệ: ${p}`);
    nums.add(BigInt(p));
  }
  if (nums.size > 1024) throw new FormError("Tối đa 1024 chỉ số mỗi đề xuất");
  return [...nums].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).map(String);
}

const F = {
  address: (name: string, label: string): FieldDef => ({ name, label, kind: "address", required: true }),
  reason: (): FieldDef => ({ name: "reason", label: "Lý do (ghi mã lên chuỗi)", kind: "reason", required: true }),
};

export const TEMPLATES: TemplateDef[] = [
  {
    key: "grant_admin", label: "Cấp quyền quản trị viên", kind: "admin",
    hint: "Địa chỉ phải đã có DID hoạt động và không đang là đơn vị cấp bằng.",
    fields: [F.address("address", "Địa chỉ ví")],
    build: (v) => make("authority::grant_admin", [addr(v.address, "Địa chỉ")]),
  },
  {
    key: "suspend_admin", label: "Tạm ngưng quản trị viên", kind: "admin",
    fields: [F.address("address", "Địa chỉ quản trị viên"), F.reason()],
    build: (v) => make("authority::suspend_admin", [addr(v.address, "Địa chỉ"), reasonOf(v.reason)]),
  },
  {
    key: "reactivate_admin", label: "Kích hoạt lại quản trị viên", kind: "admin",
    fields: [F.address("address", "Địa chỉ quản trị viên"), F.reason()],
    build: (v) => make("authority::reactivate_admin", [addr(v.address, "Địa chỉ"), reasonOf(v.reason)]),
  },
  {
    key: "revoke_admin", label: "Thu hồi quyền quản trị viên", kind: "admin",
    fields: [F.address("address", "Địa chỉ quản trị viên"), F.reason()],
    build: (v) => make("authority::revoke_admin", [addr(v.address, "Địa chỉ"), reasonOf(v.reason)]),
  },
  {
    key: "approve_issuer", label: "Phê duyệt đơn vị cấp có quyền uỷ quyền", kind: "issuer",
    hint: "Bit uỷ quyền (32) cho phép đơn vị tự phong đơn vị con, nên chỉ Hội đồng giao được.",
    fields: [
      F.address("address", "Địa chỉ ví đơn vị"),
      { name: "name", label: "Tên đơn vị", kind: "text", required: true },
      { name: "code", label: "Mã đơn vị (tuỳ chọn)", kind: "text" },
      { name: "mask", label: "Loại văn bằng được cấp", kind: "mask", required: true },
      { name: "expires", label: "Hết hạn (để trống = không hết hạn)", kind: "datetime" },
    ],
    build: async (v, ctx) => {
      const address = addr(v.address, "Địa chỉ");
      const mask = Number(v.mask);
      if (!Number.isInteger(mask) || mask < 1 || mask > 63) throw new FormError("Loại văn bằng: phải trong khoảng 1..63");
      if ((mask & 32) === 0) throw new FormError("Mẫu này dành cho phê duyệt CÓ quyền uỷ quyền (bit 32)");
      const name = (v.name ?? "").trim();
      const unitCode = (v.code ?? "").trim();
      if (name.length < 1 || name.length > 120) throw new FormError("Tên đơn vị: 1..120 ký tự");
      if (unitCode.length > 40) throw new FormError("Mã đơn vị: tối đa 40 ký tự");
      const expiresAt = (v.expires ?? "") === "" ? 0 : timeOf(v.expires, "Hết hạn");
      if (expiresAt !== 0 && expiresAt <= ctx.now) throw new FormError("Thời điểm hết hạn phải ở tương lai");
      if (!ctx.approval) throw new FormError("Thiếu bước dựng chứng thư uỷ quyền");
      const { cid, hash } = await ctx.approval({ address, mask, expiresAt, name, code: unitCode });
      return make("authority::approve_issuer", [address, String(mask), utf8Hex(cid), hash.toLowerCase(), String(expiresAt)]);
    },
  },
  {
    key: "revoke_did", label: "Thu hồi DID", kind: "did",
    hint: "Thu hồi DID là vĩnh viễn; địa chỉ mất mọi vai trò.",
    fields: [F.address("address", "Địa chỉ chủ DID"), F.reason()],
    build: (v) => make("authority::revoke_did", [addr(v.address, "Địa chỉ"), reasonOf(v.reason)]),
  },
  {
    key: "revoke_root", label: "Thu hồi cả lô văn bằng", kind: "batch",
    hint: "Gốc Merkle của lô (0x + 64 ký tự hex). Thu hồi cả lô là một giao dịch.",
    fields: [{ name: "root", label: "Gốc Merkle của lô", kind: "hash", required: true }, F.reason()],
    build: (v) => {
      const root = (v.root ?? "").trim().toLowerCase();
      if (!/^0x[0-9a-f]{64}$/.test(root)) throw new FormError("Gốc Merkle: phải là 0x + 64 ký tự hex");
      return make("vc_anchor::revoke_root", [root, reasonOf(v.reason)]);
    },
  },
  {
    key: "revoke_status", label: "Thu hồi văn bằng của đơn vị khác", kind: "batch",
    hint: "Một chỉ số dùng revoke_one, nhiều chỉ số dùng revoke_many. Mã văn bằng (để cập nhật chỉ mục) nhập lúc thực thi.",
    fields: [
      F.address("issuer", "Đơn vị cấp"),
      { name: "indices", label: "Chỉ số văn bằng (cách nhau bằng dấu cách, phẩy hoặc xuống dòng)", kind: "indices", required: true },
      F.reason(),
    ],
    build: (v) => {
      const issuer = addr(v.issuer, "Đơn vị cấp");
      const idx = parseIndices(v.indices);
      const rc = reasonOf(v.reason);
      return idx.length === 1
        ? make("status_list::revoke_one", [issuer, idx[0], rc])
        : make("status_list::revoke_many", [issuer, idx, rc]);
    },
  },
  {
    key: "close_window", label: "Đóng cửa sổ bất tín nhiệm", kind: "window",
    fields: [
      F.address("issuer", "Đơn vị cấp"),
      { name: "index", label: "Số thứ tự cửa sổ (từ 0)", kind: "number", required: true },
      { name: "to", label: "Đóng lúc (để trống = bây giờ)", kind: "datetime" },
    ],
    build: (v, ctx) => make("trust_window::close_window", [
      addr(v.issuer, "Đơn vị cấp"), u64Of(v.index, "Số thứ tự"),
      String((v.to ?? "") === "" ? ctx.now - SKEW : timeOf(v.to, "Đóng lúc")),
    ]),
  },
  {
    key: "add_window", label: "Mở cửa sổ bất tín nhiệm từ quá khứ", kind: "window",
    hint: "Quản trị viên chỉ mở từ bây giờ; lùi về quá khứ là việc của Hội đồng.",
    fields: [
      F.address("issuer", "Đơn vị cấp"),
      { name: "from", label: "Từ (quá khứ)", kind: "datetime", required: true },
      { name: "to", label: "Đến (để trống = chưa đóng)", kind: "datetime" },
      F.reason(),
    ],
    build: (v, ctx) => {
      const from = timeOf(v.from, "Từ");
      if (from > ctx.now) throw new FormError("Từ: không được ở tương lai");
      const to = (v.to ?? "") === "" ? 0 : timeOf(v.to, "Đến");
      if (to !== 0 && to <= from) throw new FormError("Đến: phải sau thời điểm bắt đầu");
      return make("trust_window::add_window", [addr(v.issuer, "Đơn vị cấp"), String(from), String(to), reasonOf(v.reason)]);
    },
  },
  {
    key: "link_successor", label: "Liên kết đơn vị kế nhiệm (ghi đè)", kind: "window",
    hint: "Ghi đè được kế nhiệm đã có; quản trị viên không ghi đè được.",
    fields: [F.address("old", "Đơn vị cũ"), F.address("successor", "Đơn vị kế nhiệm")],
    build: (v) => make("trust_window::link_successor", [addr(v.old, "Đơn vị cũ"), addr(v.successor, "Đơn vị kế nhiệm")]),
  },
  {
    key: "propose_root", label: "Đề cử quản trị gốc mới", kind: "root",
    hint: "Thường là địa chỉ multisig mới (Hội đồng mới). Chưa đổi cho tới khi bên đó ký nhận.",
    fields: [F.address("address", "Địa chỉ được đề cử")],
    build: (v) => make("authority::propose_root", [addr(v.address, "Địa chỉ")]),
  },
  {
    key: "cancel_root_transfer", label: "Huỷ đề cử quản trị gốc", kind: "root", fields: [],
    build: () => make("authority::cancel_root_transfer", []),
  },
  {
    key: "accept_root", label: "Nhận quyền quản trị gốc", kind: "root",
    hint: "Do Hội đồng MỚI (đang được đề cử) tự đề xuất và thực thi.",
    fields: [],
    build: () => make("authority::accept_root", []),
  },
];

export const templateOf = (key: string): TemplateDef | undefined => TEMPLATES.find((t) => t.key === key);

const ALIAS: Record<string, string> = { revoke_one: "revoke_status", revoke_many: "revoke_status" };

/**
 * Liên kết sâu từ trang khác: `/council?action=<mẫu>&args=<JSON>`. `args` là mảng giá trị chuỗi theo THỨ TỰ ô của mẫu,
 * hoặc đối tượng theo tên ô. Mẫu lạ ⇒ null (không điền); JSON hỏng ⇒ chọn mẫu nhưng không điền ô nào.
 */
export function parsePrefill(search: string): { key: string; values: Record<string, string> } | null {
  const p = new URLSearchParams(search);
  const raw = p.get("action");
  if (!raw) return null;
  const t = templateOf(ALIAS[raw] ?? raw);
  if (!t) return null;
  const values: Record<string, string> = {};
  const argsRaw = p.get("args");
  if (argsRaw) {
    let parsed: unknown;
    try { parsed = JSON.parse(argsRaw); } catch { return { key: t.key, values }; }
    if (Array.isArray(parsed)) {
      t.fields.forEach((f, i) => { const x = parsed[i]; if (x !== undefined && x !== null) values[f.name] = String(x); });
    } else if (parsed && typeof parsed === "object") {
      for (const f of t.fields) {
        const x = (parsed as Record<string, unknown>)[f.name];
        if (x !== undefined && x !== null) values[f.name] = String(x);
      }
    }
  }
  return { key: t.key, values };
}
