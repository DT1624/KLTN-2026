// ChainViews GIẢ CÓ TRẠNG THÁI cho gói v3 (verifier_view::get_verify_bundle_multi + get_batch_status), dùng chung các bộ verify-*.
// Có trạng thái: một "thế giới" gồm lô (khoảng chỉ số + bit thu hồi/tạm ngưng theo chỉ số tuyệt đối), đơn vị cấp, người giữ.
// Mọi lời gọi được ĐẾM (calls) để kiểm số lời gọi; giới hạn của hợp đồng được áp như thật: > 16 gốc mỗi gói gọn, > 64 gốc mỗi
// lời gọi trạng thái ⇒ chuỗi abort 4005 ⇒ giao diện nhận null.
//
// Bit MSB-first: lát bit của lô có ceil(count/8) byte, bit j (0x80 >> (j & 7) của byte j >> 3) = chỉ số start + j.
import type { BatchStatus, ChainViews, IssuerBundleInfo, RootBundle, VerifyBundleMulti } from "../../src/lib/verify";

export const ZERO = "0x0";
const norm = (a: string) => "0x" + a.toLowerCase().replace(/^0x/, "").padStart(64, "0");
export const rootKeyOf = (r: string) => "0x" + r.toLowerCase().replace(/^0x/, "");

export interface FakeBatch {
  exists: boolean; issuer: string; vcType: number; start: number; count: number; anchoredAt: number;
  revoked: boolean; revokedAt: number; held: boolean; heldBy: string; heldAt: number; heldReason: number;
  /** Chỉ số TUYỆT ĐỐI đã thu hồi / tạm ngưng trong lô. */
  revokedIdx: Set<number>; suspendedIdx: Set<number>;
  /** Cửa sổ bất tín nhiệm tại thời điểm neo: false = nằm trong cửa sổ. */
  validAtAnchor: boolean;
  /** Khoá đơn vị cấp lúc neo: có lịch sử đổi khoá? trạng thái 0/1/2? khoá (hex 0x) */
  keyHasHistory: boolean; keyStatus: 0 | 1 | 2; key: string;
  /** Hỏng có chủ ý: lát bit sai độ dài. */
  badBitsLen?: boolean;
}
export interface FakeIssuer {
  didActive: boolean; roleExists: boolean; active: boolean; roleStatus: number; vcTypeMask: number; expiresAt: number;
  approvedBy: string; parent: string; delegationCid: string | null; delegationHash: string; windowCount: number; successor: string;
}
export interface FakeWorld {
  batches: Map<string, FakeBatch>;
  issuers: Map<string, FakeIssuer>;
  /** Địa chỉ người giữ có DID hoạt động (mặc định: mọi địa chỉ). */
  holderActive?: (addr: string) => boolean;
  /** Khoá xác thực hiện hành của người giữ; mặc định = địa chỉ (chưa đổi khoá). */
  holderAuth?: (addr: string) => string;
  /** Cho lời gọi thứ n (1-based) của từng hàm trả null (chuỗi không trả lời). */
  nullCall?: { getBundleMulti?: (n: number) => boolean; getBatchStatus?: (n: number) => boolean };
  /** Ghi đè phần trả về của gói gọn (hỏng có chủ ý): bỏ bớt/ thêm phần tử roots. */
  bundleRootsTransform?: (roots: RootBundle[]) => RootBundle[];
  batchTransform?: (b: BatchStatus[]) => BatchStatus[];
  calls: Array<{ fn: string; args: unknown[] }>;
  /** Hàm tuỳ chọn khác của ChainViews (getApprovalDoc, getDidKey, getSuccessor, getKeyHistory, getIdentity…). */
  extra?: Partial<ChainViews>;
}

export const newBatch = (o: Partial<FakeBatch> & { issuer: string }): FakeBatch => ({
  exists: true, vcType: 1, start: 0, count: 1, anchoredAt: 1_700_000_000, revoked: false, revokedAt: 0, held: false, heldBy: ZERO,
  heldAt: 0, heldReason: 0, revokedIdx: new Set(), suspendedIdx: new Set(), validAtAnchor: true,
  keyHasHistory: false, keyStatus: 1, key: "0x", ...o,
});
export const newIssuer = (o: Partial<FakeIssuer> = {}): FakeIssuer => ({
  didActive: true, roleExists: true, active: true, roleStatus: 1, vcTypeMask: 31, expiresAt: 0, approvedBy: ZERO, parent: ZERO,
  delegationCid: "", delegationHash: "", windowCount: 0, successor: "", ...o,
});
export const newWorld = (): FakeWorld => ({ batches: new Map(), issuers: new Map(), calls: [] });

const bitsOf = (b: FakeBatch, set: Set<number>): Uint8Array => {
  const n = Math.ceil(b.count / 8) + (b.badBitsLen ? 1 : 0);
  const out = new Uint8Array(n);
  for (const i of set) {
    const j = i - b.start;
    if (j >= 0 && j < b.count) out[j >> 3]! |= 0x80 >> (j & 7);
  }
  return out;
};

const toStatus = (b: FakeBatch | undefined): BatchStatus => {
  if (!b || !b.exists) {
    return { exists: false, issuer: ZERO, vcType: 0, start: 0, count: 0, anchoredAt: 0, revoked: false, revokedAt: 0, revokedBy: ZERO,
      reasonCode: 0, held: false, heldBy: ZERO, heldAt: 0, heldReason: 0, revokedBits: new Uint8Array(0), suspendedBits: new Uint8Array(0) };
  }
  return { exists: true, issuer: b.issuer, vcType: b.vcType, start: b.start, count: b.count, anchoredAt: b.anchoredAt,
    revoked: b.revoked, revokedAt: b.revokedAt, revokedBy: ZERO, reasonCode: 0, held: b.held, heldBy: b.heldBy, heldAt: b.heldAt,
    heldReason: b.heldReason, revokedBits: bitsOf(b, b.revokedIdx), suspendedBits: bitsOf(b, b.suspendedIdx) };
};

/** Số lời gọi đã ghi theo tên hàm. */
export const countCalls = (w: FakeWorld) => {
  const m: Record<string, number> = {};
  for (const c of w.calls) m[c.fn] = (m[c.fn] ?? 0) + 1;
  return m;
};

export function fakeViews(w: FakeWorld): ChainViews {
  let nBundle = 0, nBatch = 0;
  const base: ChainViews = {
    async getBundleMulti(holder, roots) {
      w.calls.push({ fn: "getBundleMulti", args: [holder, [...roots]] });
      nBundle++;
      if (roots.length > 16) return null; // E_RESULT_TOO_LARGE (4005)
      if (w.nullCall?.getBundleMulti?.(nBundle)) return null;
      const h = norm(holder);
      const rb: RootBundle[] = roots.map((r) => {
        const b = w.batches.get(rootKeyOf(r));
        const st = toStatus(b);
        return { batch: st, validAtAnchor: b ? b.validAtAnchor : true, windowIndex: "18446744073709551615",
          issuerKeyHasHistory: b?.keyHasHistory ?? false, issuerKeyStatus: b?.keyStatus ?? 0, issuerKey: b?.key ?? "0x" };
      });
      const seen = new Set<string>();
      const issuers: IssuerBundleInfo[] = [];
      for (const r of roots) {
        const b = w.batches.get(rootKeyOf(r));
        if (!b || !b.exists) continue; // chỉ đơn vị của gốc ĐÃ neo
        const a = norm(b.issuer);
        if (seen.has(a)) continue;
        seen.add(a);
        const i = w.issuers.get(a) ?? newIssuer({ roleExists: false, active: false, didActive: false });
        issuers.push({ issuer: a, ...i });
      }
      const out: VerifyBundleMulti = {
        holderDidActive: w.holderActive ? w.holderActive(h) : true,
        holderKeyState: 0, holderAuthKey: w.holderAuth ? w.holderAuth(h) : h,
        roots: w.bundleRootsTransform ? w.bundleRootsTransform(rb) : rb, issuers,
      };
      return out;
    },
    async getBatchStatus(roots) {
      w.calls.push({ fn: "getBatchStatus", args: [[...roots]] });
      nBatch++;
      if (roots.length > 64) return null;
      if (w.nullCall?.getBatchStatus?.(nBatch)) return null;
      const out = roots.map((r) => toStatus(w.batches.get(rootKeyOf(r))));
      return w.batchTransform ? w.batchTransform(out) : out;
    },
  };
  // Hàm tuỳ chọn: bọc để đếm.
  const merged: Record<string, unknown> = { ...base };
  for (const [k, f] of Object.entries(w.extra ?? {})) {
    if (typeof f !== "function") continue;
    merged[k] = (...args: unknown[]) => { w.calls.push({ fn: k, args }); return (f as (...a: unknown[]) => unknown)(...args); };
  }
  return merged as unknown as ChainViews;
}

/** Cho các bộ chỉ cần đọc mảng byte hợp lệ của lát bit. */
export const sliceBits = (idx: number[], start: number, count: number): Uint8Array => {
  const o = new Uint8Array(Math.ceil(count / 8));
  for (const i of idx) { const j = i - start; if (j >= 0 && j < count) o[j >> 3]! |= 0x80 >> (j & 7); }
  return o;
};

// ---------- Bản dịch sang JSON NHƯ CHUỖI TRẢ VỀ (cho fullnode giả ở mức fetch; khớp tests/fixtures/v3-chain/view-get_*.json) ----------
const hexOf = (u: Uint8Array) => "0x" + Buffer.from(u).toString("hex");
const hexUtf8 = (t: string) => "0x" + Buffer.from(t, "utf8").toString("hex");
export const batchToChainJson = (b: BatchStatus) => ({
  anchored_at: String(b.anchoredAt), count: String(b.count), exists: b.exists, held: b.held, held_at: String(b.heldAt), held_by: b.heldBy,
  held_reason: b.heldReason, issuer: b.issuer, reason_code: b.reasonCode, revoked: b.revoked, revoked_at: String(b.revokedAt), revoked_bits: b.revokedBits ? hexOf(b.revokedBits) : "0x",
  revoked_by: b.revokedBy, start: String(b.start), suspended_bits: b.suspendedBits ? hexOf(b.suspendedBits) : "0x", vc_type: String(b.vcType),
});
const bundleToChainJson = (v: VerifyBundleMulti) => ({
  holder_auth_key: v.holderAuthKey, holder_did_active: v.holderDidActive, holder_key_state: v.holderKeyState,
  roots: v.roots.map((r) => ({ batch: batchToChainJson(r.batch), issuer_key: r.issuerKey, issuer_key_has_history: r.issuerKeyHasHistory,
    issuer_key_status: r.issuerKeyStatus, valid_at_anchor: r.validAtAnchor, window_index: r.windowIndex })),
  issuers: v.issuers.map((i) => ({ active: i.active, approved_by: i.approvedBy, delegation_vc_cid: i.delegationCid === null ? "0xff" : hexUtf8(i.delegationCid),
    delegation_vc_hash: i.delegationHash === "" ? "0x" : i.delegationHash, did_active: i.didActive, did_string: "0x", expires_at: String(i.expiresAt), issuer: i.issuer,
    parent: i.parent, role_exists: i.roleExists, role_status: i.roleStatus, successor: i.successor === "" ? "0x0" : i.successor, vc_type_mask: String(i.vcTypeMask),
    windows: Array.from({ length: i.windowCount }, () => ({})) })),
});
/** Trả lời một lời gọi /view của gói v3 theo thế giới giả (đếm vào w.calls như fakeViews); hàm khác ⇒ undefined. */
export async function chainReply(w: FakeWorld, fn: string, args: unknown[]): Promise<unknown[] | undefined> {
  const name = fn.split("::").slice(1).join("::");
  const v = fakeViews(w);
  if (name === "verifier_view::get_verify_bundle_multi") {
    const r = await v.getBundleMulti(String(args[0]), (args[1] as string[]) ?? []);
    return r === null ? ["__abort4005__"] : [bundleToChainJson(r)];
  }
  if (name === "verifier_view::get_batch_status") {
    const r = await v.getBatchStatus((args[0] as string[]) ?? []);
    return r === null ? ["__abort4005__"] : [r.map(batchToChainJson)];
  }
  return undefined;
}

// ---------- "World" kiểu v2 (gốc, bit theo đơn vị#chỉ số, tập DID/đơn vị hoạt động, chỉ số từng lô) -> FakeWorld v3 ----------
// Giữ nguyên cách các bộ cũ dựng kịch bản; lô = dải liên tục [min..max] của rootIndices, bit lấy từ `bits`.
export interface LegacyWorld {
  roots: Map<string, { exists: boolean; issuer: string; vcType: number; revoked: boolean }>;
  bits: Map<string, { used?: boolean; revoked: boolean; suspended: boolean }>;
  activeDids: Set<string>;
  activeIssuers: Set<string>;
  rootIndices: Map<string, number[]>;
  nullFor: Set<string>;
  calls: Array<{ fn: string; args: unknown[] }>;
  issuerInfo?: Map<string, { approvedBy: string; vcTypeMask: number; cid: string; hash: string; expiresAt: number; status: number } | null>;
  approvals?: Map<string, Record<string, unknown> | "missing" | null>;
  omit?: Set<"getIssuerInfo" | "getApprovalDoc">;
  /** Goc co lat bit sai do dai (hong co chu y). */
  badBits?: Set<string>;
  /** Don vi ke nhiem buoc dau (nam trong goi gon). */
  successors?: Map<string, string>;
}
export function legacyViews(w: LegacyWorld): ChainViews {
  const f = newWorld();
  f.calls = w.calls;
  for (const [root, r] of w.roots) {
    const idx = [...(w.rootIndices.get(root) ?? [])].sort((x, y) => x - y);
    const start = idx.length ? idx[0]! : 0, count = idx.length ? idx[idx.length - 1]! - start + 1 : 0;
    const set = (key: "revoked" | "suspended") => new Set(idx.filter((i) => w.bits.get(`${r.issuer}#${i}`)?.[key]));
    const x = r as { anchoredAt?: number; revokedAt?: number };
    f.batches.set(rootKeyOf(root), newBatch({ exists: r.exists, issuer: r.issuer, vcType: r.vcType, start, count, revoked: r.revoked,
      anchoredAt: x.anchoredAt ?? 1_700_000_000, revokedAt: x.revokedAt ?? (r.revoked ? 1_700_000_100 : 0), revokedIdx: set("revoked"), suspendedIdx: set("suspended"), badBitsLen: w.badBits?.has(root) }));
    if (r.exists && !f.issuers.has(r.issuer)) {
      const info = w.issuerInfo?.get(r.issuer) ?? null;
      f.issuers.set(r.issuer, newIssuer({
        didActive: w.activeDids.has(r.issuer), active: w.activeIssuers.has(r.issuer), roleExists: w.issuerInfo ? info !== null : w.activeIssuers.has(r.issuer),
        vcTypeMask: info?.vcTypeMask ?? 31, approvedBy: info?.approvedBy ?? "0x0", delegationCid: info ? info.cid : "", delegationHash: info ? info.hash : "",
        expiresAt: info?.expiresAt ?? 0, roleStatus: info?.status ?? 1, successor: w.successors?.get(r.issuer) ?? "",
      }));
    }
  }
  f.holderActive = (a) => w.activeDids.has(a);
  if (w.nullFor.size > 0) f.nullCall = { getBundleMulti: () => true, getBatchStatus: () => true };
  f.extra = {
    ...(w.issuerInfo && !w.omit?.has("getIssuerInfo") ? { getIssuerInfo: async (a: string) => w.issuerInfo!.get(a) ?? null } : {}),
    ...(w.approvals && !w.omit?.has("getApprovalDoc") ? {
      getApprovalDoc: async (cid: string) => {
        const d = w.approvals!.get(cid);
        return d === undefined || d === null ? null : d === "missing" ? { missing: true as const } : { doc: d };
      },
    } : {}),
  };
  return fakeViews(f);
}
