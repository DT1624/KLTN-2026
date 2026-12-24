/**
 * Cấp lô 1..1024 văn bằng (gói v3), phần logic không có React.
 *
 * Luồng: đọc `next_index` → kiểm người nhận (⌈N/64⌉ lời gọi `get_recipients`) → dựng, ký, niêm phong → cây Merkle → kiểm CỤC BỘ
 * đầy đủ + kiểm khô với dịch vụ (nếu có tuyến) → ví ký `anchor_batch(root, vc_type, start, count)` → đăng ký lô → tải phong bì
 * theo phần ≤ 128 mục. Chỉ số trạng thái là dải LIỀN KỀ `start..start+count-1` với `start == next_index`; nội dung văn bằng
 * (đã băm, đã ký) chứa chỉ số nên `start` đổi giữa chừng (3033) thì phải dựng và ký lại toàn bộ.
 */
import {
  api, ApiError,
  type BatchCheckResponse, type BatchItemBody, type BatchPreCheckBody, type StatusNext,
} from "./api";
import { buildCredential, recipientProblem, vcKindOf, type RecipientCheckOpts, type RecipientForm } from "./vcBuild";
import { STATUS_LIST_SIZE } from "./constants";
import { lookupDirectory, sealCredential, type DirectoryKeys } from "./vcStore";
import { envelopeAad, type VcEnvelope } from "./vcCrypto";
import { vcIdHash } from "./vcid";
import { leafOf, buildTree, verifyProof } from "./merkle";
import { VIEW, chainConfigured, view } from "./chain";
import { checkRecipients, withRetry, NO_CHAIN_CHECK } from "./recipient";
import {
  bodyBytes, MAX_BODY_BYTES, savePendingBatch, uploadPendingBatch, type PendingBatch,
} from "./pendingIndex";
import { openVault } from "./vault";
import type { UnlockedWallet } from "./wallet";

/** Số văn bằng tối đa một lô — khớp `status_list` (MAX_BATCH) và dịch vụ. */
export const MAX_BATCH_ITEMS = 1024;
/** Số mục tối đa mỗi lần tải phong bì (`chain.MaxItemsPerUpload` của dịch vụ). */
export const ITEMS_PER_PART = 128;
/** `status_list::E_START_MISMATCH`: `start` khác `next_index` (có người cấp xen vào giữa lúc đọc và lúc ký). */
export const START_MISMATCH = 3033;
/** Số lần dựng + ký lại tối đa khi gặp 3033 (không tính lần đầu). */
export const MAX_START_RETRY = 3;

const normAddr = (a: string) => "0x" + a.trim().replace(/^0x/i, "").toLowerCase().padStart(64, "0");
const yieldUi = () => new Promise<void>((r) => setTimeout(r, 0));

export interface HolderRef { holderDid: string; holderAddress: string }

/** Lô đã dựng xong, sẵn sàng neo. `items[i].statusIndex === start + i`. */
export interface BuiltBatch {
  root: string; vcType: number; start: number; count: number;
  items: BatchItemBody[];
  holders: HolderRef[];
}

/** Lỗi gắn với dòng của danh sách nhập (chỉ số từ 0) để giao diện đánh dấu đúng dòng. */
export class BatchRowsError extends Error {
  constructor(
    message: string,
    public readonly byRow: Record<number, string[]>,
    public readonly general: string[],
    /** Dòng có người nhận không hợp lệ trên chuỗi (bỏ được bằng một nút). */
    public readonly badRecipients: number[],
  ) {
    super(message);
    this.name = "BatchRowsError";
  }
}

// ---------- Đọc chỉ số kế tiếp ----------

/**
 * `start` của lô mới. Có chuỗi (live) thì hỏi thẳng `status_list::next_index` — đúng giá trị hợp đồng sẽ so; lỗi đọc chuỗi hoặc
 * không ở chế độ live thì hỏi dịch vụ (`GET /issuer/status-list/next`).
 */
export async function readNextIndex(address: string, live: boolean): Promise<number> {
  if (live && chainConfigured()) {
    try {
      const v = (await withRetry(() => view<[string]>(VIEW.nextIndex, [address])))?.[0];
      const n = Number(v);
      if (Number.isSafeInteger(n) && n >= 0) return n;
    } catch (e) {
      console.warn("Không đọc được next_index từ chuỗi, hỏi dịch vụ:", e);
    }
  }
  const r = await api.get<StatusNext>("/issuer/status-list/next");
  if (!Number.isSafeInteger(r?.nextIndex) || r.nextIndex < 0) throw new Error("Dịch vụ trả chỉ số kế tiếp sai dạng");
  return r.nextIndex;
}

// ---------- Thử lại khi 3033 ----------

/**
 * Giao dịch abort 3033 (start_mismatch) thì dựng + ký lại toàn bộ với `next_index` mới, tối đa `max` lần (mặc định MAX_START_RETRY).
 * `attempt` đọc lại `next_index` ở đầu mỗi lượt. Trả true nếu hết lượt mà vẫn 3033; mã khác hoặc thành công thì false.
 * Mã abort lấy từ kết quả của `tx.runDetailed` (không phân tích thông điệp tiếng Việt).
 */
export async function retryOnStartMismatch(
  attempt: () => Promise<{ ok: boolean; abortCode?: number }>,
  opts?: { max?: number },
): Promise<boolean> {
  const max = opts?.max ?? MAX_START_RETRY;
  for (let n = 0; ; n++) {
    const res = await attempt();
    if (res.abortCode !== START_MISMATCH) return false;
    if (n >= max) return true;
  }
}

/** Tuyến kiểm khô tiền neo báo `start` không còn là chỉ số kế tiếp ⇒ cùng nghĩa với 3033 (đọc lại rồi dựng lại). */
export const isStartMismatchApi = (e: unknown): boolean =>
  e instanceof ApiError && e.status === 409 && /chỉ số kế tiếp/.test(e.message);

// ---------- Dựng lô ----------

async function mapChunked<T, R>(items: T[], size: number, fn: (x: T) => Promise<R>, onChunk?: (done: number) => void): Promise<R[]> {
  const out: R[] = [];
  for (let i = 0; i < items.length; i += size) {
    out.push(...(await Promise.all(items.slice(i, i + size).map(fn))));
    onChunk?.(out.length);
  }
  return out;
}

export type BuildPhase = "recipients" | "build" | "seal" | "check";
export type OnPhase = (phase: BuildPhase, done: number, total: number) => void;

/** Dựng, ký, niêm phong cả lô với `start` cho trước; `authKeys[i]` là khoá xác thực hiện hành của người nhận dòng i. */
export async function buildBatch(o: {
  wallet: UnlockedWallet; vcType: number; rows: RecipientForm[]; authKeys: (string | null)[];
  start: number; expiresAt: string; onPhase?: OnPhase;
  /** Khoá danh bạ đã tra gộp cho cả lô; bỏ trống thì mỗi dòng tra riêng (1 lời gọi/dòng). */
  dirKeys?: DirectoryKeys;
}): Promise<BuiltBatch> {
  const { wallet, vcType, rows, start } = o;
  const n = rows.length;
  const built: ReturnType<typeof buildCredential>[] = [];
  for (let i = 0; i < n; i++) {
    built.push(buildCredential(wallet, vcType, rows[i]!, start + i, o.expiresAt, null));
    // Ký 1024 văn bằng chạy đồng bộ vài giây: nhường luồng giao diện để thanh tiến độ còn cập nhật.
    if ((i + 1) % 32 === 0 || i + 1 === n) { o.onPhase?.("build", i + 1, n); await yieldUi(); }
  }
  // P3 + GĐ4: nội dung KHÔNG rời trình duyệt dạng rõ — niêm phong cho hộp thư mù của holder và chính mình;
  // phong bì đi thẳng trong thân yêu cầu cùng thẻ hộp thư và băm xác nhận.
  const sealed = await mapChunked(built.map((b, i) => ({ b, i })), 8,
    ({ b, i }) => sealCredential(b.vc, vcIdHash(b.vcId), rows[i]!.holderAddress.trim(), wallet, o.authKeys[i]!, o.dirKeys),
    (d) => o.onPhase?.("seal", d, n));
  const { root, proofs } = buildTree(built.map((b) => leafOf(b.contentHash)));
  return {
    root, vcType, start, count: n,
    holders: rows.map((r) => ({ holderDid: r.holderDid.trim(), holderAddress: r.holderAddress.trim() })),
    items: built.map((b, i) => ({
      vcId: b.vcId,
      statusIndex: start + i,
      contentHash: b.contentHash,
      proofValue: b.proofValue,
      merkleProof: proofs[i]!,
      envelope: sealed[i]!.envelope,
      inboxTag: sealed[i]!.inboxTag,
      ackHash: sealed[i]!.ackHash,
      issuedAt: b.issuedAt,
      expiresAt: b.expiresIso,
    })),
  };
}

// ---------- Kiểm cục bộ ----------

export interface BatchProblems { byRow: Record<number, string[]>; general: string[] }

const HEX32 = /^0x[0-9a-f]{32}$/;
const HEX64 = /^0x[0-9a-f]{64}$/;

/** Cắt lô thành các phần ≤ ITEMS_PER_PART mục và thân < MAX_BODY_BYTES (giới hạn 2 MB của máy chủ). Mỗi phần giữ thứ tự mục. */
export function splitParts(items: BatchItemBody[]): BatchItemBody[][] {
  const parts: BatchItemBody[][] = [];
  let cur: BatchItemBody[] = [];
  let bytes = 0;
  for (const it of items) {
    const b = bodyBytes(it);
    if (cur.length > 0 && (cur.length >= ITEMS_PER_PART || bytes + b >= MAX_BODY_BYTES)) { parts.push(cur); cur = []; bytes = 0; }
    cur.push(it);
    bytes += b;
  }
  if (cur.length) parts.push(cur);
  return parts;
}

/**
 * Kiểm những điều dịch vụ/chuỗi sẽ từ chối SAU khi chuỗi đã nhận giao dịch (H-1), để dừng trước khi ký: dải, tự cấp cho mình,
 * người nhận trùng, bằng chứng Merkle từng mục dẫn tới gốc, cấu trúc phong bì, hạn sau ngày cấp, cỡ từng phần.
 */
export function localBatchProblems(selfAddress: string, b: BuiltBatch): BatchProblems {
  const byRow: Record<number, string[]> = {};
  const general: string[] = [];
  const add = (i: number, m: string) => { (byRow[i] ??= []).push(`Dòng ${i + 1}: ${m}`); };

  if (b.count < 1 || b.count > MAX_BATCH_ITEMS) general.push(`Một lô có từ 1 đến ${MAX_BATCH_ITEMS} văn bằng`);
  if (b.start < 0 || b.start + b.count > STATUS_LIST_SIZE) {
    general.push(`Danh sách trạng thái của đơn vị không còn đủ chỗ: chỉ số kế tiếp ${b.start}, cần thêm ${b.count}, tối đa ${STATUS_LIST_SIZE}`);
  }
  const self = normAddr(selfAddress);
  const holders = new Set<string>();
  const vcIds = new Set<string>();
  b.items.forEach((it, i) => {
    const h = normAddr(b.holders[i]!.holderAddress);
    if (h === self) add(i, "người nhận không được là chính ví đang ký — đơn vị cấp không tự cấp văn bằng cho mình");
    else if (holders.has(h)) add(i, "người nhận trùng với một dòng khác trong lô");
    holders.add(h);
    if (vcIds.has(it.vcId)) add(i, "mã văn bằng trùng trong lô");
    vcIds.add(it.vcId);
    if (it.statusIndex !== b.start + i) add(i, `chỉ số trạng thái ${it.statusIndex} lệch dải của lô (phải là ${b.start + i})`);
    if (!verifyProof(leafOf(it.contentHash), it.merkleProof, b.root)) add(i, "bằng chứng Merkle không dẫn tới gốc của lô");
    if (!HEX32.test(it.inboxTag) || !HEX64.test(it.ackHash)) add(i, "thẻ hộp thư hoặc băm xác nhận sai dạng");
    const env = it.envelope as VcEnvelope;
    const rs = Array.isArray(env?.recipients) ? env.recipients : [];
    const holderKids = rs.filter((r) => r.role === "holder");
    const issuerKids = rs.filter((r) => r.role === "issuer");
    if (env?.aad !== envelopeAad(vcIdHash(it.vcId)) || rs.length < 2 || rs.length > 4
      || holderKids.length !== 1 || holderKids[0]!.kid !== it.inboxTag
      || issuerKids.length !== 1 || normAddr(issuerKids[0]!.kid) !== self) add(i, "phong bì mã hoá sai cấu trúc");
    if (it.expiresAt !== null && !(it.expiresAt > it.issuedAt)) add(i, "hạn dùng phải sau ngày cấp");
  });
  if (b.items.some((it) => bodyBytes(it) >= MAX_BODY_BYTES)) {
    general.push("Một văn bằng quá lớn để gửi (gần giới hạn 2 MB của máy chủ)");
  }
  return { byRow, general };
}

/**
 * Kiểm khô với dịch vụ từng phần TRƯỚC khi neo: `POST /issuer/batches/check` (không ghi gì, lô chưa đăng ký). Tuyến chưa có
 * (404) thì bỏ qua và báo `skipped` — lúc đó chỉ còn kiểm cục bộ. `index` của lỗi quy về dòng của cả lô.
 * 409 "chỉ số kế tiếp" ⇒ ném nguyên ApiError để nơi gọi coi như 3033.
 */
export async function dryCheckParts(b: BuiltBatch, parts: BatchItemBody[][], onPart?: (done: number, total: number) => void):
  Promise<{ problems: BatchProblems; skipped: boolean; calls: number }> {
  const byRow: Record<number, string[]> = {};
  const general: string[] = [];
  let offset = 0;
  let calls = 0;
  for (let p = 0; p < parts.length; p++) {
    const part = parts[p]!;
    const body: BatchPreCheckBody = { root: b.root, vcType: b.vcType, start: b.start, count: b.count, items: part };
    let chk: BatchCheckResponse;
    try {
      calls++;
      chk = await api.post<BatchCheckResponse>("/issuer/batches/check", body);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return { problems: { byRow, general }, skipped: true, calls };
      throw e;
    }
    for (const pr of chk.problems) {
      if (pr.index == null) general.push(pr.message);
      else { const row = offset + pr.index; (byRow[row] ??= []).push(`Dòng ${row + 1}: ${pr.message}`); }
    }
    offset += part.length;
    onPart?.(p + 1, parts.length);
  }
  return { problems: { byRow, general }, skipped: false, calls };
}

// ---------- Chuẩn bị trước khi ký ----------

export interface PreparedBatch { built: BuiltBatch; parts: BatchItemBody[][]; warnings: string[] }

/** Giữ giữa các lượt thử lại: kiểm người nhận chỉ làm một lần (khoá xác thực không đổi trong vài giây). */
export interface PrepareState { authKeys: (string | null)[] | null; dirKeys?: DirectoryKeys }

/**
 * Mọi việc TRƯỚC khi ký giao dịch neo. Lỗi theo dòng ném `BatchRowsError`; lỗi hạ tầng ném Error thường. Chưa đụng tới chuỗi
 * (ngoài các lời gọi đọc), nên lỗi ở đây an toàn: không có gì để dọn.
 */
export async function prepareBatch(o: {
  wallet: UnlockedWallet; vcType: number; rows: RecipientForm[]; expiresAt: string; live: boolean;
  state: PrepareState; onPhase?: OnPhase;
  /** Danh mục + sau đại học để kiểm từng dòng (xem recipientProblem); bỏ trống = chỉ kiểm dạng, bậc đại học. */
  checkOpts?: RecipientCheckOpts;
}): Promise<PreparedBatch> {
  const { wallet, vcType, rows } = o;
  if (rows.length < 1 || rows.length > MAX_BATCH_ITEMS) throw new Error(`Một lô có từ 1 đến ${MAX_BATCH_ITEMS} văn bằng`);
  const kind = vcKindOf(vcType);
  const form: Record<number, string[]> = {};
  rows.forEach((r, i) => { const p = recipientProblem(kind, r, o.checkOpts); if (p) form[i] = [`Dòng ${i + 1}: ${p}`]; });
  const nForm = Object.keys(form).length;
  if (nForm) throw new BatchRowsError(`Có ${nForm} dòng chưa hợp lệ — xem từng dòng`, form, [], []);

  // M-1 / A2 (GĐ4): kiểm DID từng người nhận với chuỗi TRƯỚC khi niêm phong, vì máy chủ không còn biết người nhận.
  // Kiểm HẾT mọi dòng rồi đánh dấu từng dòng lỗi (không dừng ở dòng đầu). Chuỗi không trả lời thì là lỗi chung
  // (thử lại sau), không đánh dấu dòng để không ai bỏ nhầm người nhận hợp lệ.
  if (!o.state.authKeys) {
    const checks = await checkRecipients(rows, o.live, (d, t) => o.onPhase?.("recipients", d, t));
    const byRow: Record<number, string[]> = {};
    const bad: number[] = [];
    let unchecked = 0;
    const keys = checks.map((c, i) => {
      if (c.problem === null) return c.authKey;
      if (c.problem === NO_CHAIN_CHECK) { unchecked++; return null; }
      (byRow[i] ??= []).push(`Dòng ${i + 1}: ${c.problem}`);
      bad.push(i);
      return null;
    });
    if (bad.length || unchecked) {
      throw new BatchRowsError(
        bad.length
          ? `Có ${bad.length} người nhận không hợp lệ — xem từng dòng, hoặc bấm "Bỏ ${bad.length} dòng lỗi" rồi cấp lại`
          : NO_CHAIN_CHECK,
        byRow,
        unchecked ? [`${NO_CHAIN_CHECK} ở ${unchecked} dòng (nút chuỗi không trả lời). Thử lại sau.`] : [],
        bad,
      );
    }
    o.state.authKeys = keys;
  }

  // Khoá danh bạ của cả lô: ⌈N/128⌉ lời gọi gộp, tra một lần (giữ trong state qua các lượt dựng lại do 3033). Lỗi mạng thì DỪNG
  // cấp với thông báo rõ — không coi là "chưa ghi danh".
  if (!o.state.dirKeys) {
    try {
      o.state.dirKeys = await lookupDirectory(rows.map((r) => r.holderAddress));
    } catch (e) {
      throw new Error(`Không tra được khoá công khai của người nhận trong danh bạ (${(e as Error).message}) — dừng cấp, chưa ký gì. Thử lại sau.`);
    }
  }

  const start = await readNextIndex(wallet.address, o.live);
  const built = await buildBatch({ wallet, vcType, rows, authKeys: o.state.authKeys!, start, expiresAt: o.expiresAt, onPhase: o.onPhase, dirKeys: o.state.dirKeys });

  // H-1: kiểm cục bộ đầy đủ + kiểm khô với dịch vụ TRƯỚC khi ký — lỗi thì dừng, chuỗi chưa bị đụng tới.
  const parts = splitParts(built.items);
  const local = localBatchProblems(wallet.address, built);
  const warnings: string[] = [];
  const remote = await dryCheckParts(built, parts, (d, t) => o.onPhase?.("check", d, t));
  if (remote.skipped) warnings.push("Dịch vụ chưa có tuyến kiểm khô tiền neo; lô chỉ được kiểm trên trình duyệt.");
  const byRow: Record<number, string[]> = { ...local.byRow };
  for (const [k, v] of Object.entries(remote.problems.byRow)) {
    const i = Number(k);
    // Cùng một lỗi do cả hai nơi báo thì chỉ giữ một.
    byRow[i] = [...new Set([...(byRow[i] ?? []), ...v])];
  }
  const general = [...new Set([...local.general, ...remote.problems.general])];
  const nBad = Object.keys(byRow).length;
  if (nBad || general.length) {
    throw new BatchRowsError(`Lô có ${nBad + general.length} lỗi — xem từng dòng`, byRow, general, []);
  }
  return { built, parts, warnings };
}

// ---------- Sau khi neo ----------

/**
 * Cất bản của đơn vị cấp vào két trên thiết bị (GĐ1). Lỗi két KHÔNG làm hỏng việc cấp:
 * trả về câu cảnh báo (hoặc null nếu cất đủ). Mỗi mục được két tự kiểm trước khi ghi.
 */
export async function vaultIssued(
  wallet: UnlockedWallet,
  vcType: number, root: string, anchorTxHash: string, items: Record<string, unknown>[],
  holders: { holderDid: string; holderAddress: string }[],
): Promise<string | null> {
  try {
    const vault = openVault(wallet);
    const failed: string[] = [];
    for (let i = 0; i < items.length; i++) {
      const it = items[i]!;
      try {
        // GĐ4: máy chủ không còn biết người nhận; két của đơn vị cấp là nơi DUY NHẤT ghi nhớ điều đó.
        await vault.put("issuer", it.vcId as string, it.envelope as VcEnvelope, {
          issuerAddress: wallet.address, issuerDid: wallet.did,
          holderDid: holders[i]!.holderDid, holderAddress: holders[i]!.holderAddress,
          vcType, issuedAt: it.issuedAt as string, expiresAt: (it.expiresAt as string | null) ?? null,
          statusIndex: it.statusIndex as number, merkleRoot: root, merkleProof: it.merkleProof as string[],
          contentHash: it.contentHash as string, proofValue: it.proofValue as string, anchorTxHash,
        });
      } catch {
        failed.push(it.vcId as string);
      }
    }
    window.dispatchEvent(new Event("vnu-vault"));
    return failed.length
      ? `Chưa cất được ${failed.length}/${items.length} văn bằng vào két trên thiết bị. Việc cấp vẫn thành công.`
      : null;
  } catch (e) {
    return `Thiết bị không cho lưu két (${(e as Error).message}). Việc cấp vẫn thành công.`;
  }
}

export interface FinishedBatch { inserted: number; unchanged: number; vaultWarn: string | null }

/**
 * Lô đang được chính trang này tải lên (txHash). Bản ghi chờ nằm sẵn trong IndexedDB từ trước khi tải, nên bảng "ghi tiếp chỉ mục"
 * phải bỏ qua các lô này, không thì bấm "Ghi tiếp" song song với lượt đang chạy.
 */
export const uploadingBatches = new Set<string>();

/**
 * Sau khi chuỗi xác nhận giao dịch neo: lưu bản ghi chờ (nhiều bước, để tiếp tục được) → cất két → đăng ký lô → tải từng phần.
 * Két làm TRƯỚC khi tải: đóng trang giữa chừng thì thông tin người nhận (chỉ có ở thiết bị này) không mất; phong bì của phần
 * dở vẫn nằm trong bản ghi chờ.
 */
export async function finishBatch(o: {
  wallet: UnlockedWallet; prepared: PreparedBatch; txHash: string;
  onProgress?: (done: number, total: number) => void;
  /** Gọi ngay khi bản ghi chờ đã lưu được (lô đã neo): từ đây biểu mẫu có thể xoá dòng đã cấp, vì phần còn lại đi bằng "Ghi tiếp chỉ mục". */
  onAnchored?: () => void;
}): Promise<FinishedBatch> {
  const { wallet, prepared, txHash } = o;
  const { built, parts } = prepared;
  const pending: PendingBatch = {
    id: txHash, owner: wallet.address.toLowerCase(),
    label: `Lô ${built.count} văn bằng, gốc ${built.root.slice(0, 12)}…`,
    createdAt: Date.now(),
    register: { txHash, root: built.root, vcType: built.vcType, start: built.start, count: built.count },
    registered: false, parts, done: 0,
  };
  uploadingBatches.add(txHash);
  try {
    const kept = await savePendingBatch(pending);
    if (kept) o.onAnchored?.();
    const vaultWarn = await vaultIssued(wallet, built.vcType, built.root, txHash, built.items as unknown as Record<string, unknown>[], built.holders);
    try {
      const r = await uploadPendingBatch(pending, o.onProgress);
      return { ...r, vaultWarn };
    } catch (e) {
      if (kept) throw e;
      throw new Error(`${(e as Error).message} Trình duyệt không cho lưu dữ liệu chờ — đừng đóng trang, hãy liên hệ quản trị viên.`);
    }
  } finally {
    uploadingBatches.delete(txHash);
  }
}
