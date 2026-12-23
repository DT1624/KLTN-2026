/**
 * Hàng đợi "đã lên chuỗi nhưng chưa ghi chỉ mục" (H-1).
 *
 * Giao dịch neo/cấp lại đã xác nhận trên chuỗi mà POST ghi chỉ mục lỗi (kiểm ngoài chuỗi
 * từ chối, thân quá lớn, mất mạng…) thì lô trở thành "mồ côi": chuỗi có gốc Merkle nhưng
 * máy chủ không có bản ghi nào. Trước khi POST, payload đầy đủ (kèm txHash THẬT đã xác
 * nhận) được lưu vào IndexedDB riêng; POST thành công thì xoá, lỗi thì giữ để gửi lại đúng
 * thân đó. Người dùng không nhập tay mã giao dịch ở đâu cả.
 *
 * Quyền riêng tư: payload chứa phong bì ĐÃ MÃ HOÁ (không có bản rõ của văn bằng).
 */
import { api, ApiError, type BatchItemBody, type BatchItemsResponse, type BatchRegisterBody, type BatchRegisterResponse } from "./api";

export interface PendingIndex {
  /** txHash đã xác nhận — khoá của bản ghi. */
  id: string;
  /** Địa chỉ ví issuer (chữ thường) đã ký giao dịch. */
  owner: string;
  /** Đường dẫn tuyến ghi chỉ mục, tính từ gốc API (vd. `/issuer/credentials`). */
  path: string;
  /** Thân đầy đủ, đã có `txHash`. */
  body: Record<string, unknown>;
  createdAt: number;
  /** Mô tả ngắn để hiển thị. */
  label: string;
}

const DB_NAME = "vnu-trust-pending";
const STORE = "pending";
/** Phiên bản 2: thêm kho riêng cho lô nhiều bước (kho "pending" của bản 1 giữ nguyên). */
const STORE_BATCH = "batches";

let dbp: Promise<IDBDatabase | null> | null = null;
function open(): Promise<IDBDatabase | null> {
  if (!dbp) {
    dbp = new Promise((resolve) => {
      try {
        const req = indexedDB.open(DB_NAME, 2);
        req.onupgradeneeded = () => {
          if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE, { keyPath: "id" });
          if (!req.result.objectStoreNames.contains(STORE_BATCH)) req.result.createObjectStore(STORE_BATCH, { keyPath: "id" });
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
        req.onblocked = () => resolve(null);
      } catch {
        resolve(null);
      }
    });
  }
  return dbp;
}

async function run<T>(
  mode: IDBTransactionMode, fallback: T, fn: (s: IDBObjectStore) => IDBRequest, store: string = STORE,
): Promise<{ ok: boolean; value: T }> {
  const db = await open();
  if (!db) return { ok: false, value: fallback };
  return new Promise((resolve) => {
    try {
      const req = fn(db.transaction(store, mode).objectStore(store));
      req.onsuccess = () => resolve({ ok: true, value: (req.result ?? fallback) as T });
      req.onerror = () => resolve({ ok: false, value: fallback });
    } catch {
      resolve({ ok: false, value: fallback });
    }
  });
}

/** Lưu payload chờ. Trả `false` nếu trình duyệt không cho ghi IndexedDB. */
export async function savePending(rec: PendingIndex): Promise<boolean> {
  return (await run<undefined>("readwrite", undefined, (s) => s.put(rec))).ok;
}

export async function removePending(id: string): Promise<void> {
  await run<undefined>("readwrite", undefined, (s) => s.delete(id));
}

/** Các payload chờ của một ví, cũ nhất trước. */
export async function listPending(owner: string): Promise<PendingIndex[]> {
  const r = await run<PendingIndex[]>("readonly", [], (s) => s.getAll());
  const o = owner.toLowerCase();
  return r.value.filter((p) => p.owner === o).sort((a, b) => a.createdAt - b.createdAt);
}

/**
 * Ghi chỉ mục có lưới an toàn: lưu payload → POST → xoá khi thành công.
 * Lỗi POST thì payload được giữ và lỗi ném ra kèm giải thích rõ hậu quả.
 */
export async function postIndexWithPending<T>(opts: {
  owner: string; path: string; body: Record<string, unknown> & { txHash: string }; label: string;
}): Promise<T> {
  const id = opts.body.txHash;
  const kept = await savePending({
    id, owner: opts.owner.toLowerCase(), path: opts.path, body: opts.body, createdAt: Date.now(), label: opts.label,
  });
  try {
    const r = await api.post<T>(opts.path, opts.body);
    await removePending(id);
    return r;
  } catch (e) {
    const why = (e as Error).message;
    throw new Error(
      kept
        ? `Giao dịch đã lên chuỗi nhưng chưa ghi được chỉ mục (${why}). Dữ liệu được giữ trên máy này — dùng nút "Ghi lại chỉ mục" ở đầu trang Cấp văn bằng.`
        : `Giao dịch đã lên chuỗi nhưng chưa ghi được chỉ mục (${why}), và trình duyệt không cho lưu dữ liệu chờ — hãy liên hệ quản trị viên, đừng đóng trang.`,
    );
  }
}

/** Gửi lại đúng thân đã lưu. */
export async function retryPending(p: PendingIndex): Promise<void> {
  await api.post(p.path, p.body);
  await removePending(p.id);
}

// ---------- Lô nhiều bước (v3: neo → đăng ký lô → tải phong bì theo phần) ----------

/**
 * Lô đã neo trên chuỗi nhưng chưa ghi xong chỉ mục. Khác `PendingIndex` (một POST): ở đây có tới 1 + ⌈N/128⌉ yêu cầu, nên lưu
 * từng phần và số phần đã tải để tiếp tục đúng chỗ dở sau khi mất mạng hoặc đóng trang. Phần đã tải gửi lại vẫn an toàn
 * (tuyến tải mục lặp lại được), nhưng không cần.
 */
export interface PendingBatch {
  /** txHash của giao dịch neo — khoá của bản ghi. */
  id: string;
  owner: string;
  label: string;
  createdAt: number;
  /** Thân bước 1 `POST /issuer/batches`. */
  register: BatchRegisterBody;
  /** Bước 1 đã xong (hoặc máy chủ báo gốc đã ghi nhận). */
  registered: boolean;
  /** Các phần của bước 2, mỗi phần ≤ 128 mục và < MAX_BODY_BYTES; phong bì đã mã hoá. */
  parts: BatchItemBody[][];
  /** Số phần đầu đã tải xong (tải tuần tự theo thứ tự). */
  done: number;
}

export async function savePendingBatch(p: PendingBatch): Promise<boolean> {
  return (await run<undefined>("readwrite", undefined, (s) => s.put(p), STORE_BATCH)).ok;
}

export async function removePendingBatch(id: string): Promise<void> {
  await run<undefined>("readwrite", undefined, (s) => s.delete(id), STORE_BATCH);
}

/** Các lô dở của một ví, cũ nhất trước. */
export async function listPendingBatches(owner: string): Promise<PendingBatch[]> {
  const r = await run<PendingBatch[]>("readonly", [], (s) => s.getAll(), STORE_BATCH);
  const o = owner.toLowerCase();
  return r.value.filter((p) => p.owner === o).sort((a, b) => a.createdAt - b.createdAt);
}

/**
 * Chạy (tiếp) các bước còn lại của một lô đã neo: đăng ký lô nếu chưa, rồi tải từng phần còn thiếu, ghi lại tiến độ sau mỗi bước,
 * xong thì xoá bản ghi. Lỗi giữa chừng: giữ bản ghi (đúng bước dở) và ném thông điệp nói rõ đã làm tới đâu.
 * Gốc đã được ghi nhận từ lần trước (409) coi như bước 1 đã xong.
 */
export async function uploadPendingBatch(
  start: PendingBatch, onProgress?: (done: number, total: number) => void,
): Promise<{ inserted: number; unchanged: number }> {
  const p: PendingBatch = { ...start };
  const total = p.parts.length;
  let inserted = 0;
  let unchanged = 0;
  try {
    if (!p.registered) {
      try {
        await api.post<BatchRegisterResponse>("/issuer/batches", p.register);
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 409 && /Gốc Merkle này đã được ghi nhận/.test(e.message))) throw e;
      }
      p.registered = true;
      await savePendingBatch(p);
    }
    onProgress?.(p.done, total);
    while (p.done < total) {
      const r = await api.post<BatchItemsResponse>(`/issuer/batches/${p.register.root}/items`, { items: p.parts[p.done] });
      inserted += r.inserted;
      unchanged += r.unchanged;
      p.done++;
      await savePendingBatch(p);
      onProgress?.(p.done, total);
    }
  } catch (e) {
    const why = (e as Error).message;
    throw new Error(
      `Lô đã neo trên chuỗi nhưng mới ghi chỉ mục ${p.registered ? `${p.done}/${total} phần` : "được 0 phần (chưa đăng ký lô)"} (${why}). `
      + "Dữ liệu được giữ trên máy này — dùng nút \"Ghi tiếp chỉ mục\" ở đầu trang Cấp văn bằng.",
    );
  }
  await removePendingBatch(p.id);
  return { inserted, unchanged };
}

/** Giới hạn máy chủ 2 MB; chừa dư cho phần bọc ngoài. */
export const MAX_BODY_BYTES = 1_800_000;

export function bodyBytes(body: unknown): number {
  return new TextEncoder().encode(JSON.stringify(body)).length;
}
