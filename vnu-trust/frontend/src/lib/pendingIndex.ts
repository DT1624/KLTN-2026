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
import { api } from "./api";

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

let dbp: Promise<IDBDatabase | null> | null = null;
function open(): Promise<IDBDatabase | null> {
  if (!dbp) {
    dbp = new Promise((resolve) => {
      try {
        const req = indexedDB.open(DB_NAME, 1);
        req.onupgradeneeded = () => {
          if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE, { keyPath: "id" });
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

async function run<T>(mode: IDBTransactionMode, fallback: T, fn: (s: IDBObjectStore) => IDBRequest): Promise<{ ok: boolean; value: T }> {
  const db = await open();
  if (!db) return { ok: false, value: fallback };
  return new Promise((resolve) => {
    try {
      const req = fn(db.transaction(STORE, mode).objectStore(STORE));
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

/** Giới hạn máy chủ 2 MB; chừa dư cho phần bọc ngoài. */
export const MAX_BODY_BYTES = 1_800_000;

export function bodyBytes(body: unknown): number {
  return new TextEncoder().encode(JSON.stringify(body)).length;
}
