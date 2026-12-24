/**
 * Hộp thư mù phía người học (GĐ4, docs/DESIGN_HOLDER_CUSTODY.md Phụ lục D).
 *
 * Máy chủ không biết văn bằng của ai: nó chỉ giữ phong bì kèm khoá công khai tạm `epk` của mục
 * holder. Ví quét danh sách `epk`, tự tính thẻ hộp thư từ khoá riêng của mình, và chỉ tải phong
 * bì có thẻ khớp (thẻ không khớp ⇒ máy chủ trả 404). Mỗi phong bì tải được phải qua két tự kiểm
 * (vault.put) rồi mới xác nhận ("ack") với máy chủ. Chế độ `into: "pending"` (giao diện người học, 05/12/2026)
 * cất vào ngăn chờ nhận không kiểm rồi ack; người học xem trước, kiểm với chuỗi và tự nhận (vault.acceptPending).
 *
 * Tệp này KHÔNG đọc import.meta.env ở cấp module và không import ./api tĩnh, để chạy được dưới Node.
 */
import { ackSecretOf, ackSecretFromEpk, inboxTagOf, inboxTagFromEpk, openingKeys, type VcEnvelope } from "./vcCrypto";
import type { Vault, VaultMeta, VaultWallet } from "./vault";
import type { InboxScanItem, InboxScanResponse, InboxMetaResponse } from "./api";

const PAGE = 200;
const BATCH = 50; // trần số phần tử mỗi lời gọi open-batch / ack-batch

export interface InboxFetched { envelope: VcEnvelope; meta: InboxMetaResponse }
interface BatchOpenItem { tag: string; status: "ok" | "not_found" | "forbidden"; envelope?: VcEnvelope; meta?: InboxMetaResponse }

/** Gọi API hộp thư. Mặc định dùng lớp api của giao diện (nạp lười để không kéo import.meta.env vào module). */
export type FetchJson = <T>(method: "GET" | "POST", path: string, body?: unknown) => Promise<T>;

const defaultFetchJson: FetchJson = async <T>(method: "GET" | "POST", path: string, body?: unknown) => {
  const { api } = await import("./api");
  // Mọi tuyến /inbox/* là công khai (mù): không gửi phiên, và rào phiên rỗng của api.ts không chặn nhầm.
  return method === "GET" ? api.getAnonymous<T>(path) : api.postAnonymous<T>(path, body);
};

const msgOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Thời điểm tạo DID của ví (giây Unix) đọc từ chuỗi; không đọc được ⇒ null. Tiêm được khi kiểm thử. */
export type ReadDidCreatedAt = (address: string) => Promise<number | null>;

const defaultReadDidCreatedAt: ReadDidCreatedAt = async (address) => {
  const c = await import("./chain");
  if (!c.chainConfigured()) return null;
  const addr = "0x" + address.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const r = await c.view<unknown[]>(c.VIEW.getDidByOwner, [addr]);
  const at = Number((r?.[0] as { created_at?: unknown } | undefined)?.created_at);
  return Number.isSafeInteger(at) && at > 0 ? at : null;
};

const LOOKBACK_SEC = 31 * 86400;

/**
 * Giá trị `after` ban đầu cho két chưa có con trỏ (két mới, khôi phục ví): mốc đầu tháng của tháng UTC
 * chứa (thời điểm tạo DID − 31 ngày), để không phải quét hộp thư từ đầu. Phong bì của ví không thể có trước
 * khi DID được tạo (cấp văn bằng đòi DID người nhận còn hoạt động); lùi 31 ngày để chừa độ lệch đồng hồ.
 * Dùng mốc THEO THÁNG (giống nhau cho mọi người) để dịch vụ không biết thời điểm tạo DID chính xác của ví.
 * Mọi lỗi (chuỗi, /inbox/marks, chưa có DID) ⇒ 0, tức quét từ đầu như cũ; lỗi không bao giờ thành "không có phong bì".
 */
async function startingAfter(address: string, fetchJson: FetchJson, readCreatedAt: ReadDidCreatedAt): Promise<number> {
  try {
    const createdAt = await readCreatedAt(address);
    if (createdAt === null || !Number.isFinite(createdAt) || createdAt <= 0) return 0;
    const month = new Date((createdAt - LOOKBACK_SEC) * 1000).toISOString().slice(0, 7);
    const r = await fetchJson<{ marks?: { month: string; seq: number }[] }>("GET", "/inbox/marks");
    let best: { month: string; seq: number } | null = null;
    for (const m of Array.isArray(r?.marks) ? r.marks : []) {
      if (typeof m?.month !== "string" || !/^\d{4}-\d{2}$/.test(m.month)) continue;
      if (!Number.isSafeInteger(m.seq) || m.seq < 0 || m.month > month) continue;
      if (!best || m.month > best.month) best = m;
    }
    return best ? best.seq : 0;
  } catch {
    return 0;
  }
}

// ---------- Trạng thái trên thiết bị ----------

const addrKey = (address: string) => address.toLowerCase();
const cursorKey = (address: string) => `vnu-inbox:${addrKey(address)}`;
const escrowKey = (address: string) => `vnu-escrow:${addrKey(address)}`;
const declinedKey = (address: string) => `vnu-declined:${addrKey(address)}`;

function readCursor(address: string): number {
  try {
    const v = Number(localStorage.getItem(cursorKey(address)));
    return Number.isFinite(v) && v > 0 ? Math.floor(v) : 0;
  } catch {
    return 0;
  }
}
function writeCursor(address: string, seq: number): void {
  try { localStorage.setItem(cursorKey(address), String(seq)); } catch { /* chế độ riêng tư có thể chặn */ }
}

/** Quét lại từ đầu ở lần đồng bộ sau: ví vừa có thêm khoá cũ nên mục từng bỏ qua có thể là của mình. */
export function rescanInbox(address: string): void {
  try { localStorage.removeItem(cursorKey(address)); } catch { /* bỏ qua */ }
}

/** Công tắc "Cho máy chủ giữ hộ bản mã": mặc định TẮT. */
export function getEscrow(address: string): boolean {
  try { return localStorage.getItem(escrowKey(address)) === "1"; } catch { return false; }
}
export function setEscrow(address: string, on: boolean): void {
  try { localStorage.setItem(escrowKey(address), on ? "1" : "0"); } catch { /* bỏ qua */ }
}

/**
 * Văn bằng người học đã từ chối / xoá khỏi danh sách chờ (theo máy). Lần đồng bộ sau gặp lại thì vẫn ack
 * (để máy chủ dọn) nhưng không đưa vào danh sách chờ nữa. Chỉ có tác dụng trên thiết bị này: văn bằng đã
 * neo trên chuỗi vẫn tồn tại và đơn vị cấp không được báo (hộp thư mù không có kênh ngược).
 */
export function getDeclined(address: string): Set<string> {
  try {
    const v = JSON.parse(localStorage.getItem(declinedKey(address)) ?? "[]");
    return new Set(Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
  } catch {
    return new Set();
  }
}
export function addDeclined(address: string, vcId: string): void {
  const s = getDeclined(address);
  s.add(vcId);
  try { localStorage.setItem(declinedKey(address), JSON.stringify([...s])); } catch { /* bỏ qua */ }
}

// ---------- Đồng bộ ----------

export interface InboxFailure { reason: string; vcId?: string }
export interface SyncResult { received: number; failed: InboxFailure[] }

/**
 * Nơi cất văn bằng mới. "holder": cất thẳng vào két (phải qua vault.put tự kiểm, hỏng thì không ack, thử
 * lại lần sau). "pending": cất vào ngăn chờ nhận KHÔNG kiểm nội dung (kể cả không giải mã được) rồi ack;
 * người học xem trước và tự nhận hoặc xoá. Giao diện người học dùng "pending".
 */
export type SyncInto = "holder" | "pending";

/** Kết quả đầu tiên khác null theo từng khoá (khoá đang dùng trước). */
function firstOf<K, T>(keys: readonly K[], f: (k: K) => T | null): T | null {
  for (const k of keys) { const r = f(k); if (r !== null) return r; }
  return null;
}

/**
 * Quét hộp thư từ con trỏ `vnu-inbox:<địa chỉ>`, nhận mọi phong bì của ví này vào két rồi ack.
 * `keep` = true ⇒ xin máy chủ giữ hộ bản mã (không xoá sau thời hạn). Con trỏ chỉ tiến tới
 * trước mục lỗi đầu tiên, nên mục lỗi được thử lại ở lần đồng bộ sau. Ví đã đổi khoá thì nhận cả phong bì gửi cho khoá cũ;
 * lời gọi gửi đi giống hệt, dịch vụ không biết ví có mấy khoá.
 */
export async function syncInbox(
  wallet: VaultWallet, vault: Vault,
  opts: { keep: boolean; fetchJson?: FetchJson; into?: SyncInto; readDidCreatedAt?: ReadDidCreatedAt },
): Promise<SyncResult> {
  const fetchJson = opts.fetchJson ?? defaultFetchJson;
  const into: SyncInto = opts.into ?? "holder";
  const declined = into === "pending" ? getDeclined(wallet.address) : new Set<string>();
  const keys = openingKeys(wallet);
  const failed: InboxFailure[] = [];
  let received = 0;

  let cursor = readCursor(wallet.address);
  // Chưa có con trỏ: bắt đầu từ mốc tháng; `cursor` vẫn 0 nên không lưu đè cho tới khi quét thật sự tiến.
  let after = cursor > 0
    ? cursor
    : await startingAfter(wallet.address, fetchJson, opts.readDidCreatedAt ?? defaultReadDidCreatedAt);
  let blocked = false;

  /** Xử lý một trang scan theo lô; trả về, theo từng mục, đã xong (true) hay còn lỗi (false). */
  const handlePage = async (items: InboxScanItem[]): Promise<boolean[]> => {
    const ok: boolean[] = items.map(() => true);
    const cand: { i: number; tag: string; ackSecret: string }[] = [];
    items.forEach((it, i) => {
      const tag = it.tag;
      const key = tag ? keys.find((k) => inboxTagFromEpk(it.epk, k) === tag) : undefined;
      if (!tag || !key) return; // không phải của ví này: không gọi mạng
      const ackSecret = ackSecretFromEpk(it.epk, key);
      if (!ackSecret) { failed.push({ reason: "Không tính được bí mật xác nhận cho mục hộp thư" }); ok[i] = false; return; }
      cand.push({ i, tag, ackSecret });
    });

    const toAck: { i: number; tag: string; ackSecret: string; vcId: string }[] = [];
    for (let s = 0; s < cand.length; s += BATCH) {
      const chunk = cand.slice(s, s + BATCH);
      let res: BatchOpenItem[];
      try {
        const r = await fetchJson<{ items: BatchOpenItem[] }>("POST", "/inbox/open-batch", {
          items: chunk.map((c) => ({ tag: c.tag, ackSecret: c.ackSecret })),
        });
        res = r.items ?? [];
      } catch (e) {
        failed.push({ reason: `Không tải được phong bì: ${msgOf(e)}` });
        for (const c of chunk) ok[c.i] = false;
        continue;
      }
      const byTag = new Map(res.map((x) => [x.tag, x] as const));
      for (const c of chunk) {
        const got = byTag.get(c.tag);
        if (!got) { failed.push({ reason: "Máy chủ không trả kết quả cho một mục hộp thư" }); ok[c.i] = false; continue; }
        if (got.status === "not_found") continue; // đã bị dọn
        if (got.status !== "ok" || !got.envelope || !got.meta) {
          failed.push({ reason: "Máy chủ từ chối mở một phong bì (bí mật xác nhận không khớp)" });
          ok[c.i] = false;
          continue;
        }
        const { envelope, meta } = got;
        // Phong bì máy chủ trả không khớp mục đã quét (tráo/nhầm): ở MỌI chế độ đều không cất, không ack — ack sẽ
        // làm máy chủ dọn mất bản thật; để lần sau thử lại.
        if (firstOf(keys, (k) => ackSecretOf(envelope, k)) !== c.ackSecret) {
          failed.push({ vcId: meta.vcId, reason: "Phong bì không mở được bằng ví này" });
          ok[c.i] = false;
          continue;
        }
        try {
          const known = !!(await vault.get("holder", meta.vcId))
            || (into === "pending" && (declined.has(meta.vcId) || !!(await vault.get("pending", meta.vcId))));
          if (!known) {
            const vm: VaultMeta = {
              issuerAddress: meta.issuerAddress, issuerDid: meta.issuerDid,
              holderDid: wallet.did, holderAddress: wallet.address,
              vcType: meta.vcType, issuedAt: meta.issuedAt, expiresAt: meta.expiresAt,
              statusIndex: meta.statusIndex, merkleRoot: meta.merkleRoot, merkleProof: meta.merkleProof ?? [],
              contentHash: meta.contentHash, proofValue: meta.proofValue, anchorTxHash: meta.anchorTxHash,
            };
            // Ngăn chờ nhận cất cả phong bì giải mã không được / nội dung không khớp: người học thấy và xoá.
            await vault.put(into, meta.vcId, envelope, vm);
            received++;
          }
        } catch (e) {
          failed.push({ vcId: meta.vcId, reason: msgOf(e) });
          ok[c.i] = false;
          continue;
        }
        toAck.push({ ...c, vcId: meta.vcId });
      }
    }

    for (let s = 0; s < toAck.length; s += BATCH) {
      const chunk = toAck.slice(s, s + BATCH);
      try {
        const r = await fetchJson<{ items: { tag: string; status: string }[] }>("POST", "/inbox/ack-batch", {
          items: chunk.map((c) => ({ tag: c.tag, ackSecret: c.ackSecret, keep: opts.keep })),
        });
        const byTag = new Map((r.items ?? []).map((x) => [x.tag, x.status] as const));
        for (const c of chunk) {
          const st = byTag.get(c.tag);
          if (st === "ok" || st === "not_found") continue;
          failed.push({ vcId: c.vcId, reason: "Đã cất vào két nhưng chưa xác nhận được với máy chủ" });
          ok[c.i] = false;
        }
      } catch (e) {
        for (const c of chunk) {
          failed.push({ vcId: c.vcId, reason: `Đã cất vào két nhưng chưa xác nhận được với máy chủ: ${msgOf(e)}` });
          ok[c.i] = false;
        }
      }
    }
    return ok;
  };

  for (;;) {
    const page = await fetchJson<InboxScanResponse>("GET", `/inbox/scan?after=${after}&limit=${PAGE}`);
    const items = [...(page.items ?? [])].sort((a, b) => a.seq - b.seq);
    if (items.length === 0) break;

    const ok = await handlePage(items);
    for (let i = 0; i < items.length; i++) {
      if (!ok[i]) blocked = true;
      if (!blocked) cursor = items[i]!.seq;
    }
    if (cursor !== readCursor(wallet.address)) writeCursor(wallet.address, cursor);

    const next = Number(page.next);
    after = Number.isFinite(next) && next > after ? next : items[items.length - 1]!.seq;
    if (items.length < PAGE) break;
  }
  return { received, failed };
}

export interface ReackResult { acked: number; gone: number; failed: InboxFailure[] }

/**
 * Ack lại mọi bản trong két theo công tắc giữ hộ. Bản đã bị máy chủ dọn (404) tính vào `gone`:
 * không phải lỗi, vì két trên thiết bị vẫn còn bản đó.
 */
export async function reackAll(
  wallet: VaultWallet, vault: Vault, keep: boolean, fetchJson: FetchJson = defaultFetchJson,
): Promise<ReackResult> {
  const keys = openingKeys(wallet);
  const out: ReackResult = { acked: 0, gone: 0, failed: [] };
  const todo: { vcId: string; tag: string; ackSecret: string }[] = [];
  for (const rec of [...await vault.list("holder"), ...await vault.list("pending")]) {
    // Bản đã niêm phong lại cho khoá mới (vault.ts) giữ kèm thẻ gốc, vì máy chủ chỉ biết thẻ của phong bì ban đầu.
    const tag = rec.inbox?.tag ?? firstOf(keys, (k) => inboxTagOf(rec.envelope, k));
    const ackSecret = rec.inbox?.ackSecret ?? firstOf(keys, (k) => ackSecretOf(rec.envelope, k));
    if (!tag || !ackSecret) {
      out.failed.push({ vcId: rec.vcId, reason: "Phong bì trong két không có mục holder của ví này" });
      continue;
    }
    todo.push({ vcId: rec.vcId, tag, ackSecret });
  }
  for (let s = 0; s < todo.length; s += BATCH) {
    const chunk = todo.slice(s, s + BATCH);
    try {
      const r = await fetchJson<{ items: { tag: string; status: string }[] }>("POST", "/inbox/ack-batch", {
        items: chunk.map((c) => ({ tag: c.tag, ackSecret: c.ackSecret, keep })),
      });
      const byTag = new Map((r.items ?? []).map((x) => [x.tag, x.status] as const));
      for (const c of chunk) {
        const st = byTag.get(c.tag);
        if (st === "ok") out.acked++;
        else if (st === "not_found") out.gone++;
        else out.failed.push({ vcId: c.vcId, reason: st ? "Máy chủ từ chối xác nhận (bí mật không khớp)" : "Máy chủ không trả kết quả cho mục này" });
      }
    } catch (e) {
      for (const c of chunk) out.failed.push({ vcId: c.vcId, reason: msgOf(e) });
    }
  }
  return out;
}
