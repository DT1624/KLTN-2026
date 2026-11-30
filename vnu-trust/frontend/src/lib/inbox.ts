/**
 * Hộp thư mù phía người học (GĐ4, docs/DESIGN_HOLDER_CUSTODY.md Phụ lục D).
 *
 * Máy chủ không biết văn bằng của ai: nó chỉ giữ phong bì kèm khoá công khai tạm `epk` của mục
 * holder. Ví quét danh sách `epk`, tự tính thẻ hộp thư từ khoá riêng của mình, và chỉ tải phong
 * bì có thẻ khớp (thẻ không khớp ⇒ máy chủ trả 404). Mỗi phong bì tải được phải qua két tự kiểm
 * (vault.put) rồi mới xác nhận ("ack") với máy chủ.
 *
 * Tệp này KHÔNG đọc import.meta.env ở cấp module và không import ./api tĩnh, để chạy được dưới Node.
 */
import { ackSecretOf, inboxTagOf, inboxTagFromEpk, type VcEnvelope } from "./vcCrypto";
import type { Vault, VaultMeta, VaultWallet } from "./vault";
import type { InboxScanItem, InboxScanResponse, InboxMetaResponse } from "./api";

const PAGE = 200;
const PARALLEL = 8;

export interface InboxFetched { envelope: VcEnvelope; meta: InboxMetaResponse }

/** Gọi API hộp thư. Mặc định dùng lớp api của giao diện (nạp lười để không kéo import.meta.env vào module). */
export type FetchJson = <T>(method: "GET" | "POST", path: string, body?: unknown) => Promise<T>;

const defaultFetchJson: FetchJson = async <T>(method: "GET" | "POST", path: string, body?: unknown) => {
  const { api } = await import("./api");
  return method === "GET" ? api.get<T>(path) : api.post<T>(path, body);
};

const statusOf = (e: unknown): number | null => {
  const s = (e as { status?: unknown } | null)?.status;
  return typeof s === "number" ? s : null;
};
const msgOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

// ---------- Trạng thái trên thiết bị ----------

const addrKey = (address: string) => address.toLowerCase();
const cursorKey = (address: string) => `vnu-inbox:${addrKey(address)}`;
const escrowKey = (address: string) => `vnu-escrow:${addrKey(address)}`;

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

/** Công tắc "Cho máy chủ giữ hộ bản mã": mặc định TẮT. */
export function getEscrow(address: string): boolean {
  try { return localStorage.getItem(escrowKey(address)) === "1"; } catch { return false; }
}
export function setEscrow(address: string, on: boolean): void {
  try { localStorage.setItem(escrowKey(address), on ? "1" : "0"); } catch { /* bỏ qua */ }
}

// ---------- Đồng bộ ----------

export interface InboxFailure { reason: string; vcId?: string }
export interface SyncResult { received: number; failed: InboxFailure[] }

const keyOf = (w: VaultWallet) => ({ address: w.address, privateKey: w.keyPair.privateKey });

/**
 * Quét hộp thư từ con trỏ `vnu-inbox:<địa chỉ>`, nhận mọi phong bì của ví này vào két rồi ack.
 * `keep` = true ⇒ xin máy chủ giữ hộ bản mã (không xoá sau thời hạn). Con trỏ chỉ tiến tới
 * trước mục lỗi đầu tiên, nên mục lỗi được thử lại ở lần đồng bộ sau.
 */
export async function syncInbox(
  wallet: VaultWallet, vault: Vault, opts: { keep: boolean; fetchJson?: FetchJson },
): Promise<SyncResult> {
  const fetchJson = opts.fetchJson ?? defaultFetchJson;
  const key = keyOf(wallet);
  const failed: InboxFailure[] = [];
  let received = 0;

  let cursor = readCursor(wallet.address);
  let after = cursor;
  let blocked = false;

  const handle = async (it: InboxScanItem): Promise<boolean> => {
    const tag = it.tag;
    if (!tag || inboxTagFromEpk(it.epk, key) !== tag) return true; // không phải của ví này: không gọi mạng
    let got: InboxFetched;
    try {
      got = await fetchJson<InboxFetched>("GET", `/inbox/${tag}`);
    } catch (e) {
      if (statusOf(e) === 404) return true; // không phải của ví này (hoặc đã bị dọn)
      failed.push({ reason: `Không tải được phong bì: ${msgOf(e)}` });
      return false;
    }
    const { envelope, meta } = got;
    const ackSecret = ackSecretOf(envelope, key);
    if (!ackSecret) {
      failed.push({ vcId: meta?.vcId, reason: "Phong bì không mở được bằng ví này" });
      return false;
    }
    try {
      if (!(await vault.get("holder", meta.vcId))) {
        const vm: VaultMeta = {
          issuerAddress: meta.issuerAddress, issuerDid: meta.issuerDid,
          holderDid: wallet.did, holderAddress: wallet.address,
          vcType: meta.vcType, issuedAt: meta.issuedAt, expiresAt: meta.expiresAt,
          statusIndex: meta.statusIndex, merkleRoot: meta.merkleRoot, merkleProof: meta.merkleProof ?? [],
          contentHash: meta.contentHash, proofValue: meta.proofValue, anchorTxHash: meta.anchorTxHash,
        };
        await vault.put("holder", meta.vcId, envelope, vm);
        received++;
      }
    } catch (e) {
      failed.push({ vcId: meta.vcId, reason: msgOf(e) });
      return false;
    }
    try {
      await fetchJson("POST", `/inbox/${tag}/ack`, { ackSecret, keep: opts.keep });
    } catch (e) {
      failed.push({ vcId: meta.vcId, reason: `Đã cất vào két nhưng chưa xác nhận được với máy chủ: ${msgOf(e)}` });
      return false;
    }
    return true;
  };

  for (;;) {
    const page = await fetchJson<InboxScanResponse>("GET", `/inbox/scan?after=${after}&limit=${PAGE}`);
    const items = [...(page.items ?? [])].sort((a, b) => a.seq - b.seq);
    if (items.length === 0) break;

    const ok: boolean[] = [];
    for (let i = 0; i < items.length; i += PARALLEL) {
      ok.push(...(await Promise.all(items.slice(i, i + PARALLEL).map(handle))));
    }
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
  const key = keyOf(wallet);
  const out: ReackResult = { acked: 0, gone: 0, failed: [] };
  for (const rec of await vault.list("holder")) {
    const tag = inboxTagOf(rec.envelope, key);
    const ackSecret = ackSecretOf(rec.envelope, key);
    if (!tag || !ackSecret) {
      out.failed.push({ vcId: rec.vcId, reason: "Phong bì trong két không có mục holder của ví này" });
      continue;
    }
    try {
      await fetchJson("POST", `/inbox/${tag}/ack`, { ackSecret, keep });
      out.acked++;
    } catch (e) {
      if (statusOf(e) === 404) out.gone++;
      else out.failed.push({ vcId: rec.vcId, reason: msgOf(e) });
    }
  }
  return out;
}
