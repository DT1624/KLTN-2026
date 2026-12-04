import { createHash, timingSafeEqual } from "node:crypto";
import { query, queryOne } from "../db/pool.js";
import { notFound, forbidden } from "../utils/errors.js";
import { cfg } from "../config/index.js";

/**
 * Hộp thư mù (docs/DESIGN_HOLDER_CUSTODY.md, Phụ lục D, GD4): máy chủ không biết holder là
 * ai. Phong bì của mỗi văn bằng nằm ở `vc_envelopes`, định danh bằng `inbox_tag` (kid của mục
 * holder, người ngoài không suy ra được ai). Holder quét theo `seq`, tự thử giải mã bằng khoá
 * của mình; tải theo tag; xác nhận đã nhận bằng bí mật `ackSecret` (máy chủ chỉ giữ SHA3-256
 * của nó). Cả ba thao tác KHÔNG cần đăng nhập — đăng nhập là thứ cần tránh để không gắn
 * người với tag.
 *
 * Phải giống hệt backend Go: cùng thứ tự kiểm, cùng mã lỗi.
 */

export const INBOX_TAG_RE = /^0x[0-9a-f]{32}$/;
export const ACK_SECRET_RE = /^0x[0-9a-f]{64}$/;

export interface InboxScanItem {
  seq: number;
  epk: string;
  tag: string;
}

/** Các phong bì còn trong kho có `inbox_tag`, `seq > after`, tăng dần; lộ { seq, epk, tag } của mục holder. */
export async function scanInbox(
  after: number,
  limit: number,
): Promise<{ items: InboxScanItem[]; next: number }> {
  const rows = await query<{ seq: string; epk: string; tag: string }>(
    `SELECT e.seq::text AS seq, r->>'epk' AS epk, e.inbox_tag AS tag
       FROM vc_envelopes e, LATERAL jsonb_array_elements(e.envelope->'recipients') r
      WHERE e.inbox_tag IS NOT NULL AND e.seq > $1 AND r->>'role' = 'holder'
      ORDER BY e.seq ASC
      LIMIT $2`,
    [after, limit],
  );
  const items = rows.map((r) => ({ seq: Number(r.seq), epk: r.epk, tag: r.tag }));
  return { items, next: items.length > 0 ? items[items.length - 1]!.seq : after };
}

interface InboxRow {
  envelope: unknown;
  vc_id: string;
  issuer_address: string;
  issuer_did: string;
  vc_type: number;
  issued_at: Date;
  expires_at: Date | null;
  status_index: number | null;
  merkle_root: string | null;
  merkle_proof: string[] | null;
  content_hash: string;
  proof_value: string;
  anchor_tx_hash: string | null;
}

/** SHA3-256(32 byte thô của ackSecret) có bằng ack_hash đã lưu không (so hằng thời gian). */
function ackMatches(ackHash: string | null, ackSecret: string): boolean {
  const got = createHash("sha3-256").update(Buffer.from(ackSecret.slice(2), "hex")).digest();
  const want = ackHash && ACK_SECRET_RE.test(ackHash) ? Buffer.from(ackHash.slice(2), "hex") : null;
  return !!want && want.length === got.length && timingSafeEqual(got, want);
}

export type InboxOpenResult =
  | { tag: string; status: "ok"; envelope: unknown; meta: Record<string, unknown> }
  | { tag: string; status: "not_found" | "forbidden" };

/**
 * Mở một phong bì (vòng 89, S1): tag không có → not_found; SHA3-256(ackSecret) ≠ ack_hash →
 * forbidden; còn lại ok + phong bì + siêu dữ liệu công khai (không có gì về holder).
 * Không đổi trạng thái.
 */
export async function openInbox(tag: string, ackSecret: string): Promise<InboxOpenResult> {
  const row = await queryOne<InboxRow & { ack_hash: string | null }>(
    `SELECT e.envelope, e.ack_hash, c.vc_id, c.issuer_address, c.issuer_did, c.vc_type, c.issued_at,
            c.expires_at, c.status_index, c.merkle_root, c.merkle_proof, c.content_hash,
            c.proof_value, c.anchor_tx_hash
       FROM vc_envelopes e JOIN credentials c ON c.vc_id = e.vc_id
      WHERE e.inbox_tag = $1`,
    [tag],
  );
  if (!row) return { tag, status: "not_found" };
  if (!ackMatches(row.ack_hash, ackSecret)) return { tag, status: "forbidden" };
  return {
    tag,
    status: "ok",
    envelope: row.envelope,
    meta: {
      vcId: row.vc_id,
      issuerAddress: row.issuer_address,
      issuerDid: row.issuer_did,
      vcType: row.vc_type,
      issuedAt: row.issued_at,
      expiresAt: row.expires_at,
      statusIndex: row.status_index,
      merkleRoot: row.merkle_root,
      merkleProof: row.merkle_proof,
      contentHash: row.content_hash,
      proofValue: row.proof_value,
      anchorTxHash: row.anchor_tx_hash,
    },
  };
}

/**
 * Holder xác nhận đã nhận. Thứ tự: tồn tại (404) → SHA3-256(32 byte thô của ackSecret) ==
 * ack_hash (403) → cập nhật. `delivered_at` chỉ đặt lần đầu; `purge_after` = NULL nếu giữ hộ
 * (`keep`), ngược lại now() + INBOX_RETENTION_DAYS (mỗi lần ack đặt lại).
 */
export async function ackInbox(
  tag: string,
  ackSecret: string,
  keep: boolean,
): Promise<{ deliveredAt: Date; purgeAfter: Date | null }> {
  const row = await queryOne<{ ack_hash: string | null }>(
    "SELECT ack_hash FROM vc_envelopes WHERE inbox_tag = $1",
    [tag],
  );
  if (!row) throw notFound("Không tìm thấy hộp thư");
  if (!ackMatches(row.ack_hash, ackSecret)) {
    throw forbidden("Bí mật xác nhận không đúng");
  }
  const upd = await queryOne<{ delivered_at: Date; purge_after: Date | null }>(
    `UPDATE vc_envelopes
        SET delivered_at = coalesce(delivered_at, now()),
            purge_after = CASE WHEN $2::boolean THEN NULL ELSE now() + make_interval(days => $3::int) END
      WHERE inbox_tag = $1
      RETURNING delivered_at, purge_after`,
    [tag, keep, cfg.INBOX_RETENTION_DAYS],
  );
  if (!upd) throw notFound("Không tìm thấy hộp thư");
  return { deliveredAt: upd.delivered_at, purgeAfter: upd.purge_after };
}

/** Dọn phong bì đã quá `purge_after` (ticker). Credentials giữ nguyên; chỉ phong bì bị xoá. */
export async function purgeExpiredEnvelopes(): Promise<number> {
  const rows = await query<{ count: string }>(
    "WITH d AS (DELETE FROM vc_envelopes WHERE purge_after < now() RETURNING 1) SELECT count(*)::text AS count FROM d",
  );
  return Number(rows[0]?.count ?? 0);
}
