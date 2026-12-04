import { query, withTx } from "../db/pool.js";
import { logger } from "../utils/logger.js";
import { sha3_256Hex } from "./ipfs.service.js";

/**
 * Nhật ký kiểm toán cho các thao tác làm thay đổi trạng thái tin cậy.
 *
 * Bảng `audit_log` có sẵn trong lược đồ nhưng trước đây KHÔNG backend nào ghi
 * vào — tuyến `GET /admin/audit` luôn trả rỗng. Một hệ thống văn bằng mà không
 * ghi lại được "ai thu hồi cái gì, lúc nào" thì mất đúng thứ nó hứa hẹn.
 *
 * Tên hành động phải giống hệt ở backend Go (internal/services/audit.go),
 * nếu không lịch sử sẽ vỡ thành hai loại tuỳ theo backend nào xử lý yêu cầu.
 */
export type AuditAction =
  | "did.save"
  | "did.suspend"
  | "did.reactivate"
  | "did.revoke"
  | "vc.issue"
  | "vc.revoke"
  | "vc.suspend"
  | "vc.reinstate"
  | "vc.revoke_root"
  // Nâng cấp 13/11: cấp lại (C3) và chuyển danh tính khi mất khoá (P4.2)
  | "vc.reissue"
  | "vc.link"
  | "did.migrate"
  | "holder.migration.lookup"
  | "share.create"
  | "share.revoke"
  // Quản trị quyền hạn trên chuỗi
  | "authority.grant_admin"
  | "authority.revoke_admin"
  | "authority.approve_issuer"
  | "authority.issuer_suspended"
  | "authority.issuer_active"
  | "authority.issuer_revoked"
  | "issuer.renew"
  | "authority.propose_root"
  | "authority.accept_root"
  | "authority.cancel_root_transfer";

/**
 * Ghi nhật ký KHÔNG được làm hỏng thao tác chính: nếu ghi lỗi thì chỉ log lại,
 * không ném ra ngoài — người dùng đã thu hồi xong văn bằng rồi, không thể báo
 * họ là thất bại chỉ vì phần ghi chép phụ trợ gặp sự cố.
 */
export async function record(
  actor: string,
  action: AuditAction,
  target: string | null,
  detail: Record<string, unknown> = {},
): Promise<void> {
  try {
    // E3: chuỗi băm. Khoá tư vấn theo giao dịch tuần tự hoá mọi lần ghi (cả hai backend dùng
    // chung số 727274) để `prev_hash` luôn là `row_hash` của hàng liền trước.
    const json = JSON.stringify(detail);
    const detailObj: unknown = JSON.parse(json);
    await withTx(async (c) => {
      await c.query("SELECT pg_advisory_xact_lock(727274)");
      const last = await c.query<{ row_hash: string }>(
        "SELECT row_hash FROM audit_log WHERE row_hash IS NOT NULL ORDER BY id DESC LIMIT 1",
      );
      const prev = last.rows[0]?.row_hash ?? ZERO_HASH;
      const at = new Date().toISOString();
      const tgt = target || null; // rỗng / vắng ⇒ null (băm đúng giá trị được lưu)
      const rowHash = sha3_256Hex({ prev, actor, action, target: tgt, detail: detailObj ?? {}, at });
      await c.query(
        `INSERT INTO audit_log (actor, action, target, detail, created_at, prev_hash, row_hash)
         VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [actor, action, tgt, json, at, prev, rowHash],
      );
    });
  } catch (err) {
    logger.error({ err, actor, action, target }, "Không ghi được nhật ký kiểm toán");
  }
}

const ZERO_HASH = "0x" + "0".repeat(64);

/**
 * E3: duyệt chuỗi băm theo `id` tăng. Hàng chưa có băm (trước GĐ5) bỏ qua, đếm vào `legacy`.
 * Hàng lệch đầu tiên (prev_hash không nối, hoặc row_hash không khớp nội dung) ⇒ `brokenAt` = id.
 * Hàng bị xoá làm hàng ngay sau nó lệch `prev_hash`.
 */
export async function verifyAuditChain(): Promise<{
  ok: boolean;
  checked: number;
  legacy: number;
  brokenAt: number | null;
}> {
  const rows = await query<{
    id: number;
    actor: string;
    action: string;
    target: string | null;
    detail: unknown;
    created_at: Date;
    prev_hash: string | null;
    row_hash: string | null;
  }>(
    "SELECT id, actor, action, target, detail, created_at, prev_hash, row_hash FROM audit_log ORDER BY id",
  );
  let expected = ZERO_HASH;
  let checked = 0;
  let legacy = 0;
  let brokenAt: number | null = null;
  for (const r of rows) {
    if (r.row_hash === null) {
      legacy++;
      continue;
    }
    checked++;
    const again = sha3_256Hex({
      prev: r.prev_hash,
      actor: r.actor,
      action: r.action,
      target: r.target ?? null,
      detail: r.detail ?? null,
      at: r.created_at.toISOString(),
    });
    if (r.prev_hash !== expected || r.row_hash !== again) {
      brokenAt = r.id;
      break;
    }
    expected = r.row_hash;
  }
  return { ok: brokenAt === null, checked, legacy, brokenAt };
}
