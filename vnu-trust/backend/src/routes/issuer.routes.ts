import { Router } from "express";
import { z } from "zod";
import {
  saveIssuedBatch, collectBatchProblems, listByIssuer, requireByVcId, changeStatus, statsByIssuer,
  getEnvelopeFor, withEffective,
} from "../services/vc.service.js";
import { requireByAddress } from "../services/entity.service.js";
import { requireAuth, requireRole, requireOnChainRole } from "../middleware/auth.js";
import { sendOk, param } from "../utils/http.js";
import { forbidden } from "../utils/errors.js";
import * as authority from "../services/authority.service.js";
import * as review from "../services/review.service.js";
import { freeStatusIndices } from "../services/status.service.js";
import { MAX_BATCH_ITEMS, MAX_MERKLE_PROOF, STATUS_LIST_SIZE } from "../chain/abi.js";
import { zAddress, zHash32, zTxHash, zVcType, zStatusReason, zPage } from "../utils/validate.js";

const router = Router();
router.use(requireAuth, requireRole("issuer"));

/**
 * Một văn bằng trong lô cấp (gói v2). Không còn onChainVcId / ipfsCid / vcIdHash: chuỗi chỉ
 * biết gốc Merkle và chỉ số; phong bì mã hoá đi THẲNG trong thân (lưu bảng `vc_envelopes`).
 * Cấu trúc phong bì kiểm sâu ở envelope.service.ts.
 */
const zIssueItem = z
  .object({
    vcId: z.string().trim().min(8).max(200),
    /** GD4 (hộp thư mù): nhãn hộp thư = kid mục holder trong phong bì; ackHash = SHA3-256(ackSecret). */
    inboxTag: z.string().regex(/^0x[0-9a-f]{32}$/, "inboxTag phải là 0x + 32 ký tự hex thường"),
    ackHash: z.string().regex(/^0x[0-9a-f]{64}$/, "ackHash phải là 0x + 64 ký tự hex thường"),
    statusIndex: z.number().int().min(0).max(STATUS_LIST_SIZE - 1),
    contentHash: zHash32,
    proofValue: z.string().trim().min(16),
    merkleProof: z.array(zHash32).max(MAX_MERKLE_PROOF),
    envelope: z.record(z.unknown()),
    issuedAt: z.string().datetime(),
    expiresAt: z.string().datetime().nullable().default(null),
  })
  .strict();

/** Thân `POST /issuer/credentials`: một lô 1..256 văn bằng, một gốc Merkle, một giao dịch. */
const zIssueBody = z
  .object({
    txHash: zTxHash,
    root: zHash32,
    vcType: zVcType,
    items: z.array(zIssueItem).min(1).max(MAX_BATCH_ITEMS),
  })
  .strict();

/** Thân `POST /issuer/credentials/check` (H-1): thân cấp lô bỏ `txHash`. */
const zIssueCheckBody = zIssueBody.omit({ txHash: true }).strict();

/** Thân `POST /issuer/credentials/:vcId/reissue` (C3): đúng một văn bằng mới. */
const zReissueBody = z
  .object({
    txHash: zTxHash,
    root: zHash32,
    vcType: zVcType,
    item: zIssueItem,
  })
  .strict();

/** Thân của thao tác theo lô (C2) — giống hệt tuyến admin. Lý do ≤ 64 byte (ghi lên chuỗi). */
export const zBatchBody = z
  .object({
    action: z.enum(["suspend", "revoke"]),
    vcIds: z.array(z.string().trim().min(8).max(200)).min(1).max(MAX_BATCH_ITEMS),
    reason: zStatusReason,
    txHash: zTxHash,
  })
  .strict();

/** Thân `POST /issuer/credentials/:vcId/reissue/check` (H-1): thân cấp lại bỏ `txHash`. */
const zReissueCheckBody = zReissueBody.omit({ txHash: true }).strict();

/** Thân đổi trạng thái một VC: lý do ghi lên chuỗi nên ≤ 64 byte. */
const zStatusBody = z.object({ reason: zStatusReason, txHash: zTxHash }).strict();

router.get("/stats", async (req, res, next) => {
  try {
    sendOk(res, await statsByIssuer(req.user!.did));
  } catch (e) {
    next(e);
  }
});

router.get("/credentials", async (req, res, next) => {
  try {
    const { status, limit, offset } = zPage
      .extend({ status: z.enum(["active", "suspended", "expired", "revoked"]).optional() })
      .strict()
      .parse(req.query);
    sendOk(res, await withEffective(await listByIssuer(req.user!.did, status, limit, offset)));
  } catch (e) {
    next(e);
  }
});

router.get("/credentials/:vcId", async (req, res, next) => {
  try {
    const vc = await requireByVcId(param(req.params, "vcId"));
    if (vc.issuer_did !== req.user!.did) throw forbidden("VC này không do bạn cấp");
    sendOk(res, (await withEffective([vc]))[0]);
  } catch (e) {
    next(e);
  }
});

/** Phong bì mã hoá của một văn bằng — chỉ issuer đã cấp; người khác nhận 404 (không lộ tồn tại). */
router.get("/credentials/:vcId/envelope", async (req, res, next) => {
  try {
    sendOk(res, { envelope: await getEnvelopeFor(param(req.params, "vcId"), req.user!.did) });
  } catch (e) {
    next(e);
  }
});

/**
 * Query của `/status-list/free`: `count` 1..256, mặc định 1; tham số lạ bị từ chối. Chỉ nhận
 * chuỗi chữ số thập phân (`0x10`, `1e2`, rỗng ⇒ 400) — không coerce.
 */
const zFreeQuery = z
  .object({
    count: z
      .string()
      .regex(/^[0-9]+$/, "count phải là số nguyên thập phân")
      .transform(Number)
      .pipe(z.number().int().min(1).max(MAX_BATCH_ITEMS))
      .default("1"),
  })
  .strict();

/** N chỉ số trạng thái ngẫu nhiên chưa dùng cho lô cấp mới (gợi ý, xem status.service.ts). */
router.get("/status-list/free", async (req, res, next) => {
  try {
    const { count } = zFreeQuery.parse(req.query);
    sendOk(res, await freeStatusIndices(req.user!.address, count));
  } catch (e) {
    next(e);
  }
});

/**
 * Cấp lô văn bằng (`vc_anchor::anchor_batch`) — bắt buộc quyền issuer còn hiệu lực trên
 * chuỗi. 201 `{root, count, vcIds}`.
 */
router.post("/credentials", requireOnChainRole("issuer"), async (req, res, next) => {
  try {
    const body = zIssueBody.parse(req.body);
    const issuer = await requireByAddress(req.user!.address);
    sendOk(res, await saveIssuedBatch({ issuer, ...body }), 201);
  } catch (e) {
    next(e);
  }
});

/**
 * Kiểm khô gom MỌI lỗi (H-1, E1): chạy các phép kiểm của tuyến cấp lô trước bước xác minh
 * giao dịch, trước khi issuer tốn gas ký. Không ghi gì. Sai hình dạng thân / lô: 400; còn lại
 * 200 `{ok, problems: [{index, vcId, message}]}` (message = thông điệp của tuyến cấp thật).
 */
router.post("/credentials/check", requireOnChainRole("issuer"), async (req, res, next) => {
  try {
    const body = zIssueCheckBody.parse(req.body);
    const issuer = await requireByAddress(req.user!.address);
    const problems = await collectBatchProblems(issuer, body.root, body.items);
    sendOk(res, { ok: problems.length === 0, problems });
  } catch (e) {
    next(e);
  }
});

/** Kiểm khô của tuyến cấp lại (H-1): mọi phép kiểm trước bước xác minh giao dịch, không ghi gì. */
router.post("/credentials/:vcId/reissue/check", requireOnChainRole("issuer"), async (req, res, next) => {
  try {
    const body = zReissueCheckBody.parse(req.body);
    const issuer = await requireByAddress(req.user!.address);
    await review.checkReissue(param(req.params, "vcId"), { issuer, ...body });
    sendOk(res, { ok: true });
  } catch (e) {
    next(e);
  }
});

/**
 * Cấp lại văn bằng (`vc_anchor::reissue`, C3): neo gốc mới + thu hồi chỉ số cũ với lý do
 * "replaced", một giao dịch. Người gọi là issuer gốc hoặc issuer cha; đổi sang ví mới khi
 * holder cũ đã bị khoá/thu hồi DID (P4.2). 201 trả bản ghi VC mới.
 */
router.post("/credentials/:vcId/reissue", requireOnChainRole("issuer"), async (req, res, next) => {
  try {
    const body = zReissueBody.parse(req.body);
    const issuer = await requireByAddress(req.user!.address);
    sendOk(res, await review.reissueVc(param(req.params, "vcId"), { issuer, ...body }), 201);
  } catch (e) {
    next(e);
  }
});

/**
 * Ví mới của holder (nếu admin đã ghi nhận chuyển danh tính) — chỉ cho issuer đang hoạt
 * động trên chuỗi (GD4: máy chủ không biết issuer đã cấp cho ví nào); mỗi lần tra được ghi
 * audit_log `holder.migration.lookup`, vì mối nối hai ví là thông tin cá nhân.
 */
router.get("/holders/:address/migration", requireOnChainRole("issuer"), async (req, res, next) => {
  try {
    const address = zAddress.parse(param(req.params, "address"));
    const actor = await requireByAddress(req.user!.address);
    await review.issuedToHolder(actor.address, address);
    sendOk(res, await review.migrationOf(address));
  } catch (e) {
    next(e);
  }
});

router.post("/credentials/:vcId/revoke", async (req, res, next) => {
  try {
    const { reason, txHash } = zStatusBody.parse(req.body);
    const actor = await requireByAddress(req.user!.address);
    sendOk(res, await changeStatus(param(req.params, "vcId"), actor, "revoked", reason, txHash));
  } catch (e) {
    next(e);
  }
});

router.post("/credentials/:vcId/suspend", async (req, res, next) => {
  try {
    const { reason, txHash } = zStatusBody.parse(req.body);
    const actor = await requireByAddress(req.user!.address);
    sendOk(res, await changeStatus(param(req.params, "vcId"), actor, "suspended", reason, txHash));
  } catch (e) {
    next(e);
  }
});

// ---------------------------------------------------------------------------
// Uỷ quyền: issuer có bit VC_DELEGATION cấp và quản lý sub-issuer.
// Contract quyết định toàn bộ luật; backend xác minh giao dịch rồi ghi chỉ mục.
// ---------------------------------------------------------------------------

/** Quyền uỷ quyền của chính mình và danh sách sub-issuer mình đã cấp. */
router.get("/delegation", async (req, res, next) => {
  try {
    const actor = await requireByAddress(req.user!.address);
    sendOk(res, await authority.delegationSnapshot(actor));
  } catch (e) {
    next(e);
  }
});

/** Cấp sub-issuer qua uỷ quyền (approve_issuer do issuer ký). */
router.post("/sub-issuers", async (req, res, next) => {
  try {
    const { address, vcTypeMask, expiresAt, txHash } = z
      .object({
        address: zAddress,
        vcTypeMask: z.coerce.number().int().min(1).max(31),
        /** Giây Unix; 0 = vĩnh viễn (chỉ khi chính mình vĩnh viễn). */
        expiresAt: z.coerce.number().int().min(0).default(0),
        txHash: zTxHash,
      })
      .strict()
      .parse(req.body);
    const actor = await requireByAddress(req.user!.address);
    sendOk(res, await authority.approveSubIssuer(actor, address, vcTypeMask, expiresAt, txHash), 201);
  } catch (e) {
    next(e);
  }
});

/** Tạm ngưng / thu hồi sub-issuer do chính mình cấp. Kích hoạt lại thì nhờ admin. */
router.post("/sub-issuers/:address/status", async (req, res, next) => {
  try {
    const address = zAddress.parse(param(req.params, "address"));
    const { status, reason, txHash } = z
      .object({
        status: z.enum(["suspended", "revoked"]),
        reason: z.string().trim().min(2).max(500),
        txHash: zTxHash,
      })
      .strict()
      .parse(req.body);
    const actor = await requireByAddress(req.user!.address);
    sendOk(res, await authority.setSubIssuerStatus(actor, address, status, reason, txHash));
  } catch (e) {
    next(e);
  }
});

/** Gia hạn sub-issuer do chính mình cấp (authority::renew_issuer). */
router.post("/sub-issuers/:address/renew", async (req, res, next) => {
  try {
    const address = zAddress.parse(param(req.params, "address"));
    const { expiresAt, txHash } = z
      .object({ expiresAt: z.number().int().min(1, "expiresAt: phải là số nguyên giây Unix >= 1"), txHash: zTxHash })
      .strict()
      .parse(req.body);
    const actor = await requireByAddress(req.user!.address);
    sendOk(res, await authority.renewSubIssuer(actor, address, expiresAt, txHash));
  } catch (e) {
    next(e);
  }
});

// ---------------------------------------------------------------------------
// C2: issuer cha xem xét văn bằng do sub-issuer của mình cấp.
// ---------------------------------------------------------------------------

router.get("/review/:address/credentials", async (req, res, next) => {
  try {
    const address = zAddress.parse(param(req.params, "address"));
    const { limit, offset } = zPage.parse(req.query);
    const actor = await requireByAddress(req.user!.address);
    sendOk(res, await withEffective(await review.listSubIssuerVcs(actor, address, limit, offset)));
  } catch (e) {
    next(e);
  }
});

/** delegator_suspend_vcs / delegator_revoke_vcs. Kích hoạt lại vẫn chỉ admin. */
router.post("/review/batch", async (req, res, next) => {
  try {
    const { action, vcIds, reason, txHash } = zBatchBody.parse(req.body);
    const actor = await requireByAddress(req.user!.address);
    sendOk(res, await review.batchChangeStatus(actor, "parent", action, vcIds, reason, txHash));
  } catch (e) {
    next(e);
  }
});

export default router;
