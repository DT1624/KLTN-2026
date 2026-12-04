import { Router } from "express";
import { z } from "zod";
import {
  createPresentation, listByHolder as listVps, listShareTokens, revokeShareToken,
} from "../services/vp.service.js";
import { requireByAddress } from "../services/entity.service.js";
import { requireAuth } from "../middleware/auth.js";
import { sendOk, param } from "../utils/http.js";
import { zDid, zHash32, zPage } from "../utils/validate.js";

const router = Router();
router.use(requireAuth);

// GD4 (hộp thư mù): máy chủ không còn biết văn bằng nào của holder nào, nên các tuyến
// GET /holder/credentials[/:vcId[/envelope]] đã BỎ (rơi về 404 "Không có tuyến"). Holder
// nhận văn bằng qua /api/inbox (không đăng nhập), xem inbox.routes.ts.

router.get("/presentations", async (req, res, next) => {
  try {
    sendOk(res, await listVps(req.user!.did));
  } catch (e) {
    next(e);
  }
});

/** Tạo VP + liên kết chia sẻ có hạn. */
router.post("/presentations", async (req, res, next) => {
  try {
    const body = z
      .object({
        vpId: z.string().trim().min(8).max(200),
        verifierDid: zDid.nullable().default(null),
        blob: z.record(z.unknown()),
        vpHash: zHash32,
        proofValue: z.string().trim().min(16),
        challenge: z.string().trim().max(200).nullable().default(null),
        ttlSeconds: z.coerce.number().int().min(60).max(604800).default(3600),
      })
      .strict()
      .parse(req.body);
    const holder = await requireByAddress(req.user!.address);
    const { vp, share } = await createPresentation({ holder, ...body });
    sendOk(res, { vp, share: { token: share.token, expiresAt: share.expires_at } }, 201);
  } catch (e) {
    next(e);
  }
});

router.get("/shares", async (req, res, next) => {
  try {
    const { limit, offset } = zPage.parse(req.query);
    sendOk(res, await listShareTokens(req.user!.did, limit, offset));
  } catch (e) {
    next(e);
  }
});

router.delete("/shares/:token", async (req, res, next) => {
  try {
    await revokeShareToken(param(req.params, "token"), req.user!.did, req.user!.address);
    sendOk(res, { revoked: true });
  } catch (e) {
    next(e);
  }
});

export default router;
