import { Router } from "express";
import { z } from "zod";
import {
  openShareToken, verifyPresentation, saveVerification, verificationHistory,
} from "../services/vp.service.js";
import { requireAuth } from "../middleware/auth.js";
import { sendOk, param } from "../utils/http.js";
import { zPage } from "../utils/validate.js";

const router = Router();

// Tuyến chia sẻ phía bên xác minh: đặt trước handler nên phản hồi lỗi (errorHandler) cũng giữ header.
router.use("/share", (_req, res, next) => {
  res.set("Cache-Control", "no-store");
  next();
});

/**
 * Công khai: xem nhanh một liên kết chia sẻ (bên xác minh vừa quét QR,
 * chưa cần đăng nhập). Chỉ trả về siêu dữ liệu, chưa chạy xác minh đầy đủ.
 */
router.get("/share/:token", async (req, res, next) => {
  try {
    sendOk(res, await openShareToken(param(req.params, "token")));
  } catch (e) {
    next(e);
  }
});

/**
 * Thân yêu cầu xác minh (P3): bản trình bày mà TRÌNH DUYỆT người xác minh vừa giải
 * mã bằng khoá trong fragment liên kết. Máy chủ chạy 7 bước trên bản này rồi bỏ đi —
 * không lưu bản rõ, chỉ lưu báo cáo.
 */
const zVerifyBody = z.object({ vp: z.record(z.unknown()) }).strict();

/** Công khai: chạy đủ 7 bước xác minh cho một liên kết chia sẻ. */
router.post("/share/:token", async (req, res, next) => {
  try {
    const { vp } = zVerifyBody.parse(req.body);
    sendOk(res, await verifyPresentation(param(req.params, "token"), vp));
  } catch (e) {
    next(e);
  }
});

/** Có đăng nhập: xác minh rồi lưu lại vào lịch sử của bên xác minh. */
router.post("/share/:token/record", requireAuth,
  async (req, res, next) => {
    try {
      const { vp } = zVerifyBody.parse(req.body);
      const report = await verifyPresentation(param(req.params, "token"), vp);
      await saveVerification(report.vpId, req.user!.address, report);
      sendOk(res, report);
    } catch (e) {
      next(e);
    }
  });

router.get("/history", requireAuth,
  async (req, res, next) => {
    try {
      const { limit, offset } = zPage.parse(req.query);
      sendOk(res, await verificationHistory(req.user!.address, limit, offset));
    } catch (e) {
      next(e);
    }
  });

export default router;
