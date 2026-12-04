import { Router } from "express";
import { z } from "zod";
import { lookup } from "../services/resolver.service.js";
import { pinJSON, canonicalize, fetchJSON } from "../services/ipfs.service.js";
import { zCid } from "../utils/validate.js";
import { isPublicPinned } from "../services/envelope.service.js";
import { AppError, notFound, badRequest } from "../utils/errors.js";

/** Giới hạn một lần ghim — khớp maxPinBytes bên Go. */
const MAX_PIN_BYTES = 256 * 1024;
import { requireAuth } from "../middleware/auth.js";
import { sendOk, param } from "../utils/http.js";
import { authorityStats, totalDids, indexedCredentials, anchoredBatches, getRootAdmin } from "../chain/registry.js";
import { chainHealth } from "../chain/client.js";
import { cfg } from "../config/index.js";
import { OFFLINE } from "../chain/offline.js";
import { ttlCache } from "../utils/ttl-cache.js";
import { zAddress } from "../utils/validate.js";
import { parsePurpose, statusListCredential } from "../services/status.service.js";
import {
  scanInbox, openInbox, ackInbox, INBOX_TAG_RE, ACK_SECRET_RE,
} from "../services/inbox.service.js";

const router = Router();

/** Ô tra cứu hợp nhất: DID, địa chỉ ví, CID, mã VC hoặc mã giao dịch. */
router.get("/lookup", async (req, res, next) => {
  try {
    const q = z.string().trim().min(3).max(300).parse(req.query.q);
    sendOk(res, await lookup(q));
  } catch (e) {
    next(e);
  }
});

/**
 * Số liệu tổng quan cho trang chủ. Đệm 5 giây: đây là mấy phép tổng hợp riêng
 * biệt, ở chế độ on-chain là nhiều vòng gọi fullnode cho mỗi lượt xem trang.
 * Bộ đếm chậm vài giây thì không ai thấy, nhưng gọi fullnode dồn dập thì thấy.
 *
 * Gói v2: chuỗi không đếm văn bằng toàn cục. `credentials` là số văn bằng trong CHỈ MỤC
 * (`credentialsSource` luôn "db-index"); `batches` là số gốc Merkle đã neo, đọc từ
 * `vc_anchor::root_count` (`batchesSource` "chain", hoặc "db-index" khi offline).
 */
const cachedStats = ttlCache(5_000, async () => {
  const [authority, dids, vcs, batches, chain, root] = await Promise.all([
    authorityStats(),
    totalDids(),
    indexedCredentials(),
    anchoredBatches(),
    chainHealth(),
    getRootAdmin(),
  ]);
  return {
    admins: authority.admins,
    issuers: authority.issuers,
    dids,
    credentials: vcs,
    credentialsSource: "db-index",
    batches,
    batchesSource: OFFLINE ? "db-index" : "chain",
    chainId: chain.chainId,
    ledgerVersion: chain.ledgerVersion,
    rootAdmin: root,
    contract: cfg.CONTRACT_ADDRESS,
  };
});

router.get("/stats", async (_req, res, next) => {
  try {
    sendOk(res, await cachedStats());
  } catch (e) {
    next(e);
  }
});

/**
 * Công khai: danh sách trạng thái của một issuer, kiểu W3C Bitstring Status List — URL mà
 * `credentialStatus.statusListCredential` của VC trỏ tới. purpose = `revocation` |
 * `suspension` (khác → 400). Trả THẲNG tài liệu `BitstringStatusListCredential` không ký,
 * KHÔNG bọc trong phong bì `{success,data}`, để bên xác minh bất kỳ đọc được theo chuẩn.
 */
router.get("/status/:issuer/:purpose", async (req, res, next) => {
  try {
    const issuer = zAddress.parse(param(req.params, "issuer"));
    const purpose = parsePurpose(param(req.params, "purpose"));
    res.json(await statusListCredential(`${req.protocol}://${req.get("host") ?? ""}`, issuer, purpose));
  } catch (e) {
    next(e);
  }
});

/**
 * Công khai: đọc nội dung đã ghim theo CID — như một gateway IPFS. Từ P3, thứ nằm
 * ở đây là DID Document (công khai theo thiết kế). C4: phong bì văn bằng và bản trình
 * bày đã mã hoá KHÔNG được phát lại (404); blob chia sẻ lấy qua GET /verify/share/:token.
 */
router.get("/ipfs/:cid", async (req, res, next) => {
  try {
    const content = await fetchJSON(zCid.parse(param(req.params, "cid")));
    if (!isPublicPinned(content)) throw notFound("Không có nội dung công khai tại CID này");
    sendOk(res, content);
  } catch (e) {
    next(e);
  }
});

// ---------------------------------------------------------------------------
// Hộp thư mù (GD4, Phụ lục D): KHÔNG đăng nhập — máy chủ không được biết ai đang nhận.
// ---------------------------------------------------------------------------

const zInboxTag = z.string().regex(INBOX_TAG_RE, "tag phải là 0x + 32 ký tự hex thường");

/** Query `/inbox/scan`: `after` ≥ 0 (mặc định 0), `limit` 1..500 (mặc định 200); chỉ nhận chữ số thập phân. */
const zScanQuery = z
  .object({
    after: z
      .string()
      .regex(/^[0-9]+$/, "after phải là số nguyên không âm")
      .transform(Number)
      .pipe(z.number().int().safe())
      .default("0"),
    limit: z
      .string()
      .regex(/^[0-9]+$/, "limit phải là số nguyên thập phân")
      .transform(Number)
      .pipe(z.number().int().min(1).max(500))
      .default("200"),
  })
  .strict();

/** Quét: `{ items: [{seq, epk}], next }` — chỉ lộ epk của mục holder, tăng dần theo seq. */
router.get("/inbox/scan", async (req, res, next) => {
  try {
    const { after, limit } = zScanQuery.parse(req.query);
    sendOk(res, await scanInbox(after, limit));
  } catch (e) {
    next(e);
  }
});

const zAckSecret = z.string().regex(ACK_SECRET_RE, "ackSecret phải là 0x + 64 ký tự hex thường");

/** Số phần tử tối đa của một lô hộp thư (open-batch, ack-batch). */
const MAX_INBOX_BATCH = 50;

/** Thân open-batch: 1..50 mục `{tag, ackSecret}`, không trường lạ; sai bất kỳ mục nào → 400 cả yêu cầu. */
const zOpenBatchBody = z
  .object({
    items: z.array(z.object({ tag: zInboxTag, ackSecret: zAckSecret }).strict()).min(1).max(MAX_INBOX_BATCH),
  })
  .strict();

/** Thân ack-batch: như open-batch, mỗi mục thêm `keep` (bắt buộc, như ack đơn). */
const zAckBatchBody = z
  .object({
    items: z
      .array(z.object({ tag: zInboxTag, ackSecret: zAckSecret, keep: z.boolean() }).strict())
      .min(1)
      .max(MAX_INBOX_BATCH),
  })
  .strict();

function rejectDuplicateTags(items: { tag: string }[]): void {
  if (new Set(items.map((i) => i.tag)).size !== items.length) {
    throw badRequest("items: có tag trùng lặp trong cùng yêu cầu");
  }
}

/**
 * Mở theo lô (thay GET /inbox/:tag, đã bỏ): thân → số phần tử → định dạng từng mục → tag trùng
 * (mọi lỗi này 400 cả yêu cầu); rồi từng mục độc lập, theo thứ tự gửi: ok | not_found | forbidden.
 * Luôn HTTP 200.
 */
router.post("/inbox/open-batch", async (req, res, next) => {
  try {
    const { items } = zOpenBatchBody.parse(req.body);
    rejectDuplicateTags(items);
    const out = [];
    for (const it of items) out.push(await openInbox(it.tag, it.ackSecret));
    sendOk(res, { items: out });
  } catch (e) {
    next(e);
  }
});

/** Xác nhận theo lô: kiểm hình dạng như open-batch; từng mục có ngữ nghĩa của ack đơn. Luôn HTTP 200. */
router.post("/inbox/ack-batch", async (req, res, next) => {
  try {
    const { items } = zAckBatchBody.parse(req.body);
    rejectDuplicateTags(items);
    const out = [];
    for (const it of items) {
      try {
        const r = await ackInbox(it.tag, it.ackSecret, it.keep);
        out.push({
          tag: it.tag,
          status: "ok",
          deliveredAt: r.deliveredAt.toISOString(),
          purgeAfter: r.purgeAfter ? r.purgeAfter.toISOString() : null,
        });
      } catch (e) {
        if (e instanceof AppError && e.status === 404) out.push({ tag: it.tag, status: "not_found" });
        else if (e instanceof AppError && e.status === 403) out.push({ tag: it.tag, status: "forbidden" });
        else throw e;
      }
    }
    sendOk(res, { items: out });
  } catch (e) {
    next(e);
  }
});

/** Xác nhận đã nhận: định dạng tag → thân → tồn tại (404) → bí mật (403) → cập nhật. */
router.post("/inbox/:tag/ack", async (req, res, next) => {
  try {
    const tag = zInboxTag.parse(param(req.params, "tag"));
    const { ackSecret, keep } = z
      .object({ ackSecret: z.string().regex(ACK_SECRET_RE, "ackSecret phải là 0x + 64 ký tự hex thường"), keep: z.boolean() })
      .strict()
      .parse(req.body);
    const r = await ackInbox(tag, ackSecret, keep);
    sendOk(res, { deliveredAt: r.deliveredAt.toISOString(), purgeAfter: r.purgeAfter ? r.purgeAfter.toISOString() : null });
  } catch (e) {
    next(e);
  }
});

/** Ghim JSON lên IPFS — cần đăng nhập để tránh bị lạm dụng làm kho lưu trữ. */
router.post("/ipfs/pin", requireAuth, async (req, res, next) => {
  try {
    const { json, name } = z
      .object({ json: z.record(z.unknown()), name: z.string().trim().min(1).max(120) })
      .strict()
      .parse(req.body);
    // Văn bằng/DID Document thật chỉ vài KB. Không giới hạn thì ai tự đăng ký được
    // tài khoản holder đều ghim được ~2 MB mỗi yêu cầu vào ipfs_objects (S-07).
    const size = Buffer.byteLength(canonicalize(json));
    if (size > MAX_PIN_BYTES) {
      throw new AppError(413, `Nội dung ghim ${size} byte, vượt giới hạn ${MAX_PIN_BYTES} byte`, "PAYLOAD_TOO_LARGE");
    }
    sendOk(res, await pinJSON(json, name), 201);
  } catch (e) {
    next(e);
  }
});

export default router;
