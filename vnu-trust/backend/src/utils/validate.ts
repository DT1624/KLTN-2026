import { z } from "zod";

/**
 * Địa chỉ ví: 0x + 1..64 hex, chuẩn hoá ngay tại tầng nhập về DẠNG DUY NHẤT
 * 0x + 64 hex chữ thường — đúng dạng chuỗi dùng khi hỏi quyền.
 *
 * Trước đây chỉ hạ chữ thường: "0xede7…" (rút gọn của root 0x0ede7…) là một
 * chuỗi khác với bản đầy đủ nên lọt UNIQUE, nhưng chuỗi lại chuẩn hoá nó về
 * đúng root — ai cũng đăng ký được "root" bằng khoá của mình (S-01).
 */
export const zAddress = z
  .string()
  .trim()
  .regex(/^0x[0-9a-fA-F]{1,64}$/, "Địa chỉ ví không hợp lệ")
  .transform((v) => "0x" + v.slice(2).toLowerCase().padStart(64, "0"));

/** Hash 32 byte dạng hex, có hoặc không có tiền tố 0x. */
export const zHash32 = z
  .string()
  .trim()
  .regex(/^(0x)?[0-9a-fA-F]{64}$/, "Hash phải là 32 byte (64 ký tự hex)")
  .transform((v) => (v.startsWith("0x") ? v.toLowerCase() : "0x" + v.toLowerCase()));

export const zTxHash = z
  .string()
  .trim()
  .regex(/^0x[0-9a-fA-F]{64}$/, "txHash phải là 0x + 64 ký tự hex")
  .transform((v) => v.toLowerCase());

/** Khoá công khai Ed25519: 32 byte hex. */
export const zPublicKey = z
  .string()
  .trim()
  .regex(/^(0x)?[0-9a-fA-F]{64}$/, "Khoá công khai Ed25519 phải là 32 byte")
  .transform((v) => (v.startsWith("0x") ? v.toLowerCase() : "0x" + v.toLowerCase()));

/** Chữ ký Ed25519: 64 byte hex. */
export const zSignature = z
  .string()
  .trim()
  .regex(/^(0x)?[0-9a-fA-F]{128}$/, "Chữ ký Ed25519 phải là 64 byte")
  .transform((v) => (v.startsWith("0x") ? v.toLowerCase() : "0x" + v.toLowerCase()));

/**
 * CID của IPFS. Chấp nhận CIDv0 (Qm...) và CIDv1 (bafy/bafk...).
 * Contract hiện KHÔNG kiểm tra CID rỗng (xem F-06 trong CONTRACT_AUDIT.md),
 * nên backend phải chặn ở đây.
 */
export const zCid = z
  .string()
  .trim()
  .min(1, "CID không được rỗng")
  .regex(/^(Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{58,})$/, "CID không đúng định dạng IPFS");

export const zDid = z
  .string()
  .trim()
  .min(1)
  .max(256)
  .regex(/^did:[a-z0-9]+:[\w.:%-]+$/i, "DID không đúng định dạng");

export const zRole = z.enum(["root", "admin", "issuer", "holder", "verifier"]);

/**
 * Loại của MỘT văn bằng: đúng một bit trong 6 bit đã định nghĩa (1, 2, 4, …, 32).
 * Contract từ chối `vc_type` nhiều bit (`E_INVALID_VC_TYPE`), nên chặn ngay ở đây.
 * Khác với `vcTypeMask` của issuer — mask thì được nhiều bit (1..63).
 */
export const zVcType = z
  .number()
  .int()
  .refine((v) => v >= 1 && v <= 32 && (v & (v - 1)) === 0, "vcType phải là đúng một loại văn bằng (1, 2, 4, 8, 16 hoặc 32)");

/**
 * Lý do đổi trạng thái VC. Gói v2 ghi nguyên văn lên chuỗi và hợp đồng từ chối quá
 * 64 byte (E_REASON_TOO_LONG, 3024) — chặn sớm theo BYTE UTF-8, không theo ký tự.
 */
export const zStatusReason = z
  .string()
  .trim()
  .min(2)
  .refine((s) => Buffer.byteLength(s, "utf8") <= 64, "Lý do dài tối đa 64 byte (UTF-8)");

const zDecimal = (name: string) => z.string().regex(/^[0-9]+$/, `${name} phải là số nguyên thập phân`).transform(Number);

/**
 * Phân trang của các tuyến danh sách (vòng 89, S2): `limit` 1..100 (mặc định 50), `offset`
 * 0..2147483647 (mặc định 0); chỉ nhận chữ số thập phân (rỗng, âm, thập phân, `1e2` ⇒ 400);
 * khoá truy vấn lạ ⇒ 400. Tuyến cần thêm bộ lọc thì `.extend({...}).strict()`.
 */
export const zPage = z
  .object({
    limit: zDecimal("limit").pipe(z.number().int().min(1).max(100)).default("50"),
    offset: zDecimal("offset").pipe(z.number().int().min(0).max(2147483647)).default("0"),
  })
  .strict();

/** Gốc Merkle trong query: 0x + 64 hex chữ thường (đúng dạng đã lưu). */
export const zMerkleRootQuery = z.string().regex(/^0x[0-9a-f]{64}$/, "merkleRoot phải là 0x + 64 ký tự hex thường");

export const zPagination = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(20),
  offset: z.coerce.number().int().min(0).default(0),
});
