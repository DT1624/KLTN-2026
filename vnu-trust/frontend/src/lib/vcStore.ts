/**
 * Nối lớp mã hoá (vcCrypto.ts) với API — P3, 13/11/2026; gói v2, 25/11/2026.
 *
 * Máy chủ chỉ giữ siêu dữ liệu (loại, ngày, trạng thái, chỉ số bit, bằng chứng Merkle) và
 * PHONG BÌ mã hoá của từng văn bằng (bảng `vc_envelopes`, không còn ghim lên IPFS). Trình
 * duyệt tải phong bì qua `GET /holder|issuer/credentials/:vcId/envelope`, giải mã bằng khoá
 * riêng đang mở trong ví, rồi TỰ KIỂM với gốc Merkle đã neo — thay cho phép kiểm máy chủ
 * không còn làm được.
 */
import { api } from "./api";
import { vcIdHash } from "./vcid";
import { addressFromPublicKeyHex } from "./wallet";
import { leafOf, verifyProof } from "./merkle";
import {
  sealForInbox, decryptCredential, checkCredential, encryptShare, decryptShare,
  type SealedForInbox, type ShareBlob,
} from "./vcCrypto";
import type { VaultRecord } from "./vault";

interface WalletLike { address: string; publicKeyHex: string; keyPair: { privateKey: Uint8Array } }

export interface OpenedCredential { plain: Record<string, unknown>; problems: string[] }

/**
 * Giải mã một bản ghi trong két (của holder hoặc issuer) và tự kiểm nó. GĐ4: máy chủ không còn
 * phục vụ phong bì theo người nhận, nên đọc luôn đi từ két trên thiết bị.
 */
export async function openRecord(rec: VaultRecord, wallet: WalletLike): Promise<OpenedCredential> {
  const m = rec.meta;
  const plain = await decryptCredential(rec.envelope, { address: wallet.address, privateKey: wallet.keyPair.privateKey });
  const problems = checkCredential(plain, {
    vcId: rec.vcId, contentHash: m.contentHash, holderDid: m.holderDid, vcIdHash: vcIdHash(rec.vcId),
    statusIndex: m.statusIndex,
  }, rec.envelope);
  // Bằng chứng Merkle phải dẫn từ lá của nội dung này lên gốc đã neo.
  if (m.merkleRoot && !verifyProof(leafOf(m.contentHash), m.merkleProof ?? [], m.merkleRoot)) {
    problems.push("Bằng chứng Merkle không dẫn tới gốc đã neo");
  }
  return { plain, problems };
}

/**
 * Issuer niêm phong nội dung cho holder và chính mình; trả về PHONG BÌ (đối tượng) để
 * gửi thẳng trong thân `POST /issuer/credentials` — không ghim IPFS. Khoá công khai của
 * holder lấy từ danh bạ công khai — không cần holder trực tuyến.
 */
export async function sealCredential(
  vc: Record<string, unknown>, vcIdHash: string, holderAddress: string, wallet: WalletLike,
): Promise<SealedForInbox> {
  const holder = await api.get<{ public_key_hex: string }>(`/entities/by-address/${holderAddress}`);
  // L-4: không tin khoá công khai do máy chủ trả — nó phải dẫn ra đúng địa chỉ người nhận,
  // nếu không văn bằng sẽ được mã hoá cho một khoá lạ.
  let derived: string;
  try {
    derived = addressFromPublicKeyHex(holder.public_key_hex);
  } catch {
    throw new Error("Khoá công khai của người nhận do máy chủ trả về không hợp lệ — không mã hoá văn bằng");
  }
  if (derived.toLowerCase() !== holderAddress.trim().toLowerCase()) {
    throw new Error("Khoá công khai của người nhận không khớp địa chỉ ví người nhận — không mã hoá văn bằng");
  }
  return sealForInbox(vc, vcIdHash, [
    { address: holderAddress, role: "holder", ed25519PubHex: holder.public_key_hex },
    { address: wallet.address, role: "issuer", ed25519PubHex: wallet.publicKeyHex },
  ]);
}

/**
 * Mã hoá gói chia sẻ (SharePayload) — KHÔNG ghim IPFS: bản mã đi thẳng trong thân
 * `POST /holder/presentations` (trường `blob`); khoá để đặt vào `#k=` của liên kết.
 */
export async function sealPresentation(payload: object): Promise<{ blob: ShareBlob; key: string }> {
  return encryptShare(payload as Record<string, unknown>);
}

/** Giải mã bản mã do `GET /verify/share/:token` trả (trường `blob`) bằng khoá trong `#k=`. */
export async function openPresentation(blob: ShareBlob, key: string): Promise<Record<string, unknown>> {
  return decryptShare(blob, key);
}

/** Tách mã chia sẻ và khoá từ một liên kết dán vào (…/verify/<token>#k=<key>) hoặc mã trơn. */
export function parseShareInput(input: string): { token: string; key: string | null } {
  const s = input.trim();
  const m = s.match(/verify\/([^#?/\s]+)(?:[^#]*)?(?:#k=([A-Za-z0-9_-]+))?/);
  if (m) return { token: decodeURIComponent(m[1]!), key: m[2] ?? null };
  const [token, frag] = s.split("#k=");
  return { token: token ?? "", key: frag || null };
}
