/**
 * Tài liệu danh sách trạng thái (W3C `BitstringStatusListCredential`) do đơn vị cấp ký trong trình duyệt.
 *
 * Dải bit lấy từ chuỗi (16.384 byte, bit 0 ở bên trái nhất) nên tài liệu chỉ đóng gói lại sự thật trên chuỗi kèm chữ
 * ký, để bên thứ ba kiểm trạng thái văn bằng theo chuẩn W3C mà không cần đọc chuỗi. Bộ xác minh của hệ thống không dùng nó.
 * Hình dạng phải đúng như backend-go/internal/handlers/status_signed.go (dịch vụ từ chối trường lạ).
 * Không dùng `import.meta.env` (chạy dưới tsx).
 */
import { createProof } from "./dataIntegrity";
import { STATUS_LIST_SIZE } from "./statusPick";
import { toB64url } from "./vcCrypto";
import type { UnlockedWallet } from "./wallet";

export type ListPurpose = "revocation" | "suspension";

const DAY_MS = 86_400_000;
/** Hạn của một bản ký; dịch vụ nhận tối đa 30 ngày. */
const SIGN_DAYS = 14;
/** Còn ít hơn chừng này ngày thì nhắc ký lại. */
const SOON_DAYS = 3;
/** Mili giây bên đọc nên hỏi lại, bằng thời gian đệm của `GET /status`. Khớp statusListTTL bên Go. */
const LIST_TTL_MS = 5000;

/** `encodedList`: "u" + base64url không đệm của GZIP(dải bit). */
async function encodeList(bits: Uint8Array): Promise<string> {
  const gz = new Blob([bits as unknown as BlobPart]).stream().pipeThrough(new CompressionStream("gzip"));
  return "u" + toB64url(new Uint8Array(await new Response(gz).arrayBuffer()));
}

/** Dựng và ký tài liệu cho một mục đích. `url` là đúng `statusListCredential` ghi trong văn bằng. */
export async function signStatusList(inp: {
  wallet: UnlockedWallet;
  purpose: ListPurpose;
  /** Dải bit của đúng mục đích này, vừa đọc từ chuỗi. */
  bits: Uint8Array;
  url: string;
  now?: Date;
}): Promise<Record<string, unknown>> {
  if (inp.bits.length * 8 !== STATUS_LIST_SIZE) throw new Error("Dải bit trạng thái sai độ dài");
  const from = inp.now ?? new Date();
  return createProof({
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    id: inp.url,
    type: ["VerifiableCredential", "BitstringStatusListCredential"],
    issuer: inp.wallet.did,
    validFrom: from.toISOString(),
    validUntil: new Date(from.getTime() + SIGN_DAYS * DAY_MS).toISOString(),
    credentialSubject: {
      id: `${inp.url}#list`,
      type: "BitstringStatusList",
      statusPurpose: inp.purpose,
      encodedList: await encodeList(inp.bits),
      ttl: LIST_TTL_MS,
    },
  }, { wallet: inp.wallet, purpose: "assertionMethod", created: from.toISOString() });
}

/** Một mục của `GET /issuer/status-list/signed`. */
export interface SignedListState {
  purpose: ListPurpose;
  state: "none" | "current" | "stale" | "expired";
  validFrom: string | null;
  validUntil: string | null;
}

/** Câu trạng thái cho giao diện; `resign` = nên ký lại (chưa từng ký thì không nhắc). */
export function signedListLabel(s: SignedListState, now = Date.now()): { tone: "ok" | "warn" | "muted"; text: string; resign: boolean } {
  switch (s.state) {
    case "none": return { tone: "muted", text: "Chưa có bản ký", resign: false };
    case "stale": return { tone: "warn", text: "Đã lỗi thời", resign: true };
    case "expired": return { tone: "warn", text: "Đã hết hạn", resign: true };
    case "current":
      return Date.parse(s.validUntil ?? "") - now > SOON_DAYS * DAY_MS
        ? { tone: "ok", text: "Đang khớp chuỗi", resign: false }
        : { tone: "warn", text: "Sắp hết hạn", resign: true };
  }
}
