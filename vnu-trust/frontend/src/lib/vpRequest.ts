/**
 * YÊU CẦU XÁC MINH: bên xác minh phát yêu cầu có mã một lần, người học ký bản trình bày cho ĐÚNG yêu cầu đó.
 *
 *   yêu cầu  = {v, id, aud, nonce, epk, types?, fields?, conditions?, note?, exp} + chữ ký Ed25519 của ví bên xác minh
 *              → nằm trọn trong phần # của liên kết / mã QR, máy chủ không thấy.
 *   trả lời  = bản trình bày (domain = aud, challenge = nonce) mã hoá cho khoá tạm `epk`:
 *              X25519(khoá tạm người gửi, epk) → HKDF-SHA256(salt = epk gửi ‖ epk nhận, info = nhãn + băm yêu cầu)
 *              → AES-256-GCM (aad = nhãn + băm yêu cầu), nên bản mã gắn với toàn bộ nội dung yêu cầu.
 *
 * Theo tinh thần OpenID4VP, KHÔNG tuyên bố tương thích. Giới hạn: kẻ đứng giữa chuyển tiếp chính yêu cầu thật thì chữ ký
 * vẫn đúng, nên người học phải nhìn DID/tên bên hỏi rồi mới ký.
 *
 * Thuần: không đụng `import.meta.env`, chạy được dưới tsx.
 */
import { x25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { sha3_256 } from "@noble/hashes/sha3";
import { bytesToHex, randomBytes } from "@noble/hashes/utils";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, verifySignature, type UnlockedWallet } from "./wallet";
import { b64, concat, fromB64url, gcm, hexToBytes, toB64url, unb64, VC_ALG, type ShareBlob } from "./vcCrypto";
import { ISSUABLE_VC_TYPES } from "./constants";
import { formatGpa } from "./catalog";

/** Nhãn phân tách miền: chữ ký yêu cầu không dùng lại được cho đăng nhập, văn bằng hay bản trình bày. */
export const REQUEST_LABEL = "vnu-trust/vp-request/v2";
const ANSWER_LABEL = "vnu-trust/vp-answer/v1";

/** Trường được đặt điều kiện, và phép so cố định theo trường (không cho chọn tuỳ ý để bên nhận không phải đoán nghĩa). */
export type ConditionField = "issuer" | "majorCode" | "classification" | "graduationYear" | "gpa";
export type ConditionOp = "in" | "gte" | "between";
export type Condition =
  | { field: "issuer"; op: "in"; value: string[] }
  | { field: "majorCode"; op: "in"; value: string[] }
  | { field: "classification"; op: "gte"; value: string }
  | { field: "graduationYear"; op: "between"; value: [number, number] }
  /** GPA thang 4 nhân 100, số nguyên 0..400. */
  | { field: "gpa"; op: "gte"; value: number };

export const CONDITION_FIELDS: readonly ConditionField[] = ["issuer", "majorCode", "classification", "graduationYear", "gpa"];
export const CONDITION_OP: Record<ConditionField, ConditionOp> = { issuer: "in", majorCode: "in", classification: "gte", graduationYear: "between", gpa: "gte" };
/** Giới hạn để mã QR gọn: mỗi điều kiện `in` có tối đa chừng này giá trị, và cả yêu cầu có tối đa chừng này điều kiện. */
export const MAX_CONDITIONS = 6;
export const MAX_ISSUERS = 5;
export const MAX_MAJOR_CODES = 10;
const MAX_CLASSIFICATION_LEN = 40;
export const MIN_GRAD_YEAR = 1950;
/** Thuộc tính người học phải tiết lộ để bên hỏi kiểm điều kiện; đơn vị cấp lấy từ văn bằng đã ký nên không cần. */
const CONDITION_NEEDS: Record<ConditionField, string | null> = {
  issuer: null, majorCode: "vnu:majorCode", classification: "vnu:classification", graduationYear: "vnu:graduationYear", gpa: "vnu:gpa",
};

export interface VpRequest {
  v: 2;
  /** Mã hộp trả lời trên máy chủ (16 byte ngẫu nhiên, base64url). */
  id: string;
  /** DID bên xác minh. */
  aud: string;
  /** Mã một lần (16 byte ngẫu nhiên, base64url). */
  nonce: string;
  /** Khoá công khai X25519 tạm (32 byte, base64url). */
  epk: string;
  /** Bit loại văn bằng muốn xem, tăng dần; vắng = loại nào cũng được. */
  types?: number[];
  /** Thuộc tính muốn xem (khoá `vnu:…` của credentialSubject); vắng = không nêu riêng. */
  fields?: string[];
  /** Điều kiện giá trị (cần ĐỒNG THỜI thoả trên cùng một văn bằng); vắng = chỉ hỏi loại và thuộc tính như phiên bản trước. */
  conditions?: Condition[];
  note?: string;
  /** Hạn, giây Unix. */
  exp: number;
}
/** Yêu cầu kèm khoá công khai (hex, không 0x) và chữ ký (hex, không 0x). Khoá tự chứng thực: phải dẫn ra đúng địa chỉ trong `aud`. */
export interface SignedRequest { req: VpRequest; pk: string; sig: string }

/** Trả lời đã mã hoá; máy chủ kiểm đúng năm trường này. */
export interface VpAnswerBlob extends ShareBlob { epk: string }

/**
 * Phần bên xác minh giữ trên thiết bị để mở trả lời. Không có khoá hay bí mật nào ở dạng rõ: khoá tạm và bí mật đọc dẫn từ
 * `seed` CÙNG khoá ví (requestKeys), nên ví đang khoá thì kho này vô dụng, còn xoá `seed` thì khoá ví cũng không mở lại được.
 */
export interface PendingRequest {
  code: string;
  /** 32 byte ngẫu nhiên của riêng yêu cầu này, base64url. */
  seed: string;
  /** Giờ máy chủ trừ giờ máy này (ms), đo lúc tạo: mọi so hạn dùng giờ máy chủ. */
  skew: number;
  /** Trả lời vừa lấy về (máy chủ đã xoá bản của nó): giữ tới khi hiện xong báo cáo, để F5 hay rời trang không làm mất. */
  answer?: ReceivedAnswer;
}
/** `at`: lúc nhận theo giờ máy chủ (ms). `inTime`: máy chủ xác nhận trả lời được NỘP trong hạn. */
export interface ReceivedAnswer { blob: VpAnswerBlob; at: number; inTime: boolean }

export const MAX_NOTE_LEN = 140;
export const REQUEST_TTLS = [300, 900, 3600] as const;
/** Thuộc tính bên xác minh chọn được, đúng khoá của vcBuild.ts. */
export const REQUESTABLE_FIELDS = [
  "vnu:fullName", "vnu:dateOfBirth", "vnu:studentId", "vnu:majorCode", "vnu:major", "vnu:faculty", "vnu:graduationYear", "vnu:classification",
  "vnu:gpa", "vnu:totalCredits", "vnu:courses", "vnu:certificateName", "vnu:result",
] as const;

const BAD = "Liên kết hoặc mã QR này không phải yêu cầu xác minh hợp lệ của VNU-Trust.";
const BAD_OLD = "Liên kết hoặc mã QR này không phải yêu cầu xác minh hợp lệ của VNU-Trust (phiên bản cũ). Hãy xin bên hỏi tạo yêu cầu mới.";
const MAJOR_RE = /^\d{7}$/;
const ID_RE = /^[A-Za-z0-9_-]{22}$/;
const KEY_RE = /^[A-Za-z0-9_-]{43}$/;
const AUD_RE = /^did:vnu:(?:[a-z]+:)?(0x[0-9a-f]{64})$/;
const FIELD_RE = /^vnu:[A-Za-z0-9]{1,40}$/;
// Ký tự điều khiển, ký tự vô hình và đổi chiều chữ: có thể làm người học đọc sai lời nhắn.
const NOTE_BAD_RE = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/;

const enc = new TextEncoder();

/** Địa chỉ ví trong DID bên xác minh. */
export function addressOfAud(aud: string): string {
  const m = AUD_RE.exec(aud);
  if (!m) throw new Error(BAD);
  return m[1]!;
}

const distinct = (xs: unknown[]) => new Set(xs).size === xs.length;
/** Một điều kiện đúng hình dạng: trường nào phép nấy, giá trị đúng kiểu và giới hạn; trường lạ ⇒ không hợp lệ. */
export function conditionOk(c: unknown): c is Condition {
  if (typeof c !== "object" || c === null || Array.isArray(c)) return false;
  const x = c as Record<string, unknown>;
  const keys = Object.keys(x);
  if (keys.length !== 3 || !["field", "op", "value"].every((k) => keys.includes(k))) return false;
  const f = x.field as ConditionField;
  if (!CONDITION_FIELDS.includes(f) || x.op !== CONDITION_OP[f]) return false;
  const v = x.value;
  switch (f) {
    case "issuer": return Array.isArray(v) && v.length >= 1 && v.length <= MAX_ISSUERS && v.every((d) => typeof d === "string" && AUD_RE.test(d)) && distinct(v);
    case "majorCode": return Array.isArray(v) && v.length >= 1 && v.length <= MAX_MAJOR_CODES && v.every((m) => typeof m === "string" && MAJOR_RE.test(m)) && distinct(v);
    case "classification": return typeof v === "string" && v.length >= 1 && v.length <= MAX_CLASSIFICATION_LEN && !NOTE_BAD_RE.test(v) && v === v.trim();
    case "graduationYear": {
      const max = new Date().getFullYear() + 1;
      return Array.isArray(v) && v.length === 2 && v.every((y) => Number.isInteger(y) && y >= MIN_GRAD_YEAR && y <= max) && (v[0] as number) <= (v[1] as number);
    }
    case "gpa": return typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 400;
  }
}

/** Thuộc tính người học phải tiết lộ để kiểm các điều kiện này (không trùng, theo thứ tự điều kiện). */
export const conditionFields = (conds: Condition[] | undefined): string[] =>
  [...new Set((conds ?? []).flatMap((c) => { const n = CONDITION_NEEDS[c.field]; return n ? [n] : []; }))];

/** Điều kiện bằng chữ dễ hiểu cho người đọc; `didName` cho phép thay DID đơn vị bằng tên nếu biết. */
export function describeCondition(c: Condition, didName: (did: string) => string = (d) => d): string {
  switch (c.field) {
    case "issuer": return `Đơn vị cấp là một trong: ${c.value.map(didName).join(", ")}`;
    case "majorCode": return `Mã ngành là một trong: ${c.value.join(", ")}`;
    case "classification": return `Xếp loại từ ${c.value} trở lên`;
    case "graduationYear": return c.value[0] === c.value[1] ? `Tốt nghiệp năm ${c.value[0]}` : `Tốt nghiệp từ năm ${c.value[0]} đến năm ${c.value[1]}`;
    case "gpa": return `GPA từ ${formatGpa(c.value)} trở lên`;
  }
}

/** Kiểm hình dạng yêu cầu (đúng trường, đúng giới hạn); sai thì ném lỗi. */
function assertRequest(r: VpRequest): void {
  const allBits = ISSUABLE_VC_TYPES.map((t) => t.bit);
  const ok = r.v === 2 && ID_RE.test(r.id) && ID_RE.test(r.nonce) && KEY_RE.test(r.epk) && AUD_RE.test(r.aud)
    && Number.isSafeInteger(r.exp) && r.exp > 0
    && (r.types === undefined || (r.types.length > 0 && r.types.every((t, i) => allBits.includes(t) && (i === 0 || t > r.types![i - 1]!))))
    && (r.fields === undefined || (r.fields.length > 0 && r.fields.length <= 20 && r.fields.every((f) => FIELD_RE.test(f))
      && new Set(r.fields).size === r.fields.length))
    && (r.conditions === undefined || (Array.isArray(r.conditions) && r.conditions.length > 0 && r.conditions.length <= MAX_CONDITIONS && r.conditions.every(conditionOk)))
    && (r.note === undefined || (r.note.length > 0 && r.note.length <= MAX_NOTE_LEN && !NOTE_BAD_RE.test(r.note)));
  if (!ok) throw new Error(BAD);
}

const signedText = (r: VpRequest) => `${REQUEST_LABEL}\n${canonicalize(r)}`;

export function signRequest(wallet: UnlockedWallet, req: VpRequest): SignedRequest {
  assertRequest(req);
  return { req, pk: wallet.publicKeyHex.replace(/^0x/, ""), sig: signMessage(wallet, signedText(req)).replace(/^0x/, "") };
}

// ---------- Mã hoá gọn cho QR ----------

/**
 * `2.id.nonce.epk.exp.aud.pk.sig[.phụ]`: các đoạn vốn đã an toàn cho URL nên không bọc base64 lần nữa. Phần phụ (chỉ khi có)
 * là base64url của JSON {t: mặt nạ loại, f: thuộc tính bỏ tiền tố vnu:, c: điều kiện [[mã trường, giá trị]…], n: lời nhắn}.
 * Phép so không ghi trong `c`: nó cố định theo trường (CONDITION_OP) nên bỏ đi cho gọn và không có chỗ để bên gửi đổi.
 */
const COND_CODE: Record<ConditionField, string> = { issuer: "i", majorCode: "m", classification: "c", graduationYear: "y", gpa: "g" };
export function encodeRequest({ req, pk, sig }: SignedRequest): string {
  const extra = {
    ...(req.types ? { t: req.types.reduce((m, b) => m | b, 0) } : {}),
    ...(req.fields ? { f: req.fields.map((f) => f.slice("vnu:".length)) } : {}),
    ...(req.conditions ? { c: req.conditions.map((c) => [COND_CODE[c.field], c.value]) } : {}),
    ...(req.note ? { n: req.note } : {}),
  };
  const parts = [String(req.v), req.id, req.nonce, req.epk, String(req.exp), req.aud, toB64url(hexToBytes(pk)), toB64url(hexToBytes(sig))];
  if (Object.keys(extra).length > 0) parts.push(toB64url(enc.encode(canonicalize(extra))));
  return parts.join(".");
}

/** Đọc lại yêu cầu từ dạng gọn; chỉ kiểm hình dạng, chưa kiểm chữ ký (xem `requestProblem`). */
export function decodeRequest(code: string): SignedRequest {
  const p = code.split(".");
  // Phiên bản 1 (nhãn ký cũ) không còn được nhận: báo rõ để người học biết xin yêu cầu mới thay vì tưởng liên kết hỏng.
  if (p[0] === "1") throw new Error(BAD_OLD);
  if (p.length < 8 || p.length > 9 || p[0] !== "2" || !/^[1-9][0-9]{0,15}$/.test(p[4]!)) throw new Error(BAD);
  try {
    const pk = fromB64url(p[6]!), sig = fromB64url(p[7]!);
    if (pk.length !== 32 || sig.length !== 64) throw new Error(BAD);
    const req: VpRequest = { v: 2, id: p[1]!, nonce: p[2]!, epk: p[3]!, exp: Number(p[4]), aud: p[5]! };
    if (p[8] !== undefined) {
      const x = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromB64url(p[8]))) as { t?: unknown; f?: unknown; c?: unknown; n?: unknown };
      const names = typeof x === "object" && x !== null && !Array.isArray(x) ? Object.keys(x) : [];
      if (names.length === 0 || names.some((k) => !["t", "f", "c", "n"].includes(k))) throw new Error(BAD);
      // Kiểm KIỂU trước khi dùng: giá trị lạ (vd. lời nhắn là {length:5}) qua được phép kiểm độ dài rồi làm hỏng màn hình.
      if ((x.t !== undefined && typeof x.t !== "number") || (x.n !== undefined && typeof x.n !== "string")
        || (x.f !== undefined && !(Array.isArray(x.f) && x.f.every((f) => typeof f === "string")))
        || (x.c !== undefined && !(Array.isArray(x.c) && x.c.every((e) => Array.isArray(e) && e.length === 2 && typeof e[0] === "string")))) throw new Error(BAD);
      if (x.c !== undefined) {
        const fieldOf = (k: string) => CONDITION_FIELDS.find((f) => COND_CODE[f] === k);
        req.conditions = (x.c as [string, unknown][]).map(([k, value]) => {
          const field = fieldOf(k);
          if (!field) throw new Error(BAD);
          return { field, op: CONDITION_OP[field], value } as Condition;
        });
      }
      if (x.t !== undefined) {
        const bits = ISSUABLE_VC_TYPES.map((v) => v.bit).filter((b) => (Number(x.t) & b) !== 0);
        if (bits.reduce((m, b) => m | b, 0) !== x.t) throw new Error(BAD);
        req.types = bits;
      }
      if (x.f !== undefined) req.fields = (x.f as string[]).map((f) => `vnu:${f}`);
      if (x.n !== undefined) req.note = x.n;
    }
    assertRequest(req);
    return { req, pk: bytesToHex(pk), sig: bytesToHex(sig) };
  } catch {
    throw new Error(BAD);
  }
}

/**
 * Vì sao KHÔNG nên trả lời yêu cầu này; null = chữ ký đúng, đúng chủ DID và còn hạn. "expired" tính theo đồng hồ máy này nên chỉ
 * để cảnh báo: đồng hồ có thể lệch, máy chủ mới là bên quyết (410 khi nộp).
 *
 * `authKey`: khoá xác thực hiện hành của bên hỏi theo chuỗi (lookupAsker). Yêu cầu là chữ ký "bây giờ" nên chỉ khoá hiện hành được
 * tính: khoá cũ có thể đã lộ. undefined = gói chưa có đổi khoá, địa chỉ suy từ khoá; null = không đọc được chuỗi ⇒ LUÔN "unverified",
 * kể cả khi khoá suy ra đúng địa chỉ (khoá gốc đã bị thay vẫn suy ra địa chỉ): chưa cho trả lời, nhưng không kết luận là giả.
 */
export interface RequestProblem { code: "owner" | "signature" | "unverified" | "expired"; text: string }
export function requestProblem({ req, pk, sig }: SignedRequest, now: number = Date.now(), authKey?: string | null): RequestProblem | null {
  let signer = "";
  try { signer = addressFromPublicKeyHex(pk); } catch { signer = ""; }
  const address = addressOfAud(req.aud);
  if (authKey && authKey !== address && signer !== authKey) {
    return { code: "owner", text: "Yêu cầu không ký bằng khoá hiện hành của bên hỏi: họ vừa đổi khoá, hoặc người khác ký thay. Đừng trả lời; hãy xin họ tạo yêu cầu mới." };
  }
  if (signer === "" || (authKey !== null && signer !== (authKey ?? address))) return { code: "owner", text: "Yêu cầu không do chủ của DID ghi trong đó ký. Đừng trả lời." };
  if (!verifySignature(pk, signedText(req), sig)) return { code: "signature", text: "Chữ ký của yêu cầu không đúng: nội dung đã bị sửa. Đừng trả lời." };
  if (authKey === null) return { code: "unverified", text: "Không đọc được chuỗi để kiểm khoá của bên hỏi nên chưa trả lời được. Hãy thử lại khi có mạng." };
  if (now >= req.exp * 1000) return { code: "expired", text: "Theo đồng hồ của máy này, yêu cầu đã hết hạn. Nếu máy bạn sai giờ thì vẫn gửi được; nếu máy chủ từ chối, hãy xin bên xác minh tạo yêu cầu mới." };
  return null;
}

// ---------- Liên kết ----------

export const REQUEST_PATH = "/request";
export const buildRequestLink = (origin: string, code: string): string => `${origin}${REQUEST_PATH}#r=${code}`;

/** Lấy dạng gọn từ liên kết `…/request#r=<mã>` dán vào hoặc quét được (mọi origin: chỉ lấy mã, không điều hướng). */
export function parseRequestLink(text: string): string {
  let url: URL;
  try { url = new URL(text.trim()); } catch { throw new Error(BAD); }
  const code = url.hash.startsWith("#r=") ? url.hash.slice(3) : "";
  if (!/^https?:$/.test(url.protocol) || url.pathname !== REQUEST_PATH || code === "") throw new Error(BAD);
  decodeRequest(code);
  return code;
}

/** Đường dẫn quay lại sau khi mở ví (state của router). Chỉ nhận đúng trang trả lời yêu cầu và trang ghép mã sinh viên (pairing.ts). */
export function requestReturnPath(state: unknown): string | null {
  const to = (state as { returnTo?: unknown } | null)?.returnTo;
  return typeof to === "string" && (to.startsWith(`${REQUEST_PATH}#r=`) || to.startsWith("/pair#p=")) ? to : null;
}

// ---------- Phía bên xác minh ----------

export interface RequestOptions { types?: number[]; fields?: string[]; conditions?: Condition[]; note?: string; ttlSeconds: number }

/** Khoá X25519 tạm (base64url) và bí mật đọc (0x + hex) của một yêu cầu, dẫn từ khoá ví cùng `seed` riêng của yêu cầu. */
export function requestKeys(wallet: UnlockedWallet, seed: string): { epkPriv: string; readSecret: string } {
  const derive = (what: string) => hkdf(sha256, wallet.keyPair.privateKey, fromB64url(seed), `${REQUEST_LABEL}|${what}`, 32);
  return { epkPriv: toB64url(derive("epk")), readSecret: "0x" + bytesToHex(derive("read")) };
}

/** Khoá của yêu cầu đang chờ; null khi ví này không còn dẫn ra được (đã đổi khoá ví từ lúc tạo). */
export function keysOfPending(wallet: UnlockedWallet, { pending, req }: { pending: PendingRequest; req: VpRequest }): ReturnType<typeof requestKeys> | null {
  const k = requestKeys(wallet, pending.seed);
  return toB64url(x25519.getPublicKey(fromB64url(k.epkPriv))) === req.epk ? k : null;
}

/**
 * Tạo hộp trả lời trên máy chủ rồi ký yêu cầu. Hạn trong yêu cầu lấy từ máy chủ trả về để hai bên cùng một mốc.
 * `openBox` gọi `POST /vp-requests`; máy chủ chỉ nhận mã ngẫu nhiên, băm bí mật đọc và thời hạn.
 */
export async function createRequest(
  wallet: UnlockedWallet, opts: RequestOptions,
  openBox: (body: { id: string; readHash: string; ttlSeconds: number }) => Promise<{ expiresAt: string }>,
): Promise<PendingRequest> {
  const seed = toB64url(randomBytes(32));
  const { epkPriv, readSecret } = requestKeys(wallet, seed);
  const note = opts.note?.trim();
  const draft: VpRequest = {
    v: 2, id: toB64url(randomBytes(16)), aud: wallet.did, nonce: toB64url(randomBytes(16)), epk: toB64url(x25519.getPublicKey(fromB64url(epkPriv))),
    ...(opts.types?.length ? { types: [...opts.types].sort((a, b) => a - b) } : {}),
    ...(opts.fields?.length ? { fields: opts.fields } : {}),
    ...(opts.conditions?.length ? { conditions: opts.conditions } : {}),
    ...(note ? { note } : {}),
    exp: Math.floor(Date.now() / 1000) + opts.ttlSeconds,
  };
  assertRequest(draft); // sai thì dừng trước khi gọi mạng
  const t0 = Date.now();
  const box = await openBox({ id: draft.id, readHash: "0x" + bytesToHex(sha3_256(hexToBytes(readSecret))), ttlSeconds: opts.ttlSeconds });
  const expiresAt = Date.parse(box.expiresAt);
  const signed = signRequest(wallet, { ...draft, exp: Math.floor(expiresAt / 1000) });
  // Ví bị khoá trong lúc chờ máy chủ thì khoá riêng đã bị ghi đè: chữ ký vô dụng, đừng để yêu cầu hỏng nằm lại trên thiết bị.
  if (requestProblem(signed, 0, addressFromPublicKeyHex(wallet.publicKeyHex))) throw new Error("Ví đã khoá khi đang tạo yêu cầu. Hãy mở ví rồi tạo lại.");
  // Lúc máy chủ mở hộp = expiresAt − thời hạn; so với giữa lượt gọi theo giờ máy này.
  const skew = Math.round(expiresAt - opts.ttlSeconds * 1000 - (t0 + Date.now()) / 2);
  return { code: encodeRequest(signed), seed, skew };
}

/** Giờ máy chủ (ms) theo độ lệch đo lúc tạo yêu cầu. */
export const serverNow = (p: PendingRequest, now: number = Date.now()): number => now + p.skew;

/**
 * Giãn cách thăm dò trả lời: 3 giây trong 30 giây đầu, 5 giây tới phút thứ 2, sau đó 15 giây. Tab ẩn vẫn dò thưa (60 giây):
 * bên hỏi thường chuyển sang ứng dụng nhắn tin để gửi liên kết, ngừng hẳn thì trả lời có thể hết hạn mà chưa ai lấy.
 */
export const pollDelay = (elapsedMs: number, hidden = false): number =>
  (hidden ? 60_000 : elapsedMs < 30_000 ? 3_000 : elapsedMs < 120_000 ? 5_000 : 15_000);

// Giữ trên thiết bị: sessionStorage nên sống qua F5 và lúc ví tự khoá, mất khi đóng tab; mỗi ví một yêu cầu đang chờ.
const PENDING_PREFIX = "vnu-vp-request:";
type KV = Pick<Storage, "getItem" | "setItem" | "removeItem" | "key" | "length">;

export function savePending(store: KV, address: string, p: PendingRequest): void {
  try { store.setItem(PENDING_PREFIX + address.toLowerCase(), JSON.stringify(p)); } catch { /* chế độ riêng tư có thể chặn */ }
}
export function clearPending(store: KV, address: string): void {
  try { store.removeItem(PENDING_PREFIX + address.toLowerCase()); } catch { /* bỏ qua */ }
}
/** Trả lời NỘP trong hạn còn nhận được thêm chừng này. Khớp vpAnswerGrace của backend-go/internal/services/vprequest.go. */
export const ANSWER_GRACE_MS = 600_000;
/** Trả lời đã nhận được giữ trên thiết bị tối đa chừng này kể từ lúc nhận: máy chủ đã xoá bản của nó, ví có thể đang khoá. */
const ANSWER_KEEP_MS = 3_600_000;
/** Cất trả lời vừa lấy về, CHỈ khi yêu cầu `id` vẫn là yêu cầu đang chờ của ví: đã huỷ hoặc đã tạo yêu cầu khác thì bỏ. */
export function storeAnswer(store: KV, address: string, id: string, answer: ReceivedAnswer): void {
  const cur = loadPending(store, address);
  if (cur?.req.id === id) savePending(store, address, { ...cur.pending, answer });
}
/** Yêu cầu đang chờ của ví này. Tiện thể xoá MỌI yêu cầu quá hạn hoặc hỏng (kể cả của ví khác) khỏi thiết bị. */
export function loadPending(store: KV, address: string, now: number = Date.now()): { pending: PendingRequest; req: VpRequest } | null {
  const mine = PENDING_PREFIX + address.toLowerCase();
  let found: { pending: PendingRequest; req: VpRequest } | null = null;
  try {
    const keys = Array.from({ length: store.length }, (_, i) => store.key(i)).filter((k): k is string => !!k?.startsWith(PENDING_PREFIX));
    for (const k of keys) {
      try {
        const pending = JSON.parse(store.getItem(k) ?? "") as PendingRequest;
        const { req } = decodeRequest(pending.code);
        if (!KEY_RE.test(pending.seed) || !Number.isFinite(pending.skew)) throw new Error("hỏng");
        const until = pending.answer ? pending.answer.at + ANSWER_KEEP_MS : req.exp * 1000 + ANSWER_GRACE_MS;
        if (!(serverNow(pending, now) < until)) throw new Error("hết hạn");
        if (k === mine) found = { pending, req };
      } catch {
        store.removeItem(k);
      }
    }
  } catch { /* không có kho: coi như không có yêu cầu */ }
  return found;
}

// ---------- Trả lời mã hoá cho khoá tạm ----------

/** Mã hoá cho khoá X25519 `epk`; `ctx` (nhãn + băm nội dung liên quan) vào cả HKDF lẫn aad nên bản mã không dùng lại được chỗ khác. */
const sealKey = (shared: Uint8Array, senderPub: Uint8Array, epk: string, ctx: string) => hkdf(sha256, shared, concat(senderPub, fromB64url(epk)), ctx, 32);

export async function sealTo(payload: object, epk: string, ctx: string): Promise<VpAnswerBlob> {
  const eph = x25519.utils.randomPrivateKey();
  const pub = x25519.getPublicKey(eph);
  const iv = randomBytes(12);
  const ct = await gcm("encrypt", sealKey(x25519.getSharedSecret(eph, fromB64url(epk)), pub, epk, ctx), iv, enc.encode(canonicalize(payload)), ctx);
  return { v: 1, alg: VC_ALG, epk: b64(pub), iv: b64(iv), ct: b64(ct) };
}

/** Mở bản mã của `sealTo`; sai khoá, bản mã bị sửa hoặc khác `ctx` thì ném lỗi. */
export async function openSealed(blob: VpAnswerBlob, epk: string, epkPriv: string, ctx: string): Promise<Record<string, unknown>> {
  const pub = unb64(blob.epk);
  const key = sealKey(x25519.getSharedSecret(fromB64url(epkPriv), pub), pub, epk, ctx);
  return JSON.parse(new TextDecoder().decode(await gcm("decrypt", key, unb64(blob.iv), unb64(blob.ct), ctx))) as Record<string, unknown>;
}

const answerCtx = (req: VpRequest) => `${ANSWER_LABEL}|${sha3_256Hex(req)}`;
export const sealAnswer = (payload: object, req: VpRequest): Promise<VpAnswerBlob> => sealTo(payload, req.epk, answerCtx(req));
/** Mở trả lời bằng khoá tạm; sai khoá, bản mã bị sửa hoặc mã hoá cho yêu cầu khác thì ném lỗi. */
export const openAnswer = (blob: VpAnswerBlob, req: VpRequest, epkPriv: string): Promise<Record<string, unknown>> => openSealed(blob, req.epk, epkPriv, answerCtx(req));

// ---------- Bộ xác minh ----------

/** Yêu cầu mà bản trình bày phải đáp ứng; chỉ truyền khi đang mở trả lời cho yêu cầu của chính mình. */
export type AnswerContext = Pick<VpRequest, "aud" | "nonce" | "exp"> & Partial<Pick<VpRequest, "conditions">> & {
  /** Lúc nhận trả lời (ms): hạn tính theo mốc này, để kiểm lại với chuỗi sau đó không biến thành "hết hạn". Vắng = lúc kiểm. */
  receivedAt?: number;
  /** Máy chủ xác nhận đã nộp trong hạn: chấp nhận nhận muộn, nhưng không quá ân hạn (không tin máy chủ vô hạn). */
  inTime?: boolean;
};

/**
 * Bản trình bày có đáp ứng đúng yêu cầu không: do người trình bày ký theo Data Integrity (`signedByHolder`: chữ ký phủ
 * domain/challenge), dành cho đúng bên hỏi, mang đúng mã một lần, và được nộp khi yêu cầu còn hạn. Gọi từ verify.ts.
 */
export function checkAnswer(vp: Record<string, unknown>, signedByHolder: boolean, want: AnswerContext, now: number): { passed: boolean; detail: string } {
  const proof = (typeof vp.proof === "object" && vp.proof !== null ? vp.proof : {}) as { domain?: unknown; challenge?: unknown };
  const bad = [
    ...(signedByHolder ? [] : ["Bản trình bày không có chữ ký Data Integrity hợp lệ của người trình bày."]),
    ...(proof.domain === want.aud ? [] : ["Bản trình bày không ghi dành cho DID của bạn."]),
    ...(proof.challenge === want.nonce ? [] : ["Mã một lần không phải mã trong yêu cầu của bạn (có thể là bản trình bày cũ)."]),
    ...((want.receivedAt ?? now) < want.exp * 1000 + (want.inTime ? ANSWER_GRACE_MS : 0) ? [] : ["Yêu cầu đã hết hạn."]),
  ];
  return bad.length > 0
    ? { passed: false, detail: bad.join(" ") }
    : { passed: true, detail: "Người trình bày đã ký đúng DID của bạn và mã một lần trong yêu cầu còn hạn." };
}

/** Văn bằng gửi về KHÔNG thuộc loại đã hỏi (loại lấy từ chuỗi, theo báo cáo xác minh). */
export const offTypes = (types: number[] | undefined, vcTypeByVcId: Record<string, number>): string[] =>
  types ? Object.keys(vcTypeByVcId).filter((id) => !types.includes(vcTypeByVcId[id]!)) : [];
