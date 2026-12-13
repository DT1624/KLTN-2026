/**
 * Mã hoá nội dung văn bằng trên thiết bị (P3, 13/11/2026).
 *
 * Trước đây nội dung văn bằng nằm DẠNG RÕ trên IPFS và trong CSDL máy chủ: ai có
 * CID là đọc được họ tên, mã sinh viên, điểm. Nay:
 *
 *   nội dung ──AES-256-GCM(CEK ngẫu nhiên, aad = "vnu-vc:<vcIdHash>")──▶ ct
 *   CEK ──ECIES cho TỪNG người nhận──▶ recipients[] = { kid, role, epk, iv, wk }
 *        X25519(khoá tạm, khoá X25519 của người nhận)   ← dẫn từ khoá Ed25519 của ví
 *        → HKDF-SHA256(salt = epk ‖ pub người nhận, info = WRAP_INFO + kid)
 *        → AES-256-GCM bọc CEK (aad = aad văn bằng + "|" + kid)
 *
 * Người nhận: holder và issuer (issuer cần để cấp lại / đối soát). KHÔNG có khoá lưu
 * giữ của nhà trường (người dùng chọn 13/11). Khoá công khai Ed25519 của mọi người đã
 * nằm trong danh bạ công khai, nên issuer mã hoá cho holder mà không cần holder trực
 * tuyến. Dùng chung khoá Ed25519 cho ký và trao đổi khoá là cách libsodium làm
 * (crypto_sign_ed25519_sk_to_curve25519) — giới hạn đã ghi trong báo cáo.
 *
 * `content_hash` trên chuỗi vẫn là SHA3-256 của bản RÕ chuẩn hoá (bất biến #5, bước
 * xác minh 7 giữ nguyên). Bản rõ chứa `id = urn:uuid` ngẫu nhiên 122 bit nên hash
 * không dò ngược được.
 *
 * Chia sẻ cho người xác minh: holder giải mã, dựng VP, mã hoá VP bằng khoá ngẫu nhiên
 * K đặt trong FRAGMENT của liên kết (`#k=…`) — trình duyệt không gửi fragment lên
 * máy chủ, nên máy chủ và IPFS chỉ giữ bản mã.
 */
import { x25519, edwardsToMontgomeryPub, edwardsToMontgomeryPriv } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { sha3_256 } from "@noble/hashes/sha3";
import { bytesToHex, randomBytes } from "@noble/hashes/utils";
import { canonicalize, sha3_256Hex } from "./wallet";
import { checkDisclosures, credentialContent } from "./selectiveDisclosure";

export const VC_ALG = "A256GCM" as const;
const WRAP_INFO = "vnu-trust/vc-key-wrap/v1";

export interface Recipient { kid: string; role: "holder" | "issuer"; epk: string; iv: string; wk: string }
/** Phong bì văn bằng. Từ gói v2 nằm trong bảng vc_envelopes của CSDL (không ghim IPFS). Hai backend kiểm đúng các trường này. */
export interface VcEnvelope { v: 1; alg: typeof VC_ALG; aad: string; iv: string; ct: string; recipients: Recipient[] }
/** Bản trình bày đã mã hoá bằng khoá trong fragment liên kết. */
export interface ShareBlob { v: 1; alg: typeof VC_ALG; iv: string; ct: string }

const enc = new TextEncoder();
const dec = new TextDecoder();

// base64 theo khối — dùng spread cho cả mảng lớn sẽ tràn ngăn xếp.
export function b64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export const toB64url = (b: Uint8Array) => b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
export const fromB64url = (s: string) => unb64(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));

export const concat = (a: Uint8Array, b: Uint8Array) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
const normAddr = (a: string) => "0x" + a.replace(/^0x/i, "").toLowerCase().padStart(64, "0");
export const hexToBytes = (h: string) => Uint8Array.from((h.replace(/^0x/i, "").match(/../g) ?? []).map((x) => parseInt(x, 16)));

// TS 5.7+ coi Uint8Array<ArrayBufferLike> không phải BufferSource; mọi mảng ở đây đều
// nằm trên ArrayBuffer thường nên ép kiểu là an toàn.
const bs = (u: Uint8Array) => u as unknown as BufferSource;

export async function gcm(mode: "encrypt" | "decrypt", key: Uint8Array, iv: Uint8Array, data: Uint8Array, aad: string): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", bs(key), { name: "AES-GCM" }, false, [mode]);
  const params = { name: "AES-GCM", iv: bs(iv), additionalData: bs(enc.encode(aad)) };
  const out = mode === "encrypt"
    ? await crypto.subtle.encrypt(params, k, bs(data))
    : await crypto.subtle.decrypt(params, k, bs(data));
  return new Uint8Array(out);
}

function kek(shared: Uint8Array, epk: Uint8Array, recipientPub: Uint8Array, kid: string): Uint8Array {
  // kid đã chuẩn hoá theo vai (issuer: địa chỉ 0x+64 hex; holder: thẻ 0x+32 hex) — không áp normAddr lên thẻ.
  return hkdf(sha256, shared, concat(epk, recipientPub), `${WRAP_INFO}:${kid}`, 32);
}

/** Khoá X25519 công khai của một địa chỉ, từ khoá công khai Ed25519 trong danh bạ. */
export const x25519PubFromEd25519 = (ed25519PubHex: string) => edwardsToMontgomeryPub(hexToBytes(ed25519PubHex));

export const envelopeAad = (vcIdHash: string) => `vnu-vc:${vcIdHash.toLowerCase()}`;

const TAG_INFO = "vnu-trust/inbox-tag/v1";
const ACK_INFO = "vnu-trust/inbox-ack/v1";

/** Thẻ hộp thư mù (128 bit) và bí mật xác nhận (256 bit), dẫn từ bí mật chung của mục holder. */
function inboxKeys(shared: Uint8Array, epk: Uint8Array): { tag: string; ackSecret: string } {
  return {
    tag: "0x" + bytesToHex(hkdf(sha256, shared, epk, TAG_INFO, 16)),
    ackSecret: "0x" + bytesToHex(hkdf(sha256, shared, epk, ACK_INFO, 32)),
  };
}

/** Băm SHA3-256 trên 32 byte thô của ackSecret (cùng quy ước vcIdHash). */
const ackHashOf = (ackSecret: string) => "0x" + bytesToHex(sha3_256(hexToBytes(ackSecret)));

export interface SealedForInbox { envelope: VcEnvelope; inboxTag: string; ackHash: string; ackSecret: string }

async function sealCore(
  plain: Record<string, unknown>,
  vcIdHash: string,
  to: { address: string; role: Recipient["role"]; ed25519PubHex: string }[],
): Promise<{ envelope: VcEnvelope; inbox?: { tag: string; ackSecret: string } }> {
  const cek = randomBytes(32);
  const iv = randomBytes(12);
  const aad = envelopeAad(vcIdHash);
  const ct = await gcm("encrypt", cek, iv, enc.encode(canonicalize(plain)), aad);
  const recipients: Recipient[] = [];
  let inbox: { tag: string; ackSecret: string } | undefined;
  for (const r of to) {
    const rpub = x25519PubFromEd25519(r.ed25519PubHex);
    const eph = x25519.utils.randomPrivateKey();
    const epk = x25519.getPublicKey(eph);
    const shared = x25519.getSharedSecret(eph, rpub);
    let kid: string;
    if (r.role === "holder") {
      // Mục holder mù: kid là thẻ dẫn từ bí mật chung, không chứa địa chỉ.
      const k = inboxKeys(shared, epk);
      kid = k.tag;
      if (!inbox) inbox = k;
    } else {
      kid = normAddr(r.address);
    }
    const wiv = randomBytes(12);
    const wk = await gcm("encrypt", kek(shared, epk, rpub, kid), wiv, cek, `${aad}|${kid}`);
    recipients.push({ kid, role: r.role, epk: b64(epk), iv: b64(wiv), wk: b64(wk) });
  }
  return { envelope: { v: 1, alg: VC_ALG, aad, iv: b64(iv), ct: b64(ct), recipients }, inbox };
}

/** Issuer mã hoá nội dung văn bằng cho holder (mục mù) và chính mình. */
export async function encryptCredential(
  plain: Record<string, unknown>,
  vcIdHash: string,
  to: { address: string; role: Recipient["role"]; ed25519PubHex: string }[],
): Promise<VcEnvelope> {
  return (await sealCore(plain, vcIdHash, to)).envelope;
}

/** Niêm phong cho hộp thư mù: phong bì + thẻ hộp thư + băm/bí mật xác nhận. Cần đúng một người nhận role holder. */
export async function sealForInbox(
  plain: Record<string, unknown>,
  vcIdHash: string,
  to: { address: string; role: Recipient["role"]; ed25519PubHex: string }[],
): Promise<SealedForInbox> {
  const { envelope, inbox } = await sealCore(plain, vcIdHash, to);
  if (!inbox) throw new Error("Thiếu người nhận có vai trò holder");
  return { envelope, inboxTag: inbox.tag, ackHash: ackHashOf(inbox.ackSecret), ackSecret: inbox.ackSecret };
}

export type Wallet = { address: string; privateKey: Uint8Array };

/** Các khoá của một ví để MỞ phong bì: khoá đang dùng trước, rồi các khoá đã thôi dùng (ví đã đổi khoá). */
export function openingKeys(w: {
  address: string; keyPair: { privateKey: Uint8Array }; retiredKeys?: readonly { privateKey: Uint8Array }[];
}): Wallet[] {
  return [w.keyPair, ...(w.retiredKeys ?? [])].map(({ privateKey }) => ({ address: w.address, privateKey }));
}

/**
 * Mở phong bì bằng khoá đầu tiên mở được; `key` là khoá đó. Phải thử thật chứ không chọn theo mục người nhận: mục của đơn vị cấp
 * ghi địa chỉ, mà địa chỉ không đổi khi đổi khoá. Không khoá nào mở được ⇒ ném lỗi của khoá đang dùng.
 */
export async function decryptWithAny(env: VcEnvelope, keys: readonly Wallet[]): Promise<{ plain: Record<string, unknown>; key: Wallet }> {
  let first: unknown;
  for (const key of keys) {
    try {
      return { plain: await decryptCredential(env, key), key };
    } catch (e) {
      first ??= e;
    }
  }
  throw first ?? new Error("Ví không có khoá nào để mở văn bằng");
}

/** Mục holder mà ví này mở được: thử từng mục role holder, tính thẻ từ khoá riêng + epk rồi so với kid. */
function findHolderEntry(env: VcEnvelope, wallet: Wallet) {
  const xpriv = edwardsToMontgomeryPriv(wallet.privateKey);
  for (const r of env.recipients) {
    if (r.role !== "holder") continue;
    let epk: Uint8Array;
    try { epk = unb64(r.epk); } catch { continue; }
    let shared: Uint8Array;
    try { shared = x25519.getSharedSecret(xpriv, epk); } catch { continue; }
    const keys = inboxKeys(shared, epk);
    if (keys.tag === r.kid.toLowerCase()) return { r, xpriv, epk, shared, ...keys };
  }
  return null;
}

/** Thẻ hộp thư của mục holder mà ví này mở được, hoặc null. */
export function inboxTagOf(env: VcEnvelope, wallet: Wallet): string | null {
  return findHolderEntry(env, wallet)?.tag ?? null;
}

/** Thẻ hộp thư ứng với một `epk` (cùng định dạng Recipient.epk) và khoá của ví này; không dẫn ra được ⇒ null. */
export function inboxTagFromEpk(epk: string, wallet: Wallet): string | null {
  try {
    const e = unb64(epk);
    if (e.length !== 32) return null;
    const shared = x25519.getSharedSecret(edwardsToMontgomeryPriv(wallet.privateKey), e);
    return inboxKeys(shared, e).tag;
  } catch {
    return null;
  }
}

/** Bí mật xác nhận ("0x" + 64 hex) ứng với một `epk` và khoá của ví này (cùng giá trị ackSecretOf); không dẫn ra được ⇒ null. */
export function ackSecretFromEpk(epk: string, wallet: Wallet): string | null {
  try {
    const e = unb64(epk);
    if (e.length !== 32) return null;
    const shared = x25519.getSharedSecret(edwardsToMontgomeryPriv(wallet.privateKey), e);
    return inboxKeys(shared, e).ackSecret;
  } catch {
    return null;
  }
}

/** Bí mật xác nhận ("0x" + 64 hex) mà holder tự tính lại được, hoặc null. */
export function ackSecretOf(env: VcEnvelope, wallet: Wallet): string | null {
  return findHolderEntry(env, wallet)?.ackSecret ?? null;
}

/**
 * Người nhận giải mã bằng khoá riêng Ed25519 đang mở trong ví. Ném lỗi khi ví
 * không phải người nhận, hoặc khi bản mã / khoá bọc / aad bị sửa (GCM phát hiện).
 */
export async function decryptCredential(
  env: VcEnvelope,
  wallet: Wallet,
): Promise<Record<string, unknown>> {
  const addr = normAddr(wallet.address);
  const xpriv = edwardsToMontgomeryPriv(wallet.privateKey);
  let r: Recipient | undefined;
  let kid: string;
  let epk: Uint8Array;
  let shared: Uint8Array;
  const ir = env.recipients.find((x) => x.role === "issuer" && normAddr(x.kid) === addr);
  if (ir) {
    r = ir;
    kid = addr;
    epk = unb64(r.epk);
    shared = x25519.getSharedSecret(xpriv, epk);
  } else {
    const h = findHolderEntry(env, wallet);
    if (!h) throw new Error("Ví này không nằm trong danh sách người được đọc văn bằng");
    r = h.r;
    kid = h.tag;
    epk = h.epk;
    shared = h.shared;
  }
  const cek = await gcm("decrypt", kek(shared, epk, x25519.getPublicKey(xpriv), kid), unb64(r.iv), unb64(r.wk), `${env.aad}|${kid}`);
  const plain = await gcm("decrypt", cek, unb64(env.iv), unb64(env.ct), env.aad);
  return JSON.parse(dec.decode(plain)) as Record<string, unknown>;
}

/**
 * Kiểm bản rõ vừa giải mã với dữ liệu đã neo — thay cho phép kiểm `contentHash`
 * mà máy chủ không còn làm được (máy chủ không thấy bản rõ nữa).
 */
export function checkCredential(
  plain: Record<string, unknown>,
  expected: {
    vcId: string; contentHash: string; holderDid: string; vcIdHash?: string;
    /** Gói v2: chỉ số bit của văn bằng; mọi mục `credentialStatus` trong nội dung phải mang đúng số này. */
    statusIndex?: number | null;
  },
  env?: VcEnvelope,
): string[] {
  const problems: string[] = [];
  if (sha3_256Hex(credentialContent(plain)) !== expected.contentHash.toLowerCase()) problems.push("Hash nội dung không khớp bản neo trên chuỗi");
  // Các mục thuộc tính nằm ngoài phần băm nội dung nên phải kiểm riêng; bản của người giữ phải ĐỦ mục, thiếu là mất hẳn.
  const sd = checkDisclosures(plain);
  if (sd.problem) problems.push(sd.problem);
  else if (sd.hidden > 0) problems.push(`Thiếu ${sd.hidden} thuộc tính so với bản đơn vị cấp đã ký`);
  if (plain.id !== expected.vcId) problems.push("Mã văn bằng trong nội dung không khớp");
  const subj = plain.credentialSubject as Record<string, unknown> | undefined;
  if (subj?.id !== expected.holderDid) problems.push("Văn bằng không cấp cho DID của bạn");
  if (expected.statusIndex != null) {
    const cs = plain.credentialStatus;
    const entries = Array.isArray(cs) ? cs : cs ? [cs] : [];
    const ok = entries.length > 0 && entries.every(
      (e) => String((e as { statusListIndex?: unknown }).statusListIndex) === String(expected.statusIndex),
    );
    if (!ok) problems.push("Chỉ số trạng thái trong nội dung không khớp bản ghi");
  }
  if (env && expected.vcIdHash && env.aad !== envelopeAad(expected.vcIdHash)) problems.push("Phong bì không gắn với văn bằng này");
  return problems;
}

/** Mã hoá bản trình bày bằng khoá ngẫu nhiên; khoá trả về để đặt vào `#k=` của liên kết. */
export async function encryptShare(vp: Record<string, unknown>): Promise<{ blob: ShareBlob; key: string }> {
  const k = randomBytes(32);
  const iv = randomBytes(12);
  const ct = await gcm("encrypt", k, iv, enc.encode(canonicalize(vp)), "vnu-vp");
  return { blob: { v: 1, alg: VC_ALG, iv: b64(iv), ct: b64(ct) }, key: toB64url(k) };
}

export async function decryptShare(blob: ShareBlob, key: string): Promise<Record<string, unknown>> {
  const plain = await gcm("decrypt", fromB64url(key), unb64(blob.iv), unb64(blob.ct), "vnu-vp");
  return JSON.parse(dec.decode(plain)) as Record<string, unknown>;
}
