/**
 * W3C Data Integrity, cryptosuite `eddsa-jcs-2022` (vc-data-integrity + vc-di-eddsa).
 *
 * proof nhúng trong chính VC/VP: hashData = SHA-256(JCS(proofConfig)) ‖ SHA-256(JCS(doc bỏ proof)),
 * ký Ed25519 trên 64 byte, proofValue = "z" + base58btc(chữ ký). Hàm thấp (`hashDataOf`,
 * `signBytes`, `verifyBytes`) không ràng DID để kiểm bằng véc-tơ chính thức; `createProof` /
 * `verifyProof` mới ràng verificationMethod với DID chủ thể và proofPurpose.
 *
 * Không dùng `import.meta.env` (chạy dưới tsx).
 */
import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { canonicalize, type UnlockedWallet } from "./wallet";
import { base58Decode, base58Encode } from "./base58";
import { hexToBytes } from "./bcs";

export type ProofPurpose = "assertionMethod" | "authentication";

const enc = new TextEncoder();

/** Rào trước canonicalize: JSON.stringify lặng lẽ bỏ undefined/NaN/Infinity nên băm sẽ sai âm thầm. */
function assertJsonSafe(x: unknown, path: string): void {
  if (x === undefined) throw new Error(`JCS: giá trị undefined tại ${path}`);
  if (typeof x === "number" && !Number.isFinite(x)) throw new Error(`JCS: số không hữu hạn tại ${path}`);
  if (typeof x === "function" || typeof x === "symbol" || typeof x === "bigint") {
    throw new Error(`JCS: kiểu không biểu diễn được tại ${path}`);
  }
  if (Array.isArray(x)) x.forEach((v, i) => assertJsonSafe(v, `${path}[${i}]`));
  else if (x !== null && typeof x === "object") {
    for (const [k, v] of Object.entries(x as Record<string, unknown>)) assertJsonSafe(v, `${path}.${k}`);
  }
}

/** JCS (RFC 8785) = canonicalize hiện có, ném lỗi khi gặp giá trị không biểu diễn được. */
export function jcs(x: unknown): string {
  assertJsonSafe(x, "$");
  return canonicalize(x);
}

/** Bản sao nông không có "proof". */
export function stripProof(doc: Record<string, unknown>): Record<string, unknown> {
  const { proof: _proof, ...rest } = doc;
  return rest;
}

/** hashData 64 byte; `proofConfig` đã gồm "@context" và không có proofValue. */
export function hashDataOf(unsecured: Record<string, unknown>, proofConfig: Record<string, unknown>): Uint8Array {
  const out = new Uint8Array(64);
  out.set(sha256(enc.encode(jcs(proofConfig))), 0);
  out.set(sha256(enc.encode(jcs(stripProof(unsecured)))), 32);
  return out;
}

export function signBytes(privateKey: Uint8Array, data: Uint8Array): Uint8Array {
  return ed25519.sign(data, privateKey);
}

export function verifyBytes(publicKey: Uint8Array, data: Uint8Array, sig: Uint8Array): boolean {
  return ed25519.verify(sig, data, publicKey);
}

/** Khoá Ed25519 (hex thường, 32 byte) → Multikey "z6Mk…" (base58btc của 0xed 0x01 ‖ khoá). */
function multikeyOf(pubHex: string): string {
  const key = hexToBytes(pubHex.replace(/^0x/i, ""));
  if (key.length !== 32) throw new Error("Khoá công khai Ed25519 phải đủ 32 byte");
  const buf = new Uint8Array(34);
  buf[0] = 0xed;
  buf[1] = 0x01;
  buf.set(key, 2);
  return "z" + base58Encode(buf);
}

/**
 * Đọc khoá Ed25519 (hex thường, không 0x) từ verificationMethod dạng `did:key:<mb>#<mb>`;
 * sai định dạng, mb hai vế khác nhau hoặc sai multicodec (không phải 0xed01 + 32 byte) ⇒ null.
 */
export function keyFromDidKey(vm: string): string | null {
  const m = /^did:key:(z[1-9A-HJ-NP-Za-km-z]+)#(z[1-9A-HJ-NP-Za-km-z]+)$/.exec(vm);
  if (!m || m[1] !== m[2]) return null;
  const raw = base58Decode(m[1]!.slice(1));
  if (!raw || raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01) return null;
  return Array.from(raw.slice(2)).map((x) => x.toString(16).padStart(2, "0")).join("");
}

const configOf = (doc: Record<string, unknown>, proof: Record<string, unknown>): Record<string, unknown> => {
  const { proofValue: _pv, ...rest } = proof;
  // @context của tài liệu thắng: proof không được tự mang ngữ cảnh khác vào phần băm.
  return { ...rest, "@context": doc["@context"] };
};

/** Giới hạn độ dài `domain` của proof (bên xác minh dự kiến) và độ dài `challenge` (16 byte base64url không đệm). */
export const MAX_DOMAIN_LEN = 128;
export const CHALLENGE_LEN = 22;
const CHALLENGE_RE = /^[A-Za-z0-9_-]{22}$/;

/**
 * Gắn proof Data Integrity; VC ký bởi doc.issuer (assertionMethod), VP bởi doc.holder (authentication).
 * `domain`/`challenge` (tuỳ chọn, chỉ cho VP) nằm trong cấu hình proof nên được chữ ký phủ tự động.
 */
export function createProof(
  doc: Record<string, unknown>,
  opts: { wallet: UnlockedWallet; purpose: ProofPurpose; created?: string; domain?: string; challenge?: string; vmDidKey?: boolean },
): Record<string, unknown> {
  const unsecured = stripProof(doc);
  const did = opts.purpose === "assertionMethod" ? unsecured.issuer : unsecured.holder;
  if (typeof did !== "string" || did === "") throw new Error("Thiếu DID chủ thể để ràng verificationMethod");
  if (opts.domain !== undefined && (opts.domain === "" || opts.domain.length > MAX_DOMAIN_LEN)) {
    throw new Error(`domain phải dài 1-${MAX_DOMAIN_LEN} ký tự`);
  }
  if (opts.challenge !== undefined && !CHALLENGE_RE.test(opts.challenge)) {
    throw new Error(`challenge phải đúng ${CHALLENGE_LEN} ký tự base64url`);
  }
  const head = {
    type: "DataIntegrityProof",
    cryptosuite: "eddsa-jcs-2022",
    created: opts.created ?? new Date().toISOString(),
    // did:key tự chứng thực: người kiểm không cần DID đã đăng ký của người ký.
    verificationMethod: opts.vmDidKey
      ? (() => {
          const mb = multikeyOf(opts.wallet.keyPair.publicKeyHex);
          return `did:key:${mb}#${mb}`;
        })()
      : `${did}#key-1`,
    proofPurpose: opts.purpose,
    // Chỉ thêm khi có giá trị: jcs không nhận undefined.
    ...(opts.domain !== undefined ? { domain: opts.domain } : {}),
    ...(opts.challenge !== undefined ? { challenge: opts.challenge } : {}),
  };
  const sig = signBytes(opts.wallet.keyPair.privateKey, hashDataOf(unsecured, configOf(unsecured, head)));
  return { ...unsecured, proof: { ...head, proofValue: "z" + base58Encode(sig) } };
}

const DATE_TIME_STAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

/** Kiểm proof nhúng: đủ trường, ràng DID + mục đích, rồi chữ ký. Mọi ngoại lệ ⇒ ok false. */
export function verifyProof(
  doc: Record<string, unknown>,
  publicKeyHex: string,
  expected: { purpose: ProofPurpose; controllerDid: string },
): { ok: boolean; reason?: string } {
  try {
    const p = doc.proof;
    if (typeof p !== "object" || p === null || Array.isArray(p)) return { ok: false, reason: "Không có proof" };
    const proof = p as Record<string, unknown>;
    if (proof.type !== "DataIntegrityProof") return { ok: false, reason: "type của proof không phải DataIntegrityProof" };
    if (proof.cryptosuite !== "eddsa-jcs-2022") return { ok: false, reason: "cryptosuite không phải eddsa-jcs-2022" };
    if (typeof proof.created !== "string" || !DATE_TIME_STAMP.test(proof.created) || Number.isNaN(Date.parse(proof.created))) {
      return { ok: false, reason: "created không phải dateTimeStamp" };
    }
    if (proof.proofPurpose !== expected.purpose) return { ok: false, reason: `proofPurpose khác ${expected.purpose}` };
    const vm = proof.verificationMethod;
    if (typeof vm === "string" && vm.startsWith("did:key:")) {
      // did:key: khoá giải ra từ chính verificationMethod phải bằng khoá được truyền vào.
      const k = keyFromDidKey(vm);
      if (k === null || k !== publicKeyHex.replace(/^0x/i, "").toLowerCase()) {
        return { ok: false, reason: "verificationMethod did:key không khớp khoá kiểm" };
      }
    } else if (expected.controllerDid === "" || vm !== `${expected.controllerDid}#key-1`) {
      return { ok: false, reason: "verificationMethod không khớp DID chủ thể" };
    }
    const pv = proof.proofValue;
    if (typeof pv !== "string" || !pv.startsWith("z")) return { ok: false, reason: "proofValue không phải multibase base58btc" };
    const sig = base58Decode(pv.slice(1));
    if (!sig || sig.length !== 64) return { ok: false, reason: "proofValue không giải ra 64 byte" };
    const pub = hexToBytes(publicKeyHex.replace(/^0x/i, ""));
    const data = hashDataOf(doc, configOf(doc, proof));
    return verifyBytes(pub, data, sig) ? { ok: true } : { ok: false, reason: "Chữ ký không khớp nội dung" };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : "Lỗi khi kiểm proof" };
  }
}
