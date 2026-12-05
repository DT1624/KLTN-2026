// Dựng tài liệu DID cho kiểm thử API/e2e, ĐỘC LẬP với frontend/src/lib/didProfile.ts (base58 từ @scure/base).
import { base58 } from "@scure/base";

/** 'z' + base58btc(0xed 0x01 || khoá Ed25519 32 byte): publicKeyMultibase của Ed25519VerificationKey2020. */
export const multibaseOf = (pub) => "z" + base58.encode(Uint8Array.from([0xed, 0x01, ...pub]));
const hex = (b) => "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");

/** key: "hex" (bản đăng ký CŨ: Ed25519VerificationKey2020 + publicKeyHex) | "multibase" (bản MỚI: Multikey + publicKeyMultibase).
 *  extra: trường thêm/ghi đè ở cấp cao nhất. */
export function didDoc(did, pub, key = "multibase", extra = {}) {
  const k = key === "hex" ? { publicKeyHex: hex(pub) } : { publicKeyMultibase: multibaseOf(pub) };
  const type = key === "hex" ? "Ed25519VerificationKey2020" : "Multikey";
  return {
    "@context": ["https://www.w3.org/ns/did/v1", key === "hex" ? "https://w3id.org/security/suites/ed25519-2020/v1" : "https://w3id.org/security/multikey/v1"],
    id: did, controller: did,
    verificationMethod: [{ id: `${did}#key-1`, type, controller: did, ...k }],
    authentication: [`${did}#key-1`], assertionMethod: [`${did}#key-1`],
    created: "2026-12-06T00:00:00.000Z",
    ...extra,
  };
}

export const profileOf = (o = {}) => ({
  name: "Don vi kiem thu", role: "issuer", grantedBy: "0x" + "ab".repeat(32), grantedByRole: "admin", grantedAt: 1796480179, roleVersion: 1, ...o,
});
