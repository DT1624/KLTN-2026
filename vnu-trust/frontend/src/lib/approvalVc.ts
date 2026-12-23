/**
 * Chứng thư uỷ quyền (phê duyệt đơn vị cấp) dạng VC 2.0 có chữ ký Data Integrity.
 *
 * Hợp đồng `approve_issuer` chỉ nhận CID + băm 32 byte của chứng thư, nên đổi từ tài liệu phẳng sang VC có
 * proof không đụng chuỗi: người kiểm (didProfile.approvalDocProblem) tự kiểm băm, chữ ký và khoá ↔ người phê duyệt.
 * Không dùng `import.meta.env` (chạy dưới tsx).
 */
import { createProof } from "./dataIntegrity";
import { sha3_256Hex, type UnlockedWallet } from "./wallet";

export interface ApprovalVcInput {
  wallet: UnlockedWallet;
  subjectAddress: string;
  subjectDid: string;
  vcTypeMask: number;
  expiresAt: number;
  name: string;
  code?: string;
  /** Thời điểm phê duyệt, ISO 8601 (dùng cho validFrom và proof.created). */
  approvedAt: string;
  /**
   * Địa chỉ người phê duyệt trên chuỗi khi KHÁC ví ký (hội đồng: địa chỉ multisig). Có ⇒ issuer = `did:vnu:<địa chỉ>` để
   * khớp `approvedBy` mà bộ xác minh đòi; proof vẫn ký bằng khoá ví thành viên (did:key trong verificationMethod).
   */
  issuerAddress?: string;
}

/** VC đã ký và băm của chính bản đủ proof (băm này được neo trên chuỗi). */
export function buildApprovalVc(inp: ApprovalVcInput): { doc: Record<string, unknown>; hash: string } {
  const code = inp.code?.trim();
  const unsigned: Record<string, unknown> = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiableCredential", "VNUDelegationCredential"],
    issuer: inp.issuerAddress ? `did:vnu:${inp.issuerAddress}` : inp.wallet.did,
    validFrom: inp.approvedAt,
    credentialSubject: {
      id: inp.subjectDid,
      address: inp.subjectAddress,
      vcTypeMask: inp.vcTypeMask,
      expiresAt: inp.expiresAt,
      name: inp.name,
      // Mã rỗng thì không có khoá `code` (tuần tự hoá tất định).
      ...(code ? { code } : {}),
    },
  };
  const doc = createProof(unsigned, { wallet: inp.wallet, purpose: "assertionMethod", created: inp.approvedAt, vmDidKey: true });
  return { doc, hash: sha3_256Hex(doc) };
}

/** Tên/mã đơn vị trong chứng thư, đọc được cả dạng cũ (phẳng) lẫn dạng VC (credentialSubject). */
export function approvalNameOf(doc: Record<string, unknown>): { name?: string; code?: string } {
  const cs = doc.credentialSubject;
  const src = typeof cs === "object" && cs !== null && !Array.isArray(cs) ? (cs as Record<string, unknown>) : doc;
  const name = typeof src.name === "string" && src.name.trim() ? src.name.trim() : undefined;
  const code = typeof src.code === "string" && src.code.trim() ? src.code.trim() : undefined;
  return { ...(name ? { name } : {}), ...(code ? { code } : {}) };
}
