/**
 * Khôi phục "người nhận" của đơn vị cấp từ máy chủ (vòng 143, F7).
 *
 * Máy chủ không biết người nhận; chỉ két trên thiết bị ghi nhớ điều đó. Khi đơn vị cấp đổi máy, két trống
 * dù văn bằng vẫn có trong chỉ mục. Phong bì mã hoá còn ở máy chủ (tối đa 30 ngày sau khi người học nhận,
 * và phong bì chưa nhận bị xoá sau hạn lưu INBOX_UNCLAIMED_TTL_DAYS) và đơn vị cấp là một người đọc của phong bì, nên giải mã lại được `credentialSubject.id` = DID người nhận.
 * Địa chỉ ví người nhận thì không suy ra được (holderAddress = null).
 *
 * Tuần tự (mỗi văn bằng một lời gọi) để không dồn hạn mức; văn bằng đã có trong két thì bỏ qua, không gọi API.
 * Chỉ cất khi `vault.put` tự kiểm đạt, nên không bao giờ cất bản hỏng.
 */
import { api as realApi, ApiError, type Credential } from "./api";
import { decryptCredential, type VcEnvelope } from "./vcCrypto";
import { openVault, type Vault, type VaultStore, type VaultWallet } from "./vault";

export interface RecoverResult {
  restored: string[];
  /** Máy chủ không còn phong bì (404): chỉ lấy lại được từ tệp sao lưu két. */
  missing: string[];
  failed: { vcId: string; reason: string }[];
}

export interface RecoverDeps {
  api?: { get: <T>(path: string) => Promise<T> };
  vault?: Vault;
  store?: VaultStore;
}

export async function recoverIssued(rows: Credential[], wallet: VaultWallet, deps: RecoverDeps = {}): Promise<RecoverResult> {
  const api = deps.api ?? realApi;
  const vault = deps.vault ?? openVault(wallet, deps.store);
  const out: RecoverResult = { restored: [], missing: [], failed: [] };

  for (const c of rows) {
    try {
      if (await vault.get("issuer", c.vc_id)) continue;
      const r = await api.get<{ envelope: VcEnvelope }>(`/issuer/credentials/${encodeURIComponent(c.vc_id)}/envelope`);
      const plain = await decryptCredential(r.envelope, { address: wallet.address, privateKey: wallet.keyPair.privateKey });
      const subject = plain.credentialSubject as { id?: unknown } | undefined;
      if (typeof subject?.id !== "string" || !subject.id) throw new Error("Phong bì không có DID người nhận");
      await vault.put("issuer", c.vc_id, r.envelope, {
        issuerAddress: c.issuer_address, issuerDid: c.issuer_did,
        holderDid: subject.id, holderAddress: null,
        vcType: c.vc_type, issuedAt: c.issued_at, expiresAt: c.expires_at ?? null,
        statusIndex: c.status_index, merkleRoot: c.merkle_root, merkleProof: c.merkle_proof ?? [],
        contentHash: c.content_hash, proofValue: c.proof_value, anchorTxHash: c.anchor_tx_hash,
      });
      out.restored.push(c.vc_id);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) out.missing.push(c.vc_id);
      else out.failed.push({ vcId: c.vc_id, reason: (e as Error).message ?? String(e) });
    }
  }
  return out;
}
