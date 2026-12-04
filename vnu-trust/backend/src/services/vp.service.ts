import { randomBytes } from "node:crypto";
import { query, queryOne, withTx } from "../db/pool.js";
import { notFound, badRequest, gone, forbidden } from "../utils/errors.js";
import { sha3_256Hex, canonicalize } from "./ipfs.service.js";
import { assertShareBlob } from "./envelope.service.js";
import { effectiveStatuses, vcTypeLabel, CRED_COLS } from "./vc.service.js";
import { isActiveIssuer, getRoot, type OnChainRoot } from "../chain/registry.js";
import { verifyEd25519 } from "../utils/ed25519.js";
import { record } from "./audit.service.js";
import { leafOf, verifyProof } from "../utils/merkle.js";
import { resolve as resolveDid } from "./did.service.js";
import { getByDid, getByAddress } from "./entity.service.js";
import type { PresentationRow, ShareTokenRow, EntityRow, CredentialRow } from "../types/index.js";

const MIN_TTL = 60;
const MAX_TTL = 7 * 24 * 3600;

export interface CreateVpInput {
  holder: EntityRow;
  vpId: string;
  verifierDid: string | null;
  blob: Record<string, unknown>;
  vpHash: string;
  proofValue: string;
  challenge: string | null;
  ttlSeconds: number;
}

/**
 * Lưu VP và sinh liên kết chia sẻ dùng một lần trong cùng một giao dịch CSDL
 * — trước đây hai bước này tách rời nên có thể tạo VP mồ côi khi bước sau lỗi.
 */
export async function createPresentation(
  input: CreateVpInput,
): Promise<{ vp: PresentationRow; share: ShareTokenRow }> {
  if (input.ttlSeconds < MIN_TTL || input.ttlSeconds > MAX_TTL) {
    throw badRequest(`Thời hạn chia sẻ phải trong khoảng ${MIN_TTL}..${MAX_TTL} giây`);
  }
  // GD4 (hộp thư mù): máy chủ không biết VC nào của holder nào nên KHÔNG kiểm sở hữu / trạng
  // thái VC lúc tạo VP; danh sách VC lấy từ bản trình bày lúc xác minh (bước 5), và bước 5b
  // đối chiếu `credentialSubject.id` với holder của VP.

  // P3/C4: chỉ giữ bản trình bày ĐÃ MÃ HOÁ (khoá nằm trong fragment liên kết), trong bảng
  // share_blobs có hạn — không còn ghim IPFS.
  assertShareBlob(input.blob);

  const token = randomBytes(24).toString("base64url");
  const expiresAt = new Date(Date.now() + input.ttlSeconds * 1000);

  return withTx(async (c) => {
    const vpRes = await c.query<PresentationRow>(
      `INSERT INTO presentations
         (vp_id, holder_did, verifier_did, vp_hash, proof_value, challenge)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
      [
        input.vpId, input.holder.did, input.verifierDid,
        input.vpHash, input.proofValue, input.challenge,
      ],
    );
    const shareRes = await c.query<ShareTokenRow>(
      `INSERT INTO share_tokens (token, vp_id, holder_did, expires_at)
       VALUES ($1,$2,$3,$4) RETURNING *`,
      [token, input.vpId, input.holder.did, expiresAt],
    );
    await c.query(
      "INSERT INTO share_blobs (token, blob, expires_at) VALUES ($1,$2,$3)",
      [token, JSON.stringify(input.blob), expiresAt],
    );
    return { vp: vpRes.rows[0]!, share: shareRes.rows[0]! };
  }).then(async (out) => {
    await record(input.holder.address, "share.create", input.vpId, { ttlSeconds: input.ttlSeconds });
    return out;
  });
}

export async function listByHolder(holderDid: string): Promise<PresentationRow[]> {
  return query<PresentationRow>(
    "SELECT * FROM presentations WHERE holder_did = $1 ORDER BY created_at DESC",
    [holderDid],
  );
}

export async function getByVpId(vpId: string): Promise<PresentationRow | null> {
  return queryOne<PresentationRow>("SELECT * FROM presentations WHERE vp_id = $1", [vpId]);
}

/** Mở liên kết chia sẻ (bên xác minh quét QR). Tăng bộ đếm lượt xem. */
export async function openShareToken(token: string) {
  const row = await queryOne<ShareTokenRow>("SELECT * FROM share_tokens WHERE token = $1", [token]);
  if (!row) throw notFound("Liên kết chia sẻ không tồn tại");
  // C4: hết hạn / thu hồi thì XOÁ luôn blob mã hoá khỏi máy chủ rồi mới trả 410.
  if (row.revoked_at) {
    await query("DELETE FROM share_blobs WHERE token = $1", [token]);
    throw gone("Liên kết đã bị chủ sở hữu thu hồi");
  }
  if (row.expires_at.getTime() <= Date.now()) {
    await query("DELETE FROM share_blobs WHERE token = $1", [token]);
    throw gone("Liên kết đã hết hạn");
  }

  await query("UPDATE share_tokens SET view_count = view_count + 1 WHERE token = $1", [token]);

  const stored = await queryOne<{ blob: Record<string, unknown> }>("SELECT blob FROM share_blobs WHERE token = $1", [token]);
  if (!stored) throw gone("Nội dung chia sẻ đã bị xoá khỏi máy chủ");

  return {
    vpId: row.vp_id,
    holderDid: row.holder_did,
    blob: stored.blob,
    expiresAt: row.expires_at.toISOString(),
    viewCount: row.view_count + 1,
  };
}

export async function revokeShareToken(token: string, holderDid: string, actor: string): Promise<void> {
  const row = await queryOne<ShareTokenRow>("SELECT * FROM share_tokens WHERE token = $1", [token]);
  if (!row) throw notFound("Liên kết chia sẻ không tồn tại");
  if (row.holder_did !== holderDid) throw forbidden("Liên kết này không thuộc về bạn");
  // C4: đặt revoked_at và xoá blob mã hoá trong CÙNG một giao dịch.
  await withTx(async (c) => {
    await c.query("UPDATE share_tokens SET revoked_at = now() WHERE token = $1 AND revoked_at IS NULL", [token]);
    await c.query("DELETE FROM share_blobs WHERE token = $1", [token]);
  });
  await record(actor, "share.revoke", row.vp_id);
}

export async function listShareTokens(holderDid: string, limit = 50, offset = 0): Promise<ShareTokenRow[]> {
  return query<ShareTokenRow>(
    "SELECT * FROM share_tokens WHERE holder_did = $1 ORDER BY created_at DESC, token LIMIT $2 OFFSET $3",
    [holderDid, limit, offset],
  );
}

// ============ Xác minh ============

export interface CheckResult {
  name: string;
  passed: boolean;
  detail: string;
  /**
   * Bước CẢNH BÁO: hiện cho người xác minh nhưng không quyết định overallValid.
   * Hiện chỉ có bước 6 (đơn vị cấp còn được tin cậy) — quyết định 13/11/2026, C2.
   */
  advisory?: boolean;
}

export interface VerificationReport {
  vpId: string;
  holderDid: string;
  overallValid: boolean;
  checks: CheckResult[];
  /**
   * replacedBy (C3): vc_id của văn bằng thay thế. Gói v2: chuỗi không lưu liên kết cũ → mới,
   * nên chỉ báo khi chuỗi xác nhận văn bằng này ĐÃ bị thu hồi (status "revoked") và chỉ mục
   * ghi bản thay thế; ngược lại null.
   */
  credentials: Array<{ vcId: string; status: string; issuerDid: string; typeLabel: string; replacedBy: string | null }>;
  verifiedAt: string;
}

/**
 * Xác minh đầy đủ một VP. Bảy bước kiểm tra độc lập, mỗi bước trả về
 * kết quả riêng để giao diện hiển thị rõ ràng chỗ nào hỏng, thay vì
 * chỉ một chữ "không hợp lệ".
 *
 * P3 (13/11/2026): IPFS chỉ giữ bản trình bày ĐÃ MÃ HOÁ; khoá nằm trong fragment
 * liên kết mà máy chủ không bao giờ nhận. Trình duyệt người xác minh giải mã rồi gửi
 * bản rõ `vpDoc` lên đây; máy chủ chạy 7 bước trên chính bản đó và KHÔNG lưu nó
 * (chỉ lưu báo cáo). Bản rõ bịa thì bước 2 (hash) và bước 3 (chữ ký) đỏ.
 */
export async function verifyPresentation(token: string, vpDoc: Record<string, unknown>): Promise<VerificationReport> {
  const share = await openShareToken(token);
  const checks: CheckResult[] = [];

  // 1. Bản trình bày đã mã hoá còn nằm trong kho chia sẻ (share_blobs), đúng định dạng.
  try {
    assertShareBlob(share.blob);
    checks.push({ name: "Tải VP từ IPFS", passed: true, detail: "Bản mã còn trong kho chia sẻ có hạn" });
  } catch (e) {
    checks.push({ name: "Tải VP từ IPFS", passed: false, detail: (e as Error).message });
  }

  const vpRow = await getByVpId(share.vpId);

  // 2. Toàn vẹn nội dung VP
  if (vpDoc && vpRow) {
    const h = sha3_256Hex(vpDoc);
    checks.push({
      name: "Toàn vẹn nội dung VP",
      passed: h === vpRow.vp_hash,
      detail: h === vpRow.vp_hash ? "Hash khớp" : `Hash lệch: ${h} ≠ ${vpRow.vp_hash}`,
    });
  }

  // 3. Chữ ký của holder trên VP
  if (vpDoc && vpRow) {
    const holder = await getByDid(vpRow.holder_did);
    let sigOk = false;
    let detail = "Không tìm thấy khoá công khai của holder";
    if (holder) {
      const { proof: _proof, ...unsigned } = vpDoc;
      sigOk = verifyEd25519(holder.public_key_hex, canonicalize(unsigned), vpRow.proof_value);
      detail = sigOk ? "Chữ ký hợp lệ" : "Chữ ký không khớp khoá công khai của holder";
    }
    checks.push({ name: "Chữ ký của người trình bày", passed: sigOk, detail });
  }

  // 4. DID của holder còn hoạt động
  if (vpRow) {
    try {
      const d = await resolveDid(vpRow.holder_did);
      checks.push({
        name: "DID người trình bày còn hiệu lực",
        passed: d.status === "active",
        detail: `Trạng thái "${d.status}" (nguồn: ${d.source})`,
      });
    } catch (e) {
      checks.push({ name: "DID người trình bày còn hiệu lực", passed: false, detail: (e as Error).message });
    }
  }

  // 5. Từng VC còn hiệu lực (đối chiếu chuỗi)
  const credentials: VerificationReport["credentials"] = [];
  // GD4: bảng presentations không còn vc_ids — danh sách VC lấy từ CHÍNH bản trình bày người
  // xác minh gửi lên (`verifiableCredential[].id`). VC không có `id` chuỗi coi như không đạt.
  const presented = new Map<string, Record<string, unknown>>();
  if (!Array.isArray(vpDoc.verifiableCredential) || vpDoc.verifiableCredential.length < 1 || vpDoc.verifiableCredential.length > 20) {
    throw badRequest("Bản trình bày phải có từ 1 đến 20 văn bằng");
  }
  const embedded = vpDoc.verifiableCredential;
  let missingId = false;
  for (const v of embedded) {
    if (v && typeof v === "object" && typeof (v as { id?: unknown }).id === "string") {
      presented.set((v as { id: string }).id, v as Record<string, unknown>);
    } else {
      missingId = true;
    }
  }
  let allVcValid = vpRow !== null && presented.size > 0 && !missingId;
  // Giữ lại hàng đã đọc để bước 5b dùng lại: đọc hai lần cùng một VC là nhân
  // đôi số truy vấn CSDL cho mỗi văn bằng trong bản trình bày.
  // Gói v2: MỘT câu truy vấn cho mọi VC; trạng thái đọc từ bitstring trên chuỗi, MỘT lần
  // `get_status_list` mỗi issuer × mục đích — KHÔNG hỏi đích danh từng VC (quyền riêng tư:
  // chuỗi không thấy người xác minh đang quan tâm văn bằng nào). Không đệm.
  const ids = [...presented.keys()];
  const byId = new Map((ids.length
    ? await query<CredentialRow>(`SELECT ${CRED_COLS} FROM credentials WHERE vc_id = ANY($1)`, [ids])
    : []).map((r) => [r.vc_id, r]));
  const fetched = ids.map((vcId) => ({ vcId, row: byId.get(vcId) ?? null }));
  const present = fetched.flatMap((f) => (f.row ? [f.row] : []));
  const effs = await effectiveStatuses(present);
  for (const { vcId, row: vc } of fetched) {
    if (!vc) {
      allVcValid = false;
      credentials.push({ vcId, status: "không tìm thấy", issuerDid: "-", typeLabel: "-", replacedBy: null });
      continue;
    }
    const eff = effs.get(vc.vc_id)!;
    if (eff.status !== "active") allVcValid = false;
    credentials.push({
      vcId,
      status: eff.status,
      issuerDid: vc.issuer_did,
      typeLabel: vcTypeLabel(vc.vc_type),
      replacedBy: eff.status === "revoked" ? vc.replaced_by_vc_id : null,
    });
  }
  checks.push({
    name: "Tất cả chứng chỉ còn hiệu lực",
    passed: allVcValid,
    detail: `${credentials.filter((c) => c.status === "active").length}/${credentials.length} còn hiệu lực`,
  });

  // 5b. Nội dung văn bằng vẫn khớp bản đã neo trên chuỗi.
  //
  // Bước 5 mới chỉ hỏi "văn bằng này còn hiệu lực không". Nó KHÔNG phát hiện
  // được việc nội dung bị sửa sau khi cấp: đổi điểm trong văn bằng rồi trình bày
  // thì trạng thái vẫn "active". Ở đây ta băm lại CHÍNH nội dung có trong bản
  // trình bày. Gói v2: chuỗi không giữ hash từng VC mà giữ GỐC MERKLE của lô, nên ta băm
  // lại CHÍNH bản người xác minh nhận được (P3: máy chủ không giữ bản rõ), lấy lá, đi
  // theo bằng chứng lưu trong CSDL lên gốc, rồi hỏi chuỗi: gốc đó có được neo không, đúng
  // issuer và đúng loại không. Thêm: `credentialStatus` trong VC phải trỏ đúng chỉ số
  // trạng thái của hàng — lệch thì bước này đỏ (VC mang chỉ số khác sẽ được đối chiếu
  // với bit của VC khác).
  let allIntact = credentials.length > 0 && !missingId;
  let intactCount = 0;
  // Các VC độc lập với nhau nên hỏi chuỗi song song: tuần tự thì một bản trình
  // bày 5 văn bằng phải chờ 5 vòng mạng nối tiếp.
  // Một gốc chỉ hỏi chuỗi MỘT lần dù nhiều VC cùng lô.
  const rootReads = new Map<string, Promise<OnChainRoot | null>>();
  const readRoot = (r: string): Promise<OnChainRoot | null> => {
    let p = rootReads.get(r);
    if (!p) {
      p = getRoot(r);
      rootReads.set(r, p);
    }
    return p;
  };
  // M-3: khoá công khai issuer đọc MỘT lần mỗi issuer (entities.public_key_hex).
  const issuerKeys = new Map<string, Promise<EntityRow | null>>();
  const issuerEntity = (addr: string): Promise<EntityRow | null> => {
    let p = issuerKeys.get(addr);
    if (!p) {
      p = getByAddress(addr);
      issuerKeys.set(addr, p);
    }
    return p;
  };
  const intactResults = await Promise.all(
    fetched.map(async ({ vcId, row }): Promise<{ ok: boolean; reason: string | null }> => {
      const doc = presented.get(vcId);
      if (!vpRow || !row || !doc || row.status_index === null || !row.merkle_root || !Array.isArray(row.merkle_proof)) {
        return { ok: false, reason: null };
      }
      if (!statusEntriesMatch(doc, row.status_index)) return { ok: false, reason: null };
      const problem = await bindingProblem(doc, row, await issuerEntity(row.issuer_address), vpRow.holder_did);
      if (problem) return { ok: false, reason: `${vcId}: ${problem}` };
      if (!verifyProof(leafOf(sha3_256Hex(doc)), row.merkle_proof, row.merkle_root)) return { ok: false, reason: null };
      const rec = await readRoot(row.merkle_root);
      return { ok: rec !== null && rec.issuer === row.issuer_address && rec.vcType === row.vc_type, reason: null };
    }),
  );
  const reasons: string[] = [];
  for (const r of intactResults) {
    if (r.ok) intactCount++;
    else allIntact = false;
    if (r.reason) reasons.push(r.reason);
  }
  checks.push({
    name: "Nội dung văn bằng khớp bản neo trên chuỗi",
    passed: allIntact,
    detail: `${intactCount}/${credentials.length} khớp gốc Merkle đã neo`
      + (reasons.length > 0 ? ` — không đạt: ${reasons.join("; ")}` : ""),
  });

  // 6. Issuer của từng VC còn được tin cậy trên chuỗi
  // P5: hỏi mỗi issuer MỘT lần — một bản trình bày thường gồm nhiều văn bằng cùng đơn vị.
  const rows = present;
  const issuers = [...new Set(rows.map((r) => r.issuer_address))];
  // Bước này chỉ là cảnh báo: fullnode lỗi thì bước 6 báo không đọc được, không làm cả xác minh 502.
  let trust = new Map<string, boolean>();
  let issuerReadFailed = false;
  try {
    trust = new Map(await Promise.all(issuers.map(async (a) => [a, await isActiveIssuer(a)] as const)));
  } catch {
    issuerReadFailed = true;
  }
  const allIssuersTrusted = !issuerReadFailed && rows.length > 0 && rows.length === credentials.length && rows.every((r) => trust.get(r.issuer_address));
  // C2 (13/11/2026): thu hồi / tạm ngưng một đơn vị KHÔNG làm văn bằng họ đã cấp mất
  // hiệu lực — văn bằng thật của người học. Cấp trên xem xét rồi thu hồi theo lô; khi
  // đó bước 5 mới đỏ. Bước này vì vậy chỉ là CẢNH BÁO, không quyết định kết quả.
  checks.push({
    name: "Đơn vị cấp còn được tin cậy",
    passed: allIssuersTrusted,
    detail: issuerReadFailed
      ? "Không đọc được quyền của đơn vị cấp trên chuỗi lúc này"
      : allIssuersTrusted
      ? "Tất cả issuer đang hoạt động trên chuỗi"
      : "Có issuer đã bị thu hồi/tạm ngưng — văn bằng vẫn hiệu lực cho tới khi cấp trên xem xét",
    advisory: true,
  });

  const normalized = checks.map((c) => ({ ...c, advisory: c.advisory === true }));
  return {
    vpId: share.vpId,
    holderDid: share.holderDid,
    overallValid: normalized.every((c) => c.passed || c.advisory),
    checks: normalized,
    credentials,
    verifiedAt: new Date().toISOString(),
  };
}

/**
 * `credentialStatus` của VC (một mục hoặc mảng `BitstringStatusListEntry`) phải có ít
 * nhất một mục và MỌI mục đều mang `statusListIndex` đúng bằng chỉ số của hàng CSDL
 * (chuỗi số hoặc số, so theo dạng chuỗi).
 */
function statusEntriesMatch(doc: Record<string, unknown>, statusIndex: number): boolean {
  const cs = doc.credentialStatus;
  const entries: unknown[] = Array.isArray(cs) ? cs : cs && typeof cs === "object" ? [cs] : [];
  return entries.length > 0 && entries.every((e) =>
    e !== null && typeof e === "object"
    && String((e as { statusListIndex?: unknown }).statusListIndex) === String(statusIndex));
}

/**
 * M-3: nội dung văn bằng phải nhất quán với hàng CSDL đã được chuỗi neo. Trả lý do đầu tiên
 * không đạt, `null` nếu đạt. Thứ tự: issuer → người nhận → credentialStatus (đủ hai mục đích,
 * đúng URL danh sách của issuer) → chữ ký issuer → hạn. Khoá công khai lấy từ
 * entities.public_key_hex (địa chỉ ví = SHA3-256(khoá ‖ 0x00) đã được kiểm lúc ghi danh).
 */
async function bindingProblem(
  doc: Record<string, unknown>,
  row: CredentialRow,
  issuer: EntityRow | null,
  holderDid: string,
): Promise<string | null> {
  const iss = doc.issuer;
  const issId = typeof iss === "string" ? iss
    : iss && typeof iss === "object" ? (iss as { id?: unknown }).id : undefined;
  if (issId !== row.issuer_did) return "issuer trong văn bằng không khớp đơn vị cấp đã ghi";

  const subj = doc.credentialSubject;
  const subjId = subj && typeof subj === "object" && !Array.isArray(subj)
    ? (subj as { id?: unknown }).id : undefined;
  // GD4: CSDL không còn người nhận của từng VC; người nhận phải là holder của VP (đã ký VP, bước 3).
  if (subjId !== holderDid) return "credentialSubject.id không khớp người nhận đã ghi";
  if (subjId === row.issuer_did) return "credentialSubject.id trùng đơn vị cấp (tự cấp)";

  const cs = doc.credentialStatus;
  const entries: unknown[] = Array.isArray(cs) ? cs : cs && typeof cs === "object" ? [cs] : [];
  for (const purpose of ["revocation", "suspension"]) {
    const ofPurpose = entries.filter((e) =>
      e !== null && typeof e === "object" && (e as { statusPurpose?: unknown }).statusPurpose === purpose);
    const suffix = `/status/${row.issuer_address}/${purpose}`;
    if (ofPurpose.length === 0) return `thiếu mục credentialStatus ${purpose}`;
    for (const e of ofPurpose) {
      const url = (e as { statusListCredential?: unknown }).statusListCredential;
      if (typeof url !== "string" || !url.endsWith(suffix)) {
        return `statusListCredential của mục ${purpose} không trỏ tới danh sách của đơn vị cấp`;
      }
    }
  }

  // Chữ ký issuer trên bản VC KHÔNG có `proof` (giống cách giao diện ký: canonicalize(vc)).
  const { proof, ...unsigned } = doc;
  const claimed = proof && typeof proof === "object" ? (proof as { proofValue?: unknown }).proofValue : undefined;
  if (claimed !== undefined && claimed !== row.proof_value) return "proof.proofValue không khớp chữ ký đã ghi";
  if (!issuer) return "không tìm thấy khoá công khai của đơn vị cấp";
  if (!verifyEd25519(issuer.public_key_hex, canonicalize(unsigned), row.proof_value)) {
    return "chữ ký của đơn vị cấp không khớp nội dung văn bằng";
  }

  const hasUntil = "validUntil" in doc;
  if (row.expires_at === null) {
    if (hasUntil) return "văn bằng có validUntil nhưng bản ghi không có hạn";
  } else if (
    typeof doc.validUntil !== "string" || new Date(doc.validUntil).getTime() !== row.expires_at.getTime()
  ) {
    return "validUntil không khớp hạn đã ghi";
  }
  return null;
}

export async function saveVerification(
  vpId: string,
  verifierAddress: string,
  report: VerificationReport,
): Promise<void> {
  await query(
    "INSERT INTO verifications (vp_id, verifier_address, overall_valid, report) VALUES ($1,$2,$3,$4)",
    [vpId, verifierAddress, report.overallValid, report],
  );
}

export async function verificationHistory(verifierAddress: string, limit = 50, offset = 0) {
  return query(
    "SELECT * FROM verifications WHERE verifier_address = $1 ORDER BY created_at DESC, id LIMIT $2 OFFSET $3",
    [verifierAddress, limit, offset],
  );
}
