import { createHash } from "node:crypto";
import { query, queryOne, withTx } from "../db/pool.js";
import { notFound, badRequest, conflict, forbidden, AppError } from "../utils/errors.js";
import { verifyTransaction, findEvent, normalizeAddress, type OnChainTx } from "../chain/client.js";
import type { PoolClient } from "pg";
import { ENTRY, MODULE, VC_TYPE_LABEL } from "../chain/abi.js";
import { getRoot, getStatus, getStatusList, utf8ToHex, type OnChainStatus } from "../chain/registry.js";
import { OFFLINE } from "../chain/offline.js";
import { record } from "./audit.service.js";
import { assertEnvelope } from "./envelope.service.js";
import { leafOf, verifyProof, bitAt } from "../utils/merkle.js";
import { mapLimit } from "../utils/ttl-cache.js";
import type { CredentialRow, EntityRow, VcStatus } from "../types/index.js";

/**
 * Gói v2 (25/11/2026): chuỗi chỉ giữ GỐC MERKLE của lô (vc_anchor) và bitstring thu hồi /
 * tạm ngưng theo CHỈ SỐ (status_list). CSDL giữ phần còn lại: chỉ số, bằng chứng Merkle
 * và phong bì mã hoá của từng văn bằng. Mọi hàm ở đây phải giống hệt backend Go
 * (internal/services): cùng thứ tự kiểm, cùng mã lỗi.
 */

/** Cột trả ra ngoài API — cố ý KHÔNG có on_chain_vc_id / ipfs_cid / vc_id_hash của gói v1. */
export const CRED_COLS =
  "id, vc_id, issuer_did, issuer_address, vc_type, content_hash, " +
  "proof_value, status, status_reason, issued_at, expires_at, tx_hash, status_tx_hash, " +
  "replaces_vc_id, replaced_by_vc_id, status_index, merkle_root, merkle_proof, anchor_tx_hash, " +
  "created_at, updated_at";

/** Một văn bằng trong lô cấp (thân yêu cầu `POST /issuer/credentials`, mục `items[]`). */
export interface IssueItem {
  vcId: string;
  /** GD4: nhãn hộp thư (kid của mục holder trong phong bì) và băm bí mật xác nhận đã nhận. */
  inboxTag: string;
  ackHash: string;
  statusIndex: number;
  contentHash: string;
  proofValue: string;
  merkleProof: string[];
  envelope: Record<string, unknown>;
  issuedAt: string;
  expiresAt: string | null;
}

export interface IssueBatchInput {
  issuer: EntityRow;
  txHash: string;
  root: string;
  vcType: number;
  items: IssueItem[];
}

const isUniqueViolation = (e: unknown): boolean => (e as { code?: string } | null)?.code === "23505";

/** vcIdHash = "0x" + SHA3-256(vcId) — khoá `aad` của phong bì; máy chủ tự tính. */
export function vcIdHashOf(vcId: string): string {
  return "0x" + createHash("sha3-256").update(vcId).digest("hex");
}

/**
 * Hình dạng của lô, kiểm TRƯỚC mọi thứ khác (rẻ nhất): chỉ số tăng nghiêm ngặt theo thứ
 * tự `items` (đúng thứ tự hợp đồng đòi cho `indices`), vcId không trùng trong lô.
 */
export function assertBatchShape(items: IssueItem[]): void {
  for (let i = 1; i < items.length; i++) {
    if (items[i]!.statusIndex <= items[i - 1]!.statusIndex) {
      throw badRequest("statusIndex phải tăng nghiêm ngặt theo thứ tự items");
    }
  }
  if (new Set(items.map((it) => it.vcId)).size !== items.length) {
    throw badRequest("items: có vcId trùng lặp trong lô");
  }
}

/** Ba phép kiểm ngoài chuỗi của MỘT mục (dùng chung cho tuyến cấp thật và kiểm khô gom lỗi). */
function assertMerkle(it: IssueItem, i: number, root: string): void {
  if (!verifyProof(leafOf(it.contentHash), it.merkleProof, root)) {
    throw badRequest(`items[${i}] (${it.vcId}): lá và bằng chứng Merkle không dẫn tới gốc ${root}`);
  }
}

function assertEnvelopeOf(it: IssueItem, issuer: EntityRow): void {
  assertEnvelope(it.envelope, vcIdHashOf(it.vcId), issuer.address, it.inboxTag);
}

function assertExpiry(it: IssueItem): void {
  if (it.expiresAt && new Date(it.expiresAt) <= new Date(it.issuedAt)) {
    throw badRequest("Thời điểm hết hạn phải sau thời điểm cấp");
  }
}

/**
 * Các phép kiểm ngoài chuỗi của một lô cấp (dùng chung cho cấp mới và cấp lại), đúng
 * thứ tự backend Go: lá + bằng chứng ⇒ gốc → cấu trúc phong bì (mục holder = inboxTag) →
 * hạn → vcId chưa tồn tại (409) → gốc chưa ghi nhận (409) → chỉ số chưa dùng của issuer (409).
 * GD4: máy chủ không còn biết holder là ai nên bỏ M-1 (DID người nhận khớp ví) và kiểm tự cấp.
 *
 * P3 (13/11/2026): máy chủ KHÔNG thấy nội dung văn bằng nên không tính lại được
 * `contentHash`; rào thay thế: ví holder tự kiểm sau giải mã, bước xác minh "nội dung
 * khớp bản neo" và cấu trúc phong bì (envelope.service.ts).
 */
export async function assertItemsOffChain(
  issuer: EntityRow,
  root: string,
  items: IssueItem[],
): Promise<void> {
  items.forEach((it, i) => assertMerkle(it, i, root));
  for (const it of items) assertEnvelopeOf(it, issuer);
  for (const it of items) assertExpiry(it);
  const dupId = await queryOne<{ vc_id: string }>(
    "SELECT vc_id FROM credentials WHERE vc_id = ANY($1) LIMIT 1",
    [items.map((it) => it.vcId)],
  );
  if (dupId) throw conflict(`VC này đã được ghi nhận: ${dupId.vc_id}`);
  if (await queryOne("SELECT 1 FROM credentials WHERE merkle_root = $1 LIMIT 1", [root])) {
    throw conflict("Gốc Merkle này đã được ghi nhận");
  }
  const usedIdx = await queryOne<{ status_index: number }>(
    "SELECT status_index FROM credentials WHERE issuer_address = $1 AND status_index = ANY($2) LIMIT 1",
    [issuer.address, items.map((it) => it.statusIndex)],
  );
  if (usedIdx) throw conflict(`Chỉ số trạng thái ${usedIdx.status_index} đã được cấp cho một văn bằng khác`);
}

/**
 * Mọi phép kiểm của tuyến cấp lô TRƯỚC bước xác minh giao dịch (hình dạng lô → kiểm ngoài
 * chuỗi). Dùng chung cho tuyến thật (saveIssuedBatch) và tuyến kiểm khô (H-1) — không ghi gì.
 */
export async function checkIssuedBatch(issuer: EntityRow, root: string, items: IssueItem[]): Promise<void> {
  assertBatchShape(items);
  await assertItemsOffChain(issuer, root, items);
}

/** Một lỗi của kiểm khô gom lỗi (E1): `index`/`vcId` null khi lỗi thuộc cả lô (gốc đã tồn tại). */
export interface BatchProblem {
  index: number | null;
  vcId: string | null;
  message: string;
}

/** Chạy một phép kiểm, trả thông điệp của AppError (đúng chuỗi tuyến cấp thật ném) hoặc null. */
function problemOf(fn: () => void): string | null {
  try {
    fn();
    return null;
  } catch (e) {
    if (e instanceof AppError) return e.message;
    throw e;
  }
}

/**
 * Kiểm khô gom MỌI lỗi (E1) cho tuyến `/issuer/credentials/check` — không ghi gì. Hình dạng
 * lô (assertBatchShape) vẫn ném 400 trước. Bốn lượt, mỗi lượt theo `index` tăng:
 * (1) tối đa MỘT lỗi ngoài chuỗi đầu tiên của mỗi mục (Merkle → phong bì → hạn);
 * (2) vcId đã tồn tại; (3) gốc đã tồn tại (index/vcId null); (4) chỉ số đã dùng.
 * `message` đúng thông điệp tuyến cấp thật. Giống hệt backend Go.
 */
export async function collectBatchProblems(
  issuer: EntityRow,
  root: string,
  items: IssueItem[],
): Promise<BatchProblem[]> {
  assertBatchShape(items);
  const problems: BatchProblem[] = [];
  items.forEach((it, i) => {
    const m =
      problemOf(() => assertMerkle(it, i, root)) ??
      problemOf(() => assertEnvelopeOf(it, issuer)) ??
      problemOf(() => assertExpiry(it));
    if (m !== null) problems.push({ index: i, vcId: it.vcId, message: m });
  });

  const dupIds = new Set(
    (await query<{ vc_id: string }>("SELECT vc_id FROM credentials WHERE vc_id = ANY($1)", [
      items.map((it) => it.vcId),
    ])).map((r) => r.vc_id),
  );
  items.forEach((it, i) => {
    if (dupIds.has(it.vcId)) {
      problems.push({ index: i, vcId: it.vcId, message: `VC này đã được ghi nhận: ${it.vcId}` });
    }
  });

  if (await queryOne("SELECT 1 FROM credentials WHERE merkle_root = $1 LIMIT 1", [root])) {
    problems.push({ index: null, vcId: null, message: "Gốc Merkle này đã được ghi nhận" });
  }

  const usedIdx = new Set(
    (await query<{ status_index: number }>(
      "SELECT status_index FROM credentials WHERE issuer_address = $1 AND status_index = ANY($2)",
      [issuer.address, items.map((it) => it.statusIndex)],
    )).map((r) => r.status_index),
  );
  items.forEach((it, i) => {
    if (usedIdx.has(it.statusIndex)) {
      problems.push({
        index: i,
        vcId: it.vcId,
        message: `Chỉ số trạng thái ${it.statusIndex} đã được cấp cho một văn bằng khác`,
      });
    }
  });
  return problems;
}

/**
 * Đối soát chỉ mục ↔ chuỗi (E2): mọi văn bằng có `status_index` được so với trạng thái hiệu
 * lực đọc từ chuỗi. Không ghi gì. Offline ⇒ 409 (không nói dối nguồn là chuỗi).
 */
export async function reconcileWithChain(): Promise<{
  checked: number;
  drift: Array<{ vcId: string; db: VcStatus; chain: EffectiveStatus }>;
  unreadable: string[];
}> {
  if (OFFLINE) throw conflict("Đối soát cần chế độ on-chain");
  const rows = await query<CredentialRow>(
    `SELECT ${CRED_COLS} FROM credentials WHERE status_index IS NOT NULL ORDER BY id`,
  );
  const effs = await effectiveStatuses(rows);
  const drift: Array<{ vcId: string; db: VcStatus; chain: EffectiveStatus }> = [];
  const unreadable: string[] = [];
  for (const row of rows) {
    const eff = effs.get(row.vc_id)!;
    if (eff.status === "unknown") unreadable.push(row.vc_id);
    else if (eff.drift) drift.push({ vcId: row.vc_id, db: row.status, chain: eff.status });
  }
  return { checked: rows.length, drift, unreadable };
}

/**
 * Giao dịch neo phải phát VCBatchAnchoredEvent của đúng gốc và đúng issuer. Offline bỏ qua
 * (không có giao dịch thật).
 */
export function assertAnchoredEvent(tx: OnChainTx, root: string, issuerAddress: string): void {
  if (OFFLINE) return;
  const ev = findEvent(tx, `${MODULE.vcAnchor}::VCBatchAnchoredEvent`);
  if (!ev) throw badRequest("Giao dịch không phát VCBatchAnchoredEvent");
  if (String(ev.root ?? "").toLowerCase() !== root) {
    throw badRequest("Gốc Merkle không khớp sự kiện trên chuỗi");
  }
  if (normalizeAddress(String(ev.issuer ?? "")) !== issuerAddress) {
    throw badRequest("Người neo trong sự kiện trên chuỗi không khớp người gửi giao dịch");
  }
}

/**
 * Hỏi lại chuỗi sau khi xác minh giao dịch (quyết định #19, V2): gốc phải đang tồn tại,
 * của đúng issuer, đúng loại, đúng số văn bằng và chưa bị thu hồi — nếu không thì giao
 * dịch có thật nhưng không phải thứ sắp ghi → 409. Offline bỏ qua (chỉ mục chưa có gì
 * để đối chiếu trước khi ghi).
 */
export async function assertRootOnChain(
  root: string,
  issuerAddress: string,
  vcType: number,
  count: number,
): Promise<void> {
  if (OFFLINE) return;
  const r = await getRoot(root);
  if (!r) throw conflict("Trên chuỗi chưa có gốc Merkle này — giao dịch không neo gốc đó");
  if (r.issuer !== issuerAddress) throw conflict("Trên chuỗi gốc Merkle này thuộc về issuer khác");
  if (r.vcType !== vcType) throw conflict(`Trên chuỗi gốc Merkle có loại ${r.vcType}, không phải ${vcType}`);
  if (r.count !== count) throw conflict(`Trên chuỗi gốc Merkle neo ${r.count} văn bằng, không phải ${count}`);
  if (r.revoked) throw conflict("Gốc Merkle này đã bị thu hồi trên chuỗi");
}

/** Chèn một văn bằng. `replacesVcId` chỉ dùng khi cấp lại. */
export async function insertCredential(
  db: Pick<PoolClient, "query">,
  issuer: EntityRow,
  vcType: number,
  root: string,
  txHash: string,
  it: IssueItem,
  replacesVcId: string | null,
): Promise<CredentialRow> {
  const res = await db.query<CredentialRow>(
    `INSERT INTO credentials
       (vc_id, issuer_did, issuer_address, vc_type, content_hash,
        proof_value, issued_at, expires_at, tx_hash, anchor_tx_hash, replaces_vc_id,
        status_index, merkle_root, merkle_proof)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$10,$11,$12,$13::jsonb)
     RETURNING ${CRED_COLS}`,
    [
      it.vcId, issuer.did, issuer.address, vcType, it.contentHash,
      it.proofValue, it.issuedAt, it.expiresAt, txHash, replacesVcId,
      it.statusIndex, root, JSON.stringify(it.merkleProof),
    ],
  );
  const row = res.rows[0];
  if (!row) throw new Error("Chèn credentials thất bại");
  await db.query(
    "INSERT INTO vc_envelopes (vc_id, envelope, inbox_tag, ack_hash) VALUES ($1, $2::jsonb, $3, $4)",
    [it.vcId, JSON.stringify(it.envelope), it.inboxTag, it.ackHash],
  );
  return row;
}

/**
 * Ghi nhận một lô văn bằng sau khi issuer đã neo gốc Merkle lên chuỗi. Quyền issuer đã
 * được requireOnChainRole kiểm ở tuyến. Thứ tự (rẻ trước, đắt sau, giống hệt Go):
 * hình dạng lô → kiểm ngoài chuỗi (assertItemsOffChain) → giao dịch `anchor_batch` →
 * sự kiện của CHÍNH giao dịch → hỏi lại chuỗi `get_root` → MỘT giao dịch CSDL → audit.
 */
export async function saveIssuedBatch(
  input: IssueBatchInput,
): Promise<{ root: string; count: number; vcIds: string[] }> {
  const { issuer, txHash, root, vcType, items } = input;
  await checkIssuedBatch(issuer, root, items);

  // Tham số giao dịch phải đúng là lô đang ghi (S-02): cùng gốc, loại và dãy chỉ số.
  const tx = await verifyTransaction(txHash, {
    expectedFunction: ENTRY.anchorBatch,
    expectedSender: issuer.address,
    args: [{ bytes: root }, { u64: vcType }, { u64s: items.map((it) => it.statusIndex) }],
  });
  assertAnchoredEvent(tx, root, issuer.address);
  await assertRootOnChain(root, issuer.address, vcType, items.length);

  try {
    await withTx(async (c) => {
      for (const it of items) await insertCredential(c, issuer, vcType, root, txHash, it, null);
    });
  } catch (e) {
    // Hai yêu cầu song song cùng vcId / chỉ số / gốc: ràng buộc UNIQUE là rào cuối cùng.
    if (isUniqueViolation(e)) throw conflict("Văn bằng, chỉ số trạng thái hoặc gốc Merkle này đã được ghi nhận");
    throw e;
  }
  for (const it of items) {
    await record(issuer.address, "vc.issue", it.vcId, {
      vcType, txHash, root, statusIndex: it.statusIndex,
    });
  }
  return { root, count: items.length, vcIds: items.map((it) => it.vcId) };
}

export async function getByVcId(vcId: string): Promise<CredentialRow | null> {
  return queryOne<CredentialRow>(`SELECT ${CRED_COLS} FROM credentials WHERE vc_id = $1`, [vcId]);
}

export async function requireByVcId(vcId: string): Promise<CredentialRow> {
  const vc = await getByVcId(vcId);
  if (!vc) throw notFound("Không tìm thấy VC");
  return vc;
}

/**
 * Phong bì mã hoá của văn bằng, chỉ cho issuer CỦA văn bằng đó (GD4: holder nhận qua hộp
 * thư mù, không còn tuyến theo holder). Không phải chủ thì 404 như văn bằng không tồn tại.
 */
export async function getEnvelopeFor(vcId: string, did: string): Promise<unknown> {
  const row = await queryOne<{ envelope: unknown }>(
    `SELECT e.envelope FROM vc_envelopes e JOIN credentials c ON c.vc_id = e.vc_id
      WHERE e.vc_id = $1 AND c.issuer_did = $2`,
    [vcId, did],
  );
  if (!row) throw notFound("Không tìm thấy VC");
  return row.envelope;
}

export async function listByIssuer(
  issuerDid: string,
  status?: VcStatus,
  limit = 50,
  offset = 0,
): Promise<CredentialRow[]> {
  return status
    ? query<CredentialRow>(
        `SELECT ${CRED_COLS} FROM credentials WHERE issuer_did = $1 AND status = $2
          ORDER BY issued_at DESC, vc_id LIMIT $3 OFFSET $4`,
        [issuerDid, status, limit, offset],
      )
    : query<CredentialRow>(
        `SELECT ${CRED_COLS} FROM credentials WHERE issuer_did = $1
          ORDER BY issued_at DESC, vc_id LIMIT $2 OFFSET $3`,
        [issuerDid, limit, offset],
      );
}

/** Tên trạng thái VC theo (used, revoked, suspended) trên chuỗi: thu hồi đứng trên tạm ngưng. */
export function stateOf(s: OnChainStatus | null): string {
  if (!s) return "không đọc được";
  if (s.revoked) return "revoked";
  if (s.suspended) return "suspended";
  return s.used ? "active" : "chưa cấp";
}

/**
 * Đổi trạng thái VC sau khi giao dịch tương ứng đã lên chuỗi (gói v2: `status_list`).
 *
 * Hai đường, khớp contract (status_list::assert_can_change):
 *  - admin/root: revoke / suspend / reinstate mọi danh sách;
 *  - issuer đã cấp VC: revoke / suspend danh sách của mình, KHÔNG kích hoạt lại được.
 * Luật chuyển trạng thái kiểm lại ở đây cho khớp contract: revoked là cuối,
 * suspended chỉ đi từ active và ngược lại.
 */
export async function changeStatus(
  vcId: string,
  actor: EntityRow,
  next: Extract<VcStatus, "suspended" | "revoked" | "active">,
  reason: string,
  txHash: string,
): Promise<CredentialRow> {
  const vc = await requireByVcId(vcId);

  const isAdmin = actor.role === "admin" || actor.role === "root";
  const isIssuer = vc.issuer_address === actor.address;
  if (!isIssuer && !isAdmin) throw forbidden("Chỉ issuer đã cấp hoặc admin mới đổi được trạng thái");

  if (vc.status === "revoked") throw conflict("VC đã bị thu hồi, không đổi được nữa");
  if (next === "suspended" && vc.status !== "active") {
    throw conflict("Chỉ tạm ngưng được VC đang hoạt động");
  }
  if (next === "active" && vc.status !== "suspended") {
    throw conflict("Chỉ kích hoạt lại được VC đang tạm ngưng");
  }
  // Contract chỉ cho admin kích hoạt lại, để tránh issuer tự ngưng/bật né kiểm toán.
  if (next === "active" && !isAdmin) {
    throw forbidden("Chỉ admin mới kích hoạt lại được VC đã tạm ngưng");
  }
  // M-06 (issuer bị tạm ngưng/thu hồi hoặc DID không ACTIVE thì không tự đổi trạng thái
  // VC) do contract chặn khi nối chuỗi. Chế độ offline không mô hình hoá điều đó.

  // Giao dịch phải nhắm đúng VC này (S-02): đúng danh sách của issuer, đúng chỉ số, đúng lý do.
  if (vc.status_index === null) {
    throw badRequest("VC này thuộc gói cũ, không có chỉ số trạng thái — không đối chiếu được giao dịch");
  }
  const expectedFn = next === "revoked" ? ENTRY.statusRevoke
    : next === "suspended" ? ENTRY.statusSuspend : ENTRY.statusReinstate;
  await verifyTransaction(txHash, {
    expectedFunction: expectedFn,
    expectedSender: actor.address,
    args: [{ address: vc.issuer_address }, { u64s: [vc.status_index] }, { bytes: utf8ToHex(reason) }],
  });

  // Chống phát lại: giao dịch có thật nhưng CŨ vẫn qua mọi phép kiểm trên. Chuỗi hiện
  // tại phải đúng là trạng thái sắp ghi, nếu không chỉ mục sẽ nói dối về văn bằng.
  if (!OFFLINE) {
    const onChain = stateOf(await getStatus(vc.issuer_address, vc.status_index));
    if (onChain !== next) {
      throw conflict(`Trên chuỗi VC đang "${onChain}", không phải "${next}" — giao dịch đã cũ`);
    }
  }

  const row = await queryOne<CredentialRow>(
    `UPDATE credentials
        SET status = $2, status_reason = $3, status_tx_hash = $4, updated_at = now()
      WHERE vc_id = $1 RETURNING ${CRED_COLS}`,
    [vcId, next, reason, txHash],
  );
  if (!row) throw new Error("Cập nhật trạng thái VC thất bại");
  const action = next === "revoked" ? "vc.revoke" : next === "suspended" ? "vc.suspend" : "vc.reinstate";
  await record(actor.address, action, vcId, { reason, txHash, byAdmin: isAdmin });
  return row;
}

export type EffectiveStatus = VcStatus | "unknown";
export type Effective = { status: EffectiveStatus; source: "chain" | "db-index" | "db"; drift: boolean };

/**
 * Trạng thái hiệu lực của NHIỀU VC, đọc từ bitstring trên chuỗi: MỘT lần `get_status_list`
 * mỗi issuer × mỗi mục đích (không hỏi đích danh từng VC) và MỘT lần `get_root` mỗi gốc.
 * Luật: hết hạn (theo CSDL, vì chuỗi không đo hạn) → thu hồi (bit thu hồi hoặc gốc bị admin
 * thu hồi) → tạm ngưng → active. Không đọc được chuỗi thì "unknown", KHÔNG BAO GIỜ "active".
 * Hàng không có chỉ số (dữ liệu gói v1) lấy trạng thái trong CSDL, nguồn "db".
 * Không đệm: dùng cho cả bước xác minh.
 */
export async function effectiveStatuses(rows: CredentialRow[]): Promise<Map<string, Effective>> {
  const out = new Map<string, Effective>();
  const live: CredentialRow[] = [];
  const now = Date.now();
  for (const vc of rows) {
    if (vc.expires_at && vc.expires_at.getTime() <= now) {
      out.set(vc.vc_id, { status: "expired", source: "db", drift: false });
    } else if (vc.status_index === null) {
      out.set(vc.vc_id, { status: vc.status, source: "db", drift: false });
    } else {
      live.push(vc);
    }
  }
  if (live.length === 0) return out;

  if (OFFLINE) {
    for (const vc of live) out.set(vc.vc_id, { status: vc.status, source: "db-index", drift: false });
    return out;
  }

  const issuers = [...new Set(live.map((v) => v.issuer_address))];
  const roots = [...new Set(live.flatMap((v) => (v.merkle_root ? [v.merkle_root] : [])))];
  const lists = new Map<string, { rev: Uint8Array | null; sus: Uint8Array | null }>();
  await mapLimit(issuers, 4, async (a) => {
    const [rev, sus] = await Promise.all([getStatusList(a, 0), getStatusList(a, 1)]);
    lists.set(a, { rev, sus });
  });
  const rootRevoked = new Map<string, boolean | null>();
  await mapLimit(roots, 8, async (r) => {
    const rec = await getRoot(r);
    rootRevoked.set(r, rec ? rec.revoked : null);
  });

  for (const vc of live) {
    const idx = vc.status_index as number;
    const l = lists.get(vc.issuer_address);
    const rootRev = vc.merkle_root ? (rootRevoked.get(vc.merkle_root) ?? null) : false;
    let status: EffectiveStatus;
    if (l?.rev && bitAt(l.rev, idx)) status = "revoked";
    else if (rootRev === true) status = "revoked";
    else if (!l?.rev || !l.sus || rootRev === null) status = "unknown";
    else if (bitAt(l.sus, idx)) status = "suspended";
    else status = "active";
    out.set(vc.vc_id, { status, source: "chain", drift: status !== "unknown" && status !== vc.status });
  }
  return out;
}

export async function effectiveStatus(vc: CredentialRow): Promise<Effective> {
  return (await effectiveStatuses([vc])).get(vc.vc_id)!;
}

/** M-2: gắn `effective {status, source, drift}` cho cả danh sách bằng MỘT lượt effectiveStatuses. */
export async function withEffective(rows: CredentialRow[]): Promise<Array<CredentialRow & { effective: Effective }>> {
  const effs = await effectiveStatuses(rows);
  return rows.map((r) => ({ ...r, effective: effs.get(r.vc_id)! }));
}

/** Số liệu cho biểu đồ: theo trạng thái, theo tháng (12 tháng gần nhất) và theo loại. */
async function credentialBreakdown(issuerDid: string | null) {
  const where = issuerDid ? "WHERE issuer_did = $1" : "";
  const args = issuerDid ? [issuerDid] : [];
  const [byStatus, byMonth, byType] = await Promise.all([
    query<{ status: VcStatus; n: string }>(
      `SELECT status, count(*)::text AS n FROM credentials ${where} GROUP BY status`, args),
    query<{ month: string; n: string }>(
      `SELECT to_char(date_trunc('month', issued_at), 'YYYY-MM') AS month, count(*)::text AS n
         FROM credentials ${where ? where + " AND" : "WHERE"} issued_at >= date_trunc('month', now()) - interval '11 months'
        GROUP BY 1 ORDER BY 1`, args),
    query<{ vc_type: number; n: string }>(
      `SELECT vc_type, count(*)::text AS n FROM credentials ${where} GROUP BY vc_type ORDER BY vc_type`, args),
  ]);
  const status: Record<VcStatus, number> = { active: 0, suspended: 0, expired: 0, revoked: 0 };
  for (const r of byStatus) status[r.status] = Number(r.n);
  return {
    ...status,
    total: Object.values(status).reduce((a, b) => a + b, 0),
    byMonth: byMonth.map((r) => ({ month: r.month, count: Number(r.n) })),
    byType: byType.map((r) => ({ vcType: r.vc_type, label: vcTypeLabel(r.vc_type), count: Number(r.n) })),
  };
}

export const statsByIssuer = (issuerDid: string) => credentialBreakdown(issuerDid);

/** Bảng phân tích toàn hệ thống cho admin. */
export async function systemAnalytics() {
  const [credentials, topIssuers, verif] = await Promise.all([
    credentialBreakdown(null),
    query<{ issuer_did: string; label: string | null; n: string }>(
      `SELECT c.issuer_did, e.label, count(*)::text AS n
         FROM credentials c LEFT JOIN entities e ON e.did = c.issuer_did
        GROUP BY c.issuer_did, e.label ORDER BY count(*) DESC, c.issuer_did LIMIT 5`),
    queryOne<{ total: string; valid: string }>(
      "SELECT count(*)::text AS total, count(*) FILTER (WHERE overall_valid)::text AS valid FROM verifications"),
  ]);
  return {
    credentials,
    topIssuers: topIssuers.map((r) => ({ did: r.issuer_did, label: r.label, count: Number(r.n) })),
    verifications: { total: Number(verif?.total ?? 0), valid: Number(verif?.valid ?? 0) },
  };
}

export function vcTypeLabel(t: number): string {
  const exact = VC_TYPE_LABEL[t];
  if (exact) return exact;
  const parts = Object.entries(VC_TYPE_LABEL)
    .filter(([bit]) => (t & Number(bit)) !== 0)
    .map(([, label]) => label);
  return parts.length > 0 ? parts.join(", ") : `Loại ${t}`;
}
