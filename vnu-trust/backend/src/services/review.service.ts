import { query, queryOne, withTx } from "../db/pool.js";
import { badRequest, conflict, forbidden, notFound } from "../utils/errors.js";
import { verifyTransaction, findEvent, normalizeAddress, type OnChainTx } from "../chain/client.js";
import { ENTRY, MODULE, MAX_BATCH_ITEMS } from "../chain/abi.js";
import {
  getStatus, getStatusList, getDelegator, hasActiveDid, utf8ToHex, resolveDidByOwner, getRootStrict,
} from "../chain/registry.js";
import { OFFLINE } from "../chain/offline.js";
import { bitAt } from "../utils/merkle.js";
import { record } from "./audit.service.js";
import { assertRootAuthority } from "./authority.service.js";
import {
  requireByVcId, assertItemsOffChain, assertAnchoredEvent, assertRootOnChain, insertCredential,
  CRED_COLS, type IssueItem,
} from "./vc.service.js";
import type { CredentialRow, EntityRow } from "../types/index.js";

/**
 * Xem xét văn bằng theo lô (C2), cấp lại (C3) và chuyển ví (P4.2), ở gói v2:
 *  - C2: admin xử lý mọi VC; issuer cha xử lý VC của sub-issuer của mình. Một lô thuộc
 *    đúng MỘT danh sách trạng thái (một issuer) vì `status_list::revoke/suspend` nhận
 *    một địa chỉ issuer. Thu hồi issuer không làm VC mất hiệu lực.
 *  - C3: cấp lại là một giao dịch nguyên tử `vc_anchor::reissue` (neo gốc mới + thu hồi
 *    chỉ số cũ lý do "replaced"). Chuỗi KHÔNG lưu liên kết cũ → mới; liên kết nằm ở CSDL.
 *  - P4.2: ghi liên kết ví cũ → ví mới khi holder mất khoá (chỉ ở CSDL).
 * Mọi hàm ở đây phải giống hệt backend Go (internal/handlers/review.go): cùng thứ
 * tự kiểm, cùng mã lỗi.
 */

export const MAX_BATCH = MAX_BATCH_ITEMS;
/** Lý do hợp đồng ghi vào chỉ số cũ khi nó bị thay (status_list::revoke_for_reissue). */
export const REASON_REPLACED = "replaced";

export type BatchAction = "suspend" | "revoke";
export type BatchMode = "admin" | "parent";

export interface BatchResult {
  /** Đã đổi trạng thái trên chuỗi và đã ghi chỉ mục. */
  changed: string[];
  /** Hợp đồng bỏ qua (đã ở trạng thái đích, đã thu hồi, hoặc hết hạn khi tạm ngưng). */
  skipped: string[];
  /** Đã đổi trên chuỗi nhưng trạng thái HIỆN TẠI đã khác (có thao tác khác chen vào) — không ghi. */
  stale: string[];
}

const TARGET: Record<BatchAction, "suspended" | "revoked"> = { suspend: "suspended", revoke: "revoked" };

/** Cùng một hàm entry cho admin lẫn issuer cha: hợp đồng tự phân quyền (status_list). */
function batchFunction(action: BatchAction): string {
  return action === "revoke" ? ENTRY.statusRevoke : ENTRY.statusSuspend;
}

/** `StatusChangedEvent.action`: 0 thu hồi, 1 tạm ngưng, 2 mở lại. */
const ACTION_CODE: Record<BatchAction, number> = { revoke: 0, suspend: 1 };

/** Luật bỏ qua của hợp đồng (status_list::can_apply), áp lên chỉ mục khi offline. */
function canApply(vc: CredentialRow, target: "suspended" | "revoked"): boolean {
  if (vc.status === "revoked") return false;
  if (target === "revoked") return true;
  return vc.status === "active";
}

/** Danh sách VC do một issuer cấp — để cấp trên xem xét (C2). */
export async function listIssuedBy(
  issuerAddress: string,
  limit = 50,
  offset = 0,
  merkleRoot?: string,
): Promise<CredentialRow[]> {
  return query<CredentialRow>(
    `SELECT ${CRED_COLS} FROM credentials
      WHERE issuer_address = $1 AND ($2::text IS NULL OR merkle_root = $2)
      ORDER BY issued_at DESC, vc_id LIMIT $3 OFFSET $4`,
    [normalizeAddress(issuerAddress), merkleRoot ?? null, limit, offset],
  );
}

/** Issuer cha xem VC của sub-issuer: chỉ khi `sub` đúng là sub-issuer của mình. */
export async function listSubIssuerVcs(
  parent: EntityRow,
  sub: string,
  limit = 50,
  offset = 0,
): Promise<CredentialRow[]> {
  const subAddr = normalizeAddress(sub);
  if ((await getDelegator(subAddr)) !== parent.address) {
    throw forbidden("Địa chỉ này không phải sub-issuer do bạn cấp");
  }
  return listIssuedBy(subAddr, limit, offset);
}

/**
 * Ghi chỉ mục sau một giao dịch xử lý theo lô. Thứ tự (rẻ trước, đắt sau; mã lỗi):
 * hình dạng lô 1..256, không trùng (400) → VC tồn tại (404) → cùng một issuer (400)
 * → có chỉ số trạng thái (400) → quyền issuer cha (403) → giao dịch `status_list::
 * revoke|suspend(issuer, indices tăng dần, reason)` → sự kiện StatusChangedEvent của
 * CHÍNH giao dịch (400) → trạng thái hiện tại trên chuỗi (409 nếu cả lô đã cũ) → ghi.
 */
export async function batchChangeStatus(
  actor: EntityRow,
  mode: BatchMode,
  action: BatchAction,
  vcIds: string[],
  reason: string,
  txHash: string,
): Promise<BatchResult> {
  if (vcIds.length < 1 || vcIds.length > MAX_BATCH) {
    throw badRequest(`vcIds: cần 1..${MAX_BATCH} văn bằng`);
  }
  if (new Set(vcIds).size !== vcIds.length) throw badRequest("vcIds: có mã văn bằng trùng lặp");

  const rows = await query<CredentialRow>(
    `SELECT ${CRED_COLS} FROM credentials WHERE vc_id = ANY($1)`,
    [vcIds],
  );
  if (rows.length !== vcIds.length) {
    const found = new Set(rows.map((r) => r.vc_id));
    throw notFound(`Không tìm thấy VC ${vcIds.find((id) => !found.has(id))}`);
  }
  // Danh sách trạng thái là của MỘT issuer: hàm entry nhận một địa chỉ issuer.
  const issuerAddr = rows[0]!.issuer_address;
  if (rows.some((r) => r.issuer_address !== issuerAddr)) {
    throw badRequest("Tất cả văn bằng trong lô phải do cùng một đơn vị cấp");
  }
  if (rows.some((r) => r.status_index === null)) {
    throw badRequest("Có VC thuộc gói cũ, không có chỉ số trạng thái — không đối chiếu được giao dịch");
  }
  if (mode === "parent" && (await getDelegator(issuerAddr)) !== actor.address) {
    throw forbidden("Các VC này không do sub-issuer của bạn cấp");
  }

  // Hợp đồng đòi chỉ số TĂNG DẦN NGHIÊM NGẶT; giao diện sắp xếp giống hệt.
  rows.sort((a, b) => (a.status_index as number) - (b.status_index as number));
  const target = TARGET[action];
  const tx = await verifyTransaction(txHash, {
    expectedFunction: batchFunction(action),
    expectedSender: actor.address,
    args: [
      { address: issuerAddr },
      { u64s: rows.map((r) => r.status_index as number) },
      { bytes: utf8ToHex(reason) },
    ],
  });

  const changedIdx = OFFLINE ? null : batchChangedIndices(tx, issuerAddr, action);
  // Trạng thái hiện tại trên chuỗi: MỘT cặp view cho cả lô (không phải một view mỗi VC).
  const lists = OFFLINE
    ? null
    : await Promise.all([getStatusList(issuerAddr, 0), getStatusList(issuerAddr, 1)]);
  const result: BatchResult = { changed: [], skipped: [], stale: [] };
  for (const r of rows) {
    const idx = r.status_index as number;
    const changed = changedIdx ? changedIdx.has(idx) : canApply(r, target);
    if (!changed) { result.skipped.push(r.vc_id); continue; }
    // Chống phát lại (quyết định #19), áp từng VC: giao dịch có thật nhưng có thể
    // đã cũ, hoặc có thao tác khác chen vào giữa lúc lên chuỗi và lúc ghi chỉ mục.
    if (lists && chainStateOf(lists, idx) !== target) {
      result.stale.push(r.vc_id);
      continue;
    }
    result.changed.push(r.vc_id);
  }
  if (result.changed.length === 0 && result.stale.length > 0) {
    throw conflict("Trạng thái trên chuỗi đã khác trạng thái giao dịch này đặt — giao dịch đã cũ");
  }

  if (result.changed.length > 0) {
    await query(
      `UPDATE credentials SET status = $2, status_reason = $3, status_tx_hash = $4, updated_at = now()
        WHERE vc_id = ANY($1)`,
      [result.changed, target, reason, txHash],
    );
  }
  for (const id of result.changed) {
    await record(actor.address, action === "revoke" ? "vc.revoke" : "vc.suspend", id, {
      reason, txHash, batch: true, byAdmin: mode === "admin", byParent: mode === "parent",
    });
  }
  return result;
}

/** Trạng thái của một chỉ số theo cặp bitstring (thu hồi, tạm ngưng); null = không đọc được. */
function chainStateOf(lists: (Uint8Array | null)[], idx: number): string {
  const [rev, sus] = lists;
  if (!rev || !sus) return "không đọc được";
  if (bitAt(rev, idx)) return "revoked";
  return bitAt(sus, idx) ? "suspended" : "active";
}

/**
 * Tập chỉ số đã đổi theo StatusChangedEvent của CHÍNH giao dịch — không tin danh sách
 * client gửi. Sự kiện phải thuộc đúng danh sách issuer và đúng hành động.
 */
function batchChangedIndices(tx: OnChainTx, issuerAddr: string, action: BatchAction): Set<number> {
  const ev = findEvent(tx, `${MODULE.statusList}::StatusChangedEvent`);
  if (!ev || !Array.isArray(ev.changed)) throw badRequest("Giao dịch không phát StatusChangedEvent");
  if (normalizeAddress(String(ev.issuer ?? "")) !== issuerAddr || Number(ev.action) !== ACTION_CODE[action]) {
    throw badRequest("StatusChangedEvent không khớp danh sách issuer hoặc hành động của giao dịch");
  }
  return new Set((ev.changed as unknown[]).map((x) => Number(x)));
}

export interface ReissueInput {
  issuer: EntityRow;
  txHash: string;
  root: string;
  vcType: number;
  item: IssueItem;
}

/**
 * Cấp lại văn bằng (`vc_anchor::reissue`: neo gốc mới + thu hồi chỉ số cũ, một giao dịch).
 * Thứ tự (mã lỗi): kiểm ngoài chuỗi của văn bằng mới (assertItemsOffChain: 400/409) → VC cũ
 * tồn tại (404) → quyền: issuer gốc hoặc issuer cha (403) → VC cũ đang ACTIVE trong CSDL,
 * chưa có bản thay (409) → cùng loại (400) → đổi holder thì holder cũ phải không còn DID
 * ACTIVE (409; chuỗi, offline: CSDL — D4) → VC cũ có chỉ số (400) → giao dịch → sự kiện
 * VCBatchAnchoredEvent + VCReissuedEvent (400) → hỏi lại chuỗi: gốc tồn tại (409) và chỉ
 * số cũ ĐÃ thu hồi (409) → ghi cả hai bản ghi trong một giao dịch CSDL.
 */
export async function reissueVc(oldVcId: string, input: ReissueInput): Promise<CredentialRow> {
  const { issuer, txHash, root, vcType, item } = input;
  const { old, isOwner } = await checkReissue(oldVcId, input);

  const tx = await verifyTransaction(txHash, {
    expectedFunction: ENTRY.reissue,
    expectedSender: issuer.address,
    args: [
      { bytes: root },
      { u64: vcType },
      { u64: item.statusIndex },
      { address: old.issuer_address },
      { u64: old.status_index as number },
    ],
  });
  assertAnchoredEvent(tx, root, issuer.address);
  if (!OFFLINE) {
    const ev = findEvent(tx, `${MODULE.vcAnchor}::VCReissuedEvent`);
    if (
      !ev
      || String(ev.root ?? "").toLowerCase() !== root
      || normalizeAddress(String(ev.issuer ?? "")) !== issuer.address
      || String(ev.new_index) !== String(item.statusIndex)
      || normalizeAddress(String(ev.old_issuer ?? "")) !== old.issuer_address
      || String(ev.old_index) !== String(old.status_index)
    ) {
      throw badRequest("Giao dịch không phát VCReissuedEvent khớp văn bằng cũ và mới");
    }
    // Chống phát lại (quyết định #19): gốc mới phải còn nguyên và chỉ số cũ phải đang thu hồi.
    await assertRootOnChain(root, issuer.address, vcType, 1);
    const oldState = await getStatus(old.issuer_address, old.status_index as number);
    if (!oldState || !oldState.revoked) {
      throw conflict("Trên chuỗi chỉ số của văn bằng cũ chưa bị thu hồi — giao dịch cấp lại không có hiệu lực");
    }
  }

  let row: CredentialRow;
  try {
    row = await withTx(async (c) => {
      const inserted = await insertCredential(c, issuer, vcType, root, txHash, item, old.vc_id);
      await c.query(
        `UPDATE credentials SET status = 'revoked', status_reason = $2, status_tx_hash = $3,
                replaced_by_vc_id = $4, updated_at = now()
          WHERE vc_id = $1`,
        [old.vc_id, REASON_REPLACED, txHash, item.vcId],
      );
      return inserted;
    });
  } catch (e) {
    if ((e as { code?: string } | null)?.code === "23505") {
      throw conflict("Văn bằng, chỉ số trạng thái hoặc gốc Merkle này đã được ghi nhận");
    }
    throw e;
  }
  await record(issuer.address, "vc.reissue", item.vcId, {
    replaces: old.vc_id, vcType, txHash, root, statusIndex: item.statusIndex,
    byParent: !isOwner,
  });
  return row;
}

/**
 * Mọi phép kiểm của tuyến cấp lại TRƯỚC bước xác minh giao dịch (H-1: tuyến kiểm khô dùng
 * chung với tuyến thật, không ghi gì). Trả VC cũ và cờ "người gọi là issuer gốc".
 */
export async function checkReissue(
  oldVcId: string,
  input: Omit<ReissueInput, "txHash">,
): Promise<{ old: CredentialRow; isOwner: boolean }> {
  const { issuer, root, vcType, item } = input;
  await assertItemsOffChain(issuer, root, [item]);
  const old = await requireByVcId(oldVcId);

  const isOwner = old.issuer_address === issuer.address;
  if (!isOwner && (await getDelegator(old.issuer_address)) !== issuer.address) {
    throw forbidden("Chỉ issuer đã cấp văn bằng cũ (hoặc issuer cha của họ) mới cấp lại được");
  }
  // Văn bằng đang tạm ngưng / đã thu hồi thì không tự cấp lại được — nếu không,
  // issuer "làm mềm" được quyết định của admin (hợp đồng: 3004 / 3027).
  if (old.status === "revoked") throw conflict("Văn bằng cũ đã bị thu hồi — không cấp lại được");
  if (old.status !== "active") throw conflict("Chỉ cấp lại được văn bằng đang hoạt động (kể cả đã hết hạn)");
  if (old.replaced_by_vc_id) throw conflict("Văn bằng cũ đã có bản thay thế");
  if (vcType !== old.vc_type) throw badRequest("Văn bằng thay thế phải cùng loại với văn bằng cũ");
  if (old.status_index === null) {
    throw badRequest("Văn bằng cũ thuộc gói cũ, không có chỉ số trạng thái — không đối chiếu được giao dịch");
  }
  return { old, isOwner };
}

export interface MigrationRow {
  id: number;
  old_address: string;
  new_address: string;
  old_did: string;
  new_did: string;
  recorded_by: string;
  note: string;
  created_at: Date;
}

/**
 * P4.2 — admin ghi liên kết ví cũ → ví mới SAU KHI đã xác minh danh tính ngoài
 * hệ thống. Không có giao dịch nào: đây là hồ sơ hành chính, không phải quyền.
 * Rào: ví cũ không còn DID hoạt động (đã khoá/thu hồi), ví mới có DID hoạt động.
 */
export async function recordMigration(
  admin: EntityRow,
  oldAddress: string,
  newAddress: string,
  note: string,
): Promise<MigrationRow> {
  const oldAddr = normalizeAddress(oldAddress);
  const newAddr = normalizeAddress(newAddress);
  if (oldAddr === newAddr) throw badRequest("Ví mới phải khác ví cũ");
  const [oldEnt, newEnt] = await Promise.all([
    queryOne<EntityRow>("SELECT * FROM entities WHERE address = $1", [oldAddr]),
    queryOne<EntityRow>("SELECT * FROM entities WHERE address = $1", [newAddr]),
  ]);
  if (!oldEnt) throw notFound("Không tìm thấy ví cũ");
  if (!newEnt) throw notFound("Không tìm thấy ví mới");
  if (await queryOne("SELECT 1 FROM identity_migrations WHERE old_address = $1", [oldAddr])) {
    throw conflict("Ví cũ này đã được chuyển sang một ví khác");
  }
  if (await hasActiveDid(oldAddr)) {
    throw conflict("Ví cũ vẫn có DID hoạt động — khoá hoặc thu hồi DID cũ trước");
  }
  if (!(await hasActiveDid(newAddr))) throw conflict("Ví mới chưa có DID hoạt động");

  const row = await queryOne<MigrationRow>(
    `INSERT INTO identity_migrations (old_address, new_address, old_did, new_did, recorded_by, note)
     VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
    [oldAddr, newAddr, oldEnt.did, newEnt.did, admin.address, note],
  );
  if (!row) throw new Error("Ghi liên kết danh tính thất bại");
  await record(admin.address, "did.migrate", oldEnt.did, { newDid: newEnt.did, note });
  return row;
}

/** Ví mới của một ví cũ (nếu đã được admin ghi nhận). */
export async function migrationOf(address: string): Promise<MigrationRow | null> {
  return queryOne<MigrationRow>(
    "SELECT * FROM identity_migrations WHERE old_address = $1",
    [normalizeAddress(address)],
  );
}

export interface BatchInfo {
  root: string;
  count: number;
  /** null = không đọc được trên chuỗi (KHÔNG phải "chưa thu hồi"); offline luôn false. */
  revoked: boolean | null;
  revokedAt: number | null;
}

/**
 * Trạng thái lô chứa một văn bằng, cho màn hình admin. `count` = số văn bằng cùng gốc trong
 * chỉ mục CSDL. revoked/revokedAt đọc get_root trên chuỗi; offline: false/null; view lỗi
 * hoặc gốc không có trên chuỗi: null/null. Hàng không có merkle_root ⇒ null.
 */
export async function batchInfoOf(row: Pick<CredentialRow, "merkle_root">): Promise<BatchInfo | null> {
  const root = row.merkle_root;
  if (!root) return null;
  const cnt = await queryOne<{ n: string }>("SELECT count(*)::text AS n FROM credentials WHERE merkle_root = $1", [root]);
  const count = Number(cnt?.n ?? 0);
  if (OFFLINE) return { root, count, revoked: false, revokedAt: null };
  try {
    const r = await getRootStrict(root);
    if (!r) return { root, count, revoked: null, revokedAt: null };
    return { root, count, revoked: r.revoked, revokedAt: r.revoked ? r.revokedAt : null };
  } catch {
    return { root, count, revoked: null, revokedAt: null };
  }
}

/**
 * Root thu hồi CẢ LÔ (vc_anchor::admin_revoke_root). Thứ tự: root trên chuỗi (403) → gốc có
 * trong CSDL (404) → giao dịch (hàm, người gửi, đối số) → sự kiện RootRevokedEvent khớp gốc
 * (400) → V2: trên chuỗi gốc phải đã thu hồi (409) → đặt status='revoked' mọi hàng cùng gốc
 * (D2) → audit.
 */
export async function adminRevokeRoot(
  actor: EntityRow,
  root: string,
  reason: string,
  txHash: string,
): Promise<{ root: string; revoked: true; count: number }> {
  // 92 (D1): thu hồi cả lô chỉ root; 403 đứng sau kiểm hình dạng, trước 404 và xác minh giao dịch.
  await assertRootAuthority(actor);
  const cnt = await queryOne<{ n: string }>("SELECT count(*)::text AS n FROM credentials WHERE merkle_root = $1", [root]);
  const count = Number(cnt?.n ?? 0);
  if (count === 0) throw notFound("Không tìm thấy lô văn bằng");

  const tx = await verifyTransaction(txHash, {
    expectedFunction: ENTRY.adminRevokeRoot,
    expectedSender: actor.address,
    args: [{ bytes: root }, { bytes: utf8ToHex(reason) }],
  });
  if (!OFFLINE) {
    const ev = findEvent(tx, `${MODULE.vcAnchor}::RootRevokedEvent`);
    if (!ev) throw badRequest("Giao dịch không phát RootRevokedEvent");
    if (String(ev.root ?? "").toLowerCase() !== root) {
      throw badRequest("Gốc Merkle không khớp sự kiện trên chuỗi");
    }
    const onChain = await getRootStrict(root);
    if (!onChain || !onChain.revoked) {
      throw conflict("Trên chuỗi gốc này chưa bị thu hồi — giao dịch đã cũ");
    }
  }
  // D2: gốc đã xác minh thu hồi => mọi hàng cùng gốc (chưa thu hồi) ghi 'revoked' trong chỉ mục.
  await query(
    `UPDATE credentials SET status = 'revoked', status_reason = $2, status_tx_hash = $3, updated_at = now()
      WHERE merkle_root = $1 AND status <> 'revoked'`,
    [root, reason, txHash],
  );
  await record(actor.address, "vc.revoke_root", root, { reason, txHash, count });
  return { root, revoked: true, count };
}

/**
 * P4.1 — chủ DID tự khoá (nghi lộ khoá) hoặc tự mở. Hợp đồng quyết định ai mở
 * được: tự khoá thì tự mở, bị admin khoá (kể cả khoá đè - M-08) thì chỉ admin mở.
 * Backend kiểm trạng thái chỉ mục (rẻ) → giao dịch → trạng thái chuỗi → ghi.
 */
export async function selfDidStatus(
  actor: EntityRow,
  next: "suspended" | "active",
  txHash: string,
): Promise<{ address: string; status: "suspended" | "active"; txHash: string }> {
  const doc = await queryOne<{ status: string }>(
    `SELECT d.status FROM did_documents d JOIN entities e ON e.id = d.entity_id
      WHERE e.address = $1 ORDER BY d.created_at DESC LIMIT 1`,
    [actor.address],
  );
  if (!doc) throw notFound("Bạn chưa có DID");
  if (doc.status === "revoked") throw conflict("DID đã bị thu hồi vĩnh viễn");
  if (next === "suspended" && doc.status !== "active") throw conflict("Chỉ khoá được DID đang hoạt động");
  if (next === "active" && doc.status !== "suspended") throw conflict("Chỉ mở được DID đang bị khoá");

  await verifyTransaction(txHash, {
    expectedFunction: next === "suspended" ? ENTRY.suspendOwnDid : ENTRY.reactivateOwnDid,
    expectedSender: actor.address,
    args: [],
  });
  if (!OFFLINE) {
    const onChain = await resolveDidByOwner(actor.address);
    if (!onChain || onChain.status !== next) {
      throw conflict(`Trên chuỗi DID đang "${onChain?.status ?? "không có"}", không khớp thao tác — giao dịch đã cũ`);
    }
  }
  await query(
    `UPDATE did_documents d SET status = $2, updated_at = now()
       FROM entities e WHERE e.id = d.entity_id AND e.address = $1 AND d.status <> 'revoked'`,
    [actor.address, next],
  );
  await record(actor.address, next === "suspended" ? "did.suspend" : "did.reactivate", actor.address, {
    txHash, self: true,
  });
  return { address: actor.address, status: next, txHash };
}

/**
 * GD4: máy chủ không còn biết issuer đã cấp cho ví nào, nên không kiểm "đã cấp cho ví này"
 * nữa; điều kiện chỉ là issuer đang hoạt động (kiểm ở tuyến). Thay vào đó mỗi lần tra liên
 * kết chuyển ví được ghi `audit_log` (`holder.migration.lookup`).
 */
export async function issuedToHolder(issuer: string, holder: string): Promise<void> {
  const addr = normalizeAddress(holder);
  await record(normalizeAddress(issuer), "holder.migration.lookup", addr);
}
