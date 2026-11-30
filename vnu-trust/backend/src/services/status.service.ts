import { randomInt } from "node:crypto";
import { gzipSync } from "node:zlib";
import { cfg } from "../config/index.js";
import { query, queryOne } from "../db/pool.js";
import { getStatusList, getListMeta } from "../chain/registry.js";
import { OFFLINE } from "../chain/offline.js";
import { PURPOSE, STATUS_LIST_SIZE, type PurposeName } from "../chain/abi.js";
import { ttlKeyed } from "../utils/ttl-cache.js";
import { bitAt } from "../utils/merkle.js";
import { badRequest, conflict, upstream } from "../utils/errors.js";

/**
 * Danh sách trạng thái công khai kiểu W3C Bitstring Status List (gói v2) và tiện ích
 * chọn chỉ số cho lô cấp mới. Phải giống hệt backend Go (internal/handlers/status.go).
 */

export function parsePurpose(raw: string): PurposeName {
  if (raw === "revocation" || raw === "suspension") return raw;
  throw badRequest('purpose phải là "revocation" hoặc "suspension"');
}

/**
 * `BitstringStatusListCredential` KHÔNG ký (chuỗi là nguồn sự thật, chữ ký của máy chủ
 * không thêm gì): `encodedList` = "u" + base64url(gzip(bitstring 16384 byte)), không
 * padding. `source` nói rõ bitstring đọc từ chuỗi hay từ chỉ mục CSDL (offline).
 */
interface StatusListData {
  encodedList: string;
  issuerDid: string;
  version: number;
  updatedAt: string | null;
}

/** Phần đắt (đọc chuỗi, nén gzip): chỉ phụ thuộc (issuer, mục đích), KHÔNG phụ thuộc origin. */
async function load(key: string): Promise<StatusListData> {
  const [addr, purposeName] = key.split("|") as [string, PurposeName];
  const [bits, meta, ent] = await Promise.all([
    getStatusList(addr, PURPOSE[purposeName]),
    getListMeta(addr),
    queryOne<{ did: string }>("SELECT did FROM entities WHERE address = $1", [addr]),
  ]);
  if (!bits) throw upstream("Không đọc được danh sách trạng thái trên chuỗi");
  return {
    encodedList: "u" + gzipSync(Buffer.from(bits)).toString("base64url"),
    issuerDid: ent?.did ?? `${cfg.DID_METHOD}:${addr}`,
    version: meta?.version ?? 0,
    updatedAt: meta && meta.updatedAt > 0 ? new Date(meta.updatedAt * 1000).toISOString() : null,
  };
}

/** Đệm 5 giây theo (issuer, mục đích) — KHÔNG theo origin; gộp các lượt gọi song song. */
const cached = ttlKeyed(5_000, load);

/** `id` và các URL dựng theo origin của TỪNG yêu cầu; chỉ bitstring + version được đệm. */
export async function statusListCredential(
  origin: string,
  issuerAddress: string,
  purpose: PurposeName,
): Promise<Record<string, unknown>> {
  const d = await cached(`${issuerAddress}|${purpose}`);
  const url = `${origin}/api/status/${issuerAddress}/${purpose}`;
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    id: url,
    type: ["VerifiableCredential", "BitstringStatusListCredential"],
    issuer: d.issuerDid,
    validFrom: new Date().toISOString(),
    credentialSubject: {
      id: `${url}#list`,
      type: "BitstringStatusList",
      statusPurpose: purpose,
      encodedList: d.encodedList,
    },
    "vnu:chainAnchor": {
      contract: cfg.CONTRACT_ADDRESS,
      version: d.version,
      updatedAt: d.updatedAt,
      source: OFFLINE ? "db-index" : "chain",
    },
  };
}

/**
 * Chọn `count` chỉ số trạng thái NGẪU NHIÊN chưa dùng cho lô cấp mới (không cấp tuần tự, để
 * chỉ số không lộ thứ tự cấp). Tập đã dùng = mọi `status_index` của issuer trong CSDL; khi
 * online thêm mọi bit bật của bitstring "đã dùng" (`get_status_list(issuer, 2)`) trên chuỗi, và
 * `used` = max(đếm CSDL, số bit bật). Không đọc được chuỗi ⇒ 502 (không chọn mù). Offline: chỉ
 * CSDL. Chỉ là GỢI Ý: chuỗi mới là nơi chặn trùng. Trả mảng tăng dần. Không đủ chỗ ⇒ 409.
 */
export async function freeStatusIndices(issuerAddress: string, count: number) {
  const rows = await query<{ status_index: number }>(
    `SELECT status_index FROM credentials
      WHERE issuer_address = $1 AND status_index IS NOT NULL`,
    [issuerAddress],
  );
  const taken = new Set<number>(rows.map((r) => Number(r.status_index)));
  let used = taken.size;
  if (!OFFLINE) {
    const bits = await getStatusList(issuerAddress, 2);
    if (!bits) throw upstream("Không đọc được danh sách chỉ số đã dùng trên chuỗi");
    let setBits = 0;
    for (let i = 0; i < STATUS_LIST_SIZE; i++) {
      if (bitAt(bits, i)) {
        taken.add(i);
        setBits++;
      }
    }
    used = Math.max(used, setBits);
  }
  if (STATUS_LIST_SIZE - used < count) throw conflict("Danh sách trạng thái đã đầy");

  const picked = new Set<number>();
  for (let tries = 0; picked.size < count && tries < count * 64; tries++) {
    const i = randomInt(0, STATUS_LIST_SIZE);
    if (!taken.has(i)) picked.add(i);
  }
  if (picked.size < count) throw conflict("Không chọn đủ chỉ số trống, hãy thử lại");
  return {
    indices: [...picked].sort((a, b) => a - b),
    capacity: STATUS_LIST_SIZE,
    used,
    source: OFFLINE ? "db-index" : "chain",
  };
}
