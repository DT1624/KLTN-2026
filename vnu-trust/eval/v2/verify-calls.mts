/**
 * Đo TẤT ĐỊNH số lời gọi chuỗi của bộ xác minh trong trình duyệt (frontend/src/lib/verify.ts) theo
 * số đơn vị cấp U và số lô B trong một bản trình bày. Không cần mạng, dịch vụ hay CSDL.
 *
 * Mục đích: kiểm công thức  views = 1 + 2B + 6U  và  http = U  (không phụ thuộc số văn bằng k mỗi lô).
 *   1   = hasActiveDid của người giữ;  2B = getRoot + getRootIndices theo từng gốc;
 *   6U  = 3 dải bit (thu hồi, tạm ngưng, đã dùng) + hasActiveDid + isActiveIssuer + getIssuerInfo theo từng đơn vị;
 *   http = getApprovalDoc theo từng CID (đơn vị), tính riêng vì là HTTP chứ không phải view chuỗi.
 * Dữ liệu dựng thật (ví ed25519, VC ký thật, cây Merkle thật, bản trình bày do người giữ ký); chỉ ChainViews là giả,
 * trả lời hợp lệ ở mọi phép chính, đếm lời gọi theo tên.
 *
 * Chạy (từ thư mục vnu-trust):
 *   cd frontend && ../tests/node_modules/.bin/tsx ../eval/v2/verify-calls.mts [--out <tệp>]
 * Đầu ra: JSON {formula, note, cells[], controls[]}; mặc định ghi
 *   /home/tad/KLTN/KLTN_TranAnhDuong_22028334/data/eval-v2/verify-calls.json
 * Lưu ý: chứng thư phê duyệt nay là VC 2.0 có chữ ký (buildApprovalVc, did:key) thay cho dạng phẳng cũ, nên đầu ra
 * chạy lại KHÔNG so trực tiếp với data/eval-v2/verify-calls.json cũ (dựng bằng dạng phẳng).
 * Thoát mã 1 nếu có ô thường mà ok=false hoặc overallValid !== true. JSON không chứa ngày giờ.
 */
import { createRequire } from "node:module";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { addressFromPublicKeyHex, sha3_256Hex, type UnlockedWallet } from "../../frontend/src/lib/wallet";
import { createProof } from "../../frontend/src/lib/dataIntegrity";
import { buildApprovalVc } from "../../frontend/src/lib/approvalVc";
import { buildTree, leafOf } from "../../frontend/src/lib/merkle";
import { verifyPayload, type ChainViews } from "../../frontend/src/lib/verify";

// @noble nằm trong frontend/node_modules, không thấy được từ eval/v2: nạp theo vị trí của frontend.
const here = dirname(fileURLToPath(import.meta.url));
const nobleReq = createRequire(resolve(here, "../../frontend/package.json"));
const { ed25519 } = nobleReq("@noble/curves/ed25519") as typeof import("@noble/curves/ed25519");

const DEFAULT_OUT = "/home/tad/KLTN/KLTN_TranAnhDuong_22028334/data/eval-v2/verify-calls.json";
const argOut = process.argv.indexOf("--out");
const OUT = argOut >= 0 && process.argv[argOut + 1] ? process.argv[argOut + 1]! : DEFAULT_OUT;

const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();
const NAME_CHECK = "Tên đơn vị cấp đã được phê duyệt";

function mkWallet(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}

function buildVc(issuer: UnlockedWallet, holderDid: string, idx: number) {
  const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
  const entry = (p: string) => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
    id: `urn:uuid:${crypto.randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
    validFrom: iso(NOW - 86_400_000),
    credentialSubject: { id: holderDid, "vnu:fullName": "Nguyen Van A", "vnu:degree": "Cu nhan Khoa hoc May tinh", "vnu:graduationYear": 2026 },
    credentialStatus: [entry("revocation"), entry("suspension")],
  };
}

interface Opts {
  U: number; B: number; k: number;
  /** Lô thứ mấy do địa chỉ khác neo (đối chứng i); mặc định không có. */
  foreignBatch?: number;
  /** Người giữ trùng địa chỉ đơn vị cấp đầu tiên (đối chứng ii). */
  holderIsIssuer?: boolean;
}

/** Dựng kịch bản + ChainViews giả có đếm; trả về kết quả xác minh và số đếm theo tên. */
async function run(o: Opts) {
  const issuers = Array.from({ length: o.U }, () => mkWallet("issuer"));
  const admin = mkWallet("issuer");
  const other = mkWallet("issuer");
  const holder = o.holderIsIssuer ? issuers[0]! : mkWallet("holder");

  const vcs: any[] = [];
  const evidence: any[] = [];
  const roots = new Map<string, { exists: boolean; issuer: string; vcType: number; revoked: boolean; indices: number[] }>();
  const used = new Map<string, Set<number>>(); // địa chỉ đơn vị -> chỉ số đã dùng
  const nextIdx = issuers.map(() => 1000);
  for (let b = 0; b < o.B; b++) {
    const u = b % o.U; // chia đều vòng tròn: mỗi lô thuộc đúng một đơn vị
    const iss = issuers[u]!;
    const bare = Array.from({ length: o.k }, (_, i) => buildVc(iss, holder.did, nextIdx[u]! + i));
    // VC mang proof Data Integrity (như buildCredential); lá Merkle trên VC chưa proof.
    const batch: any[] = bare.map((v) => createProof(v, { wallet: iss, purpose: "assertionMethod", created: v.validFrom }));
    const indices = batch.map((_, i) => nextIdx[u]! + i);
    nextIdx[u]! += o.k;
    const { root, proofs } = buildTree(bare.map((v) => leafOf(sha3_256Hex(v))));
    const anchor = o.foreignBatch === b ? other.address : iss.address;
    roots.set(root, { exists: true, issuer: anchor, vcType: 1, revoked: false, indices });
    const set = used.get(iss.address.toLowerCase()) ?? new Set<number>();
    indices.forEach((n) => set.add(n));
    used.set(iss.address.toLowerCase(), set);
    batch.forEach((v, i) => {
      vcs.push(v);
      evidence.push({ vcId: v.id, issuerAddress: iss.address, issuerPublicKeyHex: iss.publicKeyHex, vcType: 1, statusIndex: indices[i], merkleRoot: root, merkleProof: proofs[i]!, proofValue: v.proof.proofValue });
    });
  }
  const vp: any = createProof({ "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: vcs },
    { wallet: holder, purpose: "authentication", created: iso(NOW) });
  const payload: any = { v: 2, vp, holderProof: vp.proof.proofValue, holderPublicKeyHex: holder.publicKeyHex, evidence };

  // Chứng thư phê duyệt riêng cho mỗi đơn vị; hash chuỗi = SHA3 thật của chứng thư.
  const info = new Map<string, { approvedBy: string; vcTypeMask: number; cid: string; hash: string; expiresAt: number; status: number }>();
  const docs = new Map<string, Record<string, unknown>>();
  issuers.forEach((iss, u) => {
    // Chứng thư VC 2.0 có chữ ký, khoá nhúng dạng did:key (tự chứng thực): verify.ts không gọi getDidKey cho
    // người phê duyệt nên ChainViews giả không cần getDidKey và số đếm theo công thức không đổi.
    const { doc, hash } = buildApprovalVc({
      wallet: admin, subjectAddress: iss.address, subjectDid: iss.did, vcTypeMask: 25, expiresAt: 0,
      name: `Don vi cap ${u + 1}`, code: `DV-${u + 1}`, approvedAt: "2026-12-05T01:02:03.000Z",
    });
    const cid = "b" + u.toString(16).padStart(2, "0").repeat(29);
    info.set(iss.address.toLowerCase(), { approvedBy: admin.address, vcTypeMask: 25, cid, hash, expiresAt: 0, status: 1 });
    docs.set(cid, doc);
  });
  const activeDids = new Set([holder.address, ...issuers.map((i) => i.address)].map((a) => a.toLowerCase()));
  const activeIssuers = new Set(issuers.map((i) => i.address.toLowerCase()));

  const counts: Record<string, number> = {};
  const hit = (n: string) => { counts[n] = (counts[n] ?? 0) + 1; };
  const views: ChainViews = {
    getRoot: async (r) => (hit("getRoot"), roots.get(r) ?? { exists: false, issuer: "0x0", vcType: 0, revoked: false }),
    getRootIndices: async (r) => (hit("getRootIndices"), [...(roots.get(r)?.indices ?? [])]),
    getStatusList: async (i, purpose) => {
      hit("getStatusList");
      const out = new Uint8Array(16384);
      if (purpose === 2) for (const n of used.get(i.toLowerCase()) ?? []) out[n >> 3] |= 0x80 >> (n & 7);
      return out;
    },
    hasActiveDid: async (a) => (hit("hasActiveDid"), activeDids.has(a.toLowerCase())),
    isActiveIssuer: async (a) => (hit("isActiveIssuer"), activeIssuers.has(a.toLowerCase())),
    getIssuerInfo: async (a) => (hit("getIssuerInfo"), info.get(a.toLowerCase()) ?? null),
    getApprovalDoc: async (cid) => { hit("getApprovalDoc"); const d = docs.get(cid); return d ? { doc: d } : { missing: true as const }; },
  };

  const rep = await verifyPayload(payload, views, NOW);
  const http = counts["getApprovalDoc"] ?? 0;
  const viewsByName = { ...counts };
  delete viewsByName["getApprovalDoc"];
  const viewsTotal = Object.values(viewsByName).reduce((a, b) => a + b, 0);
  return {
    vcs: vcs.length, viewsByName, views: viewsTotal, http,
    overallValid: rep.overallValid,
    nameChecksPassed: rep.checks.filter((c) => c.name === NAME_CHECK && c.passed === true).length,
  };
}

const cells: any[] = [];
let bad = 0;
for (const U of [1, 2, 4]) {
  for (const B of [1, 2, 4, 8, 16]) {
    if (B < U) continue;
    for (const k of [1, 16]) {
      // Giới hạn 256 văn bằng mỗi bản trình bày; vượt thì hạ k về 1 và ghi lý do.
      const eff = B * k > 256 ? 1 : k;
      const r = await run({ U, B, k: eff });
      const predicted = 1 + 2 * B + 6 * U;
      const cell: any = { U, B, k: eff, ...r, predicted, ok: r.views === predicted && r.http === U };
      if (eff !== k) cell.note = `k=${k} vuot gioi han 256 van bang/ban trinh bay (B*k=${B * k}); dung k=1`;
      cells.push(cell);
      if (!cell.ok || cell.overallValid !== true) { bad++; console.error("O LOI:", JSON.stringify(cell)); }
    }
  }
}

const controls: any[] = [];
{
  // (i) U=1, B=2, lô thứ hai do địa chỉ khác neo: phép "do đúng đơn vị cấp neo" hỏng, overallValid=false.
  const r = await run({ U: 1, B: 2, k: 1, foreignBatch: 1 });
  controls.push({ name: "mot lo do dia chi khac neo", U: 1, B: 2, k: 1, ...r, predicted: 1 + 2 * 2 + 6 * 1,
    note: "getIssuerInfo/getApprovalDoc chi hoi khi goc do dung don vi cap neo; don vi nay da duoc hoi qua lo con lai nen dem khong doi" });
}
{
  // (ii) người giữ trùng địa chỉ đơn vị cấp: chỉ ghi nhận số lời gọi (hasActiveDid được đệm theo địa chỉ).
  const r = await run({ U: 1, B: 1, k: 1, holderIsIssuer: true });
  controls.push({ name: "nguoi giu trung dia chi don vi cap", U: 1, B: 1, k: 1, ...r, predicted: 1 + 2 * 1 + 6 * 1,
    note: "chi ghi nhan so loi goi; ket luan co the la loi chu the" });
}

const out = {
  formula: "views = 1 + 2B + 6U; http = U",
  note: "đếm bằng ChainViews giả, đệm theo gốc/địa chỉ/CID trong một lượt",
  cells,
  controls,
};
mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, JSON.stringify(out, null, 2) + "\n");
console.log(`${cells.length} o thuong, ${controls.length} o doi chung, ${bad} o loi -> ${OUT}`);
process.exit(bad === 0 ? 0 : 1);
