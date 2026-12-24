// Vong 117: siêu dữ liệu hiển thị của verify.ts (scope/scopeKey, statusOf/statusByVcId) và verifyView.ts (mergeChecks,
// groupByScopeKey, summarizeStates). Dac ta: .run/agent/117-spec.md muc 1, 2.
//   ../tests/node_modules/.bin/tsx tests/verify-view-check.ts
// Du lieu THAT (ky ed25519 that, cay Merkle that) + ChainViews gia co trang thai; gia tri ky vong lay tu bang dac ta
// (viet tay trong file nay), khong tinh lai bang chinh ham dang kiem.
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import { verifyPayload, statusOf, type ChainViews, type ClientCheck, type ClientReport } from "../src/lib/verify";
import { legacyViews } from "./support/fake-views-v3";
import { mergeChecks, groupByScopeKey, summarizeStates, cardOf, groupOf } from "../src/lib/verifyView";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import SuccessorNote from "../src/components/SuccessorNote";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`);
};
function finish(): never {
  console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
  process.exit(fail === 0 ? 0 : 1);
}

function mkWallet(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } };
}
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();
const ANCHOR = 1_700_000_000;

interface World {
  roots: Map<string, { exists: boolean; issuer: string; vcType: number; revoked: boolean; anchoredAt?: number; count?: number; revokedAt?: number }>;
  bits: Map<string, { used: boolean; revoked: boolean; suspended: boolean }>;
  activeDids: Set<string>;
  activeIssuers: Set<string>;
  rootIndices: Map<string, number[]>;
  nullFor: Set<"getRoot" | "getStatus" | "hasActiveDid" | "isActiveIssuer" | "getRootIndices">;
  issuerInfo: Map<string, { approvedBy: string; vcTypeMask: number; cid: string; hash: string; expiresAt: number; status: number } | null>;
  approvals: Map<string, Record<string, unknown>>;
}
const bitKey = (issuer: string, idx: number) => `${issuer}#${idx}`;
// v3: doi sang the gioi v3 (frontend/tests/support/fake-views-v3.ts); nullFor => goi gon null.
const views = (w: World): ChainViews => legacyViews({ ...w, calls: [] } as never);

interface VcOpt { extra?: Record<string, unknown>; subject?: string }
function buildVc(issuer: UnlockedWallet, holderDid: string, idx: number, extra: Record<string, unknown> = {}) {
  const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
  const entry = (p: "revocation" | "suspension") => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: ["VerifiableCredential", "VNUDegreeCredential"],
    issuer: issuer.did,
    validFrom: iso(NOW - 86_400_000),
    credentialSubject: { id: holderDid, "vnu:fullName": "Nguyen Van A", "vnu:major": "CNTT", "vnu:studentId": "22028334" },
    credentialStatus: [entry("revocation"), entry("suspension")],
    ...extra,
  };
}

interface Scn { payload: any; world: World; issuer: UnlockedWallet; holder: UnlockedWallet; other: UnlockedWallet; vcs: any[]; root: string }
const ADMIN = mkWallet("issuer");
const CID = "b" + "a2".repeat(29);
/** n van bang cung don vi, cung lo (chi so 5..5+n-1); opts chinh tung VC (extra truong, chu the khac). */
function scenario(n = 3, opts: VcOpt[] = []): Scn {
  const issuer = mkWallet("issuer"), holder = mkWallet("holder"), other = mkWallet("issuer");
  const vcs = Array.from({ length: n }, (_, i) => buildVc(issuer, opts[i]?.subject ?? holder.did, 5 + i, opts[i]?.extra ?? {}));
  const { root, proofs } = buildTree(vcs.map((v) => leafOf(sha3_256Hex(v))));
  const evidence = vcs.map((v, i) => ({
    vcId: v.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1,
    statusIndex: 5 + i, merkleRoot: root, merkleProof: proofs[i]!, proofValue: signMessage(issuer, canonicalize(v)),
  }));
  const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: vcs, created: iso(NOW) };
  const payload = { v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence };
  const doc: Record<string, unknown> = {
    type: "VNUDelegationCredential", name: "Trường Đại học Công nghệ", code: "UET-01", issuer: ADMIN.did, issuerAddress: ADMIN.address,
    subject: issuer.address, vcTypeMask: 25, expiresAt: 0, approvedAt: "2026-12-05T01:02:03.000Z",
  };
  const world: World = {
    roots: new Map([[root, { exists: true, issuer: issuer.address, vcType: 1, revoked: false, anchoredAt: ANCHOR, count: n }]]),
    rootIndices: new Map([[root, vcs.map((_, i) => 5 + i)]]),
    bits: new Map(vcs.map((_, i) => [bitKey(issuer.address, 5 + i), { used: true, revoked: false, suspended: false }])),
    activeDids: new Set([issuer.address, holder.address]),
    activeIssuers: new Set([issuer.address]),
    nullFor: new Set(),
    issuerInfo: new Map([[issuer.address, { approvedBy: ADMIN.address, vcTypeMask: 25, cid: CID, hash: sha3_256Hex(doc), expiresAt: 0, status: 1 }]]),
    approvals: new Map([[CID, doc]]),
  };
  return { payload, world, issuer, holder, other, vcs, root };
}
const resign = (s: Scn) => { s.payload.holderProof = signMessage(s.holder, canonicalize(s.payload.vp)); };
const run = (s: Scn): Promise<ClientReport> => verifyPayload(s.payload, views(s.world), NOW);
const bitOf = (s: Scn, i: number) => s.world.bits.get(bitKey(s.issuer.address, 5 + i))!;

async function main() {
  // ===== 1. scope + scopeKey theo bang dac ta 1.1 =====
  // 126: gop phep (dac ta 06/12): 13 phep chinh + 2 tham khao; ten moi thay cho ten cu.
  const SCOPE: Record<string, string> = {
    "Chữ ký người trình bày": "presentation", "Cấu trúc bản trình bày": "presentation", "DID người trình bày còn hoạt động": "presentation",
    "Đơn vị cấp còn được tin cậy": "issuer", "Tên đơn vị cấp đã được phê duyệt": "issuer",
    "Gốc Merkle do đơn vị cấp neo trên chuỗi": "batch", "Gốc Merkle chưa bị thu hồi": "batch",
    // v3: hai phép CHÍNH luôn có khi gốc đã neo (cửa sổ bất tín nhiệm khi neo; gốc bị tạm ngưng), cùng phạm vi lô.
    "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo": "batch", "Gốc Merkle không bị tạm ngưng": "batch",
    "Văn bằng khớp gốc Merkle": "credential", "Chữ ký của đơn vị cấp": "credential", "Loại văn bằng khớp loại đã neo": "credential",
    "Chỉ số trạng thái hợp lệ": "credential", "Văn bằng chưa bị thu hồi": "credential", "Văn bằng không bị tạm ngưng": "credential",
    "Văn bằng trong thời hạn hiệu lực": "credential", "Văn bằng cấp cho đúng người giữ": "credential",
  };
  const scopeAll = (label: string, s: Scn, r: ClientReport, expectNames: string[]) => {
    const bad = r.checks.filter((c) => SCOPE[c.name] !== c.scope);
    check(`scope [${label}]: moi phep co scope dung bang dac ta`, bad.length === 0, JSON.stringify(bad.map((c) => [c.name, c.scope])));
    const miss = expectNames.filter((n) => !r.checks.some((c) => c.name === n));
    check(`scope [${label}]: co du ten phep can kiem (${expectNames.length})`, miss.length === 0, miss.join(" | "));
    const iAddr = s.issuer.address.toLowerCase();
    const wrongKey = r.checks.filter((c) => {
      const want = c.scope === "issuer" ? iAddr : c.scope === "batch" ? `${s.root.toLowerCase()}|${iAddr}` : undefined;
      return c.scopeKey !== want;
    });
    check(`scope [${label}]: scopeKey = dia chi don vi (issuer), goc|dia chi (batch), khong co o presentation/credential`, wrongKey.length === 0, JSON.stringify(wrongKey.map((c) => [c.name, c.scope, c.scopeKey])));
    check(`scope [${label}]: phep presentation khong co vcId; phep credential/issuer/batch deu co vcId`,
      r.checks.every((c) => (c.scope === "presentation") === (c.vcId === undefined)), JSON.stringify(r.checks.filter((c) => (c.scope === "presentation") !== (c.vcId === undefined)).map((c) => c.name)));
  };
  const ALL = Object.keys(SCOPE);
  {
    const s = scenario(); const r = await run(s);
    scopeAll("exists, hop le", s, r, ALL);
    check("scope: so phep moi VC bang nhau (moi VC phat du phep, giao dien tu gop)", s.vcs.every((v) => r.checks.filter((c) => c.vcId === v.id).length === r.checks.filter((c) => c.vcId === s.vcs[0].id).length));
    check("scope: 3 VC cung don vi cung lo => dung 1 gia tri scopeKey issuer va 1 gia tri scopeKey batch",
      new Set(r.checks.filter((c) => c.scope === "issuer").map((c) => c.scopeKey)).size === 1 && new Set(r.checks.filter((c) => c.scope === "batch").map((c) => c.scopeKey)).size === 1);
  }
  {
    const s = scenario(); s.world.nullFor.add("getRoot"); const r = await run(s);
    // goi gon null: khong co moc thoi gian neo nen khong phat phep cua so; con lai (ke ca "Gốc Merkle không bị tạm ngưng") la null
    scopeAll("goi gon null", s, r, ALL.filter((n) => n !== "Tên đơn vị cấp đã được phê duyệt" && n !== "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo"));
    const b = r.checks.filter((c) => ["Gốc Merkle do đơn vị cấp neo trên chuỗi", "Gốc Merkle chưa bị thu hồi", "Gốc Merkle không bị tạm ngưng"].includes(c.name));
    check("scope [goi gon null]: ba phep lo (neo, thu hoi, tam ngung) x 3 VC deu passed=null va scope batch", b.length === 9 && b.every((c) => c.passed === null && c.scope === "batch"));
  }
  {
    const s = scenario(); s.world.roots.clear(); const r = await run(s);
    // goc chua neo: khong co lat bit, khong co moc neo => khong phat phep cua so / tam ngung / trang thai tung van bang
    scopeAll("goc khong ton tai", s, r, ALL.filter((n) => !["Tên đơn vị cấp đã được phê duyệt", "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo", "Gốc Merkle không bị tạm ngưng", "Văn bằng chưa bị thu hồi", "Văn bằng không bị tạm ngưng"].includes(n)));
    const b = r.checks.filter((c) => c.scope === "batch");
    check("scope [!exists]: 6 phep batch (126: 2 ten x 3 VC), deu passed=false", b.length === 6 && b.every((c) => c.passed === false));
    const k = r.checks.filter((c) => c.name === "Loại văn bằng khớp loại đã neo");
    check("scope [!exists]: 'Loai van bang khop' van la credential", k.length === 3 && k.every((c) => c.scope === "credential" && c.passed === false));
  }
  {
    // hai don vi, hai lo: scopeKey phai khac nhau
    const a = scenario(1), b = scenario(1);
    const ra = await run(a), rb = await run(b);
    const ka = ra.checks.find((c) => c.scope === "batch")!.scopeKey, kb = rb.checks.find((c) => c.scope === "batch")!.scopeKey;
    // v117 s6b: goc Merkle in HOA trong bang chung van cho scopeKey batch ha thuong (ghep dung nhom voi goc viet thuong)
    const u = scenario(1); const lowerRoot = u.root;
    u.payload.evidence[0].merkleRoot = "0x" + lowerRoot.slice(2).toUpperCase();
    const ru = await run(u), ku = ru.checks.find((c) => c.scope === "batch")?.scopeKey;
    check("scopeKey batch: goc viet HOA van ha thuong", ku === `${lowerRoot.toLowerCase()}|${u.issuer.address}`, String(ku));
    check("scopeKey batch khac nhau giua hai (goc, don vi) khac nhau", ka !== kb && ka === `${a.root}|${a.issuer.address}`, `${ka} vs ${kb}`);
  }

  // ===== 2. statusOf: moi nhanh tren du lieu that =====
  const only = async (label: string, mk: () => Scn, state: string, lab: string, reason?: string) => {
    const s = mk(); const r = await run(s); const st = r.statusByVcId[s.vcs[0].id];
    check(`statusOf ${label} => ${state} / "${lab}"`, !!st && st.state === state && st.label === lab && (reason === undefined || st.reason === reason), JSON.stringify(st));
    return { s, r };
  };
  // 126: gop phep (dac ta 06/12) - state + label GIU NGUYEN; chi cau chu `reason` (lay tu detail cua dieu kien con) doi theo ten/dieu kien gop.
  const base1 = () => scenario(1);
  await only("hop le", base1, "valid", "Hợp lệ", "");
  await only("1 bi sua (sua truong VC, ky lai VP)", () => { const s = base1(); s.payload.vp.verifiableCredential[0].credentialSubject["vnu:major"] = "Y"; resign(s); return s; }, "tampered", "Bị sửa hoặc bằng chứng sai", "Bằng chứng Merkle không dẫn tới gốc: nội dung đã bị sửa.");
  await only("2 sai don vi (goc do dia chi khac neo)", () => { const s = base1(); for (const v of s.world.roots.values()) v.issuer = s.other.address; return s; }, "unauthorized", "Không do đơn vị có quyền cấp", "Gốc Merkle do một địa chỉ khác neo, không phải đơn vị cấp ghi trong văn bằng.");
  await only("3 chua kiem duoc (getRoot null)", () => { const s = base1(); s.world.nullFor.add("getRoot"); return s; }, "unknown", "Chưa kiểm được với chuỗi", "Không đọc được chuỗi để kiểm khoá của đơn vị cấp tại thời điểm neo."); // v3: phép gặp đầu tiên là khoá lúc neo (cùng gói gọn null)
  await only("4 sai nguoi giu", () => { const s0 = scenario(1); return scenario(1, [{ subject: s0.other.did }]); }, "wrong-holder", "Không cấp cho người trình bày", "Chủ thể văn bằng không phải người trình bày, hoặc trùng với đơn vị cấp.");
  await only("5a thu hoi (bit)", () => { const s = base1(); bitOf(s, 0).revoked = true; return s; }, "revoked", "Đã bị thu hồi", "Văn bằng đã bị thu hồi.");
  await only("5b thu hoi (goc, ca lo)", () => { const s = base1(); for (const v of s.world.roots.values()) Object.assign(v, { revoked: true, revokedAt: ANCHOR + 60 }); return s; }, "revoked", "Đã bị thu hồi", "Gốc Merkle đã bị thu hồi: cả lô văn bằng mất hiệu lực.");
  await only("6 tam ngung", () => { const s = base1(); bitOf(s, 0).suspended = true; return s; }, "suspended", "Đang bị tạm ngưng", "Văn bằng đang bị tạm ngưng.");
  await only("7 het han", () => scenario(1, [{ extra: { validUntil: iso(NOW - 1000) } }]), "expired", "Đã hết hạn", "Văn bằng đã hết hạn (hoặc ngày hết hạn không hợp lệ).");
  await only("8 chua toi ngay hieu luc", () => scenario(1, [{ extra: { validFrom: iso(NOW + 86_400_000) } }]), "not-yet-valid", "Chưa tới ngày hiệu lực", "Chưa tới ngày hiệu lực (hoặc ngày không hợp lệ).");
  await only("9 hieu luc khac sai (chi so ngoai lo)", () => { const s = base1(); for (const k of s.world.rootIndices.keys()) s.world.rootIndices.set(k, [99]); return s; }, "invalid", "Không còn hiệu lực", "Chỉ số trạng thái không thuộc lô đã neo.");
  await only("9b DID nguoi giu khong active (phep presentation) => invalid", () => { const s = base1(); s.world.activeDids.delete(s.holder.address); return s; }, "invalid", "Không còn hiệu lực", "DID người trình bày không còn hoạt động trên chuỗi.");
  await only("10 hieu luc chua kiem duoc (lat bit sai do dai)", () => { const s = base1(); (s.world.badBits ??= new Set()).add(s.root); return s; }, "unknown", "Chưa kiểm được với chuỗi", "Không đọc được chuỗi để kiểm trạng thái văn bằng.");
  await only("11 hop le du phep tham khao sai (don vi khong con tin cay + DID don vi khong active)", () => { const s = base1(); s.world.activeIssuers.clear(); s.world.activeDids.delete(s.issuer.address); return s; }, "valid", "Hợp lệ", "");
  { // chu ky holder sai: phep presentation integrity => moi VC tampered
    const s = scenario(2); s.payload.holderProof = signMessage(s.other, canonicalize(s.payload.vp)); const r = await run(s);
    check("statusOf: chu ky nguoi giu sai (integrity cua ban trinh bay) => moi VC 'tampered'", s.vcs.every((v) => r.statusByVcId[v.id]?.state === "tampered"), JSON.stringify(r.statusByVcId));
  }
  { // phu thuoc rieng tung VC
    const s = scenario(3); bitOf(s, 1).revoked = true; bitOf(s, 2).suspended = true; const r = await run(s);
    check("statusOf: trang thai theo TUNG van bang (valid / revoked / suspended), du 3 muc",
      Object.keys(r.statusByVcId).length === 3 && r.statusByVcId[s.vcs[0].id]!.state === "valid" && r.statusByVcId[s.vcs[1].id]!.state === "revoked" && r.statusByVcId[s.vcs[2].id]!.state === "suspended", JSON.stringify(r.statusByVcId));
    check("statusByVcId: overallValid khong doi (false khi co VC thu hoi)", r.overallValid === false);
    check("summarizeStates tu bao cao that: '1/3 văn bằng hợp lệ · 1 đã bị thu hồi · 1 đang bị tạm ngưng'",
      summarizeStates(r.statusByVcId) === "1/3 văn bằng hợp lệ · 1 đã bị thu hồi · 1 đang bị tạm ngưng", summarizeStates(r.statusByVcId));
  }

  // ===== 2b. Thẻ một văn bằng: cardOf (verifyView.ts) tính MỌI thứ Verify.tsx hiện: trạng thái, ba nhóm, dòng đơn vị cấp, ghi chú nội dung, tiêu đề, mô tả =====
  // Luong: ban trinh bay hong / van bang gia / chuoi khong tra loi / thu hoi / hop le. Ky vong viet tay tu dac ta 120 + 122 (A1, A12), khong tinh lai bang ham dang kiem.
  // Rao: ownChecksOf bo phep presentation (statusOf khong 'tampered' vi VP hong); trusted CHI khi authenticByVcId===true; vpOnly; A1 (chua xac thuc khong hien name/description/nganh).
  const ownOf = (r: ClientReport, id: string) => r.checks.filter((c) => c.vcId === id && c.scope !== "presentation");
  const NAMED = { name: "Bằng cử nhân CNTT", description: "Bằng cử nhân CNTT cấp cho Nguyen Van A." };
  const claimed = (s: Scn) => ({ kind: "claimed", issuer: s.issuer.did });
  { // (a) VC hop le trong ban trinh bay co chu ky nguoi giu sai
    const s = scenario(1, [{ extra: NAMED }]); s.payload.holderProof = signMessage(s.other, canonicalize(s.payload.vp)); const r = await run(s); const id = s.vcs[0].id;
    const card = cardOf(r, s.vcs[0], id);
    const failing = r.checks.filter((c) => c.passed === false && !c.advisory);
    check("2b-a VP hong chu ky: the van 'Hợp lệ' (chi tinh phep cua rieng van bang)", card.status?.state === "valid" && card.status.label === "Hợp lệ", JSON.stringify(card.status));
    check("2b-a VP hong chu ky: overallValid=false, moi phep khong dat thuoc ban trinh bay (scope presentation) va co 'Chữ ký của người giữ văn bằng'",
      r.overallValid === false && failing.length >= 1 && failing.every((c) => c.scope === "presentation") && failing.some((c) => c.name === "Chữ ký người trình bày"), JSON.stringify(failing.map((c) => [c.name, c.scope])));
    check("2b-a VP hong chu ky: ba nhom cua rieng van bang deu Dat (true), ownChecksOf khong co phep presentation",
      card.groups.map((g) => g.s).join() === "true,true,true" && card.own.every((c) => c.scope !== "presentation") && card.own.length > 0, JSON.stringify([card.groups.map((g) => g.s), card.own.map((c) => c.scope)]));
    check("2b-a VP hong chu ky: noi dung AN: authentic=false, contentNote 'vpOnly', dong don vi 'claimed' (chua xac thuc) theo vc.issuer",
      r.authenticByVcId[id] === false && card.contentNote === "vpOnly" && JSON.stringify(card.issuerLine) === JSON.stringify(claimed(s)), JSON.stringify([r.authenticByVcId, card.contentNote, card.issuerLine]));
    check("2b-a VP hong chu ky: tieu de = nhan loai tu chuoi 'Bằng cử nhân' (khong name, khong nganh), mo ta null du VC co name/description",
      card.title === "Bằng cử nhân" && card.description === null, JSON.stringify([card.title, card.description]));
    const withVp = statusOf(ownOf(r, id), r.checks.filter((c) => c.scope === "presentation"));
    check("2b-a doi chieu: truyen them phep ban trinh bay vao statusOf thi the se 'tampered' (nen cardOf PHAI chi dung phep cua rieng van bang)", withVp.state === "tampered", JSON.stringify(withVp));
  }
  { // (b) van bang gia khai issuer cua don vi that: goc Merkle do dia chi khac neo
    const s = scenario(1, [{ extra: NAMED }]); for (const v of s.world.roots.values()) v.issuer = s.other.address; const r = await run(s); const id = s.vcs[0].id;
    const card = cardOf(r, s.vcs[0], id);
    check("2b-b van bang gia: authentic=false, the 'unauthorized', nhom Don vi cap khong dat (false), contentNote 'notAuthentic'",
      r.authenticByVcId[id] === false && card.status?.state === "unauthorized" && card.groups[1]!.s === false && card.contentNote === "notAuthentic", JSON.stringify([r.authenticByVcId, card.status, card.groups.map((g) => g.s), card.contentNote]));
    check("2b-b van bang gia: dong don vi 'claimed' (khong ten da duyet), tieu de = nhan loai, mo ta null; overallValid=false",
      JSON.stringify(card.issuerLine) === JSON.stringify(claimed(s)) && card.title === "Bằng cử nhân" && card.description === null && r.overallValid === false, JSON.stringify([card.issuerLine, card.title, card.description]));
  }
  { // (c) chuoi khong tra loi (getRoot null): chua kiem duoc don vi cap
    const s = scenario(1, [{ extra: NAMED }]); s.world.nullFor.add("getRoot"); const r = await run(s); const id = s.vcs[0].id;
    const card = cardOf(r, s.vcs[0], id);
    check("2b-c chuoi null: authentic=null, contentNote 'unknownIssuer', the 'unknown', nhom Don vi cap 'chua kiem duoc' (null)",
      r.authenticByVcId[id] === null && card.contentNote === "unknownIssuer" && card.status?.state === "unknown" && card.groups[1]!.s === null, JSON.stringify([r.authenticByVcId, card.contentNote, card.status, card.groups.map((g) => g.s)]));
    check("2b-c chuoi null: dong don vi 'claimed'; chua co loai tren chuoi => tieu de 'Văn bằng (chưa xác nhận loại trên chuỗi)', khong hien name; mo ta null",
      JSON.stringify(card.issuerLine) === JSON.stringify(claimed(s)) && card.title === "Văn bằng (chưa xác nhận loại trên chuỗi)" && card.description === null, JSON.stringify([card.issuerLine, card.title, card.description]));
  }
  { // (d) hop le + name/description: thanh phan duoc hien chi vi da xac thuc
    const s = scenario(1, [{ extra: NAMED }]); const r = await run(s); const id = s.vcs[0].id;
    const card = cardOf(r, s.vcs[0], id);
    check("2b-d hop le: authentic=true, contentNote 'ok', the 'valid', ba nhom Dat",
      r.authenticByVcId[id] === true && card.contentNote === "ok" && card.status?.state === "valid" && card.groups.map((g) => g.s).join() === "true,true,true", JSON.stringify([card.contentNote, card.status, card.groups.map((g) => g.s)]));
    check("2b-d hop le: dong don vi 'verified' co ten + ma tu chung thu phe duyet (khong tu vc), dia chi la vc.issuer",
      JSON.stringify(card.issuerLine) === JSON.stringify({ kind: "verified", name: "Trường Đại học Công nghệ", code: "UET-01", issuer: s.issuer.did }), JSON.stringify(card.issuerLine));
    check("2b-d hop le: tieu de = name da ky, mo ta = description da ky", card.title === NAMED.name && card.description === NAMED.description, JSON.stringify([card.title, card.description]));
    const s2 = scenario(1); s2.world.issuerInfo.clear(); const r2 = await run(s2); const c2 = cardOf(r2, s2.vcs[0], s2.vcs[0].id);
    check("2b-d hop le nhung chua co ten don vi (khong co chung thu): 'verified' voi name=null (giao dien hien dia chi), tieu de kieu cu 'Bằng cử nhân: CNTT'",
      c2.contentNote === "ok" && JSON.stringify(c2.issuerLine) === JSON.stringify({ kind: "verified", name: null, issuer: s2.issuer.did }) && c2.title === "Bằng cử nhân: CNTT" && c2.description === null, JSON.stringify([c2.contentNote, c2.issuerLine, c2.title, c2.description]));
  }
  { // (e) van bang bi thu hoi: noi dung van xac thuc, hieu luc khong dat
    const s = scenario(1); bitOf(s, 0).revoked = true; const r = await run(s); const id = s.vcs[0].id;
    const card = cardOf(r, s.vcs[0], id);
    check("2b-e thu hoi: authentic=true (noi dung hien), the 'revoked' nhan 'Đã bị thu hồi', nhom Hieu luc khong dat, ly do khong rong; overallValid=false",
      r.authenticByVcId[id] === true && card.contentNote === "ok" && card.status?.state === "revoked" && card.status.label === "Đã bị thu hồi" && card.status.reason.length > 0 && card.groups[2]!.s === false && r.overallValid === false, JSON.stringify([r.authenticByVcId, card.status, card.groups.map((g) => g.s)]));
  }
  { // (f) VP hong + van bang thu hoi: noi dung an, the van 'revoked'
    const s = scenario(1); bitOf(s, 0).revoked = true; s.payload.holderProof = signMessage(s.other, canonicalize(s.payload.vp)); const r = await run(s); const id = s.vcs[0].id;
    const card = cardOf(r, s.vcs[0], id);
    check("2b-f VP hong + thu hoi: noi dung an (vpOnly), the 'revoked' (khong 'tampered' do phep ban trinh bay)", r.authenticByVcId[id] === false && card.contentNote === "vpOnly" && card.status?.state === "revoked", JSON.stringify([r.authenticByVcId, card.contentNote, card.status]));
  }
  { // (g) khong co bao cao: khong dong don vi, khong the
    const vc = { issuer: "did:vnu:0x1", name: "X" };
    const c0 = cardOf(null, vc, "v1");
    check("2b-g chua co bao cao (client null): khong dong don vi, khong trang thai, ba nhom null, own rong, tieu de 'chưa xác nhận loại'",
      c0.issuerLine === null && c0.status === undefined && c0.groups.every((g) => g.s === null) && c0.own.length === 0 && c0.title === "Văn bằng (chưa xác nhận loại trên chuỗi)" && c0.description === null, JSON.stringify(c0));
  }
  { // ownChecksOf thuan: phep scope presentation KHONG tinh vao the du mang vcId (verifyPayload khong sinh, nhung rao nay giu the khong 'tampered' vi ban trinh bay)
    const ok: ClientCheck = { group: "integrity", id: "issuer-signature", name: "Chữ ký của đơn vị cấp", passed: true, detail: "d", scope: "credential", vcId: "v1" };
    const vpBad: ClientCheck = { group: "integrity", id: "holder-signature", name: "Chữ ký người trình bày", passed: false, detail: "d", scope: "presentation", vcId: "v1" };
    const rep = { overallValid: false, checks: [ok, vpBad], vcTypeByVcId: { v1: 1 }, anchoredAtByVcId: {}, authenticByVcId: { v1: true }, issuerNameByAddress: {}, statusByVcId: { v1: { state: "valid", label: "Hợp lệ", reason: "" } } } as unknown as ClientReport;
    const c = cardOf(rep, { issuer: "did:vnu:0x1" }, "v1");
    check("ownChecksOf: phep presentation (du co vcId) bi loai khoi the: own = [phep credential], nhom Toan ven = true", c.own.length === 1 && c.own[0]!.name === "Chữ ký của đơn vị cấp" && c.groups[0]!.s === true, JSON.stringify([c.own.map((x) => x.name), c.groups.map((g) => g.s)]));
    check("cardOf: client co authenticByVcId[id] chi la truthy khac true (vd 'yes') KHONG duoc coi la xac thuc (trusted phai === true)",
      cardOf({ ...rep, authenticByVcId: { v1: "yes" } } as unknown as ClientReport, { issuer: "did:vnu:0x1", name: "N", description: "D" }, "v1").contentNote !== "ok");
  }
  { // groupOf thuan: thu tu uu tien false > null > true; phep advisory bi bo qua; rong => null
    const mk = (passed: boolean | null, advisory = false): ClientCheck => ({ group: "issuer", name: `p${String(passed)}`, passed, detail: "d", advisory, scope: "credential", vcId: "v" });
    const g1 = groupOf([mk(null), mk(false), mk(true)], "issuer");
    check("groupOf: co false => s=false, first la phep false (khong phai phep null dung truoc)", g1.s === false && g1.first?.passed === false, JSON.stringify(g1));
    const g2 = groupOf([mk(true), mk(null)], "issuer");
    check("groupOf: khong false, co null => s=null, first la phep null", g2.s === null && g2.first?.passed === null, JSON.stringify(g2));
    check("groupOf: toan true => s=true, khong first", JSON.stringify(groupOf([mk(true), mk(true)], "issuer")) === JSON.stringify({ s: true }));
    check("groupOf: chi phep advisory (false) hoac nhom khac hoac rong => s=null (khong co phep bat buoc), khong 'false'",
      groupOf([mk(false, true)], "issuer").s === null && groupOf([mk(true)], "integrity").s === null && groupOf([], "issuer").s === null);
    check("groupOf: phep advisory false di cung phep true => s=true (advisory khong keo xuong)", groupOf([mk(false, true), mk(true)], "issuer").s === true);
  }

  // ===== 3. uu tien chong =====
  { // tampered thang revoked
    const s = scenario(1); bitOf(s, 0).revoked = true; s.payload.vp.verifiableCredential[0].credentialSubject["vnu:major"] = "Y"; resign(s); const r = await run(s);
    check("uu tien: tampered thang revoked (VC vua sua vua bi thu hoi)", r.statusByVcId[s.vcs[0].id]!.state === "tampered", JSON.stringify(r.statusByVcId));
  }
  { // unauthorized thang revoked
    const s = scenario(1); bitOf(s, 0).revoked = true; for (const v of s.world.roots.values()) v.issuer = s.other.address; const r = await run(s);
    check("uu tien: unauthorized thang revoked", r.statusByVcId[s.vcs[0].id]!.state === "unauthorized", JSON.stringify(r.statusByVcId));
  }
  { // unknown (issuer null) thang revoked
    const s = scenario(1); bitOf(s, 0).revoked = true; s.world.nullFor.add("getRoot"); const r = await run(s);
    check("uu tien: unknown (integrity/issuer null) thang revoked", r.statusByVcId[s.vcs[0].id]!.state === "unknown", JSON.stringify(r.statusByVcId));
  }
  { // wrong-holder thang revoked (dung thu tu 4 truoc 5)
    const s0 = scenario(1); const s = scenario(1, [{ subject: s0.other.did }]); bitOf(s, 0).revoked = true; const r = await run(s);
    check("uu tien: wrong-holder thang revoked", r.statusByVcId[s.vcs[0].id]!.state === "wrong-holder", JSON.stringify(r.statusByVcId));
  }
  { // revoked thang suspended va expired
    const s = scenario(1, [{ extra: { validUntil: iso(NOW - 1000) } }]); bitOf(s, 0).revoked = true; bitOf(s, 0).suspended = true; const r = await run(s);
    check("uu tien: revoked thang expired va suspended", r.statusByVcId[s.vcs[0].id]!.state === "revoked", JSON.stringify(r.statusByVcId));
    const s2 = scenario(1, [{ extra: { validUntil: iso(NOW - 1000) } }]); bitOf(s2, 0).suspended = true; const r2 = await run(s2);
    check("uu tien: suspended thang expired", r2.statusByVcId[s2.vcs[0].id]!.state === "suspended", JSON.stringify(r2.statusByVcId));
    const s3 = scenario(1, [{ extra: { validUntil: iso(NOW - 1000), validFrom: iso(NOW + 86_400_000) } }]); const r3 = await run(s3);
    check("uu tien: expired thang not-yet-valid", r3.statusByVcId[s3.vcs[0].id]!.state === "expired", JSON.stringify(r3.statusByVcId));
    const s4 = scenario(1, [{ extra: { validFrom: iso(NOW + 86_400_000) } }]); for (const k of s4.world.rootIndices.keys()) s4.world.rootIndices.set(k, [99]); const r4 = await run(s4);
    check("uu tien: not-yet-valid thang invalid (chi so ngoai lo)", r4.statusByVcId[s4.vcs[0].id]!.state === "not-yet-valid", JSON.stringify(r4.statusByVcId));
    const s5 = scenario(1); for (const k of s5.world.rootIndices.keys()) s5.world.rootIndices.set(k, [99]); (s5.world.badBits ??= new Set()).add(s5.root); const r5 = await run(s5);
    check("uu tien: invalid (validity false) thang unknown (validity null)", r5.statusByVcId[s5.vcs[0].id]!.state === "invalid", JSON.stringify(r5.statusByVcId));
  }
  { // goc bi thu hoi => moi VC cua lo revoked, co fact thoi diem thu hoi
    const s = scenario(2); for (const v of s.world.roots.values()) Object.assign(v, { revoked: true, revokedAt: ANCHOR + 60 }); const r = await run(s);
    const f = r.checks.find((c) => c.name === "Gốc Merkle chưa bị thu hồi" && c.vcId === s.vcs[0].id)?.facts?.find((x) => x.label === "Thời điểm thu hồi")?.value;
    check("goc thu hoi => ca lo 'revoked'; phep batch giu fact thoi diem thu hoi", s.vcs.every((v) => r.statusByVcId[v.id]!.state === "revoked") && f === new Date((ANCHOR + 60) * 1000).toISOString(), `${f} ${JSON.stringify(r.statusByVcId)}`);
  }
  { // phep tham khao sai khong doi trang thai (don vi tin cay false) -- tren ham thuan, ca phep advisory dung truoc
    const adv: ClientCheck = { group: "validity", id: "vc-not-revoked", name: "Văn bằng chưa bị thu hồi", passed: false, detail: "x", advisory: true, scope: "credential", vcId: "v" };
    check("statusOf thuan: phep advisory passed=false bi bo qua => valid", statusOf([adv], []).state === "valid");
    const adv2: ClientCheck = { group: "integrity", name: "Chữ ký", passed: false, detail: "x", advisory: true, scope: "credential", vcId: "v" };
    check("statusOf thuan: integrity advisory=false bi bo qua => valid", statusOf([adv2], []).state === "valid");
    // v117 s3a: phep issuer=false cua BAN TRINH BAY (khong vcId) khong the lam VC 'unauthorized' (chi xet phep cua chinh VC); phep do cung
    // khong thuoc nhanh nao khac => valid. verifyPayload hien khong sinh phep issuer khong vcId nen can ca ham thuan.
    const vpIss: ClientCheck = { group: "issuer", id: "issuer-signature", name: "Chữ ký của đơn vị cấp", passed: false, detail: "x", scope: "presentation" };
    check("statusOf thuan: phep issuer=false cua ban trinh bay khong lam VC 'unauthorized'", statusOf([], [vpIss]).state === "valid", JSON.stringify(statusOf([], [vpIss])));
    check("statusOf thuan: khong co phep nao => valid, reason rong", JSON.stringify(statusOf([], [])) === JSON.stringify({ state: "valid", label: "Hợp lệ", reason: "" }));
  }

  // ===== 4. mergeChecks / groupByScopeKey / summarizeStates =====
  {
    const s = scenario(3); const r = await run(s);
    const iss = mergeChecks(r.checks, "issuer");
    check("mergeChecks issuer: 2 phep (tin cay, ten; 126: gop DID don vi vao tin cay) x 3 VC => 2 dong gop, moi dong ap cho 3 VC",
      iss.length === 2 && iss.every((m) => m.merged && m.vcIds.length === 3 && s.vcs.every((v) => m.vcIds.includes(v.id))), JSON.stringify(iss.map((m) => [m.check.name, m.merged, m.vcIds.length])));
    const bat = mergeChecks(r.checks, "batch");
    check("mergeChecks batch: 4 phep (neo, thu hoi, tam ngung, cua so; v3) x 3 VC => 4 dong gop (ap cho 3 VC)", bat.length === 4 && bat.every((m) => m.merged && m.vcIds.length === 3));
    const cred = mergeChecks(r.checks, "credential");
    check("mergeChecks credential: 8 ten phep (126: gop phep, thoi han la 1 phep), moi dong co it nhat 1 vcId, moi VC xuat hien trong moi ten",
      cred.every((m) => m.vcIds.length >= 1) && new Set(cred.map((m) => m.check.name)).size === 8 && [...new Set(cred.map((m) => m.check.name))].every((n) => s.vcs.every((v) => cred.some((m) => m.check.name === n && m.vcIds.includes(v.id)))), `${new Set(cred.map((m) => m.check.name)).size}`);
    const pre = mergeChecks(r.checks, "presentation");
    check("mergeChecks presentation: 3 phep (126: gop 5->3), khong co vcIds", pre.length === 3 && pre.every((m) => m.vcIds.length === 0 && m.merged), JSON.stringify(pre.map((m) => [m.check.name, m.vcIds.length])));
    check("mergeChecks: thu tu xuat hien giu nguyen (tin cay -> ten)", iss.map((m) => m.check.name).join("|") === "Đơn vị cấp còn được tin cậy|Tên đơn vị cấp đã được phê duyệt");
    check("mergeChecks: tong so check dau vao khong mat (moi scope cong lai)", ["issuer", "batch", "credential", "presentation"].reduce((n, sc) => n + r.checks.filter((c) => c.scope === sc).length, 0) === r.checks.length);

    // tach khi detail khac / passed khac (cung scopeKey, cung ten)
    const clone = r.checks.map((c) => ({ ...c }));
    const tgt = clone.filter((c) => c.name === "Đơn vị cấp còn được tin cậy");
    tgt[1]!.detail = "khac";
    const m1 = mergeChecks(clone, "issuer").filter((m) => m.check.name === "Đơn vị cấp còn được tin cậy");
    check("mergeChecks: 1 trong 3 co detail khac => TACH thanh 3 dong rieng (merged=false, moi dong 1 vcId)", m1.length === 3 && m1.every((m) => !m.merged && m.vcIds.length === 1), JSON.stringify(m1.map((m) => [m.merged, m.vcIds.length])));
    const clone2 = r.checks.map((c) => ({ ...c }));
    clone2.filter((c) => c.name === "Gốc Merkle do đơn vị cấp neo trên chuỗi")[2]!.passed = false;
    const m2 = mergeChecks(clone2, "batch").filter((m) => m.check.name === "Gốc Merkle do đơn vị cấp neo trên chuỗi");
    check("mergeChecks: passed khac (detail trung) => TACH, giu ca dong passed=false", m2.length === 3 && m2.filter((m) => m.check.passed === false).length === 1);
    const clone3 = r.checks.map((c) => ({ ...c }));
    clone3.filter((c) => c.name === "Đơn vị cấp còn được tin cậy").forEach((c, i) => { c.advisory = i === 0 ? false : true; });
    const m3 = mergeChecks(clone3, "issuer").filter((m) => m.check.name === "Đơn vị cấp còn được tin cậy");
    check("mergeChecks: advisory khac => TACH", m3.length === 3 && m3.every((m) => !m.merged));
    // khoa gop co scopeKey: cung ten, scopeKey khac => khong gop
    const clone4 = r.checks.map((c) => ({ ...c }));
    clone4.filter((c) => c.name === "Đơn vị cấp còn được tin cậy")[0]!.scopeKey = "0xkhac";
    const m4 = mergeChecks(clone4, "issuer").filter((m) => m.check.name === "Đơn vị cấp còn được tin cậy");
    check("mergeChecks: scopeKey khac => hai nhom (1 dong + 1 dong gop 2 VC)", m4.length === 2 && m4.map((m) => m.vcIds.length).sort().join() === "1,2", JSON.stringify(m4.map((m) => m.vcIds.length)));
    const g = groupByScopeKey(m4.concat(mergeChecks(clone4, "issuer").filter((m) => m.check.name !== "Đơn vị cấp còn được tin cậy")));
    // 126: gop phep (dac ta 06/12): moi don vi con 2 dong issuer, moi lo 2 dong batch (truoc la 3)
    check("groupByScopeKey: gom theo scopeKey, giu thu tu xuat hien (nhom dau = 0xkhac vi dong tin cay dau tien)", g.length === 2 && g[0]!.key === "0xkhac" && g[0]!.items.length === 1 && g[1]!.key === s.issuer.address.toLowerCase() && g[1]!.items.length === 2, JSON.stringify(g.map((x) => [x.key, x.items.length])));
    const g2 = groupByScopeKey(mergeChecks(r.checks, "batch"));
    check("groupByScopeKey: 1 lo => 1 nhom 3 dong; rong => []", g2.length === 1 && g2[0]!.items.length === 4 && groupByScopeKey([]).length === 0);
  }
  {
    // hai lo cua cung don vi: scopeKey batch khac nhau => 2 nhom
    const s = scenario(2);
    const b = scenario(1); // lo khac (don vi khac): ghep checks de kiem group
    const ra = await run(s), rb = await run(b);
    const g = groupByScopeKey(mergeChecks([...ra.checks, ...rb.checks], "batch"));
    check("groupByScopeKey: hai lo khac nhau => 2 nhom (khong gop nham giua cac lo)", g.length === 2 && g[0]!.items.length === 4 && g[1]!.items.length === 4);
    const gi = groupByScopeKey(mergeChecks([...ra.checks, ...rb.checks], "issuer"));
    check("groupByScopeKey: hai don vi khac nhau => 2 nhom issuer", gi.length === 2);
  }
  {
    const S = (state: any, label: string) => ({ state, label, reason: "" });
    check("summarizeStates: ca 3 hop le => '3/3 văn bằng hợp lệ'", summarizeStates({ a: S("valid", "Hợp lệ"), b: S("valid", "Hợp lệ"), c: S("valid", "Hợp lệ") }) === "3/3 văn bằng hợp lệ");
    check("summarizeStates: '2/3 văn bằng hợp lệ · 1 đã bị thu hồi'", summarizeStates({ a: S("valid", "Hợp lệ"), b: S("revoked", "Đã bị thu hồi"), c: S("valid", "Hợp lệ") }) === "2/3 văn bằng hợp lệ · 1 đã bị thu hồi");
    check("summarizeStates: gop cung nhan, giu thu tu xuat hien, ha chu cai dau",
      summarizeStates({ a: S("revoked", "Đã bị thu hồi"), b: S("tampered", "Bị sửa hoặc bằng chứng sai"), c: S("revoked", "Đã bị thu hồi"), d: S("valid", "Hợp lệ") }) === "1/4 văn bằng hợp lệ · 2 đã bị thu hồi · 1 bị sửa hoặc bằng chứng sai");
    check("summarizeStates: rong => ''", summarizeStates({}) === "" && summarizeStates(undefined) === "");
    check("summarizeStates: khong co van bang hop le => '0/2 ...'", summarizeStates({ a: S("revoked", "Đã bị thu hồi"), b: S("expired", "Đã hết hạn") }) === "0/2 văn bằng hợp lệ · 1 đã bị thu hồi · 1 đã hết hạn");
  }
}

// ===== 126: gop phep kiem (dac ta 06/12): moi dieu kien con hong rieng le, ba trang thai, code han, so phep =====
async function mergeSection() {
  const N_SIG_H = "Chữ ký người trình bày", N_STRUCT = "Cấu trúc bản trình bày", N_DID_H = "DID người trình bày còn hoạt động";
  const N_PROOF = "Văn bằng khớp gốc Merkle", N_SIG_I = "Chữ ký của đơn vị cấp", N_ROOT = "Gốc Merkle do đơn vị cấp neo trên chuỗi";
  const N_TRUST = "Đơn vị cấp còn được tin cậy", N_IDX = "Chỉ số trạng thái hợp lệ", N_TIME = "Văn bằng trong thời hạn hiệu lực";
  const one = (r: ClientReport, name: string, vcId?: string) => r.checks.filter((c) => c.name === name && (vcId === undefined || c.vcId === vcId));
  /** Pha hong dung mot dieu kien con: phep gop `name` phai passed=want, detail chua `phrase`, va khong chua `not` (neu co). */
  const sub = async (label: string, name: string, mk: () => Scn, want: boolean | null, phrase: string, not?: string) => {
    const s = mk(); const r = await run(s); const c = one(r, name)[0];
    check(`126 gop [${label}]: "${name}" passed=${want}, detail nhac "${phrase}"${not ? `, khong nhac "${not}"` : ""}`,
      !!c && c.passed === want && c.detail.includes(phrase) && (not === undefined || !c.detail.includes(not)), JSON.stringify(c));
    return { s, r };
  };
  const R = (s: Scn) => s.world;
  // (c) tung dieu kien con hong rieng le
  await sub("chu ky VP sai", N_SIG_H, () => { const s = scenario(1); s.payload.holderProof = signMessage(s.other, canonicalize(s.payload.vp)); return s; }, false, "không khớp nội dung bản trình bày", "Khoá công khai không khớp");
  await sub("khoa VP khac DID", N_SIG_H, () => { const s = scenario(1); s.payload.holderPublicKeyHex = s.other.publicKeyHex; s.payload.holderProof = signMessage(s.other, canonicalize(s.payload.vp)); return s; }, false, "Khoá công khai không khớp DID người trình bày", "không khớp nội dung bản trình bày");
  await sub("khong co van bang", N_STRUCT, () => { const s = scenario(1); s.payload.vp.verifiableCredential = []; s.payload.evidence = []; resign(s); return s; }, false, "không có văn bằng nào", "bằng chứng");
  await sub("thieu bang chung", N_STRUCT, () => { const s = scenario(2); s.payload.evidence = s.payload.evidence.slice(0, 1); return s; }, false, "Có 2 văn bằng nhưng 1 bằng chứng", "không có văn bằng nào");
  await sub("ma van bang khac ma bang chung", N_PROOF, () => { const s = scenario(1); s.payload.evidence[0].vcId = "urn:uuid:khac"; return s; }, false, "Mã văn bằng không trùng mã trong bằng chứng", "đã bị sửa");
  await sub("noi dung bi sua", N_PROOF, () => { const s = scenario(1); s.payload.vp.verifiableCredential[0].credentialSubject["vnu:major"] = "Y"; resign(s); return s; }, false, "nội dung đã bị sửa", "Mã văn bằng không trùng");
  await sub("chu ky don vi sai", N_SIG_I, () => { const s = scenario(1); s.payload.evidence[0].proofValue = signMessage(s.other, canonicalize(s.payload.vp.verifiableCredential[0])); return s; }, false, "Chữ ký đơn vị cấp không khớp nội dung", "Khoá đơn vị cấp không khớp");
  await sub("khoa don vi khac dia chi", N_SIG_I, () => { const s = scenario(1); s.payload.evidence[0].issuerPublicKeyHex = s.other.publicKeyHex; s.payload.evidence[0].proofValue = signMessage(s.other, canonicalize(s.payload.vp.verifiableCredential[0])); return s; }, false, "Khoá đơn vị cấp không khớp địa chỉ", "Chữ ký đơn vị cấp không khớp");
  await sub("goc khong co tren chuoi", N_ROOT, () => { const s = scenario(1); R(s).roots.clear(); return s; }, false, "không có trên chuỗi", "địa chỉ khác");
  await sub("goc do dia chi khac neo", N_ROOT, () => { const s = scenario(1); for (const v of R(s).roots.values()) v.issuer = s.other.address; return s; }, false, "địa chỉ khác neo", "không có trên chuỗi");
  await sub("don vi bi tam ngung quyen", N_TRUST, () => { const s = scenario(1); R(s).activeIssuers.clear(); return s; }, false, "tạm ngưng hoặc thu hồi quyền", "DID đơn vị cấp không còn");
  await sub("DID don vi khong active", N_TRUST, () => { const s = scenario(1); R(s).activeDids.delete(s.issuer.address); return s; }, false, "DID đơn vị cấp không còn hoạt động", "tạm ngưng");
  await sub("chi so ngoai lo", N_IDX, () => { const s = scenario(1); for (const k of R(s).rootIndices.keys()) R(s).rootIndices.set(k, [99]); return s; }, false, "không thuộc lô đã neo", "chưa từng được cấp");
  await sub("chi so VC khac bang chung", N_IDX, () => { const s = scenario(2); s.payload.evidence[0].statusIndex = 6; return s; }, false, "khác bằng chứng", "chưa từng được cấp");
  await sub("chua toi ngay hieu luc", N_TIME, () => scenario(1, [{ extra: { validFrom: iso(NOW + 86_400_000) } }]), false, "Chưa tới ngày hiệu lực", "hết hạn");
  await sub("het han", N_TIME, () => scenario(1, [{ extra: { validUntil: iso(NOW - 1000) } }]), false, "đã hết hạn", "Chưa tới ngày");
  // dieu kien con hong rieng le thi cac phep gop KHAC van dat (chi mot phep hong)
  { const s = scenario(1); for (const k of s.world.rootIndices.keys()) s.world.rootIndices.set(k, [99]); const r = await run(s);
    const bad = r.checks.filter((c) => !c.advisory && c.passed === false).map((c) => c.name);
    const nul = r.checks.filter((c) => !c.advisory && c.passed === null).map((c) => c.name).sort();
    check("126 gop: chi so ngoai lo => chi dung phep 'Chỉ số trạng thái hợp lệ' la false; hai phep trang thai cua VC la null (khong doc duoc bit)",
      bad.length === 1 && bad[0] === N_IDX && JSON.stringify(nul) === JSON.stringify(["Văn bằng chưa bị thu hồi", "Văn bằng không bị tạm ngưng"]), JSON.stringify([bad, nul])); }

  // (b) ba trang thai: false thang null; null khi chi con null; local false + chuoi null => false
  { const s = scenario(1); for (const k of s.world.rootIndices.keys()) s.world.rootIndices.set(k, [99]); s.world.nullFor.add("getRoot"); const r = await run(s); const c = one(r, N_IDX)[0];
    check("126 ba trang thai: goi gon null => khong co lo de xet => null, detail 'Không đọc được chuỗi'", c?.passed === null && c.detail.includes("Không đọc được chuỗi"), JSON.stringify(c)); }
  { const s = scenario(1); for (const k of s.world.rootIndices.keys()) s.world.rootIndices.set(k, [99]); (s.world.badBits ??= new Set()).add(s.root); const r = await run(s); const c = one(r, N_IDX)[0];
    check("126 ba trang thai: chi so ngoai lo (false) + lat bit sai do dai (null) => false (false thang null), detail la dieu kien hong",
      c?.passed === false && c.detail.includes("không thuộc lô đã neo") && !c.detail.includes("Không đọc được chuỗi"), JSON.stringify(c)); }
  { const s = scenario(1); (s.world.badBits ??= new Set()).add(s.root); const r = await run(s); const c = one(r, N_IDX)[0]; const st = one(r, "Văn bằng chưa bị thu hồi")[0];
    check("126 ba trang thai: chi so trong lo (dat) + lat bit sai do dai => phep chi so van true, hai phep trang thai null", c?.passed === true && st?.passed === null, JSON.stringify([c, st])); }
  { const s = scenario(1); s.payload.evidence[0].statusIndex = 6; s.world.nullFor.add("getRoot"); const r = await run(s); const c = one(r, N_IDX)[0];
    check("126 ba trang thai: chi so VC khac bang chung (loi cuc bo) + get_root_indices null => false", c?.passed === false && c.detail.includes("khác bằng chứng"), JSON.stringify(c)); }
  { const s = scenario(1); s.world.activeIssuers.clear(); s.world.activeDids.delete(s.issuer.address); const r = await run(s); const c = one(r, N_TRUST)[0];
    check("126 ba trang thai: don vi het quyen (false) + DID don vi khong hoat dong (false) => 'Đơn vị cấp còn được tin cậy' false, van la tham khao (advisory)", c?.passed === false && c.advisory === true, JSON.stringify(c)); }
  { const s = scenario(1); s.world.nullFor.add("getRoot"); const r = await run(s); const c = one(r, N_TRUST)[0];
    check("126 ba trang thai: goi gon null => 'Đơn vị cấp còn được tin cậy' null, advisory", c?.passed === null && c.advisory === true, JSON.stringify(c)); }
  { const s = scenario(1); s.payload.evidence[0].proofValue = signMessage(s.other, canonicalize(s.payload.vp.verifiableCredential[0])); s.world.nullFor.add("getRoot"); const r = await run(s);
    check("126 ba trang thai: chu ky don vi sai (cuc bo) + chuoi null => overallValid=false va state 'tampered/unauthorized' (khong 'unknown')",
      r.overallValid === false && one(r, N_SIG_I)[0]?.passed === false && ["unauthorized", "tampered"].includes(r.statusByVcId[s.vcs[0].id]!.state), JSON.stringify([r.overallValid, r.statusByVcId])); }

  // (a) code han: expired / not-yet-valid
  { const s = scenario(1, [{ extra: { validUntil: iso(NOW - 1000) } }]); const r = await run(s); const c = one(r, N_TIME)[0];
    check("126 code: het han => ClientCheck.code='expired', state 'expired'", c?.code === "expired" && r.statusByVcId[s.vcs[0].id]!.state === "expired", JSON.stringify([c, r.statusByVcId])); }
  { const s = scenario(1, [{ extra: { validFrom: iso(NOW + 86_400_000) } }]); const r = await run(s); const c = one(r, N_TIME)[0];
    check("126 code: chua hieu luc => ClientCheck.code='not-yet-valid', state 'not-yet-valid'", c?.code === "not-yet-valid" && r.statusByVcId[s.vcs[0].id]!.state === "not-yet-valid", JSON.stringify([c, r.statusByVcId])); }
  { const s = scenario(1, [{ extra: { validFrom: iso(NOW + 86_400_000), validUntil: iso(NOW - 1000) } }]); const r = await run(s); const c = one(r, N_TIME)[0];
    check("126 code: vua chua toi ngay vua het han => 'expired' uu tien (ket luan nhu truoc khi gop), detail neu ca hai",
      c?.code === "expired" && r.statusByVcId[s.vcs[0].id]!.state === "expired" && c.detail.includes("Chưa tới ngày") && c.detail.includes("hết hạn"), JSON.stringify([c, r.statusByVcId])); }
  { const s = scenario(1); const r = await run(s); const c = one(r, N_TIME)[0];
    check("126 code: trong han => passed=true va khong co code", c?.passed === true && c.code === undefined, JSON.stringify(c)); }
  { // code chi lam viec trong statusOf: phep gop co code khac => state tuong ung (ham thuan)
    const mk = (code: string | undefined): ClientCheck => ({ group: "validity", name: N_TIME, passed: false, detail: "x", scope: "credential", vcId: "v", ...(code ? { code } : {}) });
    check("126 statusOf thuan: code 'expired' => expired; 'not-yet-valid' => not-yet-valid; khong code => invalid",
      statusOf([mk("expired")], []).state === "expired" && statusOf([mk("not-yet-valid")], []).state === "not-yet-valid" && statusOf([mk(undefined)], []).state === "invalid"); }

  // (d) so phep phat ra cho 1 van bang hop le: 13 chinh (3 ban trinh bay + 10 van bang) + 2 tham khao
  { const s = scenario(1); const r = await run(s);
    const core = r.checks.filter((c) => !c.advisory), adv = r.checks.filter((c) => c.advisory);
    check("126 so phep: 1 van bang hop le => 15 phep chinh (v3: 13 + cua so bat tin nhiem + goc tam ngung)", core.length === 15, `${core.length}: ${core.map((c) => c.name).join(" | ")}`);
    check("126 so phep: 3 phep muc ban trinh bay + 12 phep muc van bang",
      core.filter((c) => c.scope === "presentation").length === 3 && core.filter((c) => c.scope !== "presentation").length === 12, JSON.stringify(core.map((c) => [c.name, c.scope])));
    check("126 so phep: 2 phep tham khao ('Đơn vị cấp còn được tin cậy', 'Tên đơn vị cấp đã được phê duyệt'), deu advisory",
      adv.length === 2 && adv.map((c) => c.name).sort().join("|") === [N_TRUST, "Tên đơn vị cấp đã được phê duyệt"].sort().join("|"), JSON.stringify(adv.map((c) => c.name)));
    check("126 so phep: moi ten phep chinh xuat hien dung 1 lan (khong trung)", new Set(core.map((c) => c.name)).size === 15);
    check("126 so phep: overallValid=true, state 'valid'", r.overallValid === true && r.statusByVcId[s.vcs[0].id]!.state === "valid"); }
  { const s = scenario(3); const r = await run(s);
    check("126 so phep: 3 van bang cung lo => 3 + 3*12 = 39 phep chinh (phep van bang lap theo VC)", r.checks.filter((c) => !c.advisory).length === 39, String(r.checks.filter((c) => !c.advisory).length)); }
}
// ===== Đơn vị kế nhiệm: dòng "đã được thay bằng" trên thẻ; chỉ là thông tin, dùng lại dữ kiện bộ xác minh đã đọc =====
async function successorSection() {
  const A1 = "0x" + "1".repeat(64), A2 = "0x" + "2".repeat(64);
  const html = (p: { address?: string | null; name?: string } | null) => renderToStaticMarkup(createElement(SuccessorNote, { address: p?.address, name: p?.name }));
  /**
   * v3: kế nhiệm BƯỚC ĐẦU nằm sẵn trong gói gọn (verifier_view), các bước sau mới hỏi trust_window::get_successor.
   * next: kế nhiệm theo địa chỉ ("none" = không có kế nhiệm, views không có getSuccessor; "null" = bước sau không đọc được).
   */
  const verify = async (s: Scn, next: Map<string, string> | "null" | "none") => {
    const asked: string[] = [];
    if (next instanceof Map) (s.world as unknown as { successors?: Map<string, string> }).successors = new Map([[s.issuer.address, next.get(s.issuer.address) ?? ""]]);
    const v = views(s.world);
    if (next instanceof Map || next === "null") v.getSuccessor = async (a) => { asked.push(a); return next === "null" ? null : (next as Map<string, string>).get(a) ?? ""; };
    return { r: await verifyPayload(s.payload, v, NOW), asked };
  };
  const strip = (r: ClientReport) => JSON.stringify([r.overallValid, r.statusByVcId, r.authenticByVcId, r.checks.map((c) => [c.name, c.passed, c.detail, c.advisory])]);

  const s = scenario(3); const id = s.vcs[0].id;
  const plain = await verify(s, "none");
  const two = await verify(s, new Map([[s.issuer.address, A1], [A1, A2]]));
  const cards = s.vcs.map((v) => cardOf(two.r, v, v.id));
  check("ke nhiem: the cua ca 3 van bang neu don vi ke nhiem TRUC TIEP (buoc 1), khong lay buoc 2", cards.every((c) => JSON.stringify(c.successor) === JSON.stringify({ address: A1 })), JSON.stringify(cards.map((c) => c.successor)));
  check("ke nhiem: khong doi ket luan, trang thai, phep kiem nao", strip(two.r) === strip(plain.r) && two.r.overallValid === true);
  check("ke nhiem: 3 van bang cung don vi => chi 2 loi goi get_successor (A1, A2): buoc dau cua don vi nam trong goi gon, khong hoi lai", JSON.stringify(two.asked) === JSON.stringify([A1, A2]), JSON.stringify(two.asked));
  const h = html(cards[0]!.successor);
  check("ke nhiem hien: 'Đơn vị này đã được thay bằng' + DID day du o title + noi ro chi la thong tin", h.includes("Đơn vị này đã được thay bằng") && h.includes(`title="did:vnu:${A1}"`) && h.includes("không đổi kết luận xác minh"), h);
  check("ke nhiem hien: khong biet ten thi khong in ten", !h.includes("<strong>"), h);
  check("ke nhiem: ten lay tu chung thu da doi chieu trong cung luot, khong co thi chi dia chi",
    JSON.stringify(cardOf({ ...two.r, issuerNameByAddress: { [A1]: { name: "Trường Kế Nhiệm" } } }, s.vcs[0], id).successor) === JSON.stringify({ address: A1, name: "Trường Kế Nhiệm" }));
  const hn = html({ address: A1, name: "Trường <Kế Nhiệm>" });
  check("ke nhiem hien: co ten thi in ten (thoat HTML) kem DID", hn.includes("<strong>Trường &lt;Kế Nhiệm&gt;</strong>") && hn.includes(`did:vnu:${A1}`), hn);

  // Don vi bi thu hoi quyen / van bang chua xac thuc: van neu, van khong doi ket luan.
  // Goc do dia chi khac neo: goi gon chi tra don vi cua goc DA neo boi dung dia chi do, nen khong co thong tin ke nhiem cua don vi trong van bang.
  // Muon thay the: don vi that neo goc, van bang khai sai chu ky don vi (khong dat) nhung the van neu ke nhiem.
  const s2 = scenario(1); s2.payload.evidence[0].proofValue = signMessage(s2.other, canonicalize(s2.payload.vp.verifiableCredential[0]));
  const r2 = await verify(s2, new Map([[s2.issuer.address, A1]]));
  check("ke nhiem: van bang KHONG dat (chu ky don vi sai) van khong dat, the van neu don vi ke nhiem", r2.r.overallValid === false && cardOf(r2.r, s2.vcs[0], s2.vcs[0].id).successor?.address === A1, JSON.stringify([r2.r.overallValid, cardOf(r2.r, s2.vcs[0], s2.vcs[0].id).successor]));
  {
    // Buoc dau co trong goi gon nhung buoc sau chuoi khong tra loi: van neu buoc dau (phan da biet).
    const s3 = scenario(1); (s3.world as unknown as { successors?: Map<string, string> }).successors = new Map([[s3.issuer.address, A1]]);
    const v3 = views(s3.world); v3.getSuccessor = async () => null;
    const r3 = await verifyPayload(s3.payload, v3, NOW);
    check("ke nhiem: buoc sau khong doc duoc => van neu buoc dau, ket luan khong doi", cardOf(r3, s3.vcs[0], s3.vcs[0].id).successor?.address === A1 && r3.overallValid === true);
  }

  for (const [ten, next] of [["views khong co getSuccessor", "none"], ["chua lien ket ke nhiem", new Map<string, string>()]] as const) {
    const x = await verify(scenario(1), next); const vc = (x.r.checks.find((c) => c.vcId)!).vcId!;
    const c = cardOf(x.r, { issuer: s.issuer.did }, vc);
    check(`ke nhiem: ${ten} => an the ke nhiem, ket luan khong doi`, c.successor === null && html(c.successor) === "" && x.r.overallValid === true, JSON.stringify(c.successor));
  }
}
main().then(mergeSection).then(successorSection).then(() => finish()).catch((e) => { console.error(e); process.exit(2); });
