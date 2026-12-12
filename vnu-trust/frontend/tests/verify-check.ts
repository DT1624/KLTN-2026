// Kiem dac ta GD2 (docs/DESIGN_HOLDER_CUSTODY.md Phu luc C, muc C1, C2, C5): src/lib/verify.ts.
//   ../tests/node_modules/.bin/tsx tests/verify-check.ts
// verifyPayload chay tren du lieu THAT (chu ky ed25519 that, cay Merkle that, VC dung cau truc vcBuild.buildCredential)
// va ChainViews GIA CO TRANG THAI (bai hoc #32): ban do goc, bit trang thai, tap DID active, tap issuer active.
// Gia tri vcType lay tu constants.move: 1 cu nhan / 2 thac si / 4 tien si (degree), 8 bang diem, 16 chung chi vi mo.
// 92.2 (dac ta 03/12/2026, F3): them phep "Chi so thuoc dung lo da neo" (nhom validity, KHONG advisory). verify.ts doc
// get_root_indices(R) MOT lan moi goc (ChainViews.getRootIndices, TRA number[] | null) roi kiem cuc bo; view khong tra loi =>
// khong dat; KHONG gui chi so cho nut. Gia dinh ten giao dien: ChainViews.getRootIndices(root) va ten phep "Chỉ số trạng thái hợp lệ".
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import { createProof, stripProof } from "../src/lib/dataIntegrity";
import { credentialContent } from "../src/lib/selectiveDisclosure";
import { buildApprovalVc } from "../src/lib/approvalVc";
import { markSeen, seenOf } from "../src/lib/vpSeen";
import { buildCredential, emptyRecipient, SALT_FIELD } from "../src/lib/vcBuild";
import { presentationPayload, verifyPayload, newChallenge, statusOf, type ChainViews, type ClientReport, type CheckGroup } from "../src/lib/verify";

(globalThis as any).location ??= { origin: "https://vnu-trust.test" }; // buildCredential dung location.origin
let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`);
};
function finish(): never {
  console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
  process.exit(fail === 0 ? 0 : 1);
}

// ---------- vi that ----------
function mkWallet(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return {
    address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role,
    keyPair: { privateKey: priv, publicKeyHex: pubHex, address },
  };
}

const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();

type Statebits = { used: boolean; revoked: boolean; suspended: boolean };
interface World {
  roots: Map<string, { exists: boolean; issuer: string; vcType: number; revoked: boolean }>;
  bits: Map<string, Statebits>;
  activeDids: Set<string>;
  activeIssuers: Set<string>;
  /** Chi so cua tung lo tren chuoi (get_root_indices). Goc khong co o day => [] (nhu hop dong: goc chua neo => []). */
  rootIndices: Map<string, number[]>;
  nullFor: Set<"getRoot" | "getStatus" | "hasActiveDid" | "isActiveIssuer" | "getRootIndices">; // "getStatus" = getStatusList tra null (ten giu de kich ban khong doi)
  /** Moi loi goi toi view mock (ten + doi so), de kiem "khong gui chi so cho nut" va "mot loi goi moi goc". */
  calls: Array<{ fn: string; args: unknown[] }>;
  /** 116 (A1): get_info theo dia chi (undefined => null = chuoi khong tra loi) va chung thu phe duyet theo CID
   *  (doc | "missing" => 404 | null => khong tai duoc). Ham getIssuerInfo/getApprovalDoc chi co khi khong nam trong `omit`. */
  issuerInfo?: Map<string, { approvedBy: string; vcTypeMask: number; cid: string; hash: string; expiresAt: number; status: number } | null>;
  approvals?: Map<string, Record<string, unknown> | "missing" | null>;
  omit?: Set<"getIssuerInfo" | "getApprovalDoc">;
}
const bitKey = (issuer: string, idx: number) => `${issuer}#${idx}`;
function views(w: World): ChainViews {
  return {
    getRoot: async (r) => (w.calls.push({ fn: "getRoot", args: [r] }), w.nullFor.has("getRoot") ? null : w.roots.get(r) ?? { exists: false, issuer: "0x0", vcType: 0, revoked: false }),
    getRootIndices: async (r: string) => (w.calls.push({ fn: "getRootIndices", args: [r] }), w.nullFor.has("getRootIndices") ? null : [...(w.rootIndices.get(r) ?? [])]),
    // Giao dien ChainViews doi theo dac ta 75: doc CA dai bit (16384 byte, bit BSL: chi so i = byte i>>3, mask 0x80>>(i&7))
    // thay vi get_status tung chi so. Chi doi cach mock cung cap du lieu; ky vong ngu nghia cua cac ca KHONG doi.
    getStatusList: async (i, purpose) => {
      w.calls.push({ fn: "getStatusList", args: [i, purpose] });
      if (w.nullFor.has("getStatus")) return null;
      const out = new Uint8Array(16384);
      const key = purpose === 0 ? "revoked" : purpose === 1 ? "suspended" : "used";
      for (const [k, v] of w.bits) {
        const h = k.lastIndexOf("#");
        if (k.slice(0, h) !== i || !v[key]) continue;
        const n = Number(k.slice(h + 1));
        out[n >> 3] |= 0x80 >> (n & 7);
      }
      return out;
    },
    hasActiveDid: async (a) => (w.nullFor.has("hasActiveDid") ? null : w.activeDids.has(a)),
    isActiveIssuer: async (a) => (w.nullFor.has("isActiveIssuer") ? null : w.activeIssuers.has(a)),
    ...(w.issuerInfo && !w.omit?.has("getIssuerInfo") ? {
      getIssuerInfo: async (a: string) => (w.calls.push({ fn: "getIssuerInfo", args: [a] }), w.issuerInfo!.get(a) ?? null),
    } : {}),
    ...(w.approvals && !w.omit?.has("getApprovalDoc") ? {
      getApprovalDoc: async (cid: string) => {
        w.calls.push({ fn: "getApprovalDoc", args: [cid] });
        const d = w.approvals!.get(cid);
        return d === undefined || d === null ? null : d === "missing" ? { missing: true as const } : { doc: d };
      },
    } : {}),
  } as ChainViews; // getRootIndices: giao dien moi (92.2); ep kieu de tsc khong bat loi khi ChainViews chua co ham do
}

// ---------- kich ban: lo 2 VC cung mot goc, dung cau truc buildCredential ----------
interface Scn { payload: any; world: World; issuer: UnlockedWallet; holder: UnlockedWallet; vcs: any[]; evidence: any[]; other: UnlockedWallet }
function buildVc(issuer: UnlockedWallet, holderDid: string, idx: number, extra: Record<string, unknown> = {}) {
  const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
  const entry = (p: "revocation" | "suspension") => ({
    id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p,
    statusListIndex: String(idx), statusListCredential: list(p),
  });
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

function scenario(subjectExtra?: Record<string, unknown>): Scn {
  const issuer = mkWallet("issuer"), holder = mkWallet("holder"), other = mkWallet("issuer");
  const vcs = [buildVc(issuer, holder.did, 5), buildVc(issuer, holder.did, 6)];
  // 118.1: tham so tuy chon, chi them truong noi dung vao credentialSubject TRUOC khi bam/neo/ky (VC van hop le).
  if (subjectExtra) for (const v of vcs) Object.assign(v.credentialSubject, subjectExtra);
  const leaves = vcs.map((v) => leafOf(sha3_256Hex(v)));
  const { root, proofs } = buildTree(leaves);
  const evidence = vcs.map((v, i) => ({
    vcId: (v as any).id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1,
    statusIndex: 5 + i, merkleRoot: root, merkleProof: proofs[i]!, proofValue: signMessage(issuer, canonicalize(v)),
  }));
  const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: vcs, created: iso(NOW) };
  const payload = { v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence };
  const world: World = {
    roots: new Map([[root, { exists: true, issuer: issuer.address, vcType: 1, revoked: false }]]),
    rootIndices: new Map([[root, [5, 6]]]),
    calls: [],
    bits: new Map(vcs.map((_, i) => [bitKey(issuer.address, 5 + i), { used: true, revoked: false, suspended: false }])),
    activeDids: new Set([issuer.address, holder.address]),
    activeIssuers: new Set([issuer.address]),
    nullFor: new Set(),
  };
  return { payload, world, issuer, holder, vcs, evidence, other };
}
/** Dang ky mot goc moi tren chuoi gia: ton tai, cua issuer, loai 1, va get_root_indices = [5, 6] (hai chi so cua lo goc). */
const setRoot = (s: Scn, root: string, indices: number[] = [5, 6]) => {
  s.world.roots.set(root, { exists: true, issuer: s.issuer.address, vcType: 1, revoked: false });
  s.world.rootIndices.set(root, [...indices]);
};
/** Ky lai vp sau khi sua (de chu ky holder van dung, chi con loi nghiep vu duoc kiem). */
const resign = (s: Scn) => { s.payload.holderProof = signMessage(s.holder, canonicalize(s.payload.vp)); };

const run = (s: Scn): Promise<ClientReport> => verifyPayload(s.payload, views(s.world), NOW);
const failing = (r: ClientReport, g: CheckGroup) => r.checks.filter((c) => c.group === g && !c.advisory && c.passed === false);

async function expectBad(name: string, groups: CheckGroup[], mutate: (s: Scn) => void) {
  const s = scenario();
  mutate(s);
  let r: ClientReport;
  try { r = await run(s); } catch (e: any) { check(`${name}: verifyPayload khong duoc nem loi`, false, String(e?.message ?? e)); return; }
  const miss = groups.filter((g) => failing(r, g).length === 0);
  check(`${name} => nhom ${groups.join("+")} co phep passed=false, overallValid=false`,
    miss.length === 0 && r.overallValid === false,
    `overallValid=${r.overallValid}; nhom thieu: ${miss.join(",") || "-"}; checks=${JSON.stringify(r.checks.filter((c) => c.passed !== true).map((c) => [c.group, c.name, c.passed]))}`);
}

async function main() {
  // ----- hop le -----
  {
    const s = scenario(); const r = await run(s);
    check("Hop le (2 VC) => overallValid=true", r.overallValid === true, JSON.stringify(r.checks.filter((c) => c.passed !== true)));
    const gs = new Set(r.checks.map((c) => c.group));
    check("Hop le co du 3 nhom integrity/issuer/validity", gs.has("integrity") && gs.has("issuer") && gs.has("validity"), [...gs].join(","));
    check("Hop le: moi phep khong advisory deu passed=true", r.checks.filter((c) => !c.advisory).every((c) => c.passed === true));
    check("Hop le: co phep gan vcId cho tung VC", s.vcs.every((v) => r.checks.some((c) => c.vcId === v.id)));
    const s1 = scenario(); s1.payload.vp.verifiableCredential = [s1.vcs[1]]; s1.payload.evidence = [s1.evidence[1]]; resign(s1);
    check("Hop le (chi VC thu 2 cua lo, proof khong rong) => true", (await run(s1)).overallValid === true);
  }

  // ----- integrity -----
  await expectBad("Sua 1 truong VC", ["integrity"], (s) => { s.payload.vp.verifiableCredential[0].credentialSubject["vnu:major"] = "Y khoa"; resign(s); });
  await expectBad("Sua merkleProof", ["integrity"], (s) => { s.payload.evidence[0].merkleProof = [leafOf("0x" + "ab".repeat(32))]; });
  await expectBad("Chu ky holder sai", ["integrity"], (s) => { s.payload.holderProof = signMessage(s.other, canonicalize(s.payload.vp)); });
  await expectBad("Khoa holder khong khop DID", ["integrity"], (s) => { s.payload.holderPublicKeyHex = s.other.publicKeyHex; s.payload.holderProof = signMessage(s.other, canonicalize(s.payload.vp)); });
  await expectBad("Evidence thieu muc", ["integrity"], (s) => { s.payload.evidence = s.payload.evidence.slice(0, 1); });
  await expectBad("Evidence.vcId lech vc.id", ["integrity"], (s) => { s.payload.evidence[0].vcId = "urn:uuid:" + crypto.randomUUID(); });

  // ----- issuer -----
  await expectBad("Chu ky issuer gia (ky bang khoa khac, khoa cong khai van cua issuer)", ["issuer"], (s) => { s.payload.evidence[0].proofValue = signMessage(s.other, canonicalize(s.payload.vp.verifiableCredential[0])); });
  await expectBad("Khoa issuer cua vi khac (dia chi khong khop DID/evidence)", ["issuer"], (s) => {
    s.payload.evidence[0].issuerPublicKeyHex = s.other.publicKeyHex;
    s.payload.evidence[0].proofValue = signMessage(s.other, canonicalize(s.payload.vp.verifiableCredential[0]));
  });
  await expectBad("Goc khong ton tai tren chuoi", ["issuer"], (s) => { s.world.roots.clear(); });
  await expectBad("Goc cua issuer khac", ["issuer"], (s) => { for (const v of s.world.roots.values()) v.issuer = s.other.address; });
  await expectBad("vcType goc khac loai VC (bang diem 8 vs VNUDegreeCredential)", ["issuer"], (s) => { for (const v of s.world.roots.values()) v.vcType = 8; });
  // Dac ta doi 03/12/2026 (A3, phan bien): DID don vi cap khong active la CANH BAO (advisory), khong lam hong overallValid
  // (van bang da neo truoc do van hop le; cung nhom voi "Don vi cap con duoc tin cay"). Truoc day test nay doi overallValid=false.
  {
    const s = scenario(); s.world.activeDids.delete(s.issuer.address); const r = await run(s);
    const c = r.checks.filter((x) => x.name === "Đơn vị cấp còn được tin cậy");
    check("DID issuer khong active => phep advisory passed=false (A3: canh bao)", c.length > 0 && c.every((x) => x.advisory === true && x.passed === false), JSON.stringify(c));
    check("DID issuer khong active => overallValid=true (A3: khong lam hong ket luan)", r.overallValid === true, String(r.overallValid));
  }

  // ----- validity -----
  await expectBad("Goc bi thu hoi", ["validity"], (s) => { for (const v of s.world.roots.values()) v.revoked = true; });
  await expectBad("Bit revoked", ["validity"], (s) => { s.world.bits.get(bitKey(s.issuer.address, 5))!.revoked = true; });
  await expectBad("Bit suspended", ["validity"], (s) => { s.world.bits.get(bitKey(s.issuer.address, 5))!.suspended = true; });
  await expectBad("Bit chua used", ["validity"], (s) => { s.world.bits.get(bitKey(s.issuer.address, 5))!.used = false; });
  await expectBad("statusListIndex lech evidence", ["validity"], (s) => {
    // sua VC roi dung lai lo (leaf, proof, chu ky issuer) de chi con loi chi so
    const vc = buildVc(s.issuer, s.holder.did, 99); (vc as any).id = s.vcs[0].id;
    const leaves = [leafOf(sha3_256Hex(vc)), leafOf(sha3_256Hex(s.vcs[1]))];
    const { root, proofs } = buildTree(leaves);
    s.payload.vp.verifiableCredential[0] = vc;
    for (let i = 0; i < 2; i++) { s.payload.evidence[i].merkleRoot = root; s.payload.evidence[i].merkleProof = proofs[i]; }
    s.payload.evidence[0].proofValue = signMessage(s.issuer, canonicalize(vc));
    setRoot(s, root);
    resign(s);
  });
  const rebuildWith = (s: Scn, extra: Record<string, unknown>) => {
    const vc = buildVc(s.issuer, s.holder.did, 5, extra); (vc as any).id = s.vcs[0].id;
    const { root, proofs } = buildTree([leafOf(sha3_256Hex(vc)), leafOf(sha3_256Hex(s.vcs[1]))]);
    s.payload.vp.verifiableCredential[0] = vc;
    for (let i = 0; i < 2; i++) { s.payload.evidence[i].merkleRoot = root; s.payload.evidence[i].merkleProof = proofs[i]; }
    s.payload.evidence[0].proofValue = signMessage(s.issuer, canonicalize(vc));
    setRoot(s, root);
    resign(s);
  };
  await expectBad("validUntil da qua", ["validity"], (s) => rebuildWith(s, { validUntil: iso(NOW - 1000) }));
  await expectBad("validFrom o tuong lai", ["validity"], (s) => rebuildWith(s, { validFrom: iso(NOW + 86_400_000) }));
  {
    const s = scenario(); rebuildWith(s, { validUntil: iso(NOW + 86_400_000) });
    check("validUntil chua toi => van hop le", (await run(s)).overallValid === true);
  }
  await expectBad("VC cua nguoi khac trong VP (subject.id != vp.holder, vp ky lai hop le)", ["validity"], (s) => {
    s.payload.vp.verifiableCredential[0].credentialSubject.id = s.other.did; // chi de vp.holder != subject; ket hop kiem integrity bo qua
    resign(s);
  });
  await expectBad("subject == issuer", ["validity"], (s) => {
    // holder la chinh issuer: vp.holder = DID issuer, subject = DID issuer
    const vc = buildVc(s.issuer, s.issuer.did, 5); (vc as any).id = s.vcs[0].id;
    const { root, proofs } = buildTree([leafOf(sha3_256Hex(vc)), leafOf(sha3_256Hex(s.vcs[1]))]);
    s.payload.vp.verifiableCredential = [vc, s.vcs[1]];
    s.payload.vp.holder = s.issuer.did; s.payload.holderPublicKeyHex = s.issuer.publicKeyHex;
    for (let i = 0; i < 2; i++) { s.payload.evidence[i].merkleRoot = root; s.payload.evidence[i].merkleProof = proofs[i]; }
    s.payload.evidence[0].proofValue = signMessage(s.issuer, canonicalize(vc));
    setRoot(s, root);
    s.payload.holderProof = signMessage(s.issuer, canonicalize(s.payload.vp));
  });
  await expectBad("DID holder khong active", ["validity"], (s) => { s.world.activeDids.delete(s.holder.address); });

  // ----- 92.2 F3: "Chi so thuoc dung lo da neo" (nhom validity, khong advisory) -----
  const IDX = "Chỉ số trạng thái hợp lệ";
  const idxChecks = (r: ClientReport) => r.checks.filter((c) => c.name === IDX);
  {
    const s = scenario(); const r = await run(s); const c = idxChecks(r);
    check("F3: hop le (2 VC cung goc) => co dung 2 phep 'Chi so thuoc dung lo da neo' (moi VC mot phep), nhom validity",
      c.length === 2 && c.every((x) => x.group === "validity"), JSON.stringify(c));
    check("F3: phep do KHONG advisory va passed=true khi chi so nam trong lo", c.length === 2 && c.every((x) => x.advisory !== true && x.passed === true), JSON.stringify(c));
    check("F3: moi VC co phep gan vcId", s.vcs.every((v) => c.some((x) => x.vcId === v.id)));
    check("F3: hop le van overallValid=true (phep moi khong lam hong ca hop le)", r.overallValid === true, String(r.overallValid));
  }
  {
    // Chi so ngoai lo: chuoi noi lo chi co [5]; VC thu hai (chi so 6) khong thuoc lo => hong dung phep nay, overallValid=false.
    const s = scenario(); for (const k of s.world.rootIndices.keys()) s.world.rootIndices.set(k, [5]);
    const r = await run(s); const c = idxChecks(r);
    const bad = c.filter((x) => x.passed === false);
    check("F3: chi so 6 ngoai lo (lo chi co [5]) => dung 1 phep passed=false gan vcId cua VC thu hai", bad.length === 1 && bad[0]!.vcId === s.vcs[1].id && bad[0]!.group === "validity" && bad[0]!.advisory !== true, JSON.stringify(c));
    check("F3: chi so ngoai lo => overallValid=false", r.overallValid === false, String(r.overallValid));
    const others = r.checks.filter((x) => x.passed !== true && x.name !== IDX);
    check("F3: chi phep 'Chi so thuoc dung lo da neo' hong (khong hong vi ly do khac) => ky vong hong DUNG LY DO", others.length === 0, JSON.stringify(others));
  }
  {
    // Lo rong (view tra []): moi chi so ngoai lo.
    const s = scenario(); for (const k of s.world.rootIndices.keys()) s.world.rootIndices.set(k, []);
    const r = await run(s);
    check("F3: get_root_indices tra [] => overallValid=false (khong coi lo rong la hop le)", r.overallValid === false && idxChecks(r).every((x) => x.passed === false), JSON.stringify(idxChecks(r)));
  }
  {
    // View loi: khong bao gio dat. Theo quy uoc cua verify.ts, "chuoi khong tra loi" la passed=null, overallValid khong phai true.
    const s = scenario(); s.world.nullFor.add("getRootIndices"); const r = await run(s); const c = idxChecks(r);
    check("F3: get_root_indices loi (null) => moi phep 'Chi so thuoc dung lo' passed khac true (khong dat)", c.length === 2 && c.every((x) => x.passed !== true && x.advisory !== true), JSON.stringify(c));
    check("F3: get_root_indices loi => overallValid khac true", r.overallValid !== true, String(r.overallValid));
    check("F3: get_root_indices loi => khong phep nao khac chuyen thanh false (chi phep nay khong dat)",
      r.checks.filter((x) => x.passed !== true && x.name !== IDX).length === 0, JSON.stringify(r.checks.filter((x) => x.passed !== true && x.name !== IDX)));
  }
  {
    // View NEM loi (khac tra null): cung la khong tra loi.
    const s = scenario(); const w = s.world; const v = views(w) as any; v.getRootIndices = async () => { throw new Error("mang loi"); };
    let r: ClientReport | null = null; try { r = await verifyPayload(s.payload, v, NOW); } catch { r = null; }
    check("F3: get_root_indices NEM loi => verifyPayload khong nem, overallValid khac true, co phep khong dat", r !== null && r.overallValid !== true && idxChecks(r).some((x) => x.passed !== true), JSON.stringify(r && idxChecks(r)));
  }
  {
    // Memo theo goc: 2 VC cung goc => dung 1 loi goi get_root_indices.
    const s = scenario(); await run(s);
    const n = s.world.calls.filter((x) => x.fn === "getRootIndices").length;
    check("F3: 2 VC cung mot goc => DUNG 1 loi goi get_root_indices (memo theo goc)", n === 1, `getRootIndices=${n}`);
    check("F3: loi goi get_root_indices chi mang goc (khong mang chi so nao)", s.world.calls.filter((x) => x.fn === "getRootIndices").every((x) => x.args.length === 1 && x.args[0] === s.evidence[0].merkleRoot), JSON.stringify(s.world.calls.filter((x) => x.fn === "getRootIndices")));
    // Moi doi so cua moi loi goi view: khong co chi so trang thai (5 hoac 6) duoi bat ky dang nao (so, chuoi).
    const leak = s.world.calls.filter((c) => c.args.some((a) => ["5", "6"].includes(String(a))));
    check("F3: KHONG loi goi view nao chua chi so trang thai (5/6) lam doi so (nut day du khong biet van bang nao dang kiem)", leak.length === 0, JSON.stringify(leak));
  }
  {
    // Hai VC khac goc => moi goc mot loi goi.
    const s = scenario(); const vc2 = buildVc(s.issuer, s.holder.did, 7);
    const t1 = buildTree([leafOf(sha3_256Hex(vc2))]);
    s.payload.vp.verifiableCredential.push(vc2);
    s.payload.evidence.push({ vcId: (vc2 as any).id, issuerAddress: s.issuer.address, issuerPublicKeyHex: s.issuer.publicKeyHex, vcType: 1, statusIndex: 7, merkleRoot: t1.root, merkleProof: t1.proofs[0]!, proofValue: signMessage(s.issuer, canonicalize(vc2)) });
    setRoot(s, t1.root, [7]); s.world.bits.set(bitKey(s.issuer.address, 7), { used: true, revoked: false, suspended: false }); resign(s);
    const r = await run(s); const n = s.world.calls.filter((x) => x.fn === "getRootIndices").length;
    check("F3: 3 VC thuoc 2 goc khac nhau => DUNG 2 loi goi get_root_indices, hop le", n === 2 && r.overallValid === true, `n=${n} overall=${r.overallValid}`);
  }
  {
    // Tan cong M-1/B2: la cu (VC chi so 5) bi neo LAI vao goc moi R2 co chi so MOI [9]. Bit 5 van "da cap, chua thu hoi" (la VC cua lo goc cu
    // con hieu luc), merkleProof dung R2, issuer ky dung. Chi phep 'Chi so thuoc dung lo da neo' phat hien: chi so 5 khong thuoc R2.
    const s = scenario();
    // R2 phai KHAC goc cu: them mot la phu.
    const extra = leafOf("0x" + "cd".repeat(32));
    const r2 = buildTree([leafOf(sha3_256Hex(s.vcs[0])), extra]);
    s.payload.evidence[0].merkleRoot = r2.root; s.payload.evidence[0].merkleProof = r2.proofs[0];
    s.payload.vp.verifiableCredential = [s.vcs[0]]; s.payload.evidence = [s.payload.evidence[0]]; resign(s);
    setRoot(s, r2.root, [9]); // R2 neo lai la cu nhung chi so moi [9]; bit 5 con nguyen "used, khong thu hoi"
    const r = await run(s);
    const failed = r.checks.filter((x) => x.passed !== true && !x.advisory);
    check("F3 tan cong M-1/B2: la cu neo lai vao goc moi (chi so moi [9]) => overallValid=false", r.overallValid === false, String(r.overallValid));
    check("F3 tan cong M-1/B2: hong DUNG phep 'Chi so thuoc dung lo da neo' (merkle, chu ky, goc, bit deu dat)",
      failed.length === 1 && failed[0]!.name === IDX && failed[0]!.passed === false && failed[0]!.group === "validity", JSON.stringify(failed));
  }

  // ----- advisory -----
  {
    const s = scenario(); s.world.activeIssuers.clear(); const r = await run(s);
    const bad = r.checks.filter((c) => c.passed === false);
    check("Issuer het quyen => chi phep advisory hong, overallValid van true",
      r.overallValid === true && bad.length > 0 && bad.every((c) => c.advisory === true), JSON.stringify(bad));
  }

  // ----- chuoi tra null -----
  for (const [view, group] of [["getRoot", "issuer"], ["getStatus", "validity"], ["hasActiveDid", null], ["isActiveIssuer", null]] as const) {
    const s = scenario(); s.world.nullFor.add(view); const r = await run(s);
    if (view === "isActiveIssuer") {
      check("isActiveIssuer=null (advisory) => khong lam overallValid doi: khong phai false", r.overallValid !== false, String(r.overallValid));
      check("isActiveIssuer=null => phep advisory passed=null, khong coi la dat", r.checks.some((c) => c.advisory && c.passed === null && c.name === "Đơn vị cấp còn được tin cậy") && !r.checks.some((c) => c.name === "Đơn vị cấp còn được tin cậy" && c.passed === true));
      // 03/12/2026 (A3): phep "DID don vi cap con hoat dong" nay cung la advisory va van passed=true khi isActiveIssuer=null, nen khong con kiem chung theo moi advisory.
      continue;
    }
    check(`${view}=null => overallValid=null (khong phai true/false)`, r.overallValid === null, String(r.overallValid));
    check(`${view}=null => co phep passed=null${group ? " o nhom " + group : ""}, khong phep nao false`,
      r.checks.some((c) => c.passed === null && (!group || c.group === group)) && !r.checks.some((c) => c.passed === false),
      JSON.stringify(r.checks.filter((c) => c.passed !== true)));
  }
  {
    // null + mot phep hong that => false (false thang null)
    const s = scenario(); s.world.nullFor.add("getStatus"); s.payload.holderProof = signMessage(s.other, canonicalize(s.payload.vp));
    check("Co phep hong + chuoi null => overallValid=false", (await run(s)).overallValid === false);
  }

  // ----- authenticByVcId (05/12/2026): giao dien chi hien noi dung VC khi true -----
  // Dac ta: true khi moi phep chinh nhom integrity + issuer cua VC do dat VA moi phep integrity cua ca VP dat;
  // co phep false => false; con null => null. Nhom validity KHONG anh huong (VC da thu hoi van la noi dung that).
  {
    const auth = (r: ClientReport, s: Scn) => s.vcs.map((v) => r.authenticByVcId[v.id]);
    const s0 = scenario(); const r0 = await run(s0);
    check("authentic: hop le => moi VC true", auth(r0, s0).every((x) => x === true), JSON.stringify(r0.authenticByVcId));
    check("authentic: co dung mot muc cho moi VC", Object.keys(r0.authenticByVcId).length === 2, JSON.stringify(r0.authenticByVcId));

    const s1 = scenario(); s1.payload.vp.verifiableCredential[0].credentialSubject["vnu:major"] = "Y khoa"; resign(s1);
    const a1 = auth(await run(s1), s1);
    check("authentic: sua noi dung VC 0 => VC 0 false, VC 1 van true", a1[0] === false && a1[1] === true, JSON.stringify(a1));

    const s2 = scenario(); s2.payload.evidence[1].proofValue = signMessage(s2.other, canonicalize(s2.vcs[1]));
    const a2 = auth(await run(s2), s2);
    check("authentic: chu ky issuer VC 1 sai => VC 1 false, VC 0 true", a2[0] === true && a2[1] === false, JSON.stringify(a2));

    const s3 = scenario(); s3.payload.holderProof = signMessage(s3.other, canonicalize(s3.payload.vp));
    check("authentic: chu ky holder sai (loi cap VP) => moi VC false", auth(await run(s3), s3).every((x) => x === false));

    const s4 = scenario(); for (const v of s4.world.roots.values()) v.issuer = s4.other.address;
    check("authentic: goc do dia chi khac neo => moi VC false", auth(await run(s4), s4).every((x) => x === false));

    const s5 = scenario(); s5.world.roots.clear();
    check("authentic: goc khong co tren chuoi (tu dung lo gia) => moi VC false", auth(await run(s5), s5).every((x) => x === false));

    const s6 = scenario(); s6.world.nullFor.add("getRoot");
    check("authentic: chuoi khong tra loi getRoot => null (khong phai true)", auth(await run(s6), s6).every((x) => x === null));

    const s7 = scenario(); s7.world.bits.get(bitKey(s7.issuer.address, 5))!.revoked = true;
    const r7 = await run(s7); const a7 = auth(r7, s7);
    check("authentic: VC 0 bi thu hoi => overallValid false nhung VC 0 van true (nhom validity khong tinh)",
      r7.overallValid === false && a7[0] === true && a7[1] === true, JSON.stringify({ ov: r7.overallValid, a7 }));

    const s8 = scenario(); s8.world.activeIssuers.clear();
    check("authentic: don vi cap het quyen (chi canh bao) => van true", auth(await run(s8), s8).every((x) => x === true));
  }

  // ----- presentationPayload (05/12/2026): dung chung cho chia se va kiem van bang cho nhan -----
  {
    const s = scenario();
    const keys = new Map([[s.issuer.address, s.issuer.publicKeyHex]]);
    const items = s.vcs.map((v, i) => ({ vcId: v.id, plain: v, meta: {
      issuerAddress: s.issuer.address, vcType: 1, statusIndex: 5 + i, merkleRoot: s.evidence[i].merkleRoot,
      merkleProof: s.evidence[i].merkleProof, proofValue: s.evidence[i].proofValue } }));
    const p = presentationPayload(s.holder, items, keys);
    const r = await verifyPayload(p, views(s.world), NOW);
    check("presentationPayload: ban trinh bay tu dung => overallValid=true, moi VC authentic", r.overallValid === true
      && s.vcs.every((v) => r.authenticByVcId[v.id] === true), JSON.stringify(r.checks.filter((c) => c.passed !== true)));
    // Doi chieu tung truong bang chung voi bang chung kich ban dung tay (nguon doc lap).
    check("presentationPayload: bang chung trung bang chung dung tay", JSON.stringify(p.evidence) === JSON.stringify(s.evidence), JSON.stringify(p.evidence[0]));
    check("presentationPayload: holder = DID vi, khoa cong khai = khoa vi", p.vp.holder === s.holder.did && p.holderPublicKeyHex === s.holder.publicKeyHex);
    const pMissing = presentationPayload(s.holder, items, new Map());
    const rm = await verifyPayload(pMissing, views(s.world), NOW);
    check("presentationPayload: thieu khoa don vi cap => chu ky don vi cap KHONG dat, authentic false",
      rm.checks.some((c) => c.name === "Chữ ký của đơn vị cấp" && c.passed === false) && s.vcs.every((v) => rm.authenticByVcId[v.id] === false));
    const pNull = presentationPayload(s.holder, [{ ...items[0]!, meta: { ...items[0]!.meta, statusIndex: null, merkleRoot: null, merkleProof: null } }], keys);
    check("presentationPayload: meta thieu goc/chi so => gia tri rong ('' / -1 / [])",
      pNull.evidence[0]!.merkleRoot === "" && pNull.evidence[0]!.statusIndex === -1 && Array.isArray(pNull.evidence[0]!.merkleProof) && pNull.evidence[0]!.merkleProof.length === 0);
  }

  // ----- facts (05/12/2026): du kien chi tiet de hien thi, KHONG goi them chuoi, KHONG doi ket luan -----
  {
    const fact = (r: ClientReport, name: string, vcId: string | undefined, label: string) =>
      r.checks.find((c) => c.name === name && c.vcId === vcId)?.facts?.find((f) => f.label === label)?.value;
    const s = scenario();
    const ANCHOR = 1_780_000_000;
    for (const v of s.world.roots.values()) Object.assign(v, { count: 2, anchoredAt: ANCHOR });
    const r = await run(s);
    const v0 = s.vcs[0];
    // Gia tri ky vong tinh doc lap tu du lieu kich ban (bai hoc #1), khong lay tu verify.ts.
    check("facts: ma bam noi dung = SHA3 cua VC", fact(r, "Văn bằng khớp gốc Merkle", v0.id, "Mã băm nội dung (SHA3-256)") === sha3_256Hex(v0));
    check("facts: goc Merkle = goc trong bang chung", fact(r, "Văn bằng khớp gốc Merkle", v0.id, "Gốc Merkle") === s.evidence[0].merkleRoot);
    check("facts: so tang bang chung = do dai proof", fact(r, "Văn bằng khớp gốc Merkle", v0.id, "Số tầng bằng chứng") === String(s.evidence[0].merkleProof.length));
    check("facts: khoa cong khai nguoi giu", fact(r, "Chữ ký người trình bày", undefined, "Khoá công khai người giữ") === s.holder.publicKeyHex);
    check("facts: dia chi suy ra tu khoa don vi cap = dia chi vi don vi cap",
      fact(r, "Chữ ký của đơn vị cấp", v0.id, "Địa chỉ suy ra từ khoá") === s.issuer.address.toLowerCase());
    check("facts: so van bang trong lo lay tu chuoi (count)", fact(r, "Gốc Merkle do đơn vị cấp neo trên chuỗi", v0.id, "Số văn bằng trong lô") === "2");
    check("facts: thoi diem neo tu chuoi (giay -> ISO)",
      fact(r, "Gốc Merkle do đơn vị cấp neo trên chuỗi", v0.id, "Thời điểm neo") === new Date(ANCHOR * 1000).toISOString());
    check("facts: loai da neo theo chuoi", fact(r, "Loại văn bằng khớp loại đã neo", v0.id, "Loại đã neo (theo chuỗi)") !== undefined);
    check("facts: chi so trang thai", fact(r, "Chỉ số trạng thái hợp lệ", v0.id, "Chỉ số trạng thái") === "5");
    check("facts: DID chu the", fact(r, "Văn bằng cấp cho đúng người giữ", v0.id, "DID chủ thể văn bằng") === s.holder.did);
    check("facts: goc chua thu hoi => khong co 'Thoi diem thu hoi'",
      fact(r, "Gốc Merkle chưa bị thu hồi", v0.id, "Thời điểm thu hồi") === undefined);
    // Khong goi them chuoi: moi goc dung mot getRoot, mot getRootIndices; khong co ham view moi.
    const fns = new Set(s.world.calls.map((c) => c.fn));
    // DAC TA DOI (vong 116, A1): ChainViews them getIssuerInfo/getApprovalDoc (phep kiem ten don vi cap); danh sach cho phep
    // them hai ten do. Kich ban nay KHONG cap hai ham do (world.issuerInfo undefined) nen thuc te van chi co 3 loai.
    check("facts: khong them loai loi goi chuoi nao", [...fns].every((f) => ["getRoot", "getRootIndices", "getStatusList", "getIssuerInfo", "getApprovalDoc"].includes(f)), [...fns].join(","));
    check("facts: khong co phep ten khi views khong cap getIssuerInfo/getApprovalDoc", !fns.has("getIssuerInfo") && !fns.has("getApprovalDoc")
      && r.checks.every((c) => c.name !== "Tên đơn vị cấp đã được phê duyệt") && Object.keys(r.issuerNameByAddress).length === 0);
    check("facts: moi goc dung mot getRoot", s.world.calls.filter((c) => c.fn === "getRoot").length === 1,
      String(s.world.calls.filter((c) => c.fn === "getRoot").length));

    const sr = scenario();
    for (const v of sr.world.roots.values()) Object.assign(v, { revoked: true, revokedAt: ANCHOR + 60 });
    const rr = await run(sr);
    check("facts: goc da thu hoi => co thoi diem thu hoi tu chuoi",
      fact(rr, "Gốc Merkle chưa bị thu hồi", sr.vcs[0].id, "Thời điểm thu hồi") === new Date((ANCHOR + 60) * 1000).toISOString());

    const sb = scenario(); sb.payload.evidence[0].proofValue = signMessage(sb.other, canonicalize(sb.vcs[0]));
    const rb = await run(sb);
    check("facts: phep khong dat van co facts, va ket luan khong doi vi facts", rb.overallValid === false
      && (rb.checks.find((c) => c.name === "Chữ ký của đơn vị cấp" && c.vcId === sb.vcs[0].id)?.facts?.length ?? 0) > 0);
  }

  // ----- 116 (A1): phep "Ten don vi cap da duoc phe duyet" (advisory) -----
  {
    const NAME = "Tên đơn vị cấp đã được phê duyệt";
    const CID = "b" + "a2".repeat(29);
    const admin = mkWallet("issuer");
    const nameCheck = (r: ClientReport, vcId: string) => r.checks.find((c) => c.name === NAME && c.vcId === vcId);
    const fact = (r: ClientReport, vcId: string, label: string) => nameCheck(r, vcId)?.facts?.find((f) => f.label === label)?.value;
    /** Dung kich ban + chung thu phe duyet + get_info khop (hash that = sha3_256Hex(doc)); mutDoc sua doc TRUOC khi tinh bam. */
    const withApproval = (mutDoc?: (d: Record<string, unknown>, s: Scn) => void, mutInfo?: (i: any, d: Record<string, unknown>) => void, mutWorld?: (w: World) => void, subjectExtra?: Record<string, unknown>) => {
      const s = scenario(subjectExtra);
      const doc: Record<string, unknown> = {
        type: "VNUDelegationCredential", name: "Trường Đại học Công nghệ", code: "UET-01",
        issuer: admin.did, issuerAddress: admin.address, subject: s.issuer.address,
        vcTypeMask: 25, expiresAt: 0, approvedAt: "2026-12-05T01:02:03.000Z",
      };
      mutDoc?.(doc, s);
      const info = { approvedBy: admin.address, vcTypeMask: 25, cid: CID, hash: sha3_256Hex(doc), expiresAt: 0, status: 1 };
      mutInfo?.(info, doc);
      s.world.issuerInfo = new Map([[s.issuer.address, info]]);
      s.world.approvals = new Map([[info.cid || CID, doc]]);
      mutWorld?.(s.world);
      return { s, doc, info };
    };
    /** Bao cao CO phep ten phai cung overallValid + authenticByVcId voi bao cao KHONG co hai ham (advisory). */
    const sameVerdict = async (s: Scn, r: ClientReport) => {
      const base = scenario();
      base.payload = s.payload; base.world = { ...s.world, issuerInfo: undefined, approvals: undefined, calls: [] };
      const rb = await run(base);
      return rb.overallValid === r.overallValid && JSON.stringify(rb.authenticByVcId) === JSON.stringify(r.authenticByVcId);
    };
    const expectName = async (label: string, a: ReturnType<typeof withApproval>, passed: boolean | null, detail: string) => {
      let r: ClientReport;
      try { r = await run(a.s); } catch (e) {
        // Ngoai le tu verifyPayload la ca FAIL co ten (khong de lot len catch cuoi bo); tra bao cao nen de cac noi goi khong nem tiep.
        check(`ten don vi: ${label} => verifyPayload khong duoc nem loi`, false, String((e as Error)?.message ?? e));
        const base = scenario(); base.payload = a.s.payload; base.world = { ...a.s.world, issuerInfo: undefined, approvals: undefined, calls: [] };
        return await run(base);
      }
      const c = nameCheck(r, a.s.vcs[0].id);
      check(`ten don vi: ${label} => passed=${passed}, detail dung nguyen van`,
        !!c && c.passed === passed && c.detail === detail && c.advisory === true && c.group === "issuer",
        JSON.stringify(c && { p: c.passed, d: c.detail, adv: c.advisory, g: c.group }));
      check(`ten don vi: ${label} => khong doi overallValid/authenticByVcId (advisory)`, await sameVerdict(a.s, r));
      check(`ten don vi: ${label} => ${passed === true ? "co" : "khong co"} trong issuerNameByAddress`,
        (a.s.issuer.address in r.issuerNameByAddress) === (passed === true), JSON.stringify(r.issuerNameByAddress));
      return r;
    };

    // dat
    {
      const a = withApproval();
      const r = await expectName("hop le", a, true, "Chứng thư phê duyệt khớp bản băm trên chuỗi: Trường Đại học Công nghệ (UET-01).");
      const e = r.issuerNameByAddress[a.s.issuer.address];
      check("ten don vi: dat => issuerNameByAddress = {name, code}", e?.name === "Trường Đại học Công nghệ" && e?.code === "UET-01", JSON.stringify(e));
      const v0 = a.s.vcs[0].id;
      check("ten don vi: dat => facts Ten don vi / Ma don vi", fact(r, v0, "Tên đơn vị") === "Trường Đại học Công nghệ" && fact(r, v0, "Mã đơn vị") === "UET-01");
      check("ten don vi: dat => facts Nguoi phe duyet (theo chuoi) = approvedBy", fact(r, v0, "Người phê duyệt (theo chuỗi)") === admin.address.toLowerCase(), String(fact(r, v0, "Người phê duyệt (theo chuỗi)")));
      check("ten don vi: dat => facts CID + bam chung thu = gia tri chuoi", fact(r, v0, "CID chứng thư") === CID && fact(r, v0, "Băm chứng thư (theo chuỗi)") === a.info.hash);
      check("ten don vi: dat => facts Thoi diem phe duyet co mat", fact(r, v0, "Thời điểm phê duyệt") !== undefined);
      check("ten don vi: dat => phep nam ngay sau 'Đơn vị cấp còn được tin cậy'", (() => {
        const i = r.checks.findIndex((c) => c.vcId === v0 && c.name === "Đơn vị cấp còn được tin cậy");
        return i >= 0 && r.checks[i + 1]?.name === NAME;
      })());
      check("ten don vi: bao cao hop le van overallValid=true", r.overallValid === true);
    }
    // name/code cat khoang trang; code rong => khong co khoa code
    {
      const a = withApproval((d) => { d.name = "  Khoa Toán  "; d.code = "   "; });
      const r = await expectName("name cần trim, code toàn khoảng trắng", a, true, "Chứng thư phê duyệt khớp bản băm trên chuỗi: Khoa Toán.");
      const e = r.issuerNameByAddress[a.s.issuer.address];
      check("ten don vi: code rong => entry {name} khong co khoa code", e?.name === "Khoa Toán" && !("code" in e!), JSON.stringify(e));
      check("ten don vi: code rong => khong co fact 'Mã đơn vị'", fact(r, a.s.vcs[0].id, "Mã đơn vị") === undefined);
    }
    // bam lech: doc bi sua ten SAU khi neo bam
    {
      const a = withApproval();
      a.s.world.approvals!.set(CID, { ...(a.s.world.approvals!.get(CID) as object), name: "Truong gia mao" });
      const r = await expectName("doc bị sửa tên (băm lệch)", a, false, "Chứng thư phê duyệt không khớp bản băm trên chuỗi (đã bị sửa).");
      check("ten don vi: khong khop bam => van co facts CID + bam chuoi", fact(r, a.s.vcs[0].id, "CID chứng thư") === CID && fact(r, a.s.vcs[0].id, "Băm chứng thư (theo chuỗi)") === a.info.hash && fact(r, a.s.vcs[0].id, "Tên đơn vị") === undefined);
    }
    // 118.1 (1b): chung thu bi sua MA don vi (code) sau khi neo bam => bam lech, cung thong diep
    {
      const a = withApproval();
      a.s.world.approvals!.set(CID, { ...(a.s.world.approvals!.get(CID) as object), code: "UET-99" });
      const r = await expectName("doc bị sửa mã đơn vị (băm lệch)", a, false, "Chứng thư phê duyệt không khớp bản băm trên chuỗi (đã bị sửa).");
      check("ten don vi: doc sua ma => khong lo ten/ma gia vao facts", fact(r, a.s.vcs[0].id, "Mã đơn vị") === undefined && fact(r, a.s.vcs[0].id, "Tên đơn vị") === undefined);
    }
    // 118.1 (2): van bang khai ten truong khac. DAC TA: vnu:faculty la noi dung do don vi cap ky; bo xac minh KHONG doi chieu
    // no voi ten trong chung thu. Ten don vi chi lay tu chung thu phe duyet co bam tren chuoi (doc.name), khong tu noi dung van bang.
    {
      const OTHER = "Trường Đại học Bách khoa Hà Nội";
      const a = withApproval(undefined, undefined, undefined, { "vnu:faculty": OTHER });
      check("ten don vi: van bang co vnu:faculty khac, da ky + neo dung", a.s.vcs.every((v) => (v.credentialSubject as any)["vnu:faculty"] === OTHER));
      const r = await expectName("văn bằng khai tên trường khác (vnu:faculty)", a, true, "Chứng thư phê duyệt khớp bản băm trên chuỗi: Trường Đại học Công nghệ (UET-01).");
      const e = r.issuerNameByAddress[a.s.issuer.address];
      check("ten don vi: van bang khai truong khac => ten hien thi lay tu chung thu, khong tu vnu:faculty",
        e?.name === "Trường Đại học Công nghệ" && e?.code === "UET-01" && JSON.stringify(e).indexOf("Bách khoa") < 0, JSON.stringify(e));
      check("ten don vi: van bang khai truong khac => overallValid=true (khong bi phat)", r.overallValid === true);
    }
    await expectName("subject khác đơn vị cấp", withApproval((d, s) => { d.subject = s.other.address; }), false, "Chứng thư phê duyệt không dành cho đơn vị cấp này.");
    await expectName("type sai", withApproval((d) => { d.type = "VNUDegreeCredential"; }), false, "Chứng thư phê duyệt không dành cho đơn vị cấp này.");
    await expectName("issuerAddress ≠ approvedBy", withApproval((d, s) => { d.issuerAddress = s.other.address; }), false, "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.");
    await expectName("thiếu name", withApproval((d) => { delete d.name; }), false, "Chứng thư phê duyệt không ghi tên đơn vị.");
    await expectName("name toàn khoảng trắng", withApproval((d) => { d.name = "   "; }), false, "Chứng thư phê duyệt không ghi tên đơn vị.");
    await expectName("name không phải chuỗi", withApproval((d) => { d.name = 42; }), false, "Chứng thư phê duyệt không ghi tên đơn vị.");
    await expectName("cid rỗng", withApproval(undefined, (i) => { i.cid = ""; }), false, "Đơn vị cấp chưa có chứng thư phê duyệt ghi tên trên chuỗi.");
    await expectName("băm rỗng", withApproval(undefined, (i) => { i.hash = ""; }), false, "Đơn vị cấp chưa có chứng thư phê duyệt ghi tên trên chuỗi.");
    await expectName("doc missing (404)", withApproval(undefined, undefined, (w) => { w.approvals!.set(CID, "missing"); }), false, "Không tìm thấy chứng thư phê duyệt có băm đã neo trên chuỗi.");
    await expectName("info null (chuỗi không trả lời)", withApproval(undefined, undefined, (w) => { w.issuerInfo!.clear(); }), null, "Không đọc được chuỗi để kiểm chứng thư phê duyệt đơn vị cấp.");
    await expectName("doc null (không tải được)", withApproval(undefined, undefined, (w) => { w.approvals!.set(CID, null); }), null, "Không tải được chứng thư phê duyệt để đối chiếu.");
    // thu tu quyet dinh: cid rong thang truoc, khong hoi doc
    {
      const a = withApproval(undefined, (i) => { i.cid = ""; });
      await run(a.s);
      check("ten don vi: cid rong => khong goi getApprovalDoc", !a.s.world.calls.some((c) => c.fn === "getApprovalDoc"));
    }
    // thu tu: bam lech thang truoc subject sai
    {
      const a = withApproval((d, s) => { d.subject = s.other.address; });
      a.s.world.approvals!.set(CID, { ...(a.s.world.approvals!.get(CID) as object), name: "doi sau khi neo" });
      await expectName("băm lệch ưu tiên hơn subject sai", a, false, "Chứng thư phê duyệt không khớp bản băm trên chuỗi (đã bị sửa).");
    }
    // goc do dia chi khac neo => khong hoi get_info, khong co phep ten
    {
      const a = withApproval();
      for (const v of a.s.world.roots.values()) v.issuer = a.s.other.address;
      const r = await run(a.s);
      check("ten don vi: goc do dia chi khac neo => khong goi getIssuerInfo/getApprovalDoc",
        !a.s.world.calls.some((c) => c.fn === "getIssuerInfo" || c.fn === "getApprovalDoc"), a.s.world.calls.map((c) => c.fn).join(","));
      check("ten don vi: goc do dia chi khac neo => khong co phep ten, issuerNameByAddress rong, overallValid=false",
        r.checks.every((c) => c.name !== NAME) && Object.keys(r.issuerNameByAddress).length === 0 && r.overallValid === false);
    }
    // views thieu ham
    for (const omit of [["getIssuerInfo"], ["getApprovalDoc"], ["getIssuerInfo", "getApprovalDoc"]] as const) {
      const a = withApproval(undefined, undefined, (w) => { w.omit = new Set(omit); });
      const r = await run(a.s);
      check(`ten don vi: views thieu ${omit.join("+")} => khong co phep ten, khong goi ham nao`,
        r.checks.every((c) => c.name !== NAME) && Object.keys(r.issuerNameByAddress).length === 0
        && !a.s.world.calls.some((c) => c.fn === "getIssuerInfo" || c.fn === "getApprovalDoc") && r.overallValid === true);
    }
    // dem: nhieu VC cung don vi => 1 lan moi ham, phep ten xuat hien cho tung VC
    {
      const a = withApproval();
      const r = await run(a.s);
      const n = (fn: string) => a.s.world.calls.filter((c) => c.fn === fn).length;
      check("ten don vi: 2 VC cung don vi => getIssuerInfo dung 1 lan, getApprovalDoc dung 1 lan", n("getIssuerInfo") === 1 && n("getApprovalDoc") === 1, `${n("getIssuerInfo")}/${n("getApprovalDoc")}`);
      check("ten don vi: moi VC co mot phep ten", r.checks.filter((c) => c.name === NAME).length === 2 && a.s.vcs.every((v) => nameCheck(r, v.id)?.passed === true));
      check("ten don vi: getIssuerInfo hoi dung dia chi don vi cap, getApprovalDoc dung CID tren chuoi",
        (a.s.world.calls.find((c) => c.fn === "getIssuerInfo")?.args[0] === a.s.issuer.address) && a.s.world.calls.find((c) => c.fn === "getApprovalDoc")?.args[0] === CID);
    }
  }
}

// ===== 121: Data Integrity. Luồng "VC/VP mới (proof nhúng) × cũ (hex tách rời)". Quy tắc chọn nhánh (FE = Go):
// proof.type === "DataIntegrityProof" ⇒ DI bắt buộc (+ evidence.proofValue / holderProof khớp proof.proofValue);
// khác ⇒ đường cũ trên tài liệu BỎ proof. contentHash và lá Merkle luôn trên VC bỏ proof.
// Phần thuần của hàm DI (véc-tơ, từng rào của verifyProof) ở data-integrity-check.ts; ở đây chỉ kiểm cách verifyPayload chọn nhánh.
function scenarioDI(vcNew: boolean, vpNew: boolean): Scn {
  const s = scenario();
  const bare = s.vcs; // VC chưa proof (cũ) — contentHash/lá Merkle tính trên chúng
  const vcs = vcNew ? bare.map((v) => createProof(v, { wallet: s.issuer, purpose: "assertionMethod", created: iso(NOW - 3_600_000) })) : bare;
  const evidence = s.evidence.map((e, i) => ({
    ...e, proofValue: vcNew ? ((vcs[i] as any).proof.proofValue as string) : e.proofValue,
  }));
  s.vcs = vcs; s.evidence = evidence;
  rebuildVP(s, vpNew);
  return s;
}
function rebuildVP(s: Scn, vpNew: boolean) {
  s.payload.evidence = s.evidence;
  if (vpNew) {
    const vp = createProof({ "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: s.holder.did, verifiableCredential: s.vcs },
      { wallet: s.holder, purpose: "authentication", created: iso(NOW) });
    s.payload.vp = vp; s.payload.holderProof = (vp.proof as any).proofValue;
  } else {
    s.payload.vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: s.holder.did, verifiableCredential: s.vcs, created: iso(NOW) };
    resign(s);
  }
}
async function diSection() {
  const bad = async (name: string, groups: CheckGroup[], s: Scn) => {
    const r = await run(s);
    const miss = groups.filter((g) => failing(r, g).length === 0);
    check(`DI ${name} => nhom ${groups.join("+")} co phep passed=false, overallValid=false`, miss.length === 0 && r.overallValid === false,
      `overallValid=${r.overallValid}; thieu=${miss.join(",") || "-"}; ${JSON.stringify(r.checks.filter((c) => c.passed !== true).map((c) => [c.group, c.name]))}`);
    return r;
  };
  for (const [vcNew, vpNew] of [[true, true], [true, false], [false, true], [false, false]] as const) {
    const s = scenarioDI(vcNew, vpNew); const r = await run(s);
    check(`DI to hop VC ${vcNew ? "moi" : "cu"} x VP ${vpNew ? "moi" : "cu"} => overallValid=true`, r.overallValid === true, JSON.stringify(r.checks.filter((c) => c.passed !== true)));
    check(`DI to hop VC ${vcNew ? "moi" : "cu"} x VP ${vpNew ? "moi" : "cu"}: VC co proof nhung/khong dung nhanh`, s.vcs.every((v: any) => (v.proof?.type === "DataIntegrityProof") === vcNew));
    // Nhan hien thi 'Dang chu ky' theo NHANH da dung (E1): chu ky don vi cap theo VC, chu ky nguoi giu theo VP. Gia tri viet tay tu dac ta (nhan tren giao dien).
    const sigForm = (name: string, vcId?: string) => r.checks.filter((c) => c.name === name && (vcId === undefined || c.vcId === vcId)).map((c) => c.facts?.find((f) => f.label === "Dạng chữ ký")?.value);
    const wantVc = vcNew ? "W3C Data Integrity (eddsa-jcs-2022)" : "Chữ ký tách rời (bản cũ)", wantVp = vpNew ? "W3C Data Integrity (eddsa-jcs-2022)" : "Chữ ký tách rời (bản cũ)";
    const iss = sigForm("Chữ ký của đơn vị cấp"), hol = sigForm("Chữ ký người trình bày");
    check(`DI to hop VC ${vcNew ? "moi" : "cu"} x VP ${vpNew ? "moi" : "cu"}: fact 'Dạng chữ ký' cua don vi cap = "${wantVc}" (moi VC)`, iss.length === s.vcs.length && iss.every((x) => x === wantVc), JSON.stringify(iss));
    check(`DI to hop VC ${vcNew ? "moi" : "cu"} x VP ${vpNew ? "moi" : "cu"}: fact 'Dạng chữ ký' cua nguoi giu = "${wantVp}" (khong lay theo VC)`, hol.length === 1 && hol[0] === wantVp, JSON.stringify(hol));
  }
  { // Hạ cấp: xoá proof khỏi VC mới, giữ evidence.proofValue 'z…' ⇒ đường cũ không kiểm được 'z…' như hex.
    const s = scenarioDI(true, true);
    s.vcs = s.vcs.map((v) => stripProof(v) as any); rebuildVP(s, true);
    await bad("ha cap: xoa proof cua VC moi, giu evidence 'z...'", ["issuer"], s);
  }
  { // proof.type khác DI ⇒ đường cũ trên tài liệu bỏ proof: chữ ký hex cũ + proof "Ed25519Signature2020" vẫn đạt.
    const s = scenarioDI(false, true);
    s.vcs = s.vcs.map((v, i) => ({ ...v, proof: { type: "Ed25519Signature2020", proofValue: s.evidence[i]!.proofValue } })); rebuildVP(s, true);
    const r = await run(s);
    check("DI proof.type khac DI => di duong cu tren tai lieu bo proof => overallValid=true", r.overallValid === true, JSON.stringify(r.checks.filter((c) => c.passed !== true)));
  }
  { // evidence.proofValue ≠ proof.proofValue (chữ ký của chính issuer nhưng cho VC khác)
    const s = scenarioDI(true, true);
    s.evidence = s.evidence.map((e, i) => ({ ...e, proofValue: (s.vcs[1 - i] as any).proof.proofValue }));
    s.payload.evidence = s.evidence;
    const r = await bad("evidence.proofValue != proof.proofValue", ["issuer"], s);
    check("DI evidence.proofValue lech: ly do neu dung 'khong trung proof.proofValue'",
      JSON.stringify(r.checks).includes("không trùng proof.proofValue của văn bằng"));
  }
  { // holderProof ≠ vp.proof.proofValue
    const s = scenarioDI(true, true);
    s.payload.holderProof = (s.vcs[0] as any).proof.proofValue; // chuỗi 'z…' hợp lệ về dạng nhưng không phải chữ ký VP
    const r = await bad("holderProof != vp.proof.proofValue", ["integrity"], s);
    check("DI holderProof lech: ly do neu dung 'khong trung proof.proofValue'", JSON.stringify(r.checks).includes("holderProof không trùng proof.proofValue"));
  }
  { // Merkle trên VC bỏ proof: lá tính từ VC CÓ proof ⇒ không khớp gốc đã neo.
    const s = scenarioDI(true, true);
    const leaves = s.vcs.map((v) => leafOf(sha3_256Hex(v)));
    const { root, proofs } = buildTree(leaves);
    setRoot(s, root);
    s.evidence = s.evidence.map((e, i) => ({ ...e, merkleRoot: root, merkleProof: proofs[i]! })); rebuildVP(s, true);
    await bad("la Merkle tinh tren VC CO proof", ["integrity"], s);
  }
  { // Sửa nội dung VC mới sau ký: proof DI không khớp nội dung.
    const s = scenarioDI(true, true);
    (s.vcs[0] as any).credentialSubject["vnu:major"] = "Y khoa"; rebuildVP(s, true);
    await bad("sua noi dung VC moi sau khi ky", ["integrity", "issuer"], s);
  }
  { // verificationMethod trỏ DID khác (VC ký đúng khoá nhưng ràng sai DID) ⇒ issuer không đạt.
    const s = scenarioDI(true, true);
    (s.vcs[0] as any).proof.verificationMethod = `${s.holder.did}#key-1`; rebuildVP(s, true);
    await bad("VC moi: verificationMethod khac DID don vi cap", ["issuer"], s);
  }
  { // proofPurpose sai ở VP (assertionMethod thay vì authentication) ⇒ chữ ký VP không đạt.
    const s = scenarioDI(true, true);
    const vp = createProof({ ...stripProof(s.payload.vp), }, { wallet: s.holder, purpose: "authentication" });
    (vp.proof as any).proofPurpose = "assertionMethod"; s.payload.vp = vp; s.payload.holderProof = (vp.proof as any).proofValue;
    await bad("VP moi: proofPurpose khac authentication", ["integrity"], s);
  }
}


// ===== 133.3: van bang that tu buildCredential (co `vnu:salt`) qua bo xac minh trinh duyet, voi chuoi gia co trang thai.
// Muoi nam trong phan bam va ky: sua muoi => la Merkle va chu ky DI hong; van bang cu khong co muoi van dat (tuong thich nguoc).
async function saltSection() {
  const form = { ...emptyRecipient(), fullName: "Nguyen Van A", dateOfBirth: "2004-05-17", studentId: "22028334", major: "CNTT", faculty: "UET", year: "2026", classification: "Gioi" };
  // salted=true: buildCredential that; salted=false: cung duong dung nhung bo muoi roi ky lai (chua tung co muoi).
  const mk = (salted: boolean): Scn => {
    const s = scenario();
    form.holderAddress = s.holder.address; form.holderDid = s.holder.did;
    const built = [5, 6].map((i) => buildCredential(s.issuer, 1, form, i, "", null));
    const vcs = built.map((b) => {
      if (salted) return b.vc;
      const raw = { ...credentialContent(b.vc) } as Record<string, unknown>; delete raw[SALT_FIELD];
      return createProof(raw, { wallet: s.issuer, purpose: "assertionMethod", created: iso(NOW - 3_600_000) });
    });
    const { root, proofs } = buildTree(vcs.map((v) => leafOf(sha3_256Hex(credentialContent(v)))));
    s.vcs = vcs as any; setRoot(s, root);
    s.evidence = vcs.map((v: any, i) => ({ vcId: v.id, issuerAddress: s.issuer.address, issuerPublicKeyHex: s.issuer.publicKeyHex, vcType: 1,
      statusIndex: 5 + i, merkleRoot: root, merkleProof: proofs[i]!, proofValue: v.proof.proofValue }));
    rebuildVP(s, true);
    return s;
  };
  // buildCredential dat validFrom = gio that luc dung; xac minh o thoi diem sau do (NOW + 60 giay).
  const named = (r: ClientReport, name: string) => r.checks.filter((c) => c.name === name);
  {
    const s = mk(true); const r = await verifyPayload(s.payload, views(s.world), NOW + 60_000);
    check("muoi: van bang that tu buildCredential co muoi", s.vcs.every((v: any) => typeof v[SALT_FIELD] === "string"));
    check("muoi: hop le => overallValid=true", r.overallValid === true, JSON.stringify(r.checks.filter((c) => c.passed !== true)));
    const m = named(r, "Văn bằng khớp gốc Merkle"), g = named(r, "Chữ ký của đơn vị cấp");
    check("muoi: phep 'khop goc Merkle' dat cho moi VC", m.length === 2 && m.every((c) => c.passed === true), JSON.stringify(m));
    check("muoi: chu ky DI don vi cap dat cho moi VC", g.length === 2 && g.every((c) => c.passed === true && c.facts?.some((f) => f.value.startsWith("W3C Data Integrity"))), JSON.stringify(g));
  }
  {
    const s = mk(true); (s.vcs[0] as any)[SALT_FIELD] = "AAAAAAAAAAAAAAAAAAAAAA"; rebuildVP(s, true);
    const r = await verifyPayload(s.payload, views(s.world), NOW + 60_000);
    const m = named(r, "Văn bằng khớp gốc Merkle").filter((c) => c.vcId === (s.vcs[0] as any).id), g = named(r, "Chữ ký của đơn vị cấp").filter((c) => c.vcId === (s.vcs[0] as any).id);
    check("muoi: sua muoi => 'khop goc Merkle' khong dat, ly do noi dung bi sua", m.length === 1 && m[0]!.passed === false && m[0]!.detail.includes("nội dung đã bị sửa"), JSON.stringify(m));
    check("muoi: sua muoi => chu ky DI khong dat", g.length === 1 && g[0]!.passed === false, JSON.stringify(g));
    check("muoi: sua muoi => overallValid=false", r.overallValid === false);
    const o = named(r, "Văn bằng khớp gốc Merkle").find((c) => c.vcId === (s.vcs[1] as any).id);
    check("muoi: VC con lai trong lo van dat Merkle (loi dung cho VC bi sua)", o?.passed === true, JSON.stringify(o));
  }
  {
    const s = mk(false); const r = await verifyPayload(s.payload, views(s.world), NOW + 60_000);
    check("muoi: VC cu khong co 'vnu:salt' => khong co truong", s.vcs.every((v: any) => !(SALT_FIELD in v)));
    check("muoi: VC cu khong co muoi van dat (tuong thich nguoc) => overallValid=true", r.overallValid === true, JSON.stringify(r.checks.filter((c) => c.passed !== true)));
    const m = named(r, "Văn bằng khớp gốc Merkle");
    check("muoi: VC cu: 'khop goc Merkle' dat", m.length === 2 && m.every((c) => c.passed === true));
  }
}

// ===== 137.10 A (#4): VP có domain/challenge ⇒ hai phép ADVISORY nhóm validity (không vào overallValid) =====
// Đặc tả: chỉ khi VP có proof DI. domain bắt đầu "did:" + ctx.verifierDid ⇒ phép "Bản trình bày dành cho bên xác minh này"
// (so DID KHÔNG phân biệt hoa thường; khác ⇒ passed=false, code audience-mismatch). challenge + ctx.seenChallenges (Map|Set) ⇒ phép
// "Mã dùng một lần chưa được dùng" (đã thấy ⇒ passed=false, code challenge-reused). Không ctx / không trường ⇒ KHÔNG thêm phép nào.
async function audienceSection() {
  const AUD = "Bản trình bày dành cho bên xác minh này", ONCE = "Mã dùng một lần chưa được dùng";
  const CH = "AbCdEfGhIjKlMnOpQrStUv";
  const withVp = (domain?: string, challenge?: string): Scn => {
    const s = scenarioDI(true, true);
    const vp = createProof({ "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: s.holder.did, verifiableCredential: s.vcs },
      { wallet: s.holder, purpose: "authentication", created: iso(NOW), domain, challenge });
    s.payload.vp = vp; s.payload.holderProof = (vp.proof as any).proofValue;
    return s;
  };
  const go = (s: Scn, ctx?: Parameters<typeof verifyPayload>[3]) => verifyPayload(s.payload, views(s.world), NOW, ctx);
  const one = (r: ClientReport, name: string) => r.checks.filter((c) => c.name === name);
  // vcId là UUID ngẫu nhiên theo kịch bản: thay bằng thứ tự xuất hiện để so hai kịch bản.
  const shape = (r: ClientReport) => { const ids: string[] = []; return JSON.stringify(r.checks.map((c) => [c.group, c.name, c.passed, c.advisory ?? false, c.vcId === undefined ? null : (ids.includes(c.vcId) ? 0 : ids.push(c.vcId), ids.indexOf(c.vcId))])); };

  // newChallenge / presentationPayload
  {
    const cs = new Set(Array.from({ length: 50 }, () => newChallenge()));
    check("aud: newChallenge = 22 ký tự base64url, 50 lần không trùng", cs.size === 50 && [...cs].every((c) => /^[A-Za-z0-9_-]{22}$/.test(c)));
    const w = mkWallet("holder");
    const p = presentationPayload(w, [], new Map(), iso(NOW), { domain: "did:vnu:0xabc", challenge: CH });
    check("aud: presentationPayload(audience) ghi domain/challenge vào proof của VP", (p.vp as any).proof.domain === "did:vnu:0xabc" && (p.vp as any).proof.challenge === CH, JSON.stringify((p.vp as any).proof));
    const p0 = presentationPayload(w, [], new Map(), iso(NOW));
    check("aud: presentationPayload không audience ⇒ proof không có domain/challenge", !("domain" in (p0.vp as any).proof) && !("challenge" in (p0.vp as any).proof));
  }

  const s = withVp(); const verifier = mkWallet("holder");
  const baseline = shape(await go(s));
  // liên kết cũ: VP không domain/challenge ⇒ danh sách phép GIỐNG HỆT dù có ctx
  {
    const r = await go(s, { verifierDid: verifier.did, seenChallenges: new Map([[CH, 1]]) });
    check("aud: VP không domain/challenge + ctx ⇒ danh sách phép giống hệt không ctx", shape(r) === baseline && one(r, AUD).length === 0 && one(r, ONCE).length === 0);
    const old = scenarioDI(true, false);
    const a = shape(await go(old)), b = shape(await go(old, { verifierDid: verifier.did, seenChallenges: new Set([CH]) }));
    check("aud: VP cũ (không proof DI) + ctx ⇒ giống hệt không ctx, không có hai phép", a === b && !a.includes(AUD) && !a.includes(ONCE));
  }
  // không ctx ⇒ không thêm
  {
    const sd = withVp(verifier.did, CH); const r = await go(sd);
    check("aud: VP có domain+challenge nhưng không ctx ⇒ không thêm phép (danh sách = baseline)", shape(r) === baseline, shape(r));
    const r2 = await go(sd, {});
    check("aud: ctx rỗng {} ⇒ không thêm phép", shape(r2) === baseline);
    const r3 = await go(sd, { verifierDid: "" });
    check("aud: verifierDid rỗng ⇒ không có phép audience", one(r3, AUD).length === 0);
  }
  // audience đạt
  {
    const sd = withVp(verifier.did);
    const r = await go(sd, { verifierDid: verifier.did });
    const c = one(r, AUD);
    check("aud: domain = DID của bên xác minh ⇒ 1 phép passed=true, advisory, nhóm validity, không code", c.length === 1 && c[0]!.passed === true && c[0]!.advisory === true && c[0]!.group === "validity" && c[0]!.code === undefined, JSON.stringify(c));
    check("aud: audience đạt ⇒ overallValid=true", r.overallValid === true);
    const up = await go(sd, { verifierDid: verifier.did.toUpperCase().replace("DID:VNU:0X", "did:vnu:0x") });
    check("aud: so DID khác hoa/thường (hex chữ hoa) vẫn đạt", one(up, AUD)[0]?.passed === true, JSON.stringify(one(up, AUD)));
    const lo = withVp(verifier.did.toUpperCase().replace("DID:VNU:0X", "did:vnu:0x"));
    check("aud: domain chữ hoa, verifierDid chữ thường vẫn đạt", one(await go(lo, { verifierDid: verifier.did }), AUD)[0]?.passed === true);
  }
  // audience khác
  {
    const other = mkWallet("holder");
    const sd = withVp(other.did), sd0 = withVp();
    const r = await go(sd, { verifierDid: verifier.did });
    const c = one(r, AUD);
    check("aud: domain ≠ DID bên xác minh ⇒ passed=false, code audience-mismatch, advisory", c.length === 1 && c[0]!.passed === false && c[0]!.advisory === true && c[0]!.code === "audience-mismatch" && c[0]!.group === "validity", JSON.stringify(c));
    check("aud: audience-mismatch KHÔNG đổi kết luận: overallValid vẫn true, authenticByVcId như baseline", r.overallValid === true && JSON.stringify(Object.values(r.authenticByVcId)) === JSON.stringify(Object.values((await go(sd0)).authenticByVcId)));
    check("aud: audience-mismatch ⇒ chi tiết nêu domain", c[0]!.detail.includes(other.did), c[0]!.detail);
  }
  // domain không phải DID
  {
    const sd = withVp("https://verifier.example.test");
    const r = await go(sd, { verifierDid: verifier.did, seenChallenges: new Map() });
    check("aud: domain không bắt đầu 'did:' ⇒ không có phép audience", one(r, AUD).length === 0 && r.overallValid === true);
  }
  // challenge
  {
    const sd = withVp(undefined, CH);
    const fresh = await go(sd, { seenChallenges: new Map() });
    const c0 = one(fresh, ONCE);
    check("aud: challenge chưa thấy ⇒ passed=true, advisory, không code", c0.length === 1 && c0[0]!.passed === true && c0[0]!.advisory === true && c0[0]!.code === undefined && c0[0]!.group === "validity", JSON.stringify(c0));
    for (const [label, seen] of [["Map", new Map([[CH, NOW - 5000]])], ["Set", new Set([CH])]] as const) {
      const r = await go(sd, { seenChallenges: seen });
      const c = one(r, ONCE);
      check(`aud: challenge có trong ${label} ⇒ passed=false, code challenge-reused, advisory`, c.length === 1 && c[0]!.passed === false && c[0]!.advisory === true && c[0]!.code === "challenge-reused", JSON.stringify(c));
      check(`aud: challenge-reused (${label}) KHÔNG đổi kết luận: overallValid vẫn true`, r.overallValid === true);
    }
    const mapDetail = one(await go(sd, { seenChallenges: new Map([[CH, NOW - 5000]]) }), ONCE)[0]!.detail;
    check("aud: Map có thời điểm ⇒ chi tiết nêu thời điểm đã thấy", mapDetail.includes(new Date(NOW - 5000).toISOString()), mapDetail);
    const other = await go(sd, { seenChallenges: new Map([["ZZZZZZZZZZZZZZZZZZZZZZ", 1]]) });
    check("aud: seen chứa mã khác ⇒ vẫn passed=true", one(other, ONCE)[0]?.passed === true);
    const noCh = withVp(verifier.did);
    check("aud: VP không challenge + seenChallenges ⇒ không có phép challenge", one(await go(noCh, { seenChallenges: new Set([CH]) }), ONCE).length === 0);
  }
  // cả hai cùng lúc, thứ tự audience trước challenge, và cả hai trượt vẫn hợp lệ
  {
    const other = mkWallet("holder"); const sd = withVp(other.did, CH);
    const r = await go(sd, { verifierDid: verifier.did, seenChallenges: new Set([CH]) });
    const names = r.checks.filter((c) => c.name === AUD || c.name === ONCE).map((c) => c.name);
    check("aud: cả hai cùng trượt ⇒ 2 phép đúng thứ tự (audience, challenge), overallValid=true", names.join("|") === [AUD, ONCE].join("|") && r.overallValid === true, names.join("|"));
  }
  // VP bị sửa domain sau khi ký ⇒ chữ ký trượt (không còn là advisory)
  {
    const sd = withVp(verifier.did, CH); (sd.payload.vp.proof as any).domain = mkWallet("holder").did;
    const r = await go(sd, { verifierDid: verifier.did });
    check("aud: sửa domain sau khi ký ⇒ overallValid=false (chữ ký người trình bày)", r.overallValid === false && failing(r, "integrity").length > 0);
  }

  // vpSeen: localStorage giả trong node
  const store = new Map<string, string>(); let broken = false;
  (globalThis as any).localStorage = {
    getItem: (k: string) => { if (broken) throw new Error("denied"); return store.get(k) ?? null; },
    setItem: (k: string, v: string) => { if (broken) throw new Error("quota"); store.set(k, v); },
    removeItem: (k: string) => { store.delete(k); },
  };
  {
    const A = "0xAAAA" + "1".repeat(60), B = "0xbbbb" + "2".repeat(60);
    check("seen: ví chưa có gì ⇒ Map rỗng", seenOf(A).size === 0);
    markSeen(A, CH, 111); markSeen(B, "ZZZZZZZZZZZZZZZZZZZZZZ", 222);
    check("seen: lưu rồi đọc đúng giá trị theo ví", seenOf(A).get(CH) === 111 && seenOf(A).size === 1 && seenOf(B).get("ZZZZZZZZZZZZZZZZZZZZZZ") === 222 && !seenOf(B).has(CH));
    check("seen: khoá theo địa chỉ không phân biệt hoa/thường", seenOf(A.toLowerCase()).get(CH) === 111);
    markSeen(A, CH, 333);
    check("seen: ghi lại cùng mã ⇒ cập nhật thời điểm, không nhân đôi", seenOf(A).size === 1 && seenOf(A).get(CH) === 333);
    const C = "0x" + "c".repeat(64);
    for (let i = 0; i < 520; i++) markSeen(C, `c${String(i).padStart(21, "0")}`, i);
    const m = seenOf(C);
    check("seen: giới hạn 500 mục, giữ mới nhất, bỏ cũ nhất", m.size === 500 && !m.has(`c${String(19).padStart(21, "0")}`) && m.has(`c${String(20).padStart(21, "0")}`) && m.has(`c${String(519).padStart(21, "0")}`), String(m.size));
    markSeen(C, `c${String(20).padStart(21, "0")}`, 9999);
    markSeen(C, "newest", 1);
    const m2 = seenOf(C);
    check("seen: gặp lại mục cũ nhất thì nó thành mới nhất (không bị đẩy ra trước mục khác)", m2.size === 500 && m2.has(`c${String(20).padStart(21, "0")}`) && !m2.has(`c${String(21).padStart(21, "0")}`));
    store.set(`vnu-vp-seen:${A.toLowerCase()}`, "không phải json");
    check("seen: JSON hỏng ⇒ Map rỗng, không ném", seenOf(A).size === 0);
    store.set(`vnu-vp-seen:${A.toLowerCase()}`, JSON.stringify([["ok", 5], ["x", "bad"], 7, [1, 2]]));
    check("seen: mục sai kiểu bị bỏ, mục đúng giữ", seenOf(A).size === 1 && seenOf(A).get("ok") === 5);
    broken = true;
    let threw = false, read: Map<string, number> | null = null;
    try { markSeen(A, "q", 1); read = seenOf(A); } catch { threw = true; }
    check("seen: localStorage ném lỗi ⇒ markSeen/seenOf không ném, seenOf rỗng", !threw && read!.size === 0);
    broken = false;
    check("seen: sau lỗi ghi, dữ liệu cũ không bị phá", seenOf(B).size === 1);
    // vòng khép kín: đã thấy ⇒ lần xác minh sau báo dùng lại
    const sd = withVp(undefined, CH);
    const first = await go(sd, { seenChallenges: seenOf(B) });
    markSeen(B, CH, NOW);
    const second = await go(sd, { seenChallenges: seenOf(B) });
    check("seen: lần 1 chưa dùng, markSeen, lần 2 challenge-reused", one(first, ONCE)[0]?.passed === true && one(second, ONCE)[0]?.code === "challenge-reused");
  }
}

// ===== 137.10 C (#6): chứng thư phê duyệt dạng VC có chữ ký; checkIssuerName dùng views.getDidKey =====
async function approvalVcSection() {
  const NAME = "Tên đơn vị cấp đã được phê duyệt";
  const CID = "b" + "a3".repeat(29);
  const admin = mkWallet("issuer");
  const keyOf = (w: UnlockedWallet) => w.publicKeyHex.replace(/^0x/, "");
  type Mut = { legacy?: boolean; mutVc?: (v: Record<string, unknown>) => Record<string, unknown>; signer?: UnlockedWallet; key?: string | null | "throw" | "absent"; approvedBy?: string; info?: (i: any) => void; subject?: (s: Scn) => string };
  const build = (o: Mut = {}) => {
    const s = scenario();
    const subjAddr = o.subject ? o.subject(s) : s.issuer.address;
    const built = buildApprovalVc({ wallet: o.signer ?? admin, subjectAddress: subjAddr, subjectDid: `did:vnu:${subjAddr}`, vcTypeMask: 25, expiresAt: 0, name: "  Trường Đại học Công nghệ ", code: "UET-01", approvedAt: "2026-12-05T01:02:03.000Z" });
    let doc = built.doc, hash = built.hash;
    // legacy: dạng VC TRƯỚC 1a (verificationMethod "<did>#key-1"), cần getDidKey của người phê duyệt.
    if (o.legacy) { const { proof: _p, ...bare } = doc as any; doc = createProof(bare, { wallet: o.signer ?? admin, purpose: "assertionMethod", created: "2026-12-05T01:02:03.000Z" }); hash = sha3_256Hex(doc); }
    if (o.mutVc) { doc = o.mutVc(structuredClone(doc)); hash = sha3_256Hex(doc); } // băm khớp bản đã sửa ⇒ chỉ rào chữ ký/đối chiếu bắt
    const info = { approvedBy: o.approvedBy ?? admin.address, vcTypeMask: 25, cid: CID, hash, expiresAt: 0, status: 1 };
    o.info?.(info);
    s.world.issuerInfo = new Map([[s.issuer.address, info]]);
    s.world.approvals = new Map([[CID, doc]]);
    const calls: string[] = [];
    const v = views(s.world) as any;
    if (o.key !== "absent") {
      v.getDidKey = async (a: string) => { calls.push(a); if (o.key === "throw") throw new Error("down"); return o.key === undefined ? keyOf(admin) : o.key; };
    }
    return { s, v: v as ChainViews, doc, hash, calls };
  };
  const go = async (a: ReturnType<typeof build>) => {
    const r = await verifyPayload(a.s.payload, a.v, NOW);
    return { r, c: r.checks.find((c) => c.name === NAME && c.vcId === a.s.vcs[0].id) };
  };
  const expect = async (label: string, a: ReturnType<typeof build>, passed: boolean | null, detail?: string | RegExp) => {
    const { r, c } = await go(a);
    const dOk = detail === undefined ? true : typeof detail === "string" ? c?.detail === detail : detail.test(c?.detail ?? "");
    check(`vc-moi: ${label} => passed=${passed}, advisory, nhom issuer`, !!c && c.passed === passed && c.advisory === true && c.group === "issuer" && dOk, JSON.stringify(c && { p: c.passed, d: c.detail }));
    check(`vc-moi: ${label} => ${passed === true ? "co" : "khong co"} trong issuerNameByAddress, overallValid=true`,
      (a.s.issuer.address in r.issuerNameByAddress) === (passed === true) && r.overallValid === true, JSON.stringify(r.issuerNameByAddress));
    return { r, c };
  };

  {
    const a = build({ legacy: true }); const { r, c } = await expect("hop le (khoa dung)", a, true, "Chứng thư phê duyệt khớp bản băm trên chuỗi: Trường Đại học Công nghệ (UET-01).");
    check("vc-moi: hop le => getDidKey goi dung 1 lan voi approvedBy", a.calls.length === 1 && a.calls[0] === admin.address, a.calls.join(","));
    check("vc-moi: hop le => issuerNameByAddress lay name (da trim) + code tu credentialSubject",
      JSON.stringify(r.issuerNameByAddress[a.s.issuer.address]) === JSON.stringify({ name: "Trường Đại học Công nghệ", code: "UET-01" }), JSON.stringify(r.issuerNameByAddress));
    const f = (l: string) => c?.facts?.find((x) => x.label === l)?.value;
    check("vc-moi: fact 'Thoi diem phe duyet' lay tu validFrom (khong co approvedAt)", f("Thời điểm phê duyệt") === "2026-12-05T01:02:03.000Z", String(f("Thời điểm phê duyệt")));
    check("vc-moi: facts Ten/Ma don vi + nguoi phe duyet", f("Tên đơn vị") === "Trường Đại học Công nghệ" && f("Mã đơn vị") === "UET-01" && f("Người phê duyệt (theo chuỗi)") === admin.address.toLowerCase());
    const withZeroX = build({ legacy: true, key: admin.publicKeyHex }); // khoá có tiền tố 0x
    check("vc-moi: khoa co tien to 0x van dat (hexToBytes chap nhan)", (await go(withZeroX)).c?.passed === true);
  }
  {
    const a = build({ legacy: true, key: "absent" }); const r = await expect("views khong co getDidKey", a, null, "Không lấy được khoá của người phê duyệt để kiểm chữ ký chứng thư.");
    check("vc-moi: thieu getDidKey => khong bao gio true, khong ghi ten", r.c?.passed !== true && Object.keys(r.r.issuerNameByAddress).length === 0);
  }
  await expect("getDidKey tra null", build({ legacy: true, key: null }), null, "Không lấy được khoá của người phê duyệt để kiểm chữ ký chứng thư.");
  await expect("getDidKey nem loi", build({ legacy: true, key: "throw" }), null, "Không lấy được khoá của người phê duyệt để kiểm chữ ký chứng thư.");
  await expect("khoa khac (cua nguoi khac, dia chi khong khop approvedBy)", build({ legacy: true, key: keyOf(mkWallet("issuer")) }), false, "Khoá ký chứng thư không thuộc người phê duyệt ghi trên chuỗi.");
  await expect("ky bang khoa khac (issuer = admin nhung proof ky boi nguoi khac)", build({ mutVc: (v) => {
    const evil = mkWallet("issuer"); const { proof: _p, ...rest } = v as any;
    return createProof({ ...rest }, { wallet: { ...evil, did: admin.did } as UnlockedWallet, purpose: "assertionMethod", created: "2026-12-05T01:02:03.000Z" });
  } }), false, /^Chữ ký chứng thư phê duyệt không hợp lệ \(.*Chữ ký không khớp.*\)\.$/);
  await expect("sua 1 byte name sau khi ky (bam chuoi tinh lai theo ban sua => chu ky tru)", build({ mutVc: (v) => { (v.credentialSubject as any).name = "Truong Dai hoc Cong nghe!"; return v; } }), false, /^Chữ ký chứng thư phê duyệt không hợp lệ/);
  {
    const a = build(); (a.s.world.approvals!.get(CID) as any).credentialSubject.name = "Truong gia mao";
    await expect("doc bi sua sau khi neo bam (bam lech)", a, false, "Chứng thư phê duyệt không khớp bản băm trên chuỗi (đã bị sửa).");
  }
  await expect("issuer != approvedBy", build({ approvedBy: mkWallet("issuer").address }), false, "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.");
  await expect("credentialSubject.address sai", build({ subject: (s) => s.other.address }), false, "Chứng thư phê duyệt không dành cho đơn vị cấp này.");
  await expect("thieu name", build({ mutVc: (v) => { delete (v.credentialSubject as any).name; return v; } }), false, "Chứng thư phê duyệt không ghi tên đơn vị.");
  await expect("type thieu VNUDelegationCredential", build({ mutVc: (v) => { v.type = ["VerifiableCredential"]; return v; } }), false, "Chứng thư phê duyệt không đúng loại.");
  // ---- 1a: chứng thư did:key tự chứng thực: không cần/không gọi getDidKey ----
  {
    const a = build(); const { r, c } = await expect("did:key hop le", a, true, "Chứng thư phê duyệt khớp bản băm trên chuỗi: Trường Đại học Công nghệ (UET-01).");
    check("did:key: hop le => getDidKey KHONG duoc goi (0 lan), ten/ma ghi vao issuerNameByAddress", a.calls.length === 0 && r.issuerNameByAddress[a.s.issuer.address]?.code === "UET-01", a.calls.join(","));
    check("did:key: verificationMethod cua chung thu la did:key (khong phai #key-1)", /^did:key:z6Mk/.test((a.doc.proof as any).verificationMethod));
  }
  {
    const t = build({ key: "throw" }); const r1 = await expect("did:key + getDidKey nem loi (khong anh huong)", t, true);
    check("did:key: getDidKey nem loi nhung khong bi goi", t.calls.length === 0 && r1.c?.passed === true);
    await expect("did:key + views khong co getDidKey", build({ key: "absent" }), true);
    await expect("did:key + getDidKey tra null", build({ key: null }), true);
    await expect("did:key + getDidKey tra khoa cua nguoi khac (bi bo qua, khoa lay tu proof)", build({ key: keyOf(mkWallet("issuer")) }), true);
  }
  {
    const b58 = (bytes: number[]): string => { // base58btc tu viet, doc lap voi src/lib
      const A58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
      let n = 0n; for (const b of bytes) n = n * 256n + BigInt(b);
      let o = ""; while (n > 0n) { o = A58[Number(n % 58n)]! + o; n /= 58n; }
      for (const b of bytes) { if (b === 0) o = "1" + o; else break; }
      return o;
    };
    const mb = (w: UnlockedWallet, pre = [0xed, 0x01]) => "z" + b58([...pre, ...Array.from(Buffer.from(keyOf(w), "hex"))]);
    const BAD = "Khoá trong chứng thư không hợp lệ.";
    const vmCase = (vm: string) => build({ mutVc: (v) => { (v.proof as any).verificationMethod = vm; return v; } });
    await expect("did:key sai multicodec", vmCase(`did:key:${mb(admin, [0xec, 0x01])}#${mb(admin, [0xec, 0x01])}`), false, BAD);
    await expect("did:key:A#B (A khac B)", vmCase(`did:key:${mb(admin)}#${mb(mkWallet("issuer"))}`), false, BAD);
    await expect("did:key khong phai base58", vmCase("did:key:z0OIl#z0OIl"), false, BAD);
    // khoá did:key hợp lệ của ví khác (evil), chữ ký đúng bằng evil, issuer = DID admin, chuỗi ghi approvedBy = admin ⇒ địa chỉ suy từ khoá ≠ approvedBy
    const evil = mkWallet("issuer");
    const forged = build({ mutVc: (v) => {
      const { proof: _p, ...rest } = v as any;
      return createProof({ ...rest }, { wallet: { ...evil, did: admin.did } as UnlockedWallet, purpose: "assertionMethod", created: "2026-12-05T01:02:03.000Z", vmDidKey: true });
    } });
    const f = await expect("did:key hop le cua vi khac (evil ky, approvedBy = vi that)", forged, false, "Khoá ký chứng thư không thuộc người phê duyệt ghi trên chuỗi.");
    check("did:key: ca gia mao khong goi getDidKey va khong ghi ten", forged.calls.length === 0 && Object.keys(f.r.issuerNameByAddress).length === 0);
    // evil ký trọn vẹn bằng did:key của chính nó, chuỗi ghi approvedBy = admin
    await expect("did:key: evil ky tron ven, approvedBy = admin", build({ signer: evil }), false, "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.");
  }
  {
    // dạng #key-1 vẫn cần getDidKey như cũ (đối chứng với did:key ở trên): đúng 1 lần gọi
    const a = build({ legacy: true });
    await go(a);
    check("#key-1: van goi getDidKey dung 1 lan (doi chung voi did:key = 0 lan)", a.calls.length === 1 && a.calls[0] === admin.address, a.calls.join(","));
  }
  {
    // dạng cũ (phẳng) không đổi: không gọi getDidKey, vẫn đạt, tên lấy từ doc phẳng
    const s = scenario();
    const doc: Record<string, unknown> = { type: "VNUDelegationCredential", name: "Khoa Cũ", code: "K-1", issuer: admin.did, issuerAddress: admin.address, subject: s.issuer.address, vcTypeMask: 25, expiresAt: 0, approvedAt: "2026-12-05T01:02:03.000Z" };
    s.world.issuerInfo = new Map([[s.issuer.address, { approvedBy: admin.address, vcTypeMask: 25, cid: CID, hash: sha3_256Hex(doc), expiresAt: 0, status: 1 }]]);
    s.world.approvals = new Map([[CID, doc]]);
    const calls: string[] = []; const v = { ...views(s.world), getDidKey: async (a: string) => (calls.push(a), null) } as ChainViews;
    const r = await verifyPayload(s.payload, v, NOW);
    const c = r.checks.find((x) => x.name === NAME && x.vcId === s.vcs[0].id);
    check("vc-cu: dang phang van dat, khong can getDidKey (khong goi), name/code dung, thoi diem tu approvedAt",
      c?.passed === true && calls.length === 0 && r.issuerNameByAddress[s.issuer.address]?.name === "Khoa Cũ" && c.facts?.find((f) => f.label === "Thời điểm phê duyệt")?.value === "2026-12-05T01:02:03.000Z", JSON.stringify(c));
  }
}


// ---------- Anh chup (verifier_view), cua so bat tin nhiem (trust_window), tam giu goc (root_hold), ke nhiem ----------
// ChainViews GIA co trang thai + dem loi goi. Ky vong ngu nghia lay tu dac ta (verify.ts chu thich) va tu duong cu cung trang thai.
async function snapshotSection() {
  const N_HELD = "Gốc Merkle không bị tạm ngưng", N_WIN = "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo", N_TRUST = "Đơn vị cấp còn được tin cậy";
  const MISSING = { missing: true as const };
  interface Opt {
    issuerSnap?: "ok" | "missing" | "null" | "empty-lists" | "absent"; batchSnap?: "ok" | "missing" | "null" | "absent";
    held?: { by: string; at: number; reason: number }; anchoredAt?: number;
    validAt?: boolean | "missing" | "null" | "absent" | "throw"; succ?: Record<string, string> | "missing" | "null" | "absent"; succFailAfter?: number;
    /** Goi gon (139.3): "ok" = dung theo trang thai gia (cung nguon voi anh chup), cac truong chong len bang bundleOver. */
    bundle?: "ok" | "missing" | "null" | "throw" | "absent"; bundleOver?: Record<string, unknown>; bundleWindow?: boolean;
  }
  const bitsOf = (w: World, issuer: string, key: "used" | "revoked" | "suspended", empty: boolean) => {
    const out = new Uint8Array(empty ? 0 : 16384);
    if (empty) return out;
    for (const [k, v] of w.bits) { const h = k.lastIndexOf("#"); if (k.slice(0, h) !== issuer || !v[key]) continue; const n = Number(k.slice(h + 1)); out[n >> 3] |= 0x80 >> (n & 7); }
    return out;
  };
  const counts: Record<string, number> = {};
  const argsOf: Record<string, unknown[][]> = {};
  const tally = <A extends unknown[], R>(name: string, f: (...a: A) => R) => (...a: A): R => { counts[name] = (counts[name] ?? 0) + 1; (argsOf[name] ??= []).push(a); return f(...a); };
  function mk(s: Scn, o: Opt = {}): ChainViews {
    const w = s.world;
    const base = views(w) as any;
    const v: any = {
      getRoot: tally("getRoot", base.getRoot), getRootIndices: tally("getRootIndices", base.getRootIndices), getStatusList: tally("getStatusList", base.getStatusList),
      hasActiveDid: tally("hasActiveDid", base.hasActiveDid), isActiveIssuer: tally("isActiveIssuer", base.isActiveIssuer),
    };
    const is = o.issuerSnap ?? "absent", bs = o.batchSnap ?? "absent";
    const issuerSnapOf = (a: string, e = false) => ({ didActive: w.activeDids.has(a), roleExists: true, active: w.activeIssuers.has(a), info: null,
      used: bitsOf(w, a, "used", e), revoked: bitsOf(w, a, "revoked", e), suspended: bitsOf(w, a, "suspended", e) });
    const batchSnapOf = (r: string) => {
      const x = w.roots.get(r);
      return { exists: !!x, issuer: x?.issuer ?? "0x0", vcType: x?.vcType ?? 0, count: (w.rootIndices.get(r) ?? []).length, anchoredAt: x ? (o.anchoredAt ?? 1_780_000_000) : 0,
        revoked: x?.revoked ?? false, revokedAt: 0, indices: [...(w.rootIndices.get(r) ?? [])],
        held: !!o.held, heldBy: o.held?.by ?? "0x0", heldAt: o.held?.at ?? 0, heldReason: o.held?.reason ?? 0 };
    };
    if (is !== "absent") v.getIssuerSnapshot = tally("getIssuerSnapshot", async (a: string) => {
      if (is === "missing") return MISSING; if (is === "null") return null;
      return issuerSnapOf(a, is === "empty-lists");
    });
    if (bs !== "absent") v.getBatchSnapshot = tally("getBatchSnapshot", async (r: string) => {
      if (bs === "missing") return MISSING; if (bs === "null") return null;
      const x = batchSnapOf(r); return { ...x, anchoredAt: o.anchoredAt ?? 1_780_000_000 };
    });
    const bu = o.bundle ?? "absent";
    if (bu !== "absent") v.getVerifyBundle = tally("getVerifyBundle", async (issuer: string, holder: string, root: string) => {
      if (bu === "missing") return MISSING; if (bu === "null") return null; if (bu === "throw") throw new Error("mang");
      const succ = o.succ && typeof o.succ === "object" ? (o.succ[issuer] ?? "") : "";
      const x = batchSnapOf(root);
      return { issuer: issuerSnapOf(issuer), batch: x, holderDidActive: w.activeDids.has(holder), validAtAnchor: o.bundleWindow ?? true,
        windowIndex: x.exists ? "0" : "18446744073709551615", successor: succ, ...(o.bundleOver ?? {}) };
    });
    if (o.validAt !== undefined && o.validAt !== "absent") v.issuerValidAt = tally("issuerValidAt", async (_a: string, _t: number) => {
      if (o.validAt === "missing") return MISSING; if (o.validAt === "null") return null; if (o.validAt === "throw") throw new Error("boom"); return o.validAt;
    });
    if (o.succ !== undefined && o.succ !== "absent") {
      let n = 0;
      v.getSuccessor = tally("getSuccessor", async (a: string) => {
        n++;
        if (o.succ === "missing") return MISSING; if (o.succ === "null") return null;
        if (o.succFailAfter !== undefined && n > o.succFailAfter) throw new Error("boom");
        return (o.succ as Record<string, string>)[a] ?? "";
      });
    }
    return v as ChainViews;
  }
  const reset = () => { for (const k of Object.keys(counts)) delete counts[k]; for (const k of Object.keys(argsOf)) delete argsOf[k]; };
  const addr = (n: number) => "0x" + n.toString(16).padStart(64, "0");
  const two = () => { const s = scenario(); s.world.bits.get(bitKey(s.issuer.address, 6))!.suspended = true; return s; };

  // S1: khong co phuong thuc moi == tat ca tra "missing": danh sach phep GIONG HET (khong them phep nao)
  {
    const a = two(), b = two();
    // hai kich ban khac khoa/UUID: so sanh theo chi so VC, bo qua chi tiet co dia chi/uuid
    const ra = await verifyPayload(a.payload, mk(a), NOW);
    const rb = await verifyPayload(b.payload, mk(b, { issuerSnap: "missing", batchSnap: "missing", validAt: "missing", succ: "missing" }), NOW);
    const shape = (r: ClientReport, s: Scn) => r.checks.map((c) => `${c.group}|${c.name}|${s.vcs.findIndex((v) => v.id === c.vcId)}|${c.passed}|${c.advisory ?? ""}|${c.code ?? ""}`).sort().join("\n");
    check("S1 khong co phuong thuc moi == moi phuong thuc tra missing: danh sach phep, passed, code GIONG HET", shape(ra, a) === shape(rb, b), shape(ra, a) + "\n---\n" + shape(rb, b));
    check("S1 danh sach phep cu KHONG chua phep cua so/tam giu", !ra.checks.some((c) => c.name === N_WIN || c.name === N_HELD));
    check("S1 missing: dung duong cu (getStatusList x3, getRoot 1, getRootIndices 1, isActiveIssuer 1)", ra.overallValid === rb.overallValid && ra.overallValid === false, `${ra.overallValid}/${rb.overallValid}`);
  }
  // S2: co anh chup == duong cu (cung trang thai), it loi goi hon
  {
    const a = two(), b = two();
    reset(); const ra = await verifyPayload(a.payload, mk(a), NOW); const legacy = { ...counts };
    reset(); const rb = await verifyPayload(b.payload, mk(b, { issuerSnap: "ok", batchSnap: "ok" }), NOW); const snapC = { ...counts };
    const fmt = (r: ClientReport, s: Scn) => r.checks.filter((c) => c.name !== N_HELD).map((c) => `${c.group}|${c.name}|${s.vcs.findIndex((v) => v.id === c.vcId)}|${c.passed}|${c.advisory ?? ""}|${c.code ?? ""}`).sort().join("\n");
    check("S2 cung trang thai: ket luan tung phep GIONG duong cu (tru phep tam giu moi)", fmt(ra, a) === fmt(rb, b), fmt(ra, a) + "\n---\n" + fmt(rb, b));
    check("S2 overallValid va statusByVcId giong duong cu", ra.overallValid === rb.overallValid && JSON.stringify(Object.values(ra.statusByVcId).map((x) => x.state)) === JSON.stringify(Object.values(rb.statusByVcId).map((x) => x.state)), `${ra.overallValid}/${rb.overallValid}`);
    const legacyN = ["getStatusList", "isActiveIssuer", "getRoot", "getRootIndices"].reduce((n, k) => n + (legacy[k] ?? 0), 0);
    const snapN = ["getStatusList", "isActiveIssuer", "getRoot", "getRootIndices"].reduce((n, k) => n + (snapC[k] ?? 0), 0);
    check("S2 duong cu: 3 + 1 + 1 + 1 = 6 loi goi le cho don vi/lo", legacyN === 6, JSON.stringify(legacy));
    check("S2 co anh chup: 0 loi goi le; getIssuerSnapshot 1, getBatchSnapshot 1 (dem)", snapN === 0 && snapC.getIssuerSnapshot === 1 && snapC.getBatchSnapshot === 1, JSON.stringify(snapC));
    check("S2 hasActiveDid chi con 1 lan (nguoi giu), truoc 2 (don vi cap + nguoi giu)", legacy.hasActiveDid === 2 && snapC.hasActiveDid === 1, `${legacy.hasActiveDid}/${snapC.hasActiveDid}`);
    check("S2 phep tam giu co mat, passed=true, khong code", rb.checks.some((c) => c.name === N_HELD && c.passed === true && c.code === undefined) && !ra.checks.some((c) => c.name === N_HELD));
    check("S2 nhan trang thai VC bi tam ngung (bit) van la 'Đang bị tạm ngưng'", rb.statusByVcId[b.vcs[1].id]?.label === "Đang bị tạm ngưng" && rb.statusByVcId[b.vcs[1].id]?.state === "suspended", JSON.stringify(rb.statusByVcId[b.vcs[1].id]));
  }
  // S3: anh chup chua co (missing) -> duong cu cho tung loai; getXSnapshot chi hoi 1 lan
  {
    for (const which of ["issuer", "batch"] as const) {
      const a = two(), b = two();
      reset(); const ra = await verifyPayload(a.payload, mk(a), NOW);
      reset(); const rb = await verifyPayload(b.payload, mk(b, which === "issuer" ? { issuerSnap: "missing" } : { batchSnap: "missing" }), NOW);
      const sh = (r: ClientReport, s: Scn) => r.checks.map((c) => `${c.group}|${c.name}|${s.vcs.findIndex((v) => v.id === c.vcId)}|${c.passed}`).sort().join("\n");
      check(`S3 snapshot ${which} = ChainMissing => cung danh sach phep va ket luan nhu duong cu`, sh(ra, a) === sh(rb, b) && ra.overallValid === rb.overallValid, sh(ra, a) + "\n---\n" + sh(rb, b));
      check(`S3 snapshot ${which} = ChainMissing => dung ham le tuong ung (getStatusList/isActiveIssuer hoac getRoot/getRootIndices)`,
        which === "issuer" ? counts.getStatusList === 3 && counts.isActiveIssuer === 1 && counts.getIssuerSnapshot === 1 : counts.getRoot === 1 && counts.getRootIndices === 1 && counts.getBatchSnapshot === 1, JSON.stringify(counts));
    }
  }
  // S4: snapshot null (chuoi khong tra loi) => phep phu thuoc chuoi null, KHONG BAO GIO dat, KHONG roi ve duong cu
  {
    const a = scenario(); reset();
    const r = await verifyPayload(a.payload, mk(a, { issuerSnap: "null", batchSnap: "ok" }), NOW);
    const st = r.checks.filter((c) => ["Chỉ số trạng thái hợp lệ", "Văn bằng chưa bị thu hồi", "Văn bằng không bị tạm ngưng"].includes(c.name));
    check("S4 snapshot don vi null => ba phep trang thai passed=null cho moi VC", st.length === 6 && st.every((c) => c.passed === null), JSON.stringify(st.map((c) => c.passed)));
    const tr = r.checks.filter((c) => c.name === N_TRUST);
    check("S4 snapshot don vi null => 'Đơn vị cấp còn được tin cậy' passed=null (advisory)", tr.length > 0 && tr.every((c) => c.passed === null && c.advisory === true), JSON.stringify(tr.map((c) => c.passed)));
    check("S4 snapshot don vi null => overallValid khong true; khong goi ham le getStatusList/isActiveIssuer", r.overallValid !== true && !counts.getStatusList && !counts.isActiveIssuer, `${r.overallValid} ${JSON.stringify(counts)}`);
    const b = scenario(); reset();
    const r2 = await verifyPayload(b.payload, mk(b, { issuerSnap: "ok", batchSnap: "null" }), NOW);
    const rootChecks = r2.checks.filter((c) => ["Gốc Merkle do đơn vị cấp neo trên chuỗi", "Gốc Merkle chưa bị thu hồi", N_HELD, "Chỉ số trạng thái hợp lệ"].includes(c.name));
    check("S4 snapshot lo null => phep goc/chi so/tam giu deu passed=null (khong dat)", rootChecks.length > 0 && rootChecks.every((c) => c.passed === null), JSON.stringify(rootChecks.map((c) => [c.name, c.passed])));
    check("S4 snapshot lo null => overallValid khong true; khong goi getRoot/getRootIndices", r2.overallValid !== true && !counts.getRoot && !counts.getRootIndices, `${r2.overallValid} ${JSON.stringify(counts)}`);
    const c = scenario();
    const r3 = await verifyPayload(c.payload, { ...mk(c, { issuerSnap: "ok", batchSnap: "ok" }), getIssuerSnapshot: async () => { throw new Error("mang"); } } as ChainViews, NOW);
    check("S4 snapshot nem loi => coi nhu khong tra loi (null), verifyPayload khong nem, overallValid khong true", r3.overallValid !== true && r3.checks.filter((x) => x.name === "Văn bằng chưa bị thu hồi").every((x) => x.passed === null), String(r3.overallValid));
  }
  // S5: dai bit trong snapshot khong phu chi so (rong) => null, khong dat
  {
    const a = scenario();
    const r = await verifyPayload(a.payload, mk(a, { issuerSnap: "empty-lists", batchSnap: "ok" }), NOW);
    const st = r.checks.filter((c) => ["Chỉ số trạng thái hợp lệ", "Văn bằng chưa bị thu hồi", "Văn bằng không bị tạm ngưng"].includes(c.name));
    check("S5 dai bit snapshot rong (khong phu chi so) => ba phep trang thai null, overallValid khong true", st.length === 6 && st.every((c) => c.passed === null) && r.overallValid !== true, JSON.stringify([st.map((c) => c.passed), r.overallValid]));
  }
  // S6: cua so bat tin nhiem (phep CHINH)
  {
    const winOf = (r: ClientReport) => r.checks.filter((c) => c.name === N_WIN);
    const a = scenario(); reset();
    const r = await verifyPayload(a.payload, mk(a, { batchSnap: "ok", anchoredAt: 1_780_000_123, validAt: false }), NOW);
    const w = winOf(r);
    check("S6 issuerValidAt=false => phep cua so passed=false, nhom issuer, code issuer-untrusted-window, KHONG advisory (moi VC)", w.length === 2 && w.every((c) => c.passed === false && c.group === "issuer" && c.code === "issuer-untrusted-window" && c.advisory !== true), JSON.stringify(w));
    check("S6 issuerValidAt duoc goi voi (don vi cap, thoi diem neo tu chuoi) = (issuer, 1780000123)", (argsOf.issuerValidAt ?? []).every((x) => x[0] === a.issuer.address && x[1] === 1_780_000_123) && (counts.issuerValidAt ?? 0) >= 1, JSON.stringify(argsOf.issuerValidAt));
    check("S6 overallValid=false", r.overallValid === false, String(r.overallValid));
    const sv = r.statusByVcId[a.vcs[0].id];
    check("S6 statusOf: state 'unauthorized', nhan 'Đơn vị cấp không được tin cậy khi cấp'", sv?.state === "unauthorized" && sv.label === "Đơn vị cấp không được tin cậy khi cấp", JSON.stringify(sv));
    // doi chung: loi 'issuer' khac khong co code nay => nhan cu
    const b = scenario(); b.world.roots.clear();
    const rb = await verifyPayload(b.payload, mk(b, { batchSnap: "ok", validAt: true }), NOW);
    check("S6 doi chung: don vi khong dung (goc khong ton tai) => nhan cu 'Không do đơn vị có quyền cấp'", rb.statusByVcId[b.vcs[0].id]?.label === "Không do đơn vị có quyền cấp", JSON.stringify(rb.statusByVcId[b.vcs[0].id]));
    const c = scenario();
    const rc = await verifyPayload(c.payload, mk(c, { batchSnap: "ok", validAt: true }), NOW);
    check("S6 issuerValidAt=true => phep cua so passed=true, khong code; overallValid=true", winOf(rc).length === 2 && winOf(rc).every((x) => x.passed === true && x.code === undefined) && rc.overallValid === true, `${rc.overallValid}`);
    const d = scenario();
    const rd = await verifyPayload(d.payload, mk(d, { batchSnap: "ok", validAt: "missing" }), NOW);
    check("S6 issuerValidAt=ChainMissing => KHONG co phep cua so, overallValid=true", winOf(rd).length === 0 && rd.overallValid === true, `${winOf(rd).length} ${rd.overallValid}`);
    const e = scenario();
    const re = await verifyPayload(e.payload, mk(e, { batchSnap: "ok", validAt: "null" }), NOW);
    check("S6 issuerValidAt=null => phep cua so passed=null, overallValid khong true (khong bao gio dat)", winOf(re).length === 2 && winOf(re).every((x) => x.passed === null) && re.overallValid !== true, `${re.overallValid}`);
    const f = scenario();
    const rf = await verifyPayload(f.payload, mk(f, { batchSnap: "ok", validAt: "throw" }), NOW);
    check("S6 issuerValidAt nem loi => passed=null (khong nem ra ngoai)", winOf(rf).every((x) => x.passed === null) && rf.overallValid !== true, `${rf.overallValid}`);
    const g = scenario();
    const rg = await verifyPayload(g.payload, mk(g, { batchSnap: "ok", anchoredAt: 0, validAt: false }), NOW);
    check("S6 thoi diem neo = 0 (khong co tu chuoi) => khong hoi cua so, khong them phep", winOf(rg).length === 0, JSON.stringify(winOf(rg).map((x) => x.passed)));
    const h = scenario();
    const rh = await verifyPayload(h.payload, mk(h, { validAt: false }), NOW);
    check("S6 khong co anchoredAt tu getRoot (duong cu) => khong hoi cua so", winOf(rh).length === 0 && rh.overallValid === true);
  }
  // S7: tam giu goc (phep CHINH)
  {
    const a = scenario();
    const r = await verifyPayload(a.payload, mk(a, { issuerSnap: "ok", batchSnap: "ok", held: { by: addr(0x99), at: 1_780_000_500, reason: 3 } }), NOW);
    const h = r.checks.filter((c) => c.name === N_HELD);
    check("S7 held => phep 'Gốc Merkle không bị tạm ngưng' passed=false, code root-held, nhom validity, khong advisory", h.length === 2 && h.every((c) => c.passed === false && c.code === "root-held" && c.group === "validity" && c.advisory !== true), JSON.stringify(h));
    check("S7 chi tiet co nhan ma ly do 3 = 'Chủ văn bằng yêu cầu'; fact 'Lý do' cung nhan", h.every((c) => /Chủ văn bằng yêu cầu/.test(c.detail) && c.facts?.some((f) => f.label === "Lý do" && f.value === "Chủ văn bằng yêu cầu")), JSON.stringify(h[0]));
    check("S7 facts: nguoi tam ngung = dia chi chuoi, co thoi diem", h[0]!.facts?.some((f) => f.label === "Người tạm ngưng (theo chuỗi)" && f.value === addr(0x99)) === true && h[0]!.facts?.some((f) => f.label === "Thời điểm tạm ngưng") === true, JSON.stringify(h[0]!.facts));
    check("S7 overallValid=false; statusOf suspended nhan 'Lô đang tạm ngưng'", r.overallValid === false && r.statusByVcId[a.vcs[0].id]?.state === "suspended" && r.statusByVcId[a.vcs[0].id]?.label === "Lô đang tạm ngưng", JSON.stringify(r.statusByVcId[a.vcs[0].id]));
    const b = scenario();
    const rb = await verifyPayload(b.payload, mk(b, { issuerSnap: "ok", batchSnap: "ok", held: { by: addr(1), at: 5, reason: 77 } }), NOW);
    check("S7 ma ly do la (77) => nhan 'Mã 77'", rb.checks.find((c) => c.name === N_HELD)?.detail.includes("Mã 77") === true);
    // uu tien: bit thu hoi cua VC van 'revoked' hon 'Lô đang tạm ngưng'
    const c = scenario(); c.world.bits.get(bitKey(c.issuer.address, 5))!.revoked = true;
    const rc = await verifyPayload(c.payload, mk(c, { issuerSnap: "ok", batchSnap: "ok", held: { by: addr(1), at: 5, reason: 1 } }), NOW);
    check("S7 uu tien: VC bi thu hoi (bit) + lo bi giu => trang thai 'revoked' (thu hoi truoc tam ngung)", rc.statusByVcId[c.vcs[0].id]?.state === "revoked" && rc.statusByVcId[c.vcs[1].id]?.label === "Lô đang tạm ngưng", JSON.stringify([rc.statusByVcId[c.vcs[0].id], rc.statusByVcId[c.vcs[1].id]]));
    // goc khong ton tai: khong them phep tam giu (da co phep khac bao)
    const d = scenario(); d.world.roots.clear();
    const rd = await verifyPayload(d.payload, mk(d, { issuerSnap: "ok", batchSnap: "ok", held: { by: addr(1), at: 5, reason: 1 } }), NOW);
    check("S7 goc khong ton tai tren chuoi => khong them phep tam giu; overallValid=false", !rd.checks.some((x) => x.name === N_HELD) && rd.overallValid === false);
  }
  // S8: ke nhiem (tham khao: chi them fact)
  {
    const factsOf = (r: ClientReport) => (r.checks.find((c) => c.name === N_TRUST)?.facts ?? []).map((f) => `${f.label}=${f.value}`);
    let a = scenario(); const me = a.issuer.address;
    reset(); let r = await verifyPayload(a.payload, mk(a, { succ: { [me]: addr(1), [addr(1)]: addr(2) } }), NOW);
    check("S8 chuoi 2 buoc => 2 fact: 'Đơn vị kế nhiệm'=1, 'Kế nhiệm tiếp theo'=2; goi dung 3 lan (2 co + 1 ket thuc)", JSON.stringify(factsOf(r)) === JSON.stringify([`Đơn vị kế nhiệm=${addr(1)}`, `Kế nhiệm tiếp theo=${addr(2)}`]) && counts.getSuccessor === 3, JSON.stringify([factsOf(r), counts]));
    check("S8 ke nhiem chi la thong tin: overallValid=true, phep van advisory", r.overallValid === true && r.checks.filter((c) => c.name === N_TRUST).every((c) => c.advisory === true));
    a = scenario(); reset();
    r = await verifyPayload(a.payload, mk(a, { succ: { [a.issuer.address]: addr(1), [addr(1)]: a.issuer.address } }), NOW);
    check("S8 vong (A -> 1 -> A) => dung: chi 1 fact; so lan goi huu han (2)", factsOf(r).length === 1 && counts.getSuccessor === 2, JSON.stringify([factsOf(r), counts]));
    a = scenario(); reset();
    r = await verifyPayload(a.payload, mk(a, { succ: { [a.issuer.address]: a.issuer.address } }), NOW);
    check("S8 tu tro chinh no => khong fact", factsOf(r).length === 0 && counts.getSuccessor === 1, JSON.stringify([factsOf(r), counts]));
    a = scenario(); reset();
    const longChain: Record<string, string> = { [a.issuer.address]: addr(1) }; for (let i = 1; i < 12; i++) longChain[addr(i)] = addr(i + 1);
    r = await verifyPayload(a.payload, mk(a, { succ: longChain }), NOW);
    check("S8 chuoi dai 12 => dung o 5 buoc: dung 5 fact (1..5), dung 5 loi goi", JSON.stringify(factsOf(r).map((x) => x.split("=")[1])) === JSON.stringify([1, 2, 3, 4, 5].map(addr)) && counts.getSuccessor === 5, JSON.stringify([factsOf(r).length, counts]));
    a = scenario(); reset();
    r = await verifyPayload(a.payload, mk(a, { succ: { [a.issuer.address]: addr(1), [addr(1)]: addr(2) }, succFailAfter: 1 }), NOW);
    check("S8 loi giua chuoi (buoc 2 nem) => giu phan da biet (1 fact), khong anh huong ket luan", factsOf(r).length === 1 && r.overallValid === true, JSON.stringify(factsOf(r)));
    a = scenario(); r = await verifyPayload(a.payload, mk(a, { succ: "null" }), NOW);
    check("S8 getSuccessor null o buoc dau => khong fact, overallValid khong doi (true)", factsOf(r).length === 0 && r.overallValid === true);
    a = scenario(); r = await verifyPayload(a.payload, mk(a, { succ: "missing" }), NOW);
    check("S8 getSuccessor ChainMissing => khong fact", factsOf(r).length === 0 && r.overallValid === true);
    a = scenario(); r = await verifyPayload(a.payload, mk(a, { succ: { [a.issuer.address]: "0x0" } }), NOW);
    check("S8 ke nhiem 0x0 => khong fact", factsOf(r).length === 0);
  }
  // ---------- B. goi gon get_verify_bundle (139.3): views gia DEM loi goi; ky vong tu dac ta + duong snapshot/cu cung trang thai ----------
  {
    const N_HOLDER = "DID người trình bày còn hoạt động";
    const SINGLES = ["getRoot", "getRootIndices", "getStatusList", "hasActiveDid", "isActiveIssuer", "getIssuerSnapshot", "getBatchSnapshot", "issuerValidAt", "getSuccessor"];
    const FULL: Opt = { issuerSnap: "ok", batchSnap: "ok", validAt: true, succ: {} };
    const shape = (r: ClientReport, s: Scn, skip: string[] = []) => r.checks.filter((c) => !skip.includes(c.name)).map((c) => `${c.group}|${c.name}|${s.vcs.findIndex((v) => v.id === c.vcId)}|${c.passed}|${c.advisory ?? ""}|${c.code ?? ""}`).sort().join("\n");
    const singleCalls = () => SINGLES.filter((k) => (counts[k] ?? 0) > 0).map((k) => `${k}=${counts[k]}`).join(",");

    // B1: bundle hop le => 0 loi goi view le; ket luan == duong snapshot cung trang thai
    {
      const a = two(), b = two();
      reset(); const ra = await verifyPayload(a.payload, mk(a, { ...FULL, bundle: "ok" }), NOW); const cB = { ...counts }; const argB = [...(argsOf.getVerifyBundle ?? [])];
      reset(); const rb = await verifyPayload(b.payload, mk(b, FULL), NOW); const cS = { ...counts };
      check("B1 bundle hop le: getVerifyBundle dung 1 lan (2 van bang cung lo), 0 loi goi view le", cB.getVerifyBundle === 1 && SINGLES.every((k) => !cB[k]), JSON.stringify(cB));
      check("B1 doi so bundle = (don vi cap, dia chi nguoi giu, goc Merkle cua bang chung)", argB.length === 1 && argB[0]![0] === a.issuer.address && argB[0]![1] === a.holder.address && argB[0]![2] === a.evidence[0].merkleRoot, JSON.stringify(argB));
      check("B1 doi chung: khong bundle (cung views) thi dung snapshot: getIssuerSnapshot 1 + getBatchSnapshot 1 + hasActiveDid 1 + issuerValidAt >=1 + getSuccessor >=1", cS.getIssuerSnapshot === 1 && cS.getBatchSnapshot === 1 && cS.hasActiveDid === 1 && (cS.issuerValidAt ?? 0) >= 1 && (cS.getSuccessor ?? 0) >= 1, JSON.stringify(cS));
      check("B1 ket luan tung phep + overallValid + trang thai VC == duong snapshot cung trang thai", shape(ra, a) === shape(rb, b) && ra.overallValid === rb.overallValid
        && JSON.stringify(Object.values(ra.statusByVcId).map((x) => x.state)) === JSON.stringify(Object.values(rb.statusByVcId).map((x) => x.state)), shape(ra, a) + "\n---\n" + shape(rb, b));
      check("B1 VC [1] bi tam ngung (bit) => 'Đang bị tạm ngưng'; VC [0] hop le", ra.statusByVcId[a.vcs[1].id]?.label === "Đang bị tạm ngưng" && ra.statusByVcId[a.vcs[0].id]?.state === "valid", JSON.stringify(Object.values(ra.statusByVcId)));
      check("B1 phep tam giu + phep cua so co mat va dat (tu bundle)", ra.checks.some((c) => c.name === N_HELD && c.passed === true) && ra.checks.some((c) => c.name === N_WIN && c.passed === true));
    }
    // B2: bundle null / nem loi => moi gia tri phu thuoc chuoi null, KHONG roi ve duong khac, khong bao gio dat
    for (const mode of ["null", "throw"] as const) {
      const a = scenario(); reset();
      const r = await verifyPayload(a.payload, mk(a, { ...FULL, bundle: mode }), NOW);
      const dep = r.checks.filter((c) => ["Chỉ số trạng thái hợp lệ", "Văn bằng chưa bị thu hồi", "Văn bằng không bị tạm ngưng", "Gốc Merkle do đơn vị cấp neo trên chuỗi", "Gốc Merkle chưa bị thu hồi", N_HELD, N_HOLDER].includes(c.name));
      check(`B2 bundle ${mode} => cac phep trang thai/goc/tam giu/DID nguoi trinh bay passed=null`, dep.length >= 7 && dep.every((c) => c.passed === null), JSON.stringify(dep.map((c) => [c.name, c.passed])));
      check(`B2 bundle ${mode} => overallValid khong true; phep 'còn được tin cậy' null (advisory); khong goi view le nao (khong roi ve snapshot/cu)`,
        r.overallValid !== true && r.checks.filter((c) => c.name === N_TRUST).every((c) => c.passed === null && c.advisory === true) && singleCalls() === "", `${r.overallValid} ${singleCalls()}`);
      check(`B2 bundle ${mode} => khong co phep cua so (khong co thoi diem neo)`, !r.checks.some((c) => c.name === N_WIN), JSON.stringify(r.checks.filter((c) => c.name === N_WIN).map((c) => c.passed)));
    }
    // B3: ChainMissing => snapshot (dem) => (snapshot cung ChainMissing) => duong cu
    {
      const a = two(), b = two(), c = two();
      reset(); const rs = await verifyPayload(a.payload, mk(a, { ...FULL, bundle: "missing" }), NOW); const c1 = { ...counts };
      reset(); const rr = await verifyPayload(b.payload, mk(b, FULL), NOW);
      check("B3 bundle=ChainMissing => dung snapshot: getVerifyBundle 1, getIssuerSnapshot 1, getBatchSnapshot 1, 0 view le cu", c1.getVerifyBundle === 1 && c1.getIssuerSnapshot === 1 && c1.getBatchSnapshot === 1 && !c1.getStatusList && !c1.isActiveIssuer && !c1.getRoot && !c1.getRootIndices, JSON.stringify(c1));
      check("B3 ket luan == snapshot khong bundle", shape(rs, a) === shape(rr, b) && rs.overallValid === rr.overallValid, shape(rs, a) + "\n---\n" + shape(rr, b));
      reset(); const rl = await verifyPayload(c.payload, mk(c, { bundle: "missing", issuerSnap: "missing", batchSnap: "missing" }), NOW); const c2 = { ...counts };
      const d = two(); const rleg = await verifyPayload(d.payload, mk(d), NOW);
      check("B3 bundle + snapshot deu ChainMissing => duong cu: getStatusList 3, isActiveIssuer 1, getRoot 1, getRootIndices 1; moi ham moi chi hoi 1 lan", c2.getStatusList === 3 && c2.isActiveIssuer === 1 && c2.getRoot === 1 && c2.getRootIndices === 1 && c2.getVerifyBundle === 1 && c2.getIssuerSnapshot === 1 && c2.getBatchSnapshot === 1, JSON.stringify(c2));
      check("B3 duong cu == ket luan khi khong co ham moi nao (cung danh sach phep, passed)", shape(rl, c) === shape(rleg, d) && rl.overallValid === rleg.overallValid, shape(rl, c) + "\n---\n" + shape(rleg, d));
    }
    // B4: validAtAnchor=false => phep cua so khong dat, KHONG goi issuerValidAt
    {
      const a = scenario(); reset();
      const r = await verifyPayload(a.payload, mk(a, { ...FULL, bundle: "ok", bundleWindow: false }), NOW);
      const w = r.checks.filter((c) => c.name === N_WIN);
      check("B4 validAtAnchor=false => phep cua so passed=false moi VC, nhom issuer, code issuer-untrusted-window, khong advisory; issuerValidAt khong duoc goi", w.length === 2 && w.every((c) => c.passed === false && c.group === "issuer" && c.code === "issuer-untrusted-window" && c.advisory !== true) && !counts.issuerValidAt, JSON.stringify([w, counts]));
      check("B4 statusOf 'unauthorized' nhan 'Đơn vị cấp không được tin cậy khi cấp'; overallValid=false", r.statusByVcId[a.vcs[0].id]?.state === "unauthorized" && r.statusByVcId[a.vcs[0].id]?.label === "Đơn vị cấp không được tin cậy khi cấp" && r.overallValid === false, JSON.stringify(r.statusByVcId[a.vcs[0].id]));
    }
    // B5: goc chua neo => khong co phep cua so (du valid_at_anchor=false: bundle khong dung khi chua neo), khong goi issuerValidAt
    {
      const a = scenario(); a.world.roots.clear(); reset();
      const r = await verifyPayload(a.payload, mk(a, { ...FULL, bundle: "ok", bundleWindow: false }), NOW);
      check("B5 goc chua neo (batch.exists=false, anchoredAt=0) => KHONG co phep cua so, issuerValidAt khong goi, overallValid=false", !r.checks.some((c) => c.name === N_WIN) && !counts.issuerValidAt && r.overallValid === false, JSON.stringify(r.checks.filter((c) => c.name === N_WIN)));
      const b = scenario(); reset();
      const rb = await verifyPayload(b.payload, mk(b, { ...FULL, bundle: "ok", bundleWindow: false, bundleOver: { batch: { ...{ exists: true, issuer: b.issuer.address, vcType: 1, count: 2, revoked: false, revokedAt: 0, indices: [5, 6], held: false, heldBy: "0x0", heldAt: 0, heldReason: 0 }, anchoredAt: 0 } } }), NOW);
      check("B5 goc ton tai nhung anchoredAt=0 => khong co phep cua so (khong co thoi diem neo)", !rb.checks.some((c) => c.name === N_WIN) && !counts.issuerValidAt, JSON.stringify(rb.checks.filter((c) => c.name === N_WIN)));
    }
    // B6: holderDidActive=false trong khi didActive cua don vi = true => phep DID nguoi trinh bay khong dat
    {
      const a = scenario(); a.world.activeDids.delete(a.holder.address); reset();
      const r = await verifyPayload(a.payload, mk(a, { ...FULL, bundle: "ok" }), NOW);
      const h = r.checks.find((c) => c.name === N_HOLDER);
      check("B6 holderDidActive=false (don vi didActive=true) => 'DID người trình bày còn hoạt động' passed=false; overallValid=false", h?.passed === false && r.overallValid === false, JSON.stringify(h));
      const iss = r.checks.filter((c) => c.group === "issuer" && c.scope !== undefined && c.passed === false);
      check("B6 doi chung: don vi cap didActive=true => khong phep nhom 'issuer' nao false", iss.length === 0, JSON.stringify(iss.map((c) => c.name)));
      const bb = scenario(); bb.world.activeDids.delete(bb.issuer.address);
      const rb = await verifyPayload(bb.payload, mk(bb, { ...FULL, bundle: "ok" }), NOW);
      check("B6 nguoc lai: don vi didActive=false, nguoi giu true => phep DID nguoi trinh bay van dat", rb.checks.find((c) => c.name === N_HOLDER)?.passed === true, JSON.stringify(rb.checks.find((c) => c.name === N_HOLDER)));
    }
    // B7: ke nhiem 2 buoc: buoc dau tu bundle; chi cac buoc sau goi getSuccessor
    {
      const a = scenario(); const me = a.issuer.address; reset();
      const r = await verifyPayload(a.payload, mk(a, { ...FULL, bundle: "ok", succ: { [me]: addr(1), [addr(1)]: addr(2) } }), NOW);
      const facts = (r.checks.find((c) => c.name === N_TRUST)?.facts ?? []).map((f) => `${f.label}=${f.value}`);
      check("B7 chuoi 2 buoc qua bundle => 2 fact (kế nhiệm = 1, tiếp theo = 2)", JSON.stringify(facts) === JSON.stringify([`Đơn vị kế nhiệm=${addr(1)}`, `Kế nhiệm tiếp theo=${addr(2)}`]), JSON.stringify(facts));
      check("B7 getSuccessor chi goi cho (1) va (2): 2 lan, khong goi cho don vi cap (buoc dau lay tu bundle; snapshot can 3 lan)", counts.getSuccessor === 2 && (argsOf.getSuccessor ?? []).map((x) => x[0]).join() === [addr(1), addr(2)].join(), JSON.stringify([counts, argsOf.getSuccessor]));
      check("B7 ke nhiem chi la thong tin: overallValid=true", r.overallValid === true);
      const b = scenario(); reset();
      const rb = await verifyPayload(b.payload, mk(b, { ...FULL, bundle: "ok" }), NOW);
      check("B7 bundle successor rong => khong fact, khong goi getSuccessor", (rb.checks.find((c) => c.name === N_TRUST)?.facts ?? []).length === 0 && !counts.getSuccessor, JSON.stringify(counts));
    }
    // B8: hai VC khac don vi cung lo: moi (don vi, goc) co bundle rieng, du lieu don vi nay khong de len don vi kia
    {
      const a = scenario(); a.world.activeDids.add(a.other.address); a.world.activeIssuers.add(a.other.address);
      a.payload.evidence[1] = { ...a.payload.evidence[1], issuerAddress: a.other.address, issuerPublicKeyHex: a.other.publicKeyHex };
      reset();
      const r = await verifyPayload(a.payload, mk(a, { ...FULL, bundle: "ok" }), NOW);
      const iss = (argsOf.getVerifyBundle ?? []).map((x) => x[0] as string).sort();
      check("B8 hai VC khac don vi cung lo => 2 loi goi bundle, moi don vi 1 lan; 0 view le", JSON.stringify(iss) === JSON.stringify([a.issuer.address, a.other.address].sort()) && singleCalls() === "", JSON.stringify([iss, counts]));
      const u0 = r.checks.find((c) => c.vcId === a.vcs[0].id && c.name === "Chỉ số trạng thái hợp lệ"), u1 = r.checks.find((c) => c.vcId === a.vcs[1].id && c.name === "Chỉ số trạng thái hợp lệ");
      check("B8 VC[0] (don vi A co bit 'da cap') dat; VC[1] (don vi khac, khong co bit) khong dat: du lieu bundle cua tung don vi khong de len nhau", u0?.passed === true && u1?.passed === false, JSON.stringify([u0?.passed, u1?.passed]));
    }
    // B9: dia chi / goc sai dang => khong goi bundle
    {
      const a = scenario(); a.payload.evidence = a.payload.evidence.map((e: any) => ({ ...e, issuerAddress: "0xzz12" })); reset();
      await verifyPayload(a.payload, mk(a, { ...FULL, bundle: "ok" }), NOW);
      check("B9 dia chi don vi sai dang => khong goi getVerifyBundle", !counts.getVerifyBundle, JSON.stringify(counts));
      const b = scenario(); b.payload.evidence = b.payload.evidence.map((e: any) => ({ ...e, merkleRoot: "xyz" + e.merkleRoot.slice(3) })); reset();
      await verifyPayload(b.payload, mk(b, { ...FULL, bundle: "ok" }), NOW);
      check("B9 goc Merkle sai dang => khong goi getVerifyBundle", !counts.getVerifyBundle, JSON.stringify(counts));
      const c = scenario(); c.payload.vp.holder = "did:vnu:khong-phai-dia-chi"; reset();
      await verifyPayload(c.payload, mk(c, { ...FULL, bundle: "ok" }), NOW);
      check("B9 DID nguoi giu khong rut duoc dia chi => khong goi getVerifyBundle", !counts.getVerifyBundle, JSON.stringify(counts));
    }
    // B10 (139.4): thu hoi + lo tam ngung => 'Đã bị thu hồi' (thu hoi uu tien, khong phu thuoc thu tu phep)
    {
      const mkc = (name: string, passed: boolean | null, code?: string, group: any = "validity"): any => ({ group, name, passed, detail: "x", code, scope: "vc" });
      const rev = mkc("Văn bằng chưa bị thu hồi", false), held = mkc(N_HELD, false, "root-held"), root = mkc("Gốc Merkle chưa bị thu hồi", false);
      check("B10 statusOf: [thu hoi VC, lo tam ngung] => revoked 'Đã bị thu hồi'", statusOf([rev, held], []).state === "revoked" && statusOf([rev, held], []).label === "Đã bị thu hồi");
      check("B10 statusOf: [lo tam ngung, thu hoi VC] (thu tu dao) => van revoked", statusOf([held, rev], []).state === "revoked");
      check("B10 statusOf: goc bi thu hoi + lo tam ngung => revoked", statusOf([held, root], []).label === "Đã bị thu hồi");
      check("B10 doi chung: chi lo tam ngung => 'Lô đang tạm ngưng' (suspended)", statusOf([held], []).state === "suspended" && statusOf([held], []).label === "Lô đang tạm ngưng");
      check("B10 doi chung: bit tam ngung VC + lo tam ngung => 'Đang bị tạm ngưng'", statusOf([held, mkc("Văn bằng không bị tạm ngưng", false)], []).label === "Đang bị tạm ngưng");
      const a = scenario(); a.world.bits.get(bitKey(a.issuer.address, 5))!.revoked = true;
      const r = await verifyPayload(a.payload, mk(a, { ...FULL, bundle: "ok", held: { by: addr(9), at: 1_780_000_500, reason: 1 } }), NOW);
      check("B10 qua verifyPayload+bundle: VC[0] thu hoi (bit) trong lo bi giu => 'Đã bị thu hồi'; VC[1] => 'Lô đang tạm ngưng'", r.statusByVcId[a.vcs[0].id]?.label === "Đã bị thu hồi" && r.statusByVcId[a.vcs[1].id]?.label === "Lô đang tạm ngưng", JSON.stringify(Object.values(r.statusByVcId)));
      const b = scenario(); b.world.roots.set(b.evidence[0].merkleRoot, { exists: true, issuer: b.issuer.address, vcType: 1, revoked: true });
      const rb = await verifyPayload(b.payload, mk(b, { ...FULL, bundle: "ok", held: { by: addr(9), at: 1_780_000_500, reason: 1 } }), NOW);
      check("B10 qua verifyPayload+bundle: goc bi thu hoi + lo bi giu => 'Đã bị thu hồi' cho moi VC", Object.values(rb.statusByVcId).every((x) => x.label === "Đã bị thu hồi"), JSON.stringify(Object.values(rb.statusByVcId)));
    }
  }
}

main().then(diSection).then(saltSection).then(audienceSection).then(approvalVcSection).then(snapshotSection).then(finish).catch((e) => { console.log("LOI  ngoai le:", e?.message ?? e); fail++; finish(); });
