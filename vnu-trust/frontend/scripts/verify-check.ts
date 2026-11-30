// Kiem dac ta GD2 (docs/DESIGN_HOLDER_CUSTODY.md Phu luc C, muc C1, C2, C5): src/lib/verify.ts.
//   ../backend/node_modules/.bin/tsx scripts/verify-check.ts
// verifyPayload chay tren du lieu THAT (chu ky ed25519 that, cay Merkle that, VC dung cau truc vcBuild.buildCredential)
// va ChainViews GIA CO TRANG THAI (bai hoc #32): ban do goc, bit trang thai, tap DID active, tap issuer active.
// Gia tri vcType lay tu constants.move: 1 cu nhan / 2 thac si / 4 tien si (degree), 8 bang diem, 16 chung chi vi mo.
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import { verifyPayload, type ChainViews, type ClientReport, type CheckGroup } from "../src/lib/verify";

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
  nullFor: Set<"getRoot" | "getStatus" | "hasActiveDid" | "isActiveIssuer">; // "getStatus" = getStatusList tra null (ten giu de kich ban khong doi)
}
const bitKey = (issuer: string, idx: number) => `${issuer}#${idx}`;
function views(w: World): ChainViews {
  return {
    getRoot: async (r) => (w.nullFor.has("getRoot") ? null : w.roots.get(r) ?? { exists: false, issuer: "0x0", vcType: 0, revoked: false }),
    // Giao dien ChainViews doi theo dac ta 75: doc CA dai bit (16384 byte, bit BSL: chi so i = byte i>>3, mask 0x80>>(i&7))
    // thay vi get_status tung chi so. Chi doi cach mock cung cap du lieu; ky vong ngu nghia cua cac ca KHONG doi.
    getStatusList: async (i, purpose) => {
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
  };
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

function scenario(): Scn {
  const issuer = mkWallet("issuer"), holder = mkWallet("holder"), other = mkWallet("issuer");
  const vcs = [buildVc(issuer, holder.did, 5), buildVc(issuer, holder.did, 6)];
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
    bits: new Map(vcs.map((_, i) => [bitKey(issuer.address, 5 + i), { used: true, revoked: false, suspended: false }])),
    activeDids: new Set([issuer.address, holder.address]),
    activeIssuers: new Set([issuer.address]),
    nullFor: new Set(),
  };
  return { payload, world, issuer, holder, vcs, evidence, other };
}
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
  await expectBad("DID issuer khong active", ["issuer"], (s) => { s.world.activeDids.delete(s.issuer.address); });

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
    s.world.roots.set(root, { exists: true, issuer: s.issuer.address, vcType: 1, revoked: false });
    resign(s);
  });
  const rebuildWith = (s: Scn, extra: Record<string, unknown>) => {
    const vc = buildVc(s.issuer, s.holder.did, 5, extra); (vc as any).id = s.vcs[0].id;
    const { root, proofs } = buildTree([leafOf(sha3_256Hex(vc)), leafOf(sha3_256Hex(s.vcs[1]))]);
    s.payload.vp.verifiableCredential[0] = vc;
    for (let i = 0; i < 2; i++) { s.payload.evidence[i].merkleRoot = root; s.payload.evidence[i].merkleProof = proofs[i]; }
    s.payload.evidence[0].proofValue = signMessage(s.issuer, canonicalize(vc));
    s.world.roots.set(root, { exists: true, issuer: s.issuer.address, vcType: 1, revoked: false });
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
    s.world.roots.set(root, { exists: true, issuer: s.issuer.address, vcType: 1, revoked: false });
    s.payload.holderProof = signMessage(s.issuer, canonicalize(s.payload.vp));
  });
  await expectBad("DID holder khong active", ["validity"], (s) => { s.world.activeDids.delete(s.holder.address); });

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
      check("isActiveIssuer=null => phep advisory passed=null, khong coi la dat", r.checks.some((c) => c.advisory && c.passed === null) && !r.checks.some((c) => c.advisory && c.passed === true));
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
}

main().then(finish).catch((e) => { console.log("LOI  ngoai le:", e?.message ?? e); fail++; finish(); });
