/**
 * Thí nghiệm phía máy khách cho khoá luận (gói v2) — chạy CHÍNH mã giao diện (src/lib/*), không cần dịch vụ.
 *
 *   cd frontend && OUT_DIR=… ../tests/node_modules/.bin/tsx tools/eval-client.mts
 *
 * A. Chi phí mật mã: PBKDF2 600.000 vòng (WebCrypto), Ed25519, niêm phong/mở phong bì (ECIES 2 người nhận),
 *    cất/đọc két, mã hoá/giải mã bản trình bày.
 * M. Cây Merkle: dựng cây N lá, độ dài và thời gian kiểm bằng chứng.
 * V. Xác minh trong trình duyệt (verify.ts) theo số văn bằng k: thời gian tính toán (chuỗi trả lời tức thì),
 *    số lời gọi view, và thời gian ước lượng khi mỗi lời gọi view mất ĐÚNG độ trễ đo được trên testnet.
 * H. Ma trận giả mạo: 15 lớp tấn công × REPS biến thể ngẫu nhiên trên verifyPayload, ghi nhóm nào phát hiện.
 * B. Máy xác nhận: băm nội dung không muối. Kẻ tấn công biết mẫu văn bằng + vcId, dò điểm/năm/xếp loại,
 *    đối chiếu với thứ có trên chuỗi: (v1) băm từng văn bằng; (v2) gốc Merkle lô N.
 * S. Danh sách bit trạng thái: kích thước encodedList (gzip) theo tỉ lệ thu hồi và cách chọn chỉ số.
 */
import { ed25519 } from "@noble/curves/ed25519";
import { gzipSync } from "node:zlib";
import { writeFileSync, mkdirSync } from "node:fs";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, verifySignature, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf, verifyProof } from "../src/lib/merkle";
import { createProof, stripProof, verifyProof as verifyDI } from "../src/lib/dataIntegrity";
import { verifyPayload, type BatchStatus, type ChainViews, type ClientReport } from "../src/lib/verify";
import { sealForInbox, decryptCredential, encryptShare, decryptShare } from "../src/lib/vcCrypto";
import { openVault, memoryVaultStore } from "../src/lib/vault";
import { vcIdHash as vcIdHashOf } from "../src/lib/vcid";

const OUT = process.env.OUT_DIR ?? ".";
const REPS = Number(process.env.REPS ?? 30);
const VIEW_MS = Number(process.env.VIEW_MS ?? 250); // p50 đo trên testnet (chain-sim.json)
mkdirSync(OUT, { recursive: true });

const now = () => performance.now();
const q = (xs: number[], p: number) => { const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * (s.length - 1) + 0.5))]!; };
const stat = (xs: number[]) => ({ n: xs.length, p50: q(xs, 0.5), p95: q(xs, 0.95), min: Math.min(...xs), max: Math.max(...xs) });
async function bench(n: number, fn: () => unknown | Promise<unknown>, warm = 3) {
  for (let i = 0; i < warm; i++) await fn();
  const xs: number[] = [];
  for (let i = 0; i < n; i++) { const t = now(); await fn(); xs.push(now() - t); }
  return stat(xs);
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function mkWallet(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();
function buildVc(issuer: UnlockedWallet, holderDid: string, idx: number, subject: Record<string, unknown> = {}) {
  const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
  const entry = (p: string) => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
    id: `urn:uuid:${crypto.randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
    validFrom: iso(NOW - 86_400_000),
    credentialSubject: { id: holderDid, "vnu:fullName": "Nguyen Van A", "vnu:birthDate": "2004-05-17", "vnu:degree": "Cu nhan Khoa hoc May tinh", "vnu:classification": "Gioi", "vnu:graduationYear": 2026, ...subject },
    credentialStatus: [entry("revocation"), entry("suspension")],
  };
}

// ============================================================== A
console.log("== A. Chi phí mật mã");
const A: Record<string, unknown> = {};
{
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const pass = new TextEncoder().encode("mat-khau-du-manh-2026");
  A.pbkdf2_600k = await bench(10, async () => {
    const base = await crypto.subtle.importKey("raw", pass, "PBKDF2", false, ["deriveKey"]);
    await crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 600_000, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  }, 1);
  const issuer = mkWallet("issuer"), holder = mkWallet("holder");
  const vc = buildVc(issuer, holder.did, 7);
  const msg = canonicalize(vc);
  // Ký/kiểm đo trên đường Data Integrity eddsa-jcs-2022 (JCS ×2 + SHA-256 ×2 + Ed25519 trên 64 byte), đúng thứ giao diện
  // dùng khi cấp/kiểm; số cũ (Ed25519 trên chuỗi tuần tự hoá) giữ ở *_raw để so sánh. Tên ed25519_sign/verify ĐỔI NGHĨA.
  const svc = createProof(vc, { wallet: issuer, purpose: "assertionMethod", created: (vc as any).validFrom });
  const sig = (svc.proof as any).proofValue as string;
  A.ed25519_sign = await bench(300, () => createProof(vc, { wallet: issuer, purpose: "assertionMethod", created: (vc as any).validFrom }));
  A.ed25519_verify = await bench(300, () => verifyDI(svc, issuer.publicKeyHex, { purpose: "assertionMethod", controllerDid: issuer.did }));
  const sigRaw = signMessage(issuer, msg);
  A.ed25519_sign_raw = await bench(300, () => signMessage(issuer, msg));
  A.ed25519_verify_raw = await bench(300, () => verifySignature(issuer.publicKeyHex, msg, sigRaw));
  A.sha3_canonical = await bench(300, () => sha3_256Hex(vc)); // contentHash: trên VC CHƯA proof
  const vcIdHash = vcIdHashOf((vc as any).id);
  const to = [{ address: holder.address, role: "holder" as const, ed25519PubHex: holder.publicKeyHex }, { address: issuer.address, role: "issuer" as const, ed25519PubHex: issuer.publicKeyHex }];
  // Phong bì niêm phong VC ĐÃ kèm proof (như buildCredential): envelope_* đo trên bản có proof.
  const sealed = await sealForInbox(svc, vcIdHash, to);
  A.envelope_seal = await bench(200, () => sealForInbox(svc, vcIdHash, to));
  const hw = { address: holder.address, privateKey: holder.keyPair.privateKey };
  A.envelope_open = await bench(200, () => decryptCredential(sealed.envelope, hw));
  A.envelope_bytes = JSON.stringify(sealed.envelope).length;
  A.vc_bytes = canonicalize(svc).length; // VC đã kèm proof (ĐỔI NGHĨA so với số cũ)
  A.vc_bytes_noproof = msg.length; // = số vc_bytes cũ, để so sánh
  const vault = openVault({ address: holder.address, did: holder.did, publicKeyHex: holder.publicKeyHex, keyPair: { privateKey: holder.keyPair.privateKey } }, memoryVaultStore());
  const leaf = leafOf(sha3_256Hex(vc));
  const meta = { issuerAddress: issuer.address, issuerDid: issuer.did, holderDid: holder.did, holderAddress: null, vcType: 1, issuedAt: iso(NOW), expiresAt: null, statusIndex: 7, merkleRoot: leaf, merkleProof: [], contentHash: sha3_256Hex(vc), proofValue: sig, anchorTxHash: null };
  A.vault_put = await bench(100, () => vault.put("holder", (vc as any).id, sealed.envelope, meta));
  A.vault_get = await bench(200, () => vault.get("holder", (vc as any).id));
  const vp = { type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: [svc] };
  const sh = await encryptShare(vp);
  A.share_encrypt = await bench(200, () => encryptShare(vp));
  A.share_decrypt = await bench(200, () => decryptShare(sh.blob, sh.key));
  for (const [k, v] of Object.entries(A)) console.log(`  ${k.padEnd(16)} ${typeof v === "number" ? v + " B" : `p50 ${(v as any).p50.toFixed(3)} ms  p95 ${(v as any).p95.toFixed(3)} ms`}`);
}

// ============================================================== M
console.log("== M. Cây Merkle");
const M: any[] = [];
for (const n of [1, 2, 4, 8, 16, 32, 64, 128, 256, 1024, 4096]) {
  const leaves = Array.from({ length: n }, () => leafOf("0x" + Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex")));
  const reps = n >= 1024 ? 10 : 50;
  const build = await bench(reps, () => buildTree(leaves), 1);
  const { root, proofs } = buildTree(leaves);
  const pick = Math.floor(n / 2);
  const ver = await bench(200, () => verifyProof(leaves[pick]!, proofs[pick]!, root));
  M.push({ n, buildMs: build, verifyMs: ver, proofLen: proofs[pick]!.length, proofBytes: proofs[pick]!.length * 32 });
  console.log(`  N=${String(n).padStart(4)}  dựng p50 ${build.p50.toFixed(2)} ms  bằng chứng ${proofs[pick]!.length} nút, kiểm p50 ${ver.p50.toFixed(3)} ms`);
}

// ============================================================== thế giới chuỗi giả có trạng thái
type Bits = { used: boolean; revoked: boolean; suspended: boolean };
interface World { roots: Map<string, { exists: boolean; issuer: string; vcType: number; revoked: boolean; indices?: number[] }>; bits: Map<string, Bits>; activeDids: Set<string>; activeIssuers: Set<string> }
const bk = (i: string, n: number) => `${i}#${n}`;
function viewsOf(w: World, delay = 0, counter?: { n: number }): ChainViews {
  const d = async <T>(v: T) => { if (counter) counter.n++; if (delay) await sleep(delay); return v; };
  // v3: lat bit CHI phu dai cua lo (ceil(count/8) byte, bit j = start + j, MSB-first), khong con dai 16 KB cua don vi.
  const batchOf = (r: string): BatchStatus => {
    const rec = w.roots.get(r);
    if (!rec || !rec.exists) {
      return { exists: false, issuer: "0x0", vcType: 0, start: 0, count: 0, anchoredAt: 0, revoked: false, revokedAt: 0, revokedBy: "0x0", reasonCode: 0,
        held: false, heldBy: "0x0", heldAt: 0, heldReason: 0, revokedBits: new Uint8Array(0), suspendedBits: new Uint8Array(0) };
    }
    const idx = rec.indices ?? [];
    const start = idx.length > 0 ? idx[0]! : 0, count = idx.length;
    const rev = new Uint8Array(Math.ceil(count / 8)), sus = new Uint8Array(Math.ceil(count / 8));
    for (let j = 0; j < count; j++) {
      const b = w.bits.get(bk(rec.issuer, start + j));
      if (b?.revoked) rev[j >> 3] |= 0x80 >> (j & 7);
      if (b?.suspended) sus[j >> 3] |= 0x80 >> (j & 7);
    }
    return { exists: true, issuer: rec.issuer, vcType: rec.vcType, start, count, anchoredAt: Math.floor(NOW / 1000), revoked: rec.revoked, revokedAt: 0,
      revokedBy: "0x0", reasonCode: 0, held: false, heldBy: "0x0", heldAt: 0, heldReason: 0, revokedBits: rev, suspendedBits: sus };
  };
  return {
    getBundleMulti: (holder, roots) => {
      const rbs = roots.map((r) => ({ batch: batchOf(r), validAtAnchor: true, windowIndex: "18446744073709551615", issuerKeyHasHistory: false, issuerKeyStatus: 1 as const, issuerKey: "0x" }));
      const seen = new Set<string>();
      const issuers = rbs.flatMap(({ batch }) => {
        if (!batch.exists || seen.has(batch.issuer)) return [];
        seen.add(batch.issuer);
        return [{ issuer: batch.issuer, didActive: w.activeDids.has(batch.issuer), roleExists: true, active: w.activeIssuers.has(batch.issuer), roleStatus: 1,
          vcTypeMask: 3, expiresAt: 0, approvedBy: "0x0", parent: "", delegationCid: "", delegationHash: "", windowCount: 0, successor: "" }];
      });
      return d({ holderDidActive: w.activeDids.has(holder), holderKeyState: 0, holderAuthKey: holder, roots: rbs, issuers });
    },
    getBatchStatus: (roots) => d(roots.map(batchOf)),
  };
}
const sealVc = (w: UnlockedWallet, vc: any): any => createProof(vc, { wallet: w, purpose: "assertionMethod", created: vc.validFrom });
const signVp = (w: UnlockedWallet, vp: any, created: string): any => createProof(vp, { wallet: w, purpose: "authentication", created });
function scenario(k: number, subject: Record<string, unknown> = {}) {
  const issuer = mkWallet("issuer"), holder = mkWallet("holder"), other = mkWallet("issuer");
  const base = 1000 + Math.floor(Math.random() * 100000);
  const bare = Array.from({ length: k }, (_, i) => buildVc(issuer, holder.did, base + i, subject));
  // Phải khớp frontend/src/lib/dataIntegrity.ts: VC mang proof nhúng, lá Merkle tính trên VC chưa proof.
  const vcs: any[] = bare.map((v) => sealVc(issuer, v));
  const { root, proofs } = buildTree(bare.map((v) => leafOf(sha3_256Hex(v))));
  const evidence = vcs.map((v, i) => ({ vcId: (v as any).id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1, statusIndex: base + i, merkleRoot: root, merkleProof: proofs[i]!, proofValue: v.proof.proofValue }));
  const vp: any = signVp(holder, { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: vcs }, iso(NOW));
  const payload: any = { v: 2, vp, holderProof: vp.proof.proofValue, holderPublicKeyHex: holder.publicKeyHex, evidence };
  const world: World = {
    roots: new Map([[root, { exists: true, issuer: issuer.address, vcType: 1, revoked: false, indices: Array.from({ length: k }, (_, i) => base + i) }]]),
    bits: new Map(vcs.map((_, i) => [bk(issuer.address, base + i), { used: true, revoked: false, suspended: false }])),
    activeDids: new Set([issuer.address, holder.address]), activeIssuers: new Set([issuer.address]),
  };
  return { payload, world, issuer, holder, other, vcs, root, base };
}
type Scn = ReturnType<typeof scenario>;
const resign = (s: Scn) => { s.payload.vp = signVp(s.holder, s.payload.vp, iso(NOW)); s.payload.holderProof = s.payload.vp.proof.proofValue; };

// ============================================================== V
console.log("== V. Xác minh trong trình duyệt theo k");
const V: any[] = [];
for (const k of [1, 2, 4, 8, 16, 20]) {
  const s = scenario(k);
  const cpu = await bench(30, () => verifyPayload(s.payload, viewsOf(s.world), NOW));
  const counter = { n: 0 };
  const t0 = now();
  const rep = await verifyPayload(s.payload, viewsOf(s.world, VIEW_MS, counter), NOW);
  const wall = now() - t0;
  V.push({ k, cpuMs: cpu, viewCalls: counter.n, wallMsAtViewLatency: wall, viewLatencyMs: VIEW_MS, checks: rep.checks.length, ok: rep.overallValid });
  console.log(`  k=${String(k).padStart(2)}  tính toán p50 ${cpu.p50.toFixed(1)} ms  ${counter.n} lời gọi view  ⇒ ${(wall / 1000).toFixed(2)} s ở ${VIEW_MS} ms/lời gọi  (${rep.checks.length} phép, hợp lệ=${rep.overallValid})`);
}

// ============================================================== H
console.log("== H. Ma trận giả mạo");
const pickField = () => ["vnu:fullName", "vnu:birthDate", "vnu:degree", "vnu:classification", "vnu:graduationYear"][Math.floor(Math.random() * 5)]!;
const classes: { id: string; label: string; expect: "invalid" | "valid"; mutate: (s: Scn) => void }[] = [
  { id: "T0", label: "Không sửa (đối chứng)", expect: "valid", mutate: () => {} },
  { id: "T1", label: "Sửa một trường, không ký lại", expect: "invalid", mutate: (s) => { s.payload.vp.verifiableCredential[0].credentialSubject[pickField()] = "X" + Math.random(); } },
  { id: "T2", label: "Người giữ sửa một trường rồi ký lại bản trình bày", expect: "invalid", mutate: (s) => { s.payload.vp.verifiableCredential[0].credentialSubject[pickField()] = "X" + Math.random(); resign(s); } },
  { id: "T3", label: "Ghép văn bằng của người khác vào bản trình bày", expect: "invalid", mutate: (s) => { const o = scenario(1); s.payload.vp.verifiableCredential[0] = o.vcs[0]; resign(s); } },
  { id: "T4", label: "Chữ ký người giữ bằng khoá khác", expect: "invalid", mutate: (s) => { s.payload.vp = signVp(s.other, s.payload.vp, iso(NOW)); s.payload.holderProof = s.payload.vp.proof.proofValue; } },
  { id: "T5", label: "Mạo danh đơn vị cấp (tự ký, tự dựng gốc)", expect: "invalid", mutate: (s) => { const e = s.payload.evidence[0]; e.issuerPublicKeyHex = s.other.publicKeyHex; e.issuerAddress = s.other.address; const forged = sealVc(s.other, s.payload.vp.verifiableCredential[0]); s.payload.vp.verifiableCredential[0] = forged; e.proofValue = forged.proof.proofValue; resign(s); } },
  { id: "T6", label: "Bằng chứng Merkle giả", expect: "invalid", mutate: (s) => { s.payload.evidence[0].merkleProof = [leafOf("0x" + Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex"))]; } },
  { id: "T7", label: "Gốc Merkle chưa từng neo", expect: "invalid", mutate: (s) => { s.world.roots.clear(); } },
  { id: "T8", label: "Văn bằng đã bị thu hồi", expect: "invalid", mutate: (s) => { s.world.bits.get(bk(s.issuer.address, s.base))!.revoked = true; } },
  { id: "T9", label: "Văn bằng đang bị tạm ngưng", expect: "invalid", mutate: (s) => { s.world.bits.get(bk(s.issuer.address, s.base))!.suspended = true; } },
  { id: "T10", label: "Cả lô bị thu hồi (lộ khoá đơn vị cấp)", expect: "invalid", mutate: (s) => { s.world.roots.get(s.root)!.revoked = true; } },
  { id: "T11", label: "Văn bằng đã hết hạn", expect: "invalid", mutate: (s) => { s.payload.vp.verifiableCredential[0].validUntil = iso(NOW - 1000); /* sửa nội dung => cấp lại hợp lệ */ const vc = s.payload.vp.verifiableCredential; const { root, proofs } = buildTree(vc.map((v: any) => leafOf(sha3_256Hex(stripProof(v))))); s.world.roots.set(root, { exists: true, issuer: s.issuer.address, vcType: 1, revoked: false, indices: s.world.roots.get(s.root)?.indices }); vc.forEach((v: any, i: number) => { vc[i] = sealVc(s.issuer, v); s.payload.evidence[i].merkleRoot = root; s.payload.evidence[i].merkleProof = proofs[i]; s.payload.evidence[i].proofValue = vc[i].proof.proofValue; }); resign(s); } },
  { id: "T12", label: "DID người giữ đã bị khoá", expect: "invalid", mutate: (s) => { s.world.activeDids.delete(s.holder.address); } },
  { id: "T13", label: "Chỉ số trạng thái trong bằng chứng lệch văn bằng", expect: "invalid", mutate: (s) => { s.payload.evidence[0].statusIndex = s.base + 50; } },
  { id: "T14", label: "Đơn vị cấp bị tạm ngưng sau khi cấp", expect: "valid", mutate: (s) => { s.world.activeIssuers.delete(s.issuer.address); } },
];
const H: any[] = [];
for (const c of classes) {
  let correct = 0; const groups: Record<string, number> = {}; let advisoryFlag = 0;
  for (let r = 0; r < REPS; r++) {
    const s = scenario(1 + (r % 3));
    c.mutate(s);
    const rep: ClientReport = await verifyPayload(s.payload, viewsOf(s.world), NOW);
    const verdict = rep.overallValid === true ? "valid" : "invalid";
    if (verdict === c.expect) correct++;
    const failG = new Set(rep.checks.filter((x) => x.passed === false && !x.advisory).map((x) => x.group));
    for (const g of failG) groups[g] = (groups[g] ?? 0) + 1;
    if (rep.checks.some((x) => x.advisory && x.passed === false)) advisoryFlag++;
  }
  H.push({ ...c, mutate: undefined, reps: REPS, correct, groups, advisoryFlag });
  console.log(`  ${c.id.padEnd(4)} ${c.label.padEnd(52)} đúng ${correct}/${REPS}  nhóm ${JSON.stringify(groups)}${advisoryFlag ? ` cảnh báo ${advisoryFlag}` : ""}`);
}

// ============================================================== B
console.log("== B. Máy xác nhận (băm không muối)");
const B: any = { space: 0, cases: [] };
{
  const issuer = mkWallet("issuer"), holder = mkWallet("holder");
  const classes = ["Xuat sac", "Gioi", "Kha", "Trung binh"];
  const years = Array.from({ length: 11 }, (_, i) => 2020 + i);
  const gpas = Array.from({ length: 401 }, (_, i) => (i / 100).toFixed(2));
  B.space = classes.length * years.length * gpas.length;
  const truth = { "vnu:classification": "Gioi", "vnu:graduationYear": 2026, "vnu:gpa": "3.27" };
  const template = buildVc(issuer, holder.did, 4242, truth);
  const tryAll = (target: (h: string) => boolean) => {
    const t0 = now(); let tries = 0;
    for (const c of classes) for (const y of years) for (const g of gpas) {
      tries++;
      const v = structuredClone(template); Object.assign(v.credentialSubject, { "vnu:classification": c, "vnu:graduationYear": y, "vnu:gpa": g });
      if (target(sha3_256Hex(v))) return { found: { c, y, g }, tries, ms: now() - t0 };
    }
    return { found: null, tries, ms: now() - t0 };
  };
  const h = sha3_256Hex(template);
  const v1 = tryAll((x) => x === h); B.cases.push({ model: "v1: băm từng văn bằng trên chuỗi", ...v1 });
  for (const n of [1, 2, 16, 256]) {
    const others = Array.from({ length: n - 1 }, () => leafOf("0x" + Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex")));
    const { root } = buildTree([leafOf(h), ...others]);
    const r = tryAll((x) => leafOf(x) === root);
    B.cases.push({ model: `v2: gốc Merkle lô ${n}`, n, ...r });
  }
  for (const c of B.cases) console.log(`  ${c.model.padEnd(34)} ${c.found ? "KHÔI PHỤC " + JSON.stringify(c.found) : "không khôi phục được"} sau ${c.tries} lần thử, ${c.ms.toFixed(0)} ms`);
}

// ============================================================== S
console.log("== S. Danh sách bit trạng thái (131.072 vị trí)");
const S: any[] = [];
{
  const N = 131072, BYTES = N / 8;
  for (const used of [1000, 10000, 50000]) for (const rate of [0, 0.001, 0.01, 0.05, 0.1]) for (const layout of ["sequential", "random"]) {
    const bits = new Uint8Array(BYTES);
    const usedIdx: number[] = [];
    if (layout === "sequential") for (let i = 0; i < used; i++) usedIdx.push(i);
    else { const s = new Set<number>(); while (s.size < used) s.add(Math.floor(Math.random() * N)); usedIdx.push(...s); }
    const nrev = Math.round(used * rate);
    for (let j = 0; j < nrev; j++) { const i = usedIdx[Math.floor(Math.random() * usedIdx.length)]!; bits[i >> 3]! |= 0x80 >> (i & 7); }
    const gz = gzipSync(bits, { level: 9 });
    const encoded = "u" + Buffer.from(gz).toString("base64url");
    S.push({ used, rate, layout, revoked: nrev, gzipBytes: gz.length, encodedChars: encoded.length });
  }
  for (const r of S.filter((x) => x.used === 10000)) console.log(`  dùng 10.000, thu hồi ${(r.rate * 100).toFixed(1)}% ${r.layout.padEnd(10)} gzip ${r.gzipBytes} B`);
}

writeFileSync(`${OUT}/client${process.env.ROUND ? "-r" + process.env.ROUND : ""}.json`, JSON.stringify({ at: new Date().toISOString(), node: process.version, A, M, V, H, B, S }, null, 1));
console.log(`→ ${OUT}/client.json`);
