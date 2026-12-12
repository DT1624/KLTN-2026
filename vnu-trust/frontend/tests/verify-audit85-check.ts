// Dot kiem 85 (TASK 85.1): bon loi giao dien duoc dac ta moi. File nay chua C-1, A3 (muc verify.ts) va ket 429.
//   ../tests/node_modules/.bin/tsx tests/verify-audit85-check.ts
// Dac ta MOI (khong phai nan test cho khop ma):
//  C-1: loai van bang hien thi/kiem phai lay tu CHUOI (root.vcType), khong tin evidence.vcType do nguoi giu tu khai.
//       verifyPayload phai co phep issuer khong-advisory passed=false khi evidence.vcType != root.vcType va
//       ClientReport phai mang vcType lay tu chuoi: truong DE XUAT `vcTypeByVcId: Record<vcId, number>`.
//  A3 : "DID don vi cap con hoat dong" tro thanh canh bao (advisory:true) nhu "Don vi cap con duoc tin cay"; DID issuer
//       bi khoa/thu hoi KHONG lam overallValid=false; chuoi khong tra loi (null) van khong bao gio tinh la dat.
//       (Doi co chu y so voi verify-check.ts dong 153 "DID issuer khong active" -> xem danh sach ky vong phai doi.)
//  429: chainViews() phai (a) gom getRoot theo goc, (b) <= 3 loi goi dong thoi, (c) gap 429/loi mang thi thu lai <= 3 lan
//       cho tang dan roi moi null, (d) khong bao gio thu lai vo han. Fullnode gia THAT (HTTP, cong 4095), khong goi mang that.
import { ed25519 } from "@noble/curves/ed25519";
import { buildSync } from "esbuild";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { Socket } from "node:net";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { withClockJump } from "./clock-jump";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import { verifyPayload, type ChainViews, type ClientReport } from "../src/lib/verify";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`);
};
const here = dirname(fileURLToPath(import.meta.url));

function mkWallet(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } };
}
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();

function scenario(rootVcType = 1, evVcType = 1) {
  const issuer = mkWallet("issuer"), holder = mkWallet("holder");
  const idx = 5;
  const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
  const entry = (p: "revocation" | "suspension") => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
  const vc = {
    "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
    id: `urn:uuid:${crypto.randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
    validFrom: iso(NOW - 86_400_000),
    credentialSubject: { id: holder.did, "vnu:fullName": "Nguyen Van A", "vnu:major": "CNTT", "vnu:studentId": "22028334" },
    credentialStatus: [entry("revocation"), entry("suspension")],
  };
  const { root, proofs } = buildTree([leafOf(sha3_256Hex(vc))]);
  const evidence = [{ vcId: vc.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: evVcType, statusIndex: idx, merkleRoot: root, merkleProof: proofs[0]!, proofValue: signMessage(issuer, canonicalize(vc)) }];
  const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: [vc], created: iso(NOW) };
  const payload: any = { v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence };
  const world = {
    rootVcType, root, activeDids: new Set([issuer.address, holder.address]), activeIssuers: new Set([issuer.address]),
    nullDidFor: new Set<string>(),
  };
  const views: ChainViews = {
    getRoot: async (r) => (r === world.root ? { exists: true, issuer: issuer.address, vcType: world.rootVcType, revoked: false } : { exists: false, issuer: "0x0", vcType: 0, revoked: false }),
    getStatusList: async (i, purpose) => {
      const out = new Uint8Array(16384);
      if (purpose === 2) out[idx >> 3] |= 0x80 >> (idx & 7); // chi bit "used"
      return out;
    },
    // 92.2 (F3): verify.ts doc get_root_indices(R); lo cua kich ban nay chi co chi so `idx` (cung chi so bit "used" o tren).
    getRootIndices: async (r: string) => (r === world.root ? [idx] : []),
    hasActiveDid: async (a) => (world.nullDidFor.has(a) ? null : world.activeDids.has(a)),
    isActiveIssuer: async (a) => world.activeIssuers.has(a),
  } as ChainViews;
  return { payload, world, views, issuer, holder, vc };
}
const run = (s: ReturnType<typeof scenario>): Promise<ClientReport> => verifyPayload(s.payload, s.views, NOW);

async function partC1A3() {
  console.log("--- C-1 / A3 (verify.ts)");
  { const s = scenario(); const r = await run(s); check("nen: khop (root 1, evidence 1) => overallValid=true", r.overallValid === true, JSON.stringify(r.checks.filter((c) => c.passed !== true))); }
  for (const evT of [4, 16, 2]) {
    const s = scenario(1, evT); const r = await run(s);
    const bad = r.checks.filter((c) => c.group === "issuer" && !c.advisory && c.passed === false && /loại văn bằng/i.test(c.name));
    check(`C-1: evidence.vcType=${evT} != root.vcType=1 => co phep "loai van bang" khong-advisory passed=false`, bad.length > 0,
      `khong co phep nao hong; overallValid=${r.overallValid}`);
    check(`C-1: evidence.vcType=${evT} != root.vcType=1 => overallValid=false`, r.overallValid === false, `overallValid=${r.overallValid}`);
  }
  {
    const s = scenario(1, 1); const r = await run(s) as ClientReport & { vcTypeByVcId?: Record<string, number> };
    check("C-1: ClientReport.vcTypeByVcId[vcId] = vcType lay tu chuoi (1)", r.vcTypeByVcId?.[s.vc.id] === 1, `vcTypeByVcId=${JSON.stringify(r.vcTypeByVcId)}`);
    check("C-1: vcType hien thi lay tu chuoi, khong theo evidence (root 8 / evidence 1 => 8)", (await (async () => { const s3 = scenario(8, 1); const r3 = await run(s3) as any; return r3.vcTypeByVcId?.[s3.vc.id] === 8; })()), "vcTypeByVcId thieu hoac theo evidence");
  }
  {
    const s = scenario(); s.world.activeDids.delete(s.issuer.address); const r = await run(s);
    const c = r.checks.find((x) => x.name === "Đơn vị cấp còn được tin cậy");
    check("A3: DID issuer khong active => phep 'DID don vi cap con hoat dong' la advisory, passed=false", c?.advisory === true && c.passed === false, JSON.stringify(c));
    check("A3: DID issuer khong active, cac phep loi khac dat => overallValid=true", r.overallValid === true, `overallValid=${r.overallValid}`);
    const hard = r.checks.filter((x) => !x.advisory && x.passed === false);
    check("A3: khong con phep loi hong nao khi DID issuer khoa", hard.length === 0, JSON.stringify(hard));
  }
  {
    const s = scenario(); s.world.nullDidFor.add(s.issuer.address); const r = await run(s);
    const c = r.checks.find((x) => x.name === "Đơn vị cấp còn được tin cậy");
    check("A3: chuoi khong tra loi ve DID issuer => advisory, passed=null (khong tinh la dat)", c?.advisory === true && c.passed === null, JSON.stringify(c));
    check("A3: chuoi khong tra loi => khong co phep advisory passed=true gia", !r.checks.some((x) => x.advisory && x.name === "Đơn vị cấp còn được tin cậy" && x.passed === true));
  }
}

// ---------------- 429 ----------------
const sockets = new Set<Socket>();
const sv = { msg429: "rate limited", inflight: 0, maxInflight: 0, rootCalls: 0, total: 0, got429: 0, mode: "none" as "none" | "overload" | "first2" | "always429" | "slow429", failFirst: 0, fnCalls: new Map<string, number>() };
const reset = (mode: typeof sv.mode, failFirst = 0) => Object.assign(sv, { inflight: 0, maxInflight: 0, rootCalls: 0, total: 0, got429: 0, mode, failFirst, fnCalls: new Map() });
const PORT = 4095;
const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  let body = "";
  req.on("data", (d) => (body += d));
  req.on("end", () => {
    let fn = "";
    try { fn = String(JSON.parse(body).function ?? ""); } catch { /* bo qua */ }
    sv.total++; sv.inflight++; sv.maxInflight = Math.max(sv.maxInflight, sv.inflight);
    if (/get_root$/.test(fn)) sv.rootCalls++;
    sv.fnCalls.set(fn, (sv.fnCalls.get(fn) ?? 0) + 1);
    const n = sv.fnCalls.get(fn)!;
    const over = sv.mode === "overload" && sv.inflight > 3;
    const reject = over || sv.mode === "always429" || sv.mode === "slow429" || (sv.mode === "first2" && n <= sv.failFirst);
    setTimeout(() => {
      sv.inflight--;
      res.setHeader("content-type", "application/json");
      if (reject) { sv.got429++; res.statusCode = 429; return void res.end(JSON.stringify({ message: sv.msg429 })); }
      if (/get_root$/.test(fn)) return void res.end(JSON.stringify([true, "0x" + "ab".repeat(32), "1", "0", "0", false]));
      if (/get_status_list$/.test(fn)) return void res.end(JSON.stringify(["0x" + "00".repeat(16384)]));
      res.end(JSON.stringify([true]));
    }, sv.mode === "slow429" ? 2300 : 40);
  });
});
server.on("connection", (s) => { sockets.add(s); s.on("close", () => sockets.delete(s)); });

async function part429() {
  console.log("--- 429 (chainViews, fullnode gia :" + PORT + ")");
  await new Promise<void>((ok, bad) => server.once("error", bad).listen(PORT, "127.0.0.1", ok));
  const base = `http://127.0.0.1:${PORT}/v1`;
  const bundled = buildSync({
    entryPoints: [resolve(here, "../src/lib/verify.ts")], bundle: true, format: "esm", platform: "node", write: false,
    define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: base, VITE_CHAIN_FAUCET: base, VITE_CONTRACT_ADDRESS: "0x162ce175219a893486017e7f6cb62ac8907a15afb07b304238a02b34ea94541e" }) },
  }).outputFiles[0].text;
  const V = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as { chainViews: () => ChainViews; statusReader: (v: ChainViews) => (i: string, n: number) => Promise<unknown> };
  const rootsHex = [1, 2, 3, 4].map((k) => "0x" + String(k).repeat(64));
  const issuers = ["0x" + "a1".repeat(32), "0x" + "b2".repeat(32)];

  // mo phong CHINH XAC Holder.tsx statusOfMeta: 43 VC / 4 goc / 2 don vi cap, Promise.all, moi VC mot getRoot + readStatus.
  reset("overload");
  const views = V.chainViews(); const rs = V.statusReader(views);
  const vcs = Array.from({ length: 43 }, (_, i) => ({ root: rootsHex[i % 4]!, issuer: issuers[i % 2]!, idx: i }));
  const out = await Promise.all(vcs.map(async (m) => { const [root, bit] = await Promise.all([views.getRoot(m.root), rs(m.issuer, m.idx)]); return !!root && !!bit; }));
  const okCount = out.filter(Boolean).length;
  check("429(a): 43 VC / 4 goc => so loi get_root = 4 (gom theo goc)", sv.rootCalls === 4, `get_root = ${sv.rootCalls}`);
  check("429(b): so loi goi dong thoi toi fullnode <= 3", sv.maxInflight <= 3, `max dong thoi = ${sv.maxInflight}`);
  check("429: fullnode qua tai (>3 dong thoi => 429) nhung ca 43 VC van doc duoc", okCount === 43, `${okCount}/43 doc duoc, ${sv.got429} lan 429`);

  // (c) 429 hai lan dau cua get_root => thu lai roi thanh cong
  reset("first2", 2);
  const t0 = performance.now();
  const r1 = await V.chainViews().getRoot(rootsHex[0]!);
  check("429(c): 2 lan 429 dau => thu lai, cuoi cung co ket qua (khong null)", r1 !== null, `ket qua null sau ${sv.rootCalls} loi goi (${Math.round(performance.now() - t0)} ms)`);
  check("429(c): thu lai co cho (>= 1 lan, <= 3 lan thu lai => <= 4 loi goi)", sv.rootCalls >= 3 && sv.rootCalls <= 4, `rootCalls=${sv.rootCalls}`);

  // (d) luon 429 => dung sau toi da 1+3 lan, tra null, trong han
  reset("always429");
  const t1 = performance.now();
  const r2 = await Promise.race([V.chainViews().getRoot(rootsHex[1]!), new Promise<"treo">((ok) => setTimeout(() => ok("treo"), 20000))]);
  const ms = Math.round(performance.now() - t1);
  check("429(d): luon 429 => cuoi cung tra null (khong treo)", r2 === null, `ket qua=${JSON.stringify(r2)} sau ${ms} ms`);
  check("429(c)(d): luon 429 => so loi goi tu 2 den 4 (thu lai co gioi han, khong vo han)", sv.rootCalls >= 2 && sv.rootCalls <= 4, `rootCalls=${sv.rootCalls}`);
  await new Promise((r) => setTimeout(r, 1500));
  const settled = sv.rootCalls;
  await new Promise((r) => setTimeout(r, 2500));
  check("429(d): sau khi tra null khong con loi goi nao nua", sv.rootCalls === settled, `${settled} -> ${sv.rootCalls}`);

  // (d2) FAST_FAIL_MS (2000 ms): loi 429 den SAU 2,3 s la nut treo/cham => KHONG thu lai (thu lai se nhan thoi gian cho). Dung 1 loi goi.
  reset("slow429");
  const t2 = performance.now();
  const r2b = await V.chainViews().getRoot(rootsHex[3]!);
  const ms2 = Math.round(performance.now() - t2);
  check("429(d2): 429 den sau 2,3 s (> FAST_FAIL_MS) => tra null va KHONG thu lai (1 loi goi)", r2b === null && sv.rootCalls === 1, `ket qua=${JSON.stringify(r2b)}; rootCalls=${sv.rootCalls}; ${ms2} ms`);
  await new Promise((r) => setTimeout(r, 1500));
  check("429(d2): khong con loi goi nao sau do", sv.rootCalls === 1, `rootCalls=${sv.rootCalls}`);

  // (d3) dong ho may nhay giua chung: nhanh/cham tinh theo thoi gian troi that. Lui 1,3 s (do duoc tren WSL) khong bien nut treo
  // thanh loi nhanh; tien 1 gio khong bien loi nhanh thanh nut treo (cau dao cung bat => moi phep thanh "khong kiem duoc").
  reset("slow429");
  const r3a = await withClockJump(500, -1300, () => V.chainViews().getRoot(rootsHex[3]!));
  check("429(d3): 429 den sau 2,3 s, dong ho lui 1,3 s => van coi la nut treo, 1 loi goi", r3a === null && sv.rootCalls === 1, `ket qua=${JSON.stringify(r3a)}; rootCalls=${sv.rootCalls}`);
  reset("first2", 2);
  const r3b = await withClockJump(20, 3_600_000, () => V.chainViews().getRoot(rootsHex[0]!));
  check("429(d3): 429 nhanh, dong ho tien 1 gio => van thu lai va co ket qua", r3b !== null && sv.rootCalls === 3, `ket qua=${JSON.stringify(r3b)}; rootCalls=${sv.rootCalls}`);

  // (e) 429 voi thong diep KHONG chua "429/rate/too many" => van phai thu lai nho ChainError.status===429 (85.5)
  reset("first2", 2); sv.msg429 = "slow down";
  const r3 = await V.chainViews().getRoot(rootsHex[2]!);
  check("429(e): 429 thong diep 'slow down' (khong nhac 429/rate) => van thu lai nho status, co ket qua", r3 !== null && sv.rootCalls >= 3, `ket qua=${r3 === null ? "null" : "co"}, rootCalls=${sv.rootCalls}`);
  sv.msg429 = "rate limited";
}

try { await partC1A3(); await part429(); }
catch (e: any) { console.log("LOI  ngoai le:", e?.stack ?? e); fail++; }
for (const s of sockets) s.destroy();
server.close();
console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
process.exit(fail === 0 ? 0 : 1);
