// Kiem dac ta 92.2 F3 (03/12/2026) O MUC DAY DAY: verify.ts + chainViews() THAT (bundle bang esbuild) noi voi fullnode GIA CO TRANG THAI
// qua http (nhu verify-bitstring-check). Dac ta: phep "Chi so thuoc dung lo da neo" (nhom validity, KHONG advisory) doc
// vc_anchor::get_root_indices(R) MOT lan moi goc (memo), kiem cuc bo statusIndex in indices; view khong tra loi / sai dang => khong dat;
// KHONG gui chi so van bang cho nut (moi doi so cua moi loi goi /view duoc quet: khong co chi so nao; khong goi get_status / index_in_root).
// Ky vong KHONG lay tu san pham: fullnode gia dem request /view theo ten ham, chi so chon ngoai khoang 0..2 (purpose) de khong va cham.
//   ../tests/node_modules/.bin/tsx tests/verify-batch-index-check.ts
import { buildSync } from "esbuild";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import { missingBodyFor } from "./real-fullnode-errors";

const here = dirname(fileURLToPath(import.meta.url));
const SIZE = 16384;
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();

// ---------- fullnode gia co trang thai ----------
type Mode = "ok" | "short" | "nothex" | "http500";
interface Lists { revoked: Uint8Array; suspended: Uint8Array; used: Uint8Array }
const chainState = new Map<string, Lists>(); // issuer -> dai bit
const roots = new Map<string, { issuer: string; vcType: number; indices: number[] }>();
const activeDids = new Set<string>(), activeIssuers = new Set<string>();
let calls: Array<{ fn: string; args: unknown[] }> = [];
let mode: Record<number, Mode> = {}; // purpose -> che do loi
let gri_mode: "ok" | "http500" | "scalar" | "junk" = "ok"; // che do cua get_root_indices
// Dung bit theo dac ta: byte i/8, mask 0x80 >> (i%8). Viet doc lap voi san pham.
const setBit = (b: Uint8Array, i: number) => { b[i >> 3]! |= 0x80 >> (i % 8); };
const getBit = (b: Uint8Array, i: number) => ((b[i >> 3]! & (0x80 >> (i % 8))) !== 0);
const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
// 116 (A1): get_info cua fullnode gia. CID dang CIDv1 hop le; vector<u8> = "0x"+hex(utf8). Hash tra CHU HOA de phu duong ha thuong.
const APPROVAL_CID = "b" + "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz".slice(0, 58);
const APPROVAL_HASH_UP = "0x" + "AB12CD34".repeat(8);
const listsOf = (a: string): Lists => chainState.get(a) ?? { revoked: new Uint8Array(SIZE), suspended: new Uint8Array(SIZE), used: new Uint8Array(SIZE) };

const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    res.setHeader("content-type", "application/json");
    if (req.url !== "/view" || req.method !== "POST") { res.statusCode = 404; return void res.end(JSON.stringify({ message: "khong co" })); }
    const { function: fn, arguments: args } = JSON.parse(body) as { function: string; arguments: unknown[] };
    const name = fn.split("::").pop()!;
    calls.push({ fn: name, args });
    const out = (v: unknown) => res.end(JSON.stringify(v));
    if (name === "get_root") { const r = roots.get(String(args[0])); return out(r ? [true, r.issuer, r.vcType, "2", "1", false, "0"] : [false, "0x0", 0, "0", "0", false, "0"]); }
    // 92.8: da bo handler get_root_indices tra OK dat TRUOC handler nay (no chan, lam gri_mode khong bao gio co hieu luc).
    // vector<u64> => mang chuoi trong mang ket qua cua fullnode. Goc chua neo => [].
    if (name === "get_root_indices") {
      if (gri_mode === "http500") { res.statusCode = 500; return out({ message: "loi gia lap" }); }
      if (gri_mode === "scalar") return out(["123"]);
      if (gri_mode === "junk") return out([["1234", "khong-phai-so", "131000"]]);
      return out([(roots.get(String(args[0]))?.indices ?? []).map(String)]);
    }
    if (name === "has_active_did") return out([activeDids.has(String(args[0]))]);
    if (name === "is_active_issuer") return out([activeIssuers.has(String(args[0]))]);
    if (name === "get_info") {
      // (approved_by, vc_type_mask, cid vector<u8>, hash vector<u8>, expires_at, status) nhu hop dong; chi don vi co vai tro
      return out([ "0x" + "1".repeat(64), "7", "0x" + Buffer.from(APPROVAL_CID, "utf8").toString("hex"), APPROVAL_HASH_UP, "0", 1 ]);
    }
    if (name === "get_status") {
      const l = listsOf(String(args[0])), i = Number(args[1]);
      return out([getBit(l.used, i), getBit(l.revoked, i), getBit(l.suspended, i)]);
    }
    if (name === "get_status_list") {
      const p = Number(args[1]), m = mode[p] ?? "ok";
      if (m === "http500") { res.statusCode = 500; return out({ message: "loi gia lap" }); }
      const l = listsOf(String(args[0]));
      const b = p === 0 ? l.revoked : p === 1 ? l.suspended : l.used;
      if (m === "short") return out([hex(b.slice(0, SIZE - 1))]);
      if (m === "nothex") return out(["0xzz" + "ab".repeat(8)]);
      return out([hex(b)]);
    }
    // Dac ta doi (graceful degradation): ham chua co tren goi (verifier_view/trust_window/...) tra 400 invalid_input dang fullnode that
    // => bo xac minh roi ve duong cu thay vi coi la "chuoi khong tra loi".
    res.statusCode = 400; out(missingBodyFor(fn, ["verifier_view", "trust_window", "root_hold"]));
  });
});
await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

const bundled = buildSync({
  entryPoints: [resolve(here, "../src/lib/verify.ts")],
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({
    VITE_CHAIN_FULLNODE: base, VITE_CHAIN_FAUCET: base,
    VITE_CONTRACT_ADDRESS: "0x162ce175219a893486017e7f6cb62ac8907a15afb07b304238a02b34ea94541e",
  }) },
}).outputFiles[0].text;
const V = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as Record<string, any>;

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`);
};


function mkWallet(): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role: "issuer", label: "x", keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
const buildVc = (issuer: UnlockedWallet, holderDid: string, idx: number) => {
  const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
  const entry = (p: "revocation" | "suspension") => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
    id: `urn:uuid:${crypto.randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
    validFrom: iso(NOW - 86_400_000),
    credentialSubject: { id: holderDid, "vnu:fullName": "Nguyen Van A", "vnu:major": "CNTT", "vnu:studentId": "22028334" },
    credentialStatus: [entry("revocation"), entry("suspension")],
  };
};
const IDX_NAME = "Chỉ số trạng thái hợp lệ";
const IDXS = [1234, 1500, 131000]; // ngoai 0..2 (purpose) va khong trung 1 ky tu hex cua dia chi bang cach so khop NGUYEN doi so
interface Built { payload: any; vcs: any[]; issuer: UnlockedWallet; root: string; proofs: string[][]; holder: UnlockedWallet }
/** Mot lo cua mot issuer: chain luu indices = onChainIndices (mac dinh = IDXS). */
function setup(onChainIndices: number[] = IDXS): Built {
  chainState.clear(); roots.clear(); activeDids.clear(); activeIssuers.clear(); calls = []; mode = {};
  const issuer = mkWallet(), holder = mkWallet(); activeDids.add(holder.address); activeDids.add(issuer.address); activeIssuers.add(issuer.address);
  const l: Lists = { revoked: new Uint8Array(SIZE), suspended: new Uint8Array(SIZE), used: new Uint8Array(SIZE) };
  for (const i of IDXS) setBit(l.used, i);
  chainState.set(issuer.address, l);
  const vcs = IDXS.map((i) => buildVc(issuer, holder.did, i));
  const { root, proofs } = buildTree(vcs.map((v) => leafOf(sha3_256Hex(v))));
  roots.set(root, { issuer: issuer.address, vcType: 1, indices: onChainIndices });
  const evidence = vcs.map((v, k) => ({ vcId: v.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1, statusIndex: IDXS[k], merkleRoot: root, merkleProof: proofs[k]!, proofValue: signMessage(issuer, canonicalize(v)) }));
  const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: vcs, created: iso(NOW) };
  const payload = { v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence };
  return { payload, vcs, issuer, root, proofs, holder };
}
const verify = async (payload: any) => V.verifyPayload(payload, V.chainViews(), NOW) as Promise<{ overallValid: boolean | null; checks: any[] }>;
const idxChecks = (r: any) => r.checks.filter((c: any) => c.name === IDX_NAME);
const cnt = (fn: string) => calls.filter((c) => c.fn === fn).length;

// ---------- W1. hop le: 3 van bang cung goc ----------
{
  const b = setup(); const r = await verify(b.payload);
  const c = idxChecks(r);
  check("W1 3 van bang cung goc, chi so nam trong lo => 3 phep 'Chi so thuoc dung lo da neo' (validity, khong advisory), tat ca passed=true",
    c.length === 3 && c.every((x: any) => x.group === "validity" && x.advisory !== true && x.passed === true), JSON.stringify(c));
  check("W1 hop le => overallValid=true", r.overallValid === true, String(r.overallValid));
  check("W1 DUNG 1 loi goi get_root_indices cho 3 van bang cung goc (memo theo goc)", cnt("get_root_indices") === 1, `${cnt("get_root_indices")}`);
  const gri = calls.find((x) => x.fn === "get_root_indices");
  check("W1 loi goi do chi mang dung 1 doi so: goc 0x+64 hex (khong chi so)", !!gri && gri.args.length === 1 && gri.args[0] === b.root, JSON.stringify(gri));
  const leaks = calls.filter((c) => c.args.some((a) => IDXS.map(String).includes(String(a))));
  check("W1 KHONG loi goi /view nao mang chi so van bang (1234/1500/131000) lam doi so, duoi bat ky dang nao", leaks.length === 0, JSON.stringify(leaks));
  const leaks2 = calls.filter((c) => JSON.stringify(c.args).match(/1234|1500|131000/) && !JSON.stringify(c.args).startsWith('["0x'));
  check("W1 quet chuoi JSON cua moi doi so: khong chua so chi so", leaks2.length === 0, JSON.stringify(leaks2));
  check("W1 khong goi get_status / index_in_root", cnt("get_status") === 0 && cnt("index_in_root") === 0, `get_status=${cnt("get_status")} index_in_root=${cnt("index_in_root")}`);
}

// ---------- W2. chi so ngoai lo ----------
{
  const b = setup([1234, 1500]); // lo tren chuoi KHONG co 131000
  const r = await verify(b.payload); const c = idxChecks(r);
  const bad = c.filter((x: any) => x.passed === false);
  check("W2 chi so 131000 ngoai lo => dung 1 phep passed=false gan vcId cua van bang thu 3", bad.length === 1 && bad[0].vcId === b.vcs[2].id, JSON.stringify(c));
  check("W2 => overallValid=false", r.overallValid === false, String(r.overallValid));
  // Vong 116: phep advisory "Ten don vi cap da duoc phe duyet" can getApprovalDoc (dich vu /approvals/<cid>), duoi tsx khong co backend
  // => null co chu dich; no la phep tham khao phu thuoc dich vu, ngoai pham vi bo nay (ca rieng W2b khang dinh no).
  const NAME_CHECK = "Tên đơn vị cấp đã được phê duyệt";
  const other = r.checks.filter((x: any) => x.passed !== true && x.name !== IDX_NAME && x.name !== NAME_CHECK);
  check("W2 hong DUNG LY DO: moi phep khac deu dat (tru phep ten don vi, xem W2b)", other.length === 0, JSON.stringify(other));
  // W2b: get_info tra loi, nhung khong tai duoc chung thu => null, advisory, KHONG lam hong overall; facts mang CID/bam theo chuoi.
  const nm = r.checks.filter((x: any) => x.name === NAME_CHECK);
  check("W2b phep ten don vi: moi van bang 1 phep, advisory, passed=null, thong diep 'Khong tai duoc chung thu phe duyet'",
    nm.length === 3 && nm.every((x: any) => x.advisory === true && x.passed === null && x.detail === "Không tải được chứng thư phê duyệt để đối chiếu."), JSON.stringify(nm));
  const f0 = nm[0]?.facts ?? [];
  const fv = (l: string) => f0.find((f: any) => f.label === l)?.value;
  check("W2b facts 'CID chung thu' = dung chuoi CID da ma hoa hex (giai hex->utf8 cua chainViews that)", fv("CID chứng thư") === APPROVAL_CID, JSON.stringify(f0));
  check("W2b facts 'Bam chung thu (theo chuoi)' ha thuong", fv("Băm chứng thư (theo chuỗi)") === APPROVAL_HASH_UP.toLowerCase(), JSON.stringify(f0));
  check("W2b get_info duoc hoi, moi dia chi DUNG 1 lan (memo)", cnt("get_info") === 1, `${cnt("get_info")}`);
}

// ---------- W3. view loi / sai dang => khong dat ----------
{
  for (const [label, how] of [["http500", "http500"], ["tra khong phai mang", "scalar"], ["mang chua phan tu khong phai so", "junk"]] as const) {
    const b = setup(); gri_mode = how;
    const r = await verify(b.payload); gri_mode = "ok"; const c = idxChecks(r);
    check(`W3 get_root_indices ${label} => moi phep chi so passed khac true, overallValid khac true`, c.length === 3 && c.every((x: any) => x.passed !== true) && r.overallValid !== true, `overall=${r.overallValid} ${JSON.stringify(c.map((x: any) => x.passed))}`);
    check(`W3 get_root_indices ${label} => chi phep chi so khong dat; khong phep khac nao bi chuyen thanh false`, r.checks.filter((x: any) => x.passed === false && x.name !== IDX_NAME).length === 0, JSON.stringify(r.checks.filter((x: any) => x.passed === false && x.name !== IDX_NAME)));
  }
}

// ---------- W4. tan cong M-1/B2: la cu neo lai vao goc moi voi chi so moi ----------
{
  const b = setup();
  // Chi giu VC thu nhat (chi so 1234, bit used, chua thu hoi), dua vao goc R2 co la phu; chuoi noi R2 co chi so MOI [9999]; R1 van la lo cu.
  const extra = leafOf("0x" + "ef".repeat(32));
  const r2 = buildTree([leafOf(sha3_256Hex(b.vcs[0])), extra]);
  const ev0 = { ...b.payload.evidence[0], merkleRoot: r2.root, merkleProof: r2.proofs[0] };
  const vp = { ...b.payload.vp, verifiableCredential: [b.vcs[0]] };
  const payload = { ...b.payload, vp, evidence: [ev0], holderProof: signMessage(b.holder, canonicalize(vp)) };
  roots.set(r2.root, { issuer: b.issuer.address, vcType: 1, indices: [9999] });
  calls = [];
  const r = await verify(payload);
  const failed = r.checks.filter((x: any) => x.passed !== true && !x.advisory);
  check("W4 la cu neo lai vao goc moi (chi so moi [9999], chi so van bang 1234 khong thuoc) => overallValid=false", r.overallValid === false, String(r.overallValid));
  check("W4 hong DUNG phep 'Chi so thuoc dung lo da neo' (merkle, chu ky, goc, bit deu dat)", failed.length === 1 && failed[0].name === IDX_NAME && failed[0].passed === false, JSON.stringify(failed));
  check("W4 goc R2 duoc hoi dung 1 lan get_root_indices", cnt("get_root_indices") === 1, `${cnt("get_root_indices")}`);
}

// ---------- W5. nhieu goc ----------
{
  const b = setup();
  const vc2 = buildVc(b.issuer, b.holder.did, 2222); setBit(chainState.get(b.issuer.address)!.used, 2222);
  const t2 = buildTree([leafOf(sha3_256Hex(vc2))]);
  roots.set(t2.root, { issuer: b.issuer.address, vcType: 1, indices: [2222] });
  const vp = { ...b.payload.vp, verifiableCredential: [...b.vcs, vc2] };
  const ev2 = { vcId: vc2.id, issuerAddress: b.issuer.address, issuerPublicKeyHex: b.issuer.publicKeyHex, vcType: 1, statusIndex: 2222, merkleRoot: t2.root, merkleProof: t2.proofs[0]!, proofValue: signMessage(b.issuer, canonicalize(vc2)) };
  const payload = { ...b.payload, vp, evidence: [...b.payload.evidence, ev2], holderProof: signMessage(b.holder, canonicalize(vp)) };
  calls = [];
  const r = await verify(payload);
  check("W5 4 van bang thuoc 2 goc => DUNG 2 loi goi get_root_indices, hop le", cnt("get_root_indices") === 2 && r.overallValid === true, `n=${cnt("get_root_indices")} overall=${r.overallValid}`);
}

// ---------- W6 (92.8). Memo theo goc o CHINH verify.ts (khong dua vao memo cua chainViews()): bao views.getRootIndices bang lop boc dem. ----------
{
  const b = setup();
  let n = 0; const args: string[] = [];
  const real = V.chainViews();
  const counting = { ...real, getRootIndices: (root: string) => { n++; args.push(root); return real.getRootIndices(root); } };
  const r = await V.verifyPayload(b.payload, counting, NOW) as { overallValid: boolean | null };
  check("W6 verify.ts tu memo theo goc: 3 van bang cung goc => views.getRootIndices duoc goi DUNG 1 lan (khong dua vao memo cua chain.ts)", n === 1 && r.overallValid === true, `n=${n} overall=${r.overallValid}`);
  check("W6 lan goi duy nhat chi mang goc (khong chi so)", args.length === 1 && args[0] === b.root, JSON.stringify(args));
}

console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
server.close();
process.exit(fail === 0 ? 0 : 1);
