// Kiem dac ta "xac minh doc dai bit, khong lo chi so" (verify.ts + chain.ts), TASK 75.1.
//   ../tests/node_modules/.bin/tsx tests/verify-bitstring-check.ts
// Dac ta: voi moi issuer trong luot xac minh, doc get_status_list(issuer, purpose) voi purpose 0 thu hoi, 1 tam ngung,
// 2 da dung (status_list.move: tra DUNG 16384 byte, chi so i = byte i/8, mask 0x80 >> (i%8)). Moi (issuer, purpose)
// DUNG MOT lan moi luot xac minh du co k van bang; KHONG goi get_status lan nao (get_status lo chi so cho fullnode).
// Dai sai do dai / khong phai hex / loi goi => null => ba muc trang thai la null, KHONG BAO GIO dat (quyet dinh #5).
// Ky vong KHONG lay tu ket qua ham cua san pham: fullnode GIA CO TRANG THAI that (http), dem request /view theo ten
// ham; bitstring dung doc lap trong test. verifyPayload + chainViews that duoc bundle bang esbuild (nhu chain-timeout-check).
import { buildSync } from "esbuild";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";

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
// Dung bit theo dac ta: byte i/8, mask 0x80 >> (i%8). Viet doc lap voi san pham.
const setBit = (b: Uint8Array, i: number) => { b[i >> 3]! |= 0x80 >> (i % 8); };
const getBit = (b: Uint8Array, i: number) => ((b[i >> 3]! & (0x80 >> (i % 8))) !== 0);
const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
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
    // 92.2 (F3): get_root_indices(root) tra ca danh sach chi so cua lo (vector<u64> = mang chuoi); goc la => [].
    if (name === "get_root_indices") return out([(roots.get(String(args[0]))?.indices ?? []).map(String)]);
    if (name === "has_active_did") return out([activeDids.has(String(args[0]))]);
    if (name === "is_active_issuer") return out([activeIssuers.has(String(args[0]))]);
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
    res.statusCode = 404; out({ message: "ham la: " + name });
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

// ---------- du lieu that ----------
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
interface Spec { issuer: UnlockedWallet; indices: number[]; revoked?: number[]; suspended?: number[]; unused?: number[] }
/** Dung trang thai chuoi + payload cho cac issuer; moi issuer mot lo Merkle rieng (>= 2 van bang). */
function setup(specs: Spec[]) {
  chainState.clear(); roots.clear(); activeDids.clear(); activeIssuers.clear(); calls = []; mode = {};
  const holder = mkWallet(); activeDids.add(holder.address);
  const vcs: any[] = [], evidence: any[] = [], idxOf = new Map<string, { issuer: string; idx: number }>();
  for (const sp of specs) {
    const l: Lists = { revoked: new Uint8Array(SIZE), suspended: new Uint8Array(SIZE), used: new Uint8Array(SIZE) };
    for (const i of sp.indices) if (!(sp.unused ?? []).includes(i)) setBit(l.used, i);
    for (const i of sp.revoked ?? []) setBit(l.revoked, i);
    for (const i of sp.suspended ?? []) setBit(l.suspended, i);
    chainState.set(sp.issuer.address, l);
    activeDids.add(sp.issuer.address); activeIssuers.add(sp.issuer.address);
    const mine = sp.indices.map((i) => buildVc(sp.issuer, holder.did, i));
    const { root, proofs } = buildTree(mine.map((v) => leafOf(sha3_256Hex(v))));
    roots.set(root, { issuer: sp.issuer.address, vcType: 1, indices: sp.indices });
    mine.forEach((v, k) => {
      vcs.push(v); idxOf.set(v.id, { issuer: sp.issuer.address, idx: sp.indices[k]! });
      evidence.push({ vcId: v.id, issuerAddress: sp.issuer.address, issuerPublicKeyHex: sp.issuer.publicKeyHex, vcType: 1,
        statusIndex: sp.indices[k], merkleRoot: root, merkleProof: proofs[k]!, proofValue: signMessage(sp.issuer, canonicalize(v)) });
    });
  }
  const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: vcs, created: iso(NOW) };
  const payload = { v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence };
  return { payload, vcs };
}
const N_USED = "Chỉ số trạng thái đã được cấp", N_REV = "Văn bằng chưa bị thu hồi", N_SUS = "Văn bằng không bị tạm ngưng";
const cnt = (fn: string) => calls.filter((c) => c.fn === fn).length;
const listCalls = (issuer?: string) => calls.filter((c) => c.fn === "get_status_list" && (!issuer || String(c.args[0]).toLowerCase() === issuer.toLowerCase()));
const purposeCount = (issuer: string, p: number) => listCalls(issuer).filter((c) => Number(c.args[1]) === p).length;
const pass_ = (r: any, vcId: string, name: string) => r.checks.find((c: any) => c.vcId === vcId && c.name === name)?.passed;
const verify = async (payload: any) => V.verifyPayload(payload, V.chainViews(), NOW) as Promise<{ overallValid: boolean | null; checks: any[] }>;

// ---------- A. mot issuer, k=4 van bang o cac bien ----------
{
  const A = mkWallet(), idx = [0, 7, 8, 131071];
  const { payload, vcs } = setup([{ issuer: A, indices: idx, revoked: [8], suspended: [7] }]);
  const r = await verify(payload);
  check("A1 k=4 van bang: KHONG goi get_status lan nao", cnt("get_status") === 0, `get_status goi ${cnt("get_status")} lan (lo chi so cho fullnode)`);
  for (const p of [0, 1, 2]) check(`A2 get_status_list(A, ${p}) dung 1 lan`, purposeCount(A.address, p) === 1, `${purposeCount(A.address, p)} lan`);
  check("A3 tong 3 loi goi get_status_list", listCalls().length === 3, `${listCalls().length}`);
  check("A4 doi so purpose la so (u8), khong phai chuoi", listCalls().every((c) => typeof c.args[1] === "number"), JSON.stringify(listCalls().map((c) => c.args)));
  idx.forEach((i, k) => {
    const id = vcs[k].id;
    check(`A5 chi so ${i}: da cap = true`, pass_(r, id, N_USED) === true, String(pass_(r, id, N_USED)));
    check(`A6 chi so ${i}: chua thu hoi = ${i !== 8}`, pass_(r, id, N_REV) === (i !== 8), String(pass_(r, id, N_REV)));
    check(`A7 chi so ${i}: khong tam ngung = ${i !== 7}`, pass_(r, id, N_SUS) === (i !== 7), String(pass_(r, id, N_SUS)));
  });
  check("A8 co van bang bi thu hoi/tam ngung => overallValid=false", r.overallValid === false, String(r.overallValid));
}

// ---------- B. chi so chua cap => used=false ----------
{
  const A = mkWallet();
  const { payload, vcs } = setup([{ issuer: A, indices: [3, 4], unused: [4] }]);
  const r = await verify(payload);
  check("B1 chi so chua cap: 'da cap' = false", pass_(r, vcs[1].id, N_USED) === false, String(pass_(r, vcs[1].id, N_USED)));
  check("B2 chi so da cap ben canh: true", pass_(r, vcs[0].id, N_USED) === true, String(pass_(r, vcs[0].id, N_USED)));
  check("B3 khong goi get_status", cnt("get_status") === 0, `${cnt("get_status")}`);
}

// ---------- C. hai issuer ----------
{
  const A = mkWallet(), B = mkWallet();
  const { payload, vcs } = setup([
    { issuer: A, indices: [0, 8], revoked: [0] },
    { issuer: B, indices: [0, 9] }, // B khong thu hoi chi so 0, du A co
  ]);
  const r = await verify(payload);
  check("C1 khong goi get_status", cnt("get_status") === 0, `${cnt("get_status")}`);
  for (const [n, who] of [["A", A], ["B", B]] as const)
    for (const p of [0, 1, 2]) check(`C2 get_status_list(${n}, ${p}) dung 1 lan`, purposeCount(who.address, p) === 1, `${purposeCount(who.address, p)}`);
  check("C3 tong 6 loi goi get_status_list", listCalls().length === 6, `${listCalls().length}`);
  check("C4 A[0] bi thu hoi", pass_(r, vcs[0].id, N_REV) === false, String(pass_(r, vcs[0].id, N_REV)));
  check("C5 A[8] khong bi thu hoi", pass_(r, vcs[1].id, N_REV) === true, String(pass_(r, vcs[1].id, N_REV)));
  check("C6 B[0] KHONG bi thu hoi (dai bit rieng theo issuer)", pass_(r, vcs[2].id, N_REV) === true, String(pass_(r, vcs[2].id, N_REV)));
  check("C7 B[9] da cap", pass_(r, vcs[3].id, N_USED) === true, String(pass_(r, vcs[3].id, N_USED)));
}

// ---------- D. dai bit loi => null, khong bao gio dat ----------
for (const m of ["short", "nothex", "http500"] as const) {
  for (const p of [0, 1, 2]) {
    const A = mkWallet();
    const { payload, vcs } = setup([{ issuer: A, indices: [1, 2] }]);
    mode = { [p]: m };
    const r = await verify(payload);
    const tri = vcs.flatMap((v) => [N_USED, N_REV, N_SUS].map((n) => pass_(r, v.id, n)));
    check(`D ${m} o purpose ${p}: ca ba muc trang thai moi van bang = null`, tri.every((x) => x === null), JSON.stringify(tri));
    check(`D ${m} o purpose ${p}: overallValid khong bao gio true`, r.overallValid !== true, String(r.overallValid));
    check(`D ${m} o purpose ${p}: khong quay ve get_status`, cnt("get_status") === 0, `${cnt("get_status")} (lo chi so)`);
  }
}

// ---------- E. statusReader (124.3B, k3): ChainViews GIA dem getStatusList, moi (issuer, purpose) DUNG MOT lan trong doi reader ----------
{
  const got: Array<[string, number]> = [];
  const mk = (bits: number[]) => { const b = new Uint8Array(SIZE); for (const i of bits) b[i >> 3]! |= 0x80 >> (i % 8); return b; };
  const lists: Record<number, Uint8Array> = { 0: mk([5]), 1: mk([6]), 2: mk([5, 6, 1000]) }; // 0 thu hoi, 1 tam ngung, 2 da dung
  const views = { getStatusList: async (a: string, p: number) => { got.push([a, p]); return lists[p]!; } };
  const rd = V.statusReader(views);
  const A = "0x" + "ab".repeat(32), B = "0x" + "cd".repeat(32);
  const r5 = await rd(A, 5), r6 = await rd(A.toUpperCase().replace("0X", "0x"), 6), r1000 = await rd(A, 1000);
  check("E (k3) doc 3 chi so cung don vi (ke ca dia chi viet hoa): dung 3 loi goi getStatusList (purpose 0,1,2 moi cai 1 lan)", got.length === 3 && [0, 1, 2].every((p) => got.filter((g) => g[1] === p).length === 1), JSON.stringify(got));
  const rB = await rd(B, 5);
  check("E (k3) them don vi thu hai: them dung 3 loi goi (tong 6)", got.length === 6 && got.filter((g) => g[0] === B).length === 3, `tong=${got.length}`);
  check("E (k3) gia tri bit dung doc lap: 5 = used+revoked, 6 = used+suspended, 1000 = used", r5?.used === true && r5.revoked === true && r5.suspended === false
    && r6?.used === true && r6.revoked === false && r6.suspended === true && r1000?.used === true && !r1000.revoked && !r1000.suspended && rB?.revoked === true, JSON.stringify([r5, r6, r1000, rB]));
  const [x, y] = await Promise.all([rd(A, 5), rd(A, 6)]);
  check("E (k3) doc song song 2 chi so cung don vi da co trong bo nho: khong them loi goi", got.length === 6 && x?.used === true && y?.used === true, `tong=${got.length}`);
}

console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
server.close();
process.exit(fail === 0 ? 0 : 1);
