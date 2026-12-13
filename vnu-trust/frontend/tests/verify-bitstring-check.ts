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
import { functionMissingBody, missingBodyFor, moduleMissingBody } from "./real-fullnode-errors";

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
// Goi sau nang cap: verifier_view (anh chup), trust_window (cua so, ke nhiem), root_hold (tam giu goc). snap.on=false => goi chua co (400 invalid_input "can't be found", thong diep that).
const issuerValidAtArgs: string[] = [];
const snap = { on: false, bundle: "off" as "off" | "on" | "http500", bundleOverride: {} as Record<string, unknown>, batchFail: false, held: new Map<string, { by: string; at: number; reason: number }>(), anchoredAt: "1780000000",
  windowValid: true, windowCode: 0 as 0 | 500, succ: new Map<string, string>() };
// Dung bit theo dac ta: byte i/8, mask 0x80 >> (i%8). Viet doc lap voi san pham.
const setBit = (b: Uint8Array, i: number) => { b[i >> 3]! |= 0x80 >> (i % 8); };
const getBit = (b: Uint8Array, i: number) => ((b[i >> 3]! & (0x80 >> (i % 8))) !== 0);
const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const listsOf = (a: string): Lists => chainState.get(a) ?? { revoked: new Uint8Array(SIZE), suspended: new Uint8Array(SIZE), used: new Uint8Array(SIZE) };

// JSON hinh dang THAT cua view Move (object long ten truong Move, u64 la chuoi, vector<u8> la hex) cho anh chup don vi / lo; dung chung cho
// get_issuer_snapshot, get_batch_snapshot va hai truong long trong get_verify_bundle.
const issuerSnapJson = (a: string) => {
  const l = listsOf(a);
  const lst = (p: number) => {
    const m = mode[p] ?? "ok", b = p === 0 ? l.revoked : p === 1 ? l.suspended : l.used;
    return m === "short" ? hex(b.slice(0, SIZE - 1)) : m === "nothex" ? "0xzz" + "ab".repeat(8) : hex(b);
  };
  return { did_active: activeDids.has(a), role_exists: activeIssuers.has(a), active: activeIssuers.has(a), approved_by: "0x0", vc_type_mask: "1", expires_at: "0", status: 1,
    delegation_vc_cid: "0x", delegation_vc_hash: "0x", used: lst(2), revoked: lst(0), suspended: lst(1) };
};
const batchSnapJson = (k: string) => {
  const r = roots.get(k), h = snap.held.get(k);
  return { exists: !!r, issuer: r?.issuer ?? "0x0", vc_type: String(r?.vcType ?? 0), count: String(r?.indices.length ?? 0), anchored_at: r ? snap.anchoredAt : "0",
    revoked: false, revoked_at: "0", indices: (r?.indices ?? []).map(String), held: !!h, held_by: h?.by ?? "0x0", held_at: String(h?.at ?? 0), held_reason: h?.reason ?? 0 };
};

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
    // get_verify_bundle (goi gon): khi bundle="off" => thong diep THAT cua goi chua co (module chua co khi snap.on=false, ham chua co khi
    // snap.on=true); "on" => object long dung ten truong Move.
    // Goi truoc khi co doi khoa: module verifier_view co the da co, rieng ham nay thi chua (duong co khoa: verify-key-rotation-check.ts).
    if (name === "get_verify_bundle_with_keys") { res.statusCode = 400; return out(snap.on ? functionMissingBody("verifier_view", name) : moduleMissingBody("verifier_view")); }
    if (name === "get_verify_bundle") {
      if (snap.bundle === "http500") { res.statusCode = 500; return out({ message: "loi gia lap" }); }
      if (snap.bundle === "off") { res.statusCode = 400; return out(snap.on ? functionMissingBody("verifier_view", name) : moduleMissingBody("verifier_view")); }
      const a = String(args[0]), k = String(args[2]), r = roots.get(k);
      return out([{ issuer: issuerSnapJson(a), batch: batchSnapJson(k), holder_did_active: activeDids.has(String(args[1])),
        valid_at_anchor: r ? snap.windowValid : true, window_index: r ? "0" : "18446744073709551615", successor: snap.succ.get(a.toLowerCase()) ?? "0x0", ...snap.bundleOverride }]);
    }
    // Dac ta doi (graceful degradation): ham chua co tren goi (verifier_view/trust_window/...) tra 400 invalid_input dang fullnode that
    // => bo xac minh roi ve duong cu thay vi coi la "chuoi khong tra loi".
    if (/^(get_issuer_snapshot|get_batch_snapshot|issuer_valid_at|get_successor)$/.test(name)) {
      if (!snap.on) { res.statusCode = 400; return out(moduleMissingBody("verifier_view")); }
      if (name === "get_issuer_snapshot") return out([issuerSnapJson(String(args[0]))]);
      if (name === "get_batch_snapshot") {
        if (snap.batchFail) { res.statusCode = 500; return out({ message: "loi gia lap" }); }
        return out([batchSnapJson(String(args[0]))]);
      }
      if (name === "issuer_valid_at") {
        // u64 gui dang CHUOI (bai hoc #17): thoi diem la so thi fullnode that tu choi => 400
        if (typeof args[1] !== "string" || !/^\d+$/.test(args[1])) { res.statusCode = 400; return out({ message: "tham so u64 phai la chuoi" }); }
        issuerValidAtArgs.push(args[1]);
        return out([snap.windowValid, "0"]);
      }
      return out([snap.succ.get(String(args[0]).toLowerCase()) ?? "0x0"]);
    }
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
  snap.on = false; snap.bundle = "off"; snap.bundleOverride = {}; snap.batchFail = false; snap.held.clear(); snap.succ.clear(); snap.windowValid = true; snap.anchoredAt = "1780000000";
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
const N_USED = "Chỉ số trạng thái hợp lệ", N_REV = "Văn bằng chưa bị thu hồi", N_SUS = "Văn bằng không bị tạm ngưng";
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


// ---------- F. anh chup (verifier_view) qua chainViews THAT + fullnode gia co trang thai ----------
// Dac ta: co anh chup => 1 loi goi/don vi + 1 loi goi/lo THAY cho get_status_list x3, is_active_issuer, get_root, get_root_indices;
// ket luan tung phep GIONG HET duong cu cho cung trang thai; goi chua co (400 invalid_input "can't be found", thong diep that) => duong cu; dai bit sai do dai/khong hex/loi => null.
{
  const N_HELD = "Gốc Merkle không bị tạm ngưng", N_WIN = "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo", N_TRUST = "Đơn vị cấp còn được tin cậy";
  // Bo phep "Ten don vi cap" (tham khao): fullnode gia nay khong co get_info/chung thu phe duyet o duong cu, con anh chup mang vai tro rong => khac nhau do du lieu gia, khong phai do duong di.
  const sig = (r: any, ids: string[]) => r.checks.filter((c: any) => c.name !== N_HELD && c.name !== N_WIN && !/^Tên đơn vị cấp/.test(c.name)).map((c: any) => `${c.group}|${c.name}|${ids.indexOf(c.vcId)}|${c.passed}`).sort().join("\n");
  const legacyFns = ["get_status_list", "is_active_issuer", "get_root", "get_root_indices"];
  const A = mkWallet();
  const mkW = () => setup([{ issuer: A, indices: [0, 7, 8], revoked: [8], suspended: [7] }]);

  // F1/F2: cung trang thai, hai duong, cung ket luan
  let w = mkW(); snap.on = false;
  const rOld = await verify(w.payload); const callsOld = [...calls];
  const wOld = w; w = mkW(); snap.on = true;
  const rNew = await verify(w.payload); const callsNew = [...calls];
  const cOld = (fn: string) => callsOld.filter((c) => c.fn === fn).length, cNew = (fn: string) => callsNew.filter((c) => c.fn === fn).length;
  check("F1 duong cu (goi chua co): 400 invalid_input, chuoi that => dung get_status_list x3 + get_root + get_root_indices, moi cai dung theo dac ta",
    cOld("get_status_list") === 3 && cOld("get_root") === 1 && cOld("get_root_indices") === 1, JSON.stringify(callsOld.map((c) => c.fn)));
  check("F1 duong cu: moi ham anh chup chi hoi 1 lan (nho 'chua co', khong hoi lai moi VC)", cOld("get_issuer_snapshot") === 1 && cOld("get_batch_snapshot") === 1, JSON.stringify(callsOld.map((c) => c.fn)));
  check("F2 co anh chup: get_issuer_snapshot 1, get_batch_snapshot 1", cNew("get_issuer_snapshot") === 1 && cNew("get_batch_snapshot") === 1, JSON.stringify(callsNew.map((c) => c.fn)));
  check("F2 co anh chup: KHONG con loi goi le get_status_list / is_active_issuer / get_root / get_root_indices", legacyFns.every((f) => cNew(f) === 0), JSON.stringify(callsNew.map((c) => c.fn)));
  check("F2 so loi goi view giam (3 get_status_list + is_active_issuer + get_root + get_root_indices = 6 -> 2)", legacyFns.reduce((a, f) => a + cOld(f), 0) === 6 && cNew("get_issuer_snapshot") + cNew("get_batch_snapshot") === 2);
  check("F2 cung ket luan tung phep voi duong cu (nhom|ten|vc|passed)", sig(rOld, wOld.vcs.map((v: any) => v.id)) === sig(rNew, w.vcs.map((v: any) => v.id)), "\nCU:\n" + sig(rOld, wOld.vcs.map((v: any) => v.id)) + "\nMOI:\n" + sig(rNew, w.vcs.map((v: any) => v.id)));
  check("F2 cung overallValid (false: co VC bi thu hoi/tam ngung)", rOld.overallValid === false && rNew.overallValid === false, `${rOld.overallValid}/${rNew.overallValid}`);
  const idv = w.vcs;
  check("F2 gia tri bit dung doc lap qua anh chup: [0] hop le, [7] tam ngung, [8] thu hoi",
    pass_(rNew, idv[0].id, N_REV) === true && pass_(rNew, idv[1].id, N_SUS) === false && pass_(rNew, idv[2].id, N_REV) === false && pass_(rNew, idv[0].id, N_USED) === true);
  check("F2 phep tam giu goc co mat va dat (goc khong bi giu)", rNew.checks.some((c: any) => c.name === N_HELD && c.passed === true) && !rOld.checks.some((c: any) => c.name === N_HELD));

  // F3: dai bit trong anh chup sai do dai / khong hex => null (3 phep trang thai), khong bao gio dat
  for (const m of ["short", "nothex"] as const) for (const pu of [0, 1, 2]) {
    const x = mkW(); snap.on = true; mode = { [pu]: m };
    const r = await verify(x.payload);
    const tri = x.vcs.flatMap((v: any) => [N_USED, N_REV, N_SUS].map((n) => pass_(r, v.id, n)));
    check(`F3 anh chup, dai bit purpose ${pu} ${m} => ca ba muc trang thai = null, overallValid khong true`, tri.every((v: any) => v === null) && r.overallValid !== true, JSON.stringify([tri, r.overallValid]));
  }

  // F4: lo bi tam giu (root_hold)
  {
    const x = mkW(); snap.on = true;
    const root = x.payload.evidence[0].merkleRoot;
    snap.held.set(root, { by: "0x" + "00".repeat(31) + "99", at: 1780000500, reason: 4 });
    const r = await verify(x.payload);
    const hc = r.checks.find((c: any) => c.name === N_HELD && c.vcId === x.vcs[0].id);
    check("F4 goc bi giu => phep 'Gốc Merkle không bị tạm ngưng' passed=false, nhom validity, code root-held", hc?.passed === false && hc.group === "validity" && hc.code === "root-held" && hc.advisory !== true, JSON.stringify(hc));
    check("F4 chi tiet co nhan ma ly do (4 = Gian lận)", /Gian lận/.test(hc?.detail ?? "") && hc.facts?.some((f: any) => f.label === "Lý do" && f.value === "Gian lận"), JSON.stringify(hc?.detail));
    check("F4 overallValid=false; trang thai VC 'suspended' nhan 'Lô đang tạm ngưng' (VC [0] khong co bit nao)", r.overallValid === false && r.statusByVcId[x.vcs[0].id].state === "suspended" && r.statusByVcId[x.vcs[0].id].label === "Lô đang tạm ngưng", JSON.stringify(r.statusByVcId[x.vcs[0].id]));
  }

  // F5: cua so bat tin nhiem
  {
    const x = mkW(); snap.on = true; snap.windowValid = false;
    const r = await verify(x.payload);
    const wc = r.checks.find((c: any) => c.name === N_WIN && c.vcId === x.vcs[0].id);
    check("F5 issuer_valid_at=false => phep cua so passed=false, nhom issuer, code issuer-untrusted-window, khong advisory", wc?.passed === false && wc.group === "issuer" && wc.code === "issuer-untrusted-window" && wc.advisory !== true, JSON.stringify(wc));
    check("F5 overallValid=false; statusOf 'unauthorized' nhan 'Đơn vị cấp không được tin cậy khi cấp'", r.overallValid === false && r.statusByVcId[x.vcs[0].id].state === "unauthorized" && r.statusByVcId[x.vcs[0].id].label === "Đơn vị cấp không được tin cậy khi cấp", JSON.stringify(r.statusByVcId[x.vcs[0].id]));
    check("F5 issuer_valid_at nhan thoi diem neo dang chuoi so (u64)", issuerValidAtArgs.length > 0 && issuerValidAtArgs.every((x) => x === "1780000000"), JSON.stringify(issuerValidAtArgs));
    const y = mkW(); snap.on = true; snap.windowValid = true;
    const r2 = await verify(y.payload);
    check("F5 issuer_valid_at=true => phep cua so passed=true", r2.checks.some((c: any) => c.name === N_WIN && c.passed === true));
    // goi chua co trust_window: khong them phep
    const z = mkW(); snap.on = false;
    const r3 = await verify(z.payload);
    check("F5 goi chua co trust_window (404) => KHONG co phep cua so", !r3.checks.some((c: any) => c.name === N_WIN));
  }

  // F6: anh chup lo loi (500) => cac phep goc la null, phep tam giu null, khong bao gio true
  {
    const x = mkW(); snap.on = true; snap.batchFail = true;
    const r = await verify(x.payload);
    const hc = r.checks.filter((c: any) => c.name === N_HELD);
    check("F6 get_batch_snapshot loi => phep tam giu passed=null (khong dat), overallValid khong true", hc.length > 0 && hc.every((c: any) => c.passed === null) && r.overallValid !== true, JSON.stringify([hc.map((c: any) => c.passed), r.overallValid]));
    check("F6 get_batch_snapshot loi => KHONG rơi ve get_root/get_root_indices (chuoi hong khac goi chua co)", cnt("get_root") === 0 && cnt("get_root_indices") === 0, `${cnt("get_root")}/${cnt("get_root_indices")}`);
  }

  // F7: ke nhiem (get_successor): theo chuoi toi da 5 buoc, dung khi lap
  {
    const addr = (n: number) => "0x" + n.toString(16).padStart(64, "0");
    const succFacts = (r: any) => (r.checks.find((c: any) => c.name === N_TRUST)?.facts ?? []).map((f: any) => f.value);
    let x = mkW(); snap.on = true; snap.succ.set(A.address.toLowerCase(), addr(1)); snap.succ.set(addr(1), addr(2));
    let r = await verify(x.payload);
    check("F7 chuoi 2 buoc A->1->2 => dung 2 fact [1,2]", JSON.stringify(succFacts(r)) === JSON.stringify([addr(1), addr(2)]), JSON.stringify(succFacts(r)));
    check("F7 ke nhiem chi la thong tin: overallValid khong doi (false do VC bi thu hoi) va phep 'tin cay' van advisory", r.overallValid === false && r.checks.filter((c: any) => c.name === N_TRUST).every((c: any) => c.advisory === true));
    x = mkW(); snap.on = true; snap.succ.set(A.address.toLowerCase(), addr(1)); snap.succ.set(addr(1), A.address.toLowerCase());
    r = await verify(x.payload);
    check("F7 vong A->1->A => dung o lan lap: chi 1 fact [1]; so loi goi get_successor huu han (<=2)", JSON.stringify(succFacts(r)) === JSON.stringify([addr(1)]) && cnt("get_successor") <= 2, `${JSON.stringify(succFacts(r))} calls=${cnt("get_successor")}`);
    x = mkW(); snap.on = true; snap.succ.set(A.address.toLowerCase(), addr(1));
    for (let i = 1; i < 9; i++) snap.succ.set(addr(i), addr(i + 1));
    r = await verify(x.payload);
    check("F7 chuoi dai 9 => dung o 5 buoc: 5 fact [1..5], dung 5 loi goi get_successor", JSON.stringify(succFacts(r)) === JSON.stringify([1, 2, 3, 4, 5].map(addr)) && cnt("get_successor") === 5, `${JSON.stringify(succFacts(r))} calls=${cnt("get_successor")}`);
    x = mkW(); snap.on = true; r = await verify(x.payload);
    check("F7 khong ke nhiem (0x0) => khong co fact", succFacts(r).length === 0);
  }
}
// ---------- G. goi gon get_verify_bundle (139.3): fullnode gia co trang thai, chainViews THAT ----------
// Hinh dang JSON that: object long ten truong Move, u64 la chuoi. Ky vong lay tu dac ta (1 loi goi/(don vi, nguoi giu, goc), thay moi view le)
// va tu duong snapshot / cu cung trang thai (so khop doc lap).
{
  const N_HOLDER = "DID người trình bày còn hoạt động";
  const N_HELD = "Gốc Merkle không bị tạm ngưng", N_WIN = "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo", N_TRUST = "Đơn vị cấp còn được tin cậy";
  const A = mkWallet();
  const sig = (r: any, ids: string[]) => r.checks.filter((c: any) => c.name !== N_HELD && c.name !== N_WIN && !/^Tên đơn vị cấp/.test(c.name)).map((c: any) => `${c.group}|${c.name}|${ids.indexOf(c.vcId)}|${c.passed}`).sort().join("\n");
  const singles = ["get_status_list", "get_status", "is_active_issuer", "get_root", "get_root_indices", "get_issuer_snapshot", "get_batch_snapshot", "has_active_did", "issuer_valid_at", "get_successor"];
  const mkG = () => setup([{ issuer: A, indices: [0, 7, 8], revoked: [8], suspended: [7] }]);
  const holderAddrOf = (w: any) => String(w.payload.vp.holder).replace(/^did:vnu:/, "");
  const sigG = (r: any, w: any) => sig(r, w.vcs.map((v: any) => v.id));

  // G1: bundle co => dung 1 loi goi bundle, 0 loi goi view le; dung doi so (don vi, nguoi giu, goc)
  let w = mkG(); snap.on = true; snap.bundle = "on";
  const rB = await verify(w.payload); const callsB = [...calls];
  const cB = (fn: string) => callsB.filter((c) => c.fn === fn).length;
  const bc = callsB.find((c) => c.fn === "get_verify_bundle");
  check("G1 bundle: dung 1 loi goi get_verify_bundle cho 3 van bang cung (don vi, nguoi giu, goc)", cB("get_verify_bundle") === 1, JSON.stringify(callsB.map((c) => c.fn)));
  check("G1 bundle: 0 loi goi view le (status_list/status/is_active_issuer/get_root/get_root_indices/snapshot x2/has_active_did/issuer_valid_at/get_successor)", singles.every((f) => cB(f) === 0), JSON.stringify(callsB.map((c) => c.fn)));
  check("G1 doi so bundle = [don vi cap, dia chi nguoi giu (tu DID VP), goc Merkle cua bang chung]",
    String(bc?.args[0]).toLowerCase() === A.address.toLowerCase() && String(bc?.args[1]).toLowerCase() === holderAddrOf(w).toLowerCase()
    && String(bc?.args[2]).replace(/^0x/, "").toLowerCase() === String(w.payload.evidence[0].merkleRoot).replace(/^0x/, "").toLowerCase(), JSON.stringify(bc?.args));
  check("G1 gia tri bit qua bundle: [0] hop le, [7] tam ngung, [8] thu hoi; da cap = true",
    pass_(rB, w.vcs[0].id, N_REV) === true && pass_(rB, w.vcs[1].id, N_SUS) === false && pass_(rB, w.vcs[2].id, N_REV) === false && pass_(rB, w.vcs[0].id, N_USED) === true);
  check("G1 bundle: phep tam giu co mat va dat; phep cua so co mat va dat", rB.checks.some((c: any) => c.name === N_HELD && c.passed === true) && rB.checks.some((c: any) => c.name === N_WIN && c.passed === true));
  check("G1 DID nguoi trinh bay (tu bundle) dat; overallValid=false (co van bang thu hoi/tam ngung)", rB.checks.find((c: any) => c.name === N_HOLDER)?.passed === true && rB.overallValid === false, String(rB.overallValid));
  // so voi duong snapshot (bundle chua co, ham co o goi) cung trang thai: cung ket luan tung phep
  const wS = mkG(); snap.on = true; snap.bundle = "off";
  const rS = await verify(wS.payload); const callsS = [...calls];
  check("G2 bundle == snapshot (cung trang thai): cung nhom|ten|vc|passed, cung overallValid", sigG(rB, w) === sigG(rS, wS) && rB.overallValid === rS.overallValid, "\nBUNDLE:\n" + sigG(rB, w) + "\nSNAPSHOT:\n" + sigG(rS, wS));
  check("G2 ham gon chua co (400 'could not find entry function'): get_verify_bundle hoi 1 lan roi roi ve snapshot: get_issuer_snapshot 1 + get_batch_snapshot 1, 0 loi goi le cu",
    callsS.filter((c) => c.fn === "get_verify_bundle").length === 1 && callsS.filter((c) => c.fn === "get_issuer_snapshot").length === 1 && callsS.filter((c) => c.fn === "get_batch_snapshot").length === 1
    && ["get_status_list", "is_active_issuer", "get_root", "get_root_indices"].every((f) => callsS.filter((c) => c.fn === f).length === 0), JSON.stringify(callsS.map((c) => c.fn)));
  // module chua co => snapshot cung chua co => duong cu
  const wL = mkG(); snap.on = false; snap.bundle = "off";
  const rL = await verify(wL.payload); const callsL = [...calls];
  const cL = (fn: string) => callsL.filter((c) => c.fn === fn).length;
  check("G3 module chua co ('Module ModuleId ... can't be found'): bundle 1 lan, snapshot moi loai 1 lan, roi ve duong cu (get_status_list x3, get_root 1, get_root_indices 1, is_active_issuer 1)",
    cL("get_verify_bundle_with_keys") === 1 && cL("get_verify_bundle") === 0 && cL("get_issuer_snapshot") === 1 && cL("get_batch_snapshot") === 1 && cL("get_status_list") === 3 && cL("get_root") === 1 && cL("get_root_indices") === 1 && cL("is_active_issuer") === 1, JSON.stringify(callsL.map((c) => c.fn)));
  check("G3 duong cu cho cung ket luan nhu bundle (tru phep tam giu/cua so chi co khi co goi moi)", sigG(rL, wL) === sigG(rB, w), "\n" + sigG(rL, wL));

  // G4: dai bit sai do dai trong bundle => ba phep trang thai null, KHONG roi ve get_status_list, overallValid khong true
  for (const m of ["short", "nothex"] as const) for (const pu of [0, 1, 2]) {
    const x = mkG(); snap.on = true; snap.bundle = "on"; mode = { [pu]: m };
    const r = await verify(x.payload);
    const tri = x.vcs.flatMap((v: any) => [N_USED, N_REV, N_SUS].map((n) => pass_(r, v.id, n)));
    check(`G4 bundle, dai bit purpose ${pu} ${m} => ca ba muc trang thai = null; khong goi get_status_list/get_status; overallValid khong true`,
      tri.every((v: any) => v === null) && r.overallValid !== true && cnt("get_status_list") === 0 && cnt("get_status") === 0, JSON.stringify([tri, r.overallValid, cnt("get_status_list")]));
  }

  // G5: bundle loi mang (500) => moi gia tri suy ra null, KHONG roi ve snapshot/cu (chuoi hong khac goi chua co)
  {
    const x = mkG(); snap.on = true; snap.bundle = "http500";
    const r = await verify(x.payload);
    const dep = r.checks.filter((c: any) => [N_USED, N_REV, N_SUS, N_HELD, N_HOLDER].includes(c.name));
    check("G5 bundle 500 => cac phep trang thai/tam giu/DID nguoi trinh bay deu null (khong dat), overallValid khong true", dep.length > 0 && dep.every((c: any) => c.passed === null) && r.overallValid !== true, JSON.stringify(dep.map((c: any) => [c.name, c.passed])));
    check("G5 bundle 500 => khong goi snapshot / get_status_list / get_root / has_active_did", singles.every((f) => cnt(f) === 0), JSON.stringify(calls.map((c) => c.fn)));
  }
  // G5b: JSON sai dang (thieu truong) => null nhu loi
  {
    const x = mkG(); snap.on = true; snap.bundle = "on"; snap.bundleOverride = { holder_did_active: "yes" };
    const r = await verify(x.payload);
    const dep = r.checks.filter((c: any) => [N_USED, N_REV, N_SUS, N_HELD, N_HOLDER].includes(c.name));
    check("G5b bundle sai dang (holder_did_active khong phai bool) => cac phep phu thuoc chuoi null, overallValid khong true", dep.length > 0 && dep.every((c: any) => c.passed === null) && r.overallValid !== true && cnt("get_issuer_snapshot") === 0, JSON.stringify(dep.map((c: any) => [c.name, c.passed])));
  }

  // G6: cua so bat tin nhiem trong bundle
  {
    const x = mkG(); snap.on = true; snap.bundle = "on"; snap.windowValid = false;
    const r = await verify(x.payload);
    const wc = r.checks.find((c: any) => c.name === N_WIN && c.vcId === x.vcs[0].id);
    check("G6 valid_at_anchor=false => phep cua so passed=false, code issuer-untrusted-window, nhom issuer, khong advisory; KHONG goi issuer_valid_at", wc?.passed === false && wc.code === "issuer-untrusted-window" && wc.group === "issuer" && wc.advisory !== true && cnt("issuer_valid_at") === 0, JSON.stringify([wc, cnt("issuer_valid_at")]));
    check("G6 statusOf 'unauthorized' nhan 'Đơn vị cấp không được tin cậy khi cấp'", r.statusByVcId[x.vcs[0].id].state === "unauthorized" && r.statusByVcId[x.vcs[0].id].label === "Đơn vị cấp không được tin cậy khi cấp", JSON.stringify(r.statusByVcId[x.vcs[0].id]));
  }
  // G7: goc chua neo (khong co tren chuoi): bundle tra exists=false, anchored_at 0, valid_at_anchor true => khong co phep cua so, khong co phep tam giu
  {
    const x = mkG(); snap.on = true; snap.bundle = "on"; roots.clear();
    const r = await verify(x.payload);
    check("G7 goc chua neo (bundle exists=false, anchored_at=0) => KHONG co phep cua so, KHONG co phep tam giu; overallValid=false; khong goi issuer_valid_at",
      !r.checks.some((c: any) => c.name === N_WIN || c.name === N_HELD) && r.overallValid === false && cnt("issuer_valid_at") === 0, JSON.stringify(r.checks.map((c: any) => c.name)));
  }
  // G8: DID nguoi giu khong hoat dong trong khi don vi cap con hoat dong => phep DID nguoi trinh bay KHONG dat (lay tu holder_did_active, khong phai issuer.did_active)
  {
    const x = mkG(); snap.on = true; snap.bundle = "on"; activeDids.delete(holderAddrOf(x));
    const r = await verify(x.payload);
    const hc = r.checks.find((c: any) => c.name === N_HOLDER);
    const iss = r.checks.find((c: any) => c.group === "issuer" && /DID đơn vị cấp/.test(c.detail ?? "") === false && c.name === "Đơn vị cấp còn được tin cậy");
    check("G8 holder_did_active=false, issuer did_active=true => phep DID nguoi trinh bay passed=false, overallValid=false", hc?.passed === false && r.overallValid === false, JSON.stringify(hc));
    check("G8 doi chung: DID don vi cap (did_active=true) khong bi anh huong: phep 'don vi cap con duoc tin cay' khong false", iss?.passed !== false, JSON.stringify(iss));
  }
  // G9: ke nhiem: buoc dau lay tu bundle (0 loi goi cho don vi), cac buoc sau goi get_successor
  {
    const addr = (n: number) => "0x" + n.toString(16).padStart(64, "0");
    const succFacts = (r: any) => (r.checks.find((c: any) => c.name === N_TRUST)?.facts ?? []).map((f: any) => f.value);
    const x = mkG(); snap.on = true; snap.bundle = "on"; snap.succ.set(A.address.toLowerCase(), addr(1)); snap.succ.set(addr(1), addr(2));
    const r = await verify(x.payload);
    const sc = calls.filter((c) => c.fn === "get_successor").map((c) => String(c.args[0]));
    check("G9 ke nhiem 2 buoc qua bundle => 2 fact [1,2]", JSON.stringify(succFacts(r)) === JSON.stringify([addr(1), addr(2)]), JSON.stringify(succFacts(r)));
    check("G9 buoc dau lay tu bundle: get_successor chi goi cho addr(1), addr(2) (2 lan, KHONG cho don vi cap) - duong snapshot can 3 lan", JSON.stringify(sc) === JSON.stringify([addr(1), addr(2)]), JSON.stringify(sc));
    const y = mkG(); snap.on = true; snap.bundle = "on";
    const r2 = await verify(y.payload);
    check("G9 khong ke nhiem (bundle successor 0x0) => khong fact, khong goi get_successor", succFacts(r2).length === 0 && cnt("get_successor") === 0, JSON.stringify([succFacts(r2), cnt("get_successor")]));
  }
  // G10: hai don vi khac nhau trong cung luot: moi (don vi, goc) co bundle rieng, ket qua khong de nhau
  {
    const B = mkWallet();
    const x = setup([{ issuer: A, indices: [0, 7], revoked: [7] }, { issuer: B, indices: [3, 4], suspended: [4] }]); snap.on = true; snap.bundle = "on";
    const r = await verify(x.payload);
    const args = calls.filter((c) => c.fn === "get_verify_bundle").map((c) => String(c.args[0]).toLowerCase()).sort();
    check("G10 hai don vi => 2 loi goi bundle, moi don vi mot lan", JSON.stringify(args) === JSON.stringify([A.address.toLowerCase(), B.address.toLowerCase()].sort()) && singles.every((f) => cnt(f) === 0), JSON.stringify(calls.map((c) => c.fn)));
    check("G10 trang thai theo dung don vi: A[7] thu hoi, A[0] hop le, B[4] tam ngung, B[3] hop le",
      pass_(r, x.vcs[1].id, N_REV) === false && pass_(r, x.vcs[0].id, N_REV) === true && pass_(r, x.vcs[3].id, N_SUS) === false && pass_(r, x.vcs[2].id, N_SUS) === true
      && pass_(r, x.vcs[3].id, N_REV) === true && pass_(r, x.vcs[1].id, N_SUS) === true);
  }
  // G11: doi so sai dang => khong goi bundle (dia chi don vi khong phai 0x+64 hex; goc khong phai 64 hex)
  {
    const x = mkG(); snap.on = true; snap.bundle = "on";
    x.payload.evidence = x.payload.evidence.map((e: any) => ({ ...e, issuerAddress: "0xzz1234" }));
    await verify(x.payload);
    check("G11 dia chi don vi sai dang => KHONG goi get_verify_bundle", cnt("get_verify_bundle") === 0, JSON.stringify(calls.map((c) => c.fn)));
    const y = mkG(); snap.on = true; snap.bundle = "on";
    y.payload.evidence = y.payload.evidence.map((e: any) => ({ ...e, merkleRoot: "zz" + e.merkleRoot.slice(2) }));
    await verify(y.payload);
    check("G11 goc Merkle sai dang => KHONG goi get_verify_bundle", cnt("get_verify_bundle") === 0, JSON.stringify(calls.map((c) => c.fn)));
  }
}

console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
server.close();
process.exit(fail === 0 ? 0 : 1);
