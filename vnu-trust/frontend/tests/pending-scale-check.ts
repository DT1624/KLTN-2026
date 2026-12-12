// TASK 119.1: tai hien 3 loi cua bo xac minh / muc cho nhan khi co NHIEU van bang (muc "Cho nhan").
// verify.ts THAT (esbuild) noi fullnode GIA CO TRANG THAI qua http; dem request theo ten ham /view.
//   ../tests/node_modules/.bin/tsx tests/pending-scale-check.ts
//  A. Cau dao: sau khi chainDown bat, cac loi goi dang xep hang KHONG duoc goi them nut (ky vong 0 loi goi moi).
//  B. Mot instance chainViews() dung chung cho nhieu ban trinh bay cung don vi cap: get_status_list moi (issuer,purpose) 1 lan,
//     has_active_did / is_active_issuer moi dia chi 1 lan; KHONG dem ket qua loi (loi roi goi lai phai thu lai nut).
//  C. Xac minh tung van bang doc lap: mot van bang cham khong chan cac van bang khac (Promise.all trong PendingCredentials.tsx).
//     Ky vong dat o ham thuan de xuat (CHUA CO, cho fixer tach): verifyMany(items:[{id,payload}], views, now, onResult(id,report)) => Promise<void>
//     trong verify.ts; moi ket qua giao qua onResult ngay khi xong; mot muc ve cham/loi khong chan hay lam mat muc khac.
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
const sleep = (ms: number) => new Promise<void>((ok) => setTimeout(ok, ms));

// ---------- fullnode gia co trang thai ----------
const roots = new Map<string, { issuer: string; indices: number[]; delayMs?: number }>();
const activeDids = new Set<string>(), activeIssuers = new Set<string>();
const usedBits = new Map<string, Uint8Array>(); // issuer -> dai bit used
let calls: Array<{ fn: string; args: unknown[]; t: number }> = [];
let hold = 0;                       // N loi goi dau (moi ham) bi giu 2300 ms roi tra 500 (nut treo)
let fail429 = new Map<string, number>(); // ten ham -> so lan tra 429 NHANH tiep theo (retryable)
let failNext = new Map<string, number>(); // ten ham -> so lan tra 500 NHANH tiep theo
let delayLast429 = new Map<string, number>(); // ten ham -> ms tre truoc khi tra loi 429 CUOI (khi con dung 1 lan 429); < 2000 ms nen van la loi NHANH
const setBit = (b: Uint8Array, i: number) => { b[i >> 3]! |= 0x80 >> (i % 8); };
const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", async () => {
    res.setHeader("content-type", "application/json");
    if (req.url !== "/view" || req.method !== "POST") { res.statusCode = 404; return void res.end("{}"); }
    const { function: fn, arguments: args } = JSON.parse(body) as { function: string; arguments: unknown[] };
    const name = fn.split("::").pop()!;
    calls.push({ fn: name, args, t: performance.now() });
    const out = (v: unknown) => res.end(JSON.stringify(v));
    if (hold > 0) { hold--; await sleep(2300); res.statusCode = 500; return out({ message: "nut treo gia lap" }); }
    const f4 = fail429.get(name) ?? 0;
    if (f4 > 0) { fail429.set(name, f4 - 1); if (f4 === 1 && delayLast429.has(name)) await sleep(delayLast429.get(name)!); res.statusCode = 429; return out({ message: "too many requests" }); }
    const f = failNext.get(name) ?? 0;
    if (f > 0) { failNext.set(name, f - 1); res.statusCode = 500; return out({ message: "loi gia lap" }); }
    if (name === "get_root") {
      const r = roots.get(String(args[0]));
      if (r?.delayMs) await sleep(r.delayMs);
      return out(r ? [true, r.issuer, 1, "1", "1", false, "0"] : [false, "0x0", 0, "0", "0", false, "0"]);
    }
    if (name === "get_root_indices") return out([(roots.get(String(args[0]))?.indices ?? []).map(String)]);
    if (name === "has_active_did") return out([activeDids.has(String(args[0]))]);
    if (name === "is_active_issuer") return out([activeIssuers.has(String(args[0]))]);
    if (name === "get_status_list") {
      const p = Number(args[1]);
      return out([hex(p === 2 ? usedBits.get(String(args[0])) ?? new Uint8Array(SIZE) : new Uint8Array(SIZE))]);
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
const cnt = (fn: string, pred?: (a: unknown[]) => boolean) => calls.filter((c) => c.fn === fn && (!pred || pred(c.args))).length;

function mkWallet(): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role: "issuer", label: "x", keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
/** n ban trinh bay, moi ban 1 van bang + 1 goc rieng, CUNG mot don vi cap va CUNG mot nguoi hoc. */
function setupMany(n: number) {
  roots.clear(); activeDids.clear(); activeIssuers.clear(); usedBits.clear(); calls = []; hold = 0; failNext = new Map(); fail429 = new Map(); delayLast429 = new Map();
  const issuer = mkWallet(), holder = mkWallet();
  activeDids.add(holder.address); activeDids.add(issuer.address); activeIssuers.add(issuer.address);
  const used = new Uint8Array(SIZE); usedBits.set(issuer.address, used);
  const items: Array<{ id: string; payload: any; root: string }> = [];
  for (let k = 0; k < n; k++) {
    const idx = 1000 + k; setBit(used, idx);
    const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
    const entry = (p: "revocation" | "suspension") => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
    const vc = {
      "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
      id: `urn:uuid:${crypto.randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
      validFrom: iso(NOW - 86_400_000),
      credentialSubject: { id: holder.did, "vnu:fullName": "Nguyen Van A", "vnu:major": "CNTT", "vnu:studentId": String(22028334 + k) },
      credentialStatus: [entry("revocation"), entry("suspension")],
    };
    const { root, proofs } = buildTree([leafOf(sha3_256Hex(vc))]);
    roots.set(root, { issuer: issuer.address, indices: [idx] });
    const evidence = [{ vcId: vc.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1, statusIndex: idx, merkleRoot: root, merkleProof: proofs[0]!, proofValue: signMessage(issuer, canonicalize(vc)) }];
    const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: [vc], created: iso(NOW) };
    items.push({ id: vc.id, root, payload: { v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence } });
  }
  return { issuer, holder, items };
}

// ---------- A. cau dao: khong goi them nut sau khi bat ----------
{
  setupMany(1); // chi de dat lai trang thai gia
  hold = 3; // 3 loi goi dau (= MAX_INFLIGHT) treo 2,3 s roi loi => "slow" => chainDown = true
  const views = V.chainViews();
  const addrs = Array.from({ length: 12 }, (_, i) => "0x" + (i + 1).toString(16).padStart(64, "0"));
  const t0 = performance.now();
  const rs = await Promise.all(addrs.map((a) => views.getStatusList(a, 2)));
  const ms = Math.round(performance.now() - t0);
  const after = calls.length - 3;
  check("A 12 loi goi song song, 3 loi goi dau treo roi loi => tat ca tra null (chuoi khong tra loi)", rs.every((r: unknown) => r === null), JSON.stringify(rs.map((r: unknown) => r === null)));
  check("A sau khi cau dao bat (nut treo), 9 loi goi dang xep hang KHONG goi them nut: tong loi goi toi nut = 3", calls.length === 3, `tong=${calls.length} (them ${after} loi goi sau khi cau dao bat; ky vong 0) trong ${ms} ms`);
  // A2 (139.7): tu khi get_verify_bundle gom nhieu buoc thanh 1 loi goi, G khong con loi goi DEN SAU khi nut treo; muc cung "hardDown" (p120_c)
  // chi con duoc bat o day: loi goi den SAU khi cau dao cung (nut treo) bat phai tra null ngay, khong dung nut them lan nao (loi nhanh thi con duoc dò lai: xem F).
  const lateBefore = calls.length;
  const late = await views.getStatusList("0x" + "d".repeat(64), 2);
  check("A2 sau khi nut treo bat cau dao cung, loi goi den SAU tra null va KHONG toi nut (0 loi goi them)", late === null && calls.length === lateBefore, `late=${JSON.stringify(late)} them=${calls.length - lateBefore}`);
}

// ---------- B. nhieu ban trinh bay cung don vi cap, mot chainViews() ----------
{
  const N = 6;
  const { issuer, holder, items } = setupMany(N);
  const views = V.chainViews();
  const reps = await Promise.all(items.map((it) => V.verifyPayload(it.payload, views, NOW))) as Array<{ overallValid: boolean | null }>;
  check(`B ${N} ban trinh bay hop le, dung chung chainViews() => ca ${N} overallValid=true (nen kiem: that su di het duong)`, reps.every((r) => r.overallValid === true), JSON.stringify(reps.map((r) => r.overallValid)));
  for (const p of [0, 1, 2]) {
    const n = cnt("get_status_list", (a) => a[0] === issuer.address && Number(a[1]) === p);
    check(`B get_status_list(issuer, purpose=${p}) DUNG 1 lan cho ${N} ban trinh bay`, n === 1, `${n}`);
  }
  const nd = cnt("has_active_did", (a) => a[0] === issuer.address), nh = cnt("has_active_did", (a) => a[0] === holder.address);
  check("B has_active_did moi dia chi (don vi cap, nguoi hoc) DUNG 1 lan", nd === 1 && nh === 1, `issuer=${nd} holder=${nh}`);
  const ni = cnt("is_active_issuer", (a) => a[0] === issuer.address);
  check("B is_active_issuer(don vi cap) DUNG 1 lan", ni === 1, `${ni}`);
  check("B get_root / get_root_indices moi goc 1 lan (da dung truoc 119)", items.every((it) => cnt("get_root", (a) => a[0] === it.root) === 1 && cnt("get_root_indices", (a) => a[0] === it.root) === 1), JSON.stringify(items.map((it) => cnt("get_root", (a) => a[0] === it.root))));
}
// B2. khong dem ket qua loi: loi roi goi lai phai thu lai nut
{
  const { issuer } = setupMany(1);
  const views = V.chainViews();
  failNext.set("has_active_did", 1);
  const a1 = await views.hasActiveDid(issuer.address);
  const a2 = await views.hasActiveDid(issuer.address);
  check("B2 has_active_did: lan 1 loi (500) => null; lan 2 THU LAI nut => true (khong dem null)", a1 === null && a2 === true && cnt("has_active_did") === 2, `a1=${a1} a2=${a2} calls=${cnt("has_active_did")}`);
  failNext.set("get_status_list", 1);
  const s1 = await views.getStatusList(issuer.address, 2);
  const s2 = await views.getStatusList(issuer.address, 2);
  check("B2 get_status_list: lan 1 loi => null; lan 2 thu lai nut => dai bit day du", s1 === null && s2 instanceof Uint8Array && s2.length === SIZE && cnt("get_status_list") === 2, `s1=${s1 === null} s2=${s2 === null ? "null" : (s2 as Uint8Array).length} calls=${cnt("get_status_list")}`);
  failNext.set("is_active_issuer", 1);
  const i1 = await views.isActiveIssuer(issuer.address);
  const i2 = await views.isActiveIssuer(issuer.address);
  check("B2 is_active_issuer: lan 1 loi => null; lan 2 thu lai nut => true", i1 === null && i2 === true && cnt("is_active_issuer") === 2, `i1=${i1} i2=${i2} calls=${cnt("is_active_issuer")}`);
}

// ---------- C. xac minh tung van bang doc lap (ham thuan de xuat verifyMany) ----------
{
  const { items } = setupMany(3);
  roots.get(items[2]!.root)!.delayMs = 1500; // van bang thu 3 cham
  const have = typeof V.verifyMany === "function";
  check("C ham thuan verifyMany(items, views, now, onResult) co trong verify.ts [CHO FIXER TACH HAM tu PendingCredentials.tsx]", have, "chua export verifyMany");
  if (have) {
    const done = new Map<string, number>();
    const t0 = performance.now();
    const p = V.verifyMany(items.map((it) => ({ id: it.id, payload: it.payload })), V.chainViews(), NOW, (id: string) => { done.set(id, Math.round(performance.now() - t0)); });
    await sleep(900);
    check("C sau 0,9 s, 2 van bang nhanh DA giao ket qua trong khi van bang cham (1,5 s) chua xong", done.has(items[0]!.id) && done.has(items[1]!.id) && !done.has(items[2]!.id), JSON.stringify([...done]));
    await p;
    check("C ket thuc: du 3 ket qua, van bang cham dat sau >= 1,4 s", done.size === 3 && (done.get(items[2]!.id) ?? 0) >= 1400, JSON.stringify([...done]));
  } else {
    check("C (bo qua) mot van bang cham khong chan cac van bang khac", false, "phu thuoc verifyMany");
  }
}

// ---------- D. bien: 0 muc, 1 muc, 50 muc cung don vi, nhieu don vi, cau dao bat giua chung ----------
{
  // D0: 0 muc => khong co loi goi nut nao (chainViews() chua duoc dung)
  setupMany(0);
  const r0 = await Promise.all([] as Promise<unknown>[]);
  check("D0 0 muc: khong ban trinh bay nao => 0 loi goi toi nut", r0.length === 0 && calls.length === 0, `${calls.length}`);
  if (typeof V.verifyMany === "function") {
    let n = 0; await V.verifyMany([], V.chainViews(), NOW, () => { n++; });
    check("D0 verifyMany([]) xong ngay, khong onResult, khong goi nut", n === 0 && calls.length === 0, `n=${n} calls=${calls.length}`);
  } else check("D0 verifyMany([]) [CHO FIXER]", false, "chua export verifyMany");
}
{
  // D1: 1 muc => moi view dung 1 lan
  const { issuer, items } = setupMany(1);
  const views = V.chainViews();
  const r = await V.verifyPayload(items[0]!.payload, views, NOW) as { overallValid: boolean | null };
  const sl = cnt("get_status_list", (a) => a[0] === issuer.address);
  check("D1 1 muc hop le: overallValid=true, get_status_list 3 lan (3 purpose), has_active_did 2 (issuer+holder), is_active_issuer 1", r.overallValid === true && sl === 3 && cnt("has_active_did") === 2 && cnt("is_active_issuer") === 1, `ov=${r.overallValid} sl=${sl} did=${cnt("has_active_did")} iss=${cnt("is_active_issuer")}`);
}
{
  // D50: 50 muc cung don vi => so loi goi KHONG ti le voi so muc
  const { issuer, items } = setupMany(50);
  const views = V.chainViews();
  const reps = await Promise.all(items.map((it) => V.verifyPayload(it.payload, views, NOW))) as Array<{ overallValid: boolean | null }>;
  check("D50 50 muc cung don vi: tat ca overallValid=true", reps.every((r) => r.overallValid === true), String(reps.filter((r) => r.overallValid !== true).length) + " khong dat");
  const sl = cnt("get_status_list", (a) => a[0] === issuer.address);
  check("D50 get_status_list tong 3 (khong phai 150); has_active_did 2; is_active_issuer 1", sl === 3 && cnt("has_active_did") === 2 && cnt("is_active_issuer") === 1, `sl=${sl} did=${cnt("has_active_did")} iss=${cnt("is_active_issuer")}`);
}
{
  // DM: 2 don vi (2 x 4 muc) dung chung chainViews(): moi don vi 3 dai bit, khong cheo nhau
  const a = setupMany(4); const callsA = calls.slice(); void callsA;
  const issuerA = a.issuer; const itemsA = a.items;
  // setupMany xoa trang thai cua lan truoc; dung lai nhu sau: dung nut cho A truoc khi dung B se mat A => dung chung bang cach nap lai A
  const b = (() => { const keepRoots = new Map(roots), keepDids = new Set(activeDids), keepIss = new Set(activeIssuers), keepBits = new Map(usedBits);
    const bb = setupMany(4);
    for (const [k, v] of keepRoots) roots.set(k, v); for (const x of keepDids) activeDids.add(x); for (const x of keepIss) activeIssuers.add(x); for (const [k, v] of keepBits) usedBits.set(k, v);
    return bb; })();
  const views = V.chainViews();
  const reps = await Promise.all([...itemsA, ...b.items].map((it) => V.verifyPayload(it.payload, views, NOW))) as Array<{ overallValid: boolean | null }>;
  check("DM 2 don vi x 4 muc: tat ca overallValid=true", reps.every((r) => r.overallValid === true), JSON.stringify(reps.map((r) => r.overallValid)));
  const sa = cnt("get_status_list", (x) => x[0] === issuerA.address), sb = cnt("get_status_list", (x) => x[0] === b.issuer.address);
  check("DM moi don vi DUNG 3 get_status_list, is_active_issuer moi don vi 1", sa === 3 && sb === 3 && cnt("is_active_issuer", (x) => x[0] === issuerA.address) === 1 && cnt("is_active_issuer", (x) => x[0] === b.issuer.address) === 1, `A=${sa} B=${sb}`);
}
{
  // DB: cau dao bat GIUA CHUNG: 6 muc, 3 loi goi dau treo => xac minh ket luan khong dat, khong goi them nut sau do
  const { items } = setupMany(6);
  hold = 3;
  const views = V.chainViews();
  const reps = await Promise.all(items.map((it) => V.verifyPayload(it.payload, views, NOW))) as Array<{ overallValid: boolean | null }>;
  check("DB cau dao bat giua chung: khong muc nao overallValid=true (chuoi khong tra loi thi khong dat)", reps.every((r) => r.overallValid !== true), JSON.stringify(reps.map((r) => r.overallValid)));
  // Sau 119 cac muc cung don vi dung chung loi goi (dem), nen co the chi co 1..3 loi goi that su toi nut; khong gia dinh dung 3.
  const held = Math.min(3, calls.length);
  check("DB so loi goi that toi nut tu 1 den 3 (khong vuot so loi goi bi giu)", calls.length >= 1 && calls.length <= 3, `tong=${calls.length}`);
  const at = calls[held - 1]!.t + 2300; // thoi diem cau dao bat (cac loi goi bi giu tra loi sau 2,3 s)
  const late = calls.filter((c, i) => i >= held && c.t >= at - 50).length;
  check("DB sau khi cau dao bat KHONG co loi goi moi toi nut (so loi goi sau moc = 0)", late === 0, `late=${late} tong=${calls.length}`);
}

{
  // E: mot muc NEM LOI khong lam mat ket qua cac muc khac trong verifyMany; ham khong nem.
  // verifyPayload nuot loi cua ChainViews va payload thieu truong (tra bao cao khong dat), chi NEM khi doc payload ngoai le; muc "nem" duoc tao that
  // bang payload co getter `evidence` nem loi (doc duoc xac nhan bang thu nghiem: vp/evidence/holderPublicKeyHex nem, cac truong khac duoc nuot).
  const { items } = setupMany(3);
  const views = V.chainViews();
  const badPayload = { ...items[1]!.payload }; delete badPayload.evidence;
  Object.defineProperty(badPayload, "evidence", { get() { throw new Error("boom: payload hong"); }, enumerable: true });
  const sets = items.map((it, i) => ({ id: it.id, payload: i === 1 ? badPayload : it.payload }));
  const got = new Map<string, boolean | null>();
  const errs: Array<[string, unknown]> = [];
  let threw = false;
  try { await V.verifyMany(sets, views, NOW, (id: string, rep: { overallValid: boolean | null }) => { got.set(id, rep.overallValid); }, (id: string, e: unknown) => { errs.push([id, e]); }); } catch { threw = true; }
  const okOthers = [items[0]!, items[2]!].every((it) => got.get(it.id) === true);
  check("E muc ngoai le (payload muc giua nem loi) khong lam mat 2 muc con lai: ca 2 overallValid=true, verifyMany khong nem", !threw && okOthers, `threw=${threw} got=${JSON.stringify([...got])}`);
  // A3 (122): muc nem loi bao qua onError DUNG 1 lan, dung id, kem doi tuong loi; KHONG co onResult cho muc do (giao dien coi la 'chua kiem duoc', khong 'dat' ngam).
  check("E (A3) muc nem loi bao qua onError dung 1 lan (id muc giua, Error 'boom'); khong co ket qua onResult cho muc do",
    errs.length === 1 && errs[0]![0] === items[1]!.id && errs[0]![1] instanceof Error && /boom/.test((errs[0]![1] as Error).message) && !got.has(items[1]!.id), JSON.stringify(errs.map((x) => [x[0], String(x[1])])));
  // Khong truyen onError: van khong nem (loi bi nuot, cac muc khac van xong).
  let threw2 = false; try { await V.verifyMany(sets, views, NOW); } catch { threw2 = true; }
  check("E (A3) khong truyen onError: muc loi bi nuot, verifyMany khong nem", !threw2);
  // Loi o onResult (ben nhan) khong lam mat muc khac va khong bi bao nhu loi xac minh.
  const errs2: string[] = []; let seen = 0;
  let rejected = "";
  try { await V.verifyMany(items.map((it) => ({ id: it.id, payload: it.payload })), views, NOW, () => { seen++; throw new Error("receiver"); }, (id: string) => { errs2.push(id); }); } catch (e) { rejected = String((e as Error)?.message ?? e); }
  check("E (A3) onResult nem loi: ca 3 muc van duoc giao (3 lan), KHONG bi bao qua onError, verifyMany khong reject", seen === 3 && errs2.length === 0 && rejected === "", `seen=${seen} errs=${errs2.length} rejected=${rejected}`);
}

{
  // H (V1): chainViews gom getRoot / getRootIndices THEO GOC: cung mot ChainViews, nhieu lan xac minh cung ban trinh bay => moi view toi nut dung 1 lan.
  // Gia tri ky vong theo dac ta gom (1 goc => 1 lan), khong tinh bang ham dang kiem.
  const { items } = setupMany(1);
  const views = V.chainViews();
  const reps = await Promise.all([0, 1, 2].map(() => V.verifyPayload(items[0]!.payload, views, NOW))) as Array<{ overallValid: boolean | null }>;
  const again = await V.verifyPayload(items[0]!.payload, views, NOW) as { overallValid: boolean | null };
  check("H gom theo goc: 3 lan song song + 1 lan sau, cung ChainViews => get_root dung 1 lan, get_root_indices dung 1 lan, ca 4 overallValid=true",
    reps.every((r) => r.overallValid === true) && again.overallValid === true && cnt("get_root") === 1 && cnt("get_root_indices") === 1, `get_root=${cnt("get_root")} indices=${cnt("get_root_indices")} ov=${JSON.stringify([...reps, again].map((r) => r.overallValid))}`);
}
{
  // H2 (V1): ket qua null (nut loi 1 lan) KHONG duoc dem: lan xac minh sau (cung ChainViews) hoi lai nut va dat. Rao: rootMemo xoa muc null.
  const { items } = setupMany(1);
  failNext.set("get_root", 1);
  const views = V.chainViews();
  const r1 = await V.verifyPayload(items[0]!.payload, views, NOW) as { overallValid: boolean | null };
  const r2 = await V.verifyPayload(items[0]!.payload, views, NOW) as { overallValid: boolean | null };
  check("H2 get_root loi 1 lan: lan 1 KHONG dat (chuoi khong tra loi), lan 2 (null khong bi dem) dat; get_root toi nut dung 2 lan",
    r1.overallValid !== true && r2.overallValid === true && cnt("get_root") === 2, `r1=${r1.overallValid} r2=${r2.overallValid} get_root=${cnt("get_root")}`);
}

{
  // F (dac ta 119.8): cau dao MEM (4 loi goi dau loi NHANH het luot thu), nut hoi lai => loi goi moi den sau duoc thu, true, dung 1 loi goi.
  //   (Cau dao do TREO la cung: ca G.)
  setupMany(1);
  fail429.set("has_active_did", 4);
  const views = V.chainViews();
  const a0 = "0x" + "b".repeat(64), a1 = "0x" + "a".repeat(64);
  activeDids.add(a0); activeDids.add(a1);
  const r0 = await views.hasActiveDid(a0);
  const before = calls.length;
  const r = await views.hasActiveDid(a1);
  check("F cau dao mem (loi nhanh het luot) roi nut hoi lai: loi goi moi den sau duoc thu, tra true, dung 1 loi goi", r0 === null && r === true && calls.length - before === 1, `r0=${r0} r=${r} them=${calls.length - before}`);
}

{
  // G: nut LUON treo (moi loi goi 2,3 s roi loi), 6 muc cung don vi => khong muc nao dat, <= 3 loi goi toi nut, thoi gian KET LUAN.
  // 120: ban dau so max 1 lan voi 4000 ms; do 15 lan thay ~1/4 lan ra 4,58 s (1 loi goi, 2 vong ~2,3 s) tren may 4 loi 3 GB (bai hoc 25:
  // nguong theo gia tri don le thi gion). Doi: 5 luot, TRUNG VI <= 4000 ms (spec 119.8), moi luot khong qua 6000 ms (khong "quay mai"),
  // moi luot: khong muc nao dat, <= 3 loi goi toi nut. Neu trung vi vuot 4000 ms thi do that su (khong phai nhieu).
  const runs: Array<{ ms: number; n: number; ok: boolean; ov: unknown[] }> = [];
  for (let k = 0; k < 5; k++) {
    const itemsG = setupMany(6).items;
    hold = 1000;
    const viewsG = V.chainViews();
    const t0 = performance.now();
    const reps = await Promise.all(itemsG.map((it) => V.verifyPayload(it.payload, viewsG, NOW))) as Array<{ overallValid: boolean | null }>;
    runs.push({ ms: Math.round(performance.now() - t0), n: calls.length, ok: reps.every((r) => r.overallValid !== true), ov: reps.map((r) => r.overallValid) });
    hold = 0;
  }
  const sorted = runs.map((r) => r.ms).sort((a, b) => a - b), med = sorted[2]!;
  check("G nut luon treo, 6 muc x 5 luot: khong muc nao dat, <= 3 loi goi toi nut moi luot", runs.every((r) => r.ok && r.n >= 1 && r.n <= 3), JSON.stringify(runs));
  check("G thoi gian ket luan: trung vi <= 4000 ms va moi luot <= 6000 ms", med <= 4000 && sorted[4]! <= 6000, `ms=${JSON.stringify(sorted)} trungvi=${med}`);
}

{
  // 124.3B (p120_h): cau dao MEM bat khi mot loi goi het luot thu (429 x4) trong luc cac loi goi khac DANG XEP HANG o acquire:
  // chung phai bi huy (tripEpoch tang) => khong loi goi nao toi nut. Dung: T = hasActiveDid(a) nhan 429 3 lan nhanh, lan 4 tre 800 ms
  // (giu suat); khi lan 4 dang bay, 2 loi goi getRoot (tre 1500 ms) giu 2 suat con lai, roi 6 hasActiveDid khac xep hang. 429 thu 4 den
  // => T het luot thu, bat cau dao mem; 6 loi goi cho phai tra null ma KHONG goi fetch (dem has_active_did cua cac dia chi do = 0).
  // Go `if (!chainDown) tripEpoch++` thi cac loi goi cho van goi nut (dem > 0).
  const { items } = setupMany(2);
  for (const it of items) roots.get(it.root)!.delayMs = 1500;
  fail429.set("has_active_did", 4);
  delayLast429.set("has_active_did", 800);
  const views = V.chainViews();
  const T = "0x" + "e".repeat(64);
  const waitAddrs = Array.from({ length: 6 }, (_, i) => "0x" + (i + 1).toString(16).padStart(64, "d"));
  const pT = views.hasActiveDid(T);
  for (let i = 0; i < 100 && cnt("has_active_did") < 4; i++) await sleep(50); // lan thu 4 cua T da toi nut (dang giu suat)
  const gotFourth = cnt("has_active_did") === 4;
  const blockers = items.map((it) => views.getRoot(it.root));
  await sleep(100);
  const waiters = waitAddrs.map((a) => views.hasActiveDid(a));
  const rT = await pT;
  const rw = await Promise.all(waiters);
  const afterWaiters = cnt("has_active_did", (a) => waitAddrs.includes(String(a[0])));
  await Promise.all(blockers);
  check("H3 (p120_h) T het luot thu 429 trong luc 6 loi goi dang xep hang: T = null, ca 6 = null", gotFourth && rT === null && rw.every((r: unknown) => r === null), `gotFourth=${gotFourth} T=${rT} cho=${JSON.stringify(rw)}`);
  check("H3 (p120_h) 6 loi goi dang cho KHONG goi fetch sau khi cau dao mem bat (dem has_active_did cua cac dia chi cho = 0)", afterWaiters === 0, `dem=${afterWaiters}`);
}

console.log(`\n${fail === 0 ? "TAT CA DAT" : "CO LOI"}: ${pass}/${pass + fail}`);
server.close();
process.exit(fail === 0 ? 0 : 1);
