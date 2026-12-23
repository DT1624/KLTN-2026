// Gói v3: cầu dao singleton, xác minh quy mô lớn (đếm lời gọi ⌈m/16⌉), verifyMany độc lập, nút treo/429.
// verify.ts THẬT (esbuild) nối fullnode GIẢ CÓ TRẠNG THÁI v3 (tests/e2e-ui/fake-chain-v3-http.mjs) qua một proxy mỏng chỉ để
// ĐẾM lời gọi /view theo tên hàm và gây lỗi (treo 2,3 s rồi 500, 429 nhanh, 500 nhanh, trễ theo hàm).
//   ../tests/node_modules/.bin/tsx tests/pending-scale-check.ts
// v2 → v3: bỏ get_status_list/has_active_did/is_active_issuer/get_root(_indices) (verify không còn gọi); đơn vị đếm là
// get_verify_bundle_multi: m lô khác nhau ⇒ ⌈m/16⌉ lời gọi, KHÔNG phụ thuộc số văn bằng mỗi lô (hợp đồng verifier_view: ≤16 gốc / lời gọi).
// Đồng hồ (bài học 35/38): thời gian đo bằng performance.now (đơn điệu); ngưỡng theo TRUNG VỊ nhiều lượt, có dư cho đồng hồ máy bị lùi.
import { buildSync } from "esbuild";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
// @ts-ignore: .mjs không có kiểu
import { startFakeChainV3Http } from "../../tests/e2e-ui/fake-chain-v3-http.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();
const sleep = (ms: number) => new Promise<void>((ok) => setTimeout(ok, ms));
const CONTRACT = "0x" + "c0".repeat(32);
const BUNDLE = "get_verify_bundle_multi";

// ---------- fullnode giả v3 + proxy đếm/gây lỗi ----------
const fake = await startFakeChainV3Http({ contract: CONTRACT, council: false, root: "0x" + "ab".repeat(32) });
const rawFetch = globalThis.fetch;
let calls: Array<{ fn: string; args: unknown[]; t: number }> = [];
let hold = 0;                                // N lời gọi đầu (mọi hàm) bị giữ 2300 ms rồi trả 500 (nút treo)
let fail429 = new Map<string, number>();     // tên hàm -> số lần trả 429 NHANH tiếp theo
let failNext = new Map<string, number>();    // tên hàm -> số lần trả 500 NHANH tiếp theo
let delayLast429 = new Map<string, number>(); // tên hàm -> ms trễ trước 429 CUỐI (< 2000 ms nên vẫn là lỗi NHANH)
let delayFn = new Map<string, number>();     // tên hàm -> ms trễ mọi lời gọi
let delayRoot = new Map<string, number>();   // gốc Merkle -> ms trễ lời gọi có chứa gốc đó (văn bằng chậm)
const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", async () => {
    res.setHeader("content-type", "application/json");
    if (req.url !== "/v1/view" || req.method !== "POST") { res.statusCode = 404; return void res.end("{}"); }
    const { function: fn, arguments: args } = JSON.parse(body) as { function: string; arguments: unknown[] };
    const name = fn.split("::").pop()!;
    calls.push({ fn: name, args, t: performance.now() });
    const out = (v: unknown) => res.end(JSON.stringify(v));
    if (hold > 0) { hold--; await sleep(2300); res.statusCode = 500; return out({ message: "nut treo gia lap" }); }
    const f4 = fail429.get(name) ?? 0;
    if (f4 > 0) { fail429.set(name, f4 - 1); if (f4 === 1 && delayLast429.has(name)) await sleep(delayLast429.get(name)!); res.statusCode = 429; return out({ message: "too many requests" }); }
    const f = failNext.get(name) ?? 0;
    if (f > 0) { failNext.set(name, f - 1); res.statusCode = 500; return out({ message: "loi gia lap" }); }
    if (delayFn.has(name)) await sleep(delayFn.get(name)!);
    for (const r of (Array.isArray(args[1]) ? args[1] : Array.isArray(args[0]) ? args[0] : []) as string[]) if (delayRoot.has(String(r))) { await sleep(delayRoot.get(String(r))!); break; }
    const r = await rawFetch(fake.base + "/view", { method: "POST", body });
    res.statusCode = r.status; res.end(await r.text());
  });
});
await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/v1`;

const bundled = buildSync({
  entryPoints: [resolve(here, "../src/lib/verify.ts")],
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: base, VITE_CHAIN_FAUCET: base, VITE_CONTRACT_ADDRESS: CONTRACT }) },
}).outputFiles[0].text;
const V = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as Record<string, any>;

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`);
};
const cnt = (fn: string, pred?: (a: unknown[]) => boolean) => calls.filter((c) => c.fn === fn && (!pred || pred(c.args))).length;

const bytesHex = (t: string) => "0x" + Buffer.from(t).toString("hex");
function mkWallet(): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role: "issuer", label: "x", keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
const regDid = (w: UnlockedWallet) => {
  const r = fake.chain.submit(w.address, { type: "entry_function_payload", function: `${fake.chain.C}::did_registry::register_did`, type_arguments: [],
    arguments: [bytesHex(w.did), bytesHex("bafkrei" + "a".repeat(52)), "0x" + "11".repeat(32)] });
  if (!r.accepted) throw new Error("register_did: " + JSON.stringify(r.body));
};
const reset = () => { calls = []; hold = 0; failNext = new Map(); fail429 = new Map(); delayLast429 = new Map(); delayFn = new Map(); delayRoot = new Map(); V.resetChainBreaker(); };
let nextStart = 0; // dải chỉ số không trùng nhau giữa các kịch bản (mỗi đơn vị cấp một danh sách riêng nên chỉ cần tăng dần cho từng đơn vị)
/** n bản trình bày, mỗi bản 1 văn bằng + 1 gốc riêng, CÙNG một đơn vị cấp và CÙNG một người học. */
function setupMany(n: number, perPayload = 1) {
  reset();
  const issuer = mkWallet(), holder = mkWallet();
  regDid(holder); regDid(issuer);
  let idx = 0;
  const items: Array<{ id: string; payload: any; roots: string[] }> = [];
  for (let k = 0; k < n; k++) {
    const vcs: any[] = [], evidence: any[] = [], roots: string[] = [];
    for (let j = 0; j < perPayload; j++) {
      const i = idx++;
      const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
      const entry = (p: "revocation" | "suspension") => ({ id: `${list(p)}#${i}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(i), statusListCredential: list(p) });
      const vc = {
        "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
        id: `urn:uuid:${crypto.randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
        validFrom: iso(NOW - 86_400_000),
        credentialSubject: { id: holder.did, "vnu:fullName": "Nguyen Van A", "vnu:major": "CNTT", "vnu:studentId": String(22028334 + i) },
        credentialStatus: [entry("revocation"), entry("suspension")],
      };
      const { root, proofs } = buildTree([leafOf(sha3_256Hex(vc))]);
      const sd = fake.seed({ issuer: issuer.address, root, vcType: 1, start: i, count: 1 });
      if (sd[0] !== 200) throw new Error("seed: " + JSON.stringify(sd[1]));
      vcs.push(vc); roots.push(root);
      evidence.push({ vcId: vc.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1, statusIndex: i, merkleRoot: root, merkleProof: proofs[0]!, proofValue: signMessage(issuer, canonicalize(vc)) });
    }
    const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: vcs, created: iso(NOW) };
    items.push({ id: vcs[0].id, roots, payload: { v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence } });
  }
  return { issuer, holder, items };
}
void nextStart;


const randRoot = () => "0x" + Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex");
type Rep = { overallValid: boolean | null };
const fnSet = () => [...new Set(calls.map((c) => c.fn))].sort().join();

// ---------- A. cầu dao: không gọi thêm nút sau khi bật ----------
{
  setupMany(1);
  hold = 3; // 3 lời gọi đầu (= MAX_INFLIGHT) treo 2,3 s rồi lỗi => "chậm" => chainDown = true
  const views = V.chainViews();
  const holder = "0x" + "9".repeat(64);
  const t0 = performance.now();
  const rs = await Promise.all(Array.from({ length: 12 }, () => views.getBundleMulti(holder, [randRoot()])));
  const ms = Math.round(performance.now() - t0);
  check("A 12 lời gọi song song, 3 lời gọi đầu treo rồi lỗi => tất cả null (chuỗi không trả lời)", rs.every((r: unknown) => r === null), JSON.stringify(rs.map((r: unknown) => r === null)));
  check("A sau khi cầu dao bật (nút treo), 9 lời gọi đang xếp hàng KHÔNG gọi thêm nút: tổng lời gọi tới nút = 3", calls.length === 3, `tong=${calls.length} trong ${ms} ms`);
  const lateBefore = calls.length;
  const late = await views.getBundleMulti(holder, [randRoot()]);
  check("A2 sau khi nút treo bật cầu dao cứng, lời gọi đến SAU trả null và KHÔNG tới nút (0 lời gọi thêm)", late === null && calls.length === lateBefore, `late=${JSON.stringify(late)} them=${calls.length - lateBefore}`);
  V.resetChainBreaker();
  const back = await views.getBundleMulti(holder, [randRoot()]);
  check("A3 resetChainBreaker (nút Kiểm lại): lời gọi tiếp theo lại được thử và trả lời", back !== null && calls.length === lateBefore + 1, `back=${back === null ? "null" : "ok"} them=${calls.length - lateBefore}`);
}

// ---------- B. nhiều bản trình bày cùng đơn vị, một chainViews() ----------
{
  const N = 6;
  const { items } = setupMany(N);
  const views = V.chainViews();
  const reps = await Promise.all(items.map((it) => V.verifyPayload(it.payload, views, NOW))) as Rep[];
  check(`B ${N} bản trình bày hợp lệ, dùng chung chainViews() => cả ${N} overallValid=true (thật sự đi hết đường)`, reps.every((r) => r.overallValid === true), JSON.stringify(reps.map((r) => r.overallValid)));
  check(`B mỗi bản (1 gốc) đúng 1 lời gọi ${BUNDLE}; không hàm nào khác (không get_status/getStatusList/hasActiveDid)`, cnt(BUNDLE) === N && fnSet() === BUNDLE, `${cnt(BUNDLE)} ${fnSet()}`);
  const sent = calls.flatMap((c) => c.args[1] as string[]);
  check("B mỗi gốc được hỏi đúng 1 lần (không lặp)", sent.length === N && new Set(sent).size === N && items.every((it) => sent.includes(it.roots[0]!)), `${sent.length}`);
}
// B2. kết quả lỗi không được đếm
{
  const { items } = setupMany(1);
  const views = V.chainViews();
  failNext.set(BUNDLE, 1);
  const r1 = await V.verifyPayload(items[0]!.payload, views, NOW) as Rep;
  const r2 = await V.verifyPayload(items[0]!.payload, views, NOW) as Rep;
  check("B2 gói gọn lỗi 1 lần: lần 1 KHÔNG đạt (không phải true), lần 2 THỬ LẠI nút => đạt; tới nút đúng 2 lần (null không bị đệm)", r1.overallValid !== true && r2.overallValid === true && cnt(BUNDLE) === 2, `r1=${r1.overallValid} r2=${r2.overallValid} calls=${cnt(BUNDLE)}`);
}

// B3. hasActiveDid: kết quả null (nút lỗi) KHÔNG được nhớ, lần sau hỏi lại nút; kết quả thật được nhớ (lần 3 không tới nút).
// Thêm ở đợt rà cuối P4: đột biến p120_f_cache_null_did (bỏ xoá null khỏi didMemo) từng sống vì không ca nào gọi hasActiveDid trực tiếp.
{
  reset();
  const w = mkWallet(); regDid(w);
  const views = V.chainViews();
  failNext.set("has_active_did", 1);
  const a = await views.hasActiveDid(w.address), b = await views.hasActiveDid(w.address), c = await views.hasActiveDid(w.address);
  check("B3 hasActiveDid: lần 1 nút lỗi => null; lần 2 hỏi lại => true (null không bị đệm); lần 3 dùng đệm: tới nút đúng 2 lần",
    a === null && b === true && c === true && cnt("has_active_did") === 2, `a=${a} b=${b} c=${c} toiNut=${cnt("has_active_did")}`);
}

// B4. getStatusList: như B3 cho danh sách trạng thái (đột biến p120_g_cache_null_list tương tự p120_f).
{
  reset();
  const w = mkWallet();
  const views = V.chainViews();
  failNext.set("get_status_list", 1);
  const a = await views.getStatusList(w.address, 1), b = await views.getStatusList(w.address, 1), c = await views.getStatusList(w.address, 1);
  check("B4 getStatusList: lần 1 nút lỗi => null; lần 2 hỏi lại => 16384 byte (null không bị đệm); lần 3 dùng đệm: tới nút đúng 2 lần",
    a === null && b instanceof Uint8Array && b.length === 16384 && c === b && cnt("get_status_list") === 2, `a=${a} b=${b?.length} c=${c === b} toiNut=${cnt("get_status_list")}`);
}

// ---------- C. xác minh từng văn bằng độc lập ----------
{
  const { items } = setupMany(3);
  delayRoot.set(items[2]!.roots[0]!, 1500); // văn bằng thứ 3 chậm
  const done = new Map<string, number>();
  const t0 = performance.now();
  const p = V.verifyMany(items.map((it) => ({ id: it.id, payload: it.payload })), V.chainViews(), NOW, (id: string) => { done.set(id, Math.round(performance.now() - t0)); });
  await sleep(900);
  check("C sau 0,9 s, 2 văn bằng nhanh ĐÃ giao kết quả trong khi văn bằng chậm (1,5 s) chưa xong", done.has(items[0]!.id) && done.has(items[1]!.id) && !done.has(items[2]!.id), JSON.stringify([...done]));
  await p;
  check("C kết thúc: đủ 3 kết quả, văn bằng chậm xong sau >= 1,4 s", done.size === 3 && (done.get(items[2]!.id) ?? 0) >= 1400, JSON.stringify([...done]));
}

// ---------- D. biên và quy mô: ⌈m/16⌉ ----------
{
  setupMany(0);
  let n = 0; await V.verifyMany([], V.chainViews(), NOW, () => { n++; });
  check("D0 verifyMany([]) xong ngay, không onResult, không gọi nút", n === 0 && calls.length === 0, `n=${n} calls=${calls.length}`);
}
for (const [m, want] of [[1, 1], [16, 1], [17, 2], [32, 2], [50, 4]] as const) {
  // MỘT bản trình bày chứa m văn bằng, mỗi văn bằng một gốc riêng ⇒ m gốc khác nhau ⇒ ⌈m/16⌉ lời gọi gói gọn.
  const { items } = setupMany(1, m);
  const r = await V.verifyPayload(items[0]!.payload, V.chainViews(), NOW) as Rep;
  const sent = calls.flatMap((c) => c.args[1] as string[]);
  check(`D m=${m} gốc trong một bản trình bày => ${want} lời gọi ${BUNDLE} (⌈${m}/16⌉), mỗi lời gọi <= 16 gốc, đủ m gốc không lặp, overallValid=true`,
    r.overallValid === true && cnt(BUNDLE) === want && fnSet() === BUNDLE && calls.every((c) => (c.args[1] as string[]).length <= 16) && sent.length === m && new Set(sent).size === m,
    `ov=${r.overallValid} calls=${cnt(BUNDLE)} fns=${fnSet()} sent=${sent.length}`);
}
{
  // 50 bản trình bày độc lập (mỗi bản 1 gốc), verifyMany dùng chung chainViews(): mỗi bản một lời gọi, không hơn; kết quả đều đạt.
  const { items } = setupMany(50);
  const got = new Map<string, boolean | null>();
  await V.verifyMany(items.map((it) => ({ id: it.id, payload: it.payload })), V.chainViews(), NOW, (id: string, rep: Rep) => { got.set(id, rep.overallValid); });
  check("D50 verifyMany 50 bản (1 gốc mỗi bản): đủ 50 kết quả đều true; đúng 50 lời gọi gói gọn (không nhân với số phép kiểm), không hàm khác",
    got.size === 50 && [...got.values()].every((v) => v === true) && cnt(BUNDLE) === 50 && fnSet() === BUNDLE, `got=${got.size} calls=${cnt(BUNDLE)} fns=${fnSet()}`);
}
{
  // DM: 2 đơn vị × 4 bản dùng chung chainViews()
  const a = setupMany(4); const itemsA = a.items;
  const b = setupMany(4); // setupMany đặt lại bộ đếm, không xoá trạng thái chuỗi giả
  calls = [];
  const reps = await Promise.all([...itemsA, ...b.items].map((it) => V.verifyPayload(it.payload, V.chainViews(), NOW))) as Rep[];
  check("DM 2 đơn vị × 4 bản: tất cả overallValid=true, 8 lời gọi gói gọn", reps.every((r) => r.overallValid === true) && cnt(BUNDLE) === 8, `${JSON.stringify(reps.map((r) => r.overallValid))} ${cnt(BUNDLE)}`);
}
{
  // DB: cầu dao bật GIỮA CHỪNG: 6 mục, 3 lời gọi đầu treo => không mục nào đạt, không gọi thêm nút sau đó
  const { items } = setupMany(6);
  hold = 3;
  const views = V.chainViews();
  const reps = await Promise.all(items.map((it) => V.verifyPayload(it.payload, views, NOW))) as Rep[];
  check("DB cầu dao bật giữa chừng: không mục nào overallValid=true (chuỗi không trả lời thì không đạt)", reps.every((r) => r.overallValid !== true), JSON.stringify(reps.map((r) => r.overallValid)));
  check("DB lời gọi thật sự tới nút = 3 (đúng số lời gọi bị giữ), 3 lời gọi còn lại bị huỷ khi cầu dao bật", calls.length === 3, `tong=${calls.length}`);
  const held = Math.min(3, calls.length);
  const at = calls[held - 1]!.t + 2300;
  const late = calls.filter((c, i) => i >= held && c.t >= at - 50).length;
  check("DB sau khi cầu dao bật KHÔNG có lời gọi mới tới nút", late === 0, `late=${late} tong=${calls.length}`);
}

{
  // E: một mục NÉM LỖI không làm mất kết quả các mục khác trong verifyMany; hàm không ném.
  const { items } = setupMany(3);
  const views = V.chainViews();
  const badPayload = { ...items[1]!.payload }; delete badPayload.evidence;
  Object.defineProperty(badPayload, "evidence", { get() { throw new Error("boom: payload hong"); }, enumerable: true });
  const sets = items.map((it, i) => ({ id: it.id, payload: i === 1 ? badPayload : it.payload }));
  const got = new Map<string, boolean | null>();
  const errs: Array<[string, unknown]> = [];
  let threw = false;
  try { await V.verifyMany(sets, views, NOW, (id: string, rep: Rep) => { got.set(id, rep.overallValid); }, (id: string, e: unknown) => { errs.push([id, e]); }); } catch { threw = true; }
  check("E mục ngoại lệ (payload mục giữa ném lỗi) không làm mất 2 mục còn lại: cả 2 overallValid=true, verifyMany không ném", !threw && [items[0]!, items[2]!].every((it) => got.get(it.id) === true), `threw=${threw} got=${JSON.stringify([...got])}`);
  check("E mục ném lỗi báo qua onError đúng 1 lần (id mục giữa, Error 'boom'); không có kết quả onResult cho mục đó",
    errs.length === 1 && errs[0]![0] === items[1]!.id && errs[0]![1] instanceof Error && /boom/.test((errs[0]![1] as Error).message) && !got.has(items[1]!.id), JSON.stringify(errs.map((x) => [x[0], String(x[1])])));
  let threw2 = false; try { await V.verifyMany(sets, views, NOW); } catch { threw2 = true; }
  check("E không truyền onError: mục lỗi bị nuốt, verifyMany không ném", !threw2);
  const errs2: string[] = []; let seen = 0; let rejected = "";
  try { await V.verifyMany(items.map((it) => ({ id: it.id, payload: it.payload })), views, NOW, () => { seen++; throw new Error("receiver"); }, (id: string) => { errs2.push(id); }); } catch (e) { rejected = String((e as Error)?.message ?? e); }
  check("E onResult ném lỗi: cả 3 mục vẫn được giao (3 lần), KHÔNG báo qua onError, verifyMany không reject", seen === 3 && errs2.length === 0 && rejected === "", `seen=${seen} errs=${errs2.length} rejected=${rejected}`);
}

{
  // H: cùng một ChainViews, cùng bản trình bày, nhiều lần: mỗi lần hợp lệ; ghi nhận số lời gọi (v3 không đệm theo gốc: mỗi lần verifyPayload một lời gọi gói gọn).
  const { items } = setupMany(1);
  const views = V.chainViews();
  const reps = await Promise.all([0, 1, 2].map(() => V.verifyPayload(items[0]!.payload, views, NOW))) as Rep[];
  const again = await V.verifyPayload(items[0]!.payload, views, NOW) as Rep;
  check("H cùng ChainViews, 3 lần song song + 1 lần sau: cả 4 overallValid=true; số lời gọi gói gọn <= 4 (mỗi lần xác minh tối đa 1)", [...reps, again].every((r) => r.overallValid === true) && cnt(BUNDLE) >= 1 && cnt(BUNDLE) <= 4 && fnSet() === BUNDLE, `calls=${cnt(BUNDLE)}`);
}

{
  // F: cầu dao MỀM (4 lời gọi đầu lỗi NHANH hết lượt thử), nút hỏi lại => lời gọi mới đến sau được thử, đúng 1 lời gọi.
  const { holder, items } = setupMany(2);
  fail429.set(BUNDLE, 4);
  const views = V.chainViews();
  const r0 = await views.getBundleMulti(holder.address, [items[0]!.roots[0]!]);
  const before = calls.length;
  const r = await views.getBundleMulti(holder.address, [items[1]!.roots[0]!]);
  check("F cầu dao mềm (lỗi nhanh hết lượt) rồi nút hỏi lại: lời gọi mới đến sau được thử, trả kết quả, đúng 1 lời gọi", r0 === null && r !== null && calls.length - before === 1, `r0=${r0 === null ? "null" : "ok"} r=${r === null ? "null" : "ok"} them=${calls.length - before}`);
}

{
  // G: nút LUÔN treo (mỗi lời gọi 2,3 s rồi lỗi), 6 mục cùng đơn vị => không mục nào đạt, <= 3 lời gọi tới nút, thời gian KẾT LUẬN.
  // Ngưỡng theo TRUNG VỊ 5 lượt (bài học 25), mỗi lượt không quá 6000 ms; đo bằng performance.now (đơn điệu, bài học 35).
  const runs: Array<{ ms: number; n: number; ok: boolean; ov: unknown[] }> = [];
  for (let k = 0; k < 5; k++) {
    const itemsG = setupMany(6).items;
    hold = 1000;
    const viewsG = V.chainViews();
    const t0 = performance.now();
    const reps = await Promise.all(itemsG.map((it) => V.verifyPayload(it.payload, viewsG, NOW))) as Rep[];
    runs.push({ ms: Math.round(performance.now() - t0), n: calls.length, ok: reps.every((r) => r.overallValid !== true), ov: reps.map((r) => r.overallValid) });
    hold = 0;
  }
  const sorted = runs.map((r) => r.ms).sort((a, b) => a - b), med = sorted[2]!;
  check("G nút luôn treo, 6 mục × 5 lượt: không mục nào đạt, <= 3 lời gọi tới nút mỗi lượt", runs.every((r) => r.ok && r.n >= 1 && r.n <= 3), JSON.stringify(runs));
  check("G thời gian kết luận: trung vị <= 4000 ms và mỗi lượt <= 6000 ms", med <= 4000 && sorted[4]! <= 6000, `ms=${JSON.stringify(sorted)} trungvi=${med}`);
}

{
  // H3: cầu dao MỀM bật khi một lời gọi hết lượt thử (429 ×4) trong lúc các lời gọi khác ĐANG XẾP HÀNG: chúng phải bị huỷ (tripEpoch).
  // T = gói gọn của gốc rT nhận 429 3 lần nhanh, lần 4 trễ 800 ms (giữ suất); 2 lời gọi get_batch_status (trễ 1500 ms) giữ 2 suất còn lại;
  // rồi 6 lời gọi gói gọn khác xếp hàng. 429 thứ 4 đến => T hết lượt thử, bật cầu dao mềm; 6 lời gọi chờ phải trả null mà KHÔNG gọi nút.
  const { holder, items } = setupMany(2);
  for (const it of items) delayRoot.set(it.roots[0]!, 1500);
  const T = randRoot();
  fail429.set(BUNDLE, 4);
  delayLast429.set(BUNDLE, 800);
  const views = V.chainViews();
  const waitRoots = Array.from({ length: 6 }, () => randRoot());
  const pT = views.getBundleMulti(holder.address, [T]);
  for (let i = 0; i < 100 && cnt(BUNDLE) < 4; i++) await sleep(50); // lần thử 4 của T đã tới nút (đang giữ suất)
  const gotFourth = cnt(BUNDLE) === 4;
  const blockers = items.map((it) => views.getBatchStatus([it.roots[0]!]));
  await sleep(100);
  const waiters = waitRoots.map((r) => views.getBundleMulti(holder.address, [r]));
  const rT = await pT;
  const rw = await Promise.all(waiters);
  const afterWaiters = cnt(BUNDLE, (a) => (a[1] as string[]).some((x) => waitRoots.includes(x)));
  await Promise.all(blockers);
  check("H3 T hết lượt thử 429 trong lúc 6 lời gọi đang xếp hàng: T = null, cả 6 = null", gotFourth && rT === null && rw.every((r: unknown) => r === null), `gotFourth=${gotFourth} T=${rT} cho=${JSON.stringify(rw)}`);
  check("H3 6 lời gọi đang chờ KHÔNG gọi fetch sau khi cầu dao mềm bật (đếm lời gọi của các gốc chờ = 0)", afterWaiters === 0, `dem=${afterWaiters}`);
}

console.log(`\n${fail === 0 ? "TAT CA DAT" : "CO LOI"}: ${pass}/${pass + fail}`);
server.close(); await fake.close();
process.exit(fail === 0 ? 0 : 1);
