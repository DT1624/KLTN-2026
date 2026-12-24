// A2: đối chiếu hai nút chuỗi (verify.ts readChecked + chain.ts nút phụ).
//   ../tests/node_modules/.bin/tsx tests/chain-sources-check.ts
// verifyPayload + chainViews() THẬT (bundle bằng esbuild, mỗi kịch bản một bản nạp mới nên cầu dao nút phụ về số 0) nối HAI fullnode giả
// có trạng thái ở mức fetch: nút chính (VITE_CHAIN_FULLNODE) và nút phụ (VITE_CHAIN_FULLNODES, URL mang khoá giả). Mỗi nút có đầu sổ
// cái riêng (ledger_version, giờ), lịch sử thế giới theo phiên bản, và có thể nói dối bằng cách sửa JSON trả về. Đếm mọi lời gọi từng nút.
import { buildSync } from "esbuild";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import { chainReply, newBatch, newIssuer, newWorld, rootKeyOf, type FakeWorld } from "./support/fake-views-v3";

const here = dirname(fileURLToPath(import.meta.url));
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();
const HEAD_TS = Math.floor(NOW / 1000);

const P = "https://nut-chinh.example.test/v1";
const SECRET = "KHOABIMATGIA0123456789";
const S_HOST = "nut-phu.example.test";
const S = `https://${S_HOST}/v2/${SECRET}`;
const APTOS_KEY = "khoa-aptos-gia-chi-nut-chinh";
const CONTRACT = "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01";

type Fault = "ok" | "s401" | "s403" | "s429" | "s500" | "s404" | "hang" | "neterr" | "junk" | "badjson";
interface Node {
  world: FakeWorld; history: Map<string, FakeWorld>; version: number; ts: number; fault: Fault;
  /** Sửa JSON trả về (nói dối). Nhận tên hàm ngắn và mảng kết quả. */
  lie?: (fn: string, out: any[], version: string | null) => void;
  calls: Array<{ path: string; fn: string; version: string | null; auth: string | null }>;
}
const newNode = (world: FakeWorld): Node => ({ world, history: new Map(), version: 1000, ts: HEAD_TS, fault: "ok", calls: [] });
let primary: Node, secondary: Node;

const realFetch = globalThis.fetch;
globalThis.fetch = (async (input: any, init?: any) => {
  const url = String(input?.url ?? input);
  const node = url.startsWith(P + "/") ? primary : url.startsWith(S + "/") ? secondary : null;
  if (!node) return realFetch(input, init);
  const u = new URL(url);
  const path = u.pathname.slice(new URL(node === primary ? P : S).pathname.length);
  const version = u.searchParams.get("ledger_version");
  const b = init?.body ? (JSON.parse(String(init.body)) as { function: string; arguments: unknown[] }) : null;
  const fn = b ? b.function.split("::").slice(1).join("::") : "";
  node.calls.push({ path, fn, version, auth: new Headers(init?.headers).get("authorization") });
  const res = (status: number, body: unknown) => new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
  if (node.fault === "neterr") throw new TypeError("fetch failed: " + url);
  if (node.fault === "hang") {
    return new Promise<Response>((_, bad) => init?.signal?.addEventListener("abort", () => bad(new Error("aborted"))));
  }
  if (node.fault === "junk") return res(200, { khong: "phai mang" });
  if (node.fault === "badjson") return res(200, "<html>khong phai json");
  if (node.fault !== "ok") return res(Number(node.fault.slice(1)), { message: "loi gia lap " + url });
  if (!b) return res(200, { ledger_version: String(node.version), ledger_timestamp: String(node.ts * 1_000_000) });
  const world = (version !== null ? node.history.get(version) : undefined) ?? node.world;
  let out: any[] | undefined;
  if (fn === "verifier_view::get_identity") {
    const a = String(b.arguments[0]);
    out = [{ did_active: true, issuer_active: true, auth_key: world.holderAuth ? world.holderAuth(a) : a }];
  } else out = (await chainReply(world, b.function, b.arguments)) as any[] | undefined;
  if (!out) return res(404, { message: "khong co ham" });
  const copy = structuredClone(out);
  node.lie?.(fn, copy, version);
  return res(200, copy);
}) as typeof fetch;

// ---------- console: mọi thứ sản phẩm in ra phải không chứa URL/khoá nút phụ ----------
const consoleOut: string[] = [];
const realLog = console.log;
for (const m of ["log", "info", "warn", "error", "debug", "trace"] as const) {
  (console as any)[m] = (...a: unknown[]) => { consoleOut.push(a.map((x) => (x instanceof Error ? x.stack + " " + String(x.message) : typeof x === "string" ? x : JSON.stringify(x))).join(" ")); };
}

const bundleText = (fullnodes: string) => buildSync({
  stdin: { contents: 'export * from "./verify"; export * as C from "./chain";', resolveDir: resolve(here, "../src/lib"), loader: "ts" },
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: P, VITE_CHAIN_FULLNODES: fullnodes, VITE_CHAIN_API_KEY: APTOS_KEY, VITE_CONTRACT_ADDRESS: CONTRACT }) },
}).outputFiles[0]!.text;
const texts = new Map<string, string>();
let loads = 0;
async function load(fullnodes: string = S): Promise<Record<string, any>> {
  let t = texts.get(fullnodes);
  if (!t) texts.set(fullnodes, (t = bundleText(fullnodes)));
  return await import("data:text/javascript;base64," + Buffer.from(t + `\n//${++loads}`).toString("base64"));
}

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail: unknown = "") => {
  if (ok) pass++; else fail++;
  realLog(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail !== "" ? "  -> " + String(typeof detail === "string" ? detail : JSON.stringify(detail)).slice(0, 700) : ""}`);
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
const START = 100, IDXS = [START, START + 1, START + 2];
const holder = mkWallet(), issuer = mkWallet(), other = mkWallet();
const vcs = IDXS.map((i) => buildVc(issuer, holder.did, i));
const tree = buildTree(vcs.map((v) => leafOf(sha3_256Hex(v))));
const evidence = vcs.map((v, k) => ({ vcId: v.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1, statusIndex: IDXS[k], merkleRoot: tree.root, merkleProof: tree.proofs[k]!, proofValue: signMessage(issuer, canonicalize(v)) }));
const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: vcs, created: iso(NOW) };
const payload = { v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence };

const worldWith = (o: { revoked?: number[]; batch?: Record<string, unknown> } = {}): FakeWorld => {
  const w = newWorld();
  w.batches.set(rootKeyOf(tree.root), newBatch({ issuer: issuer.address, vcType: 1, start: START, count: 3, revokedIdx: new Set(o.revoked ?? []), ...(o.batch ?? {}) }));
  w.issuers.set(issuer.address, newIssuer());
  return w;
};
const fresh = (w: FakeWorld = worldWith()) => { primary = newNode(w); secondary = newNode(w); };
const run = async (V: Record<string, any>, views = V.chainViews({ crossCheck: true })) =>
  V.verifyPayload(payload, views, NOW) as Promise<{ overallValid: boolean | null; checks: any[]; statusByVcId: Record<string, any> }>;

const reports: unknown[] = [];
const srcChecks = (r: any) => r.checks.filter((c: any) => c.id === "chain-sources");
const states = (r: any) => Object.values(r.statusByVcId).map((s: any) => s.state);
const two = (r: any) => srcChecks(r).length === 3 && srcChecks(r).every((c: any) => c.passed === true && c.advisory === true && c.code === undefined);
const single = (r: any) => srcChecks(r).length === 3 && srcChecks(r).every((c: any) => c.passed === true && c.advisory === true && c.code === "single-source");
const diverged = (r: any) => srcChecks(r).length === 3 && srcChecks(r).every((c: any) => c.passed === null && c.advisory !== true);
/** Phép dựa vào dữ liệu gói gọn: khi hai nguồn lệch thì KHÔNG phép nào được kết luận true hay false từ dữ liệu đó. */
const CHAIN_IDS = ["root-anchored", "vc-type", "root-not-revoked", "vc-not-revoked", "vc-not-suspended", "root-not-held", "issuer-signature"];
const concluded = (r: any) => r.checks.filter((c: any) => CHAIN_IDS.includes(c.id) && c.passed !== null).map((c: any) => `${c.id}=${c.passed}`);
const valid = async (V: Record<string, any>) => { const r = await run(V); reports.push(r); return r; };

try {
  // ---------- C1. hai nút khớp ----------
  {
    const V = await load(); fresh();
    const r = await valid(V);
    check("C1 hai nút khớp ⇒ 'two' (phép tham khảo đạt cho cả 3 văn bằng), overallValid=true, mọi văn bằng 'valid'",
      two(r) && r.overallValid === true && states(r).join() === "valid,valid,valid", { s: srcChecks(r), o: r.overallValid });
    check("C1 mỗi nút đúng 1 lời gọi view, không lời gọi đầu sổ cái, không ledger_version",
      primary.calls.length === 1 && secondary.calls.length === 1 && primary.calls[0]!.version === null && secondary.calls[0]!.version === null, { p: primary.calls, s: secondary.calls });
    check("C1 nút chính có Authorization (khoá Aptos), nút phụ KHÔNG có Authorization", primary.calls[0]!.auth === `Bearer ${APTOS_KEY}` && secondary.calls.every((c) => c.auth === null), secondary.calls);
  }

  // ---------- C2. nói dối từng trường, nút phụ rồi nút chính ----------
  {
    const root0 = (f: (rt: any) => void) => (fn: string, out: any[]) => { if (fn.endsWith("get_verify_bundle_multi")) f(out[0].roots[0]); };
    const bun = (f: (b: any) => void) => (fn: string, out: any[]) => { if (fn.endsWith("get_verify_bundle_multi")) f(out[0]); };
    const LIES: Array<[string, (fn: string, out: any[]) => void]> = [
      ["gốc: exists", root0((x) => { x.batch.exists = false; })],
      ["gốc: người neo", root0((x) => { x.batch.issuer = other.address; })],
      ["gốc: loại văn bằng", root0((x) => { x.batch.vc_type = "2"; })],
      ["gốc: start", root0((x) => { x.batch.start = "101"; })],
      ["gốc: thời điểm neo", root0((x) => { x.batch.anchored_at = "1600000000"; })],
      ["gốc bị thu hồi cả lô", root0((x) => { x.batch.revoked = true; x.batch.revoked_at = "1700000001"; })],
      ["bit thu hồi một văn bằng", root0((x) => { x.batch.revoked_bits = "0x80"; })],
      ["bit tạm ngưng", root0((x) => { x.batch.suspended_bits = "0x40"; })],
      ["held (tạm ngưng gốc)", root0((x) => { x.batch.held = true; x.batch.held_at = "1700000001"; })],
      ["mã lý do", root0((x) => { x.batch.reason_code = 3; })],
      ["cửa sổ: valid_at_anchor", root0((x) => { x.valid_at_anchor = false; })],
      ["cửa sổ: window_index", root0((x) => { x.window_index = "0"; })],
      ["khoá đơn vị lúc neo", root0((x) => { x.issuer_key = "0x" + "ab".repeat(32); })],
      ["khoá đơn vị: có lịch sử", root0((x) => { x.issuer_key_has_history = true; })],
      ["khoá đơn vị: trạng thái", root0((x) => { x.issuer_key_status = 2; })],
      ["người giữ: DID hoạt động", bun((b) => { b.holder_did_active = false; })],
      ["người giữ: khoá hiện hành", bun((b) => { b.holder_auth_key = "0x" + "cd".repeat(32); })],
      ["đơn vị: DID hoạt động", bun((b) => { b.issuers[0].did_active = false; })],
      ["đơn vị: active", bun((b) => { b.issuers[0].active = false; })],
      ["đơn vị: trạng thái vai trò", bun((b) => { b.issuers[0].role_status = 2; })],
      ["đơn vị: mặt nạ loại", bun((b) => { b.issuers[0].vc_type_mask = "0"; })],
      ["đơn vị: hết hạn", bun((b) => { b.issuers[0].expires_at = "1"; })],
      ["đơn vị: người phê duyệt", bun((b) => { b.issuers[0].approved_by = other.address; })],
      ["đơn vị: đơn vị kế nhiệm", bun((b) => { b.issuers[0].successor = other.address; })],
      ["đơn vị: số cửa sổ", bun((b) => { b.issuers[0].windows = [{}]; })],
      ["đơn vị: CID chứng thư", bun((b) => { b.issuers[0].delegation_vc_cid = "0x6261"; })],
      ["đơn vị: băm chứng thư", bun((b) => { b.issuers[0].delegation_vc_hash = "0x" + "12".repeat(32); })],
    ];
    for (const who of ["phụ", "chính"] as const) {
      const bad: string[] = [];
      for (const [name, lie] of LIES) {
        const V = await load(); fresh();
        (who === "phụ" ? secondary : primary).lie = lie;
        const r = await valid(V);
        const c = concluded(r);
        const ok = diverged(r) && r.overallValid !== true && r.overallValid === null
          && states(r).every((s) => s === "unknown") && c.filter((x: string) => !x.startsWith("issuer-signature")).length === 0;
        if (!ok) bad.push(`${name}: diverged=${diverged(r)} overall=${r.overallValid} states=${states(r)} kết luận từ dữ liệu lệch=${c.join(",")}`);
      }
      check(`C2 nút ${who} nói dối từng trường (${LIES.length} trường) ⇒ 'chain-sources' chưa kiểm được (phép chính), overallValid=null, mọi văn bằng 'unknown', không phép nào kết luận từ dữ liệu lệch`, bad.length === 0, bad.join(" | "));
    }
    const V = await load(); fresh();
    secondary.lie = root0((x) => { x.batch.revoked_bits = "0x80"; });
    await run(V);
    const sv = secondary.calls.filter((c) => c.version !== null), pv = primary.calls.filter((c) => c.version !== null);
    check("C2 lệch ⇒ đọc đầu sổ cái hai nút rồi hỏi lại cả hai ở CÙNG ledger_version",
      pv.length === 1 && sv.length === 1 && pv[0]!.version === sv[0]!.version && primary.calls.some((c) => c.path === "/" && c.fn === "") && secondary.calls.some((c) => c.path === "/"), { p: primary.calls, s: secondary.calls });
    check("C2 Authorization không bao giờ đi sang nút phụ (kể cả đọc đầu sổ cái và hỏi lại)", secondary.calls.length >= 3 && secondary.calls.every((c) => c.auth === null), secondary.calls);
  }

  // ---------- C3. trễ khối và kịch bản nút chậm che thu hồi ----------
  const lagCase = async (V: Record<string, any>, behind: "primary" | "secondary", lagS: number) => {
    const before = worldWith(), after = worldWith({ revoked: [START] });
    primary = newNode(after); secondary = newNode(after);
    const slow = behind === "primary" ? primary : secondary, fast = behind === "primary" ? secondary : primary;
    slow.world = before; slow.version = 900; slow.ts = HEAD_TS - lagS;
    // Ở phiên bản 900 nút nhanh cũng thấy thế giới cũ.
    fast.version = 1000; fast.history.set("900", before); slow.history.set("900", before);
    return valid(V);
  };
  for (const behind of ["primary", "secondary"] as const) {
    const V1 = await load();
    const r1 = await lagCase(V1, behind, 30);
    check(`C3 nút ${behind === "primary" ? "chính" : "phụ"} trễ 30 s: hỏi lại cùng ledger_version 900 ⇒ hai nguồn khớp ('two')`,
      two(r1) && r1.overallValid === true && primary.calls.some((c) => c.version === "900") && secondary.calls.some((c) => c.version === "900"), { s: srcChecks(r1), o: r1.overallValid, p: primary.calls });
    const V2 = await load();
    const r2 = await lagCase(V2, behind, 60);
    check(`C3 nút ${behind === "primary" ? "chính" : "phụ"} trễ đúng 60 s (biên) ⇒ vẫn hỏi lại, 'two'`, two(r2), srcChecks(r2));
    for (const lag of [61, 600]) {
      const V3 = await load();
      const r3 = await lagCase(V3, behind, lag);
      check(`C3 nút ${behind === "primary" ? "chính" : "phụ"} chậm ${lag} s che việc thu hồi ⇒ KHÔNG đọc lại ở bản cũ: lệch, overallValid=null, không văn bằng nào 'valid'`,
        diverged(r3) && r3.overallValid === null && !states(r3).includes("valid") && primary.calls.every((c) => c.version === null) && secondary.calls.every((c) => c.version === null),
        { s: srcChecks(r3), o: r3.overallValid, st: states(r3), p: primary.calls });
    }
  }
  {
    // Không đọc được đầu sổ cái của một nút ⇒ không đoán: lệch.
    const V = await load(); fresh();
    secondary.lie = (fn, out, version) => { if (version === null && fn.endsWith("bundle_multi")) out[0].roots[0].batch.revoked_bits = "0x80"; };
    const orig = secondary;
    Object.defineProperty(orig, "ts", { get: () => 0 });
    const r = await valid(V);
    check("C3 đầu sổ cái nút phụ sai dạng (giờ = 0) ⇒ không hỏi lại, kết luận lệch", diverged(r) && secondary.calls.every((c) => c.version === null), { s: srcChecks(r), c: secondary.calls });
  }

  // ---------- C4. nút phụ hỏng ----------
  for (const f of ["s401", "s403", "s429"] as const) {
    const V = await load(); fresh(); secondary.fault = f;
    const r = await valid(V);
    check(`C4 nút phụ ${f.slice(1)} ⇒ một nguồn, overallValid=true, mọi văn bằng 'valid'`, single(r) && r.overallValid === true && states(r).join() === "valid,valid,valid", { s: srcChecks(r), o: r.overallValid });
    const before = secondary.calls.length;
    const r2 = await valid(V);
    check(`C4 sau ${f.slice(1)}: cầu dao ngừng hỏi nút phụ (lần xác minh sau 0 lời gọi), vẫn một nguồn`, before === 1 && secondary.calls.length === 1 && single(r2), { n: secondary.calls.length });
    const realNow = performance.now.bind(performance);
    try {
      let skew = 59_000;
      performance.now = () => realNow() + skew;
      await run(V);
      check(`C4 sau ${f.slice(1)}: 59 s sau vẫn ngừng hỏi`, secondary.calls.length === 1, secondary.calls.length);
      skew = 61_000; secondary.fault = "ok";
      const r3 = await valid(V);
      check(`C4 sau ${f.slice(1)}: 61 s sau hỏi lại, nút phụ sống ⇒ 'two'`, secondary.calls.length === 2 && two(r3), { n: secondary.calls.length, s: srcChecks(r3) });
    } finally { performance.now = realNow; }
  }
  for (const f of ["s500", "neterr", "badjson"] as const) {
    const V = await load(); fresh(); secondary.fault = f;
    const rs = [];
    for (let i = 0; i < 5; i++) rs.push(await valid(V));
    check(`C4 nút phụ ${f} liên tiếp ⇒ mỗi lần một nguồn; sau 3 lần hỏng thì ngừng hỏi (5 lượt xác minh = 3 lời gọi)`,
      rs.every((r) => single(r) && r.overallValid === true) && secondary.calls.length === 3, { n: secondary.calls.length, s: rs.map((r) => single(r)) });
  }
  {
    const V = await load(); fresh(); secondary.fault = "s404";
    for (let i = 0; i < 5; i++) await valid(V);
    check("C4 nút phụ 404 (vẫn trả lời) ⇒ không bật cầu dao (5 lượt = 5 lời gọi), một nguồn", secondary.calls.length === 5, secondary.calls.length);
  }
  {
    const V = await load(); fresh(); secondary.fault = "junk";
    const r = await valid(V);
    check("C4 nút phụ trả JSON không phải mảng ⇒ một nguồn, không coi là lệch", single(r) && r.overallValid === true, srcChecks(r));
  }
  {
    const V = await load(); fresh(); secondary.fault = "hang";
    const t0 = performance.now();
    const r = await valid(V);
    const ms = performance.now() - t0;
    check(`C4 nút phụ treo ⇒ một nguồn, overallValid=true, xác minh xong trong hạn chờ 4 s của nút phụ (đo ${Math.round(ms)} ms, trần 5500)`,
      single(r) && r.overallValid === true && ms >= 3900 && ms < 5500, { ms, s: srcChecks(r) });
    await run(V); await run(V);
    const n = secondary.calls.length;
    const t1 = performance.now();
    await run(V);
    check("C4 nút phụ treo 3 lần ⇒ lượt thứ 4 không hỏi và không chờ nữa", n === 3 && secondary.calls.length === 3 && performance.now() - t1 < 1000, { n: secondary.calls.length, ms: performance.now() - t1 });
  }

  // ---------- C5. nút chính chết / cả hai chết ----------
  for (const f of ["s500", "neterr"] as const) {
    const V = await load(); fresh(); primary.fault = f;
    const r = await valid(V);
    check(`C5 nút chính ${f} ⇒ dùng dữ liệu nút phụ, ghi một nguồn, overallValid=true`, single(r) && r.overallValid === true && states(r).join() === "valid,valid,valid", { s: srcChecks(r), o: r.overallValid });
  }
  {
    const V = await load(); fresh(worldWith({ revoked: [START + 1] })); primary.fault = "neterr";
    const r = await valid(V);
    check("C5 nút chính chết, nút phụ báo văn bằng thứ hai bị thu hồi ⇒ đúng văn bằng đó 'revoked'", states(r).join() === "valid,revoked,valid" && single(r), states(r));
  }
  {
    const V = await load(); fresh(); primary.fault = "neterr"; secondary.fault = "neterr";
    const r = await valid(V);
    check("C5 cả hai nút chết ⇒ overallValid=null, mọi văn bằng 'unknown', không phép 'chain-sources' nào, không phép nào thành false",
      r.overallValid === null && states(r).every((s) => s === "unknown") && srcChecks(r).length === 0 && r.checks.every((c: any) => c.passed !== false), { o: r.overallValid, st: states(r) });
  }

  // ---------- C6. biến trống / không dùng được ⇒ y như trước ----------
  {
    const V0 = await load(""); fresh();
    const r0 = await valid(V0);
    const base = primary.calls.length, ids = r0.checks.map((c: any) => `${c.id}:${c.passed}`).join();
    check("C6 VITE_CHAIN_FULLNODES trống ⇒ 1 lời gọi nút chính, 0 nút phụ, không phép 'chain-sources', secondaryEnabled=false",
      base === 1 && secondary.calls.length === 0 && srcChecks(r0).length === 0 && V0.C.secondaryEnabled() === false && r0.overallValid === true, { base, s: secondary.calls.length });
    const V1 = await load(); fresh();
    const r1 = await valid(V1);
    check("C6 bật đối chiếu chỉ THÊM phép 'chain-sources' (số phép = trống + 3), mọi phép khác giữ nguyên kết quả và thứ tự",
      r1.checks.length === r0.checks.length + 3 && r1.checks.filter((c: any) => c.id !== "chain-sources").map((c: any) => `${c.id}:${c.passed}`).join() === ids, { a: r0.checks.length, b: r1.checks.length });
    const V2 = await load(`http://${S_HOST}/v2/${SECRET},${P},${S}?k=1,khong-phai-url`); fresh();
    const r2 = await valid(V2);
    check("C6 danh sách chỉ gồm mục không dùng được (http, trùng máy chủ, query, sai dạng) ⇒ tắt đối chiếu, 0 lời gọi phụ",
      V2.C.secondaryEnabled() === false && secondary.calls.length === 0 && primary.calls.length === 1 && srcChecks(r2).length === 0, V2.C.secondaryEnabled());
    const V3 = await load(); fresh();
    await V3.verifyPayload(payload, V3.chainViews(), NOW);
    check("C6 chainViews() mặc định (nhận văn bằng, trang khác) không hỏi nút phụ dù đã cấu hình", secondary.calls.length === 0 && primary.calls.length === 1, secondary.calls);
  }
  {
    // Chỉ bên xác minh bật đối chiếu: PendingCredentials (nhận văn bằng) và mọi nơi khác dùng chainViews() trần.
    const src = resolve(here, "../src");
    const files = (d: string): string[] => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(d, e.name)) : /\.tsx?$/.test(e.name) ? [join(d, e.name)] : []));
    const cross = files(src).filter((f) => /chainViews\(\{\s*crossCheck/.test(readFileSync(f, "utf8"))).map((f) => relative(src, f)).sort();
    check("C6 chỉ pages/Verify.tsx, components/BulkVerify.tsx, components/VerifyRequestPanel.tsx bật crossCheck (PendingCredentials không)",
      cross.join() === "components/BulkVerify.tsx,components/VerifyRequestPanel.tsx,pages/Verify.tsx", cross.join());
  }

  // ---------- C7. khoá đơn vị cấp (getIdentity) và pickSecondary ----------
  {
    const V = await load(); fresh();
    const a = await V.chainViews({ crossCheck: true }).getIdentity(issuer.address);
    check("C7 getIdentity hai nút khớp ⇒ sources='two'", a?.sources === "two", a);
    const V2 = await load(); fresh();
    secondary.lie = (fn, out) => { if (fn.endsWith("get_identity")) out[0].auth_key = "0x" + "ee".repeat(32); };
    const b = await V2.chainViews({ crossCheck: true }).getIdentity(issuer.address);
    check("C7 getIdentity nút phụ nói dối khoá ⇒ sources='diverged'", b?.sources === "diverged", b);
    const V3 = await load(); fresh(); secondary.fault = "s429";
    const c = await V3.chainViews({ crossCheck: true }).getIdentity(issuer.address);
    check("C7 getIdentity nút phụ 429 ⇒ sources='single' (không ghi thành hai nguồn)", c?.sources === "single", c);
    // Đường khoá xoay ngoài key_history (status 2): phép chữ ký hỏi getIdentity; lệch ở đó ⇒ không kết luận.
    const rotated = worldWith({ batch: { keyStatus: 2 } });
    const k2 = mkWallet();
    const ev2 = evidence.map((e, i) => ({ ...e, issuerPublicKeyHex: k2.publicKeyHex, proofValue: signMessage(k2, canonicalize(vcs[i]!)) }));
    const V4 = await load(); fresh(rotated);
    const agree = (fn: string, out: any[]) => { if (fn.endsWith("get_identity")) out[0].auth_key = k2.address; };
    primary.lie = agree; secondary.lie = agree;
    const r4 = await V4.verifyPayload({ ...payload, evidence: ev2 }, V4.chainViews({ crossCheck: true }), NOW);
    const sig4 = r4.checks.filter((x: any) => x.id === "issuer-signature").map((x: any) => x.passed);
    check("C7 khoá ngoài key_history, hai nút cùng xác nhận khoá hiện hành ⇒ chữ ký đạt, 'two'", sig4.join() === "true,true,true" && srcChecks(r4).every((x: any) => x.passed === true && !x.code), { sig4, s: srcChecks(r4) });
    const V5 = await load(); fresh(rotated);
    primary.lie = agree;
    const r5 = await V5.verifyPayload({ ...payload, evidence: ev2 }, V5.chainViews({ crossCheck: true }), NOW);
    const sig5 = r5.checks.filter((x: any) => x.id === "issuer-signature").map((x: any) => x.passed);
    check("C7 một nút nói dối khoá hiện hành của đơn vị ⇒ chữ ký đơn vị cấp null (không đạt nhầm), chain-sources null, overallValid=null",
      sig5.join() === ",," && sig5.every((x: unknown) => x === null) && diverged(r5) && r5.overallValid === null, { sig5, o: r5.overallValid, s: srcChecks(r5) });
  }
  {
    const V = await load("");
    const ps = V.C.pickSecondary as (l: string, p: string) => string;
    const main = "https://api.testnet.aptoslabs.com/v1";
    const cases: Array<[string, string, string]> = [
      ["trống", "", ""],
      ["https máy khác", "https://b.example/v2/k", "https://b.example/v2/k"],
      ["bỏ gạch chéo cuối", "https://b.example/v1///", "https://b.example/v1"],
      ["http", "http://b.example/v1", ""],
      ["cùng máy chủ", "https://api.testnet.aptoslabs.com/khac", ""],
      ["cùng máy chủ khác hoa thường", "https://API.Testnet.AptosLabs.com/v1", ""],
      ["có query", "https://b.example/v1?apikey=1", ""],
      ["có #", "https://b.example/v1#x", ""],
      ["sai dạng", "b.example/v1", ""],
      ["ftp", "ftp://b.example/v1", ""],
      ["mục đầu hỏng, mục sau tốt", " http://x.example , https://api.testnet.aptoslabs.com/v1 , https://c.example/v1 ", "https://c.example/v1"],
      ["lấy mục đầu dùng được", "https://c.example/v1,https://d.example/v1", "https://c.example/v1"],
    ];
    const wrong = cases.filter(([, l, want]) => ps(l, main) !== want).map(([n, l]) => `${n}: ${ps(l, main)}`);
    check(`C7 pickSecondary (${cases.length} ca: http, cùng máy chủ, query, hash, sai dạng ⇒ bỏ)`, wrong.length === 0, wrong);
  }

  // ---------- C8. không lộ URL/khoá nút phụ (chạy cuối: gom mọi báo cáo và console của cả lượt) ----------
  {
    const V = await load(); fresh(); secondary.fault = "neterr"; await valid(V);
    const V2 = await load(); fresh(); secondary.fault = "s401"; await valid(V2);
    const all = JSON.stringify(reports);
    const leak = [SECRET, S_HOST].filter((x) => all.includes(x));
    check(`C8 URL/khoá nút phụ không có trong bất kỳ report/detail/facts nào (${reports.length} báo cáo)`, reports.length > 60 && leak.length === 0, leak);
    const logs = consoleOut.join("\n");
    check("C8 URL/khoá nút phụ không xuất hiện ở console", !logs.includes(SECRET) && !logs.includes(S_HOST), logs.slice(0, 300));
    check("C8 module không xuất URL nút phụ ra ngoài (không giá trị xuất nào chứa khoá)",
      !Object.values(V.C).some((x) => typeof x === "string" && x.includes(SECRET)) && !JSON.stringify(V.C.CHAIN).includes(SECRET), "");
  }
} catch (e) {
  fail++;
  realLog("LOI  ngoại lệ ngoài dự kiến: " + (e instanceof Error ? e.stack : String(e)));
}
realLog(`\n${pass}/${pass + fail} DAT`);
process.exit(fail > 0 ? 1 : 0);
