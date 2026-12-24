// B2: xác minh hàng loạt (src/lib/bulkVerify.ts + csvCell, linksCsv, pairsCsv).
//   ../tests/node_modules/.bin/tsx tests/bulk-verify-check.ts
// runBulk + verifyMany + chainViews() + api.ts THẬT (bundle bằng esbuild); dịch vụ và fullnode là fetch giả có trạng thái, ghi lại MỌI
// URL được tải. Bản mã chia sẻ tạo bằng encryptShare thật, chữ ký ví thật. Đồng hồ và sleep tiêm vào (không chờ thật).
import { buildSync } from "esbuild";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import { encryptShare } from "../src/lib/vcCrypto";
import { csvCell, parseCsv } from "../src/lib/csvImport";
import { batchKeys, buildPairUrl, encodePairLink, linksCsv, pairsCsv, createPairBatch, type PairTable } from "../src/lib/pairing";
import { chainReply, newBatch, newIssuer, newWorld, rootKeyOf } from "./support/fake-views-v3";

const here = dirname(fileURLToPath(import.meta.url));
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();
const NODE = "https://nut-chinh.example.test/v1";
const NODE2 = "https://nut-phu.example.test/v1";
const API = "/api-go";

const bundleText = (fullnodes: string) => buildSync({
  stdin: {
    contents: 'export * from "./bulkVerify"; export { chainViews, resetChainBreaker } from "./verify"; export { api, ApiError, session } from "./api";',
    resolveDir: resolve(here, "../src/lib"), loader: "ts",
  },
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: NODE, VITE_CHAIN_FULLNODES: fullnodes, VITE_CONTRACT_ADDRESS: "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01" }) },
}).outputFiles[0]!.text;
const load = async (fullnodes = "") => (await import("data:text/javascript;base64," + Buffer.from(bundleText(fullnodes)).toString("base64"))) as Record<string, any>;

// ---------- dịch vụ + chuỗi giả ----------
let world = newWorld();
const shares = new Map<string, { blob?: unknown; legacy?: boolean }>();
let shareReply: (token: string, n: number) => { status: number; headers?: Record<string, string> } | "neterr" | null = () => null;
let urls: Array<{ url: string; auth: string | null; method: string }> = [];
let views: Array<{ fn: string; node: string }> = [];
let chainMode: "ok" | "down" | "lie" = "ok";
const getCount = new Map<string, number>();
let onFetch: (token: string) => void = () => {};
globalThis.fetch = (async (input: any, init?: any) => {
  const url = String(input?.url ?? input);
  urls.push({ url, auth: new Headers(init?.headers).get("authorization"), method: init?.method ?? "GET" });
  const json = (status: number, body: unknown, headers: Record<string, string> = {}) => new Response(JSON.stringify(body), { status, headers });
  if (url.startsWith(NODE + "/") || url.startsWith(NODE2 + "/")) {
    const node = url.startsWith(NODE2) ? "phu" : "chinh";
    if (!init?.body) return json(200, { ledger_version: "10", ledger_timestamp: String(NOW * 1000) });
    const b = JSON.parse(String(init.body)) as { function: string; arguments: unknown[] };
    views.push({ fn: b.function.split("::").slice(1).join("::"), node });
    if (chainMode === "down") return json(400, { message: "loi gia lap" });
    const out = structuredClone(await chainReply(world, b.function, b.arguments)) as any[] | undefined;
    if (!out) return json(404, { message: "khong co" });
    if (chainMode === "lie" && node === "phu") out[0].roots[0].batch.revoked = true;
    return json(200, out);
  }
  const m = url.match(/^\/api-go\/verify\/share\/([A-Za-z0-9_-]+)$/);
  if (!m) return json(599, { error: "URL la: " + url });
  const token = m[1]!;
  const n = (getCount.get(token) ?? 0) + 1;
  getCount.set(token, n);
  onFetch(token);
  const forced = shareReply(token, n);
  if (forced === "neterr") throw new TypeError("fetch failed");
  if (forced) return json(forced.status, { success: false, error: "gia lap" }, forced.headers);
  const s = shares.get(token);
  if (!s) return json(404, { success: false, error: "khong thay" });
  return json(200, { success: true, data: s.legacy ? { presentation: {} } : { blob: s.blob } });
}) as typeof fetch;
const gets = () => urls.filter((u) => u.url.startsWith(API)).length;

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail: unknown = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail !== "" ? "  -> " + String(typeof detail === "string" ? detail : JSON.stringify(detail)).slice(0, 700) : ""}`);
};

// ---------- dữ liệu ----------
function mkWallet(): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role: "issuer", label: "x", keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
const issuer = mkWallet();
let nextIdx = 0, tokenSeq = 0;
/** Một liên kết chia sẻ thật: `count` văn bằng của CÙNG một lô. */
async function mkShare(o: { count?: number; revoked?: boolean; name?: string; vpOver?: Record<string, unknown> } = {}) {
  const holder = mkWallet(), count = o.count ?? 1, start = nextIdx;
  nextIdx += count;
  const vcs = Array.from({ length: count }, (_, i) => {
    const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
    const entry = (p: "revocation" | "suspension") => ({ id: `${list(p)}#${start + i}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(start + i), statusListCredential: list(p) });
    return {
      "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
      id: `urn:uuid:${crypto.randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did, validFrom: iso(NOW - 86_400_000),
      credentialSubject: { id: holder.did, "vnu:fullName": o.name ?? "Nguyen Van A", "vnu:major": "CNTT", "vnu:studentId": "22028334" },
      credentialStatus: [entry("revocation"), entry("suspension")],
    };
  });
  const t = buildTree(vcs.map((v) => leafOf(sha3_256Hex(v))));
  world.batches.set(rootKeyOf(t.root), newBatch({ issuer: issuer.address, vcType: 1, start, count, revokedIdx: new Set(o.revoked ? [start] : []) }));
  world.issuers.set(issuer.address, newIssuer());
  const evidence = vcs.map((v, i) => ({ vcId: v.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1, statusIndex: start + i, merkleRoot: t.root, merkleProof: t.proofs[i]!, proofValue: signMessage(issuer, canonicalize(v)) }));
  const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: vcs, created: iso(NOW), ...(o.vpOver ?? {}) };
  const enc = await encryptShare({ v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence });
  const token = `tok_${String(++tokenSeq).padStart(8, "0")}`;
  shares.set(token, { blob: enc.blob });
  return { token, key: enc.key, link: `https://app.example.test/verify/${token}#k=${enc.key}` };
}
const reset = () => { world = newWorld(); shares.clear(); getCount.clear(); urls = []; views = []; chainMode = "ok"; shareReply = () => null; onFetch = () => {}; };

/** Đồng hồ ảo: sleep không chờ thật; bơm tới mốc sớm nhất mỗi khi hết việc. */
function clock() {
  let t = NOW; // runBulk lấy giờ xác minh từ deps.now
  const q: Array<{ at: number; ok: () => void }> = [];
  const slept: number[] = [];
  return {
    slept,
    now: () => t,
    sleep: (ms: number, signal: AbortSignal) => new Promise<void>((ok) => {
      slept.push(ms);
      if (signal.aborted) return ok();
      const e = { at: t + ms, ok };
      signal.addEventListener("abort", () => { const i = q.indexOf(e); if (i >= 0) q.splice(i, 1); ok(); });
      q.push(e);
    }),
    async drive(p: Promise<unknown>) {
      let done = false;
      void p.finally(() => { done = true; });
      while (!done) {
        await new Promise((ok) => setImmediate(ok)); // nhường vòng sự kiện, đồng hồ là giả
        q.sort((a, b) => a.at - b.at);
        const e = q.shift();
        if (e) { t = Math.max(t, e.at); e.ok(); }
      }
      await p;
    },
  };
}
/** Lấy ĐÚNG biểu thức fetchShare mà components/BulkVerify.tsx nối vào (kể cả cờ retry), để đổi ở thành phần là bộ này thấy. */
const FETCH_SRC = /fetchShare: (\(token\) => [^\n]+),\n/.exec(readFileSync(resolve(here, "../src/components/BulkVerify.tsx"), "utf8"))?.[1] ?? "";
const fetchShareOf = (api: unknown) => new Function("api", `return ${FETCH_SRC};`)(api) as (token: string) => Promise<any>;
interface Run { results: Map<number, any[]>; links: any[]; waits: number[]; c: ReturnType<typeof clock>; duplicates: number }
async function runLines(B: Record<string, any>, lines: string[], o: { cache?: any; signal?: AbortController; links?: any[]; results?: Map<number, any[]>; cross?: boolean; onRows?: (n: number) => void; c?: ReturnType<typeof clock> } = {}): Promise<Run> {
  const col = B.collectLinks(lines);
  const links = o.links ?? col.links, results = o.results ?? new Map<number, any[]>(), waits: number[] = [];
  const c = o.c ?? clock(), ctl = o.signal ?? new AbortController();
  B.resetChainBreaker();
  await c.drive(B.runBulk(links, {
    deps: { fetchShare: fetchShareOf(B.api), views: B.chainViews({ crossCheck: o.cross === true }), now: c.now, sleep: c.sleep },
    cache: o.cache ?? B.newBulkCache(), signal: ctl.signal,
    onRows: (n: number, rows: any[]) => { results.set(n, rows); o.onRows?.(n); },
    onWaiting: (s: number) => waits.push(s),
  }));
  return { results, links, waits, c, duplicates: col.duplicates };
}
const rowsOf = (r: Run) => [...r.results].sort((a, b) => a[0] - b[0]).flatMap(([, rows]) => rows);
const summary = (r: Run) => rowsOf(r).map((x) => `${x.n}:${x.group}:${x.reason ?? x.status?.state ?? ""}`).join(" ");
const VN_RE = /[àáạảãâầấậẩẫăằắặẳẵèéẹẻẽêềếệểễìíịỉĩòóọỏõôồốộổỗơờớợởỡùúụủũưừứựửữỳýỵỷỹđ]/i;

try {
  const B = await load();

  check("L0 BulkVerify.tsx: tải theo MÃ qua api.getAnonymous(/verify/share/…) với retry:false (bộ hàng loạt tự giãn nhịp và thử lại)",
    FETCH_SRC.startsWith("(token) => api.getAnonymous(`/verify/share/${encodeURIComponent(token)}`") && /\{ retry: false \}\)$/.test(FETCH_SRC), FETCH_SRC);

  // ---------- L1. đọc liên kết ----------
  {
    const k = "A".repeat(43), tk = "tok_abcdefgh";
    const good: Array<[string, string, string | null]> = [
      ["URL đầy đủ", `https://app.example/verify/${tk}#k=${k}`, k], ["http + query + / cuối", `http://app.example/verify/${tk}/?x=1#k=${k}`, k],
      ["chỉ đường dẫn", `/verify/${tk}#k=${k}`, k], ["dạng trơn của máy quét", `${tk}#k=${k}`, k],
      ["tiền tố đường dẫn", `https://a.example/app/verify/${tk}#k=${k}`, k], ["thiếu khoá", `https://a.example/verify/${tk}`, null], ["khoảng trắng đầu cuối", `  ${tk}#k=${k}  `, k],
    ];
    const wrong = good.filter(([, s, key]) => { const p = B.parseBulkLink(s); return !p || p.token !== tk || p.key !== key; }).map(([n]) => n);
    check(`L1 ${good.length} dạng liên kết hợp lệ ⇒ đúng mã và khoá`, wrong.length === 0, wrong);
    const bad = ["abc", "https://a.example/", `https://a.example/verify/`, `https://a.example/verify/short#k=${k}`, `https://a.example/verify/${"a".repeat(129)}#k=${k}`,
      `https://a.example/verify/..%2F..%2Fadmin#k=${k}`, `https://a.example/verify/../admin/secret#k=${k}`, `javascript:alert(1)/verify/${tk}`, `ftp://a.example/verify/${tk}`,
      `https://a.example/verify/${tk}#k=`, `https://a.example/verify/${tk}#k=a b`, `https://a.example/verify/${tk}#key=${k}`, `https://a.example/verify/${tk} ${tk}`, `//evil.example/x/verify/${tk}?u=#x`, `tok_abcdefgh`];
    const taken = bad.filter((s) => B.parseBulkLink(s) !== null);
    check(`L1 ${bad.length} dạng hỏng ⇒ null`, taken.length === 0, taken);
    const c = B.collectLinks([`https://a.example/verify/${tk}#k=${k}`, `https://khac.example/verify/${tk}#k=${k}`, `${tk}#k=${k}`, "", "   ", `${tk}#k=${"B".repeat(43)}`, "rac", "rac", "rac2"]);
    check("L1 gộp trùng theo (mã, khoá) kể cả khác máy chủ; dòng trống bỏ; khoá khác là mục khác; dòng hỏng giữ lại (đánh số liên tục)",
      c.links.length === 4 && c.duplicates === 3 && c.links.map((l: any) => l.n).join() === "1,2,3,4" && c.links.filter((l: any) => l.token === "").length === 2 && c.over === false, c);
    const many = (n: number) => Array.from({ length: n }, (_, i) => `tok_${String(i).padStart(8, "0")}#k=${k}`);
    check("L1 trần: 200 liên kết được, 201 bị chặn (over), BULK_MAX=200", B.BULK_MAX === 200 && B.collectLinks(many(200)).over === false && B.collectLinks(many(201)).over === true);
    check("L1 200 liên kết + dòng trùng và dòng trống không tính vào trần", B.collectLinks([...many(200), ...many(20), "", ""]).over === false);
    const rec = (rows: string[][]) => rows.map((cells) => ({ cells }));
    check("L1 tệp: lấy cột 'Liên kết'/'link'/'url'; không tiêu đề thì cột trông giống liên kết; không có ⇒ null",
      B.linksFromRecords(rec([["Họ tên", "Liên kết"], ["A", `${tk}#k=${k}`], ["B", "hong"]])).join("|") === `${tk}#k=${k}|hong`
      && B.linksFromRecords(rec([["x", "y"], ["A", `${tk}#k=${k}`], ["B", "hong"]])).join("|") === `${tk}#k=${k}|hong`
      && B.linksFromRecords(rec([["a", "b"], ["1", "2"]])) === null);
  }

  // ---------- L2. một lượt trộn đủ loại ----------
  {
    reset();
    const ok = await mkShare({ name: "Nguyen Van Dat" }), rev = await mkShare({ revoked: true }), gone = await mkShare(), badKey = await mkShare(), legacy = await mkShare(), srv = await mkShare(), net = await mkShare();
    shares.set(legacy.token, { legacy: true });
    shareReply = (t) => (t === gone.token ? { status: 410 } : t === srv.token ? { status: 500 } : t === net.token ? "neterr" : null);
    const lines = [
      `https://evil.example/verify/${ok.token}#k=${ok.key}`, rev.link, "khong phai lien ket", `https://evil.example/verify/${ok.token}`, gone.link,
      "https://app.example.test/verify/tok_khongco99#k=" + ok.key, `https://app.example.test/verify/${badKey.token}#k=${ok.key}`, legacy.link, srv.link, net.link, ok.link,
      "http://169.254.169.254/latest/meta-data", "https://evil.example/api/verify/share/abcdefgh",
    ];
    // Có phiên đăng nhập trong trình duyệt: GET kho chia sẻ vẫn không được gửi kèm.
    const store = new Map<string, string>([["vnu_trust_session", "PHIEN-GIA"]]);
    for (const s of ["localStorage", "sessionStorage"]) Object.defineProperty(globalThis, s, { configurable: true, value: { getItem: (k: string) => store.get(k) ?? null, setItem: () => {}, removeItem: () => {} } });
    const r = await runLines(B, lines);
    check("L2 mỗi liên kết đúng một kết quả theo loại (đạt / không đạt / chưa kiểm được + lý do)",
      summary(r) === "1:passed:valid 2:failed:revoked 3:unchecked:invalid-link 4:unchecked:no-key 5:unchecked:gone 6:unchecked:not-found 7:unchecked:decrypt 8:unchecked:legacy 9:unchecked:server 10:unchecked:server 11:unchecked:invalid-link 12:unchecked:invalid-link", summary(r));
    check("L2 dòng trùng (liên kết hợp lệ dán hai lần) được gộp", r.duplicates === 1, r.duplicates);
    const foreign = urls.filter((u) => !u.url.startsWith(API + "/verify/share/") && !u.url.startsWith(NODE + "/"));
    check("L2 mọi URL được tải đều là API của hệ thống hoặc fullnode cấu hình: không bao giờ tải địa chỉ người dùng dán (evil.example, IP metadata)", foreign.length === 0 && urls.every((u) => !/evil|169\.254|app\.example/.test(u.url)), foreign);
    check("L2 đúng 1 GET cho mỗi liên kết gọi được (8), 0 GET cho dòng hỏng / thiếu khoá; GET ẩn danh (không Authorization), không có khoá trong URL",
      gets() === 8 && urls.filter((u) => u.url.startsWith(API)).every((u) => u.auth === null && u.method === "GET" && !u.url.includes(ok.key)), { n: gets(), u: urls.filter((u) => u.url.startsWith(API)) });
    check("L2 họ tên chỉ hiện khi nội dung đã xác thực", rowsOf(r)[0].holder === "Nguyen Van Dat" && rowsOf(r).filter((x) => x.group === "unchecked").every((x) => x.holder === undefined), rowsOf(r)[0]);
    check("L2 toRecheck chỉ gồm liên kết chưa kiểm được vì lý do tạm thời (9, 10: máy chủ)", B.toRecheck(r.links, r.results).map((l: any) => l.n).join() === "9,10", B.toRecheck(r.links, r.results).map((l: any) => l.n));

    // CSV của chính lượt này
    for (const lang of ["vi", "en"] as const) {
      const csv = B.bulkCsv(r.links, r.results, lang) as string;
      const keys = [ok.key, rev.key, gone.key, badKey.key];
      check(`L2 CSV (${lang}) không chứa khoá và không có '#k=<khoá>', không chép nội dung dòng hỏng; liên kết ghi dạng /verify/<mã>`,
        !/#k=[A-Za-z0-9_-]/.test(csv) && keys.every((k) => !csv.includes(k)) && !csv.includes("169.254") && !csv.includes("khong phai lien ket") && csv.includes(`/verify/${ok.token}`), csv.slice(0, 500));
      const p = parseCsv(csv);
      check(`L2 CSV (${lang}) có BOM, đọc lại đúng 1 tiêu đề + 12 dòng, 10 cột`, csv.charCodeAt(0) === 0xfeff && p.error === null && p.records.length === 13 && p.records.every((x) => x.cells.length === 10), p.records.length);
    }
    const en = parseCsv(B.bulkCsv(r.links, r.results, "en")).records.flatMap((x) => x.cells);
    check("L2 song ngữ: CSV tiếng Anh không còn chữ tiếng Việt (tiêu đề, kết quả, trạng thái, lý do, loại văn bằng, lưu ý)", en.every((c) => !VN_RE.test(c)), en.filter((c) => VN_RE.test(c)));
    const vi = parseCsv(B.bulkCsv(r.links, r.results, "vi")).records;
    check("L2 CSV tiếng Việt: mỗi dòng không đạt / chưa kiểm được đều có câu lý do", vi.slice(1).filter((x) => x.cells[2] !== "Đạt").every((x) => (x.cells[4] ?? "").length > 5), vi.map((x) => x.cells[4]));
    const rows = rowsOf(r);
    check("L2 song ngữ: rowStatus/rowDetail/rowTitle/rowNotes tiếng Anh đủ câu, không chữ Việt",
      rows.every((x) => [B.rowStatus(x, "en"), B.rowDetail(x, "en"), B.rowTitle(x, "en"), B.rowNotes(x, "en")].every((s: string) => !VN_RE.test(s)))
      && rows.filter((x) => x.group !== "passed").every((x) => B.rowDetail(x, "en").length > 5 && B.rowDetail(x, "vi").length > 5), rows.map((x) => B.rowDetail(x, "en")));
  }
  {
    const bad = Object.entries(B.BULK_REASONS as Record<string, { vi: string; en: string; permanent: boolean }>).filter(([, v]) => !(v.vi.length > 5 && v.en.length > 5 && VN_RE.test(v.vi) && !VN_RE.test(v.en) && typeof v.permanent === "boolean"));
    check(`L2 song ngữ: đủ ${Object.keys(B.BULK_REASONS).length} lý do có cả hai câu`, Object.keys(B.BULK_REASONS).length === 12 && bad.length === 0, bad);
    check("L2 song ngữ: ba nhóm có tên cả hai thứ tiếng", ["passed", "failed", "unchecked"].every((g) => B.BULK_GROUPS[g].vi && B.BULK_GROUPS[g].en));
  }

  // ---------- L3. số lời gọi chuỗi ----------
  {
    const measure = async (counts: number[]) => {
      reset();
      const ss = [];
      for (const n of counts) ss.push(await mkShare({ count: n }));
      const r = await runLines(B, ss.map((s) => s.link));
      return { gets: gets(), views: views.length, rows: rowsOf(r), fns: views.map((v) => v.fn) };
    };
    const one = await measure([1, 1, 1]), big = await measure([40, 40, 40]);
    check("L3 3 liên kết: 3 GET, 3 lời gọi view (get_verify_bundle_multi)", one.gets === 3 && one.views === 3 && one.fns.every((f) => f === "verifier_view::get_verify_bundle_multi"), one.fns);
    check("L3 40 văn bằng cùng lô mỗi liên kết: số GET và số view KHÔNG tăng theo số văn bằng (vẫn 3 và 3), mỗi văn bằng một dòng đạt",
      big.gets === 3 && big.views === 3 && big.rows.length === 120 && big.rows.every((x) => x.group === "passed"), { g: big.gets, v: big.views, n: big.rows.length });
  }

  // ---------- L4. giãn nhịp ----------
  {
    reset();
    const c = clock(), at: number[] = [];
    onFetch = () => at.push(c.now());
    const lines = Array.from({ length: 200 }, (_, i) => `tok_${String(i).padStart(8, "0")}#k=${"A".repeat(43)}`);
    const r = await runLines(B, lines, { c });
    const over = at.filter((t, i) => i >= 150 && t - at[i - 150]! < 60_000);
    let max = 0;
    for (let i = 0, j = 0; i < at.length; i++) { while (at[i]! - at[j]! >= 60_000) j++; max = Math.max(max, i - j + 1); }
    check(`L4 200 liên kết: 200 GET, trong MỌI cửa sổ 60 s không quá 150 lượt đọc (đo tối đa ${max}, dãn đều ≥ 400 ms)`,
      at.length === 200 && over.length === 0 && max <= 150 && at.every((t, i) => i === 0 || t - at[i - 1]! >= 400) && at.at(-1)! - at[0]! >= 199 * 400, { n: at.length, max });
    check("L4 cả 200 có kết quả, tất cả 'not-found' (không liên kết nào thành đạt)", r.results.size === 200 && rowsOf(r).every((x) => x.reason === "not-found"), summary(r).slice(0, 200));
  }

  // ---------- L5. 429 ----------
  for (const [label, headers, want] of [["có Retry-After: 7", { "retry-after": "7" }, 7], ["không Retry-After", {}, 15], ["Retry-After: 999 (cắt còn 60)", { "retry-after": "999" }, 60]] as const) {
    reset();
    const a = await mkShare(), b = await mkShare();
    shareReply = (t, n) => (t === a.token && n === 1 ? { status: 429, headers: { ...headers } as Record<string, string> } : null);
    const c = clock(), at = new Map<string, number[]>();
    onFetch = (t) => at.set(t, [...(at.get(t) ?? []), c.now()]);
    const r = await runLines(B, [a.link, b.link], { c });
    const gap = at.get(a.token)![1]! - at.get(a.token)![0]!;
    check(`L5 429 ${label} ⇒ chờ ${want} s (báo đang chờ rồi hết), đọc lại, cả hai đạt`,
      summary(r) === "1:passed:valid 2:passed:valid" && r.waits.join() === `${want},0` && c.slept.includes(want * 1000) && gap >= want * 1000 && gap < want * 1000 + 1000, { s: summary(r), w: r.waits, gap, slept: c.slept });
  }
  {
    reset();
    const a = await mkShare(), later = await Promise.all([mkShare(), mkShare(), mkShare(), mkShare()]);
    shareReply = (t) => (t === a.token ? { status: 429, headers: { "retry-after": "5" } } : null);
    const r = await runLines(B, [a.link, ...later.map((x) => x.link)]);
    check("L5 429 mãi ⇒ 4 lượt đọc rồi ghi 'busy' (chưa kiểm được, không đạt nhầm); các liên kết khác vẫn đạt",
      getCount.get(a.token) === 4 && summary(r) === "1:unchecked:busy 2:passed:valid 3:passed:valid 4:passed:valid 5:passed:valid", { n: getCount.get(a.token), s: summary(r) });
    check("L5 'busy' là lý do tạm thời ⇒ nằm trong toRecheck", B.toRecheck(r.links, r.results).map((l: any) => l.n).join() === "1");
  }

  // ---------- L6. Dừng giữa chừng ----------
  {
    reset();
    const ss = [];
    for (let i = 0; i < 12; i++) ss.push(await mkShare());
    const ctl = new AbortController();
    const r = await runLines(B, ss.map((s) => s.link), { signal: ctl, onRows: (n) => { if (n <= 4) ctl.abort(); } });
    check("L6 Dừng sau đợt đầu: 4 đã kiểm, 8 còn lại 'stopped', không GET thêm, mọi liên kết đều có dòng",
      r.results.size === 12 && rowsOf(r).slice(0, 4).every((x) => x.group === "passed") && rowsOf(r).slice(4).every((x) => x.reason === "stopped" && x.group === "unchecked") && gets() === 4, { s: summary(r), g: gets() });
    reset();
    const a = await mkShare(), b = await mkShare();
    const ctl2 = new AbortController();
    shareReply = (t) => (t === a.token ? { status: 429, headers: { "retry-after": "30" } } : null);
    onFetch = (t) => { if (t === a.token) setTimeout(() => ctl2.abort(), 0); };
    const c = clock();
    c.drive = async (p) => { await p; }; // không bơm đồng hồ: chỉ abort mới đánh thức được
    const r2 = await runLines(B, [a.link, b.link], { signal: ctl2, c });
    check("L6 Dừng trong lúc đang chờ 429 ⇒ thoát ngay, không đọc lại, cả hai có dòng 'stopped' hoặc đã kiểm",
      r2.results.size === 2 && r2.results.get(1)![0].reason === "stopped" && getCount.get(a.token) === 1, { s: summary(r2), n: getCount.get(a.token) });
  }

  // ---------- L7. chuỗi hỏng / lệch và "Kiểm lại" ----------
  {
    reset();
    const good = await mkShare(), rev = await mkShare({ revoked: true }), gone = await mkShare();
    shareReply = (t) => (t === gone.token ? { status: 410 } : null);
    chainMode = "down";
    const cache = B.newBulkCache();
    const r = await runLines(B, [good.link, rev.link, gone.link, "rac"], { cache });
    check("L7 chuỗi không trả lời ⇒ 'chưa kiểm được: chain', không dòng nào ở nhóm đạt", summary(r) === "1:unchecked:chain 2:unchecked:chain 3:unchecked:gone 4:unchecked:invalid-link", summary(r));
    const again = B.toRecheck(r.links, r.results);
    check("L7 'Kiểm lại' chỉ lấy phần chưa kiểm được vì chuỗi (1, 2); bỏ liên kết chết và dòng hỏng", again.map((l: any) => l.n).join() === "1,2", again.map((l: any) => l.n));
    chainMode = "ok";
    const before = gets();
    await runLines(B, [], { cache, links: again, results: r.results });
    check("L7 kiểm lại KHÔNG GET lại kho chia sẻ (dùng bản mã đã nhớ)", gets() === before && getCount.get(good.token) === 1 && getCount.get(rev.token) === 1, { before, after: gets() });
    check("L7 chuỗi trở lại ⇒ 1 đạt, 2 không đạt (thu hồi), hai dòng kia giữ nguyên", summary(r) === "1:passed:valid 2:failed:revoked 3:unchecked:gone 4:unchecked:invalid-link" && B.toRecheck(r.links, r.results).length === 0, summary(r));
  }
  {
    const B2 = await load(NODE2);
    reset();
    const good = await mkShare();
    chainMode = "lie";
    const r = await runLines(B2, [good.link], { cross: true });
    check("L7 hai nút lệch nhau ⇒ 'chưa kiểm được: diverged' (không đạt, không 'không đạt'), kiểm lại được", summary(r) === "1:unchecked:diverged" && B2.toRecheck(r.links, r.results).length === 1, summary(r));
    check("L7 bulk bật đối chiếu: nút phụ được hỏi", views.some((v) => v.node === "phu"), views);
    reset();
    const g2 = await mkShare();
    urls = [];
    const save = shareReply;
    // nút phụ không trả lời ⇒ một nguồn: đạt kèm lưu ý
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async (i: any, init?: any) => (String(i).startsWith(NODE2) ? new Response("{}", { status: 503 }) : realFetch(i, init))) as typeof fetch;
    const r2 = await runLines(B2, [g2.link], { cross: true });
    globalThis.fetch = realFetch; shareReply = save;
    const row = rowsOf(r2)[0];
    check("L7 chỉ một nguồn ⇒ vẫn đạt nhưng dòng có lưu ý một nguồn (cả hai thứ tiếng)", row.group === "passed" && /một nguồn/.test(B2.rowNotes(row, "vi")) && /Only one source/.test(B2.rowNotes(row, "en")), { row: row.group, n: B2.rowNotes(row, "vi") });
  }

  // ---------- L8. rowsOfReport: không bao giờ lọt thành đạt ----------
  {
    const st = (state: string) => ({ state, label: state === "valid" ? "Hợp lệ" : "Chưa kiểm được với chuỗi", reason: "x" });
    const rep = (overallValid: boolean | null, s: Record<string, unknown>) => ({ overallValid, checks: [], vcTypeByVcId: {}, anchoredAtByVcId: {}, authenticByVcId: {}, issuerNameByAddress: {}, statusByVcId: s });
    const groups = (o: boolean | null, s: Record<string, unknown>) => B.rowsOfReport(1, rep(o, s), { verifiableCredential: [] }).map((x: any) => x.group).join();
    check("L8 không văn bằng nào: overallValid true/null ⇒ chưa kiểm được; false ⇒ không đạt", groups(true, {}) === "unchecked" && groups(null, {}) === "unchecked" && groups(false, {}) === "failed", [groups(true, {}), groups(null, {}), groups(false, {})]);
    check("L8 mọi văn bằng 'valid' nhưng cả bản không đạt ⇒ thêm dòng không đạt / chưa kiểm được", groups(false, { a: st("valid") }) === "passed,failed" && groups(null, { a: st("valid") }) === "passed,unchecked", [groups(false, { a: st("valid") }), groups(null, { a: st("valid") })]);
    check("L8 trạng thái 'unknown' ⇒ nhóm chưa kiểm được, không bao giờ đạt", groups(null, { a: st("unknown") }) === "unchecked" && groups(true, { a: st("unknown") }) === "unchecked", groups(true, { a: st("unknown") }));
    check("L8 mọi trạng thái khác 'valid' đều không vào nhóm đạt", ["tampered", "unauthorized", "wrong-holder", "revoked", "suspended", "expired", "not-yet-valid", "invalid", "unknown"].every((s) => !groups(false, { a: st(s) }).includes("passed")));
  }

  // ---------- L9. CSV chống chèn công thức ----------
  {
    const evil = ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx", " =1", "   +1", "\n=1", "\u00a0=1", " \t@x", "=HYPERLINK(\"http://x\",\"a\")", "=a,b", "-\"q\"\n"];
    const out = evil.map((s) => [s, csvCell(s)] as const);
    const unsafe = out.filter(([s, v]) => !(v.startsWith("'") || v.startsWith("\"'")) || !v.includes("'" + s.replace(/"/g, /[",\r\n]/.test(s) ? "\"\"" : "\"")));
    check(`L9 csvCell thêm ' trước ${evil.length} ô nguy hiểm (= + - @ TAB CR, có khoảng trắng đầu)`, unsafe.length === 0, unsafe);
    const back = parseCsv(evil.map((s) => `x,${csvCell(s)}`).join("\r\n"));
    check("L9 đọc lại CSV: mỗi ô giữ nguyên nội dung sau dấu ', không vỡ dòng/cột (phẩy, ngoặc kép, xuống dòng)",
      back.error === null && back.records.length === evil.length && back.records.every((r, i) => r.cells.length === 2 && r.cells[1]!.replace(/\r\n?/g, "\n").trim() === ("'" + evil[i]!).replace(/\r\n?/g, "\n").trim()), back.records.map((r) => r.cells[1]));
    const plain = ["Nguyễn Văn A", "22028334", "0xab12", "did:vnu:0x12", "a-b", "x=y", "a@b.vn", "", "https://x/pair#p=1.a-b_c"];
    check("L9 ô thường giữ nguyên, không thêm gì", plain.every((s) => csvCell(s) === s), plain.map((s) => csvCell(s)));
    check("L9 bọc ngoặc kép đúng: phẩy, ngoặc kép, CR, LF; dấu phân cách ';' theo tham số", csvCell("a,b") === "\"a,b\"" && csvCell("a\"b") === "\"a\"\"b\"" && csvCell("a\nb") === "\"a\nb\"" && csvCell("a\rb") === "\"a\rb\"" && csvCell("a;b", ";") === "\"a;b\"" && csvCell("a;b") === "a;b");
    const row = { n: 1, group: "failed", holder: "=cmd|'/c calc'!A1", issuer: "+Truong", title: "@SUM(1)", vcId: "-1", status: { state: "revoked", label: "=x", reason: "\t=y" } };
    const csv = B.bulkCsv([{ n: 1, token: "tok_abcdefgh", key: "K".repeat(43) }], new Map([[1, [row]]]), "vi") as string;
    const cells = parseCsv(csv).records[1]!.cells;
    check("L9 bulkCsv: mọi ô từ dữ liệu người khác (họ tên, đơn vị, tên văn bằng, mã, trạng thái, lý do) đều được thoát", cells.every((c) => !/^\s*[=+\-@]/.test(c)) && cells[5] === "'=cmd|'/c calc'!A1" && !csv.includes("K".repeat(43)), cells);
  }
  {
    // Dữ liệu thường: linksCsv/pairsCsv vẫn đúng từng byte như dạng cũ (dựng lại bằng mẫu chuỗi của bản trước).
    const I = mkWallet();
    const b = await createPairBatch(I, ["22020001", "22020002", "SV.a-b_c"], 7, async (x) => ({ expiresAt: iso(NOW + x.days * 86_400_000) }));
    const origin = "https://vnu.example";
    const { epk } = batchKeys(b.seed);
    const until = new Date(b.exp * 1000).toLocaleString("vi-VN");
    const old = "\ufeffMã sinh viên,Liên kết,Hạn\r\n" + b.rows.map((r, i) =>
      `${r.student},${buildPairUrl(origin, encodePairLink({ link: { v: 1, batch: b.id, iss: b.iss, epk, exp: b.exp, student: r.student, code: r.code }, pk: b.signer.pk, sig: b.signer.sigs[i]! }))},"${until}"`).join("\r\n") + "\r\n";
    check("L9 linksCsv với dữ liệu thường y như dạng cũ", linksCsv(b, origin) === old, linksCsv(b, origin).slice(0, 200));
    const table = (entries: any[]): PairTable => ({ pairs: new Map(), entries, conflicts: new Set() });
    const e = { student: "22020001", address: I.address, did: I.did, at: 0, batch: "b", code: "c" };
    check("L9 pairsCsv với dữ liệu thường y như dạng cũ", pairsCsv(table([e])) === `\ufeffMã sinh viên,Địa chỉ ví người nhận,DID người nhận\r\n22020001,${I.address},${I.did}\r\n`, pairsCsv(table([e])));
    const hostile = parseCsv(pairsCsv(table([{ ...e, student: "=1+1", address: "@x", did: "a,b" }]))).records[1]!.cells;
    check("L9 pairsCsv thoát ô nguy hiểm", hostile.join("|") === "'=1+1|'@x|a,b", hostile);
    const lk = linksCsv({ ...b, rows: [{ ...b.rows[0]!, student: "=1+1" }] }, "=evil");
    check("L9 linksCsv thoát ô mã sinh viên và ô liên kết nguy hiểm", parseCsv(lk).records[1]!.cells.slice(0, 2).every((c) => c.startsWith("'=")), lk.slice(0, 120));
  }
} catch (e) {
  fail++;
  console.log("LOI  ngoại lệ ngoài dự kiến: " + (e instanceof Error ? e.stack : String(e)));
}
console.log(`\n${pass}/${pass + fail} DAT`);
process.exit(fail > 0 ? 1 : 0);
