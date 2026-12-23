// Cấp lô (gói v3) — src/lib/issueBatch.ts + recipient.ts: đếm lời gọi, thử lại 3033, kiểm cục bộ, cắt phần, kiểm khô.
//   ../tests/node_modules/.bin/tsx tests/issue-batch-check.ts
// Mã THẬT (esbuild) nối chuỗi giả (fetch) và dịch vụ giả; dữ liệu ký/niêm phong/Merkle là thật. Kỳ vọng tính tay từ đặc tả:
//   - kiểm người nhận: ⌈N/64⌉ lời gọi verifier_view::get_recipients (≤64 địa chỉ/lời gọi, hợp đồng abort 4005 nếu hơn), địa chỉ trùng hỏi một lần;
//   - lô = dải liền kề start..start+N-1 với start = next_index; 3033 ⇒ dựng + ký lại TOÀN BỘ tối đa 3 lần, không kiểm lại người nhận;
//   - một phần tải ≤ 128 mục và thân < 1,8 MB; kiểm khô 404 ⇒ bỏ qua.
import { buildSync } from "esbuild";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, type UnlockedWallet } from "../src/lib/wallet";

// 147.0b: api.get/post khong goi mang khi chua co phien (ApiError 401). Cac ca nay kiem tuyen CAN phien qua fetch gia,
// nen dat san mot phien gia (truoc 147.0b fetch gia tra loi bat ke Bearer).
(globalThis as any).sessionStorage ??= { getItem: () => "test-session-token", setItem: () => {}, removeItem: () => {} };
const here = dirname(fileURLToPath(import.meta.url));
(globalThis as any).location = { origin: "http://app.test" }; // statusEntry (vcBuild) dung origin de dung URL danh sach trang thai
let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => { if (ok) pass++; else fail++; console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`); };
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

// ---------- chuỗi giả + dịch vụ giả ----------
const NODE = "http://chain.test/v1", CONTRACT = "0x" + "c0".repeat(32);
interface Person { wallet: UnlockedWallet; active: boolean; didOverride?: string; authKey?: string }
const people = new Map<string, Person>();          // địa chỉ chuẩn hoá -> người
let nextIndexOnChain = 0;
let nextIndexService = 0;
let chainViewMode: "ok" | "down" | "next-down" = "ok";
let dirMode: "ok" | "net" | "5xx" = "ok";          // 145.63: danh bạ gộp POST /entities/by-address
const unlisted = new Set<string>();                // có DID trên chuỗi nhưng CHƯA ghi danh ở dịch vụ ⇒ public_key_hex null
const dirBatches: number[] = [];                   // số địa chỉ của mỗi lời gọi gộp
let dirSingles = 0;                                // số lời gọi GET đơn /entities/by-address/{a} (không được xảy ra khi cấp lô)
let log: Array<{ kind: string; fn?: string; n?: number; path?: string; body?: any }> = [];
let checkReply: ((body: any, n: number) => { status: number; json: unknown }) | null = null;
const hexOf = (t: string) => "0x" + Buffer.from(t).toString("hex");
const norm = (a: string) => "0x" + a.toLowerCase().replace(/^0x/, "").padStart(64, "0");
const json = (status: number, body: unknown) => ({ ok: status < 400, status, text: async () => JSON.stringify(body), json: async () => body });
globalThis.fetch = (async (input: string, init?: { method?: string; body?: string }) => {
  const url = String(input);
  const body = init?.body ? JSON.parse(init.body) : undefined;
  if (url.startsWith(NODE)) {
    const path = url.slice(NODE.length);
    if (path !== "/view") return json(404, { message: "khong co" });
    const fn = String(body.function).split("::").slice(1).join("::");
    log.push({ kind: "view", fn, n: Array.isArray(body.arguments?.[0]) ? body.arguments[0].length : undefined });
    if (chainViewMode === "down") return json(500, { message: "nut loi" });
    if (fn === "verifier_view::get_recipients") {
      const addrs = body.arguments[0] as string[];
      if (addrs.length > 64) return json(400, { message: "Failed to execute function: VMError { major_status: ABORTED, sub_status: Some(4005) }", error_code: "invalid_input" });
      return json(200, [addrs.map((a) => {
        const p = people.get(norm(a));
        return { addr: norm(a), auth_key: norm(p?.authKey ?? p?.wallet.address ?? a), did_active: p ? p.active : false, did_string: hexOf(p?.didOverride ?? p?.wallet.did ?? "") };
      })]);
    }
    if (fn === "status_list::next_index") return chainViewMode === "next-down" ? json(500, { message: "loi" }) : json(200, [String(nextIndexOnChain)]);
    return json(400, { message: "ham chua gia lap " + fn });
  }
  const path = url.replace(/^\/api-go/, "");
  log.push({ kind: "api", path, body });
  let m: RegExpMatchArray | null;
  if (path === "/entities/by-address" && init?.method === "POST") {
    // Dạng thật của backend Go (handlers/auth.go EntitiesByAddressPublic; contract.mjs v3): ≤128, trùng bỏ, không có ⇒ public_key_hex null.
    const addrs: string[] = body.addresses; dirBatches.push(addrs.length);
    if (dirMode === "net") throw new TypeError("fetch failed");
    if (dirMode === "5xx") return json(503, { success: false, error: "dịch vụ tạm dừng" });
    if (addrs.length < 1 || addrs.length > 128) return json(400, { success: false, error: "addresses: cần 1..128 địa chỉ" });
    return json(200, { success: true, data: { items: [...new Set(addrs.map(norm))].map((a) => {
      const q = people.get(a); return { address: a, public_key_hex: q && !unlisted.has(a) ? q.wallet.publicKeyHex : null }; }) } });
  }
  if ((m = path.match(/^\/entities\/by-address\/(0x[0-9a-f]+)$/i))) {
    dirSingles++;
    const p = people.get(norm(m[1]!)); return p ? json(200, { success: true, data: { public_key_hex: p.wallet.publicKeyHex } }) : json(404, { success: false, error: "không có" });
  }
  if (path === "/issuer/status-list/next") return json(200, { success: true, data: { nextIndex: nextIndexService } });
  if (path === "/issuer/batches/check") {
    const n = log.filter((x) => x.path === "/issuer/batches/check").length;
    const r = checkReply ? checkReply(body, n) : { status: 200, json: { success: true, data: { problems: [] } } };
    return json(r.status, r.json);
  }
  return json(404, { success: false, error: "khong co tuyen " + path });
}) as typeof fetch;

const bundled = buildSync({
  stdin: { contents: ["issueBatch", "api", "vcBuild", "recipient", "pendingIndex", "constants", "vcid", "merkle", "vcCrypto", "vcStore"].map((m) => `export * from "./src/lib/${m}";`).join("\n"), resolveDir: resolve(here, ".."), loader: "ts" },
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: NODE, VITE_CHAIN_FAUCET: NODE, VITE_CONTRACT_ADDRESS: CONTRACT }) },
}).outputFiles[0].text;
const B = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as Record<string, any>;

function mkWallet(role: "issuer" | "holder" = "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
const issuer = mkWallet("issuer");
const mkRow = (w: UnlockedWallet, i: number) => ({
  ...B.emptyRecipient(), holderAddress: w.address, holderDid: w.did, fullName: `Sinh Vien ${i}`, dateOfBirth: "2004-01-01", studentId: String(22000000 + i),
  majorCode: "7480201", major: "CNTT", faculty: "Cong nghe", year: "2026", classification: "Giỏi",
});
/** n người nhận mới, đã đăng ký DID hoạt động. */
function holders(n: number) {
  const ws = Array.from({ length: n }, () => mkWallet());
  for (const w of ws) people.set(norm(w.address), { wallet: w, active: true });
  return ws;
}
const reset = () => { log = []; chainViewMode = "ok"; checkReply = null; dirMode = "ok"; unlisted.clear(); dirBatches.length = 0; dirSingles = 0; };
const views = (fn: string) => log.filter((x) => x.kind === "view" && x.fn === fn);
const rcalls = () => views("verifier_view::get_recipients");

// ===== A. Đếm get_recipients ⌈N/64⌉ =====
console.log("A. Số lời gọi kiểm người nhận");
for (const [n, want] of [[1, 1], [64, 1], [65, 2], [256, 4], [1024, 16]] as const) {
  reset();
  const ws = holders(n);
  const r = await B.checkRecipients(ws.map((w) => ({ holderAddress: w.address, holderDid: w.did })), true);
  check(`A1 N=${n}: ⌈${n}/64⌉ = ${want} lời gọi get_recipients, mỗi lời gọi ≤ 64 địa chỉ, tổng địa chỉ = ${n}`,
    rcalls().length === want && rcalls().every((c) => c.n! <= 64) && rcalls().reduce((s, c) => s + c.n!, 0) === n && log.length === want, `${rcalls().map((c) => c.n)}`);
  check(`A1 N=${n}: mọi dòng hợp lệ, authKey = khoá xác thực chuỗi trả về`, r.every((x: any, i: number) => x.problem === null && x.authKey === norm(ws[i]!.address)));
}
{
  reset();
  const ws = holders(10);
  const rows = [...ws, ...ws, ws[0]!].map((w) => ({ holderAddress: w.address, holderDid: w.did })); // 21 dòng, 10 địa chỉ khác nhau
  const r = await B.checkRecipients(rows, true);
  check("A2 địa chỉ trùng chỉ hỏi chuỗi MỘT lần (21 dòng, 10 địa chỉ ⇒ 1 lời gọi, 10 địa chỉ); kết quả đủ 21 dòng", rcalls().length === 1 && rcalls()[0]!.n === 10 && r.length === 21 && r.every((x: any) => x.problem === null), `${rcalls().map((c) => c.n)} ${r.length}`);
  const upper = ws.map((w) => ({ holderAddress: w.address.toUpperCase().replace("0X", "0x"), holderDid: w.did }));
  reset(); const r2 = await B.checkRecipients([...rows.slice(0, 3), ...upper.slice(0, 3)], true);
  check("A2b địa chỉ hoa/thường cùng một người ⇒ gộp một lần hỏi", rcalls().length === 1 && rcalls()[0]!.n === 3 && r2.every((x: any) => x.problem === null), `${rcalls().map((c) => c.n)}`);
}
{
  reset();
  const ws = holders(3); const g = mkWallet(); // g chưa có DID
  people.set(norm(g.address), { wallet: g, active: false });
  const stranger = mkWallet(); // không có trong thế giới: chuỗi vẫn trả hàng did_active=false
  const mism = ws[2]!;
  people.get(norm(mism.address))!.didOverride = "did:vnu:" + norm(ws[0]!.address);
  const r = await B.checkRecipients([
    { holderAddress: ws[0]!.address, holderDid: ws[0]!.did }, { holderAddress: g.address, holderDid: g.did }, { holderAddress: stranger.address, holderDid: stranger.did },
    { holderAddress: mism.address, holderDid: mism.did }, { holderAddress: ws[1]!.address, holderDid: "did:vnu:" + norm(ws[0]!.address) },
  ], true);
  check("A3 DID không hoạt động / chưa đăng ký ⇒ 'chưa có DID đang hoạt động'", /chưa có DID đang hoạt động/.test(r[1].problem) && /chưa có DID đang hoạt động/.test(r[2].problem), JSON.stringify(r.map((x: any) => x.problem)));
  check("A3 DID khai khác DID đã đăng ký ⇒ 'không khớp DID đã đăng ký'", /không khớp DID đã đăng ký/.test(r[3].problem), r[3].problem);
  check("A3 DID khai không kết thúc bằng địa chỉ ví ⇒ lỗi dạng, không gọi chuỗi cho dòng đó", /kết thúc bằng địa chỉ ví/.test(r[4].problem) && r[0].problem === null);
  reset(); const off = await B.checkRecipients([{ holderAddress: ws[0]!.address, holderDid: ws[0]!.did }], false);
  check("A4 không live (VERIFY_ONCHAIN=false): không gọi chuỗi, authKey=null", log.length === 0 && off[0].problem === null && off[0].authKey === null);
  reset(); chainViewMode = "down";
  const dead = await B.checkRecipients([{ holderAddress: ws[0]!.address, holderDid: ws[0]!.did }], true);
  check("A5 chuỗi lỗi ⇒ NO_CHAIN_CHECK (không phải lỗi của người nhận, không bao giờ 'đạt')", dead[0].problem === B.NO_CHAIN_CHECK, JSON.stringify(dead));
}

// ===== B. prepareBatch: quy mô + thử lại 3033 không kiểm lại người nhận =====
console.log("B. prepareBatch");
{
  reset(); nextIndexOnChain = 40;
  const ws = holders(65);
  const state = { authKeys: null as (string | null)[] | null };
  const t0 = Date.now();
  const p = await B.prepareBatch({ wallet: issuer, vcType: 1, rows: ws.map(mkRow), expiresAt: "", live: true, state });
  check("B1 N=65: đúng 2 lời gọi get_recipients, 1 lời gọi next_index, đọc từ chuỗi (không gọi dịch vụ next)", rcalls().length === 2 && views("status_list::next_index").length === 1 && !log.some((x) => x.path === "/issuer/status-list/next"), JSON.stringify(log.map((x) => x.fn ?? x.path)));
  check("B1 dải liền kề: start = next_index = 40, count = 65, statusIndex[i] = 40 + i", p.built.start === 40 && p.built.count === 65 && p.built.items.every((it: any, i: number) => it.statusIndex === 40 + i));
  check("B1 65 mục ⇒ 1 phần ≤ 128 mục; kiểm khô 1 lần với đủ start/count/root", p.parts.length === 1 && p.parts[0].length === 65 && log.filter((x) => x.path === "/issuer/batches/check").length === 1, `${p.parts.length}`);
  const chk = log.find((x) => x.path === "/issuer/batches/check")!.body;
  check("B1 thân kiểm khô: root/vcType/start/count khớp lô, items = phần", chk.root === p.built.root && chk.vcType === 1 && chk.start === 40 && chk.count === 65 && chk.items.length === 65);
  check("B1 dịch vụ chưa có tuyến kiểm khô (404) không xảy ra ở đây: warnings rỗng", p.warnings.length === 0);
  // thử lại sau 3033: dùng lại state, next_index đã nhảy
  const rootBefore = p.built.root, idsBefore = p.built.items.map((i: any) => i.vcId);
  const nRecip = rcalls().length;
  nextIndexOnChain = 43; log = [];
  const p2 = await B.prepareBatch({ wallet: issuer, vcType: 1, rows: ws.map(mkRow), expiresAt: "", live: true, state });
  check("B2 sau 3033 (next_index 40→43): KHÔNG kiểm lại người nhận (0 lời gọi get_recipients), chỉ đọc lại next_index", rcalls().length === 0 && views("status_list::next_index").length === 1 && nRecip === 2, `${rcalls().length}`);
  check("B2 dựng lại TOÀN BỘ với start mới: statusIndex 43..107, gốc Merkle khác, mã văn bằng mới", p2.built.start === 43 && p2.built.items.every((it: any, i: number) => it.statusIndex === 43 + i) && p2.built.root !== rootBefore && p2.built.items.every((it: any, i: number) => it.vcId !== idsBefore[i]));
  check("B2 authKeys giữ nguyên giữa các lượt (state)", state.authKeys!.length === 65 && state.authKeys!.every((k, i) => k === norm(ws[i]!.address)));
  console.log(`   (N=65 hai lượt: ${Date.now() - t0} ms)`);
}
{
  // N lớn: 1024 dòng ⇒ 16 lời gọi, 8 phần
  reset(); nextIndexOnChain = 0;
  const ws = holders(1024); const t0 = Date.now();
  const p = await B.prepareBatch({ wallet: issuer, vcType: 1, rows: ws.map(mkRow), expiresAt: "", live: true, state: { authKeys: null } });
  check("B3 N=1024: 16 lời gọi get_recipients; dải 0..1023; 8 phần × 128 mục", rcalls().length === 16 && p.built.count === 1024 && p.parts.length === 8 && p.parts.every((x: any[]) => x.length === 128) && p.built.items[1023].statusIndex === 1023, `${rcalls().length} ${p.parts.length}`);
  check("B3 N=1024: kiểm khô 8 lần (mỗi phần một lần) và tổng số lời gọi tới chuỗi = 16 + 1", log.filter((x) => x.path === "/issuer/batches/check").length === 8 && log.filter((x) => x.kind === "view").length === 17, `${log.filter((x) => x.kind === "view").length}`);
  console.log(`   (N=1024 dựng+ký+niêm phong+kiểm: ${Date.now() - t0} ms)`);
}
{
  // lỗi theo dòng
  reset(); nextIndexOnChain = 0;
  const ws = holders(4); const bad = mkWallet(); people.set(norm(bad.address), { wallet: bad, active: false });
  const rows = [mkRow(ws[0]!, 0), mkRow(bad, 1), mkRow(ws[2]!, 2), mkRow(ws[3]!, 3)];
  let err: any; try { await B.prepareBatch({ wallet: issuer, vcType: 1, rows, expiresAt: "", live: true, state: { authKeys: null } }); } catch (e) { err = e; }
  check("B4 một người nhận chưa có DID ⇒ BatchRowsError, đánh dấu ĐÚNG dòng 2 (chỉ số 1), badRecipients=[1]; không đánh dấu dòng khác", err instanceof B.BatchRowsError && Object.keys(err.byRow).join() === "1" && /Dòng 2: .*chưa có DID/.test(err.byRow[1][0]) && err.badRecipients.join() === "1", err && JSON.stringify([err.message, err.byRow]));
  check("B4 chưa tới bước ký/đọc next_index (không gọi next_index, không kiểm khô khi lỗi người nhận)", views("status_list::next_index").length === 0 && !log.some((x) => x.path === "/issuer/batches/check"));
  reset(); chainViewMode = "down";
  try { await B.prepareBatch({ wallet: issuer, vcType: 1, rows, expiresAt: "", live: true, state: { authKeys: null } }); } catch (e) { err = e; }
  check("B5 chuỗi không trả lời ⇒ lỗi CHUNG 'không kiểm được' (không đánh dấu dòng nào, không cho bỏ dòng), không tiếp tục", err instanceof B.BatchRowsError && Object.keys(err.byRow).length === 0 && err.badRecipients.length === 0 && err.general.some((g: string) => /nút chuỗi không trả lời/.test(g)) && err.message === B.NO_CHAIN_CHECK, err && JSON.stringify([err.message, err.general]));
  reset();
  const rows2 = [mkRow(ws[0]!, 0), { ...mkRow(ws[1]!, 1), majorCode: "123" }];
  try { await B.prepareBatch({ wallet: issuer, vcType: 1, rows: rows2, expiresAt: "", live: true, state: { authKeys: null } }); } catch (e) { err = e; }
  check("B6 dòng sai dạng (mã ngành 3 chữ số) bị chặn TRƯỚC khi gọi chuỗi (0 lời gọi), nêu 'Mã ngành phải đúng 7 chữ số'", err instanceof B.BatchRowsError && /Dòng 2: Mã ngành phải đúng 7 chữ số/.test(err.byRow[1][0]) && log.length === 0, JSON.stringify(err?.byRow));
  check("B7 0 dòng và 1025 dòng ⇒ lỗi 'từ 1 đến 1024'", await Promise.all([[], Array.from({ length: 1025 }, (_, i) => mkRow(ws[0]!, i))].map(async (r) => { try { await B.prepareBatch({ wallet: issuer, vcType: 1, rows: r, expiresAt: "", live: true, state: { authKeys: null } }); return ""; } catch (e) { return (e as Error).message; } })).then((m) => m.every((x) => /từ 1 đến 1024/.test(x))));
}

// ===== C. retryOnStartMismatch + readNextIndex =====
console.log("C. 3033 và next_index");
{
  const run = async (codes: Array<number | undefined>, max?: number) => {
    let n = 0; const r = await B.retryOnStartMismatch(async () => { const c = codes[Math.min(n, codes.length - 1)]; n++; return { ok: c === undefined, abortCode: c }; }, max === undefined ? undefined : { max });
    return { r, n };
  };
  check("C1 thành công ngay ⇒ false, 1 lượt", same(await run([undefined]), { r: false, n: 1 }));
  check("C2 3033, 3033, thành công ⇒ false, 3 lượt", same(await run([3033, 3033, undefined]), { r: false, n: 3 }));
  check("C3 3033 mãi ⇒ true sau 1 + 3 = 4 lượt (MAX_START_RETRY = 3)", same(await run([3033]), { r: true, n: 4 }) && B.MAX_START_RETRY === 3 && B.START_MISMATCH === 3033);
  check("C4 mã khác 3033 (vd. 1001) ⇒ false ngay, KHÔNG thử lại", same(await run([1001, 3033]), { r: false, n: 1 }));
  check("C5 max tuỳ chỉnh = 1 ⇒ 2 lượt rồi true; max = 0 ⇒ 1 lượt rồi true", same(await run([3033], 1), { r: true, n: 2 }) && same(await run([3033], 0), { r: true, n: 1 }));
  const E = (s: number, m: string) => new B.ApiError(s, m);
  check("C6 isStartMismatchApi: 409 + 'chỉ số kế tiếp' ⇒ true; 409 khác / 400 cùng chữ / lỗi thường ⇒ false", B.isStartMismatchApi(E(409, "start không còn là chỉ số kế tiếp")) && !B.isStartMismatchApi(E(409, "Gốc Merkle này đã được ghi nhận")) && !B.isStartMismatchApi(E(400, "chỉ số kế tiếp")) && !B.isStartMismatchApi(new Error("chỉ số kế tiếp")));
}
{
  reset(); nextIndexOnChain = 7; nextIndexService = 99;
  check("C7 readNextIndex live: hỏi chuỗi (7), không hỏi dịch vụ", (await B.readNextIndex(issuer.address, true)) === 7 && !log.some((x) => x.kind === "api"));
  reset(); chainViewMode = "next-down"; const warn = console.warn; console.warn = () => {}; // readNextIndex ghi cảnh báo khi rơi về dịch vụ
  const c8 = await B.readNextIndex(issuer.address, true); console.warn = warn;
  check("C8 chuỗi lỗi ⇒ rơi về dịch vụ (99)", c8 === 99 && log.some((x) => x.path === "/issuer/status-list/next"));
  reset(); check("C9 không live ⇒ dịch vụ, không gọi chuỗi", (await B.readNextIndex(issuer.address, false)) === 99 && !log.some((x) => x.kind === "view"));
  nextIndexService = -1; let e1 = ""; try { await B.readNextIndex(issuer.address, false); } catch (e) { e1 = (e as Error).message; }
  check("C10 dịch vụ trả số âm ⇒ ném 'sai dạng'", /sai dạng/.test(e1), e1);
  nextIndexService = 99;
}

// ===== D. localBatchProblems =====
console.log("D. Kiểm cục bộ");
const fixtureBatch = async (n = 3) => {
  const ws = holders(n);
  const authKeys = ws.map((w) => norm(w.address));
  return B.buildBatch({ wallet: issuer, vcType: 1, rows: ws.map(mkRow), authKeys, start: 10, expiresAt: "" });
};
{
  const b = await fixtureBatch(3);
  const ok = B.localBatchProblems(issuer.address, b);
  check("D0 lô hợp lệ ⇒ không lỗi nào (đối chứng)", Object.keys(ok.byRow).length === 0 && ok.general.length === 0, JSON.stringify(ok));
  const clone = () => structuredClone(b);
  const p = (m: (x: any) => void) => { const x = clone(); m(x); return B.localBatchProblems(issuer.address, x); };
  let r = p((x) => { x.holders[1].holderAddress = issuer.address; });
  check("D1 tự cấp cho chính ví ký ⇒ 'Dòng 2: ... không tự cấp'", /^Dòng 2: .*không tự cấp văn bằng cho mình/.test(r.byRow[1]?.[0] ?? ""), JSON.stringify(r.byRow));
  r = p((x) => { x.holders[2].holderAddress = x.holders[0].holderAddress; });
  check("D2 người nhận trùng ⇒ 'Dòng 3: ... trùng'", /^Dòng 3: người nhận trùng/.test(r.byRow[2]?.[0] ?? "") && !r.byRow[0], JSON.stringify(r.byRow));
  r = p((x) => { x.items[2].vcId = x.items[0].vcId; });
  check("D3 mã văn bằng trùng ⇒ 'Dòng 3: mã văn bằng trùng'", (r.byRow[2] ?? []).some((m: string) => /mã văn bằng trùng/.test(m)), JSON.stringify(r.byRow));
  r = p((x) => { x.items[1].statusIndex = 99; });
  check("D4 chỉ số trạng thái lệch dải ⇒ 'Dòng 2: ... lệch dải (phải là 11)'", /Dòng 2: chỉ số trạng thái 99 lệch dải của lô \(phải là 11\)/.test(r.byRow[1]?.[0] ?? ""), JSON.stringify(r.byRow));
  r = p((x) => { x.items[0].merkleProof = [...x.items[0].merkleProof].reverse().concat(["0x" + "00".repeat(32)]); });
  check("D5 bằng chứng Merkle sai ⇒ 'Dòng 1: ... không dẫn tới gốc'", /Dòng 1: bằng chứng Merkle không dẫn tới gốc/.test(r.byRow[0]?.[0] ?? ""), JSON.stringify(r.byRow));
  r = p((x) => { x.root = "0x" + "11".repeat(32); });
  check("D5b gốc sai ⇒ mọi dòng báo Merkle", [0, 1, 2].every((i) => (r.byRow[i] ?? []).some((m: string) => /Merkle/.test(m))));
  r = p((x) => { x.items[0].inboxTag = "0x12"; });
  check("D6 thẻ hộp thư sai dạng ⇒ 'thẻ hộp thư hoặc băm xác nhận sai dạng'", (r.byRow[0] ?? []).some((m: string) => /thẻ hộp thư hoặc băm xác nhận sai dạng/.test(m)), JSON.stringify(r.byRow));
  r = p((x) => { x.items[0].ackHash = "0xabc"; });
  check("D6b băm xác nhận sai dạng ⇒ cùng lỗi", (r.byRow[0] ?? []).some((m: string) => /sai dạng/.test(m)));
  r = p((x) => { x.items[1].envelope.recipients = x.items[1].envelope.recipients.filter((q: any) => q.role !== "issuer"); });
  check("D7 phong bì thiếu người nhận 'issuer' ⇒ 'phong bì mã hoá sai cấu trúc'", /Dòng 2: phong bì mã hoá sai cấu trúc/.test((r.byRow[1] ?? []).join("|")), JSON.stringify(r.byRow));
  r = p((x) => { x.items[1].envelope.aad = "sai"; });
  check("D7b aad sai ⇒ cùng lỗi", /phong bì mã hoá sai cấu trúc/.test((r.byRow[1] ?? []).join("|")));
  r = p((x) => { x.items[1].envelope.recipients.find((q: any) => q.role === "holder").kid = "0x" + "ee".repeat(16); });
  check("D7c holder.kid ≠ inboxTag ⇒ cùng lỗi", /phong bì mã hoá sai cấu trúc/.test((r.byRow[1] ?? []).join("|")));
  r = p((x) => { x.items[2].issuedAt = "2026-06-01T00:00:00.000Z"; x.items[2].expiresAt = "2026-05-01T00:00:00.000Z"; });
  check("D8 hạn dùng trước ngày cấp ⇒ 'hạn dùng phải sau ngày cấp'", /Dòng 3: hạn dùng phải sau ngày cấp/.test((r.byRow[2] ?? []).join("|")), JSON.stringify(r.byRow));
  r = p((x) => { x.count = 0; });
  check("D9 count = 0 ⇒ lỗi chung 'từ 1 đến 1024'", r.general.some((g: string) => /từ 1 đến 1024/.test(g)));
  r = p((x) => { x.count = 1025; });
  check("D9b count = 1025 ⇒ lỗi chung", r.general.some((g: string) => /từ 1 đến 1024/.test(g)));
  r = p((x) => { x.start = 131070; });
  check("D10 start + count vượt 131072 (131070 + 3) ⇒ 'không còn đủ chỗ ... chỉ số kế tiếp 131070, cần thêm 3, tối đa 131072'", r.general.some((g: string) => /không còn đủ chỗ.*131070.*cần thêm 3.*131072/.test(g)), JSON.stringify(r.general));
  r = p((x) => { x.start = 131069; x.items.forEach((it: any, i: number) => { it.statusIndex = 131069 + i; }); });
  check("D10b vừa khít (131069 + 3 = 131072) ⇒ không lỗi chung về chỗ", !B.localBatchProblems(issuer.address, (() => { const x = clone(); x.start = 131069; x.items.forEach((it: any, i: number) => { it.statusIndex = 131069 + i; }); return x; })()).general.some((g: string) => /không còn đủ chỗ/.test(g)));
  r = p((x) => { x.start = -1; });
  check("D10c start âm ⇒ lỗi chung", r.general.some((g: string) => /không còn đủ chỗ/.test(g)));
  r = p((x) => { x.items[0].envelope.pad = "x".repeat(B.MAX_BODY_BYTES + 10); });
  check("D11 một văn bằng ≥ giới hạn thân ⇒ lỗi chung 'quá lớn để gửi'", r.general.some((g: string) => /quá lớn để gửi/.test(g)), JSON.stringify(r.general));
}

// ===== E. splitParts =====
console.log("E. Cắt phần");
{
  const mk = (n: number, pad = 0) => Array.from({ length: n }, (_, i) => ({ vcId: `v${i}`, statusIndex: i, pad: "x".repeat(pad) })) as any[];
  const sizes = (parts: any[][]) => parts.map((x) => x.length).join();
  check("E1 300 mục nhỏ ⇒ 128,128,44; giữ thứ tự; đủ 300", sizes(B.splitParts(mk(300))) === "128,128,44" && B.splitParts(mk(300)).flat().every((x: any, i: number) => x.statusIndex === i));
  check("E2 biên: 128 ⇒ 1 phần; 129 ⇒ 128,1; 0 ⇒ không phần; 1024 ⇒ 8 phần", sizes(B.splitParts(mk(128))) === "128" && sizes(B.splitParts(mk(129))) === "128,1" && B.splitParts([]).length === 0 && B.splitParts(mk(1024)).length === 8);
  check("E3 ITEMS_PER_PART = 128; MAX_BODY_BYTES = 1,8 MB (< 2 MB của máy chủ)", B.ITEMS_PER_PART === 128 && B.MAX_BODY_BYTES === 1_800_000);
  // kích thước: mục 500k byte ⇒ 3 mục/phần (3 × ~500k = 1,5M < 1,8M; mục thứ 4 làm ≥ 1,8M)
  const big = B.splitParts(mk(7, 500_000));
  check("E4 mục ~500 KB ⇒ tối đa 3 mục/phần (3,3,1), mỗi phần < 1,8 MB", sizes(big) === "3,3,1" && big.every((p: any[]) => p.reduce((s, x) => s + B.bodyBytes(x), 0) < B.MAX_BODY_BYTES), sizes(big));
  const huge = B.splitParts(mk(3, 1_000_000));
  check("E5 mục ~1 MB ⇒ mỗi phần 1 mục (hai mục ≥ 1,8 MB phải tách); mục đơn lẻ quá lớn vẫn nằm một mình (không mất mục)", sizes(huge) === "1,1,1" && huge.flat().length === 3, sizes(huge));
}

// ===== F. dryCheckParts =====
console.log("F. Kiểm khô");
{
  const b = await fixtureBatch(2);
  const parts = [[b.items[0], b.items[1]], [b.items[0]], [b.items[1], b.items[0]]];
  reset();
  let r = await B.dryCheckParts(b, parts);
  check("F1 không lỗi: 3 lời gọi (mỗi phần một), skipped=false, không vấn đề", r.calls === 3 && r.skipped === false && Object.keys(r.problems.byRow).length === 0 && r.problems.general.length === 0);
  const sent = log.filter((x) => x.path === "/issuer/batches/check").map((x) => x.body);
  check("F1 mỗi thân mang root/vcType/start/count của lô và đúng phần", sent.every((s: any, i: number) => s.root === b.root && s.vcType === 1 && s.start === 10 && s.count === 2 && s.items.length === parts[i]!.length));
  reset(); checkReply = (_b, n) => (n === 1 ? { status: 404, json: { success: false, error: "no" } } : { status: 200, json: { success: true, data: { problems: [] } } });
  r = await B.dryCheckParts(b, parts).catch((e: Error) => ({ calls: -1, skipped: false, problems: { byRow: {}, general: ["NÉM: " + e.message] } }));
  check("F2 404 ở phần đầu ⇒ skipped=true, DỪNG ngay (1 lời gọi), không vấn đề", r.skipped === true && r.calls === 1 && log.filter((x) => x.path === "/issuer/batches/check").length === 1);
  reset(); checkReply = (_b, n) => (n === 2 ? { status: 404, json: { success: false, error: "no" } } : { status: 200, json: { success: true, data: { problems: [] } } });
  r = await B.dryCheckParts(b, parts).catch((e: Error) => ({ calls: -1, skipped: false, problems: { byRow: {}, general: ["NÉM: " + e.message] } }));
  check("F2b 404 ở phần giữa ⇒ cũng skipped=true, dừng", r.skipped === true && r.calls === 2);
  reset(); checkReply = (_b, n) => ({ status: 200, json: { success: true, data: { problems: n === 1 ? [{ index: 1, message: "trùng" }] : n === 2 ? [{ index: null, message: "gốc lạ" }] : [{ index: 0, message: "hỏng" }, { index: 1, message: "hỏng 2" }] } } });
  r = await B.dryCheckParts(b, parts);
  check("F3 offset dòng: phần 1 (chỉ số 1) ⇒ dòng 2; phần 3 bắt đầu ở dòng 3 (2+1): chỉ số 0 ⇒ dòng 4, chỉ số 1 ⇒ dòng 5; index null ⇒ lỗi chung",
    same(Object.keys(r.problems.byRow), ["1", "3", "4"]) && r.problems.byRow[1]![0] === "Dòng 2: trùng" && r.problems.byRow[3]![0] === "Dòng 4: hỏng" && r.problems.byRow[4]![0] === "Dòng 5: hỏng 2" && same(r.problems.general, ["gốc lạ"]), JSON.stringify(r.problems));
  reset(); checkReply = () => ({ status: 409, json: { success: false, error: "start không còn là chỉ số kế tiếp" } });
  let err: any; try { await B.dryCheckParts(b, parts); } catch (e) { err = e; }
  check("F4 409 'chỉ số kế tiếp' ⇒ ném nguyên ApiError (coi như 3033), không nuốt", err instanceof B.ApiError && B.isStartMismatchApi(err));
  reset(); checkReply = () => ({ status: 500, json: { success: false, error: "Lỗi máy chủ" } }); err = undefined;
  try { await B.dryCheckParts(b, parts); } catch (e) { err = e; }
  check("F5 lỗi 500 ⇒ ném (không coi là 'đạt', không coi là skipped)", err instanceof B.ApiError && err.status === 500);
  // prepareBatch: kiểm khô 404 ⇒ cảnh báo, vẫn qua nếu cục bộ sạch
  reset(); nextIndexOnChain = 0; checkReply = () => ({ status: 404, json: { success: false, error: "no" } });
  const ws = holders(2); const p = await B.prepareBatch({ wallet: issuer, vcType: 1, rows: ws.map(mkRow), expiresAt: "", live: true, state: { authKeys: null } });
  check("F6 prepareBatch: kiểm khô 404 ⇒ warnings có câu 'chưa có tuyến kiểm khô', vẫn trả lô", p.warnings.length === 1 && /chưa có tuyến kiểm khô/.test(p.warnings[0]) && p.built.count === 2);
  reset(); nextIndexOnChain = 0; checkReply = () => ({ status: 200, json: { success: true, data: { problems: [{ index: 1, message: "dịch vụ từ chối dòng này" }, { index: null, message: "lỗi chung của dịch vụ" }] } } });
  err = undefined; try { await B.prepareBatch({ wallet: issuer, vcType: 1, rows: ws.map(mkRow), expiresAt: "", live: true, state: { authKeys: null } }); } catch (e) { err = e; }
  check("F7 prepareBatch: lỗi của dịch vụ ⇒ BatchRowsError gộp theo dòng + lỗi chung, KHÔNG trả lô để ký", err instanceof B.BatchRowsError && /Dòng 2: dịch vụ từ chối/.test(err.byRow[1]?.[0] ?? "") && err.general.includes("lỗi chung của dịch vụ"), err && JSON.stringify([err.message, err.byRow, err.general]));
}


// ===== G. Tra khoá danh bạ gộp (145.63): ⌈N/128⌉ POST, 0 GET đơn =====
console.log("G. lookupDirectory và danh bạ khi cấp lô");
for (const [n, want] of [[1, 1], [128, 1], [129, 2], [1024, 8]] as const) {
  reset();
  const ws = holders(n);
  const m = await B.lookupDirectory(ws.map((w) => w.address));
  check(`G1 N=${n}: ⌈${n}/128⌉ = ${want} lời gọi POST gộp, mỗi lời gọi ≤ 128 địa chỉ, tổng = ${n}, 0 GET đơn`,
    dirBatches.length === want && dirBatches.every((c) => c <= 128) && dirBatches.reduce((a, b) => a + b, 0) === n && dirSingles === 0, `${dirBatches} singles=${dirSingles}`);
  check(`G1 N=${n}: mỗi địa chỉ ra đúng khoá công khai của ví đó`, m.size === n && ws.every((w) => m.get(norm(w.address)) === w.publicKeyHex));
}
{
  reset();
  const ws = holders(128);
  const rows = [...ws, ...ws.slice(0, 40), ws[0]!].map((w) => w.address.toUpperCase().replace("0X", "0x")); // 169 dòng, 128 địa chỉ khác nhau (hoa/thường lẫn)
  const mixed = [...ws.map((w) => w.address), ...rows.slice(128)];
  const m = await B.lookupDirectory(mixed);
  check("G2 có trùng (hoa/thường, lặp): chỉ tra địa chỉ khác nhau: 169 dòng / 128 địa chỉ ⇒ 1 lời gọi 128 địa chỉ", dirBatches.join() === "128" && m.size === 128, `${dirBatches}`);
}
{
  reset();
  const ws = holders(3); unlisted.add(norm(ws[1]!.address));
  const m = await B.lookupDirectory(ws.map((w) => w.address));
  check("G3 chưa ghi danh ⇒ null trong bảng (không ném, không bỏ mục); người khác vẫn có khoá", m.get(norm(ws[1]!.address)) === null && m.get(norm(ws[0]!.address)) === ws[0]!.publicKeyHex && m.size === 3);
  reset(); nextIndexOnChain = 0;
  const ws2 = holders(3); unlisted.add(norm(ws2[1]!.address));
  let err: any; try { await B.prepareBatch({ wallet: issuer, vcType: 1, rows: ws2.map(mkRow), expiresAt: "", live: true, state: { authKeys: null } }); } catch (e) { err = e; }
  check("G3 cấp lô có người chưa ghi danh ⇒ báo 'chưa ghi danh', KHÔNG ký (không có bước kiểm khô)", !!err && /chưa ghi danh/.test(String(err.message ?? err) + JSON.stringify(err?.byRow ?? "")) && !log.some((x) => x.path === "/issuer/batches/check"), err && String(err.message).slice(0, 200));
  check("G3 vẫn 0 GET đơn", dirSingles === 0);
  reset();
  const a = await B.sealCredential({ id: "x" }, "0x" + "00".repeat(32), ws2[1]!.address, issuer, null, new Map([[norm(ws2[1]!.address), null]])).then(() => "", (e: Error) => e.message);
  unlisted.clear();
  check("G3 sealCredential với khoá null trong bảng ⇒ 'chưa ghi danh' ngay, không tra thêm", /chưa ghi danh/.test(a) && dirBatches.length === 0 && dirSingles === 0, a);
}
for (const mode of ["net", "5xx"] as const) {
  reset(); nextIndexOnChain = 0; const ws = holders(5);
  dirMode = mode;
  const direct = await B.lookupDirectory(ws.map((w) => w.address)).then(() => "", (e: Error) => e.message);
  check(`G4 (${mode}) lookupDirectory ném lỗi, KHÔNG trả bảng toàn null (không coi là chưa ghi danh)`, direct !== "", direct);
  log = [];
  let err: any; try { await B.prepareBatch({ wallet: issuer, vcType: 1, rows: ws.map(mkRow), expiresAt: "", live: true, state: { authKeys: null } }); } catch (e) { err = e; }
  check(`G4 (${mode}) cấp lô dừng với 'dừng cấp, chưa ký gì', không phải 'chưa ghi danh'`, !!err && /dừng cấp, chưa ký gì/.test(err.message) && !/chưa ghi danh/.test(err.message), err && err.message);
  check(`G4 (${mode}) dừng TRƯỚC khi ký: không đọc next_index, không kiểm khô`, views("status_list::next_index").length === 0 && !log.some((x) => x.path === "/issuer/batches/check"));
}
{
  reset(); nextIndexOnChain = 10;
  const ws = holders(130); const state = { authKeys: null as any, dirKeys: undefined as any };
  const p = await B.prepareBatch({ wallet: issuer, vcType: 1, rows: ws.map(mkRow), expiresAt: "", live: true, state });
  check("G5 cấp lô 130: 2 lời gọi gộp (128 + 2), 0 GET đơn", dirBatches.join() === "128,2" && dirSingles === 0, `${dirBatches} ${dirSingles}`);
  const root0 = p.built.root; dirBatches.length = 0; nextIndexOnChain = 13;
  const p2 = await B.prepareBatch({ wallet: issuer, vcType: 1, rows: ws.map(mkRow), expiresAt: "", live: true, state });
  check("G5 dựng lại sau 3033 (next_index 10→13): KHÔNG tra danh bạ lại (0 lời gọi gộp, 0 GET đơn), nhưng dựng lại toàn bộ", dirBatches.length === 0 && dirSingles === 0 && p2.built.start === 13 && p2.built.root !== root0, `${dirBatches} ${dirSingles}`);
}

console.log(`\n${fail === 0 ? "TAT CA DAT" : "CO LOI"}: ${pass}/${pass + fail}`);
process.exit(fail === 0 ? 0 : 1);
