// Gói v3: bộ xác minh đọc trạng thái bằng get_verify_bundle_multi (người giữ + <= 16 gốc) và get_batch_status (<= 64 gốc).
//   ../tests/node_modules/.bin/tsx tests/verify-bitstring-check.ts
// (Thay bản v2 đọc cả dải 16 KB get_status_list; tệp giữ tên để scripts/test.sh không đổi.)
// Nguồn kỳ vọng ĐỘC LẬP: JSON thật do chuỗi cục bộ v3 trả về (tests/fixtures/v3-chain/view-get_*.json). chainViews() THẬT (bundle bằng esbuild)
// đọc JSON đó qua fullnode giả ở mức fetch; giá trị mong đợi (bit, dải, cờ) tính TAY từ byte hex của fixture (0xb0 = 1011_0000, ...),
// không lấy từ kết quả của mã sản phẩm.
//
// Bit MSB-first: bit j của lô = byte (j >> 3), mặt nạ 0x80 >> (j & 7); chỉ số của lô = start + j.
import { buildSync } from "esbuild";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { BatchStatus } from "../src/lib/verify";

const here = dirname(fileURLToPath(import.meta.url));
const FX = resolve(here, "../../tests/fixtures/v3-chain");
const fx = (n: string) => JSON.parse(readFileSync(resolve(FX, n), "utf8")) as { request: { function: string; arguments: unknown[] }; http_status: number; response: any };
const fxBatch = fx("view-get_batch_status-thu-hoi-tam-ngung-tam-giu-va-goc-la.json");
const fxBundle = fx("view-get_verify_bundle_multi-2-goc-cung-don-vi-1-goc-khac.json");
const clone = <T,>(x: T): T => JSON.parse(JSON.stringify(x));

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`);
};

// ---- fullnode giả ở mức fetch: mỗi lời gọi /view được ghi lại, phản hồi do `reply` quyết định ----
const base = "http://127.0.0.1:4097/v1";
const realFetch = globalThis.fetch;
let calls: Array<{ fn: string; args: unknown[] }> = [];
let reply: (fn: string, args: unknown[]) => { status: number; body: unknown } = () => ({ status: 404, body: { message: "khong co" } });
globalThis.fetch = (async (input: any, init?: any) => {
  const url = String(input?.url ?? input);
  if (!url.startsWith(base)) return realFetch(input, init);
  const b = JSON.parse(String(init?.body));
  const fn = String(b.function).split("::").slice(1).join("::");
  calls.push({ fn, args: b.arguments });
  const r = reply(fn, b.arguments);
  return new Response(JSON.stringify(r.body), { status: r.status, headers: { "content-type": "application/json" } });
}) as typeof fetch;

const bundled = buildSync({
  entryPoints: [resolve(here, "../src/lib/verify.ts")], bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: base, VITE_CHAIN_FAUCET: base, VITE_CONTRACT_ADDRESS: "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01" }) },
}).outputFiles[0].text;
const V = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as typeof import("../src/lib/verify");
const fresh = () => { V.resetChainBreaker(); calls = []; return V.chainViews(); };
const serve = (batch?: unknown, bundle?: unknown) => {
  reply = (fn) => fn === "verifier_view::get_batch_status" ? { status: 200, body: batch ?? fxBatch.response }
    : fn === "verifier_view::get_verify_bundle_multi" ? { status: 200, body: bundle ?? fxBundle.response } : { status: 404, body: { message: "khong co" } };
};
const ROOTS4 = fxBatch.request.arguments[0] as string[];

try {
  // ===== A. get_batch_status thật: giải mã trường, bit MSB-first, biên lô =====
  serve();
  const bs = (await fresh().getBatchStatus(ROOTS4))!;
  check("A0 JSON thật 4 gốc => 4 phần tử đúng thứ tự đầu vào", Array.isArray(bs) && bs.length === 4);
  const [b1, b2, b3, b4] = bs as [BatchStatus, BatchStatus, BatchStatus, BatchStatus];
  check("A1 lô 1: exists, start 0, count 4, đang tạm giữ (held), chưa thu hồi cả lô", b1.exists && b1.start === 0 && b1.count === 4 && b1.held === true && b1.revoked === false);
  check("A1 lô 1: lát bit 1 byte mỗi loại (ceil(4/8)); thu hồi 0xb0, tạm ngưng 0x40", b1.revokedBits?.length === 1 && b1.revokedBits[0] === 0xb0 && b1.suspendedBits?.length === 1 && b1.suspendedBits[0] === 0x40);
  // 0xb0 = 1011_0000: chỉ số 0, 2, 3 thu hồi; 0x40 = 0100_0000: chỉ số 1 tạm ngưng.  (tính tay)
  const want1: Array<[number, boolean, boolean]> = [[0, true, false], [1, false, true], [2, true, false], [3, true, false]];
  check("A2 lô 1: bit từng chỉ số đúng bảng tính tay (MSB-first): 0,2,3 thu hồi; 1 tạm ngưng", want1.every(([i, r, s]) => {
    const x = V.bitsAt(b1, i); return x !== null && x.revoked === r && x.suspended === s;
  }), JSON.stringify([0, 1, 2, 3].map((i) => V.bitsAt(b1, i))));
  check("A2 lô 1: chỉ số ngoài dải (4, -1) ⇒ null, inBatch=false", V.bitsAt(b1, 4) === null && V.bitsAt(b1, -1) === null && !V.inBatch(b1, 4) && !V.inBatch(b1, -1));
  check("A3 lô 2 (start 4, count 3): inBatch đúng biên: 3 ngoài, 4..6 trong, 7 ngoài", [3, 4, 5, 6, 7].map((i) => V.inBatch(b2, i)).join() === "false,true,true,true,false");
  check("A3 lô 2: chỉ số 4 và 6 đọc được (không thu hồi, không tạm ngưng); 3 và 7 ⇒ null",
    [4, 6].every((i) => { const x = V.bitsAt(b2, i); return x !== null && !x.revoked && !x.suspended; }) && V.bitsAt(b2, 3) === null && V.bitsAt(b2, 7) === null);
  check("A4 lô 3 (start 8, count 2): cả lô bị thu hồi (revoked) và bit 0xc0 ⇒ chỉ số 8, 9 thu hồi, 10 ngoài lô", b3.start === 8 && b3.count === 2 && b3.revoked === true && V.bitsAt(b3, 8)?.revoked === true && V.bitsAt(b3, 9)?.revoked === true && V.bitsAt(b3, 10) === null);
  check("A5 gốc lạ: exists=false, count 0, không chỉ số nào thuộc lô", b4.exists === false && b4.count === 0 && !V.inBatch(b4, 0) && V.bitsAt(b4, 0) === null);
  check("A6 u64 dạng chuỗi được đổi sang số; địa chỉ người neo giữ nguyên", typeof b1.anchoredAt === "number" && b1.anchoredAt === 1797929038 && b1.issuer === fxBatch.response[0][0].issuer);

  // ===== B. get_verify_bundle_multi thật =====
  serve();
  const holder = fxBundle.request.arguments[0] as string;
  const bm = (await fresh().getBundleMulti(holder, fxBundle.request.arguments[1] as string[]))!;
  check("B0 JSON thật: 3 gốc, 2 đơn vị cấp", !!bm && bm.roots.length === 3 && bm.issuers.length === 2);
  check("B1 người giữ: DID hoạt động, khoá xác thực = địa chỉ (chưa đổi khoá), key_state 0", bm.holderDidActive === true && bm.holderAuthKey === holder && bm.holderKeyState === 0);
  check("B2 gốc 1 trong gói gọn = lô tạm giữ (held), bit đúng như get_batch_status", bm.roots[0]!.batch.held === true && bm.roots[0]!.batch.revokedBits?.[0] === 0xb0);
  check("B3 khoá đơn vị lúc neo: chưa có lịch sử, trạng thái 1; cửa sổ bất tín nhiệm: không (hợp lệ khi neo)", bm.roots.every((r) => r.issuerKeyHasHistory === false && r.issuerKeyStatus === 1 && r.validAtAnchor === true));
  check("B3 windowIndex u64::MAX giữ dạng chuỗi (không mất chính xác)", bm.roots[0]!.windowIndex === "18446744073709551615");
  const raw = fxBundle.response[0].issuers[0];
  const i0 = bm.issuers[0]!;
  check("B4 đơn vị cấp: roleExists/active/didActive, mặt nạ loại 3, CID & băm chứng thư rỗng ('0x' ⇒ ''), kế nhiệm rỗng ('0x0' ⇒ ''), 0 cửa sổ",
    i0.roleExists === raw.role_exists && i0.active === raw.active && i0.didActive === raw.did_active && i0.vcTypeMask === 3 && i0.delegationCid === "" && i0.delegationHash === "" && i0.successor === "" && i0.windowCount === 0, JSON.stringify(i0));
  check("B4 đơn vị cấp: địa chỉ chuẩn hoá 0x + 64 hex, trùng JSON thật", i0.issuer === raw.issuer && i0.approvedBy === raw.approved_by, `${i0.issuer} ${i0.approvedBy}`);
  check("B5 một lời gọi duy nhất tới fullnode, đúng tên hàm và đối số (người giữ + gốc)", calls.length === 1 && calls[0]!.fn === "verifier_view::get_verify_bundle_multi" && calls[0]!.args.length === 2);

  // ===== C. Hỏng ⇒ null (không bao giờ coi là còn hiệu lực) =====
  const batchWith = (f: (a: any[]) => void) => { const r = clone(fxBatch.response); f(r[0]); return r; };
  const bundleWith = (f: (b: any) => void) => { const r = clone(fxBundle.response); f(r[0]); return r; };
  const bsNull = async (label: string, body: unknown, status = 200) => {
    reply = () => ({ status, body }); const r = await fresh().getBatchStatus(ROOTS4); check(`C1 get_batch_status ${label} ⇒ null`, r === null, JSON.stringify(r)?.slice(0, 120));
  };
  await bsNull("trả 3 phần tử cho 4 gốc", batchWith((a) => a.pop()));
  await bsNull("trả 5 phần tử cho 4 gốc", batchWith((a) => a.push(clone(a[0]))));
  await bsNull("exists là chuỗi 'true'", batchWith((a) => { a[0].exists = "true"; }));
  await bsNull("thiếu held", batchWith((a) => { delete a[1].held; }));
  await bsNull("count không phải số", batchWith((a) => { a[0].count = "abc"; }));
  await bsNull("start âm", batchWith((a) => { a[0].start = "-1"; }));
  await bsNull("thiếu issuer", batchWith((a) => { delete a[0].issuer; }));
  await bsNull("phần tử là null", batchWith((a) => { a[2] = null; }));
  await bsNull("kết quả không phải mảng lô", [{}]);
  await bsNull("HTTP 500", { message: "loi" }, 500);
  await bsNull("HTTP 400 abort 4005 (quá lớn)", { message: "Move abort in 0x4d18::verifier_view: E_RESULT_TOO_LARGE(0xfa5)", error_code: "invalid_input", vm_error_code: null }, 400);
  const bgNull = async (label: string, body: unknown, status = 200) => {
    reply = () => ({ status, body }); const r = await fresh().getBundleMulti(holder, fxBundle.request.arguments[1] as string[]); check(`C2 get_verify_bundle_multi ${label} ⇒ null`, r === null, JSON.stringify(r)?.slice(0, 120));
  };
  await bgNull("roots.length lệch (2 cho 3 gốc)", bundleWith((b) => b.roots.pop()));
  await bgNull("roots.length lệch (4 cho 3 gốc)", bundleWith((b) => b.roots.push(clone(b.roots[0]))));
  await bgNull("thiếu holder_auth_key", bundleWith((b) => { delete b.holder_auth_key; }));
  await bgNull("holder_auth_key không phải 32 byte", bundleWith((b) => { b.holder_auth_key = "0x1234"; }));
  await bgNull("holder_did_active không phải boolean", bundleWith((b) => { b.holder_did_active = 1; }));
  await bgNull("issuer_key_status = 3 (ngoài 0..2)", bundleWith((b) => { b.roots[0].issuer_key_status = 3; }));
  await bgNull("valid_at_anchor thiếu", bundleWith((b) => { delete b.roots[1].valid_at_anchor; }));
  await bgNull("window_index không phải số", bundleWith((b) => { b.roots[0].window_index = "x"; }));
  await bgNull("lô trong gói hỏng (exists là số)", bundleWith((b) => { b.roots[2].batch.exists = 1; }));
  await bgNull("đơn vị thiếu role_exists", bundleWith((b) => { delete b.issuers[0].role_exists; }));
  await bgNull("đơn vị windows không phải mảng", bundleWith((b) => { b.issuers[0].windows = "none"; }));
  await bgNull("HTTP 500", { message: "loi" }, 500);
  await bgNull("HTTP 429", { message: "rate limited" }, 429);
  {
    // chainViews KHÔNG tự lọc gốc sai dạng (việc đó của verifyPayload/readBatchStatuses qua rootKey); gửi lên thì chuỗi báo lỗi / trả sai số phần tử ⇒ null.
    serve(); const r = await fresh().getBundleMulti(holder, ["0x1234"]);
    check("C3 gốc 2 byte gửi thẳng cho chainViews: chuỗi trả 3 phần tử cho 1 gốc ⇒ null (sai số phần tử)", r === null, JSON.stringify(r)?.slice(0, 100));
  }

  // ===== D. Lát bit sai ⇒ KHÔNG ném, nhưng bit không đọc được (null), không bao giờ coi là sạch =====
  const lo = async (f: (a: any[]) => void) => { reply = () => ({ status: 200, body: batchWith(f) }); return (await fresh().getBatchStatus(ROOTS4))!; };
  {
    const r = await lo((a) => { a[0].revoked_bits = "0xb000"; }); // 2 byte cho count 4
    check("D1 lát thu hồi dài 2 byte cho lô 4 chỉ số ⇒ lô vẫn đọc được nhưng revokedBits=null và bitsAt=null (không coi là sạch)", r[0]!.exists && r[0]!.revokedBits === null && V.bitsAt(r[0]!, 0) === null);
    const r2 = await lo((a) => { a[0].suspended_bits = "0x"; }); // 0 byte
    check("D2 lát tạm ngưng rỗng cho lô có chỉ số ⇒ suspendedBits=null, bitsAt=null", r2[0]!.suspendedBits === null && V.bitsAt(r2[0]!, 1) === null);
    const r3 = await lo((a) => { a[0].revoked_bits = "0xzz"; });
    check("D3 lát không phải hex ⇒ revokedBits=null, bitsAt=null", r3[0]!.revokedBits === null && V.bitsAt(r3[0]!, 0) === null);
    const r4 = await lo((a) => { a[1].revoked_bits = "0x0000"; }); // lô 2 count 3 => 1 byte
    check("D4 lát dài 2 byte cho lô 3 chỉ số ⇒ bitsAt=null (độ dài phải đúng ceil(count/8)=1)", V.bitsAt(r4[1]!, 4) === null);
    const r5 = await lo((a) => { a[0].count = "9"; }); // count 9 => cần 2 byte, lát 1 byte
    check("D5 count 9 nhưng lát chỉ 1 byte ⇒ bitsAt=null", V.bitsAt(r5[0]!, 0) === null);
    check("D6 lô chưa neo (count 0) có lát rỗng hợp lệ (ceil(0/8)=0)", (await lo(() => {}))[3]!.revokedBits?.length === 0);
  }

  // ===== E. readBatchStatuses: ceil(m/64) lời gọi, bỏ trùng, gốc sai dạng không gọi =====
  {
    const root = (k: number) => "0x" + k.toString(16).padStart(64, "0");
    const world = (a: unknown[]) => (a[0] as string[]).map(() => clone(fxBatch.response[0][3])); // gốc lạ (exists=false)
    reply = (fn, args) => fn === "verifier_view::get_batch_status" ? { status: 200, body: [world(args)] } : { status: 404, body: {} };
    for (const [m, want] of [[1, 1], [63, 1], [64, 1], [65, 2], [128, 2], [129, 3]] as const) {
      const roots = Array.from({ length: m }, (_, i) => root(i + 1));
      calls = []; V.resetChainBreaker();
      const out = await V.readBatchStatuses(V.chainViews(), roots);
      check(`E1 m=${m} gốc khác nhau ⇒ ${want} lời gọi get_batch_status, mỗi lời gọi <= 64 gốc, đủ ${m} kết quả`,
        calls.length === want && calls.every((c) => (c.args[0] as string[]).length <= 64) && out.size === m && [...out.values()].every((b) => b !== null), `calls=${calls.length} size=${out.size}`);
    }
    calls = []; V.resetChainBreaker();
    const dup = await V.readBatchStatuses(V.chainViews(), [root(1), root(1).toUpperCase().replace("0X", "0x"), root(1)]);
    check("E2 cùng một gốc lặp (cả viết HOA) ⇒ 1 lời gọi, 1 khoá", calls.length === 1 && (calls[0]!.args[0] as string[]).length === 1 && dup.size === 1, JSON.stringify(calls));
    calls = []; V.resetChainBreaker();
    const junk = await V.readBatchStatuses(V.chainViews(), ["khong-phai-goc", root(2)]);
    check("E3 gốc sai dạng ⇒ null cho gốc đó, không gửi lên chuỗi; gốc đúng vẫn được hỏi", junk.get("khong-phai-goc") === null && (calls[0]!.args[0] as string[]).length === 1 && junk.get(root(2)) !== null);
    // Một cụm hỏng, cụm kia tốt: chỉ gốc của cụm hỏng thành null
    const many = Array.from({ length: 70 }, (_, i) => root(i + 1));
    let n = 0;
    reply = (fn, args) => fn === "verifier_view::get_batch_status" ? (++n === 2 ? { status: 500, body: { message: "x" } } : { status: 200, body: [world(args)] }) : { status: 404, body: {} };
    V.resetChainBreaker();
    const part = await V.readBatchStatuses(V.chainViews(), many);
    const nul = [...part.values()].filter((b) => b === null).length;
    check("E4 một trong hai cụm lỗi ⇒ chỉ các gốc của cụm đó là null (6 hoặc 64), cụm kia vẫn đọc được", (nul === 6 || nul === 64) && part.size === 70, `null=${nul}`);
    reply = (fn, args) => fn === "verifier_view::get_batch_status" ? { status: 200, body: [world(args).slice(1)] } : { status: 404, body: {} }; // trả thiếu phần tử
    V.resetChainBreaker();
    const short = await V.readBatchStatuses(V.chainViews(), [root(1), root(2), root(3)]);
    check("E5 chuỗi trả thiếu phần tử ⇒ MỌI gốc của cụm là null (không đoán theo vị trí)", [...short.values()].every((b) => b === null) && short.size === 3);
  }
} catch (e) { console.log("LOI  ngoai le:", (e as Error)?.stack ?? e); fail++; }
globalThis.fetch = realFetch;
console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
process.exit(fail === 0 ? 0 : 1);
