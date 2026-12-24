// Kiểm waitForTx / maxGasFor của src/lib/chain.ts cho giao dịch đa chữ ký (P3b).
//   ../tests/node_modules/.bin/tsx tests/multisig-wait-check.ts
//
// Vì sao: thực thi qua multisig_account luôn cho `success: true` ở lớp bao ngoài, kể cả khi hàm bên trong abort (khi đó
// chuỗi chỉ phát sự kiện TransactionExecutionFailed). Nếu ví tin `success` thì báo "xong" cho việc chưa hề chạy.
// Nguồn kỳ vọng ĐỘC LẬP: giao dịch thật trên chuỗi cục bộ (tests/fixtures/multisig):
//   04 = thực thi accept_root, có sự kiện TransactionExecutionSucceeded; 31 = thực thi grant_admin, success=true nhưng có
//   TransactionExecutionFailed (MoveAbort did_registry, error_code 2006). Fullnode giả có trạng thái: trả đúng JSON của giao dịch đã lưu.
import { buildSync } from "esbuild";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const FX = resolve(here, "../../tests/fixtures/multisig");
const load = (n: string) => JSON.parse(readFileSync(resolve(FX, n), "utf8"));

// ---- fullnode giả: hash -> chuỗi phản hồi (mỗi phần tử một lần hỏi; phần tử cuối lặp mãi) ----
const store = new Map<string, unknown[]>();
const hits = new Map<string, number>();
const server = createServer((req, res) => {
  const m = /\/transactions\/by_hash\/(\w+)$/.exec(req.url ?? "");
  res.setHeader("content-type", "application/json");
  if (!m || !store.has(m[1]!)) { res.statusCode = 404; return void res.end(JSON.stringify({ message: "Transaction not found", error_code: "transaction_not_found" })); }
  const seq = store.get(m[1]!)!;
  const n = hits.get(m[1]!) ?? 0;
  hits.set(m[1]!, n + 1);
  res.end(JSON.stringify(seq[Math.min(n, seq.length - 1)]));
});
await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

const bundled = buildSync({
  entryPoints: [resolve(here, "../src/lib/chain.ts")],
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({
    VITE_CHAIN_FULLNODE: base,
    VITE_CONTRACT_ADDRESS: "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01",
  }) },
}).outputFiles[0].text;
const chain = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as typeof import("../src/lib/chain");

let pass = 0, total = 0;
const check = (name: string, ok: boolean, extra = "") => {
  total++; if (ok) pass++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok ? "" : `  -> ${extra}`}`);
};
let seqNo = 0;
const put = (...responses: unknown[]) => { const h = "0x" + (++seqNo).toString(16).padStart(64, "0"); store.set(h, responses); return h; };
const run = async (hash: string, via?: { multisig: string }) => {
  try { return { ok: true as const, v: await chain.waitForTx(hash, 3000, via) }; }
  catch (e) { return { ok: false as const, msg: String((e as Error).message), name: (e as Error).name }; }
};
const clone = <T,>(x: T): T => JSON.parse(JSON.stringify(x));

const MS = "0x6049f76df9ef88704c260ccc282a1e09ce1f0972a3993df2d016d5489e7e3387";
const EXEC = "0xd618c3ea5100b20f77e62c7aa2aa004d056765304750ba33ffdd0c1a23b1a43f";
const f31 = load("31-execute-with-explicit-payload.json"); // success=true + TransactionExecutionFailed 2006
const f04 = load("04-execute-accept-root.json");           // success=true + TransactionExecutionSucceeded
const SUCC = "0x1::multisig_account::TransactionExecutionSucceeded";
const FAIL = "0x1::multisig_account::TransactionExecutionFailed";

console.log("\n=== Dữ liệu nền (xác nhận fixture đúng như mô tả, để các ca dưới đây không dựa vào giả định) ===");
check("fixture 31: success=true nhưng có TransactionExecutionFailed error_code 2006", f31.success === true
  && f31.events.some((e: any) => e.type === FAIL && String(e.data.execution_error.error_code) === "2006"));
check("fixture 04: success=true và có TransactionExecutionSucceeded của hội đồng", f04.success === true
  && f04.events.some((e: any) => e.type === SUCC && e.data.multisig_account === MS && e.data.executor === EXEC));
check("ABORT_MESSAGES[2006] = 'chưa đăng ký DID' (kỳ vọng độc lập: errors.move E_NO_DID_FOR_ADDRESS)", /chưa đăng ký DID/.test(chain.ABORT_MESSAGES[2006] ?? ""));

console.log("\n=== waitForTx: việc bên trong abort ===");
{
  const r = await run(put(f31)); // payload.type = multisig_payload nên tự nhận biết, không cần via
  check("31 (Failed, 2006), không truyền via ⇒ ném ChainError", !r.ok && r.name === "ChainError", JSON.stringify(r));
  check("31: thông điệp nêu 'mã lỗi 2006' và câu dịch từ ABORT_MESSAGES", !r.ok && /mã lỗi 2006/.test(r.msg) && r.msg.includes(chain.ABORT_MESSAGES[2006]!), !r.ok ? r.msg : "");
  check("31: thông điệp nói rõ đã đủ phiếu nhưng việc bên trong thất bại (không giả vờ thành công)", !r.ok && /việc bên trong thất bại/.test(r.msg), !r.ok ? r.msg : "");
  const r2 = await run(put(f31), { multisig: MS });
  check("31 với via = đúng hội đồng ⇒ vẫn ném 2006", !r2.ok && /2006/.test(r2.msg), JSON.stringify(r2));
  // mã lạ: vẫn ném, nêu mã
  const g = clone(f31);
  g.events.find((e: any) => e.type === FAIL).data.execution_error = { abort_location: "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01::authority", error_code: "9999", error_type: "MoveAbort" };
  const r3 = await run(put(g));
  check("Failed với mã ngoài bảng (9999) ⇒ ném, nêu mã 9999 và MoveAbort, địa chỉ dài được rút gọn", !r3.ok && /9999/.test(r3.msg) && /MoveAbort/.test(r3.msg) && !/0x[0-9a-f]{20,}/i.test(r3.msg) && !/[0-9a-f]{40,}/i.test(r3.msg), JSON.stringify(r3));
  const g2 = clone(f31); g2.events.find((e: any) => e.type === FAIL).data.execution_error = { error_type: "OutOfGas" };
  const r4 = await run(put(g2));
  check("Failed không có error_code ⇒ vẫn ném (kiểu lỗi OutOfGas)", !r4.ok && /OutOfGas/.test(r4.msg), JSON.stringify(r4));
}

console.log("\n=== waitForTx: thực thi thành công ===");
{
  const r = await run(put(f04));
  check("04 (Succeeded đúng hội đồng, đúng người thực thi) ⇒ ok", r.ok && r.v.submitted === true && r.v.hash.length === 66, JSON.stringify(r));
  check("04: trả về đủ sự kiện (có TransactionExecutionSucceeded và RootTransferredEvent)", r.ok && r.v.events.some((e) => e.type === SUCC) && r.v.events.some((e) => /RootTransferredEvent$/.test(e.type)));
  check("04: gasUsed/vmStatus lấy từ giao dịch", r.ok && r.v.gasUsed === f04.gas_used && r.v.vmStatus === "Executed successfully");
  const r2 = await run(put(f04), { multisig: MS });
  check("04 với via đúng ⇒ ok", r2.ok);
}

console.log("\n=== waitForTx: thiếu/ sai sự kiện thực thi ⇒ PHẢI ném ===");
{
  // (a) multisig_payload, KHÔNG sự kiện nào
  const a = clone(f04); a.events = [];
  const ra = await run(put(a));
  check("multisig, KHÔNG có sự kiện nào ⇒ ném 'không có sự kiện thực thi thành công' (điều kiện executor==sender không làm lọt)",
    !ra.ok && /không có sự kiện thực thi thành công/.test(ra.msg), JSON.stringify(ra));
  const ra2 = await run(put(a), { multisig: MS });
  check("... cũng ném khi truyền via", !ra2.ok && /không có sự kiện thực thi thành công/.test(ra2.msg), JSON.stringify(ra2));
  // (a2) chỉ có Vote (không Succeeded/Failed)
  const a2 = clone(f04); a2.events = a2.events.filter((e: any) => /Vote$/.test(e.type));
  const ra3 = await run(put(a2));
  check("multisig, chỉ có Vote ⇒ ném", !ra3.ok && /không có sự kiện thực thi thành công/.test(ra3.msg), JSON.stringify(ra3));
  // (a3) thiếu hẳn trường events
  const a3 = clone(f04); delete a3.events;
  const ra4 = await run(put(a3));
  check("multisig, thiếu trường events ⇒ ném", !ra4.ok && /không có sự kiện thực thi thành công/.test(ra4.msg), JSON.stringify(ra4));
  // (a4) sender vắng (executor không xác định): vẫn phải có sự kiện đúng tài khoản; không có sự kiện ⇒ vẫn ném
  const a4 = clone(f04); a4.events = []; delete a4.sender;
  const ra5 = await run(put(a4));
  check("multisig, không sender và không sự kiện ⇒ ném (không lọt vì thiếu executor)", !ra5.ok, JSON.stringify(ra5));
  // (b) Succeeded nhưng của tài khoản khác
  const b = clone(f04);
  b.events.find((e: any) => e.type === SUCC).data.multisig_account = "0x" + "11".repeat(32);
  const rb = await run(put(b));
  check("Succeeded của tài khoản đa chữ ký KHÁC ⇒ ném", !rb.ok && /không có sự kiện thực thi thành công/.test(rb.msg), JSON.stringify(rb));
  // (c) Succeeded đúng tài khoản nhưng người thực thi khác người gửi
  const c = clone(f04);
  c.events.find((e: any) => e.type === SUCC).data.executor = "0x" + "22".repeat(32);
  const rc = await run(put(c));
  check("Succeeded có executor ≠ sender giao dịch ⇒ ném", !rc.ok && /không có sự kiện thực thi thành công/.test(rc.msg), JSON.stringify(rc));
  // (d) Failed của tài khoản khác + Succeeded của mình ⇒ ok (chỉ xét sự kiện của hội đồng này)
  const d = clone(f04);
  d.events.unshift({ ...clone(f31.events[1]), data: { ...clone(f31.events[1].data), multisig_account: "0x" + "33".repeat(32) } });
  const rd = await run(put(d));
  check("Failed của hội đồng khác + Succeeded của hội đồng mình ⇒ ok", rd.ok, JSON.stringify(rd));
  // (e) cả Succeeded lẫn Failed của chính hội đồng ⇒ ném (Failed thắng)
  const e = clone(f04); e.events.push(clone(f31.events[1]));
  const re = await run(put(e));
  check("cả Succeeded lẫn Failed của chính hội đồng ⇒ ném (Failed thắng)", !re.ok && /việc bên trong thất bại/.test(re.msg), JSON.stringify(re));
  // (f) sai kiểu sự kiện: tên giống nhưng ở module khác
  const f = clone(f04); f.events.find((x: any) => x.type === SUCC).type = "0x2::multisig_account::TransactionExecutionSucceeded";
  const rf = await run(put(f));
  check("sự kiện cùng tên nhưng ở module 0x2 (không phải framework 0x1) ⇒ ném", !rf.ok, JSON.stringify(rf));
  // (g) success=false ⇒ ném theo vm_status, không xét sự kiện
  const g = clone(f04); g.success = false; g.vm_status = "Move abort in 0x1::multisig_account: 0x1000b"; g.events = [];
  const rg = await run(put(g));
  check("success=false ⇒ ném theo vm_status", !rg.ok && /Giao dịch/.test(rg.msg), JSON.stringify(rg));
}

console.log("\n=== waitForTx: địa chỉ rút gọn, giao dịch thường, chờ ===");
{
  // Địa chỉ hội đồng có số 0 đứng đầu: sự kiện có thể ghi 0xab…, via ghi dạng đầy đủ — phải khớp sau chuẩn hoá.
  const LONG = "0x" + "00".repeat(30) + "12ab";
  const s = clone(f04);
  s.payload.multisig_address = LONG; s.sender = "0x0e";
  const ev = s.events.find((e: any) => e.type === SUCC);
  ev.data.multisig_account = "0x12ab"; ev.data.executor = "0xe";
  const r = await run(put(s));
  check("địa chỉ rút gọn trong sự kiện (0x12ab, executor 0xe) vẫn khớp địa chỉ đầy đủ ⇒ ok", r.ok, JSON.stringify(r));
  const r2 = await run(put(s), { multisig: "0x12AB" });
  check("via viết hoa và rút gọn (0x12AB) vẫn khớp ⇒ ok", r2.ok, JSON.stringify(r2));
  const wrong = clone(s); wrong.events.find((e: any) => e.type === SUCC).data.multisig_account = "0x12ac";
  const r3 = await run(put(wrong));
  check("rút gọn khác một chữ số (0x12ac) ⇒ KHÔNG khớp, ném", !r3.ok, JSON.stringify(r3));

  // giao dịch thường: không bị kiểm sự kiện
  const plain = clone(f04); plain.payload = { type: "entry_function_payload", function: "0x1::x::y", type_arguments: [], arguments: [] }; plain.events = [];
  const rp = await run(put(plain));
  check("giao dịch thường (entry_function_payload), không sự kiện nào ⇒ ok (không bị đòi sự kiện multisig)", rp.ok, JSON.stringify(rp));
  const plain2 = clone(plain); delete plain2.payload; delete plain2.events;
  const rp2 = await run(put(plain2));
  check("giao dịch thường không có cả payload lẫn events ⇒ ok, events = []", rp2.ok && rp2.v.events.length === 0, JSON.stringify(rp2));
  const pf = clone(plain); pf.success = false; pf.vm_status = `Move abort in 0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01::authority: 0x3eb`;
  const rpf = await run(put(pf));
  check("giao dịch thường thất bại ⇒ ném câu tiếng Việt kèm mã 1003", !rpf.ok && /mã lỗi 1003/.test(rpf.msg), JSON.stringify(rpf));
  // via áp cho giao dịch thường: bắt buộc có sự kiện
  const rpv = await run(put(plain), { multisig: MS });
  check("via truyền vào nhưng giao dịch không có sự kiện thực thi ⇒ ném (via mạnh hơn payload.type)", !rpv.ok, JSON.stringify(rpv));

  // chờ: lần đầu pending, lần sau xong
  const h = put({ type: "pending_transaction", hash: "x" }, f04);
  const t0 = performance.now();
  const rw = await run(h);
  check("pending rồi xong ⇒ ok sau ≥ 1 lượt hỏi (2 lần gọi fullnode)", rw.ok && (hits.get(h) ?? 0) === 2 && performance.now() - t0 < 2500, `hits=${hits.get(h)}`);
}

console.log("\n=== maxGasFor: trần gas theo hàm ===");
{
  const P = "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01";
  const want: [string, string][] = [
    // 24/12/2026: đổi kỳ vọng, một trần cao cho mọi hàm (trần cũ 20000 dựng từ localnet làm đăng ký DID hết gas trên production).
    [`${P}::did_registry::register_did`, "200000"],
    [`${P}::status_list::revoke_many`, "200000"],
    [`${P}::status_list::revoke_one`, "200000"],
    [`${P}::vc_anchor::anchor_batch`, "200000"],
    [`${P}::authority::suspend_admin`, "200000"],
    [`${P}::status_list::reinstate_many`, "200000"],
    [`${P}::did_registry::update_did_document`, "200000"],
    ["0x1::multisig_account::create_transaction", "200000"],
    ["0x1::multisig_account::create_transaction_with_hash", "200000"],
    ["0x1::multisig_account::approve_transaction", "200000"],
    ["0x1::multisig_account::reject_transaction", "200000"],
    ["0x1::multisig_account::execute_rejected_transaction", "200000"],
    ["hàm_không_có_trong_bảng", "200000"],
  ];
  for (const [fn, g] of want) check(`maxGasFor(${fn.replace(P, "0xP")}) = ${g}`, chain.maxGasFor(fn) === g, chain.maxGasFor(fn));
  // Rào: mọi trần phải cách xa mức lớn nhất ĐO TRÊN TESTNET ít nhất 7 lần (mức dùng nhảy khi SmartTable tách ngăn), và số dư
  // cần có (trần x 100 octas) không vượt 0,2 APT mà ensureGas bảo đảm.
  const real = JSON.parse(readFileSync(resolve(here, "../../tests/fixtures/gas-testnet.json"), "utf8")).max_gas_used as Record<string, number>;
  check("có số đo testnet để so", Object.keys(real).length >= 15);
  for (const [fn, used] of Object.entries(real)) {
    const cap = Number(chain.maxGasFor(`0x1::${fn}`));
    check(`trần ${fn} >= 7 x ${used}`, cap >= 7 * used, String(cap));
    check(`trần ${fn} không đòi quá 0,2 APT`, cap <= 200000, String(cap));
  }
  // Cùng tên hàm ở module khác gói vẫn khớp theo "module::hàm" (không theo địa chỉ): ghi lại để khỏi bất ngờ.
  check("trần luôn là chuỗi số nguyên dương (fullnode nhận u64 dạng chuỗi)", want.every(([fn]) => /^[1-9]\d*$/.test(chain.maxGasFor(fn))));
}

console.log("\n=== maxGasViaFor: thực thi qua đa chữ ký = trần hàm bên trong + 2000; nâng cấp gói 200000 ===");
{
  const P = "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01";
  const via = (chain as unknown as { maxGasViaFor: (f: string) => string }).maxGasViaFor;
  const want: [string, string][] = [
    [`${P}::did_registry::register_did`, "202000"],
    [`${P}::authority::approve_issuer`, "202000"],
    [`${P}::vc_anchor::revoke_root`, "202000"],
    [`${P}::status_list::revoke_many`, "202000"],
    [`${P}::did_registry::update_did_document`, "202000"], // chưa đo: 200000 + 2000
    ["0x1::object_code_deployment::upgrade", "200000"],
  ];
  check("maxGasViaFor có xuất", typeof via === "function");
  if (typeof via === "function") for (const [fn, g] of want) check(`maxGasViaFor(${fn.replace(P, "0xP")}) = ${g}`, via(fn) === g, via(fn));
}

server.close();
console.log(`\n${pass}/${total} ${pass === total ? "PASS" : "FAIL"}`);
process.exit(pass === total ? 0 : 1);
