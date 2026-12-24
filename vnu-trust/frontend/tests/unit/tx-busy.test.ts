// UT.busy-01..07: duong ky va gui giao dich (src/lib/chain.ts submitEntry) khi nut chuoi tra 429 (gap that tren production 24/12/2026).
// Chay: cd frontend && node --import ../tests/node_modules/tsx/dist/esm/index.mjs --test tests/unit/tx-busy.test.ts
// Dac ta: 429 = nut chua nhan gi => doi 1, 3, 7 giay roi gui lai, het luot thi bao ro bang loi thuong; loi khac nem ngay, khong gui lai;
// so thu tu chi la 0 khi tai khoan chua co tren chuoi (404). Fullnode gia that (http), dem tung loi goi; thoi gian doi duoc ghi lai, khong doi that.
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { buildSync } from "esbuild";
import { createServer } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { signingMessage } from "../../src/lib/bcs";

const here = dirname(fileURLToPath(import.meta.url));
const store = new Map<string, string>();
(globalThis as any).sessionStorage = { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) };

type Path = "account" | "encode" | "submit";
let busy: Record<Path, number>; let fail: Partial<Record<Path, { status: number; body: unknown }>>; let calls: Record<Path, number>; let sent: any[]; let waits: number[]; let polls: number; let busyPoll: number;
const server = createServer((req, res) => {
  const url = req.url ?? ""; let raw = "";
  req.on("data", (d) => (raw += d));
  req.on("end", () => {
    res.setHeader("content-type", "application/json");
    const out = (status: number, body: unknown) => { res.statusCode = status; res.end(JSON.stringify(body)); };
    if (url === "/estimate_gas_price") return out(200, { gas_estimate: 100 });
    if (url.startsWith("/transactions/by_hash/")) { polls++; return busyPoll-- > 0 ? out(429, { error: "rate limit exceeded" }) : out(200, { type: "user_transaction", success: true, vm_status: "Executed successfully", events: [] }); }
    const at: Path | null = url.startsWith("/accounts/") ? "account" : url === "/transactions/encode_submission" ? "encode" : url === "/transactions" ? "submit" : null;
    if (!at) return out(404, { message: "khong co" });
    calls[at]++;
    // Than 429 that cua nut Aptos khong co truong message tieng Viet; giao dien phai tu noi ro.
    if (busy[at]-- > 0) return out(429, { error: "rate limit exceeded" });
    if (fail[at]) return out(fail[at]!.status, fail[at]!.body);
    if (at === "account") return out(200, { sequence_number: "7" });
    if (at === "encode") return out(200, "0x" + Buffer.from(signingMessage(JSON.parse(raw), 2)).toString("hex"));
    sent.push(JSON.parse(raw)); out(202, { hash: "0x" + "ab".repeat(32) });
  });
});
await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
const code = buildSync({
  entryPoints: [resolve(here, "../../src/lib/chain.ts")], bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: base, VITE_API_GO_URL: base + "/api", VITE_CHAIN_ID: "2", VITE_CONTRACT_ADDRESS: "0x162ce175219a893486017e7f6cb62ac8907a15afb07b304238a02b34ea94541e" }) },
}).outputFiles[0]!.text;
const chain = (await import("data:text/javascript;base64," + Buffer.from(code).toString("base64"))) as Record<string, any>;

const sk = new Uint8Array(32).fill(7), pk = ed25519.getPublicKey(sk), hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const wallet = { address: "0x" + "cd".repeat(32), publicKeyHex: hex(pk), keyPair: { privateKey: sk, publicKey: pk } };
const send = () => chain.submitEntry(wallet, chain.ENTRY.suspendOwnDid, []);

// Ghi lai cac khoang doi 1/3/7 giay va cho qua ngay; moi hen gio khac giu nguyen
// (undici cung hen 1000 ms bang ham co ten; ham resolve cua Promise thi khong ten).
const real = globalThis.setTimeout;
(globalThis as any).setTimeout = (f: () => void, ms?: number, ...a: unknown[]) => (f.name === "" && [1000, 3000, 5000, 7000].includes(ms ?? 0) ? (waits.push(ms!), real(f, 0)) : real(f, ms, ...a));
beforeEach(() => { busy = { account: 0, encode: 0, submit: 0 }; fail = {}; calls = { account: 0, encode: 0, submit: 0 }; sent = []; waits = []; polls = 0; busyPoll = 0; });
after(() => { globalThis.setTimeout = real; server.close(); server.closeAllConnections(); });

test("UT.busy-01 moi buoc bi 429 mot luot: tu doi roi gui dung MOT giao dich, dung so thu tu", async () => {
  busy = { account: 1, encode: 1, submit: 1 };
  assert.equal((await send()).submitted, true);
  assert.deepEqual(calls, { account: 2, encode: 2, submit: 2 });
  assert.deepEqual(waits, [1000, 1000, 1000]);
  assert.equal(sent.length, 1); assert.equal(sent[0].sequence_number, "7");
});
test("UT.busy-02 nut ban mai: doi 1, 3, 7 giay roi bao ro, khong gui gi", async () => {
  busy.encode = 99;
  await assert.rejects(send(), (e: any) => e.status === 429 && /giới hạn số lượt gọi.*thử lại/.test(e.message) && !/Fullnode trả lỗi/.test(e.message));
  assert.deepEqual(waits, [1000, 3000, 7000]); assert.equal(calls.encode, 4); assert.equal(sent.length, 0);
});
test("UT.busy-03 khong doc duoc so thu tu (429 mai, 500): khong ky voi so 0", async () => {
  busy.account = 99; await assert.rejects(send(), (e: any) => e.status === 429); assert.equal(calls.encode, 0);
  busy.account = 0; fail.account = { status: 500, body: { message: "loi nut" } }; await assert.rejects(send(), /loi nut/); assert.equal(calls.encode, 0);
});
test("UT.busy-04 tai khoan chua co tren chuoi (404): so thu tu 0", async () => {
  fail.account = { status: 404, body: { message: "Account not found", error_code: "account_not_found" } };
  await send(); assert.equal(sent[0].sequence_number, "0");
});
test("UT.busy-05 loi khac khi gui (400): nem ngay, khong gui lai", async () => {
  fail.submit = { status: 400, body: { message: "SEQUENCE_NUMBER_TOO_OLD" } };
  await assert.rejects(send(), /SEQUENCE_NUMBER_TOO_OLD/); assert.equal(calls.submit, 1); assert.deepEqual(waits, []);
});
test("UT.busy-06 cho xac nhan ma nut bi 429: hoi thua ra 5 giay mot lan, van tra ket qua thanh cong, khong gui lai", async () => {
  busyPoll = 3;
  assert.equal((await send()).submitted, true);
  assert.deepEqual(waits, [5000, 5000, 5000]); assert.equal(polls, 4); assert.equal(sent.length, 1);
});
test("UT.busy-07 nut 429 mai khi cho xac nhan: co tran so lan hoi, bao ro giao dich DA GUI va dung ky lai", async () => {
  busyPoll = 1e6;
  // Han goi 0 giay: het luot gian nhip la dung ngay, khong phai doi 45 giay that.
  await assert.rejects(chain.waitForTx("0x" + "ab".repeat(32), -60_000), (e: any) => /đã gửi nhưng nút chuỗi đang giới hạn.*đừng ký lại/.test(e.message));
  assert.equal(waits.length, 12); assert.equal(polls, 13);
});
