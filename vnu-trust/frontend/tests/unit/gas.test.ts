// UT.gas-01..08: requestGas / ensureGas (src/lib/chain.ts) goi `POST /gas/drip` cua dich vu.
// Chay: cd frontend && node --import ../tests/node_modules/tsx/dist/esm/index.mjs --test tests/unit/gas.test.ts
// Dac ta: docs/API.md muc "Voi phi giao dich". 200 = da gui, tham do so du toi khi tang; 409 = vi da du phi => THANH CONG
// (khong nem); 503 = voi tat/het => ChainError chua thong diep may chu + FAUCET_PAGE; 429/502 => nem nguyen ApiError.
// Phong bi loi KHONG co truong ma. Than gui di luon la "{}" (khong co nguoi nhan, khong co so luong).
// Ky vong KHONG lay tu ham: dich vu gia + fullnode gia that (http), co trang thai (so du chi tang SAU khi drip 200).
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildSync } from "esbuild";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const ADDR = "0x" + "cd".repeat(32);
const PAGE = "https://faucet.test.invalid/aptos";

const store = new Map<string, string>();
(globalThis as any).sessionStorage = {
  getItem: (k: string) => (store.has(k) ? store.get(k)! : null),
  setItem: (k: string, v: string) => void store.set(k, v),
  removeItem: (k: string) => void store.delete(k),
};

// ---- fullnode gia co trang thai: so du chi tang sau khi drip 200 va sau `risesAfterPolls` lan hoi ----
let balance = 0n;
let balanceCalls = 0;
let pendingRise: { polls: number; to: bigint } | null = null;
// ---- dich vu gia ----
type Drip = { auth: string | undefined; body: string; method: string };
let drips: Drip[] = [];
let dripReply: { status: number; body: unknown } = { status: 200, body: {} };

const read = (req: IncomingMessage) => new Promise<string>((ok) => { let s = ""; req.on("data", (c) => (s += c)); req.on("end", () => ok(s)); });
const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
  const url = req.url ?? "";
  res.setHeader("content-type", "application/json");
  if (url.includes("/balance/")) {
    balanceCalls++;
    if (pendingRise && --pendingRise.polls <= 0) { balance = pendingRise.to; pendingRise = null; }
    return void res.end(String(balance));
  }
  if (url === "/api/gas/drip") {
    drips.push({ auth: req.headers.authorization, body: await read(req), method: req.method ?? "" });
    if (dripReply.status === 200) pendingRise = { polls: 2, to: balance + 100_000_000n };
    res.statusCode = dripReply.status;
    return void res.end(JSON.stringify(dripReply.body));
  }
  res.statusCode = 404; res.end(JSON.stringify({ message: "khong co" }));
});
await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

const bundled = buildSync({
  entryPoints: [resolve(here, "../../src/lib/chain.ts")],
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({
    VITE_CHAIN_FULLNODE: base, VITE_API_GO_URL: base + "/api", VITE_CHAIN_FAUCET_PAGE: PAGE,
    VITE_CONTRACT_ADDRESS: "0x162ce175219a893486017e7f6cb62ac8907a15afb07b304238a02b34ea94541e",
  }) },
}).outputFiles[0].text;
const chain = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as Record<string, any>;

const reset = (bal: bigint, reply: { status: number; body: unknown }) => {
  balance = bal; balanceCalls = 0; pendingRise = null; drips = []; dripReply = reply;
  store.clear(); store.set("vnu_trust_session", "tok-gas");
};
const ok200 = { status: 200, body: { success: true, data: { txHash: "0x" + "11".repeat(32), amountOctas: "100000000", balanceBefore: "0" } } };
const err = (status: number, error: string) => ({ status, body: { success: false, error } });

test("UT.gas-01 200: tham do so du toi khi tang, tra so du moi; than gui di dung '{}' kem Bearer", async () => {
  reset(0n, ok200);
  const got = await chain.requestGas(ADDR);
  assert.equal(got, 100_000_000n);
  assert.equal(drips.length, 1);
  assert.equal(drips[0].method, "POST");
  assert.equal(drips[0].body, "{}", "khong duoc gui truong nguoi nhan / so luong");
  assert.equal(drips[0].auth, "Bearer tok-gas");
  // 1 lan hoi `before` + it nhat 2 lan tham do (so du chi tang o lan hoi thu 2 sau drip)
  assert.ok(balanceCalls >= 3, `phai tham do so du, chi hoi ${balanceCalls} lan`);
});

test("UT.gas-02 409 (da du phi): coi la thanh cong, tra so du hien co, khong nem, khong tham do", async () => {
  reset(50_000_000n, err(409, "Ví đã đủ phí giao dịch"));
  const got = await chain.requestGas(ADDR);
  assert.equal(got, 50_000_000n);
  assert.equal(drips.length, 1);
  assert.equal(balanceCalls, 1, "409 khong duoc tham do them");
});

test("UT.gas-03 503 (voi tat/het): ChainError chua thong diep may chu va FAUCET_PAGE", async () => {
  const msg = "Vòi phí giao dịch đang tắt";
  reset(0n, err(503, msg));
  await assert.rejects(() => chain.requestGas(ADDR), (e: any) => {
    assert.equal(e.name, "ChainError");
    assert.ok(e.message.includes(msg), e.message);
    assert.ok(e.message.includes(PAGE), e.message);
    assert.equal(chain.FAUCET_PAGE, PAGE);
    return true;
  });
});

for (const [n, status, msg] of [["04", 429, "Đã hết hạn mức xin phí, thử lại sau"], ["05", 502, "Gửi giao dịch lỗi"]] as const) {
  test(`UT.gas-${n} ${status}: nem nguyen ApiError voi thong diep may chu (khong them FAUCET_PAGE)`, async () => {
    reset(0n, err(status, msg));
    await assert.rejects(() => chain.requestGas(ADDR), (e: any) => {
      assert.equal(e.name, "ApiError");
      assert.equal(e.status, status);
      assert.equal(e.message, msg);
      return true;
    });
  });
}

test("UT.gas-06 ensureGas: so du >= min thi KHONG goi drip, tra so du", async () => {
  reset(20_000_000n, ok200);
  assert.equal(await chain.ensureGas(ADDR), 20_000_000n);
  assert.equal(drips.length, 0);
  reset(30_000_000n, ok200);
  assert.equal(await chain.ensureGas(ADDR, 30_000_000n), 30_000_000n);
  assert.equal(drips.length, 0);
});

test("UT.gas-07 ensureGas: so du < min thi goi drip dung mot lan, tra so du moi", async () => {
  reset(19_999_999n, ok200);
  const got = await chain.ensureGas(ADDR);
  assert.equal(drips.length, 1);
  assert.equal(drips[0].body, "{}");
  assert.equal(got, 19_999_999n + 100_000_000n);
});

test("UT.gas-08 ensureGas: min tuy chinh, thieu thi drip va 409 van la thanh cong", async () => {
  reset(5n, err(409, "Ví đã đủ phí giao dịch"));
  assert.equal(await chain.ensureGas(ADDR, 6n), 5n);
  assert.equal(drips.length, 1);
});

test.after(() => { server.closeAllConnections?.(); server.close(); });
