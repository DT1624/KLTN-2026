// Kiem gioi han thoi gian cua moi fetch toi fullnode/faucet trong src/lib/chain.ts.
//   ../tests/node_modules/.bin/tsx tests/chain-timeout-check.ts
// Dac ta: doc (accounts, balance, estimate_gas_price, by_hash, /view) 8 s; ghi (encode_submission, /transactions) 20 s;
// requestGas (POST /gas/drip cua dich vu, khong phai fullnode) chi doc so du bang duong doc 8 s => khong treo khi fullnode treo; het gio => reject loi tieng Viet chua "khong phan hoi" (khong lo AbortError/aborted/signal).
// De test khong cho 8-20 s that, chain.ts phai export `FULLNODE_TIMEOUT_MS = { read: 8000, write: 20000 }`
// (doi tuong doc/ghi duoc); test dat 300/600 ms. Ban chua co hang => FAIL ro + van thu lenh doc voi tran cho 3 s.
// Ky vong KHONG lay tu ket qua ham: server gia treo that (khong tra loi), va do thoi gian that.
import { buildSync } from "esbuild";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { Socket } from "node:net";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { withClockJump } from "./support/clock-jump";

const here = dirname(fileURLToPath(import.meta.url));
const sockets = new Set<Socket>();
// Che do: path nao bi treo. "hang" = khong bao gio tra loi.
let polls = 0; // so lan hoi by_hash: 2 lan dau con cho, lan 3 da ghi
let hangs: (req: IncomingMessage) => boolean = () => true;
const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  const url = req.url ?? "";
  if (hangs(req)) return; // treo
  res.setHeader("content-type", "application/json");
  if (url.includes("/estimate_gas_price")) return void res.end(JSON.stringify({ gas_estimate: 100 }));
  if (url.includes("/balance/")) return void res.end("5");
  if (url.includes("/by_hash/")) return void res.end(JSON.stringify(++polls < 3 ? { type: "pending_transaction" } : { type: "user_transaction", success: true, vm_status: "Executed successfully" }));
  if (/\/accounts\/0x[0-9a-f]+$/i.test(url)) return void res.end(JSON.stringify({ sequence_number: "7" }));
  if (url === "/view") return void res.end(JSON.stringify(["42", true]));
  // Dich vu gia: /gas/drip tra 409 (vi da du phi) ngay, khong treo; requestGas chi con phu thuoc duong doc so du.
  if (url === "/api/gas/drip") { res.statusCode = 409; return void res.end(JSON.stringify({ success: false, error: "Ví đã đủ phí giao dịch" })); }
  res.statusCode = 404; res.end(JSON.stringify({ message: "khong co" }));
});
server.on("connection", (s) => { sockets.add(s); s.on("close", () => sockets.delete(s)); });
await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
const port = (server.address() as { port: number }).port;
const base = `http://127.0.0.1:${port}`;

const bundled = buildSync({
  entryPoints: [resolve(here, "../src/lib/chain.ts")],
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({
    VITE_CHAIN_FULLNODE: base, VITE_API_GO_URL: base + "/api",
    VITE_CONTRACT_ADDRESS: "0x162ce175219a893486017e7f6cb62ac8907a15afb07b304238a02b34ea94541e",
  }) },
}).outputFiles[0].text;
const chain = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as Record<string, any>;

let pass = 0, total = 0;
const check = (name: string, ok: boolean, extra = "") => {
  total++; if (ok) pass++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok ? "" : `  -> ${extra}`}`);
};

const T = chain.FULLNODE_TIMEOUT_MS as { read: number; write: number } | undefined;
check("0. chain.ts export FULLNODE_TIMEOUT_MS {read, write}",
  !!T && typeof T.read === "number" && typeof T.write === "number", "chua co FULLNODE_TIMEOUT_MS");
const dflt = T ? { read: T.read, write: T.write } : null;
check("0b. mac dinh doc 8000 ms, ghi 20000 ms", !!dflt && dflt.read === 8000 && dflt.write === 20000,
  `mac dinh = ${JSON.stringify(dflt)}`);
const READ = 300, WRITE = 600;
if (T) { T.read = READ; T.write = WRITE; }
const CAP = 3000; // tran cho tong khi chua co timeout: neu khong reject trong CAP => treo

type Outcome = { kind: "reject" | "resolve" | "hung"; ms: number; msg: string; val?: unknown };
const timed = async (p: Promise<unknown>): Promise<Outcome> => {
  const t0 = performance.now();
  let timer: NodeJS.Timeout;
  const cap = new Promise<Outcome>((ok) => { timer = setTimeout(() => ok({ kind: "hung", ms: CAP, msg: "" }), CAP); });
  const run = p.then(
    (val): Outcome => ({ kind: "resolve", ms: Math.round(performance.now() - t0), msg: "", val }),
    (e: any): Outcome => ({ kind: "reject", ms: Math.round(performance.now() - t0), msg: String(e?.message ?? e) }),
  );
  const r = await Promise.race([run, cap]);
  clearTimeout(timer!);
  return r;
};
const expectTimeout = (name: string, o: Outcome, limit: number) => {
  check(`${name}: reject trong han (<= ${limit + 1200} ms)`, o.kind === "reject" && o.ms <= limit + 1200,
    o.kind === "hung" ? `khong reject trong ${CAP} ms (treo)` : `${o.kind} sau ${o.ms} ms: ${o.msg}`);
  if (o.kind !== "reject") return;
  check(`${name}: thong diep tieng Viet co "không phản hồi"`, /không phản hồi/.test(o.msg), JSON.stringify(o.msg));
  check(`${name}: khong lo AbortError/aborted/signal`, !/abort|signal|timeout/i.test(o.msg), JSON.stringify(o.msg));
};
const store = new Map<string, string>(); // phien gia cho api.ts (Node khong co sessionStorage)
(globalThis as any).sessionStorage = {
  getItem: (k: string) => (store.has(k) ? store.get(k)! : null),
  setItem: (k: string, v: string) => void store.set(k, v),
  removeItem: (k: string) => void store.delete(k),
};
const fakeWallet = { address: "0x" + "ab".repeat(32), publicKeyHex: "00".repeat(32), keyPair: { privateKey: new Uint8Array(32) } };

// Lam nong mot lan (server tra nhanh) truoc khi do: ca A1 la loi goi DAU TIEN nen tung ganh ca thoi gian khoi dong
// nguoi (nap ma, mo ket noi) va vuot nguong khi may ban (1817 ms > 1500 ms, 05/12/2026). Nguong giu nguyen.
hangs = () => false;
await timed(chain.view(chain.VIEW.getRoot ?? "0x1::m::f", []));

// ---- A. server treo moi thu ----
hangs = () => true;
const c = chain;
console.log("A. server treo moi duong:");
expectTimeout("A1 view (POST /view, doc)", await timed(c.view(c.VIEW.getRoot ?? "0x1::m::f", [])), READ);
expectTimeout("A2 waitForTx (by_hash, doc)", await timed(c.waitForTx("0x" + "11".repeat(32), 1000)), READ);
{ // getSequenceNumber/getBalance nuot loi theo thiet ke => khi het gio tra gia tri mac dinh, nhung phai TRA (khong treo)
  const s = await timed(c.getSequenceNumber(fakeWallet.address));
  check("A3 getSequenceNumber: tra ve (khong treo) trong han", s.kind === "resolve" && s.ms <= READ + 1200 && s.val === "0",
    `${s.kind} sau ${s.ms} ms val=${JSON.stringify(s.val)}`);
  const b = await timed(c.getBalance(fakeWallet.address));
  check("A4 getBalance: tra ve 0n (khong treo) trong han", b.kind === "resolve" && b.ms <= READ + 1200 && b.val === 0n,
    `${b.kind} sau ${b.ms} ms val=${String(b.val)}`);
}
// ---- B. chi treo duong ghi ----
console.log("B. chi treo duong ghi:");
hangs = (r) => (r.url ?? "").startsWith("/transactions/encode_submission") || (r.url ?? "").startsWith("/transactions") && r.method === "POST";
expectTimeout("B1 submitEntry (POST encode_submission, ghi)",
  await timed(c.submitEntry(fakeWallet, c.ENTRY?.registerDid ?? "0x1::m::f", [], { live: true })), WRITE);
// B2: requestGas = doc so du (fullnode) + POST /gas/drip (dich vu, tra 409 ngay). Fullnode treo duong balance => so du
// doc ra 0n sau READ ms (nuot loi theo thiet ke), roi 409 => tra ve so du truoc (0n); KHONG treo, khong lo AbortError.
sessionStorage.setItem("vnu_trust_session", "tok-b2");
hangs = (r) => (r.url ?? "").includes("/balance/");
{
  const g = await timed(c.requestGas(fakeWallet.address));
  check("B2 requestGas (balance treo, drip 409): tra 0n trong han, khong treo",
    g.kind === "resolve" && g.val === 0n && g.ms >= READ - 50 && g.ms <= READ + 1200,
    `${g.kind} sau ${g.ms} ms val=${String(g.val)} ${g.msg}`);
}

// ---- C. hoi quy: server tra nhanh ----
console.log("C. server tra nhanh (khong hoi quy):");
hangs = () => false;
{
  const v = await timed(c.view(c.VIEW.getRoot ?? "0x1::m::f", []));
  check("C1 view tra dung JSON", v.kind === "resolve" && JSON.stringify(v.val) === JSON.stringify(["42", true]),
    `${v.kind}: ${JSON.stringify(v.val ?? v.msg)}`);
  const s = await timed(c.getSequenceNumber(fakeWallet.address));
  check("C2 getSequenceNumber = 7", s.kind === "resolve" && s.val === "7", JSON.stringify(s));
  const b = await timed(c.getBalance(fakeWallet.address));
  check("C3 getBalance = 5n", b.kind === "resolve" && b.val === 5n, JSON.stringify({ ...b, val: String(b.val) }));
}

// ---- D. dong ho may nhay giua chung: han cho tinh theo thoi gian troi that, khong theo gio may ----
console.log("D. dong ho may nhay giua chung:");
hangs = () => true;
expectTimeout("D1 waitForTx, dong ho lui 1 gio", await withClockJump(100, -3_600_000, () => timed(c.waitForTx("0x" + "22".repeat(32), 1000))), READ);
hangs = () => false;
{
  const o = await withClockJump(100, 3_600_000, () => timed(c.waitForTx("0x" + "33".repeat(32), 2500)));
  check("D2 waitForTx, dong ho tien 1 gio: van cho toi khi giao dich duoc ghi (hoi 3 lan)", o.kind === "resolve" && polls === 3, `${o.kind} sau ${o.ms} ms, ${polls} lan hoi: ${o.msg}`);
}

console.log(`\n${pass}/${total} ca dat`);
for (const s of sockets) s.destroy();
server.close();
process.exit(pass === total ? 0 : 1);
