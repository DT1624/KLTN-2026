// Kiem `council-setup.mjs accept-root --resume-seq N` bang MOT NUT GIA co trang thai tren 127.0.0.1 (chain_id 4; khong goi mang that,
// khong gui giao dich that). Dac ta (chu thich dau council-setup.mjs / viaCouncil): noi tiep de xuat #N thay vi tao de xuat trung;
// CHI noi khi payload HOAC payload_hash tren chuoi khop payload cua lenh; dem phieu THUAN (value === true); nguoi thuc thi (c2) khong duoc
// la nguoi da bo phieu thuan; chi phe duyet them khi 1 + (phieu) + 1 chua du nguong, bo qua thanh vien da bo phieu.
// Nut gia ap he qua: giao dich multisig_payload thanh cong => get_root_admin = hoi dong.
//   node tests/repo/council-resume-check.mjs
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";
import { suite } from "../lib/harness.mjs";
import { walletFromPriv, hex, pad64, sha3hex } from "../../scripts/lib/chain-tx.mjs";

const t = suite({ tier: "repo", name: "council-resume" });
const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const { sha3_256 } = createRequire(resolve(REPO, "frontend", "package.json"))("@noble/hashes/sha3");
const tmp = mkdtempSync(join(tmpdir(), "council-resume-"));
process.on("exit", () => rmSync(tmp, { recursive: true, force: true }));

const wallets = [1, 2, 3].map((i) => walletFromPriv(Uint8Array.from(randomBytes(32)), `council-${i}`));
const [c1, c2, c3] = wallets;
const PKG = "0x" + randomBytes(32).toString("hex");
const MS = "0x" + randomBytes(32).toString("hex");
const OLD_ROOT = "0x" + randomBytes(32).toString("hex");
const SEQ = 7;
const fnName = (f) => `${PKG}::authority::${f}`;
// "payload" cua de xuat = 0x00 || body; body do nut gia dung tu ten ham (nut that BCS hoa; o day chi can on dinh theo payload).
const bodyOf = (fn) => Buffer.from("body-of:" + fn);
const expectedPayloadHex = "0x" + Buffer.concat([Buffer.from([0]), bodyOf(fnName("accept_root"))]).toString("hex");

// ---- nut gia ----
const state = { root: OLD_ROOT, tx: null, threshold: 2, posts: [], sims: 0 };
const sendJson = (res, code, body) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(body)); };
const server = createServer(async (req, res) => {
  const chunks = []; for await (const c of req) chunks.push(c);
  const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : null;
  const p = req.url;
  if (req.method === "GET" && p === "/") return sendJson(res, 200, { chain_id: 4 });
  if (req.method === "GET" && p.startsWith("/estimate_gas_price")) return sendJson(res, 200, { gas_estimate: 100 });
  if (req.method === "GET" && p.includes("/balance/")) return sendJson(res, 200, "1000000000");
  if (req.method === "GET" && p.startsWith("/accounts/")) return sendJson(res, 200, { sequence_number: "5" });
  if (req.method === "GET" && p.startsWith("/transactions/by_hash/"))
    return sendJson(res, 200, { type: "user_transaction", success: true, vm_status: "Executed successfully", gas_used: "9",
      events: [{ type: "0x1::multisig_account::TransactionExecutionSucceeded", data: {} }] });
  if (req.method === "POST" && p === "/view") {
    const f = body.function;
    if (f === fnName("get_root_admin")) return sendJson(res, 200, [state.root]);
    if (f === fnName("get_pending_root")) return sendJson(res, 200, [MS]);
    if (f === "0x1::multisig_account::owners") return sendJson(res, 200, [wallets.map((w) => w.address)]);
    if (f === "0x1::multisig_account::num_signatures_required") return sendJson(res, 200, [String(state.threshold)]);
    if (f === "0x1::multisig_account::next_sequence_number") return sendJson(res, 200, [String(SEQ + 1)]);
    if (f === "0x1::multisig_account::get_transaction") {
      if (body.arguments[1] !== String(SEQ)) return sendJson(res, 400, { message: "khong co de xuat" });
      return sendJson(res, 200, [state.tx]);
    }
    return sendJson(res, 404, { message: "ham la: " + f });
  }
  if (req.method === "POST" && p === "/transactions/encode_submission") {
    const fn = body.payload.type === "multisig_payload" ? body.payload.transaction_payload.function : body.payload.function;
    const prefix = Buffer.from(sha3_256(new TextEncoder().encode("APTOS::RawTransaction")));
    const msg = Buffer.concat([prefix, Buffer.alloc(32), Buffer.alloc(8), Buffer.from([2]), bodyOf(fn), Buffer.alloc(25)]);
    return sendJson(res, 200, "0x" + msg.toString("hex"));
  }
  if (req.method === "POST" && p === "/transactions/simulate") { state.sims++; return sendJson(res, 200, [{ success: true, vm_status: "Executed successfully", gas_used: "9" }]); }
  if (req.method === "POST" && p === "/transactions") {
    state.posts.push(body);
    if (body.payload.type === "multisig_payload") state.root = MS; // ap he qua: thuc thi accept_root
    return sendJson(res, 202, { type: "pending_transaction", hash: "0x" + "ab".repeat(32) });
  }
  return sendJson(res, 404, { message: "khong biet " + req.method + " " + p });
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;
process.on("exit", () => server.close());

const envFile = join(tmp, "dev.env");
writeFileSync(envFile, `CONTRACT_ADDRESS=${PKG}\nCHAIN_FULLNODE=http://127.0.0.1:${port}\nCHAIN_ID=4\nCOUNCIL_ADDRESS=${MS}\n`);
const walletFile = join(tmp, "wallets.json");
writeFileSync(walletFile, JSON.stringify(Object.fromEntries(wallets.map((w) => [w.name, { address: w.address, privateKeyHex: hex(w.priv) }]))), { mode: 0o600 });

const votesOf = (yes, no = []) => ({ data: [...yes.map((w) => ({ key: w.address, value: true })), ...no.map((w) => ({ key: w.address, value: false }))] });
const setTx = ({ payload = expectedPayloadHex, hash = null, yes = [c1], no = [], threshold = 2 }) => {
  state.tx = { payload: { vec: payload ? [payload] : [] }, payload_hash: { vec: hash ? [hash] : [] }, votes: votesOf(yes, no) };
  state.threshold = threshold; state.posts = []; state.sims = 0; state.root = OLD_ROOT;
};

const run = (...extra) => new Promise((resolveP) => {
  // COUNCIL_SETUP_SRC: chi de chung minh bo kiem DO tren ban chep da bi sua (khong dung trong CI).
  const child = spawn(process.execPath, [process.env.COUNCIL_SETUP_SRC ?? join(REPO, "scripts", "council-setup.mjs"), "accept-root", "--env", envFile, "--wallets", walletFile, ...extra],
    { env: { ...process.env, VNU_PROD_SETUP: "" }, stdio: ["ignore", "pipe", "pipe"] });
  let out = "", err = "";
  child.stdout.on("data", (d) => (out += d)); child.stderr.on("data", (d) => (err += d));
  const to = setTimeout(() => child.kill("SIGKILL"), 60_000);
  child.on("close", (code) => { clearTimeout(to); resolveP({ code, out, err }); });
});
const fns = () => state.posts.map((b) => (b.payload.type === "multisig_payload" ? `multisig:${b.payload.transaction_payload.function}` : b.payload.function));
const senders = () => state.posts.map((b) => [c1, c2, c3].find((w) => w.address === b.sender)?.name ?? b.sender);

t.section("kho (khong --go): chi doc + mo phong, khong gui");
setTx({ payload: "0x00deadbeef" });
let r = await run("--resume-seq", String(SEQ));
t.check("payload tren chuoi KHAC -> thoat 2, 'khong chua dung payload', khong gui", r.code === 2 && r.err.includes(`đề xuất #${SEQ} trên chuỗi không chứa đúng payload accept_root`) && state.posts.length === 0, `code=${r.code} err=${r.err.trim()}`);

setTx({ yes: [c1], no: [c3] });
r = await run("--resume-seq", String(SEQ));
t.check("payload khop: noi tiep #7; dem 1 phieu THUAN (phieu 'khong' cua c3 khong tinh)", r.code === 0 && r.out.includes(`nối tiếp đề xuất #${SEQ}`) && r.out.includes("payload khớp, đã có 1 phiếu thuận"), `code=${r.code} out=${r.out} err=${r.err}`);
t.check("kho: in '(khô)', KHONG gui giao dich, KHONG tao de xuat moi (khong create_transaction)", r.out.includes("(khô)") && state.posts.length === 0 && state.sims === 0, `posts=${fns()} sims=${state.sims}`);

setTx({ payload: null, hash: sha3hex(Uint8Array.from([0, ...bodyOf(fnName("accept_root"))])), yes: [c1, c3] });
r = await run("--resume-seq", String(SEQ));
t.check("de xuat chi co payload_hash (payload rong): khop theo hash, 2 phieu thuan", r.code === 0 && r.out.includes("payload khớp, đã có 2 phiếu thuận"), `code=${r.code} out=${r.out} err=${r.err}`);

setTx({ payload: null, hash: "0x" + "00".repeat(32) });
r = await run("--resume-seq", String(SEQ));
t.check("payload_hash KHAC -> thoat 2 'khong chua dung payload'", r.code === 2 && r.err.includes("không chứa đúng payload"), `code=${r.code} err=${r.err.trim()}`);

setTx({ yes: [c1, c2] });
r = await run("--resume-seq", String(SEQ));
t.check("nguoi thuc thi c2 DA bo phieu thuan -> thoat 2 (khong cho c2 thuc thi)", r.code === 2 && r.err.includes("council-2 đã bỏ phiếu cho #7") && state.posts.length === 0, `code=${r.code} err=${r.err.trim()}`);

setTx({ yes: [c1] });
r = await run("--resume-seq", "99");
t.check("seq khong ton tai tren chuoi -> loi (khong tao de xuat), khong gui", r.code !== 0 && state.posts.length === 0, `code=${r.code} err=${r.err.trim()}`);

t.section("--go: dem phieu, phe duyet vua du, c2 thuc thi");
setTx({ yes: [c1], threshold: 2 });
r = await run("--resume-seq", String(SEQ), "--go");
t.check("nguong 2/3, 1 phieu: KHONG phe duyet them, chi c2 thuc thi accept_root", r.code === 0 && JSON.stringify(fns()) === JSON.stringify([`multisig:${fnName("accept_root")}`]) && senders()[0] === "council-2", `code=${r.code} fns=${fns()} senders=${senders()} err=${r.err}`);
t.check("thuc thi kem multisig_address dung hoi dong; sau do get_root_admin = hoi dong", state.posts[0]?.payload.multisig_address === MS && r.out.includes("đã kiểm: get_root_admin = hội đồng"), `out=${r.out}`);

setTx({ yes: [c1], threshold: 3 });
r = await run("--resume-seq", String(SEQ), "--go", "--threshold", "3");
t.check("nguong 3/3, 1 phieu: c3 phe duyet #7 (dung seq), roi c2 thuc thi", r.code === 0 && JSON.stringify(fns()) === JSON.stringify(["0x1::multisig_account::approve_transaction", `multisig:${fnName("accept_root")}`]) && JSON.stringify(senders()) === JSON.stringify(["council-3", "council-2"]), `code=${r.code} fns=${fns()} senders=${senders()} err=${r.err}`);
t.check("phe duyet mang dung [hoi dong, '7']", JSON.stringify(state.posts[0]?.payload.arguments) === JSON.stringify([MS, String(SEQ)]), JSON.stringify(state.posts[0]?.payload));

setTx({ yes: [c1, c3], threshold: 3 });
r = await run("--resume-seq", String(SEQ), "--go", "--threshold", "3");
t.check("nguong 3/3, da co 2 phieu (c1,c3): KHONG phe duyet them, chi c2 thuc thi", r.code === 0 && JSON.stringify(fns()) === JSON.stringify([`multisig:${fnName("accept_root")}`]), `code=${r.code} fns=${fns()} err=${r.err}`);

setTx({ yes: [c3], threshold: 3 });
r = await run("--resume-seq", String(SEQ), "--go", "--threshold", "3");
t.check("nguong 3/3, chi c3 da bo phieu: c1 khong thuoc ung vien phe duyet => thieu nguoi: dung (2), khong gui gi", r.code === 2 && state.posts.length === 0 && r.err.includes("không đủ thành viên chưa bỏ phiếu"), `code=${r.code} fns=${fns()} err=${r.err.trim()}`);

setTx({ payload: "0x00deadbeef", yes: [c1] });
r = await run("--resume-seq", String(SEQ), "--go");
t.check("--go nhung payload KHAC: dung truoc khi gui bat cu thu gi", r.code === 2 && state.posts.length === 0 && state.sims === 0, `code=${r.code} posts=${fns()} sims=${state.sims}`);
t.finish();
