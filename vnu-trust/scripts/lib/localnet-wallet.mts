// Mã THẬT của ví (frontend/src/lib) đổi khoá trên nút thật: chuỗi giả lập ở máy (scripts/localnet.sh check-wallet) hoặc, có rào,
// gói THỬ trên testnet.
//
//   tsx scripts/lib/localnet-wallet.mts http://127.0.0.1:<cổng>/v1 <thư mục .run/localnet>
//   tsx scripts/lib/localnet-wallet.mts --testnet --env <tệp chuỗi của gói thử> [--root-key <khoá ví local>] [--amount <octas>] [--go]
//
// Chế độ testnet (rào): tệp env qua scripts/lib/chain-tx.mjs (nút phải là chain_id 2 = Aptos testnet, gói KHÁC chain.env, chain.local.env, 0xd46f…,
// 0x1fce…); mặc định KHÔ (chỉ in kế hoạch, không gửi gì); --go mới gửi. Ví sinh mới trong bộ nhớ (không ghi đĩa ngoài IndexedDB giả),
// cấp gas nhỏ (mặc định 0,2 APT) từ ví local bằng aptos_account::transfer — công cụ dev, sản phẩm không có chức năng chuyển token;
// không dùng faucet. Nghỉ giữa các bước để không dồn nút công khai (bài học 23). Ví thử bị bỏ lại sau khi chạy.
// In thân lỗi thật của nút để đối chiếu với fullnode giả (tests/fakes/fake-chain-v3-http.mjs).
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import "../../frontend/tests/support/fake-idb";

const argv = process.argv.slice(2);
const TESTNET = argv.includes("--testnet");
const opt = (n: string): string | undefined => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const here = dirname(fileURLToPath(import.meta.url)), front = resolve(here, "../../frontend");
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

let NODE = "";
let chainEnv: Record<string, string>;
let fundWallet: (address: string) => Promise<void>;
if (!TESTNET) {
  const [node = "", dir = ""] = argv;
  NODE = node;
  if (!/^http:\/\/127\.0\.0\.1:\d+\/v1$/.test(NODE)) { console.error("Chỉ chạy với nút trên máy (hoặc --testnet --env <tệp>)"); process.exit(2); }
  chainEnv = Object.fromEntries(readFileSync(join(dir, "chain.env"), "utf8").trim().split("\n").map((l) => l.split("=") as [string, string]));
  fundWallet = async (address) => { execFileSync("node", [join(here, "localnet.mjs"), "fund", NODE, dir, address]); };
} else {
  const envFile = opt("--env");
  if (!envFile) { console.error("--testnet cần --env <tệp chuỗi của gói thử>"); process.exit(2); }
  const ct = await import("./chain-tx.mjs");
  const chain = await ct.connect(envFile, { allow: ["0x1::aptos_account::transfer"] }); // rào: gói và chain_id
  if (chain.local) { console.error("--testnet dành cho nút công khai; nút trên máy dùng cách gọi không cờ"); process.exit(2); }
  NODE = chain.NODE;
  chainEnv = chain.env;
  const amount = opt("--amount") ?? "20000000";
  if (!/^\d+$/.test(amount)) { console.error("--amount phải là số octas"); process.exit(2); }
  const keyFile = opt("--root-key") ?? (existsSync(join(dirname(resolve(envFile)), "root.key")) ? join(dirname(resolve(envFile)), "root.key") : `${homedir()}/.vnu-trust-local/key.hex`);
  console.log(`testnet: ${NODE} (chain_id ${chain.chainId}), gói ${chain.PKG}, cấp gas ${amount} octas từ ví local`);
  if (!argv.includes("--go")) { console.log("KHÔ: chưa gửi gì. Thêm --go để chạy thật (sinh ví mới, cấp gas, đăng ký DID, đổi khoá hai lần)."); process.exit(0); }
  if (!existsSync(keyFile)) { console.error(`không có tệp khoá ví local (${keyFile})`); process.exit(2); }
  const bank = ct.walletFromKeyFile(keyFile, "local");
  fundWallet = async (address) => {
    const r = await chain.send(bank, ct.entryPayload("0x1::aptos_account::transfer", [address, amount]), { maxGas: 20_000 });
    if (!r.ok) { console.error(`cấp gas hỏng: ${r.abort?.text ?? r.vm}`); process.exit(2); }
  };
}
const pace = () => (TESTNET ? sleep(900) : Promise.resolve());

const { buildSync } = createRequire(join(front, "package.json"))("esbuild") as typeof import("esbuild");
const code = buildSync({
  stdin: { contents: ["wallet", "keyRotation", "accountKey", "chain"].map((m) => `export * from "./src/lib/${m}";`).join("\n"), resolveDir: front, loader: "ts" },
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: NODE, VITE_CHAIN_ID: chainEnv.CHAIN_ID, VITE_CONTRACT_ADDRESS: chainEnv.CONTRACT_ADDRESS }) },
}).outputFiles[0]!.text;
const app = await import("data:text/javascript;base64," + Buffer.from(code).toString("base64"));

let failed = 0;
const check = (name: string, ok: boolean, extra = "") => { if (!ok) failed++; console.log(`  ${ok ? "ĐẠT " : "HỎNG"} ${name}${extra ? `  ${extra}` : ""}`); };
const errOf = async (p: Promise<unknown>) => { try { await p; return null; } catch (e) { return e as Error & { detail?: unknown }; } };

const PASS = "Vnu-Trust!2026-xyz9";
const w = await app.createWallet({ label: "localnet", passphrase: PASS });
check("tài khoản chưa có trên chuỗi: khoá xác thực đọc ra là địa chỉ", (await app.accountAuthKey(w.address)) === w.address);
await pace();
await fundWallet(w.address);
const poor = await app.createWallet({ label: "x", passphrase: PASS });
await pace();
console.log("       hết gas:", JSON.stringify((await errOf(app.submitEntry(poor, app.ENTRY.suspendOwnDid, [])))?.detail));
await pace();
await app.submitEntry(w, app.ENTRY.registerDid, [app.bytesArg(w.did), app.bytesArg("bafkrei" + "a".repeat(52)), "0x" + "11".repeat(32)]);

const adopted: string[] = [];
const session = { adopt: async (x: { publicKeyHex: string }) => { adopted.push(x.publicKeyHex); }, lock: () => {} };
const words: string[] = [];
for (const n of [1, 2]) {
  await pace();
  const p = await app.prepareRotation(w.address, PASS);
  words.push(p.mnemonic);
  const e = await errOf(app.executeRotation(w.address, PASS, p.publicKeyHex, session));
  const o = await app.openWallet(w.address, PASS);
  check(`đổi khoá lần ${n} bằng mã của ví`, !e && o.publicKeyHex === p.publicKeyHex && adopted.at(-1) === p.publicKeyHex
    && (await app.accountAuthKey(w.address)) === app.addressFromPublicKeyHex(p.publicKeyHex), e?.message);
}
await pace();
const acc = async (m: string) => app.accountOfKey(app.previewFromMnemonic(m).publicKeyHex);
const now = await acc(words[1]!), old = await acc(words[0]!);
check("12 từ mới dẫn về địa chỉ cũ", now.address === w.address && now.isCurrent);
check("12 từ cũ: đã bị thay", old.address === w.address && !old.isCurrent);
const fresh = await app.accountOfKey(poor.publicKeyHex);
check("khoá chưa từng dùng: địa chỉ suy ra từ khoá", fresh.address === poor.address && fresh.isCurrent);
await pace();
const stale = await errOf(app.submitEntry(w, app.ENTRY.suspendOwnDid, []));
check("khoá cũ gửi giao dịch: báo đã được thay", /đã được thay/.test(stale?.message ?? ""), JSON.stringify(stale?.detail));
await pace();
const late = await errOf(app.submitEntry(await app.openWallet(w.address, PASS), app.ENTRY.suspendOwnDid, [], { expiresAt: Math.floor(Date.now() / 1000) - 5 }));
check("giao dịch quá hạn bị nút từ chối", late !== null, JSON.stringify(late?.detail));
check("giờ chuỗi đọc được", Math.abs((await app.ledgerTime()) - Date.now() / 1000) < 120);
console.log(failed ? `${failed} phép HỎNG` : "TẤT CẢ ĐẠT");
process.exit(failed ? 1 : 0);
