// Mã THẬT của ví (frontend/src/lib) đổi khoá trên nút thật chạy ở máy: scripts/localnet.sh check-wallet.
//   tsx scripts/lib/localnet-wallet.mts http://127.0.0.1:<cổng>/v1 <thư mục .run/localnet>
// In thân lỗi thật của nút để đối chiếu với fullnode giả (tests/e2e-ui/fake-chain.mjs).
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import "../../frontend/tests/fake-idb";

const [NODE = "", DIR = ""] = process.argv.slice(2);
if (!/^http:\/\/127\.0\.0\.1:\d+\/v1$/.test(NODE)) { console.error("Chỉ chạy với nút trên máy"); process.exit(2); }
const here = dirname(fileURLToPath(import.meta.url)), front = resolve(here, "../../frontend");
const env = Object.fromEntries(readFileSync(join(DIR, "chain.env"), "utf8").trim().split("\n").map((l) => l.split("=") as [string, string]));
const { buildSync } = createRequire(join(front, "package.json"))("esbuild") as typeof import("esbuild");
const code = buildSync({
  stdin: { contents: ["wallet", "keyRotation", "accountKey", "chain"].map((m) => `export * from "./src/lib/${m}";`).join("\n"), resolveDir: front, loader: "ts" },
  bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: NODE, VITE_CHAIN_ID: env.CHAIN_ID, VITE_CONTRACT_ADDRESS: env.CONTRACT_ADDRESS }) },
}).outputFiles[0]!.text;
const app = await import("data:text/javascript;base64," + Buffer.from(code).toString("base64"));

let failed = 0;
const check = (name: string, ok: boolean, extra = "") => { if (!ok) failed++; console.log(`  ${ok ? "ĐẠT " : "HỎNG"} ${name}${extra ? `  ${extra}` : ""}`); };
const errOf = async (p: Promise<unknown>) => { try { await p; return null; } catch (e) { return e as Error & { detail?: unknown }; } };

const PASS = "Vnu-Trust!2026-xyz9";
const w = await app.createWallet({ label: "localnet", passphrase: PASS });
check("tài khoản chưa có trên chuỗi: khoá xác thực đọc ra là địa chỉ", (await app.accountAuthKey(w.address)) === w.address);
execFileSync("node", [join(here, "localnet.mjs"), "fund", NODE, DIR, w.address]);
const poor = await app.createWallet({ label: "x", passphrase: PASS });
console.log("       hết gas:", JSON.stringify((await errOf(app.submitEntry(poor, app.ENTRY.suspendOwnDid, [])))?.detail));
await app.submitEntry(w, app.ENTRY.registerDid, [app.bytesArg(w.did), app.bytesArg("bafkrei" + "a".repeat(52)), "0x" + "11".repeat(32)]);

const adopted: string[] = [];
const session = { adopt: async (x: { publicKeyHex: string }) => { adopted.push(x.publicKeyHex); }, lock: () => {} };
const words: string[] = [];
for (const n of [1, 2]) {
  const p = await app.prepareRotation(w.address, PASS);
  words.push(p.mnemonic);
  const e = await errOf(app.executeRotation(w.address, PASS, p.publicKeyHex, session));
  const o = await app.openWallet(w.address, PASS);
  check(`đổi khoá lần ${n} bằng mã của ví`, !e && o.publicKeyHex === p.publicKeyHex && adopted.at(-1) === p.publicKeyHex
    && (await app.accountAuthKey(w.address)) === app.addressFromPublicKeyHex(p.publicKeyHex), e?.message);
}
const acc = async (m: string) => app.accountOfKey(app.previewFromMnemonic(m).publicKeyHex);
const now = await acc(words[1]!), old = await acc(words[0]!);
check("12 từ mới dẫn về địa chỉ cũ", now.address === w.address && now.isCurrent);
check("12 từ cũ: đã bị thay", old.address === w.address && !old.isCurrent);
const fresh = await app.accountOfKey(poor.publicKeyHex);
check("khoá chưa từng dùng: địa chỉ suy ra từ khoá", fresh.address === poor.address && fresh.isCurrent);
const stale = await errOf(app.submitEntry(w, app.ENTRY.suspendOwnDid, []));
check("khoá cũ gửi giao dịch: báo đã được thay", /đã được thay/.test(stale?.message ?? ""), JSON.stringify(stale?.detail));
const late = await errOf(app.submitEntry(await app.openWallet(w.address, PASS), app.ENTRY.suspendOwnDid, [], { expiresAt: Math.floor(Date.now() / 1000) - 5 }));
check("giao dịch quá hạn bị nút từ chối", late !== null, JSON.stringify(late?.detail));
check("giờ chuỗi đọc được", Math.abs((await app.ledgerTime()) - Date.now() / 1000) < 120);
console.log(failed ? `${failed} phép HỎNG` : "TẤT CẢ ĐẠT");
process.exit(failed ? 1 : 0);
