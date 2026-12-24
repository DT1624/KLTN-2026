// Suy địa chỉ tài khoản từ khoá riêng Ed25519. Khoá đọc từ STDIN (64 hex, có thể kèm 0x),
// KHÔNG nhận qua argv. In ra 0x + 64 hex thường: address = sha3_256(pubkey || 0x00).
//
//   node scripts/lib/key-address.mjs < tệp-khoá
//   node scripts/lib/key-address.mjs --public-key < tệp-khoá   (in khoá CÔNG KHAI 0x+64 hex, dùng cho mô phỏng khi ví chưa có giao dịch)
//
// @noble/curves và @noble/hashes lấy từ frontend/node_modules (có sẵn), không có thì
// tests/node_modules. Nạp bằng createRequire (cả hai gói đều có bản CJS ở 1.x).
import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const base = ["frontend", "tests"].map((d) => join(repo, d)).find((d) => existsSync(join(d, "node_modules", "@noble", "curves")));
if (!base) { console.error("Không thấy @noble/curves trong frontend/ hay tests/ (chạy npm install)."); process.exit(2); }
const req = createRequire(join(base, "package.json"));
const { ed25519 } = req("@noble/curves/ed25519");
const { sha3_256 } = req("@noble/hashes/sha3");

let raw = "";
for await (const chunk of process.stdin) raw += chunk;
let hex = raw.trim().toLowerCase();
if (hex.startsWith("0x")) hex = hex.slice(2);
if (!/^[0-9a-f]{64}$/.test(hex)) { console.error("Khoá riêng phải là 64 ký tự hex."); process.exit(1); }

const seed = Uint8Array.from(hex.match(/../g).map((b) => parseInt(b, 16)));
const pub = ed25519.getPublicKey(seed);
if (process.argv.includes("--public-key")) { console.log("0x" + Array.from(pub, (b) => b.toString(16).padStart(2, "0")).join("")); process.exit(0); }
const buf = new Uint8Array(33);
buf.set(pub, 0);
buf[32] = 0x00;
const addr = Array.from(sha3_256(buf), (b) => b.toString(16).padStart(2, "0")).join("");
console.log("0x" + addr);
