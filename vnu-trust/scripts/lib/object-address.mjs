// Tính trước địa chỉ object sẽ sinh ra khi publish gói bằng 0x1::object_code_deployment::publish.
// Chỉ nhận địa chỉ công khai và số thứ tự giao dịch qua argv (KHÔNG có khoá riêng).
//
//   node scripts/lib/object-address.mjs --sender 0x<addr> --seq <u64>
//
// seq = sequence_number HIỆN TẠI của tài khoản trước khi gửi giao dịch publish
// (GET /accounts/<sender>, trường sequence_number; tài khoản chưa có => 0).
//
// Công thức (suy từ aptos_framework::object_code_deployment + object::create_named_object,
// OBJECT_FROM_SEED_ADDRESS_SCHEME = 0xFE):
//   seed    = bcs(vector<u8> "aptos_framework::object_code_deployment") || bcs(u64 (seq + 1))
//   address = sha3_256( sender(32 byte) || seed || 0xFE )
//   bcs vector<u8> = ULEB128(độ dài) || bytes ; bcs u64 = 8 byte little-endian.
// CHƯA đối chiếu với chuỗi thật: chỉ dùng làm dự phòng, và luôn phải verify trên chuỗi trước khi tin.
//
// @noble/hashes lấy từ frontend/node_modules, không có thì backend/node_modules (như key-address.mjs).
import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const base = ["frontend", "backend"].map((d) => join(repo, d)).find((d) => existsSync(join(d, "node_modules", "@noble", "hashes")));
if (!base) { console.error("Không thấy @noble/hashes trong frontend/ hay backend/ (chạy npm install)."); process.exit(2); }
const req = createRequire(join(base, "package.json"));
const { sha3_256 } = req("@noble/hashes/sha3");

const opt = (name) => {
  const i = process.argv.indexOf(name);
  if (i < 0) return undefined;
  const v = process.argv[i + 1];
  if (v === undefined || v.startsWith("--")) { console.error(`thiếu giá trị cho ${name}`); process.exit(2); }
  return v;
};
const sender = opt("--sender");
const seqArg = opt("--seq");
if (sender === undefined || seqArg === undefined) { console.error("Cần --sender 0x<addr> --seq <u64>"); process.exit(2); }
if (!/^0x[0-9a-fA-F]{1,64}$/.test(sender)) { console.error("--sender không đúng dạng địa chỉ"); process.exit(2); }
if (!/^[0-9]+$/.test(seqArg)) { console.error("--seq phải là số nguyên không âm"); process.exit(2); }
const next = BigInt(seqArg) + 1n;
if (next > 0xFFFFFFFFFFFFFFFFn) { console.error("--seq vượt giới hạn u64"); process.exit(2); }

const senderBytes = Uint8Array.from(sender.slice(2).padStart(64, "0").match(/../g).map((b) => parseInt(b, 16)));
const tag = new TextEncoder().encode("aptos_framework::object_code_deployment");
const u64 = new Uint8Array(8);
new DataView(u64.buffer).setBigUint64(0, next, true);
// độ dài tag < 128 nên ULEB128 là một byte
const buf = Uint8Array.from([...senderBytes, tag.length, ...tag, ...u64, 0xfe]);
console.log("0x" + Array.from(sha3_256(buf), (b) => b.toString(16).padStart(2, "0")).join(""));
