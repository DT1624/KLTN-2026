// Mô phỏng một giao dịch publish/nâng cấp gói — KHÔNG ghi gì lên chuỗi, KHÔNG cần khoá riêng.
//
//   cd contracts-v2 && movement move build-publish-payload --skip-fetch-latest-git-deps \
//     --named-addresses vnu=<CONTRACT_ADDRESS>,root_admin=0x0 --included-artifacts none \
//     --json-output-file /tmp/.../payload.json
//   node scripts/simulate-upgrade.mjs /tmp/.../payload.json [--max-gas 900000]
//   node scripts/simulate-upgrade.mjs payload.json --mode upgrade --sender <addr> --object <addr> [--public-key <hex>]
//   (gói triển khai theo object: xem ghi chú ở dưới; đường chính là `--local` trong scripts/deploy.sh)
//
// Fullnode TỪ CHỐI mô phỏng có chữ ký hợp lệ (bài học #25): gửi chữ ký toàn số 0
// kèm KHOÁ CÔNG KHAI thật của người gửi (đọc từ một giao dịch cũ của chính người
// đó trên chuỗi — dữ liệu công khai). `authentication_key` KHÔNG phải khoá công khai.
// Trần gas phải nhỏ hơn số dư, nếu không mô phỏng báo INSUFFICIENT_BALANCE.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

const env = readFileSync(new URL("../chain.env", import.meta.url), "utf8");
const CONTRACT = env.match(/^CONTRACT_ADDRESS=(\S+)/m)[1];
const NODE = env.match(/^CHAIN_FULLNODE=(\S+)/m)[1].replace(/\/$/, "");
const file = process.argv[2];
if (!file) { console.error("Cần đường dẫn tệp payload JSON"); process.exit(2); }
const maxGasArg = process.argv.indexOf("--max-gas");
const optArg = (name) => {
  const i = process.argv.indexOf(name);
  if (i <= 0) return undefined;
  const v = process.argv[i + 1];
  if (v === undefined || v.startsWith("--")) { console.error(`thiếu giá trị cho ${name}`); process.exit(2); }
  return v;
};

// Chế độ gói object (0x1::object_code_deployment):
//   --mode publish|upgrade --sender <addr> [--object <addr>] [--public-key <hex>]
// Với `publish`, bytecode trong payload phải được build với vnu=<địa chỉ object sẽ sinh ra>;
// địa chỉ đó chỉ biết sau khi gửi, nên mô phỏng publish bằng tệp payload hầu như không dùng
// được: dùng `--local` của CLI (scripts/deploy.sh). `upgrade` dùng được (vnu=<object>).
// Tham số Object<PackageRegistry> gửi dạng chuỗi địa chỉ (chưa kiểm với fullnode thật).
const mode = optArg("--mode");
if (mode !== undefined && mode !== "publish" && mode !== "upgrade") {
  console.error("--mode chỉ nhận publish hoặc upgrade"); process.exit(2);
}
let SENDER = CONTRACT;
let OBJECT;
if (mode) {
  SENDER = optArg("--sender");
  if (!SENDER) { console.error("--mode cần --sender <addr>"); process.exit(2); }
  if (mode === "upgrade") {
    OBJECT = optArg("--object");
    if (!OBJECT) { console.error("--mode upgrade cần --object <addr>"); process.exit(2); }
  }
} else {
  console.error("CẢNH BÁO: không có --mode => giữ cách cũ (0x1::code::publish_package_txn, người gửi = CONTRACT_ADDRESS). " +
    "Gói triển khai theo object cần --mode publish|upgrade.");
}

const get = async (p) => { const r = await fetch(NODE + p); if (!r.ok) throw new Error(`${p}: HTTP ${r.status}`); return r.json(); };
const payloadJson = JSON.parse(readFileSync(file, "utf8"));
const [metaArg, codeArg] = payloadJson.args;
const modules = codeArg.value;
const payload = mode
  ? {
      type: "entry_function_payload",
      function: `0x1::object_code_deployment::${mode}`,
      type_arguments: [],
      arguments: mode === "upgrade" ? [metaArg.value, modules, OBJECT] : [metaArg.value, modules],
    }
  : {
      type: "entry_function_payload",
      function: payloadJson.function_id,
      type_arguments: payloadJson.type_args ?? [],
      arguments: [metaArg.value, modules],
    };

const account = await get(`/accounts/${SENDER}`);
const balance = BigInt((await get(`/accounts/${SENDER}/balance/0x1::aptos_coin::AptosCoin`)) ?? 0);
const { gas_estimate: price } = await get("/estimate_gas_price");
// Khoá công khai: --public-key, hoặc lấy từ giao dịch gần nhất của chính tài khoản này (công khai trên chuỗi).
let publicKey = optArg("--public-key");
if (!publicKey) {
  const txs = await get(`/accounts/${SENDER}/transactions?limit=1`);
  publicKey = txs[0]?.signature?.public_key;
}
if (!publicKey) throw new Error("Không đọc được khoá công khai của người gửi từ lịch sử giao dịch (dùng --public-key)");
if (!publicKey.startsWith("0x")) publicKey = "0x" + publicKey;
const maxGas = maxGasArg > 0 ? BigInt(process.argv[maxGasArg + 1]) : (balance / BigInt(price)) * 9n / 10n;

const tx = {
  sender: SENDER,
  sequence_number: account.sequence_number,
  max_gas_amount: String(maxGas),
  gas_unit_price: String(price),
  expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 600),
  payload,
  signature: { type: "ed25519_signature", public_key: publicKey, signature: "0x" + "00".repeat(64) },
};
const r = await fetch(`${NODE}/transactions/simulate`, {
  method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(tx),
});
const out = await r.json();
const sim = Array.isArray(out) ? out[0] : out;

const sha = (h) => createHash("sha256").update(Buffer.from(h.replace(/^0x/, ""), "hex")).digest("hex");
console.log(`Người gửi       : ${SENDER}`);
console.log(`Hàm             : ${payload.function}`);
console.log(`Sequence        : ${account.sequence_number}`);
console.log(`Số dư           : ${balance} octas`);
console.log(`Giá gas / trần  : ${price} / ${maxGas}`);
console.log(`Số module       : ${modules.length}`);
modules.forEach((m, i) => console.log(`  module[${i}] sha256 ${sha(m)}  (${(m.length - 2) / 2} byte)`));
console.log(`HTTP            : ${r.status}`);
console.log(`vm_status       : ${sim?.vm_status ?? JSON.stringify(out).slice(0, 300)}`);
console.log(`success         : ${sim?.success}`);
console.log(`gas_used        : ${sim?.gas_used}  (~${sim?.gas_used ? (Number(sim.gas_used) * Number(price) / 1e8).toFixed(4) : "?"} MOVE)`);
process.exit(sim?.success ? 0 : 1);
