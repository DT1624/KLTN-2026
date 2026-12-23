// Kiểm chứng TẦNG CHUỖI của giao diện với fullnode THẬT — không ghi gì lên chuỗi.
//
// `frontend/src/lib/chain.ts` ký và gửi giao dịch mà không dùng Aptos SDK:
// nhờ fullnode BCS hoá qua `/transactions/encode_submission`, ký bằng @noble,
// rồi gửi. Bộ kiểm thử thường không chạm tới đường này vì nó cần mạng, nên
// kịch bản này đứng riêng: nó chạy đúng đường đó nhưng dừng ở
// `/transactions/simulate` thay vì `/transactions`.
//
// Mô phỏng chứng minh được đúng những thứ dễ sai nhất và không chứng minh được
// bằng đọc mã:
//   1. `vector<u8>` phải là CHUỖI HEX — truyền mảng số bị từ chối;
//   2. hàm entry tồn tại trên gói đã deploy, đúng số tham số;
//   3. thông điệp trả về từ encode_submission ký được và fullnode chấp nhận.
//
// Cố ý KHÔNG gửi giao dịch thật: gửi là tạo ra hiện vật công khai không lùi
// được. Và cố ý dùng chính hàm entry của hợp đồng làm phép thử, không dùng
// giao dịch chuyển token — hệ thống này không có chức năng chuyển token.
//
//   node frontend/tools/chain-probe.mjs
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

/** Đọc thông số từ chain.env — cùng nguồn duy nhất mà giao diện dùng. */
const chainEnv = Object.fromEntries(
  readFileSync(process.env.CHAIN_ENV || join(root, "chain.env"), "utf8") // CHAIN_ENV=<tep> de thu goi dev/localnet
    .split("\n")
    .filter((l) => l.includes("=") && !l.trimStart().startsWith("#"))
    .map((l) => [l.slice(0, l.indexOf("=")).trim(), l.slice(l.indexOf("=") + 1).trim()]),
);

const FULLNODE = chainEnv.CHAIN_FULLNODE;
const CONTRACT = process.env.CONTRACT_ADDRESS || chainEnv.CONTRACT_ADDRESS; // ghi de de thu goi o dia chi khac

const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  → ${detail}` : ""}`);
  return ok;
};

const hex = (b) => "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const bytesArg = (s) => hex(new TextEncoder().encode(s));

async function node(path, init) {
  const res = await fetch(FULLNODE + path, init);
  const text = await res.text();
  let body;
  try { body = text ? JSON.parse(text) : null; } catch { body = text; }
  return { status: res.status, body };
}
const post = (path, body) =>
  node(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

console.log(`\n=== Fullnode ${FULLNODE} ===`);
const health = await node("/");
check("Fullnode trả lời", health.status === 200, `chain_id=${health.body?.chain_id}`);
check("Đúng chain id trong chain.env",
  String(health.body?.chain_id) === String(chainEnv.CHAIN_ID),
  `fullnode=${health.body?.chain_id}, chain.env=${chainEnv.CHAIN_ID}`);

console.log(`\n=== Gói hợp đồng ${CONTRACT.slice(0, 12)}… ===`);
const didModule = await node(`/accounts/${CONTRACT}/module/did_registry`);
const ok = check("Đọc được module did_registry đã deploy", didModule.status === 200);

const registerDid = didModule.body?.abi?.exposed_functions?.find((f) => f.name === "register_did");
check("Gói đã deploy có hàm register_did", Boolean(registerDid),
  registerDid ? `${registerDid.params.length} tham số` : "không tìm thấy");

// Số tham số đã deploy so với mã nguồn hiện tại (goi v2: contracts-v2/, module vc_anchor).
// Kịch bản nằm ngoài test.sh vì cần mạng. CONTRACT phải trỏ gói v2 đã publish
// (chain.env); trỏ nhầm gói v1 cũ thì các phép vc_anchor / status_list đỏ là đúng.
const vcModule = await node(`/accounts/${CONTRACT}/module/vc_anchor`);
const anchorFn = vcModule.body?.abi?.exposed_functions?.find((f) => f.name === "anchor_batch");
const moveSrc = readFileSync(join(root, "contracts-v2", "sources", "vc_anchor.move"), "utf8");
const srcParams = /public entry fun anchor_batch\(([\s\S]*?)\)\s*acquires/.exec(moveSrc)?.[1]
  .split(",").map((x) => x.trim()).filter(Boolean).length;
// ABI REST đếm cả &signer; mã nguồn cũng đếm cả signer -> so thẳng.
const deployedParams = anchorFn ? anchorFn.params.length : 0;
check("ABI trên chuỗi khớp mã nguồn vc_anchor::anchor_batch (v2)", deployedParams === srcParams,
  `trên chuỗi ${deployedParams} tham số, mã nguồn ${srcParams} — lệch/0 nghĩa là CHƯA publish gói v2`);

if (!ok) {
  console.log("\nKhông đọc được gói hợp đồng, dừng ở đây.");
  process.exit(1);
}

console.log("\n=== Ký và mô phỏng register_did (KHÔNG gửi lên chuỗi) ===");

// Người gửi trong phép mô phỏng: ROOT CỦA GÓI ĐANG THỬ (view get_root_admin), để qua được
// phép kiểm admin. Trước đây người gửi bị đóng cứng là deployer cũ, nên khi trỏ sang gói
// thử (CONTRACT_ADDRESS khác) phép admin_revoke_root abort sai chỗ (không phải admin).
// Chỉ dùng KHOÁ CÔNG KHAI của root — dữ liệu công khai, đọc từ giao dịch đầu tiên của chính
// tài khoản đó trên chuỗi (signature.public_key); không đọc tệp khoá, không cần khoá riêng.
const rootView = await post("/view", { function: `${CONTRACT}::authority::get_root_admin`, type_arguments: [], arguments: [] });
// View trả địa chỉ dạng rút gọn (bỏ số 0 đầu, vd. 0xede7f6b… cho 0x0ede7f6b…) — đệm về 64 hex.
const ROOT_ADDR = Array.isArray(rootView.body) ? "0x" + String(rootView.body[0]).replace(/^0x/i, "").toLowerCase().padStart(64, "0") : "";
const firstTx = await node(`/accounts/${ROOT_ADDR}/transactions?limit=1`);
const SENDER_PUB = Array.isArray(firstTx.body) ? firstTx.body[0]?.signature?.public_key ?? "" : "";
const pubBytes = new Uint8Array(
  (SENDER_PUB.slice(2).match(/../g) ?? []).map((h) => parseInt(h, 16)),
);
// Đồng thời kiểm luôn phép dẫn xuất địa chỉ của ví: sha3_256(pubkey ‖ 0x00) phải ra đúng root.
const SENDER = hex(sha3_256(new Uint8Array([...pubBytes, 0x00])));
check("Dẫn xuất địa chỉ từ khoá công khai đúng như ví làm (khớp root_admin trên chuỗi)",
  /^0x[0-9a-f]{64}$/i.test(ROOT_ADDR) && SENDER.toLowerCase() === ROOT_ADDR.toLowerCase(),
  `root_admin=${ROOT_ADDR || JSON.stringify(rootView.body).slice(0, 80)}, khoá công khai=${SENDER_PUB || `HTTP ${firstTx.status}`}, dẫn xuất=${SENDER}`);

const acct = await node(`/accounts/${SENDER}`);
check("Đọc được sequence_number của người gửi", acct.status === 200,
  `sequence=${acct.body?.sequence_number}`);


const did = `did:vnu:${SENDER}`;
const cid = "bafkreiabcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqr";
const docHash = hex(sha3_256(new TextEncoder().encode("{}")));

const tx = {
  sender: SENDER,
  sequence_number: acct.body?.sequence_number ?? "0",
  max_gas_amount: "200000",
  gas_unit_price: "100",
  expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 120),
  payload: {
    type: "entry_function_payload",
    function: `${CONTRACT}::did_registry::register_did`,
    type_arguments: [],
    // Ba tham số vector<u8>, tất cả dạng chuỗi hex.
    arguments: [bytesArg(did), bytesArg(cid), docHash],
  },
};

const encoded = await post("/transactions/encode_submission", tx);
check("encode_submission nhận tham số vector<u8> dạng hex", encoded.status === 200,
  encoded.status === 200
    ? `thông điệp ${(encoded.body.length - 2) / 2} byte`
    : JSON.stringify(encoded.body).slice(0, 160));

// Cùng một payload nhưng vector<u8> là MẢNG SỐ — phải bị từ chối. Nếu phép này
// "đạt" thì quyết định #6 đã sai và chain.ts đang mã hoá thừa.
const asArray = await post("/transactions/encode_submission", {
  ...tx,
  payload: { ...tx.payload, arguments: [[...new TextEncoder().encode(did)], bytesArg(cid), docHash] },
});
check("vector<u8> dạng mảng số BỊ TỪ CHỐI (đúng như quyết định #6)",
  asArray.status !== 200,
  `mã ${asArray.status}`);

if (encoded.status === 200) {
  const msg = encoded.body.replace(/^0x/, "");
  const bytes = new Uint8Array(msg.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(msg.slice(i * 2, i * 2 + 2), 16);
  const signature = ed25519.sign(bytes, ed25519.utils.randomPrivateKey());
  check("Ký được thông điệp bằng @noble (không cần Aptos SDK)", signature.length === 64);

  // Fullnode TỪ CHỐI mô phỏng giao dịch có chữ ký hợp lệ ("Simulated
  // transactions must not have a valid signature") — chính là rào để không ai
  // vô tình gửi thật khi định thử. Nên gửi chữ ký toàn số 0 kèm khoá công khai
  // thật của người gửi.
  const sim = await post("/transactions/simulate?estimate_gas_unit_price=true", {
    ...tx,
    signature: {
      type: "ed25519_signature",
      public_key: SENDER_PUB,
      signature: "0x" + "0".repeat(128),
    },
  });
  const result = Array.isArray(sim.body) ? sim.body[0] : sim.body;
  const status = result?.vm_status ?? JSON.stringify(sim.body).slice(0, 200);
  const reached = sim.status === 200;
  check("Fullnode chạy được mô phỏng lời gọi register_did", reached, status);
  // Tài khoản này đã đăng ký DID từ trước nên mô phỏng abort là ĐÚNG. Điều cần
  // chứng minh là abort của HỢP ĐỒNG (đã giải mã được tham số, đã vào tới thân
  // hàm), chứ không phải lỗi giải mã tham số hay sai số lượng tham số.
  check("Mô phỏng vào tới thân hàm (abort của hợp đồng, không phải lỗi tham số)",
    reached && /Move abort|Executed successfully/i.test(status), status);
}

console.log("\n=== Dịch mã abort (mô phỏng accept_root, KHÔNG gửi lên chuỗi) ===");

// Lấy đúng regex và bảng mã mà giao diện dùng, đọc thẳng từ chain.ts — chép
// lại ở đây thì hai bản sẽ trôi khỏi nhau. Bảng cũ bắt theo TÊN lỗi và ghi
// nhầm mã root là 0x1f4, mà vm_status thật không hề kèm tên.
const chainSrc = readFileSync(join(root, "frontend", "src", "lib", "chain.ts"), "utf8");
// Chỉ lấy regex trong thân moveAbortCode (readableVmStatus có raw.match khác đứng trước).
const abortFn = /export function moveAbortCode\([\s\S]*?\n\}/.exec(chainSrc)?.[0] ?? "";
const reSrc = /raw\.match\(\/(.+?)\/i\)/.exec(abortFn)?.[1];
const abortRe = reSrc ? new RegExp(reSrc, "i") : null;
const mapBody = /ABORT_MESSAGES[^{]*\{([\s\S]*?)\n\};/.exec(chainSrc)?.[1] ?? "";
const uiCodes = [...mapBody.matchAll(/^\s*(\d+):/gm)].map((m) => Number(m[1]));
const errSrc = readFileSync(join(root, "contracts-v2", "sources", "utils", "errors.move"), "utf8");
const moveCodes = new Set([...errSrc.matchAll(/const E_\w+:\s*u64\s*=\s*(\d+);/g)].map((m) => Number(m[1])));
const stray = uiCodes.filter((c) => !moveCodes.has(c));
check("Mọi mã trong bảng dịch của giao diện đều có trong errors.move",
  uiCodes.length > 0 && stray.length === 0,
  stray.length ? `mã lạ: ${stray.join(", ")}` : `${uiCodes.length} mã`);

if (acct.status === 200) {
  // Gói vừa publish không có đề cử root nào đang chờ, nên accept_root phải
  // abort E_NO_PENDING_ROOT (1014). Nếu một ngày có đề cử đang chờ cho chính
  // địa chỉ này thì mô phỏng sẽ thành công — phép dưới báo rõ chứ không đoán.
  const sim = await post("/transactions/simulate", {
    sender: SENDER,
    sequence_number: acct.body.sequence_number,
    max_gas_amount: "200000",
    gas_unit_price: "100",
    expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 120),
    payload: { type: "entry_function_payload", function: `${CONTRACT}::authority::accept_root`, type_arguments: [], arguments: [] },
    signature: { type: "ed25519_signature", public_key: SENDER_PUB, signature: "0x" + "0".repeat(128) },
  });
  const vm = (Array.isArray(sim.body) ? sim.body[0] : sim.body)?.vm_status ?? "";
  const m = abortRe ? vm.match(abortRe) : null;
  const code = m ? parseInt(m[1], 16) : null;
  check("Regex của giao diện rút được mã từ vm_status thật", code === 1014, `${vm} → ${code}`);
  check("Mã đó có câu dịch trong bảng", code !== null && uiCodes.includes(code));
}

console.log("\n=== Hàm entry của gói v2 (mô phỏng, KHÔNG gửi lên chuỗi; cần gói v2 đã publish) ===");
// Người gửi là deployer (= root, nên qua mọi phép kiểm admin) với đầu vào sai có chủ ý:
// kỳ vọng abort của HỢP ĐỒNG với đúng mã — chứng minh tham số (kể cả vector<u64>) giải
// mã được và đã vào tới thân hàm. Mã kỳ vọng rút từ THỨ TỰ KIỂM trong contracts-v2/sources
// (anchor_batch: độ dài root -> vc_type -> assert_batch; status_list::change: assert_batch ->
// assert_reason -> list_not_found; admin_revoke_root: admin -> root_not_found); CHƯA chạy
// được trên chuỗi thật vì gói v2 chưa publish — lần chạy đầu sau publish là bằng chứng.
if (acct.status === 200 && abortRe) {
  const simulate = async (fn, args) => {
    const sim = await post("/transactions/simulate", {
      sender: SENDER, sequence_number: acct.body.sequence_number, max_gas_amount: "200000", gas_unit_price: "100",
      expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 120),
      payload: { type: "entry_function_payload", function: `${CONTRACT}::${fn}`, type_arguments: [], arguments: args },
      signature: { type: "ed25519_signature", public_key: SENDER_PUB, signature: "0x" + "0".repeat(128) },
    });
    const vm = (Array.isArray(sim.body) ? sim.body[0] : sim.body)?.vm_status ?? JSON.stringify(sim.body).slice(0, 160);
    const m = vm.match(abortRe);
    return { vm, code: m ? parseInt(m[1], 16) : null };
  };
  const h32 = "0x" + "ab".repeat(32);
  const cases = [
    ["vc_anchor::anchor_batch (lô rỗng)", "vc_anchor::anchor_batch", [h32, "4", []], 3011],
    ["vc_anchor::anchor_batch (chỉ số không tăng nghiêm ngặt)", "vc_anchor::anchor_batch", [h32, "4", ["5", "5"]], 3011],
    ["vc_anchor::reissue (gốc 31 byte)", "vc_anchor::reissue", ["0x" + "ab".repeat(31), "4", "1", SENDER, "0"], 4001],
    ["vc_anchor::admin_revoke_root (gốc chưa neo)", "vc_anchor::admin_revoke_root", [h32, bytesArg("xem xet")], 3018],
    ["status_list::revoke (issuer chưa có danh sách)", "status_list::revoke", [SENDER, ["0"], bytesArg("xem xet")], 3022],
    ["status_list::suspend (issuer chưa có danh sách)", "status_list::suspend", [SENDER, ["0"], bytesArg("xem xet")], 3022],
    ["status_list::reinstate (issuer chưa có danh sách)", "status_list::reinstate", [SENDER, ["0"], bytesArg("xem xet")], 3022],
  ];
  for (const [name, fn, args, want] of cases) {
    const { vm, code } = await simulate(fn, args);
    check(`${name} → abort ${want}, có câu dịch`, code === want && uiCodes.includes(code), `${vm} → ${code}`);
  }
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS` +
  (failed.length ? `  — ${failed.length} FAIL:\n  ${failed.map((f) => f.name).join("\n  ")}` : ""));
process.exit(failed.length ? 1 : 0);
