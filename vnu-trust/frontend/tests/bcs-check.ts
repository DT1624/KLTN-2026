// Kiểm bộ BCS của ví (src/lib/bcs.ts) — thứ cho phép ví tự kiểm thông điệp fullnode
// trả về trước khi ký (W-01, docs/SECURITY_REVIEW.md).
//
//   ../tests/node_modules/.bin/tsx tests/bcs-check.ts           # chỉ phần tĩnh
//   ../tests/node_modules/.bin/tsx tests/bcs-check.ts --live    # + đối chiếu fullnode thật
//
// Phần tĩnh: bảng kiểu tham số khớp mã Move (thêm/đổi hàm entry mà quên cập nhật
// bảng thì ví từ chối ký — đỏ ở đây trước khi người dùng gặp).
// Phần --live: chỉ gọi /transactions/encode_submission (fullnode MÃ HOÁ hộ, không
// gửi, không ghi gì lên chuỗi) rồi so từng byte với bản ví tự dựng.
import { readFileSync, readdirSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519";
import { ENTRY_PARAMS, signingMessage, hexToBytes, encodeMultisigInnerPayload, decodeMultisigPayload, normalizeAddress, type EntryTx, type MultisigTx } from "../src/lib/bcs";

const ROOT = new URL("../../", import.meta.url);
const env = readFileSync(new URL("chain.env", ROOT), "utf8");
const CONTRACT = process.env.CONTRACT_ADDRESS || env.match(/^CONTRACT_ADDRESS=(\S+)/m)![1]; // ghi de de thu goi o dia chi khac
const FULLNODE = env.match(/^CHAIN_FULLNODE=(\S+)/m)![1].replace(/\/$/, "");
const CHAIN_ID = Number(env.match(/^CHAIN_ID=(\d+)/m)![1]);
const rows: { name: string; ok: boolean }[] = [];
const check = (name: string, ok: boolean, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  → " + detail : ""}`);
};
const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");

console.log("\n=== Bảng kiểu tham số ↔ mã Move ===");
const srcDir = new URL("contracts-v2/sources/", ROOT);
const fromMove: Record<string, string[]> = {};
for (const f of readdirSync(srcDir).filter((x) => x.endsWith(".move"))) {
  const src = readFileSync(new URL(f, srcDir), "utf8");
  const mod = src.match(/module\s+\w+::(\w+)/)![1];
  for (const m of src.matchAll(/public entry fun (\w+)\s*\(([\s\S]*?)\)/g)) {
    const params = m[2].split(",").map((p) => p.trim()).filter(Boolean).map((p) => p.split(":")[1].trim());
    fromMove[`${mod}::${m[1]}`] = params
      .filter((t) => t !== "&signer")
      .map((t) => (t === "address" ? "address" : t === "u64" ? "u64" : t === "vector<u8>" ? "bytes"
        : t === "vector<u64>" ? "u64s" : t === "u8" ? "u8" : `?${t}`));
  }
}
// Hàm của framework (0x1::multisig_account) không có trong contracts-v2: nguồn độc lập là mã Aptos framework đã tải về (~/.move);
// không có tệp đó thì dùng chữ ký chép tay từ framework (create_transaction(owner, multisig_account: address, payload: vector<u8>),
// approve/reject_transaction(owner, multisig_account: address, sequence_number: u64)).
const FRAMEWORK: Record<string, string[]> = {
  "multisig_account::create_transaction": ["address", "bytes"],
  "multisig_account::approve_transaction": ["address", "u64"],
  "multisig_account::reject_transaction": ["address", "u64"],
  // execute_rejected_transaction(owner: &signer, multisig_account: address): gỡ đề xuất ĐẦU HÀNG đã đủ phiếu chống (145.55).
  "multisig_account::execute_rejected_transaction": ["address"],
};
const fwPath = `${process.env.HOME}/.move/https___github_com_aptos-labs_aptos-framework_git_mainnet/aptos-framework/sources/multisig_account.move`;
let fwFromSource = false;
try {
  const fw = readFileSync(fwPath, "utf8");
  for (const name of ["create_transaction", "approve_transaction", "reject_transaction", "execute_rejected_transaction"]) {
    const m = new RegExp(`public entry fun ${name}\\s*\\(([\\s\\S]*?)\\)\\s*acquires`).exec(fw);
    if (!m) throw new Error(name);
    const kinds = m[1]!.split(",").map((p) => p.trim()).filter(Boolean).map((p) => p.split(":")[1]!.trim())
      .filter((t) => t !== "&signer").map((t) => (t === "address" ? "address" : t === "u64" ? "u64" : t === "vector<u8>" ? "bytes" : `?${t}`));
    FRAMEWORK[`multisig_account::${name}`] = kinds;
  }
  fwFromSource = true;
} catch { /* dùng bản chép tay */ }
console.log(`  (chữ ký framework lấy từ ${fwFromSource ? "mã nguồn Aptos framework" : "bản chép tay"})`);
{
  // Chiều ngược của bảng framework: hàm đa chữ ký nào đã khai ở đây thì ví PHẢI biết kiểu tham số (không thì từ chối ký/giải mã hàm đó).
  const lost = Object.keys(FRAMEWORK).filter((k) => !(k in ENTRY_PARAMS));
  check(`mọi hàm framework đã khai (${Object.keys(FRAMEWORK).length}, gồm execute_rejected_transaction) có trong ENTRY_PARAMS`, lost.length === 0 && "multisig_account::execute_rejected_transaction" in FRAMEWORK, lost.join(","));
}
for (const [fn, kinds] of Object.entries(ENTRY_PARAMS)) {
  const want = fn.startsWith("multisig_account::") ? FRAMEWORK[fn] : fromMove[fn];
  check(`${fn} khớp mã ${fn.startsWith("multisig_account::") ? "framework" : "Move"}`, !!want && want.join(",") === kinds.join(","), want ? `${want.join(",")} vs bảng ${kinds.join(",")}` : "không có trong mã nguồn");
}
{
  // Chiều ngược (v3): MỌI entry của hợp đồng đều có trong bảng, không thì ví từ chối ký hàm đó.
  const missing = Object.keys(fromMove).filter((k) => !(k in ENTRY_PARAMS));
  check(`mọi entry của hợp đồng v3 (${Object.keys(fromMove).length}) có trong ENTRY_PARAMS`, Object.keys(fromMove).length >= 34 && missing.length === 0, missing.join(",") || String(Object.keys(fromMove).length));
  const coded = Object.keys(ENTRY_PARAMS).filter((k) => /_coded$/.test(k));
  check("ENTRY_PARAMS không còn hàm *_coded (v3: mã lý do là tham số cuối của hàm thường)", coded.length === 0, coded.join(","));
  const reasonFns = ["authority::suspend_admin", "authority::revoke_admin", "authority::revoke_issuer", "status_list::revoke_one", "status_list::revoke_many", "vc_anchor::revoke_root"];
  check("v3: hàm đổi trạng thái nhận mã lý do u8 ở cuối (theo mã Move)", reasonFns.every((f) => fromMove[f]?.[fromMove[f]!.length - 1] === "u8"), reasonFns.map((f) => `${f}=${fromMove[f]?.join(",")}`).join(" "));
}

if (process.argv.includes("--live")) {
  console.log("\n=== Đối chiếu từng byte với encode_submission của fullnode thật (không gửi giao dịch) ===");
  const sender = CONTRACT; // địa chỉ công khai, chỉ dùng để dựng thông điệp
  const h32 = "0x" + "ab".repeat(32);
  const cid = "0x" + Buffer.from("bafkreiabcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqr").toString("hex"); // register_did van nhan cid
  const cases: [string, unknown[]][] = [
    ["did_registry::register_did", ["0x" + Buffer.from(`did:vnu:${sender}`).toString("hex"), cid, h32]],
    ["authority::approve_issuer", ["0x00000000000000000000000000000000000000000000000000000000000abc", "63", "0x", "0x", "0"]],
    ["authority::accept_root", []],
    // v3: anchor_batch(root, vc_type, start, count), status_list::*_one(issuer, index, reason u8), *_many(issuer, vector<u64>, reason u8).
    // CHI chay duoc khi goi v3 DA publish (fullnode can tim module de ma hoa); chua publish => encode_submission loi => FAIL la dung.
    ["vc_anchor::anchor_batch", [h32, "4", "0", "1024"]],
    ["vc_anchor::reissue", [h32, "4", "9", "0x00000000000000000000000000000000000000000000000000000000000abc", "18446744073709551615"]],
    ["status_list::revoke_one", ["0x00000000000000000000000000000000000000000000000000000000000abc", "3", 4]],
    ["status_list::suspend_many", [sender, ["0", "1"], 0]],
    ["status_list::reinstate_one", [sender, "5", 7]],
  ];
  for (const [fn, args] of cases) {
    const tx: EntryTx = {
      sender, sequence_number: "7", max_gas_amount: "200000", gas_unit_price: "100",
      expiration_timestamp_secs: "1893456000",
      payload: { function: `${CONTRACT}::${fn}`, type_arguments: [], arguments: args },
    };
    const r = await fetch(`${FULLNODE}/transactions/encode_submission`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...tx, payload: { type: "entry_function_payload", ...tx.payload } }),
    });
    const node = r.ok ? String(await r.json()) : `HTTP ${r.status}`;
    const mine = hex(signingMessage(tx, CHAIN_ID));
    check(`${fn}: ví tự dựng = fullnode`, node.toLowerCase() === mine, node === mine ? `${(mine.length - 2) / 2} byte` : `fullnode ${node.slice(0, 40)}…`);
  }
  // Fullnode ác ý: trả thông điệp của hàm khác — ví phải thấy lệch.
  const honest: EntryTx = {
    sender, sequence_number: "7", max_gas_amount: "200000", gas_unit_price: "100", expiration_timestamp_secs: "1893456000",
    payload: { function: `${CONTRACT}::authority::grant_admin`, type_arguments: [], arguments: [sender] },
  };
  const evil = { ...honest, payload: { ...honest.payload, function: `${CONTRACT}::authority::propose_root` } };
  check("thông điệp của hàm khác (propose_root thay grant_admin) bị phát hiện",
    hex(signingMessage(honest, CHAIN_ID)) !== hex(signingMessage(evil, CHAIN_ID)));
}


// Mọi entry root_hold / trust_window / key_history của Move có trong bảng (đã gộp ở phép "mọi entry"); kiểu u8 lấy từ chữ ký Move.
console.log("\n=== u8 (mã lý do), hàm thường v3 ===");
{
  const A = "0x" + "00".repeat(31) + "ab";
  const mk = (v: unknown): EntryTx => ({
    sender: A, sequence_number: "1", max_gas_amount: "2000", gas_unit_price: "100", expiration_timestamp_secs: "1893456000",
    payload: { function: `${CONTRACT}::authority::revoke_admin`, type_arguments: [], arguments: [A, v] },
  });
  const m0 = signingMessage(mk(0), 250), m255 = signingMessage(mk(255), 250), m8 = signingMessage(mk(8), 250), m0s = signingMessage(mk("0"), 250);
  const diff = [...m0].map((b, i) => (b !== m255[i] ? i : -1)).filter((i) => i >= 0);
  check("u8: 0 và 255 mã hoá cùng độ dài, khác đúng 1 byte (0x00 vs 0xff)", m0.length === m255.length && diff.length === 1 && m0[diff[0]!] === 0 && m255[diff[0]!] === 255, JSON.stringify(diff));
  check("u8: byte đứng trước là độ dài 0x01 (tham số 1 byte bọc uleb)", diff.length === 1 && m0[diff[0]! - 1] === 1);
  check("u8: 8 mã hoá thành byte 0x08 tại đúng vị trí đó", diff.length === 1 && m8[diff[0]!] === 8);
  check('u8: chuỗi "0" cho kết quả như số 0', hex(m0) === hex(m0s));
  for (const bad of [256, -1, 1.5, "abc", NaN, 1e3]) {
    let msg = "";
    try { signingMessage(mk(bad), 250); } catch (e) { msg = (e as Error).message; }
    check(`u8: ${String(bad)} bị từ chối với thông điệp "ngoài khoảng"`, /u8 ngoài khoảng/.test(msg), msg || "không ném");
  }
  // Hàm *_coded đã bỏ: ví không còn biết nó, từ chối ký (không rơi lặng lẽ).
  let msg = "";
  try { signingMessage({ ...mk(1), payload: { function: `${CONTRACT}::authority::revoke_admin_coded`, type_arguments: [], arguments: [A, 1] } }, 250); } catch (e) { msg = (e as Error).message; }
  check("hàm *_coded (đã bỏ ở v3) bị từ chối: 'không biết kiểu tham số'", /không biết kiểu tham số/.test(msg), msg || "không ném");
}

// ---------- Đa chữ ký (P3b): đối chiếu với giao dịch THẬT đã chạy trên chuỗi cục bộ (tests/fixtures/multisig) ----------
console.log("\n=== Đa chữ ký: so byte với fixture thật ===");
{
  const FX = new URL("tests/fixtures/multisig/", ROOT);
  const load = (n: string) => JSON.parse(readFileSync(new URL(n, FX), "utf8"));
  const LOCAL_CHAIN = 4; // chuỗi cục bộ lúc ghi fixture (byte cuối của response_hex)
  const f30 = load("30-encode-submission-multisig-with-payload.json");
  const mine30 = hex(signingMessage(f30.request as MultisigTx, LOCAL_CHAIN));
  check("30: signingMessage(MultisigTx có payload) == response_hex của encode_submission thật (từng byte)", mine30 === f30.response_hex, `ví ${mine30.slice(0, 60)}… vs ${String(f30.response_hex).slice(0, 60)}…`);
  const f04b = load("04b-execute-encode-submission-no-payload.json");
  let msg = "";
  try { signingMessage(f04b.request as MultisigTx, LOCAL_CHAIN); } catch (e) { msg = (e as Error).message; }
  check("04b: thực thi KHÔNG kèm payload (fullnode vẫn mã hoá được) ⇒ ví từ chối ký", /phải kèm transaction_payload/.test(msg), msg || "không ném");
  // Chữ ký thật trong fixture: chính giao dịch đã được chuỗi chấp nhận, nên ed25519.verify(chữ ký, signingMessage, khoá) phải đạt.
  const sigOk = (name: string, build: (f: any) => EntryTx | MultisigTx) => {
    const f = load(name);
    const m = signingMessage(build(f), LOCAL_CHAIN);
    check(`${name.slice(0, 2)}: signingMessage khớp chữ ký thật đã được chuỗi chấp nhận (${f.payload.type === "multisig_payload" ? "multisig" : "giao dịch thường"})`,
      ed25519.verify(hexToBytes(f.signature.signature), m, hexToBytes(f.signature.public_key)));
  };
  const base = (f: any) => ({ sender: f.sender, sequence_number: f.sequence_number, max_gas_amount: f.max_gas_amount, gas_unit_price: f.gas_unit_price, expiration_timestamp_secs: f.expiration_timestamp_secs });
  const plain = (f: any): EntryTx => ({ ...base(f), payload: { function: f.payload.function, type_arguments: f.payload.type_arguments, arguments: f.payload.arguments } });
  sigOk("01-create-transaction-accept-root.json", plain);
  sigOk("03-approve-transaction.json", plain);
  sigOk("10-create-transaction-grant-admin-no-did.json", plain);
  sigOk("31-execute-with-explicit-payload.json", (f) => ({ ...base(f), payload: { type: "multisig_payload", multisig_address: f.payload.multisig_address, transaction_payload: f.payload.transaction_payload } }));
  // Sai một byte ⇒ chữ ký thật không còn khớp (phép trên không phải luôn đạt).
  { const f = load("03-approve-transaction.json"); const m = signingMessage({ ...plain(f), sequence_number: "9" }, LOCAL_CHAIN);
    check("03: đổi sequence_number ⇒ chữ ký thật KHÔNG còn khớp (phép kiểm có phân biệt)", !ed25519.verify(hexToBytes(f.signature.signature), m, hexToBytes(f.signature.public_key))); }

  // encodeMultisigInnerPayload == payload thật trong hàng chờ (fixture 02) và trong giao dịch tạo (01, 10)
  const pending = load("02-view-pending-transactions.json")[0][0].payload.vec[0] as string;
  const CF = "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01";
  check("02: encodeMultisigInnerPayload(accept_root) == payload trong view get_pending_transactions", encodeMultisigInnerPayload(`${CF}::authority::accept_root`, []) === pending, encodeMultisigInnerPayload(`${CF}::authority::accept_root`, []));
  const f01 = load("01-create-transaction-accept-root.json");
  check("01: cũng bằng đối số payload của giao dịch create_transaction đã chạy", encodeMultisigInnerPayload(`${CF}::authority::accept_root`, []) === f01.payload.arguments[1]);
  const f10 = load("10-create-transaction-grant-admin-no-did.json");
  check("10: grant_admin(địa chỉ) == đối số payload của create_transaction thật",
    encodeMultisigInnerPayload(`${CF}::authority::grant_admin`, ["0x5d93e26644fffbe567e19d6f10967844338947d516184bcc4b39517a3f70bd16"]) === f10.payload.arguments[1]);

  console.log("\n=== decodeMultisigPayload: đối xứng và từ chối ===");
  const d02 = decodeMultisigPayload(pending);
  check("02: giải payload thật ⇒ authority::accept_root, không đối số", d02.fn === `${CF}::authority::accept_root` && d02.args.length === 0, JSON.stringify(d02));
  const A1 = "0x" + "00".repeat(30) + "12ab", H32 = "0x" + "ab".repeat(32), CID = "0x" + Buffer.from("bafkreiabc").toString("hex");
  const sym: [string, unknown[], unknown[]][] = [
    ["authority::grant_admin", [A1], [normalizeAddress(A1)]],
    ["authority::approve_issuer", [A1, "63", CID, H32, "18446744073709551615"], [normalizeAddress(A1), "63", CID, H32, "18446744073709551615"]],
    ["authority::suspend_admin", [A1, 8], [normalizeAddress(A1), 8]],
    ["status_list::revoke_many", [A1, ["0", "7", "1023", "18446744073709551615"], 3], [normalizeAddress(A1), ["0", "7", "1023", "18446744073709551615"], 3]],
    ["status_list::suspend_many", [A1, [], 0], [normalizeAddress(A1), [], 0]],
    ["vc_anchor::anchor_batch", [H32, "4", "1024", "1024"], [H32, "4", "1024", "1024"]],
    ["vc_anchor::revoke_root", [H32, 255], [H32, 255]],
    ["trust_window::add_window", [A1, "0", "9", 2], [normalizeAddress(A1), "0", "9", 2]],
    ["key_history::rotate_key", ["0x01", "0x", H32, "0x" + "00".repeat(200)], ["0x01", "0x", H32, "0x" + "00".repeat(200)]],
  ];
  for (const [fn, args, want] of sym) {
    const enc = encodeMultisigInnerPayload(`${CF}::${fn}`, args);
    let got: { fn: string; args: unknown[] } | null = null, err = "";
    try { got = decodeMultisigPayload(enc); } catch (e) { err = (e as Error).message; }
    check(`đối xứng ${fn}: encode rồi decode ra đúng hàm và đối số`, !!got && got.fn === `${CF}::${fn}` && JSON.stringify(got.args) === JSON.stringify(want), err || JSON.stringify(got));
  }
  // địa chỉ framework 0x1 giải về dạng rút gọn
  { const enc = encodeMultisigInnerPayload("0x1::multisig_account::approve_transaction", [A1, "5"]); const g = decodeMultisigPayload(enc);
    check("đối xứng multisig_account::approve_transaction ở 0x1: fn = 0x1::…", g.fn === "0x1::multisig_account::approve_transaction" && g.args[1] === "5", JSON.stringify(g)); }

  const valid = encodeMultisigInnerPayload(`${CF}::authority::grant_admin`, [A1]); // 00 ‖ addr ‖ ... ‖ 01 ‖ 20 ‖ 32 byte
  const bytesOf = (h: string) => Buffer.from(h.slice(2), "hex");
  const toH = (b: Buffer | number[]) => "0x" + Buffer.from(b).toString("hex");
  const str = (t: string) => [t.length, ...Buffer.from(t)];
  const rejects = (name: string, h: string, re: RegExp) => {
    let m = "";
    try { decodeMultisigPayload(h); } catch (e) { m = (e as Error).message; }
    check(`decode từ chối: ${name}`, /không nhận diện được/.test(m) && re.test(m), m || "không ném");
  };
  rejects("hàm lạ (authority::transfer_all)", toH([0, ...bytesOf(CF), ...str("authority"), ...str("transfer_all"), 0, 0]), /lạ/);
  rejects("module lạ", toH([0, ...bytesOf(CF), ...str("evil"), ...str("grant_admin"), 0, 0]), /lạ/);
  rejects("cụt (mất byte cuối)", toH(bytesOf(valid).subarray(0, -1)), /cụt|sai độ dài/);
  rejects("cụt (chỉ byte đầu)", "0x00", /cụt/);
  rejects("rỗng", "0x", /cụt/);
  rejects("thừa byte", toH([...bytesOf(valid), 0]), /thừa byte/);
  rejects("byte đầu 01 (không phải EntryFunction)", toH([1, ...bytesOf(valid).subarray(1)]), /không phải EntryFunction/);
  rejects("byte đầu 02 (Script/biến thể lạ)", toH([2, ...bytesOf(valid).subarray(1)]), /không phải EntryFunction/);
  rejects("không phải hex", "0xzz", /không phải hex/);
  rejects("có tham số kiểu (type arg = 1)", toH([0, ...bytesOf(CF), ...str("authority"), ...str("accept_root"), 1, 0]), /tham số kiểu/);
  rejects("sai số đối số (accept_root khai 1 đối số)", toH([0, ...bytesOf(CF), ...str("authority"), ...str("accept_root"), 0, 1, 1, 0]), /số đối số lệch/);
  rejects("sai số đối số (grant_admin khai 2 đối số)", toH([0, ...bytesOf(CF), ...str("authority"), ...str("grant_admin"), 0, 2, 32, ...bytesOf(A1), 32, ...bytesOf(A1)]), /số đối số lệch/);
  rejects("địa chỉ sai độ dài (31 byte)", toH([0, ...bytesOf(CF), ...str("authority"), ...str("grant_admin"), 0, 1, 31, ...new Array(31).fill(1)]), /địa chỉ sai độ dài/);
  rejects("u64 sai độ dài (4 byte)", toH([0, ...bytesOf(CF), ...str("authority"), ...str("renew_issuer"), 0, 2, 32, ...bytesOf(A1), 4, 1, 2, 3, 4]), /u64 sai độ dài/);
  rejects("tên module không phải UTF-8", toH([0, ...bytesOf(CF), 2, 0xff, 0xfe, ...str("x"), 0, 0]), /không nhận diện được \(tên không phải UTF-8\)/);
  rejects("tên hàm không phải UTF-8", toH([0, ...bytesOf(CF), ...str("authority"), 2, 0xc3, 0x28, 0, 0]), /không nhận diện được \(tên không phải UTF-8\)/);
  rejects("tên module UTF-8 cắt dở (byte đầu của ký tự 2 byte)", toH([0, ...bytesOf(CF), 1, 0xc3, ...str("x"), 0, 0]), /tên không phải UTF-8/);
  rejects("tên ASCII hợp lệ nhưng hàm lạ bị từ chối bằng câu khác (không nhầm với lỗi UTF-8)", toH([0, ...bytesOf(CF), ...str("authority"), ...str("ham_la"), 0, 0]), /hàm authority::ham_la lạ/);

  console.log("\n=== signingMessage: thiếu payload, multisig_account ở địa chỉ lạ, giao dịch thường ===");
  const fx31 = load("31-execute-with-explicit-payload.json");
  const ms = (tp: unknown): MultisigTx => ({ ...base(fx31), payload: { type: "multisig_payload", multisig_address: fx31.payload.multisig_address, transaction_payload: tp as never } });
  for (const [label, tp] of [["undefined", undefined], ["null", null]] as const) {
    let m = ""; try { signingMessage(ms(tp), LOCAL_CHAIN); } catch (e) { m = (e as Error).message; }
    check(`MultisigTx thiếu transaction_payload (${label}) ⇒ ném, không ký`, /phải kèm transaction_payload/.test(m), m || "không ném");
  }
  for (const [label, fnName] of [["tạo ở gói vnu", `${CF}::multisig_account::create_transaction`], ["ở 0x2", "0x2::multisig_account::approve_transaction"]] as const) {
    let m = "";
    try { signingMessage({ ...base(fx31), payload: { function: fnName, type_arguments: [], arguments: ["0x1", fnName.endsWith("create_transaction") ? "0x00" : "1"] } }, LOCAL_CHAIN); } catch (e) { m = (e as Error).message; }
    check(`multisig_account ${label} (địa chỉ ≠ 0x1) ⇒ ném 'chỉ hợp lệ ở địa chỉ 0x1'`, /chỉ hợp lệ ở địa chỉ 0x1/.test(m), m || "không ném");
    let m2 = ""; try { encodeMultisigInnerPayload(fnName, ["0x1", "1"]); } catch (e) { m2 = (e as Error).message; }
    check(`encodeMultisigInnerPayload cũng từ chối multisig_account ${label}`, /chỉ hợp lệ ở địa chỉ 0x1/.test(m2), m2 || "không ném");
  }
  // Hồi quy: giao dịch thường vẫn là biến thể 02 ‖ EntryFunction (không lẫn 03).
  { const f = load("03-approve-transaction.json"); const m = signingMessage(plain(f), LOCAL_CHAIN);
    const hdr = 32 + 32 + 8; // tiền tố băm + sender + sequence
    check("hồi quy: giao dịch thường mã hoá biến thể 02 sau sender+sequence", m[hdr] === 2, `byte = ${m[hdr]}`);
    const mm = signingMessage(f30ReqMs(), LOCAL_CHAIN);
    check("multisig mã hoá biến thể 03, rồi địa chỉ, 01 (Some), 00 (EntryFunction)", mm[hdr] === 3 && mm[hdr + 33] === 1 && mm[hdr + 34] === 0, `${mm[hdr]},${mm[hdr + 33]},${mm[hdr + 34]}`); }
  function f30ReqMs(): MultisigTx { return f30.request as MultisigTx; }
  // normalizeAddress
  check("normalizeAddress: 0x1 ⇒ 0x + 63 số 0 + 1", normalizeAddress("0x1") === "0x" + "0".repeat(63) + "1");
  check("normalizeAddress: chữ hoa và 63 hex được chuẩn về 64 hex thường", normalizeAddress("0xABC") === "0x" + "0".repeat(61) + "abc");
}

let threw = false;
try { hexToBytes("0xzz"); } catch { threw = true; }
check("hexToBytes từ chối ký tự không phải hex", threw);

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS  — ${failed.length ? failed.length + " FAIL" : "ví tự dựng đúng thông điệp ký"}`);
process.exit(failed.length ? 1 : 0);
