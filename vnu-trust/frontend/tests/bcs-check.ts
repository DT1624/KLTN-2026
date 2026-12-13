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
import { ENTRY_PARAMS, signingMessage, hexToBytes, type EntryTx } from "../src/lib/bcs";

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
for (const [fn, kinds] of Object.entries(ENTRY_PARAMS)) {
  const want = fromMove[fn];
  check(`${fn} khớp mã Move`, !!want && want.join(",") === kinds.join(","), want ? want.join(",") : "không có trong mã Move");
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
    // Goi v2 (contracts-v2): vector<u64> chi so + goc Merkle 32 byte. CHI chay duoc khi goi v2 DA publish
    // (fullnode can tim module de ma hoa); truoc do encode_submission tra loi loi -> FAIL la dung.
    ["vc_anchor::anchor_batch", [h32, "4", ["0", "7", "131071"]]],
    ["vc_anchor::reissue", [h32, "4", "9", "0x00000000000000000000000000000000000000000000000000000000000abc", "18446744073709551615"]],
    ["status_list::revoke", ["0x00000000000000000000000000000000000000000000000000000000000abc", ["3"], "0x" + Buffer.from("Lý do có dấu").toString("hex")]],
    ["status_list::suspend", [sender, ["0", "1"], "0x"]],
    ["status_list::reinstate", [sender, ["5"], "0x" + Buffer.from("xem xét").toString("hex")]],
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


// Hàm mới (bản *_coded, root_hold, trust_window): chiều ngược lại. Mọi entry của mã Move thuộc nhóm này PHẢI có trong bảng
// (thiếu thì ví từ chối ký); kiểu u8 lấy từ chữ ký Move (nguồn độc lập), không từ bảng.
{
  const wantNew = Object.keys(fromMove).filter((k) => /_coded$/.test(k) || /^(root_hold|trust_window|key_history)::/.test(k));
  const missing = wantNew.filter((k) => !(k in ENTRY_PARAMS));
  check(`mọi entry *_coded / root_hold / trust_window của Move (${wantNew.length}) có trong ENTRY_PARAMS`, wantNew.length >= 16 && missing.length === 0, missing.join(",") || String(wantNew.length));
  const coded = Object.entries(fromMove).filter(([k]) => /_coded$/.test(k));
  check("mọi hàm *_coded của Move nhận tham số cuối là u8 (mã lý do)", coded.length === 11 && coded.every(([, v]) => v[v.length - 1] === "u8"), `${coded.length} hàm`);
}

console.log("\n=== u8 (mã lý do) ===");
{
  const A = "0x" + "00".repeat(31) + "ab";
  const mk = (v: unknown): EntryTx => ({
    sender: A, sequence_number: "1", max_gas_amount: "2000", gas_unit_price: "100", expiration_timestamp_secs: "1893456000",
    payload: { function: `${CONTRACT}::authority::revoke_admin_coded`, type_arguments: [], arguments: [A, v] },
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
}

let threw = false;
try { hexToBytes("0xzz"); } catch { threw = true; }
check("hexToBytes từ chối ký tự không phải hex", threw);

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS  — ${failed.length ? failed.length + " FAIL" : "ví tự dựng đúng thông điệp ký"}`);
process.exit(failed.length ? 1 : 0);
