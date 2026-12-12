// Công cụ của scripts/localnet.sh: tạo ví mới và thử đổi khoá THẬT trên chuỗi giả lập.
//
//   node scripts/lib/localnet.mjs new-account    <node>/v1 <thư mục>   sinh ví, cấp gas, ghi root.key + root.address
//   node scripts/lib/localnet.mjs check-rotation <node>/v1 <thư mục>   đăng ký DID, đổi khoá, đối chiếu
//
// Chỉ chạy với nút trên máy. Gas lấy từ tài khoản tạo sẵn của chuỗi giả lập (mint.key trong thư mục nút).
import { createRequire } from "node:module";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const req = createRequire(fileURLToPath(new URL("../../frontend/package.json", import.meta.url)));
const { ed25519 } = req("@noble/curves/ed25519");
const { sha3_256 } = req("@noble/hashes/sha3");

const [cmd, NODE, DIR] = process.argv.slice(2);
if (!/^http:\/\/127\.0\.0\.1:\d+\/v1$/.test(NODE ?? "") || !DIR) {
  console.error("Cần: new-account|check-rotation http://127.0.0.1:<cổng>/v1 <thư mục>");
  process.exit(2);
}

const hex = (b) => "0x" + Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const authKey = (pub) => hex(sha3_256(Uint8Array.from([...pub, 0])));

const keyOf = (priv) => ({ priv, pub: ed25519.getPublicKey(priv) });
const newKey = () => keyOf(ed25519.utils.randomPrivateKey());

async function call(path, body) {
  const r = await fetch(NODE + path, body === undefined ? undefined
    : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok) throw Object.assign(new Error(`${r.status} ${j.error_code ?? ""}: ${j.message ?? ""}`), { body: j });
  return j;
}
const view = (fn, args) => call("/view", { function: fn, type_arguments: [], arguments: args });
const seqOf = async (a) => (await call(`/accounts/${a}`)).sequence_number;

/** Ký bằng `key` rồi gửi; `args` nhận được số thứ tự của chính giao dịch này. */
async function send(sender, key, fn, args) {
  const sequence_number = await seqOf(sender);
  const tx = {
    sender, sequence_number, max_gas_amount: "200000", gas_unit_price: "100",
    expiration_timestamp_secs: String(Math.floor(Date.now() / 1000) + 60),
    payload: {
      type: "entry_function_payload", function: fn, type_arguments: [],
      arguments: typeof args === "function" ? args(BigInt(sequence_number)) : args,
    },
  };
  const toSign = unhex(await call("/transactions/encode_submission", tx));
  const { hash } = await call("/transactions", {
    ...tx, signature: { type: "ed25519_signature", public_key: hex(key.pub), signature: hex(ed25519.sign(toSign, key.priv)) },
  });
  for (let i = 0; i < 100; i++) {
    const t = await call(`/transactions/by_hash/${hash}`).catch(() => null);
    if (t && t.type !== "pending_transaction") return t;
    await sleep(200);
  }
  throw new Error("Giao dịch không được xác nhận");
}

/** Cấp gas từ tài khoản core_resources của chuỗi giả lập. */
async function fund(address) {
  const raw = readFileSync(join(DIR, "node", "mint.key"));
  const mint = keyOf(Uint8Array.from(raw.subarray(raw.length - 32))); // BCS: độ dài + 32 byte
  const t = await send("0x" + "a550c18".padStart(64, "0"), mint, "0x1::aptos_account::transfer", [address, "100000000000"]);
  if (!t.success) throw new Error("Cấp gas hỏng: " + t.vm_status);
}

/**
 * Thông điệp hai khoá cùng ký: BCS(TypeInfo{0x1, "account", "RotationProofChallenge"}) ‖ BCS(challenge).
 * Ví (chặng C2) phải dựng đúng chuỗi byte này.
 */
function rotationMessage(seq, address, currentAuth, newPub) {
  const bytes = (b) => [b.length, ...b]; // ULEB128 một byte: mọi độ dài ở đây < 128
  const u64 = new Uint8Array(8);
  new DataView(u64.buffer).setBigUint64(0, seq, true);
  return Uint8Array.from([
    ...unhex("0x" + "1".padStart(64, "0")), ...bytes(Buffer.from("account")), ...bytes(Buffer.from("RotationProofChallenge")),
    ...u64, ...unhex(address), ...unhex(currentAuth), ...bytes(newPub),
  ]);
}

async function newAccount() {
  const k = newKey();
  const address = authKey(k.pub);
  await fund(address);
  writeFileSync(join(DIR, "root.key"), hex(k.priv), { mode: 0o600 });
  writeFileSync(join(DIR, "root.address"), address);
  console.log("Ví publish mới:", address);
}

async function checkRotation() {
  const pkg = readFileSync(join(DIR, "chain.env"), "utf8").match(/^CONTRACT_ADDRESS=(\S+)/m)[1];
  const fn = (f) => `${pkg}::${f}`;
  let failed = 0;
  const check = (name, ok, extra = "") => {
    console.log(`  ${ok ? "ĐẠT " : "HỎNG"} ${name}${extra ? `  ${extra}` : ""}`);
    if (!ok) failed++;
  };
  const [k0, k1, k2] = [newKey(), newKey(), newKey()];
  const a = authKey(k0.pub);
  await fund(a);
  const rotateArgs = (from, to) => (seq) => {
    const m = rotationMessage(seq, a, authKey(from.pub), to.pub);
    return [hex(from.pub), hex(to.pub), hex(ed25519.sign(m, from.priv)), hex(ed25519.sign(m, to.priv))];
  };
  const rotate = (signer, from, to) => send(a, signer, fn("key_history::rotate_key"), rotateArgs(from, to));

  let t = await send(a, k0, fn("did_registry::register_did"),
    [hex(Buffer.from("did:vnu:" + a)), hex(Buffer.from("bafkreicecff3ebjgtmmi2ddmqs4ytrswan44yqhmoctexyozenyzzofcom")), hex(new Uint8Array(32).fill(1))]);
  check("đăng ký DID", t.success, t.vm_status);
  check("chưa đổi khoá: lịch sử rỗng", (await view(fn("key_history::get_key_history"), [a]))[0].length === 0);

  t = await rotate(k0, k0, k1);
  check("đổi khoá lần 1", t.success, `gas=${t.gas_used} ${t.vm_status}`);
  const t1 = Math.floor(Number(t.timestamp) / 1e6);
  check("khoá xác thực trên chuỗi = khoá mới, địa chỉ giữ nguyên", (await call(`/accounts/${a}`)).authentication_key === authKey(k1.pub));
  check("framework ghi OriginatingAddress về địa chỉ cũ",
    (await view("0x1::account::originating_address", [authKey(k1.pub)]).catch((e) => [String(e.message)]))[0]?.vec?.[0] === a);

  const old = await send(a, k0, fn("did_registry::suspend_own_did"), []).then(() => "được nhận", (e) => e.message);
  check("khoá cũ không ký được giao dịch nữa", /INVALID_AUTH_KEY/.test(old), old.slice(0, 90));

  await sleep(2100);
  t = await rotate(k1, k1, k2);
  check("đổi khoá lần 2, ký bằng khoá mới", t.success, `gas=${t.gas_used}`);
  const t2 = Math.floor(Number(t.timestamp) / 1e6);
  const at = async (k, time) => Number((await view(fn("key_history::check_key_at"), [a, hex(k.pub), String(time)]))[0]);
  check("check_key_at theo từng thời điểm",
    (await at(k0, t1 - 1)) === 1 && (await at(k0, t2)) === 0 && (await at(k1, t1)) === 1 && (await at(k1, t2 + 1)) === 0 && (await at(k2, t2)) === 1);
  const found = await view(fn("key_history::find_owner_by_key"), [hex(k2.pub)]);
  check("tìm địa chỉ từ khoá mới", found[0] === true && BigInt(found[1]) === BigInt(a) && found[2] === true);

  t = await rotate(k2, k2, k1);
  check("quay lại khoá cũ bị từ chối (2021)", !t.success && /0x7e5\b/.test(t.vm_status), t.vm_status);
  t = await send(a, k2, fn("did_registry::suspend_own_did"), []);
  check("DID và quyền của địa chỉ vẫn dùng được bằng khoá mới nhất", t.success, t.vm_status);
  console.log(failed ? `${failed} phép HỎNG` : "TẤT CẢ ĐẠT");
  process.exitCode = failed ? 1 : 0;
}

await ({ "new-account": newAccount, "check-rotation": checkRotation }[cmd] ?? (() => { throw new Error("Lệnh lạ: " + cmd); }))();
