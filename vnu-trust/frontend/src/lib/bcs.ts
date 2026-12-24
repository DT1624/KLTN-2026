/**
 * BCS hoá RawTransaction cho lời gọi hàm entry — đủ để VÍ TỰ KIỂM thông điệp
 * mà fullnode trả về từ /transactions/encode_submission trước khi ký (W-01).
 *
 * Vì sao cần: trước đây ví ký nguyên chuỗi byte fullnode đưa. Một fullnode ác ý
 * (hay bị chiếm, hay VITE_CHAIN_FULLNODE trỏ nhầm) trả thông điệp của một giao
 * dịch KHÁC — propose_root(kẻ tấn công), chuyển token… — là ví ký mù rồi kẻ đó
 * tự gửi bằng chữ ký vừa lấy. Đối chiếu với /simulate không cứu được vì cùng
 * một node nói dối được ở cả hai đường. Tự dựng lại byte thì cứu được.
 *
 * Không dùng Aptos SDK (quyết định #4): một hàm entry chỉ cần ba kiểu tham số.
 */
import { sha3_256 } from "@noble/hashes/sha3";

/** "u64s" = vector<u64> (thao tác `_many`); "u8" = mã lý do. */
export type MoveParam = "address" | "u64" | "bytes" | "u64s" | "u8";

/**
 * Kiểu tham số (bỏ signer) của mọi hàm entry mà giao diện gọi, theo mã Move.
 * `frontend/tests/bcs-check.ts` đối chiếu bảng này với contracts-v2/sources.
 */
export const ENTRY_PARAMS: Record<string, MoveParam[]> = {
  "did_registry::register_did": ["bytes", "bytes", "bytes"],
  "did_registry::update_did_document": ["bytes", "bytes", "u64"],
  "did_registry::suspend_own_did": [],
  "did_registry::reactivate_own_did": [],
  "authority::propose_root": ["address"],
  "authority::accept_root": [],
  "authority::cancel_root_transfer": [],
  "authority::grant_admin": ["address"],
  // v3: mọi hàm đổi trạng thái kết thúc bằng mã lý do u8 (0..8).
  "authority::suspend_admin": ["address", "u8"],
  "authority::reactivate_admin": ["address", "u8"],
  "authority::revoke_admin": ["address", "u8"],
  "authority::approve_issuer": ["address", "u64", "bytes", "bytes", "u64"],
  "authority::suspend_issuer": ["address", "u8"],
  "authority::reactivate_issuer": ["address", "u8"],
  "authority::revoke_issuer": ["address", "u8"],
  "authority::renew_issuer": ["address", "u64"],
  "authority::suspend_did": ["address", "u8"],
  "authority::reactivate_did": ["address", "u8"],
  "authority::revoke_did": ["address", "u8"],
  // v3: neo gốc Merkle (root, vc_type, start, count) / cấp lại (new_root, vc_type, start, old_issuer, old_index) và đổi trạng thái theo chỉ số.
  "vc_anchor::anchor_batch": ["bytes", "u64", "u64", "u64"],
  "vc_anchor::reissue": ["bytes", "u64", "u64", "address", "u64"],
  "vc_anchor::revoke_root": ["bytes", "u8"],
  "status_list::revoke_one": ["address", "u64", "u8"],
  "status_list::suspend_one": ["address", "u64", "u8"],
  "status_list::reinstate_one": ["address", "u64", "u8"],
  "status_list::revoke_many": ["address", "u64s", "u8"],
  "status_list::suspend_many": ["address", "u64s", "u8"],
  "status_list::reinstate_many": ["address", "u64s", "u8"],
  "root_hold::suspend_root": ["bytes", "u8"],
  "root_hold::reinstate_root": ["bytes"],
  "trust_window::add_window": ["address", "u64", "u64", "u8"],
  "trust_window::close_window": ["address", "u64", "u64"],
  "trust_window::link_successor": ["address", "address"],
  "key_history::rotate_key": ["bytes", "bytes", "bytes", "bytes"],
  // Đa chữ ký (framework 0x1): create_transaction(multisig, payload = BCS MultisigTransactionPayload), bỏ phiếu theo số thứ tự giao dịch.
  // Chỉ nhận khi địa chỉ module là 0x1 (kiểm ở entryFunctionBytes).
  "multisig_account::create_transaction": ["address", "bytes"],
  "multisig_account::approve_transaction": ["address", "u64"],
  "multisig_account::reject_transaction": ["address", "u64"],
  // Gỡ đề xuất ĐẦU HÀNG đã đủ phiếu chống (framework: execute_rejected_transaction(owner, multisig_account)); không đi qua `via`.
  "multisig_account::execute_rejected_transaction": ["address"],
};

/** Hex nghiêm ngặt: độ dài chẵn, chỉ ký tự hex — không lặng lẽ biến ký tự lạ thành 0. */
export function hexToBytes(h: string): Uint8Array {
  const c = h.replace(/^0x/i, "");
  if (c.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(c)) throw new Error(`Chuỗi hex không hợp lệ: ${h.slice(0, 20)}…`);
  const out = new Uint8Array(c.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(c.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function uleb(n: number): number[] {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}
function u64(v: string | number | bigint): number[] {
  let x = BigInt(v);
  if (x < 0n || x >= 1n << 64n) throw new Error(`u64 ngoài khoảng: ${v}`);
  const out: number[] = [];
  for (let i = 0; i < 8; i++) { out.push(Number(x & 0xffn)); x >>= 8n; }
  return out;
}
function address(a: string): number[] {
  const c = a.replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{1,64}$/.test(c)) throw new Error(`Địa chỉ không hợp lệ: ${a}`);
  return Array.from(hexToBytes(c.padStart(64, "0")));
}
const str = (s: string) => { const b = new TextEncoder().encode(s); return [...uleb(b.length), ...b]; };

function u64s(v: unknown): number[] {
  if (!Array.isArray(v)) throw new Error("vector<u64> phải là mảng");
  return [...uleb(v.length), ...v.flatMap((x) => u64(String(x)))];
}

function u8(v: unknown): number[] {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0 || n > 255) throw new Error(`u8 ngoài khoảng: ${String(v)}`);
  return [n];
}

function arg(kind: MoveParam, v: unknown): number[] {
  const inner = kind === "address" ? address(String(v))
    : kind === "u64" ? u64(String(v))
      : kind === "u8" ? u8(v)
        : kind === "u64s" ? u64s(v)
        : (() => { const b = hexToBytes(String(v)); return [...uleb(b.length), ...b]; })();
  return [...uleb(inner.length), ...inner];
}

interface EntryCall { function: string; type_arguments: string[]; arguments: unknown[] }

export interface EntryTx {
  sender: string;
  sequence_number: string;
  max_gas_amount: string;
  gas_unit_price: string;
  expiration_timestamp_secs: string;
  payload: EntryCall;
}

/** Giao dịch gửi qua tài khoản đa chữ ký, đúng dạng JSON fullnode nhận (`multisig_payload`). */
export interface MultisigTx extends Omit<EntryTx, "payload"> {
  payload: {
    type: "multisig_payload";
    multisig_address: string;
    /** Bắt buộc ở phía ví (R1: luôn thực thi kèm payload); để optional để ví từ chối được thay vì lỗi kiểu. */
    transaction_payload?: EntryCall & { type?: string };
  };
}

const toHexStr = (b: ArrayLike<number>) => "0x" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** Địa chỉ về dạng chuẩn: 0x + 64 hex thường (bỏ/đệm số 0 đầu) — sự kiện chuỗi có thể trả dạng rút gọn. */
export function normalizeAddress(a: unknown): string {
  return "0x" + address(String(a ?? "")).map((x) => x.toString(16).padStart(2, "0")).join("");
}

const ADDR_0X1 = address("0x1").join(",");

/** BCS của EntryFunction (không kèm thẻ biến thể): địa chỉ module ‖ tên module ‖ tên hàm ‖ 0 type arg ‖ đối số. */
function entryFunctionBytes(p: EntryCall): number[] {
  const [addr, mod, fn, ...rest] = p.function.split("::");
  if (!addr || !mod || !fn || rest.length) throw new Error(`Tên hàm không hợp lệ: ${p.function}`);
  const kinds = ENTRY_PARAMS[`${mod}::${fn}`];
  if (!kinds) throw new Error(`Ví không biết kiểu tham số của ${mod}::${fn} — từ chối ký`);
  const a = address(addr);
  // multisig_account là của framework (0x1): cùng tên ở gói khác không được mượn bảng tham số này.
  if (mod === "multisig_account" && a.join(",") !== ADDR_0X1) throw new Error(`${mod}::${fn} chỉ hợp lệ ở địa chỉ 0x1 — từ chối ký`);
  if (p.type_arguments.length) throw new Error("Hàm entry của hợp đồng không có tham số kiểu");
  if (kinds.length !== p.arguments.length) {
    throw new Error(`${mod}::${fn} cần ${kinds.length} tham số, nhận ${p.arguments.length}`);
  }
  return [
    ...a, ...str(mod), ...str(fn),
    ...uleb(0), // không có type argument
    ...uleb(kinds.length), ...kinds.flatMap((k, i) => arg(k, p.arguments[i])),
  ];
}

/**
 * Đối số `payload` của multisig_account::create_transaction = BCS(MultisigTransactionPayload::EntryFunction)
 * = `00 ‖ EntryFunction`. Trả về chuỗi hex 0x… (tham số `vector<u8>` gửi dạng hex).
 */
export function encodeMultisigInnerPayload(fn: string, args: unknown[]): string {
  return toHexStr([0, ...entryFunctionBytes({ function: fn, type_arguments: [], arguments: args })]);
}

/**
 * Giải payload của một giao dịch chờ (view get_next_transaction_payload / pending_transactions) để người
 * duyệt thấy đúng việc mình bỏ phiếu. Chỉ nhận hàm có trong ENTRY_PARAMS; lạ hay hỏng thì ném lỗi
 * "không nhận diện được" — giao diện không cho thực thi. `fn` trả về địa chỉ module dạng rút gọn (0x1, 0x4d18…).
 */
export function decodeMultisigPayload(hex: string): { fn: string; args: unknown[] } {
  const bad = (why: string) => new Error(`Payload đa chữ ký không nhận diện được (${why})`);
  let b: Uint8Array;
  try { b = hexToBytes(hex); } catch { throw bad("không phải hex"); }
  let i = 0;
  const need = (n: number) => { if (i + n > b.length) throw bad("cụt"); };
  const byte = () => { need(1); return b[i++]!; };
  const take = (n: number) => { need(n); const s = b.slice(i, i + n); i += n; return s; };
  const ulebR = () => {
    let v = 0, shift = 0;
    for (;;) {
      const x = byte();
      v += (x & 0x7f) * 2 ** shift;
      if (!(x & 0x80)) return v;
      shift += 7;
      if (shift > 28) throw bad("độ dài quá lớn");
    }
  };
  const text = () => {
    const raw = take(ulebR());
    // fatal:true ném TypeError với byte không phải UTF-8: đổi về cùng loại lỗi "không nhận diện được" như mọi nhánh khác.
    try { return new TextDecoder("utf-8", { fatal: true }).decode(raw); } catch { throw bad("tên không phải UTF-8"); }
  };
  const u64R = (src: Uint8Array) => {
    let x = 0n;
    for (let k = 7; k >= 0; k--) x = (x << 8n) | BigInt(src[k]!);
    return x.toString();
  };

  if (byte() !== 0) throw bad("không phải EntryFunction");
  const addrHex = Array.from(take(32), (x) => x.toString(16).padStart(2, "0")).join("");
  const mod = text(), name = text();
  const kinds = ENTRY_PARAMS[`${mod}::${name}`];
  if (!kinds) throw bad(`hàm ${mod}::${name} lạ`);
  if (ulebR() !== 0) throw bad("có tham số kiểu");
  if (ulebR() !== kinds.length) throw bad("số đối số lệch");
  const args = kinds.map((k) => {
    const sub = take(ulebR()); // mỗi đối số bọc thêm độ dài (BCS của vector<u8>)
    let j = 0;
    const subUleb = () => {
      let v = 0, shift = 0;
      for (;;) {
        if (j >= sub.length) throw bad("đối số cụt");
        const x = sub[j++]!;
        v += (x & 0x7f) * 2 ** shift;
        if (!(x & 0x80)) return v;
        shift += 7;
        if (shift > 28) throw bad("độ dài quá lớn");
      }
    };
    let out: unknown;
    if (k === "address") {
      if (sub.length !== 32) throw bad("địa chỉ sai độ dài");
      out = toHexStr(sub);
    } else if (k === "u64") {
      if (sub.length !== 8) throw bad("u64 sai độ dài");
      out = u64R(sub);
    } else if (k === "u8") {
      if (sub.length !== 1) throw bad("u8 sai độ dài");
      out = sub[0];
    } else if (k === "bytes") {
      const n = subUleb();
      if (j + n !== sub.length) throw bad("bytes sai độ dài");
      out = toHexStr(sub.slice(j));
    } else {
      const n = subUleb();
      if (j + n * 8 !== sub.length) throw bad("vector<u64> sai độ dài");
      out = Array.from({ length: n }, (_, m) => u64R(sub.slice(j + m * 8, j + m * 8 + 8)));
    }
    return out;
  });
  if (i !== b.length) throw bad("thừa byte");
  return { fn: `0x${addrHex.replace(/^0+(?=.)/, "")}::${mod}::${name}`, args };
}

/** Thông điệp cần ký = SHA3-256("APTOS::RawTransaction") ‖ BCS(RawTransaction). */
export function signingMessage(tx: EntryTx | MultisigTx, chainId: number): Uint8Array {
  const p = tx.payload;
  let payloadBytes: number[];
  if ("multisig_address" in p) {
    // TransactionPayload::Multisig = 03 ‖ địa chỉ ‖ Option::Some(01) ‖ MultisigTransactionPayload::EntryFunction(00) ‖ EntryFunction.
    // R1: luôn thực thi kèm payload — thiếu thì ví không ký (payload rỗng sẽ thực thi cái đã lưu trên chuỗi, ví không thấy được).
    if (!p.transaction_payload) throw new Error("Giao dịch đa chữ ký phải kèm transaction_payload — từ chối ký");
    payloadBytes = [...uleb(3), ...address(p.multisig_address), 1, 0, ...entryFunctionBytes(p.transaction_payload)];
  } else {
    payloadBytes = [...uleb(2), ...entryFunctionBytes(p)]; // TransactionPayload::EntryFunction
  }
  const bytes = [
    ...address(tx.sender),
    ...u64(tx.sequence_number),
    ...payloadBytes,
    ...u64(tx.max_gas_amount),
    ...u64(tx.gas_unit_price),
    ...u64(tx.expiration_timestamp_secs),
    chainId & 0xff,
  ];
  const prefix = sha3_256(new TextEncoder().encode("APTOS::RawTransaction"));
  const out = new Uint8Array(prefix.length + bytes.length);
  out.set(prefix, 0);
  out.set(bytes, prefix.length);
  return out;
}
