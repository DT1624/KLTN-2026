/**
 * TẦNG CHUỖI CỦA TRÌNH DUYỆT — ký và gửi giao dịch ngay tại đây.
 *
 * Trước đây mọi biểu mẫu đều có ô "Mã giao dịch": người dùng phải mở một ví
 * ngoài, tự gọi hàm, chép hash rồi dán lại vào giao diện. Vô lý, vì khoá riêng
 * đã nằm sẵn trong bộ nhớ tab này rồi — trình duyệt ký được thì nó phải tự ký.
 *
 * KHÔNG DÙNG APTOS SDK (giữ quyết định #4: gói SDK ~4,7MB cho vài phép ký).
 * Thay vào đó nhờ chính fullnode BCS hoá hộ:
 *
 *     POST /v1/transactions/encode_submission   { tx chưa ký }  -> hex cần ký
 *     ed25519.sign(hex, khoá riêng trong bộ nhớ)
 *     POST /v1/transactions                     { tx + signature } -> { hash }
 *     GET  /v1/transactions/by_hash/{hash}      cho tới khi hết "pending"
 *
 * Đánh đổi: thêm một vòng gọi mạng mỗi giao dịch. Đổi lại bundle nhỏ hơn 14 lần
 * và không kéo theo phụ thuộc nào mới.
 *
 * ĐÂY KHÔNG PHẢI VÍ TIỀN. Không có hàm chuyển token và sẽ không thêm. Thứ duy
 * nhất liên quan tới token là `requestGas()` — xin phí testnet để CÓ GAS mà gọi
 * hàm entry của hợp đồng.
 */
import { ed25519 } from "@noble/curves/ed25519";
import { api, ApiError } from "./api";
import { canonicalize, sha3_256Hex, type UnlockedWallet } from "./wallet";
import { hexToBytes, normalizeAddress, signingMessage, type EntryTx, type MultisigTx } from "./bcs";
import { REASON_CODES, reasonLabel } from "./constants";

// ---------- Cấu hình ----------

const env = import.meta.env;

export const CHAIN = {
  fullnode: (env.VITE_CHAIN_FULLNODE ?? "https://api.testnet.aptoslabs.com/v1").replace(/\/$/, ""),
  explorer: (env.VITE_CHAIN_EXPLORER ?? "https://explorer.aptoslabs.com/txn").replace(/\/$/, ""),
  chainId: Number(env.VITE_CHAIN_ID ?? 2),
  /** Địa chỉ gói Move. Một biến duy nhất cho cả hệ thống — xem `chain.env`. */
  contract: env.VITE_CONTRACT_ADDRESS ?? "",
  /** Khoá API fullnode tuỳ chọn (loại công khai, giới hạn theo origin): nâng hạn mức so với gọi ẩn danh. */
  apiKey: env.VITE_CHAIN_API_KEY ?? "",
} as const;

/**
 * Nút phụ để đối chiếu: địa chỉ https đầu tiên trong danh sách (cách nhau bằng dấu phẩy) có máy chủ KHÁC nút chính;
 * không có ⇒ "" (tắt đối chiếu). Hai địa chỉ cùng máy chủ không tăng an toàn.
 */
export function pickSecondary(list: string, primary: string): string {
  let main = "";
  try { main = new URL(primary).host; } catch { /* nút chính sai dạng: không có máy chủ để trùng */ }
  for (const raw of list.split(",")) {
    try {
      const u = new URL(raw.trim());
      if (u.protocol === "https:" && u.host !== main && !u.search && !u.hash) return u.href.replace(/\/+$/, "");
    } catch { /* mục sai dạng: bỏ qua */ }
  }
  return "";
}

/** URL mang khoá API: không xuất ra ngoài module, không đưa vào thông điệp lỗi hay log. */
const SECONDARY_URL = pickSecondary(env.VITE_CHAIN_FULLNODES ?? "", CHAIN.fullnode);
export const secondaryEnabled = (): boolean => SECONDARY_URL !== "";

/** Có cấu hình đủ để nói chuyện với chuỗi hay không. */
export const chainConfigured = (): boolean =>
  /^0x[0-9a-fA-F]{1,64}$/.test(CHAIN.contract) && CHAIN.contract !== "0x0";

/** Đường xem giao dịch trên explorer — kèm mạng vì explorer phục vụ nhiều mạng. */
export const explorerTxUrl = (hash: string) => `${CHAIN.explorer}/${hash}?network=testnet`;

const MODULE = {
  didRegistry: `${CHAIN.contract}::did_registry`,
  authority: `${CHAIN.contract}::authority`,
  vcAnchor: `${CHAIN.contract}::vc_anchor`,
  statusList: `${CHAIN.contract}::status_list`,
  rootHold: `${CHAIN.contract}::root_hold`,
  trustWindow: `${CHAIN.contract}::trust_window`,
  keyHistory: `${CHAIN.contract}::key_history`,
  verifierView: `${CHAIN.contract}::verifier_view`,
  /** Framework (không thuộc gói): hội đồng gốc là một multisig_account. */
  multisig: "0x1::multisig_account",
} as const;

/** Tên mọi module của gói (rút từ MODULE, bỏ framework 0x1) để dịch abort: thêm module vào MODULE là tự được nhận. */
const PKG_MODULES = Object.values(MODULE).filter((m) => !m.startsWith("0x1::")).map((m) => m.split("::")[1]).join("|");

/**
 * Tên hàm entry. Phải khớp tuyệt đối với `backend-go/internal/chain/abi.go`
 * và mã Move — `tests/repo/abi-check.mjs` đối chiếu cả hai nơi này với chính nguồn Move.
 */
export const ENTRY = {
  registerDid: `${MODULE.didRegistry}::register_did`,
  updateDid: `${MODULE.didRegistry}::update_did_document`,
  suspendOwnDid: `${MODULE.didRegistry}::suspend_own_did`,
  reactivateOwnDid: `${MODULE.didRegistry}::reactivate_own_did`,

  grantAdmin: `${MODULE.authority}::grant_admin`,
  // v3: mọi hàm đổi trạng thái nhận mã lý do u8 (REASON_CODES) ở tham số cuối; không còn văn bản tự do lên chuỗi.
  suspendAdmin: `${MODULE.authority}::suspend_admin`,
  reactivateAdmin: `${MODULE.authority}::reactivate_admin`,
  revokeAdmin: `${MODULE.authority}::revoke_admin`,
  approveIssuer: `${MODULE.authority}::approve_issuer`,
  suspendIssuer: `${MODULE.authority}::suspend_issuer`,
  reactivateIssuer: `${MODULE.authority}::reactivate_issuer`,
  revokeIssuer: `${MODULE.authority}::revoke_issuer`,
  renewIssuer: `${MODULE.authority}::renew_issuer`,

  proposeRoot: `${MODULE.authority}::propose_root`,
  acceptRoot: `${MODULE.authority}::accept_root`,
  cancelRootTransfer: `${MODULE.authority}::cancel_root_transfer`,

  suspendDid: `${MODULE.authority}::suspend_did`,
  reactivateDid: `${MODULE.authority}::reactivate_did`,
  revokeDid: `${MODULE.authority}::revoke_did`,

  // v3: cấp = neo MỘT gốc Merkle cho cả lô 1-1024 văn bằng với dải chỉ số LIỀN KỀ [start, start+count),
  // start phải bằng next_index của đơn vị (sai ⇒ 3033). Đổi trạng thái = bật bit theo chỉ số trong danh sách
  // của đơn vị cấp: `_one` (một chỉ số, abort nếu không áp được) hoặc `_many` (1-1024 chỉ số tăng dần, bỏ qua mục không áp được).
  anchorBatch: `${MODULE.vcAnchor}::anchor_batch`,
  reissue: `${MODULE.vcAnchor}::reissue`,
  revokeRoot: `${MODULE.vcAnchor}::revoke_root`,
  revokeOne: `${MODULE.statusList}::revoke_one`,
  suspendOne: `${MODULE.statusList}::suspend_one`,
  reinstateOne: `${MODULE.statusList}::reinstate_one`,
  revokeMany: `${MODULE.statusList}::revoke_many`,
  suspendMany: `${MODULE.statusList}::suspend_many`,
  reinstateMany: `${MODULE.statusList}::reinstate_many`,

  // Tạm ngưng cả gốc Merkle (root_hold) và cửa sổ bất tín nhiệm (trust_window).
  suspendRoot: `${MODULE.rootHold}::suspend_root`,
  reinstateRoot: `${MODULE.rootHold}::reinstate_root`,
  addWindow: `${MODULE.trustWindow}::add_window`,
  closeWindow: `${MODULE.trustWindow}::close_window`,
  linkSuccessor: `${MODULE.trustWindow}::link_successor`,

  /** Đổi khoá giữ nguyên địa chỉ (lib/keyRotation.ts). */
  rotateKey: `${MODULE.keyHistory}::rotate_key`,
} as const;

export const VIEW = {
  hasActiveDid: `${MODULE.didRegistry}::has_active_did`,
  isActiveAdmin: `${MODULE.authority}::is_active_admin`,
  isActiveIssuer: `${MODULE.authority}::is_active_issuer`,
  canDelegate: `${MODULE.authority}::can_delegate`,
  getRootAdmin: `${MODULE.authority}::get_root_admin`,
  /** Bản ghi vai trò hiện hành (struct RoleRecord, `status_reason` là u8); không có vai trò ⇒ abort 2006. */
  getRole: `${MODULE.authority}::get_role`,
  /** Bản ghi DID đầy đủ — cần trường `suspended_by` (ai đã khoá DID); chưa có DID ⇒ abort 2006. */
  getDidByOwner: `${MODULE.didRegistry}::get_did_by_owner`,
  /** Dải bit 16384 byte; purpose 0 = thu hồi, 1 = tạm ngưng (v3 không còn dải "đã dùng"). */
  getStatusList: `${MODULE.statusList}::get_status_list`,
  /** Chỉ số kế tiếp của đơn vị (u64): `start` của lô mới phải bằng nó. */
  nextIndex: `${MODULE.statusList}::next_index`,
  /** (held, by, at, reason_code) của một gốc Merkle. */
  isRootSuspended: `${MODULE.rootHold}::is_root_suspended`,
  getWindows: `${MODULE.trustWindow}::get_windows`,
  /** Đơn vị kế nhiệm; 0x0 nếu không có. */
  getSuccessor: `${MODULE.trustWindow}::get_successor`,
  /** Mọi khoá địa chỉ từng dùng; [] = chưa đổi khoá lần nào. */
  getKeyHistory: `${MODULE.keyHistory}::get_key_history`,
  /** (in_history, owner, is_current): địa chỉ của một khoá công khai. */
  findOwnerByKey: `${MODULE.keyHistory}::find_owner_by_key`,

  // verifier_view (v3): đọc gộp, vượt giới hạn ⇒ abort 4005.
  /** Bên xác minh: người giữ + tối đa 16 gốc ⇒ {holder_*, roots[], issuers[]} (mỗi đơn vị một lần). */
  getVerifyBundleMulti: `${MODULE.verifierView}::get_verify_bundle_multi`,
  /** Tối đa 64 gốc ⇒ BatchStatus[] (có lát dải bit thu hồi / tạm ngưng của riêng lô). */
  getBatchStatus: `${MODULE.verifierView}::get_batch_status`,
  /** Một địa chỉ ⇒ DID, vai trò admin/issuer, khoá hiện hành (thay get_info/get_role/has_active_did lẻ). */
  getIdentity: `${MODULE.verifierView}::get_identity`,
  /** Tối đa 64 địa chỉ ⇒ {addr, did_active, did_string, auth_key}[] (kiểm người nhận khi cấp lô). */
  getRecipients: `${MODULE.verifierView}::get_recipients`,

  // Hội đồng gốc = multisig_account của framework (0x1): chỉ đọc; hàm ghi (P3b) chưa khai ở ENTRY.
  multisigOwners: `${MODULE.multisig}::owners`,
  multisigThreshold: `${MODULE.multisig}::num_signatures_required`,
  multisigPending: `${MODULE.multisig}::get_pending_transactions`,
  multisigCanExecute: `${MODULE.multisig}::can_be_executed`,
  multisigNextSequence: `${MODULE.multisig}::next_sequence_number`,
  multisigLastResolved: `${MODULE.multisig}::last_resolved_sequence_number`,
} as const;

/** Bảng mã lý do (u8) nằm ở constants.ts để verify.ts dùng được; xuất lại ở đây cho nơi gửi giao dịch. */
export { REASON_CODES, reasonLabel };
/** Thân yêu cầu gửi dịch vụ (v3): chỉ còn `reasonCode` (u8 0..8), không còn `reason` văn bản. */
export const reasonBody = (code: number): { reasonCode: number } => ({ reasonCode: code });

// ---------- Mã hoá tham số ----------

const enc = new TextEncoder();
const toHex = (b: Uint8Array) =>
  "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");

/**
 * `vector<u8>` phải gửi lên fullnode dưới dạng CHUỖI HEX, không phải mảng số —
 * truyền mảng bị từ chối thẳng với `expect string<hex>` (quyết định #6).
 */
export const bytesArg = (s: string): string => toHex(enc.encode(s));

/** Hash/CID sẵn dạng `0x…` thì giữ nguyên; chuỗi thường thì mã hoá UTF-8. */
export const hashArg = (hex: string): string =>
  /^0x[0-9a-fA-F]*$/.test(hex) ? hex.toLowerCase() : bytesArg(hex);

/** u64 luôn gửi dạng chuỗi để không mất chính xác khi vượt 2^53. */
export const u64Arg = (n: number | bigint): string => String(n);

/** Lý do thu hồi / tạm ngưng ghi lên chuỗi: tối đa 64 BYTE UTF-8 (tiếng Việt có dấu tốn 2–3 byte/chữ). */
export const REASON_MAX_BYTES = 64;
export const reasonBytes = (s: string): number => enc.encode(s.trim()).length;
/** Thông báo lỗi nếu lý do không hợp lệ, `null` nếu dùng được. Kiểm TRƯỚC khi ký. */
export function reasonProblem(s: string): string | null {
  const t = s.trim();
  if (t.length < 2) return "Lý do cần ít nhất 2 ký tự";
  const n = reasonBytes(t);
  return n > REASON_MAX_BYTES ? `Lý do dài ${n} byte, tối đa ${REASON_MAX_BYTES} byte (chữ có dấu tính 2–3 byte)` : null;
}

// ---------- Gọi fullnode ----------

class ChainError extends Error {
  constructor(message: string, public readonly detail?: unknown, public readonly status?: number) {
    super(message);
    this.name = "ChainError";
  }
}

// v3: không còn nhánh "gói cũ thiếu hàm" (isFunctionMissing đã xoá): giao diện chỉ nói chuyện với gói v3; thiếu hàm là lỗi cấu hình.

/** Hết giờ chờ phản hồi (khác lỗi mạng). */
class ChainTimeout extends ChainError {}

/** Giới hạn chờ phản hồi (ms); đọc lúc gọi nên ghi đè được. Ghi = gửi giao dịch. */
export const FULLNODE_TIMEOUT_MS = { read: 8000, write: 20000 };

/**
 * Hạn chót bao TOÀN BỘ `run` (gồm cả đọc thân phản hồi). Hết giờ: huỷ kết nối (abort) VÀ
 * reject ngay bằng ChainTimeout, nên kết quả không phụ thuộc fetch có tôn trọng abort hay không.
 * Lỗi khác của `run` giữ nguyên.
 */
function withTimeout<T>(
  who: string,
  ms: number,
  run: (signal: AbortSignal) => Promise<T>,
  outer?: AbortSignal | null,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const ctl = new AbortController();
    let timedOut = false;
    let done = false;
    const onOuter = () => ctl.abort();
    const finish = () => {
      done = true;
      clearTimeout(timer);
      outer?.removeEventListener("abort", onOuter);
    };
    const timer = setTimeout(() => {
      if (done) return;
      timedOut = true;
      finish();
      ctl.abort();
      reject(new ChainTimeout(`${who} không phản hồi sau ${Number((ms / 1000).toFixed(1))} giây`));
    }, ms);
    if (outer) {
      if (outer.aborted) ctl.abort();
      else outer.addEventListener("abort", onOuter, { once: true });
    }
    run(ctl.signal).then(
      (v) => {
        if (done) return;
        finish();
        resolve(v);
      },
      (e) => {
        if (done || timedOut) return;
        finish();
        reject(e);
      },
    );
  });
}

async function node<T>(path: string, init?: RequestInit): Promise<T> {
  const write = init?.method === "POST" && path.startsWith("/transactions");
  const ms = write ? FULLNODE_TIMEOUT_MS.write : FULLNODE_TIMEOUT_MS.read;
  let res: { ok: boolean; status: number; text: string };
  try {
    res = await withTimeout(
      "Fullnode",
      ms,
      async (signal) => {
        const headers = new Headers(init?.headers);
        if (CHAIN.apiKey) headers.set("Authorization", `Bearer ${CHAIN.apiKey}`);
        const r = await fetch(CHAIN.fullnode + path, { ...init, headers, signal });
        return { ok: r.ok, status: r.status, text: await r.text() };
      },
      init?.signal,
    );
  } catch (e) {
    if (e instanceof ChainTimeout) throw e;
    throw new ChainError(`Không kết nối được fullnode ${CHAIN.fullnode}`);
  }
  const text = res.text;
  let body: unknown;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  if (!res.ok) {
    const msg = res.status === 429
      ? "Nút chuỗi đang giới hạn số lượt gọi từ mạng này (429). Đợi khoảng một phút rồi thử lại."
      : typeof body === "object" && body && "message" in body
        ? String((body as { message: unknown }).message)
        : `Fullnode trả lỗi ${res.status}`;
    throw new ChainError(msg, body, res.status);
  }
  return body as T;
}

const BUSY_WAIT_MS = [1000, 3000, 7000];
/** Đường gửi giao dịch: nút từ chối vì quá nhiều lượt gọi (429) là chưa nhận gì, nên đợi rồi gửi lại được. Lỗi khác ném ngay. */
async function nodeWhenBusy<T>(path: string, init?: RequestInit): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await node<T>(path, init);
    } catch (e) {
      if (!(e instanceof ChainError && e.status === 429) || attempt >= BUSY_WAIT_MS.length) throw e;
      await new Promise((ok) => setTimeout(ok, BUSY_WAIT_MS[attempt]!));
    }
  }
}

/** Chờ xác nhận mà nút báo quá lượt: hỏi thưa ra (hỏi dồn chỉ kéo dài lúc bị chặn) và cộng quãng đó vào hạn chờ, có trần. */
const BUSY_POLL_MS = 5000;
const BUSY_POLL_MAX = 12;

const jsonPost = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});

// ---------- Đọc trạng thái tài khoản ----------

export async function getSequenceNumber(address: string): Promise<string> {
  try {
    const info = await nodeWhenBusy<{ sequence_number: string }>(`/accounts/${address}`);
    return info.sequence_number;
  } catch (e) {
    // Chỉ tài khoản chưa có trên chuỗi mới là 0. Lỗi khác mà đoán 0 thì ví ký một giao dịch chắc chắn bị từ chối.
    if (e instanceof ChainError && e.status === 404) return "0";
    throw e;
  }
}

/** Số dư tính bằng octas (1 APT = 100.000.000 octas). */
export async function getBalance(address: string): Promise<bigint> {
  try {
    const raw = await node<string | number>(
      `/accounts/${address}/balance/0x1::aptos_coin::AptosCoin`,
    );
    return BigInt(raw as string);
  } catch {
    return 0n;
  }
}

/**
 * Khoá xác thực thật của tài khoản (= SHA3-256(khoá đang dùng ‖ 0x00)), đọc thẳng từ framework nên đúng với mọi gói, kể cả
 * khi khoá được đổi ngoài hệ thống này. Không đọc được ⇒ ném lỗi, không đoán.
 */
export async function accountAuthKey(address: string): Promise<string> {
  const acc = await node<{ authentication_key?: unknown }>(`/accounts/${address}`).catch((e: unknown) => {
    // Tài khoản chưa có trên chuỗi: chưa từng đổi khoá, khoá xác thực là chính địa chỉ (như key_history::chain_auth_key).
    if (e instanceof ChainError && e.status === 404 && (e.detail as { error_code?: unknown } | null)?.error_code === "account_not_found") return { authentication_key: address };
    throw e;
  });
  if (typeof acc?.authentication_key !== "string" || !/^0x[0-9a-f]{64}$/i.test(acc.authentication_key)) {
    throw new ChainError("Không đọc được khoá của tài khoản trên chuỗi");
  }
  return acc.authentication_key.toLowerCase();
}

/** Giờ chuỗi (giây), để biết một giao dịch đã quá hạn hay chưa mà không dựa vào đồng hồ máy. */
export async function ledgerTime(): Promise<number> {
  const t = Math.floor(Number((await node<{ ledger_timestamp?: unknown }>("/"))?.ledger_timestamp) / 1e6);
  if (!(t > 0)) throw new ChainError("Không đọc được giờ của chuỗi");
  return t;
}

export const OCTAS = 100_000_000n;
export const formatApt = (octas: bigint): string =>
  (Number(octas) / Number(OCTAS)).toLocaleString("vi-VN", { maximumFractionDigits: 4 });

/** Trang faucet web của Aptos testnet, để người dùng tự xin khi dịch vụ không bật vòi. */
export const FAUCET_PAGE = (import.meta.env.VITE_CHAIN_FAUCET_PAGE ?? "https://aptos.dev/network/faucet").trim();

/**
 * Tự phục vụ gas.
 *
 * Mỗi tài khoản xin phí cho chính mình qua vòi của dịch vụ (người nhận luôn là ví
 * đăng nhập, không có ô nhập người nhận hay số lượng) — KHÔNG có chuyện tài khoản
 * này gửi token cho tài khoản kia, hệ thống không có chức năng đó. Token ở đây
 * chỉ để trả phí gọi hàm entry (`register_did`, `issue_vc`, `approve_issuer`…).
 */
export async function requestGas(address: string): Promise<bigint> {
  const before = await getBalance(address);
  try {
    await api.post<{ txHash: string; amountOctas: string | number; balanceBefore: string | number }>("/gas/drip", {});
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    // Phong bì lỗi không mang mã: phân biệt theo mã HTTP. 409 = ví đã đủ phí, không phải lỗi.
    if (e.status === 409) return before;
    // 429/502 và 503 (vòi tắt/hết): máy chủ đã trả thông điệp tiếng Việt, hiện nguyên văn.
    if (e.status === 503) throw new ChainError(`${e.message}. Trang faucet: ${FAUCET_PAGE}`);
    throw e;
  }
  // Vòi trả về khi đã gửi giao dịch, số dư chưa chắc đã lên.
  for (let i = 0; i < 20; i++) {
    const now = await getBalance(address);
    if (now > before) return now;
    await sleep(700);
  }
  return before;
}

/** Bảo đảm đủ gas trước khi ký; thiếu thì tự xin. Trả về số dư cuối cùng. */
export async function ensureGas(address: string, min = GAS_BUDGET_OCTAS): Promise<bigint> {
  const bal = await getBalance(address);
  if (bal >= min) return bal;
  return requestGas(address);
}

// ---------- Hàm view ----------

/** `version`: đọc tại đúng phiên bản sổ cái đó (dùng khi đối chiếu hai nút). */
const viewPath = (version?: string) => (version ? `/view?ledger_version=${version}` : "/view");
const viewBody = (fn: string, args: unknown[]) => jsonPost({ function: fn, type_arguments: [], arguments: args });

export async function view<T = unknown[]>(fn: string, args: unknown[] = [], version?: string): Promise<T> {
  return node<T>(viewPath(version), viewBody(fn, args));
}

// ---------- Nút phụ (chỉ để đối chiếu khi xác minh) ----------
//
// Đứng riêng khỏi nút chính: hạn chờ ngắn, không gắn khoá Aptos, suất đồng thời và cầu dao riêng. Khoá của nút phụ hết hạn mức
// hay nút treo thì ngừng hỏi một lúc để không làm chậm xác minh. Không ném lỗi: mọi hỏng hóc đều là "không trả lời".

const SECONDARY_TIMEOUT_MS = 4000;
const SECONDARY_MAX_INFLIGHT = 2;
const SECONDARY_PAUSE_MS = 60_000;
const SECONDARY_MAX_FAILS = 3;
let secondaryInflight = 0;
const secondaryWaiting: Array<() => void> = [];
let secondaryFails = 0;
let secondaryPausedUntil = 0; // performance.now

async function secondary(path: string, init?: RequestInit): Promise<unknown> {
  const paused = () => performance.now() < secondaryPausedUntil;
  if (!SECONDARY_URL || paused()) return null;
  if (secondaryInflight < SECONDARY_MAX_INFLIGHT) secondaryInflight++;
  else await new Promise<void>((ok) => secondaryWaiting.push(ok));
  const failed = (hard: boolean) => {
    if (hard || ++secondaryFails >= SECONDARY_MAX_FAILS) {
      secondaryPausedUntil = performance.now() + SECONDARY_PAUSE_MS;
      secondaryFails = 0;
    }
  };
  try {
    if (paused()) return null;
    const res = await withTimeout("Nút phụ", SECONDARY_TIMEOUT_MS, async (signal) => {
      const r = await fetch(SECONDARY_URL + path, { ...init, signal });
      return { ok: r.ok, status: r.status, text: await r.text() };
    });
    if (res.ok) {
      const body: unknown = JSON.parse(res.text);
      secondaryFails = 0;
      return body;
    }
    // 401/403/429: khoá bị từ chối hoặc hết hạn mức, ngừng ngay. 4xx khác là nút vẫn trả lời.
    if (res.status === 401 || res.status === 403 || res.status === 429) failed(true);
    else if (res.status >= 500) failed(false);
    else secondaryFails = 0;
    return null;
  } catch {
    failed(false);
    return null;
  } finally {
    const next = secondaryWaiting.shift();
    if (next) next(); // chuyển nguyên suất cho người chờ
    else secondaryInflight--;
  }
}

export async function secondaryView(fn: string, args: unknown[], version?: string): Promise<unknown[] | null> {
  const r = await secondary(viewPath(version), viewBody(fn, args));
  return Array.isArray(r) ? r : null;
}

/** Đầu sổ cái của một nút: phiên bản và giờ (giây). */
export interface LedgerHead { version: string; timestamp: number }
const headOf = (x: unknown): LedgerHead | null => {
  const h = x as { ledger_version?: unknown; ledger_timestamp?: unknown } | null;
  const version = String(h?.ledger_version ?? "");
  const timestamp = Number(h?.ledger_timestamp) / 1e6;
  return /^\d+$/.test(version) && timestamp > 0 ? { version, timestamp } : null;
};
export const ledgerHead = (): Promise<LedgerHead | null> => node<unknown>("/").then(headOf, () => null);
export const secondaryLedgerHead = (): Promise<LedgerHead | null> => secondary("/").then(headOf);

// ---------- Ký và gửi giao dịch ----------

export interface ChainEvent {
  type: string;
  data: Record<string, unknown>;
}

export interface TxOutcome {
  /** Mã giao dịch thật khi đã lên chuỗi; tham chiếu cục bộ khi chưa nối chuỗi. */
  hash: string;
  /** true = đã thật sự nằm trên chuỗi. false = chỉ ký cục bộ (chế độ diễn tập). */
  submitted: boolean;
  events: ChainEvent[];
  vmStatus: string;
  gasUsed: string;
}

/** Số dư bảo đảm trước khi ký (0,2 APT), cũng là mức phí tối đa một giao dịch được phép tiêu. */
const GAS_BUDGET_OCTAS = 20_000_000n;
/**
 * Trần gas (đơn vị gas) cho mọi hàm: 200000, khoảng 10 lần giao dịch nặng nhất đo trên testnet (`tests/fixtures/gas-testnet.json`).
 * Không đặt trần riêng từng hàm: mức dùng dao động mạnh vì phí lưu trữ (SmartTable tách ngăn, tạo tài khoản mới), và trần 20000 dựng
 * từ số đo localnet từng làm ví mới đăng ký DID chết "Out of gas" trên production (24/12/2026).
 * Nút đòi số dư ≥ trần × giá dù phí thật nhỏ, nên giá gas tăng thì trần hạ theo để không vượt số dư mà `ensureGas` bảo đảm.
 */
export const maxGasAt = (price: string): string => {
  const p = BigInt(price) > 0n ? BigInt(price) : 1n;
  const afford = GAS_BUDGET_OCTAS / p;
  return String(afford < 200_000n ? afford : 200_000n);
};
export const EXPIRY_SECONDS = 120;

let cachedGasPrice: string | null = null;
async function gasUnitPrice(): Promise<string> {
  if (cachedGasPrice) return cachedGasPrice;
  try {
    const r = await node<{ gas_estimate: number }>("/estimate_gas_price");
    cachedGasPrice = String(r.gas_estimate || 100);
  } catch {
    cachedGasPrice = "100";
  }
  return cachedGasPrice;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Ký rồi gửi một lời gọi hàm entry. Chờ tới khi chuỗi xác nhận mới trả về —
 * nhờ vậy tầng trên có `txHash` thật cùng các sự kiện mà hàm đã phát ra, và
 * không bao giờ phải hỏi người dùng mã giao dịch.
 *
 * `live = false` (backend chạy VERIFY_ONCHAIN=false): KHÔNG gửi lên chuỗi, vì
 * ở chế độ đó hoặc chưa có chuỗi, hoặc gói trên chuỗi là bản cũ. Ví vẫn ký đúng
 * nội dung giao dịch đó bằng khoá riêng thật, và ta lấy băm của bản ký làm
 * *tham chiếu cục bộ*. Giao diện phải hiển thị rõ đây chưa phải giao dịch —
 * xem `submitted`.
 */
export async function submitEntry(
  wallet: UnlockedWallet,
  fn: string,
  /** Tham số, hoặc hàm dựng tham số từ số thứ tự của CHÍNH giao dịch này (chữ ký chứng minh đổi khoá cần nó). */
  argsOrBuild: unknown[] | ((sequence: string) => unknown[]),
  /** `expiresAt`: hạn của giao dịch (giây) khi bên gọi cần biết trước; bỏ trống = 120 giây kể từ lúc ký. */
  opts: {
    live?: boolean; expiresAt?: number; onPhase?: (phase: "signing" | "waiting") => void;
    /** Thực thi qua tài khoản đa chữ ký: `fn` + đối số là việc bên trong, luôn gửi kèm payload (R1). */
    via?: { multisig: string };
  } = {},
): Promise<TxOutcome> {
  const live = opts.live !== false;
  const phase = opts.onPhase ?? (() => {});

  if (!live) {
    phase("signing");
    return signLocally(wallet, fn, typeof argsOrBuild === "function" ? argsOrBuild("0") : argsOrBuild);
  }
  if (!chainConfigured()) {
    throw new ChainError(
      "Chưa cấu hình địa chỉ hợp đồng (VITE_CONTRACT_ADDRESS). Chạy ./scripts/sync-chain-env.sh rồi khởi động lại giao diện.",
    );
  }

  const [sequence, price] = await Promise.all([
    getSequenceNumber(wallet.address),
    gasUnitPrice(),
  ]);
  const call = {
    type: "entry_function_payload",
    function: fn,
    type_arguments: [] as string[],
    arguments: typeof argsOrBuild === "function" ? argsOrBuild(sequence) : argsOrBuild,
  };
  const payload: EntryTx["payload"] & { type: string } | MultisigTx["payload"] = opts.via
    ? { type: "multisig_payload", multisig_address: opts.via.multisig, transaction_payload: call }
    : call;

  const tx = {
    sender: wallet.address,
    sequence_number: sequence,
    max_gas_amount: maxGasAt(price),
    gas_unit_price: price,
    expiration_timestamp_secs: String(opts.expiresAt ?? Math.floor(Date.now() / 1000) + EXPIRY_SECONDS),
    payload,
  };

  // Fullnode BCS hoá hộ và trả về đúng chuỗi byte cần ký.
  const message = await nodeWhenBusy<string>(
    "/transactions/encode_submission",
    jsonPost(tx),
  );
  phase("signing");
  // Ví TỰ dựng lại thông điệp và so từng byte với bản fullnode trả về (W-01).
  // Lệch là fullnode muốn ví ký một giao dịch khác thứ người dùng vừa bấm.
  const toSign = hexToBytes(message);
  const mine = signingMessage(tx as EntryTx | MultisigTx, CHAIN.chainId);
  if (toHex(mine) !== toHex(toSign)) {
    throw new ChainError(
      "Fullnode trả về thông điệp ký KHÔNG khớp giao dịch đang gửi — ví đã từ chối ký. Kiểm tra lại VITE_CHAIN_FULLNODE.",
    );
  }
  assertUnlocked(wallet);
  const signature = ed25519.sign(toSign, wallet.keyPair.privateKey);

  const pending = await nodeWhenBusy<{ hash: string }>(
    "/transactions",
    jsonPost({
      ...tx,
      signature: {
        type: "ed25519_signature",
        public_key: wallet.publicKeyHex,
        signature: toHex(signature),
      },
    }),
  ).catch((e: unknown) => {
    if (e instanceof ChainError && /INVALID_AUTH_KEY/.test(e.message)) throw new ChainError(readableVmStatus(e.message), e.detail, e.status);
    throw e;
  });

  phase("waiting");
  return waitForTx(pending.hash, 45_000, opts.via ? { multisig: opts.via.multisig } : undefined);
}

const MS = "0x1::multisig_account::";

/**
 * Giao dịch đa chữ ký: `success: true` chỉ nói phần bao ngoài chạy được; hàm bên trong abort vẫn ra success=true
 * kèm sự kiện TransactionExecutionFailed. Nên đòi có TransactionExecutionSucceeded của đúng tài khoản + đúng người
 * thực thi, và không có ...Failed. Địa chỉ trong sự kiện có thể rút gọn: so sau khi chuẩn hoá về 64 hex.
 */
function assertMultisigExecuted(
  events: ChainEvent[], account: string, executor: string | undefined, raw: unknown,
): void {
  const acct = normalizeAddress(account);
  const mine = (e: ChainEvent) => {
    try { return normalizeAddress(e.data.multisig_account) === acct; } catch { return false; }
  };
  const failed = events.find((e) => e.type === `${MS}TransactionExecutionFailed` && mine(e));
  if (failed) {
    const err = (failed.data.execution_error ?? {}) as Record<string, unknown>;
    const code = err.error_code !== undefined ? Number(err.error_code) : null;
    const known = code !== null ? ABORT_MESSAGES[code] : undefined;
    const where = String(err.abort_location ?? "").replace(/0x?([0-9a-f]{20,})/gi, (_m, h: string) => `${h.slice(0, 4)}…${h.slice(-4)}`);
    const why = known ? `${known} (mã lỗi ${code})`
      : `${String(err.error_type ?? "lỗi không rõ")}${where ? ` ở ${where}` : ""}${code !== null ? `, mã lỗi ${code}` : ""}`;
    throw new ChainError(`Giao dịch đa chữ ký đã đủ phiếu nhưng việc bên trong thất bại: ${why}`, { execution_error: err, tx: raw });
  }
  const ok = events.find((e) => {
    if (e.type !== `${MS}TransactionExecutionSucceeded` || !mine(e)) return false;
    if (!executor) return true;
    try { return normalizeAddress(e.data.executor) === normalizeAddress(executor); } catch { return false; }
  });
  if (!ok) {
    throw new ChainError("Giao dịch đa chữ ký không có sự kiện thực thi thành công — việc bên trong chưa chạy", raw);
  }
}

/**
 * Chờ giao dịch rời khỏi trạng thái pending rồi kiểm tra nó thành công.
 * `via` (hoặc payload `multisig_payload` trong giao dịch trả về) = giao dịch thực thi qua đa chữ ký: kiểm thêm sự kiện.
 */
export async function waitForTx(hash: string, timeoutMs = 45_000, via?: { multisig: string }): Promise<TxOutcome> {
  // Đồng hồ đơn điệu: giờ máy bị chỉnh giữa chừng không làm bỏ cuộc sớm (giao dịch vẫn đang chờ) hay chờ mãi.
  let deadline = performance.now() + timeoutMs;
  let lastTimedOut = false;
  let busyPolls = 0;
  for (;;) {
    let limited = false;
    const tx = await node<{
      type: string;
      success?: boolean;
      vm_status?: string;
      gas_used?: string;
      events?: ChainEvent[];
      sender?: string;
      payload?: { type?: string; multisig_address?: string };
    }>(`/transactions/by_hash/${hash}`).catch((e) => {
      lastTimedOut = e instanceof ChainTimeout;
      limited = e instanceof ChainError && e.status === 429;
      return null;
    });

    if (tx && tx.type !== "pending_transaction") {
      if (!tx.success) {
        throw new ChainError(readableVmStatus(tx.vm_status ?? "giao dịch thất bại"), tx);
      }
      const account = via?.multisig ?? (tx.payload?.type === "multisig_payload" ? tx.payload.multisig_address : undefined);
      if (account) assertMultisigExecuted(tx.events ?? [], account, tx.sender, tx);
      return {
        hash,
        submitted: true,
        events: tx.events ?? [],
        vmStatus: tx.vm_status ?? "Executed successfully",
        gasUsed: tx.gas_used ?? "0",
      };
    }
    if (limited && busyPolls < BUSY_POLL_MAX) {
      busyPolls++;
      deadline += BUSY_POLL_MS;
      await sleep(BUSY_POLL_MS);
      continue;
    }
    if (performance.now() > deadline) {
      if (limited) {
        throw new ChainError(`Giao dịch ${hash.slice(0, 12)}… đã gửi nhưng nút chuỗi đang giới hạn số lượt gọi nên chưa đọc được kết quả. Đợi khoảng một phút rồi tải lại trang, đừng ký lại.`);
      }
      if (lastTimedOut) {
        throw new ChainError(`Fullnode không phản hồi khi chờ xác nhận giao dịch ${hash.slice(0, 12)}…`);
      }
      throw new ChainError(`Giao dịch ${hash.slice(0, 12)}… chưa được xác nhận sau ${timeoutMs / 1000}s`);
    }
    await sleep(600);
  }
}

/**
 * Chế độ diễn tập: ký thật nhưng không gửi.
 *
 * Tham chiếu trả về là SHA3-256 của nội dung đã ký, đúng dạng 0x + 64 hex mà
 * backend đòi hỏi, nhưng nó KHÔNG phải mã giao dịch — chỗ nào hiển thị cũng
 * phải nói rõ. Có thời điểm ký trong đó nên hai lần gọi giống hệt nhau vẫn ra
 * hai tham chiếu khác nhau.
 */
function signLocally(wallet: UnlockedWallet, fn: string, args: unknown[]): TxOutcome {
  const intent = {
    chainId: CHAIN.chainId,
    sender: wallet.address,
    function: fn,
    arguments: args,
    signedAt: new Date().toISOString(),
  };
  const signature = ed25519.sign(enc.encode(canonicalize(intent)), wallet.keyPair.privateKey);
  return {
    hash: sha3_256Hex({ intent, signature: toHex(signature) }),
    submitted: false,
    events: [],
    vmStatus: "Ký cục bộ — chưa gửi lên chuỗi",
    gasUsed: "0",
  };
}

/** Khoá riêng bị ghi đè bằng 0 khi ví khoá (useWallet.lock) — đừng ký bằng nó. */
function assertUnlocked(wallet: UnlockedWallet): void {
  if (wallet.keyPair.privateKey.every((b) => b === 0)) throw new ChainError("Ví đã khoá — mở lại ví rồi thử lại.");
}

/**
 * Mã abort của Move chẳng nói gì với người dùng cuối. Dịch những mã hay gặp
 * sang câu tiếng Việt kèm "(mã lỗi N)"; KHÔNG đưa vm_status thô vào thông điệp
 * (không "Move abort", không địa chỉ dài): chuỗi thô vẫn nằm ở `ChainError.detail`
 * để tra cứu. Chuỗi lạ thì rút gọn địa chỉ hex dài thành 0x + 4 đầu + "…" + 4 cuối.
 */
export function readableVmStatus(raw: string): string {
  const code = moveAbortCode(raw);
  if (code !== null) {
    const known = ABORT_MESSAGES[code];
    if (known) return `${known} (mã lỗi ${code})`;
    const mod = raw.match(new RegExp(`::(${PKG_MODULES})\\b`, "i"));
    if (mod?.[1]) return `Giao dịch bị chuỗi từ chối (${mod[1]}, mã lỗi ${code})`;
  }
  const table: [RegExp, string][] = [
    [/INSUFFICIENT_BALANCE|OUT_OF_GAS/i, "Không đủ gas — bấm “Nhận token” rồi thử lại"],
    [/INVALID_AUTH_KEY/i, "Khoá của ví này đã được thay trên chuỗi — hãy khoá ví rồi mở lại; vẫn lỗi thì khôi phục bằng 12 từ mới nhất"],
    [/SEQUENCE_NUMBER_TOO_OLD/i, "Số thứ tự giao dịch đã cũ — thử lại"],
  ];
  for (const [re, msg] of table) if (re.test(raw)) return msg;
  const short = raw
    .replace(/Move abort in\s*/gi, "")
    .replace(/0x([0-9a-f]{20,})/gi, (_m, h: string) => `0x${h.slice(0, 4)}…${h.slice(-4)}`);
  return `Giao dịch thất bại: ${short}`;
}

/**
 * Bắt theo MÃ chứ không theo tên: hằng số lỗi nằm ở `vnu::errors` còn lệnh
 * abort chạy ở module khác, nên `vm_status` không chắc có kèm tên. Bảng cũ
 * bắt theo tên và ghi nhầm mã root là 0x1f4 (= 500) thay vì 0x3e9 (= 1001).
 * Chỉ nhận abort từ ba module của gói để mã trùng số của framework không bị
 * dịch nhầm. Gói v2 không còn `vc_registry`; thay bằng `vc_anchor` và `status_list`.
 */
export function moveAbortCode(raw: string): number | null {
  const m = raw.match(new RegExp(`::(?:${PKG_MODULES})\\b[^:]*:\\s*(?:[A-Za-z_]+\\()?0x([0-9a-f]+)\\b`, "i"));
  return m?.[1] ? parseInt(m[1], 16) : null;
}

/** Đối chiếu với `contracts-v2/sources/utils/errors.move` — đổi mã ở đó thì đổi ở đây. */
export const ABORT_MESSAGES: Record<number, string> = {
  1001: "Chỉ tài khoản root mới gọi được hàm này",
  1002: "Địa chỉ này không phải admin",
  1003: "Địa chỉ này đã là admin",
  1004: "Địa chỉ này đã là đơn vị cấp bằng",
  1005: "Địa chỉ này không phải đơn vị cấp bằng",
  1006: "Quyền cấp bằng đang không hoạt động (bị tạm ngưng hoặc thu hồi)",
  1007: "Quyền cấp bằng này đang không bị tạm ngưng",
  1008: "Quyền cấp bằng đã bị thu hồi — phải phê duyệt lại",
  1009: "Admin này đã bị thu hồi",
  1010: "Địa chỉ này không phải admin đang hoạt động",
  1011: "Không có quyền thực hiện thao tác này",
  1012: "Quyền cấp bằng đã hết hạn, hoặc hạn yêu cầu vượt hạn của người uỷ quyền",
  1013: "Loại văn bằng vượt quá phạm vi được uỷ quyền",
  1014: "Không có đề cử root nào đang chờ",
  1015: "Ví này không phải địa chỉ đang được đề cử làm root",
  1016: "Một địa chỉ không được vừa là admin vừa là đơn vị cấp bằng, và không được cấp quyền cho địa chỉ đang được đề cử làm root",
  1017: "Quyền cấp bằng này không có bit uỷ quyền",
  1018: "Không được tác động lên DID của root hoặc admin khác",
  1019: "Đơn vị uỷ quyền cho bạn không còn hiệu lực — liên hệ admin",
  1020: "Loại văn bằng không hợp lệ: mỗi văn bằng đúng một trong 1, 2, 4, 8, 16; phạm vi quyền phải khác rỗng",
  1021: "Không thể đề cử địa chỉ này làm root",
  1023: "Địa chỉ root khởi tạo không hợp lệ (không được là 0x0)",
  1024: "Quản trị viên này đang không bị tạm ngưng",
  1030: "Khoảng thời gian cửa sổ không hợp lệ: bắt đầu không được ở tương lai, kết thúc phải sau bắt đầu (và không quá hiện tại khi đóng)",
  1031: "Đơn vị này đã có tối đa 8 cửa sổ bất tín nhiệm",
  1032: "Không có cửa sổ bất tín nhiệm với chỉ số này",
  1033: "Cửa sổ này đã đóng, không đóng lại được",
  1034: "Địa chỉ này chưa từng có vai trò đơn vị cấp",
  1035: "Đơn vị kế nhiệm không hợp lệ: trùng chính nó hoặc tạo vòng",
  1036: "Quản trị viên chỉ mở được tối đa 2 cửa sổ bất tín nhiệm cho mỗi đơn vị — phần còn lại dành cho root",
  1037: "Đơn vị cũ chưa từng có vai trò đơn vị cấp bằng",
  1038: "Đơn vị cũ đã có đơn vị kế nhiệm — chỉ root mới ghi đè được",
  2001: "Chuỗi DID này đã được đăng ký",
  2002: "Không tìm thấy DID",
  2003: "DID của địa chỉ này đang không hoạt động",
  2004: "DID không ở trạng thái tạm ngưng",
  2005: "DID đã bị thu hồi",
  2006: "Địa chỉ này chưa đăng ký DID trên chuỗi",
  2007: "Địa chỉ này đã có DID",
  2008: "CID không hợp lệ",
  2009: "Phiên bản DID đã thay đổi — tải lại rồi thử lại",
  2010: "DID không do chính bạn tạm ngưng — phải nhờ admin mở",
  2011: "Chuỗi DID phải kết thúc bằng chính địa chỉ ví của bạn",
  2012: "DID do chính chủ tự khoá — chỉ chủ sở hữu mở lại được",
  2013: "DID của địa chỉ này đã bị thu hồi vĩnh viễn — hãy lập ví mới và nhờ admin cấp lại văn bằng",
  2020: "Khoá công khai không đúng 32 byte",
  2021: "Khoá này ví đã từng dùng — hãy tạo khoá mới",
  2022: "Khoá này thuộc về một địa chỉ khác",
  2023: "Ví này đã đổi khoá đến số lần tối đa",
  2024: "Chuỗi chưa áp khoá mới — khoá cũ vẫn dùng được",
  // Credential (gói v3): 3004, 3011, 3017-3020, 3022, 3023, 3025-3027, 3030-3034. 3021, 3024 (và 4006) đã bỏ ở v3 nên không dịch nữa.
  3004: "Văn bằng đã bị thu hồi",
  3011: "Lô không hợp lệ: 1–1024 mục, chỉ số tăng nghiêm ngặt, không trùng",
  3017: "Gốc Merkle của lô này đã được neo trên chuỗi — mỗi lô chỉ neo một lần; tải lại trang rồi cấp lô mới",
  3018: "Trên chuỗi chưa có gốc Merkle này",
  3019: "Gốc Merkle này đã bị thu hồi trên chuỗi",
  3020: "Dải chỉ số vượt giới hạn 131072 của danh sách trạng thái của đơn vị",
  3022: "Đơn vị cấp này chưa có danh sách trạng thái trên chuỗi (chưa cấp văn bằng nào)",
  3023: "Loại danh sách trạng thái không hợp lệ (chỉ có 0 = thu hồi, 1 = tạm ngưng)",
  3025: "Chỉ đơn vị đã cấp, đơn vị cấp trên hiện hành hoặc quản trị viên mới đổi được trạng thái văn bằng này",
  3026: "Chỉ số này chưa được cấp cho văn bằng nào (còn ở phía sau chỉ số kế tiếp của đơn vị)",
  3027: "Văn bằng đang tạm ngưng — nhờ quản trị viên kích hoạt lại hoặc thu hồi trước",
  3030: "Gốc Merkle này đã bị tạm ngưng",
  3031: "Gốc Merkle này đang không bị tạm ngưng",
  3032: "Mã lý do không hợp lệ (0 đến 8)",
  3033: "Chỉ số bắt đầu của lô không khớp chỉ số kế tiếp của đơn vị (có lô khác vừa được neo) — tải lại rồi cấp lại",
  3034: "Văn bằng này đang không bị tạm ngưng",
  4001: "Mã băm phải đúng 32 byte",
  4004: "Cỡ trang không hợp lệ (phải lớn hơn 0 và không vượt mức tối đa)",
  4005: "Kết quả quá lớn — dùng bản phân trang",
};
