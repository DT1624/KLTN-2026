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
 * nhất liên quan tới token là `faucet()` — xin token testnet để CÓ GAS mà gọi
 * hàm entry của hợp đồng.
 */
import { ed25519 } from "@noble/curves/ed25519";
import { canonicalize, sha3_256Hex, type UnlockedWallet } from "./wallet";
import { hexToBytes, signingMessage } from "./bcs";
import { REASON_CODES, reasonLabel } from "./constants";

// ---------- Cấu hình ----------

const env = import.meta.env;

export const CHAIN = {
  fullnode: (env.VITE_CHAIN_FULLNODE ?? "https://testnet.movementnetwork.xyz/v1").replace(/\/$/, ""),
  faucet: (env.VITE_CHAIN_FAUCET ?? "https://faucet.testnet.movementnetwork.xyz").replace(/\/$/, ""),
  explorer: (env.VITE_CHAIN_EXPLORER ?? "https://explorer.movementnetwork.xyz/txn").replace(/\/$/, ""),
  chainId: Number(env.VITE_CHAIN_ID ?? 250),
  /** Địa chỉ gói Move. Một biến duy nhất cho cả hệ thống — xem `chain.env`. */
  contract: env.VITE_CONTRACT_ADDRESS ?? "",
} as const;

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
} as const;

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
  revokeAdmin: `${MODULE.authority}::revoke_admin`,
  approveIssuer: `${MODULE.authority}::approve_issuer`,
  suspendIssuer: `${MODULE.authority}::suspend_issuer`,
  reactivateIssuer: `${MODULE.authority}::reactivate_issuer`,
  revokeIssuer: `${MODULE.authority}::revoke_issuer`,
  renewIssuer: `${MODULE.authority}::renew_issuer`,

  proposeRoot: `${MODULE.authority}::propose_root`,
  acceptRoot: `${MODULE.authority}::accept_root`,
  cancelRootTransfer: `${MODULE.authority}::cancel_root_transfer`,

  adminSuspendDid: `${MODULE.authority}::admin_suspend_did`,
  adminReactivateDid: `${MODULE.authority}::admin_reactivate_did`,
  adminRevokeDid: `${MODULE.authority}::admin_revoke_did`,

  // Gói v2: cấp = neo MỘT gốc Merkle cho cả lô; đổi trạng thái = bật bit theo chỉ số
  // trong danh sách của đơn vị cấp. Issuer, issuer cha và admin dùng chung ba hàm
  // status_list — hợp đồng tự phân quyền theo người ký.
  anchorBatch: `${MODULE.vcAnchor}::anchor_batch`,
  reissue: `${MODULE.vcAnchor}::reissue`,
  adminRevokeRoot: `${MODULE.vcAnchor}::admin_revoke_root`,
  statusRevoke: `${MODULE.statusList}::revoke`,
  statusSuspend: `${MODULE.statusList}::suspend`,
  statusReinstate: `${MODULE.statusList}::reinstate`,

  // Bản "có mã lý do" (gói sau nâng cấp): lý do là số u8 (REASON_CODES), không ghi văn bản tự do lên chuỗi.
  // Gói chưa nâng cấp (vd. production) không có các hàm này: xem `isFunctionMissing` và `runWithReason`.
  revokeAdminCoded: `${MODULE.authority}::revoke_admin_coded`,
  suspendIssuerCoded: `${MODULE.authority}::suspend_issuer_coded`,
  reactivateIssuerCoded: `${MODULE.authority}::reactivate_issuer_coded`,
  revokeIssuerCoded: `${MODULE.authority}::revoke_issuer_coded`,
  adminSuspendDidCoded: `${MODULE.authority}::admin_suspend_did_coded`,
  adminReactivateDidCoded: `${MODULE.authority}::admin_reactivate_did_coded`,
  adminRevokeDidCoded: `${MODULE.authority}::admin_revoke_did_coded`,
  adminRevokeRootCoded: `${MODULE.vcAnchor}::admin_revoke_root_coded`,
  statusRevokeCoded: `${MODULE.statusList}::revoke_coded`,
  statusSuspendCoded: `${MODULE.statusList}::suspend_coded`,
  statusReinstateCoded: `${MODULE.statusList}::reinstate_coded`,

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
  resolveDidByOwner: `${MODULE.didRegistry}::resolve_did_by_owner`,
  hasActiveDid: `${MODULE.didRegistry}::has_active_did`,
  isActiveAdmin: `${MODULE.authority}::is_active_admin`,
  isActiveIssuer: `${MODULE.authority}::is_active_issuer`,
  canDelegate: `${MODULE.authority}::can_delegate`,
  getRootAdmin: `${MODULE.authority}::get_root_admin`,
  getPendingRoot: `${MODULE.authority}::get_pending_root`,
  getInfo: `${MODULE.authority}::get_info`,
  /** Bản ghi vai trò hiện hành (struct RoleRecord); không có vai trò ⇒ abort. */
  getRole: `${MODULE.authority}::get_role`,
  /** Địa chỉ đã cấp quyền uỷ quyền cho issuer (0x0 nếu cấp trực tiếp). */
  getDelegator: `${MODULE.authority}::get_delegator`,
  /** Bản ghi DID đầy đủ — cần trường `suspended_by` (ai đã khoá DID). */
  getDidByOwner: `${MODULE.didRegistry}::get_did_by_owner`,
  /** (exists, issuer, vc_type, count, anchored_at, revoked, revoked_at) của một gốc Merkle. */
  getRoot: `${MODULE.vcAnchor}::get_root`,
  /** (used, revoked, suspended) của một chỉ số trong danh sách trạng thái của đơn vị cấp. */
  getStatus: `${MODULE.statusList}::get_status`,
  getStatusList: `${MODULE.statusList}::get_status_list`,
  /** Mọi chỉ số trạng thái của một lô đã neo (vector<u64>); gốc chưa neo ⇒ []. */
  getRootIndices: `${MODULE.vcAnchor}::get_root_indices`,
  /** (held, by, at, reason_code) của một gốc Merkle. */
  isRootSuspended: `${MODULE.rootHold}::is_root_suspended`,
  /** (valid, window_index): đơn vị có KHÔNG nằm trong cửa sổ bất tín nhiệm tại thời điểm t. */
  issuerValidAt: `${MODULE.trustWindow}::issuer_valid_at`,
  getWindows: `${MODULE.trustWindow}::get_windows`,
  /** Đơn vị kế nhiệm; 0x0 nếu không có. */
  getSuccessor: `${MODULE.trustWindow}::get_successor`,
  /** Ảnh chụp đơn vị cấp (DID, vai trò, ba dải bit) và lô văn bằng: một lời gọi thay nhiều lời gọi lẻ. */
  getIssuerSnapshot: `${MODULE.verifierView}::get_issuer_snapshot`,
  getBatchSnapshot: `${MODULE.verifierView}::get_batch_snapshot`,
  /** Gói gọn cho bên xác minh (đơn vị, người giữ, gốc): thay 5 lời gọi lẻ bằng một. */
  getVerifyBundle: `${MODULE.verifierView}::get_verify_bundle`,
  /** Như getVerifyBundle, thêm trạng thái khoá đơn vị cấp lúc neo và khoá xác thực hiện hành của người giữ. */
  getVerifyBundleWithKeys: `${MODULE.verifierView}::get_verify_bundle_with_keys`,
  /** Mọi khoá địa chỉ từng dùng; [] = chưa đổi khoá lần nào. */
  getKeyHistory: `${MODULE.keyHistory}::get_key_history`,
  /** (in_history, owner, is_current): địa chỉ của một khoá công khai. */
  findOwnerByKey: `${MODULE.keyHistory}::find_owner_by_key`,
} as const;

/** Bảng mã lý do (u8) nằm ở constants.ts để verify.ts dùng được; xuất lại ở đây cho nơi gửi giao dịch. */
export { REASON_CODES, reasonLabel };
/** Thân yêu cầu gửi dịch vụ: đúng MỘT trong `reasonCode` (hàm *_coded) hoặc `reason` (hàm cũ, nhãn của mã). */
export const reasonBody = (code: number, coded: boolean): { reasonCode: number } | { reason: string } =>
  coded ? { reasonCode: code } : { reason: reasonLabel(code) };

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

/**
 * Lỗi "gói trên chuỗi chưa có hàm/module này" (gói chưa nâng cấp): fullnode trả 400/404 cho view, hoặc giao dịch
 * thất bại với FUNCTION_RESOLUTION_FAILURE. Khác lỗi mạng và khác abort Move của hàm CÓ tồn tại: bên gọi dùng nó
 * để rơi về đường cũ thay vì coi là "chuỗi không trả lời". Chỉ nhận ChainError; lỗi của dịch vụ không bao giờ khớp.
 */
export function isFunctionMissing(e: unknown): boolean {
  if (!(e instanceof Error) || e.name !== "ChainError") return false;
  const st = (e as ChainError).status;
  if (st !== undefined && st !== 400 && st !== 404) return false;
  let raw = e.message;
  try { raw += " " + JSON.stringify((e as ChainError).detail ?? ""); } catch { /* detail không tuần tự hoá được: chỉ xét message */ }
  // Thông điệp thật của fullnode Movement (đo 07/12, HTTP 400, error_code "invalid_input"):
  // (1) `Module ModuleId { address: 9ef9…, name: Identifier("verifier_view") } can't be found`
  // (2) `could not find entry function by 0x9ef9…::status_list::khong_co_ham`
  // (3) encode_submission: `The given transaction is invalid: Failed to parse transaction payload: ` + (1) hoặc (2)
  return /module_not_found|function_not_found|FUNCTION_RESOLUTION_FAILURE|LINKER_ERROR|LOOKUP_FAILED|(?:function|module)\b[^"]{0,120}\bnot found|not found\b[^"]{0,120}\b(?:function|module)|(?:failed|unable) to (?:find|resolve) (?:function|module)|cannot find (?:function|module)|ModuleId \{[\s\S]{0,300}?\} can't be found|could not find (?:entry |view )?function by/i.test(raw);
}

/** Hết giờ chờ phản hồi (khác lỗi mạng). */
class ChainTimeout extends ChainError {}

/** Giới hạn chờ phản hồi (ms); đọc lúc gọi nên ghi đè được. Ghi = gửi giao dịch / faucet. */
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
        const r = await fetch(CHAIN.fullnode + path, { ...init, signal });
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
    const msg =
      typeof body === "object" && body && "message" in body
        ? String((body as { message: unknown }).message)
        : `Fullnode trả lỗi ${res.status}`;
    throw new ChainError(msg, body, res.status);
  }
  return body as T;
}

const jsonPost = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});

// ---------- Đọc trạng thái tài khoản ----------

export async function getSequenceNumber(address: string): Promise<string> {
  try {
    const info = await node<{ sequence_number: string }>(`/accounts/${address}`);
    return info.sequence_number;
  } catch {
    // Tài khoản chưa tồn tại trên chuỗi (chưa nhận đồng nào) — chuỗi coi
    // sequence là 0, nhưng giao dịch vẫn sẽ hỏng vì không có gas.
    return "0";
  }
}

/** Số dư tính bằng octas (1 MOVE = 100.000.000 octas). */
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
export const formatMove = (octas: bigint): string =>
  (Number(octas) / Number(OCTAS)).toLocaleString("vi-VN", { maximumFractionDigits: 4 });

/**
 * Tự phục vụ gas.
 *
 * Mỗi tài khoản tự xin token testnet cho chính mình — KHÔNG có chuyện tài khoản
 * này gửi token cho tài khoản kia, hệ thống không có chức năng đó. Token ở đây
 * chỉ để trả phí gọi hàm entry (`register_did`, `issue_vc`, `approve_issuer`…).
 */
export async function faucet(address: string, amount = 100_000_000): Promise<bigint> {
  const before = await getBalance(address);
  const res = await withTimeout("Faucet", FULLNODE_TIMEOUT_MS.write, async (signal) => {
    const r = await fetch(`${CHAIN.faucet}/mint?amount=${amount}&address=${address}`, { method: "POST", signal });
    return { ok: r.ok, status: r.status };
  });
  if (!res.ok) {
    throw new ChainError(
      `Faucet từ chối (${res.status}). Thường là do xin quá nhiều lần trong thời gian ngắn — chờ vài phút rồi thử lại.`,
    );
  }
  // Faucet trả về ngay khi đã gửi giao dịch, số dư chưa chắc đã lên.
  for (let i = 0; i < 20; i++) {
    const now = await getBalance(address);
    if (now > before) return now;
    await sleep(700);
  }
  return before;
}

/** Bảo đảm đủ gas trước khi ký; thiếu thì tự xin. Trả về số dư cuối cùng. */
export async function ensureGas(address: string, min = 20_000_000n): Promise<bigint> {
  const bal = await getBalance(address);
  if (bal >= min) return bal;
  return faucet(address);
}

// ---------- Hàm view ----------

export async function view<T = unknown[]>(fn: string, args: unknown[] = []): Promise<T> {
  return node<T>("/view", jsonPost({ function: fn, type_arguments: [], arguments: args }));
}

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

const MAX_GAS = "200000";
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
  opts: { live?: boolean; expiresAt?: number; onPhase?: (phase: "signing" | "waiting") => void } = {},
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
  const payload = {
    type: "entry_function_payload",
    function: fn,
    type_arguments: [] as string[],
    arguments: typeof argsOrBuild === "function" ? argsOrBuild(sequence) : argsOrBuild,
  };

  const tx = {
    sender: wallet.address,
    sequence_number: sequence,
    max_gas_amount: MAX_GAS,
    gas_unit_price: price,
    expiration_timestamp_secs: String(opts.expiresAt ?? Math.floor(Date.now() / 1000) + EXPIRY_SECONDS),
    payload,
  };

  // Fullnode BCS hoá hộ và trả về đúng chuỗi byte cần ký.
  const message = await node<string>(
    "/transactions/encode_submission",
    jsonPost(tx),
  );
  phase("signing");
  // Ví TỰ dựng lại thông điệp và so từng byte với bản fullnode trả về (W-01).
  // Lệch là fullnode muốn ví ký một giao dịch khác thứ người dùng vừa bấm.
  const toSign = hexToBytes(message);
  const mine = signingMessage(tx, CHAIN.chainId);
  if (toHex(mine) !== toHex(toSign)) {
    throw new ChainError(
      "Fullnode trả về thông điệp ký KHÔNG khớp giao dịch đang gửi — ví đã từ chối ký. Kiểm tra lại VITE_CHAIN_FULLNODE.",
    );
  }
  assertUnlocked(wallet);
  const signature = ed25519.sign(toSign, wallet.keyPair.privateKey);

  const pending = await node<{ hash: string }>(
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
  return waitForTx(pending.hash);
}

/** Chờ giao dịch rời khỏi trạng thái pending rồi kiểm tra nó thành công. */
export async function waitForTx(hash: string, timeoutMs = 45_000): Promise<TxOutcome> {
  // Đồng hồ đơn điệu: giờ máy bị chỉnh giữa chừng không làm bỏ cuộc sớm (giao dịch vẫn đang chờ) hay chờ mãi.
  const deadline = performance.now() + timeoutMs;
  let lastTimedOut = false;
  for (;;) {
    const tx = await node<{
      type: string;
      success?: boolean;
      vm_status?: string;
      gas_used?: string;
      events?: ChainEvent[];
    }>(`/transactions/by_hash/${hash}`).catch((e) => {
      lastTimedOut = e instanceof ChainTimeout;
      return null;
    });

    if (tx && tx.type !== "pending_transaction") {
      if (!tx.success) {
        throw new ChainError(readableVmStatus(tx.vm_status ?? "giao dịch thất bại"), tx);
      }
      return {
        hash,
        submitted: true,
        events: tx.events ?? [],
        vmStatus: tx.vm_status ?? "Executed successfully",
        gasUsed: tx.gas_used ?? "0",
      };
    }
    if (performance.now() > deadline) {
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
    const mod = raw.match(/::(authority|did_registry|vc_anchor|status_list|root_hold|trust_window|key_history)\b/i);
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
  const m = raw.match(/::(?:authority|did_registry|vc_anchor|status_list|root_hold|trust_window|key_history)\b[^:]*:\s*(?:[A-Za-z_]+\()?0x([0-9a-f]+)\b/i);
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
  1030: "Khoảng thời gian cửa sổ không hợp lệ: bắt đầu không được ở tương lai, kết thúc phải sau bắt đầu (và không quá hiện tại khi đóng)",
  1031: "Đơn vị này đã có tối đa 8 cửa sổ bất tín nhiệm",
  1032: "Không có cửa sổ bất tín nhiệm với chỉ số này",
  1033: "Cửa sổ này đã đóng, không đóng lại được",
  1034: "Địa chỉ này chưa từng có vai trò đơn vị cấp",
  1035: "Đơn vị kế nhiệm không hợp lệ: trùng chính nó hoặc tạo vòng",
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
  // Credential (gói v2): 3004, 3011, 3017-3027. Các mã chỉ có ở gói v1 đã xoá khỏi errors.move nên không dịch nữa.
  3004: "Văn bằng đã bị thu hồi",
  3011: "Danh sách không hợp lệ: 1–256 văn bằng, không trùng, sắp theo số hiệu tăng dần",
  3017: "Gốc Merkle của lô này đã được neo trên chuỗi — mỗi lô chỉ neo một lần; tải lại trang rồi cấp lô mới",
  3018: "Trên chuỗi chưa có gốc Merkle này",
  3019: "Gốc Merkle này đã bị thu hồi trên chuỗi",
  3020: "Chỉ số trạng thái vượt giới hạn 131072 của danh sách — xin lại chỉ số rồi thử lại",
  3021: "Có chỉ số trạng thái đã được dùng cho văn bằng khác — tải lại để xin chỉ số mới rồi cấp lại",
  3022: "Đơn vị cấp này chưa có danh sách trạng thái trên chuỗi (chưa cấp văn bằng nào)",
  3023: "Loại danh sách trạng thái không hợp lệ",
  3024: "Lý do dài quá 64 byte — rút ngắn lý do rồi ký lại",
  3025: "Chỉ đơn vị đã cấp, đơn vị cấp trên hiện hành hoặc quản trị viên mới đổi được trạng thái văn bằng này",
  3026: "Chỉ số trạng thái này chưa được cấp cho văn bằng nào",
  3027: "Văn bằng cũ đang tạm ngưng — nhờ quản trị viên kích hoạt lại hoặc thu hồi trước khi cấp lại",
  3030: "Gốc Merkle này đã bị tạm ngưng",
  3031: "Gốc Merkle này đang không bị tạm ngưng",
  3032: "Mã lý do không hợp lệ (0 đến 8)",
  4001: "Mã băm phải đúng 32 byte",
  4005: "Kết quả quá lớn — dùng bản phân trang",
  4006: "Hợp đồng đã được khởi tạo",
};
