/**
 * ĐỔI KHOÁ VÍ, giữ nguyên địa chỉ và DID. Thứ tự bắt buộc, để đứt ở bất kỳ đâu cũng không mất tài khoản:
 *
 *   1. prepareRotation  sinh khoá mới, ghi xuống máy (mã hoá), đọc lại được rồi mới trả 12 từ
 *   2. (giao diện)      người dùng chép 12 từ mới và xác nhận
 *   3. executeRotation  ghi dấu "sắp gửi" → gửi giao dịch → HỎI CHUỖI khoá nào đang dùng → chuyển khoá chính trên máy → đăng nhập lại
 *   4. openWallet       lần mở ví sau: còn khoá mới dở thì hỏi chuỗi; đã áp thì hoàn tất, chưa thì giữ nguyên cả hai khoá
 *
 * Kết luận luôn lấy từ chuỗi, không lấy từ việc giao dịch báo lỗi hay hết giờ chờ: giao dịch vẫn có thể vào khối sau đó.
 * Khoá cũ không bao giờ bị xoá; nó chuyển sang danh sách chỉ để giải mã.
 */
import { ed25519 } from "@noble/curves/ed25519";
import { concatBytes, hexToBytes, utf8ToBytes, bytesToHex } from "@noble/hashes/utils";
import { ENTRY, EXPIRY_SECONDS, accountAuthKey, ledgerTime, submitEntry, type TxOutcome } from "./chain";
import { resetBackupAfterRotation } from "./backup";
import { clearPending, loadPending } from "./vpRequest";
import {
  addressFromPublicKeyHex, discardNextKey, getKeystore, markNextSent, openNextKey, promoteNextKey, stageNextKey, unlockWallet,
  type UnlockedWallet,
} from "./wallet";

/** Chờ thêm sau hạn giao dịch rồi mới cho huỷ: nút trả lời có thể chậm hơn nút nhận giao dịch. */
const CANCEL_MARGIN_S = 60;
/** Giao dịch đã thành công mà nút vẫn trả khoá cũ (nút chậm): hỏi lại chừng này lần. */
const SETTLE_TRIES = 6;

const raw = (h: string) => hexToBytes(h.replace(/^0x/i, "").padStart(64, "0"));
/** BCS vector<u8>: ULEB128(độ dài) ‖ byte; mọi vector ở đây ngắn hơn 128 byte. */
const vec = (b: Uint8Array) => concatBytes(Uint8Array.of(b.length), b);

/**
 * Chuỗi byte mà khoá cũ và khoá mới CÙNG ký để framework nhận đổi khoá:
 * BCS(TypeInfo{0x1, "account", "RotationProofChallenge"}) ‖ BCS(challenge). Véc-tơ: tests/fixtures/rotation-proof-vector.json.
 */
export function rotationProofMessage(i: { sequence: string | bigint; address: string; authKey: string; newPublicKeyHex: string }): Uint8Array {
  const seq = new Uint8Array(8);
  new DataView(seq.buffer).setBigUint64(0, BigInt(i.sequence), true);
  return concatBytes(
    raw("1"), vec(utf8ToBytes("account")), vec(utf8ToBytes("RotationProofChallenge")),
    seq, raw(i.address), raw(i.authKey), vec(raw(i.newPublicKeyHex)),
  );
}

/** Chỗ nối với chuỗi, để bài kiểm dựng được từng điểm đứt. */
export interface RotationDeps {
  authKeyOf: (address: string) => Promise<string>;
  ledgerTime: () => Promise<number>;
  submit: (wallet: UnlockedWallet, build: (sequence: string) => unknown[], expiresAt: number, onPhase?: (p: "signing" | "waiting") => void) => Promise<TxOutcome>;
  pause: (ms: number) => Promise<void>;
}
const realDeps: RotationDeps = {
  authKeyOf: accountAuthKey,
  ledgerTime,
  submit: (w, build, expiresAt, onPhase) => submitEntry(w, ENTRY.rotateKey, build, { expiresAt, onPhase }),
  pause: (ms) => new Promise((r) => setTimeout(r, ms)),
};

export type Settled =
  /** Không có lần đổi khoá nào dở. */
  | "none"
  /** Chuỗi đã dùng khoá mới; máy này vừa chuyển sang khoá mới. */
  | "done"
  /** Chuỗi vẫn dùng khoá cũ; cả hai khoá còn nguyên trên máy, có thể tiếp tục. */
  | "pending";

/** Tài khoản mang khoá thứ ba: đã đổi khoá ở nơi khác. Không đụng gì tới dữ liệu trên máy. */
export class ForeignKeyError extends Error {
  constructor() { super("Khoá của ví này đã được đổi ở thiết bị khác. Hãy khôi phục ví bằng 12 từ mới nhất"); this.name = "ForeignKeyError"; }
}

// ---------- Việc còn lại sau khi đổi khoá ----------

/**
 * Ghi trên máy lúc chuyển sang khoá mới và giữ tới khi người dùng bấm ẩn: đổi khoá có thể hoàn tất ở lần mở ví sau, và đăng nhập lại
 * làm trang tải lại từ đầu. `request`: đã huỷ một yêu cầu xác minh đang chờ, vì khoá tạm của nó dẫn từ khoá cũ.
 */
export interface RotatedNote { at: string; request: boolean }
const NOTE_KEY = (address: string) => `vnu-rotated:${address.toLowerCase()}`;

function noteRotated(address: string): void {
  let request = false;
  try {
    request = loadPending(sessionStorage, address) !== null;
    clearPending(sessionStorage, address);
  } catch { /* không có sessionStorage */ }
  try { localStorage.setItem(NOTE_KEY(address), JSON.stringify({ at: new Date().toISOString(), request } satisfies RotatedNote)); } catch { /* bộ nhớ trình duyệt bị chặn */ }
}
export function rotatedNote(address: string): RotatedNote | null {
  try { return JSON.parse(localStorage.getItem(NOTE_KEY(address)) ?? "null") as RotatedNote | null; } catch { return null; }
}
export function dismissRotatedNote(address: string): void {
  try { localStorage.removeItem(NOTE_KEY(address)); } catch { /* bỏ qua */ }
}

/** Chuỗi đã dùng khoá mới nhưng chưa đăng nhập lại được; ví đã bị khoá. */
export class RotatedNotSignedInError extends Error {
  constructor(why: string) {
    super(`Đã đổi khoá xong nhưng chưa đăng nhập lại được (${why}). Hãy mở lại ví ngay khi có mạng để khoá cũ hết hiệu lực trên máy chủ`);
    this.name = "RotatedNotSignedInError";
  }
}

type AuthKeyDeps = Pick<RotationDeps, "authKeyOf">;

/** Đối chiếu lần đổi khoá dở với chuỗi. Không cần mật khẩu. Không đọc được chuỗi ⇒ ném lỗi, không thay đổi gì. */
export async function settleRotation(address: string, deps: AuthKeyDeps = realDeps): Promise<Settled> {
  const rec = await getKeystore(address);
  if (!rec?.next) return "none";
  const authKey = await deps.authKeyOf(address);
  if (authKey === addressFromPublicKeyHex(rec.next.publicKeyHex)) {
    await promoteNextKey(address, rec.next.publicKeyHex);
    resetBackupAfterRotation(address);
    noteRotated(address);
    return "done";
  }
  if (authKey === addressFromPublicKeyHex(rec.publicKeyHex)) return "pending";
  throw new ForeignKeyError();
}

/**
 * Mở ví, biết tới lần đổi khoá dở. Ví không đổi khoá dở: không hỏi chuỗi, như cũ. Hỏi không được thì chỉ mở tiếp bằng khoá cũ
 * khi máy này chưa từng gửi giao dịch; đã gửi mà mở bừa thì có thể dùng khoá đã bị thay.
 */
export async function openWallet(address: string, passphrase: string, deps: AuthKeyDeps = realDeps): Promise<UnlockedWallet> {
  try {
    await settleRotation(address, deps);
  } catch (e) {
    if (e instanceof ForeignKeyError) throw e;
    if ((await getKeystore(address))?.next?.sentUntil !== undefined) {
      throw new Error("Ví đang đổi khoá dở nhưng chưa hỏi được chuỗi khoá nào đang dùng. Cả hai khoá vẫn còn trên máy; hãy thử lại khi có mạng");
    }
  }
  return unlockWallet(address, passphrase);
}

/**
 * Phiên giữ qua F5 còn dùng được không. Không, khi khoá chính trên máy đã là khoá khác (thẻ khác vừa đổi xong, hoặc giao dịch dở
 * vừa được chuỗi áp): phải mở lại bằng mật khẩu để lấy khoá mới.
 */
export async function sessionKeyStillMain(address: string, publicKeyHex: string, deps: AuthKeyDeps = realDeps): Promise<boolean> {
  try {
    await settleRotation(address, deps);
  } catch (e) {
    if (e instanceof ForeignKeyError) return false;
  }
  const rec = await getKeystore(address);
  return !rec || rec.publicKeyHex === publicKeyHex;
}

/** Bước 1: có khoá mới nằm chắc trên máy rồi mới trả về 12 từ để người dùng chép. Gọi lại thì trả đúng khoá đó. */
export async function prepareRotation(address: string, passphrase: string): Promise<{ mnemonic: string; publicKeyHex: string }> {
  // Xin trình duyệt không dọn kho này khi thiếu chỗ; bị từ chối thì vẫn có 12 từ.
  try { await (globalThis.navigator as Navigator | undefined)?.storage?.persist?.(); } catch { /* trình duyệt cũ */ }
  const { mnemonic, publicKeyHex } = await stageNextKey(address, passphrase);
  return { mnemonic, publicKeyHex };
}

/** Hai việc của phiên ví (useWallet) mà đổi khoá phải gọi: đăng nhập bằng ví mới, và khoá ví. */
export interface WalletSession { adopt: (w: UnlockedWallet) => Promise<void>; lock: () => void }

/**
 * Bước 3: gửi giao dịch đổi sang `newPublicKeyHex` (khoá của đúng 12 từ người dùng vừa chép) rồi chuyển khoá chính trên máy.
 * Ném lỗi trước khi chuỗi áp khoá mới ⇒ hai khoá còn nguyên, gọi lại được.
 *
 * Xong thì ĐĂNG NHẬP NGAY bằng khoá mới: từ lúc đó dịch vụ mới ghi khoá mới và chặn khoá cũ, kể cả khi chuỗi im lặng.
 */
export async function executeRotation(
  address: string, passphrase: string, newPublicKeyHex: string, session: WalletSession,
  opts: { onPhase?: (p: "signing" | "waiting") => void } = {}, deps: RotationDeps = realDeps,
): Promise<void> {
  if ((await getKeystore(address))?.publicKeyHex !== newPublicKeyHex) { // thẻ khác có thể đã làm xong
    await sendAndSettle(address, passphrase, newPublicKeyHex, opts, deps);
  }
  const renewed = await unlockWallet(address, passphrase);
  try {
    await session.adopt(renewed);
  } catch (e) {
    session.lock(); // không để phiên của khoá cũ sống tiếp
    throw new RotatedNotSignedInError((e as Error).message);
  }
}

async function sendAndSettle(
  address: string, passphrase: string, newPublicKeyHex: string, opts: { onPhase?: (p: "signing" | "waiting") => void }, deps: RotationDeps,
): Promise<void> {
  const next = await openNextKey(address, passphrase); // đọc từ đĩa, không dùng bản trong bộ nhớ
  if (next.publicKeyHex !== newPublicKeyHex) {
    throw new Error("Khoá mới trên máy không phải khoá của 12 từ vừa chép (lần đổi khoá đã được làm lại ở thẻ khác). Hãy làm lại từ đầu");
  }
  // Giao dịch của lần trước có thể đã vào khối.
  if (await settleRotation(address, deps) === "done") return;
  const current = await unlockWallet(address, passphrase);
  const authKey = addressFromPublicKeyHex(current.publicKeyHex);
  const build = (sequence: string) => {
    const m = rotationProofMessage({ sequence, address, authKey, newPublicKeyHex });
    const sign = (k: Uint8Array) => "0x" + bytesToHex(ed25519.sign(m, k));
    return [current.publicKeyHex, newPublicKeyHex, sign(current.keyPair.privateKey), sign(next.privateKey)];
  };
  const expiresAt = Math.floor(Date.now() / 1000) + EXPIRY_SECONDS;
  await markNextSent(address, newPublicKeyHex, expiresAt);
  let failure: Error | null = null;
  try {
    await deps.submit(current, build, expiresAt, opts.onPhase);
  } catch (e) {
    failure = e as Error;
  }
  for (let i = 0; ; i++) {
    try {
      if (await settleRotation(address, deps) === "done") return;
    } catch (e) {
      if (e instanceof ForeignKeyError) throw e;
      if (i + 1 >= SETTLE_TRIES) {
        throw new Error("Đã gửi yêu cầu đổi khoá nhưng chưa hỏi lại được chuỗi. Cả hai khoá vẫn còn trên máy; hãy mở lại ví khi có mạng để hoàn tất");
      }
    }
    // Giao dịch báo lỗi và chuỗi vẫn giữ khoá cũ: dừng. Nó vẫn có thể vào khối sau, lần mở ví tới sẽ hỏi lại.
    if (failure || i + 1 >= SETTLE_TRIES) break;
    await deps.pause(700);
  }
  throw new Error(`${failure?.message ?? "Chuỗi chưa áp khoá mới"}. Cả hai khoá vẫn còn trên máy: thử lại, hoặc mở lại ví sau vài phút`);
}

/** Huỷ lần đổi khoá dở. Chỉ được khi khoá mới chắc chắn không lên chuỗi nữa: chưa từng gửi, hoặc mọi giao dịch đã gửi đều quá hạn. */
export async function cancelRotation(address: string, deps: Pick<RotationDeps, "authKeyOf" | "ledgerTime"> = realDeps): Promise<void> {
  const rec = await getKeystore(address);
  if (!rec?.next) return;
  // Giờ chuỗi trước, khoá sau: khoá đọc được phải là khoá SAU khi mọi giao dịch đã quá hạn.
  if (rec.next.sentUntil !== undefined && await deps.ledgerTime() <= rec.next.sentUntil + CANCEL_MARGIN_S) {
    throw new Error("Giao dịch đổi khoá đã gửi vẫn còn hạn nên chưa huỷ được. Hãy thử lại sau vài phút");
  }
  // Hỏi cả khi máy này chưa gửi: khoá dở có thể đến từ tệp sao lưu của máy đã gửi.
  if (await deps.authKeyOf(address) !== addressFromPublicKeyHex(rec.publicKeyHex)) {
    throw new Error("Chuỗi không còn dùng khoá cũ nên không huỷ được. Hãy mở lại ví");
  }
  await discardNextKey(address, rec.next);
}
