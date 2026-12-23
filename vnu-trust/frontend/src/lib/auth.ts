import { api, ApiError, session, type Entity, type Role } from "./api";
import { signMessage, type UnlockedWallet } from "./wallet";

/**
 * Đăng nhập theo cơ chế thách thức - đáp ứng.
 * Không có mật khẩu nào rời khỏi trình duyệt; chỉ chữ ký được gửi đi.
 */
/**
 * Chuỗi được ký khi đăng nhập — phải khớp từng ký tự với ChallengeMessage() ở
 * backend Go (bất biến #5).
 */
export function challengeMessage(address: string, nonce: string): string {
  return ["VNU-Trust xac thuc dang nhap", `dia chi: ${address}`, `nonce: ${nonce}`].join("\n");
}

/** Hình dạng nonce hai backend phát ra: uuid + "." + 32 hex. */
const NONCE_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[0-9a-f]{32}$/;

/** Địa chỉ ví chưa ghi danh trên máy chủ (401 "chưa đăng ký") — giao diện chuyển sang bước đăng ký. */
export class NotRegisteredError extends Error {
  constructor(message = "Tài khoản chưa đăng ký trong hệ thống") {
    super(message);
    this.name = "NotRegisteredError";
  }
}

const isNotRegistered = (e: unknown) =>
  e instanceof ApiError && e.status === 401 && /chưa đăng ký/i.test(e.message);

export interface LoginResult {
  token: string;
  role: Role;
  entity: { role: Role; did: string; address?: string; label?: string | null };
}

export async function login(wallet: UnlockedWallet): Promise<LoginResult> {
  let challenge: { nonce: string; message: string; expiresAt: string };
  try {
    challenge = await api.postAnonymous<{ nonce: string; message: string; expiresAt: string }>(
      "/auth/challenge",
      { address: wallet.address },
    );
  } catch (e) {
    if (isNotRegistered(e)) throw new NotRegisteredError((e as Error).message);
    throw e;
  }
  const { nonce, message } = challenge;
  // Ví TỰ dựng chuỗi cần ký, không ký nguyên văn thứ máy chủ gửi về (W-02).
  // Ký mù chuỗi của máy chủ thì máy chủ bị chiếm có thể đưa một bản trình bày
  // (VP) hay văn bằng bất kỳ vào ô "message" — chữ ký đăng nhập dùng chung khoá
  // nên chính nó thành proofValue hợp lệ cho tài liệu giả.
  const expected = challengeMessage(wallet.address, nonce);
  if (!NONCE_RE.test(nonce) || message !== expected) {
    throw new Error("Máy chủ yêu cầu ký một chuỗi không phải thông điệp đăng nhập — đã từ chối ký");
  }
  const signature = signMessage(wallet, expected);
  let res: { token: string; entity: LoginResult["entity"] };
  try {
    res = await api.postAnonymous<{ token: string; entity: LoginResult["entity"] }>("/auth/verify", {
      address: wallet.address,
      nonce,
      signature,
      publicKeyHex: wallet.publicKeyHex, // ví vừa đổi khoá thì máy chủ còn ghi khoá cũ
    });
  } catch (e) {
    if (isNotRegistered(e)) throw new NotRegisteredError((e as Error).message);
    throw e;
  }
  session.set(res.token);
  return { token: res.token, role: res.entity.role, entity: res.entity };
}

/** Đăng ký tài khoản (luôn là holder; vai trò thật do chuỗi quyết định khi đăng nhập). Không gửi `role`. */
export async function registerEntity(wallet: UnlockedWallet, email?: string): Promise<void> {
  await api.postAnonymous("/entities/register", {
    address: wallet.address,
    publicKeyHex: wallet.publicKeyHex,
    did: wallet.did,
    label: wallet.label,
    ...(email ? { email } : {}),
  });
}

/** Tra hồ sơ công khai theo địa chỉ; chưa ghi danh (404) thì trả null. */
export async function lookupEntity(address: string): Promise<Entity | null> {
  try {
    return await api.getAnonymous<Entity>(`/entities/by-address/${address}`);
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) return null;
    throw e;
  }
}

/** Đã ghi danh thì thôi, chưa thì đăng ký (holder). Trả true nếu vừa đăng ký. */
export async function ensureRegistered(
  wallet: UnlockedWallet,
  opts: { label?: string; email?: string } = {},
): Promise<boolean> {
  if (await lookupEntity(wallet.address)) return false;
  const w = opts.label !== undefined ? { ...wallet, label: opts.label } : wallet;
  await registerEntity(w, opts.email);
  return true;
}

export const logout = () => session.clear();
