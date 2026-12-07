/**
 * Mã dùng một lần (challenge) của bản trình bày mà bên xác minh đã thấy, theo ví, lưu trên thiết bị.
 * Chỉ để cảnh báo "mã này đã được dùng"; không gửi đi đâu. Hỏng localStorage thì coi như chưa thấy.
 */
const MAX_SEEN = 500;
const seenKey = (address: string) => `vnu-vp-seen:${address.toLowerCase()}`;

/** challenge → thời điểm thấy (ms). */
export function seenOf(address: string): Map<string, number> {
  try {
    const v = JSON.parse(localStorage.getItem(seenKey(address)) ?? "[]");
    const m = new Map<string, number>();
    if (Array.isArray(v)) {
      for (const e of v) {
        if (Array.isArray(e) && typeof e[0] === "string" && typeof e[1] === "number") m.set(e[0], e[1]);
      }
    }
    return m;
  } catch {
    return new Map();
  }
}

/** Ghi một mã đã thấy; giữ tối đa 500 mục mới nhất. */
export function markSeen(address: string, challenge: string, at: number): void {
  const m = seenOf(address);
  m.delete(challenge);
  m.set(challenge, at);
  const list = [...m.entries()].slice(-MAX_SEEN);
  try { localStorage.setItem(seenKey(address), JSON.stringify(list)); } catch { /* chế độ riêng tư có thể chặn */ }
}
