// Liên kết chia sẻ <-> mã QR. Module thuần: không phụ thuộc DOM hay React.
// Khoá giải mã nằm trong FRAGMENT (#k=...), trình duyệt không gửi phần này lên máy chủ.

const NOT_SHARE = "Mã QR này không phải liên kết chia sẻ văn bằng của VNU-Trust.";

/** Dựng liên kết chia sẻ; QR phải được sinh từ đúng chuỗi này. */
export function buildShareLink(origin: string, token: string, key: string): string {
  return `${origin}/verify/${encodeURIComponent(token)}#k=${key}`;
}

/** Token hợp lệ: một đoạn không rỗng, không `/`, `\`, `..`, không ký tự thoát. */
function validToken(t: string): boolean {
  return t.length > 0 && !/[/\\%\s?#]/.test(t) && !t.includes("..") && t !== ".";
}

function keyOf(fragment: string): string {
  const k = new URLSearchParams(fragment.replace(/^#/, "")).get("k");
  return k ?? "";
}

/**
 * Tách token + khoá từ nội dung quét được. Chấp nhận URL tuyệt đối `/verify/<token>#k=<khoá>`
 * (mọi origin: chỉ lấy token và khoá, không điều hướng) hoặc dạng trần `<token>#k=<khoá>`.
 * Mọi trường hợp khác ném Error tiếng Việt. `origin` chỉ để khớp chữ ký hàm; không dùng để so khớp.
 */
export function parseScannedShare(text: string, _origin: string): { token: string; key: string } {
  const s = text.trim();
  if (!s) throw new Error("Không đọc được nội dung từ mã QR.");

  let url: URL | null = null;
  try { url = new URL(s); } catch { url = null; }

  if (url) {
    if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error(NOT_SHARE);
    const prefix = "/verify/";
    if (!url.pathname.startsWith(prefix)) throw new Error(NOT_SHARE);
    const raw = url.pathname.slice(prefix.length);
    if (!raw || /[/\\]|%2f|%5c/i.test(raw)) throw new Error(NOT_SHARE);
    let token: string;
    try { token = decodeURIComponent(raw); } catch { throw new Error(NOT_SHARE); }
    if (!validToken(token)) throw new Error(NOT_SHARE);
    const key = keyOf(url.hash);
    if (!key) throw new Error("Liên kết thiếu khoá giải mã (#k=…). Hãy dùng đúng mã QR người học gửi.");
    return { token, key };
  }

  const i = s.indexOf("#");
  if (i < 0) throw new Error(NOT_SHARE);
  const token = s.slice(0, i);
  if (!validToken(token)) throw new Error(NOT_SHARE);
  const key = keyOf(s.slice(i));
  if (!key) throw new Error("Liên kết thiếu khoá giải mã (#k=…). Hãy dùng đúng mã QR người học gửi.");
  return { token, key };
}

/** Tên tệp tải về: `vnu-trust-share-<8 ký tự đầu của token, chỉ [A-Za-z0-9._-]>.png`. */
export function shareQrFileName(token: string): string {
  const head = token.slice(0, 8).replace(/[^A-Za-z0-9._-]/g, "");
  return `vnu-trust-share-${head || "qr"}.png`;
}
