/**
 * Chọn chỉ số trạng thái trống ngay trong trình duyệt của đơn vị cấp.
 *
 * Vì sao: nếu máy chủ chọn hộ thì nó biết trước kích thước lô và thời điểm cấp. Ở đây đơn vị cấp tự đọc
 * dải bit "đã dùng" (purpose 2) từ chuỗi rồi bốc ngẫu nhiên các chỗ trống; máy chủ chỉ thấy chỉ số
 * khi lô đã neo xong.
 *
 * Không dùng `import.meta.env` ở tệp này (chạy được dưới tsx): `chain.ts` được nạp trễ khi cần đọc thật.
 */

/** Khớp status_list.move LIST_SIZE. */
export const STATUS_LIST_SIZE = 131072;
const LIST_BYTES = STATUS_LIST_SIZE / 8;
/** Khớp status_list.move CHUNK_BITS và CHUNK_COUNT (64 khối x 2048 bit). */
const CHUNK_BITS = 2048;
const CHUNK_COUNT = STATUS_LIST_SIZE / CHUNK_BITS;
/** purpose 2 = "đã dùng" (u8 của view: gửi dạng số, bài học #17). */
const PURPOSE_USED = 2;
const RETRY_WAIT_MS = [400, 1200, 2500];

export interface PickOptions {
  /** Địa chỉ đơn vị cấp (chủ danh sách trạng thái). */
  address: string;
  /** Trả về chuỗi hex của `get_status_list(address, purpose)`. Mặc định: gọi view thật qua chain.ts. */
  readStatusList?: (address: string, purpose: number) => Promise<string>;
  /** `n` byte ngẫu nhiên mật mã. Mặc định: crypto.getRandomValues. */
  rng?: (n: number) => Uint8Array;
  /** Chỉ số không được chọn (vd. vừa thử mà chuỗi báo đã dùng). */
  exclude?: Set<number>;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function transient(e: unknown): boolean {
  if ((e as { status?: unknown } | null)?.status === 429) return true;
  const m = e instanceof Error ? e.message : String(e);
  return /429|too many|rate.?limit|failed to fetch|networkerror/i.test(m);
}

async function defaultRead(address: string, purpose: number): Promise<string> {
  const c = await import("./chain");
  if (!c.chainConfigured()) throw new Error("Chưa cấu hình chuỗi");
  for (let attempt = 0; ; attempt++) {
    try {
      const r = await c.view<unknown[]>(c.VIEW.getStatusList, [address, purpose]);
      if (!Array.isArray(r) || typeof r[0] !== "string") throw new Error("Chuỗi trả danh sách trạng thái sai dạng");
      return r[0];
    } catch (e) {
      if (!transient(e) || attempt >= RETRY_WAIT_MS.length) throw e;
      await sleep(RETRY_WAIT_MS[attempt]!);
    }
  }
}

const defaultRng = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

/** Số nguyên đều trong [0, n) bằng lấy mẫu loại bỏ (không lệch do chia dư). */
function randomBelow(n: number, rng: (n: number) => Uint8Array): number {
  // n = 0 làm limit = 0 nên vòng lặp không bao giờ thoát.
  if (!Number.isInteger(n) || n < 1) throw new Error("randomBelow: n phải là số nguyên dương");
  const limit = Math.floor(0x100000000 / n) * n;
  for (;;) {
    const b = rng(4);
    if (b.length < 4) throw new Error("Bộ sinh số ngẫu nhiên trả thiếu byte");
    const v = ((b[0]! << 24) >>> 0) + (b[1]! << 16) + (b[2]! << 8) + b[3]!;
    if (v < limit) return v % n;
  }
}

/**
 * Chọn ngẫu nhiên `count` chỉ số chưa dùng, trả về TĂNG DẦN nghiêm ngặt (hợp đồng đòi vậy).
 * Lỗi đọc chuỗi hoặc không đủ chỗ trống thì ném, để nơi gọi dự phòng.
 */
export async function pickFreeIndices(count: number, opts: PickOptions): Promise<number[]> {
  if (!Number.isInteger(count) || count < 1) throw new Error("Số chỉ số cần xin phải là số nguyên dương");
  const read = opts.readStatusList ?? defaultRead;
  const rng = opts.rng ?? defaultRng;
  const hex = (await read(opts.address, PURPOSE_USED)).replace(/^0x/i, "");
  if (hex.length !== LIST_BYTES * 2 || !/^[0-9a-fA-F]+$/.test(hex)) throw new Error("Danh sách trạng thái từ chuỗi sai độ dài hoặc sai dạng");
  const bytes = new Uint8Array(LIST_BYTES);
  for (let i = 0; i < LIST_BYTES; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);

  // Chỗ trống theo từng khối 2048 bit.
  const chunks: number[][] = Array.from({ length: CHUNK_COUNT }, () => []);
  let total = 0;
  for (let i = 0; i < STATUS_LIST_SIZE; i++) {
    // Cùng thứ tự bit BSL với status_list.move get_bit: byte i/8, mặt nạ 0x80 >> (i % 8).
    const used = (bytes[i >> 3]! & (0x80 >> (i % 8))) !== 0;
    if (!used && !opts.exclude?.has(i)) { chunks[Math.floor(i / CHUNK_BITS)]!.push(i); total++; }
  }
  if (total < count) throw new Error("Danh sách trạng thái của đơn vị không còn đủ chỗ trống cho lô này");

  // Vì sao theo khối: mỗi khối 256 byte mới chạm lần đầu tốn phí lưu trữ trên chuỗi; gom lô vào ~1 khối
  // (lô 256 chạm ~1 khối thay vì ~63 khi rải khắp dải) để giảm gas. Chọn khối ĐỀU trong các khối đủ chỗ,
  // không ưu tiên khối đã dùng, để mức lộ không đổi so với chọn ngẫu nhiên toàn dải.
  const fits = chunks.map((c, k) => (c.length >= count ? k : -1)).filter((k) => k >= 0);
  const picked: number[] = [];
  if (fits.length > 0) {
    picked.push(...sample(chunks[fits[randomBelow(fits.length, rng)]!]!, count, rng));
  } else {
    // Không khối nào đủ: lấy ít khối nhất có thể, khối còn nhiều chỗ trống nhất trước (hoà thì ngẫu nhiên).
    const order = chunks.map((_, k) => k).filter((k) => chunks[k]!.length > 0);
    shuffle(order, rng);
    order.sort((a, b) => chunks[b]!.length - chunks[a]!.length);
    let need = count;
    for (const k of order) {
      if (need <= 0) break;
      const take = Math.min(need, chunks[k]!.length);
      picked.push(...sample(chunks[k]!, take, rng));
      need -= take;
    }
  }
  return picked.sort((a, b) => a - b);
}

export const MAX_INDEX_RETRY = 3;

/**
 * Giao dịch abort mã 3021 (chỉ số trạng thái đã dùng: có người cấp trùng chỗ giữa lúc đọc và lúc ký)
 * thì chọn lại, tối đa `max` lần (mặc định MAX_INDEX_RETRY). `attempt` nhận tập `exclude` dùng chung và
 * tự thêm chỉ số vừa chọn vào đó. Trả true nếu hết lượt mà vẫn 3021; mã khác hoặc thành công thì false.
 * Mã abort lấy từ kết quả của `tx.runDetailed` (không phân tích thông điệp tiếng Việt).
 */
export async function retryOnIndexUsed(
  attempt: (exclude: Set<number>) => Promise<{ ok: boolean; abortCode?: number }>,
  opts?: { max?: number; exclude?: Set<number> },
): Promise<boolean> {
  const max = opts?.max ?? MAX_INDEX_RETRY;
  const exclude = opts?.exclude ?? new Set<number>();
  for (let n = 0; ; n++) {
    const res = await attempt(exclude);
    if (res.abortCode !== 3021) return false;
    if (n >= max) return true;
  }
}

/** Xáo tại chỗ (Fisher-Yates). */
function shuffle<T>(a: T[], rng: (n: number) => Uint8Array): void {
  for (let i = a.length - 1; i > 0; i--) {
    const j = randomBelow(i + 1, rng);
    const t = a[i]!;
    a[i] = a[j]!;
    a[j] = t;
  }
}

/** Lấy ngẫu nhiên `n` phần tử khác nhau của `src` (xáo từng phần, không đụng `src`). */
function sample(src: number[], n: number, rng: (n: number) => Uint8Array): number[] {
  const a = src.slice();
  for (let i = 0; i < n; i++) {
    const j = i + randomBelow(a.length - i, rng);
    const t = a[i]!;
    a[i] = a[j]!;
    a[j] = t;
  }
  return a.slice(0, n);
}
