/** Phép tính của tab Giám sát. Thuần (chỉ nhập kiểu) để kiểm được ngoài trình duyệt. */
import type { MetricsDay, MetricsNow, MetricsPoint, MetricsRange } from "./api";

export const RANGE_HOURS: Record<MetricsRange, number> = { "15m": 0.25, "1h": 1, "24h": 24, "7d": 168, "30d": 720 };
/**
 * Bề rộng một cột sau khi gộp (phút), để cột không mảnh quá ở màn hình điện thoại. Phải là bội của ô máy chủ trả
 * (24h: 15, 7d: 120, 30d: 1440), không thì cột so le dù lưu lượng đều.
 */
export const GROUP_MINUTES: Record<MetricsRange, number> = { "15m": 1, "1h": 1, "24h": 30, "7d": 240, "30d": 1440 };
export const RANGE_LABEL: Record<MetricsRange, string> = {
  "15m": "15 phút", "1h": "1 giờ", "24h": "24 giờ", "7d": "7 ngày", "30d": "30 ngày",
};
/** Sự kiện đếm theo ngày nên khoảng ngắn vẫn xem tối thiểu một tuần. */
export const MIN_EVENT_DAYS = 7;
export const isRange = (v: string | null): v is MetricsRange => v != null && Object.prototype.hasOwnProperty.call(RANGE_HOURS, v);
/** Dưới mức này tỉ lệ phần trăm dao động mạnh, phải nói kèm số lượng. */
export const SMALL_SAMPLE = 20;
export const SLOW_MS = 1000;
export const LOW_DRIPS = 100;

// Việt Nam UTC+7, không đổi giờ mùa: cộng rồi đọc bằng getUTC* để không phụ thuộc múi giờ của máy.
const VN_OFFSET = 7 * 3_600_000;
const DAY_MS = 86_400_000;
const two = (n: number) => String(n).padStart(2, "0");

function vn(iso: string): Date | null {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : new Date(t + VN_OFFSET);
}
export function clockVn(iso: string): string {
  const d = vn(iso);
  return d ? `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}` : "—";
}
export function dateVn(iso: string): string {
  const d = vn(iso);
  return d ? `${two(d.getUTCDate())}/${two(d.getUTCMonth() + 1)}` : "—";
}
export const dateTimeVn = (iso: string): string => `${dateVn(iso)} ${clockVn(iso)}`;
/** "2026-12-24" thành "24/12". */
export const dayLabel = (day: string): string => `${day.slice(8, 10)}/${day.slice(5, 7)}`;

const emptyPoint = (at: number): MetricsPoint => ({
  at: new Date(at).toISOString(),
  requests: 0, clientErrors: 0, limited: 0, serverErrors: 0, p50Ms: null, p95Ms: null, activeWallets: 0,
  chainCalls: 0, chainErrors: 0,
});

/** Bù các ô không có bản ghi: không lượt gọi hoặc dịch vụ đang ngủ. Không có ô nào thì trả rỗng. */
export function fillTimeline(points: MetricsPoint[], bucketMinutes: number, range: MetricsRange, end: string): MetricsPoint[] {
  const size = bucketMinutes * 60_000;
  const times = points.map((p) => Date.parse(p.at)).filter((t) => !Number.isNaN(t));
  // `end` là mốc cuối (không tính) của khoảng.
  const now = Date.parse(end) - 1;
  if (!times.length || !(size > 0) || Number.isNaN(now)) return points;
  // Mốc ô lấy theo dữ liệu của máy chủ, không tự đoán cách nó làm tròn.
  const phase = times[0]! % size;
  const slot = (t: number) => Math.floor((t - phase) / size);
  const byslot = new Map(points.map((p) => [slot(Date.parse(p.at)), p]));
  const count = Math.round((RANGE_HOURS[range] * 3_600_000) / size);
  const last = Math.max(slot(now), ...times.map(slot));
  const first = Math.min(last - count + 1, ...times.map(slot));
  return Array.from({ length: last - first + 1 }, (_, i) => byslot.get(first + i) ?? emptyPoint((first + i) * size + phase));
}

/** Gộp các ô theo mốc giờ Việt Nam. Ví hoạt động lấy đỉnh, không cộng (một ví có mặt ở nhiều ô). */
export function groupPoints(points: MetricsPoint[], minutes: number): MetricsPoint[] {
  const size = minutes * 60_000;
  const out: MetricsPoint[] = [];
  let key = NaN;
  for (const p of points) {
    const k = Math.floor((Date.parse(p.at) + VN_OFFSET) / size);
    const g = out[out.length - 1];
    if (!g || k !== key) {
      key = k;
      // Phân vị không gộp được nên bỏ; biểu đồ thời gian phản hồi dùng ô gốc.
      out.push({ ...p, p50Ms: null, p95Ms: null });
      continue;
    }
    g.requests += p.requests;
    g.clientErrors += p.clientErrors;
    g.limited += p.limited;
    g.serverErrors += p.serverErrors;
    g.chainCalls += p.chainCalls;
    g.chainErrors += p.chainErrors;
    g.activeWallets = Math.max(g.activeWallets, p.activeWallets);
  }
  return out;
}

/** Tỉ lệ phần trăm; null khi không có mẫu (khác 0%). */
export const rate = (part: number, total: number): number | null => (total > 0 ? (part / total) * 100 : null);

export type ErrorKind = "server" | "limited" | "client" | "chain";
/** Mỗi loại tỉ lệ lỗi: tử số, mẫu số (nút chuỗi đếm theo lời gọi chuỗi, còn lại theo yêu cầu). */
export const ERROR_KINDS: Record<ErrorKind, {
  label: string; unit: string;
  part: "serverErrors" | "limited" | "clientErrors" | "chainErrors";
  whole: "requests" | "chainCalls";
}> = {
  server: { label: "Hệ thống 5xx", unit: "yêu cầu", part: "serverErrors", whole: "requests" },
  limited: { label: "Bị hạn mức chặn 429", unit: "yêu cầu", part: "limited", whole: "requests" },
  client: { label: "Yêu cầu sai 4xx", unit: "yêu cầu", part: "clientErrors", whole: "requests" },
  chain: { label: "Nút chuỗi", unit: "lời gọi", part: "chainErrors", whole: "chainCalls" },
};

/** Các đoạn chỉ số liền nhau có dữ liệu; đường vẽ không nối qua chỗ trống. */
export function segments(values: (number | null)[]): number[][] {
  const out: number[][] = [];
  let run: number[] = [];
  values.forEach((v, i) => {
    if (v != null) run.push(i);
    else if (run.length) { out.push(run); run = []; }
  });
  if (run.length) out.push(run);
  return out;
}

/** Đỉnh trục làm tròn đẹp, không nhỏ hơn `floor`; vạch giữa (một nửa) cũng là số gọn. */
export function niceMax(value: number, floor: number): number {
  const v = Math.max(value, floor);
  const pow = 10 ** Math.floor(Math.log10(v));
  const m = [1, 2, 4, 6, 10].find((x) => x * pow >= v) ?? 10;
  return m * pow;
}

export const EVENT_KEYS = ["registered", "issued", "revoked", "verified", "gasDrips"] as const;

/** Đủ từng ngày của khoảng đang xem (lịch Việt Nam), giữ cả ngày máy chủ trả thêm. */
export function fillDays(events: MetricsDay[], range: MetricsRange, generatedAt: string): MetricsDay[] {
  const now = Date.parse(generatedAt);
  if (!events.length || Number.isNaN(now)) return events;
  const byDay = new Map(events.map((e) => [e.day.slice(0, 10), e]));
  const days = new Set(byDay.keys());
  for (let i = 0; i < Math.max(MIN_EVENT_DAYS, RANGE_HOURS[range] / 24); i++) {
    days.add(new Date(now + VN_OFFSET - i * DAY_MS).toISOString().slice(0, 10));
  }
  return [...days].sort().map((day) => ({
    registered: 0, issued: 0, revoked: 0, verified: 0, gasDrips: 0, ...byDay.get(day), day,
  }));
}

export const formatNumber = (n: number): string => n.toLocaleString("vi-VN", { maximumFractionDigits: 1 });
export const formatAxis = (n: number): string => (n >= 10_000 ? `${formatNumber(n / 1000)}K` : formatNumber(n));
// Có lỗi mà làm tròn thành "0%" là nói sai, nên tỉ lệ rất nhỏ ghi "<0,1%".
export const formatPercent = (v: number | null): string =>
  v == null ? "—" : v > 0 && v < 0.1 ? "<0,1%" : `${formatNumber(v)}%`;
export const formatMs = (v: number | null): string => (v == null ? "—" : `${Math.round(v).toLocaleString("vi-VN")} ms`);
export function formatBytes(n: number): string {
  if (n >= 1024 ** 3) return `${formatNumber(n / 1024 ** 3)} GB`;
  if (n >= 1024 ** 2) return `${formatNumber(n / 1024 ** 2)} MB`;
  return `${formatNumber(n / 1024)} KB`;
}

export type Tone = "ok" | "warn" | "bad" | "muted";
export interface Health { tone: Tone; text: string; detail: string }

/** Trạng thái theo hiện tại (`now`, 15 phút); tỉ lệ lỗi theo khoảng đang chọn. */
export function chainHealth(c: MetricsNow["chain"], period: { calls: number; errors: number }, range: MetricsRange): Health {
  const share = rate(period.errors, period.calls);
  const detail = share == null
    ? `Không có lời gọi trong ${RANGE_LABEL[range]} qua`
    : `Lỗi ${formatPercent(share)} trong ${RANGE_LABEL[range]} qua (${formatNumber(period.errors)}/${formatNumber(period.calls)})`;
  if (!c.ok) return { tone: "warn", text: "Chập chờn", detail: c.lastOkAt ? `${detail}. Trả lời gần nhất ${dateTimeVn(c.lastOkAt)}` : detail };
  return c.calls === 0 ? { tone: "muted", text: "Chưa có lời gọi", detail } : { tone: "ok", text: "Ổn", detail };
}

export function dbHealth(db: MetricsNow["db"]): Health {
  const detail = db.sizeBytes == null ? "Chưa đo được dung lượng" : `Dung lượng ${formatBytes(db.sizeBytes)}`;
  return db.ok ? { tone: "ok", text: "Ổn", detail } : { tone: "bad", text: "Có lỗi", detail };
}

export function gasHealth(g: MetricsNow["gasTap"]): Health {
  if (!g.enabled) return { tone: "muted", text: "Đang tắt", detail: "Dịch vụ không cấp phí" };
  const used = `Hôm nay ${formatNumber(g.dripsToday)}/${formatNumber(g.dailyMax)}`;
  if (g.dripsLeft == null) return { tone: "warn", text: "Chưa đọc được số dư", detail: used };
  const detail = `Còn đủ khoảng ${formatNumber(g.dripsLeft)} lượt. ${used}`;
  if (g.dripsLeft < LOW_DRIPS) return { tone: "warn", text: "Sắp cạn", detail };
  if (g.dailyMax > 0 && g.dripsToday >= g.dailyMax) return { tone: "warn", text: "Hết lượt hôm nay", detail };
  return { tone: "ok", text: "Đủ phí", detail };
}

export function alertHealth(open: number | null): Health {
  if (open == null) return { tone: "muted", text: "Chưa quét được", detail: "Không rõ có lô lạ hay không" };
  return open === 0
    ? { tone: "ok", text: "Không có", detail: "Không có cảnh báo đang mở" }
    : { tone: "bad", text: `${formatNumber(open)} cảnh báo`, detail: "Xem phần cảnh báo" };
}
