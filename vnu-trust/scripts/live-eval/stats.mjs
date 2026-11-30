// Thong ke nho, khong phu thuoc goi nao. Dung chung cho lib.mjs va summarize.mjs.

/** Phan vi p (0..1), noi suy tuyen tinh (giong numpy mac dinh). Mang rong => null. */
export function quantile(xs, p) {
  const s = xs.filter((x) => Number.isFinite(x)).sort((a, b) => a - b);
  if (!s.length) return null;
  const i = (s.length - 1) * p;
  const lo = Math.floor(i), hi = Math.ceil(i);
  return s[lo] + (s[hi] - s[lo]) * (i - lo);
}

export const median = (xs) => quantile(xs, 0.5);

export function mean(xs) {
  const s = xs.filter((x) => Number.isFinite(x));
  return s.length ? s.reduce((a, b) => a + b, 0) / s.length : null;
}

/** He so bien thien = do lech chuan mau / trung binh. Duoi 2 mau hoac trung binh 0 => null. */
export function cv(xs) {
  const s = xs.filter((x) => Number.isFinite(x));
  if (s.length < 2) return null;
  const m = mean(s);
  if (!m) return null;
  const sd = Math.sqrt(s.reduce((a, b) => a + (b - m) ** 2, 0) / (s.length - 1));
  return sd / Math.abs(m);
}

const r1 = (x) => (x == null ? null : Math.round(x * 10) / 10);
const r3 = (x) => (x == null ? null : Math.round(x * 1000) / 1000);

/** Tom tat mot day so: n, min, p25, p50, p75, p95, max, IQR, CV. */
export function summarize(xs) {
  const s = xs.filter((x) => Number.isFinite(x));
  if (!s.length) return { n: 0 };
  const p25 = quantile(s, 0.25), p75 = quantile(s, 0.75);
  return {
    n: s.length, min: r1(Math.min(...s)), p25: r1(p25), p50: r1(quantile(s, 0.5)), p75: r1(p75),
    p95: r1(quantile(s, 0.95)), max: r1(Math.max(...s)), iqr: r1(p75 - p25), cv: r3(cv(s)),
  };
}
