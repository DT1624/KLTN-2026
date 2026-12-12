/** Chạy `fn` trong lúc đồng hồ thực (Date.now) nhảy `jumpMs` sau `afterMs`, như khi máy chỉnh giờ; performance.now không đổi. */
export async function withClockJump<T>(afterMs: number, jumpMs: number, fn: () => Promise<T>): Promise<T> {
  const real = Date.now;
  const t0 = performance.now();
  Date.now = () => real() + (performance.now() - t0 >= afterMs ? jumpMs : 0);
  try { return await fn(); } finally { Date.now = real; }
}
