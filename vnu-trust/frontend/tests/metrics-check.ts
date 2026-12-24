// Kiem phep tinh cua tab Giam sat (src/lib/metrics.ts), khong can trinh duyet:
//   ../tests/node_modules/.bin/tsx tests/metrics-check.ts
import type { MetricsDay, MetricsNow, MetricsPoint } from "../src/lib/api";
import {
  GROUP_MINUTES, alertHealth, chainHealth, dbHealth, fillDays, fillTimeline, formatPercent, gasHealth, groupPoints,
  niceMax, rate, segments,
} from "../src/lib/metrics";

let failed = 0, total = 0;
const check = (name: string, got: unknown, want: unknown) => {
  total++;
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) failed++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok ? "" : `  -> nhan ${JSON.stringify(got)}, mong ${JSON.stringify(want)}`}`);
};

const MIN = 60_000;
const ms = (s: string) => Date.parse(s);
const point = (at: string | number, o: Partial<MetricsPoint> = {}): MetricsPoint => ({
  at: new Date(typeof at === "string" ? ms(at) : at).toISOString().replace(".000Z", "Z"),
  requests: 1, clientErrors: 0, limited: 0, serverErrors: 0, p50Ms: 3, p95Ms: 7, activeWallets: 0, chainCalls: 0, chainErrors: 0, ...o,
});

console.log("-- ti le");
check("0/0 la khong co mau (null), khong phai 0%", rate(0, 0), null);
check("0/5 = 0%", rate(0, 5), 0);
check("1/4 = 25%", rate(1, 4), 25);
check("null hien gach, 0 hien 0%, rat nho hien <0,1%", [formatPercent(null), formatPercent(0), formatPercent(0.04), formatPercent(12.34)], ["—", "0%", "<0,1%", "12,3%"]);

console.log("-- duong khong noi qua cho trong");
check("chia doan tai null", segments([null, 1, 2, null, null, 3, null, 0, 4]), [[1, 2], [5], [7, 8]]);
check("toan null: khong co doan", segments([null, null]), []);
check("rong", segments([]), []);

console.log("-- dinh truc");
check("san toi thieu", [niceMax(0, 2), niceMax(0, 1), niceMax(0, 1200)], [2, 1, 2000]);
check("lam tron len 1/2/4/6/10", [1, 2, 3, 4, 5, 7, 10, 11, 25, 41, 61, 101].map((v) => niceMax(v, 1)), [1, 2, 4, 4, 6, 10, 10, 20, 40, 60, 100, 200]);
check("duoi 1", niceMax(0.3, 0.1), 0.4);

console.log("-- bu o trong");
const to = "2026-12-24T10:07:30Z";
for (const [range, bucket, n, first, last] of [
  ["15m", 1, 15, "2026-12-24T09:53:00Z", "2026-12-24T10:07:00Z"],
  ["1h", 1, 60, "2026-12-24T09:08:00Z", "2026-12-24T10:07:00Z"],
  ["24h", 15, 96, "2026-12-23T10:15:00Z", "2026-12-24T10:00:00Z"],
  ["7d", 120, 84, "2026-12-17T12:00:00Z", "2026-12-24T10:00:00Z"],
  ["30d", 1440, 30, "2026-11-24T17:00:00Z", "2026-12-23T17:00:00Z"],
] as const) {
  const mid = point(ms(first) + 3 * bucket * MIN, { requests: 9 });
  const out = fillTimeline([mid], bucket, range, to);
  check(`${range}: du ${n} o, dung moc dau va cuoi`, [out.length, ms(out[0]!.at), ms(out.at(-1)!.at)], [n, ms(first), ms(last)]);
  check(`${range}: cac o cach deu, o co du lieu dung cho, o trong = 0 va p95 null`, [
    out.every((p, i) => ms(p.at) === ms(first) + i * bucket * MIN), out[3]!.requests,
    out.filter((_, i) => i !== 3).every((p) => p.requests === 0 && p.p95Ms === null && p.p50Ms === null),
  ], [true, 9, true]);
}
check("khong co diem nao: tra rong", fillTimeline([], 15, "24h", to), []);

console.log("-- gop cot");
const g = groupPoints([
  point("2026-12-24T10:00:00Z", { requests: 2, clientErrors: 1, limited: 1, serverErrors: 1, chainCalls: 4, chainErrors: 1, activeWallets: 5 }),
  point("2026-12-24T10:15:00Z", { requests: 3, clientErrors: 2, limited: 3, serverErrors: 4, chainCalls: 5, chainErrors: 2, activeWallets: 3 }),
  point("2026-12-24T10:30:00Z", { requests: 7, activeWallets: 1 }),
], 30);
check("hai cot", g.map((p) => p.at), ["2026-12-24T10:00:00Z", "2026-12-24T10:30:00Z"]);
check("cong dung, vi lay dinh", [g[0]!.requests, g[0]!.clientErrors, g[0]!.limited, g[0]!.serverErrors, g[0]!.chainCalls, g[0]!.chainErrors, g[0]!.activeWallets], [5, 3, 4, 5, 9, 3, 5]);
check("phan vi khong gop duoc: null", [g[0]!.p50Ms, g[0]!.p95Ms], [null, null]);
// Cot gop phai la boi cua o may chu (docs/API.md muc Giam sat), neu khong moi cot chua so o nguon khac nhau.
for (const [range, bucket] of [["15m", 1], ["1h", 1], ["24h", 15], ["7d", 120], ["30d", 1440]] as const) {
  check(`${range}: GROUP_MINUTES la boi cua o ${bucket} phut`, [GROUP_MINUTES[range] >= bucket, GROUP_MINUTES[range] % bucket], [true, 0]);
}
// Cot cua moi range phai gop CUNG so o nguon, neu khong luu luong deu lai ve thanh rang cua.
for (const [range, bucket] of [["15m", 1], ["1h", 1], ["24h", 15], ["7d", 120], ["30d", 1440]] as const) {
  const full = fillTimeline([point(range === "30d" ? "2026-12-23T17:00:00Z" : "2026-12-24T10:00:00Z", { requests: 10 })], bucket, range, to)
    .map((p) => ({ ...p, requests: 10 }));
  const inner = groupPoints(full, GROUP_MINUTES[range]).slice(1, -1).map((p) => p.requests);
  check(`${range}: luu luong deu thi cac cot giua bang nhau`, [...new Set(inner)], [10 * (GROUP_MINUTES[range] / bucket)]);
}

console.log("-- du tung ngay");
const day = (d: string, o: Partial<MetricsDay> = {}): MetricsDay => ({ day: d, registered: 0, issued: 0, revoked: 0, verified: 0, gasDrips: 0, ...o });
const week = fillDays([day("2026-12-22", { issued: 4 })], "24h", "2026-12-24T10:00:00Z");
check("khoang ngan van du 7 ngay", week.map((d) => d.day), ["2026-12-18", "2026-12-19", "2026-12-20", "2026-12-21", "2026-12-22", "2026-12-23", "2026-12-24"]);
check("giu so cua ngay co, ngay thieu = 0", [week[4]!.issued, week[3]!.day, week[3]!.issued, week[3]!.registered, week[3]!.gasDrips], [4, "2026-12-21", 0, 0, 0]);
check("30d du 30 ngay", fillDays([day("2026-12-24")], "30d", "2026-12-24T10:00:00Z").length, 30);
check("17:30Z da sang ngay sau gio Viet Nam", fillDays([day("2026-12-25")], "24h", "2026-12-24T17:30:00Z").at(-1)!.day, "2026-12-25");
check("16:59Z van la ngay cu", fillDays([day("2026-12-24")], "24h", "2026-12-24T16:59:00Z").at(-1)!.day, "2026-12-24");

console.log("-- suc khoe");
const gas = (o: Partial<MetricsNow["gasTap"]> = {}): MetricsNow["gasTap"] => ({ enabled: true, balanceOctas: "1", dripsLeft: 500, dripsToday: 1, dailyMax: 1000, ...o });
const t = (h: { tone: string; text: string }) => [h.tone, h.text];
check("voi 99 luot: sap can", t(gasHealth(gas({ dripsLeft: 99 }))), ["warn", "Sắp cạn"]);
check("voi 100 luot: du", t(gasHealth(gas({ dripsLeft: 100 }))), ["ok", "Đủ phí"]);
check("voi 0 luot: sap can", t(gasHealth(gas({ dripsLeft: 0 }))), ["warn", "Sắp cạn"]);
check("khong doc duoc so du", t(gasHealth(gas({ dripsLeft: null, balanceOctas: null }))), ["warn", "Chưa đọc được số dư"]);
check("voi tat", t(gasHealth(gas({ enabled: false, dripsLeft: null }))), ["muted", "Đang tắt"]);
check("het luot ngay", t(gasHealth(gas({ dripsToday: 1000 }))), ["warn", "Hết lượt hôm nay"]);
check("lo la: null khac 0", [t(alertHealth(null)), t(alertHealth(0)), t(alertHealth(2))], [["muted", "Chưa quét được"], ["ok", "Không có"], ["bad", "2 cảnh báo"]]);
check("chuoi: chap chon / chua goi / on", [
  t(chainHealth({ ok: false, calls: 4, errors: 3, lastOkAt: null }, { calls: 4, errors: 3 }, "24h")),
  t(chainHealth({ ok: true, calls: 0, errors: 0, lastOkAt: null }, { calls: 0, errors: 0 }, "24h")),
  t(chainHealth({ ok: true, calls: 9, errors: 0, lastOkAt: null }, { calls: 9, errors: 0 }, "24h")),
], [["warn", "Chập chờn"], ["muted", "Chưa có lời gọi"], ["ok", "Ổn"]]);
check("CSDL: ok / hong", [t(dbHealth({ ok: true, sizeBytes: 5 })), t(dbHealth({ ok: false, sizeBytes: null }))], [["ok", "Ổn"], ["bad", "Có lỗi"]]);

console.log(`\nGiam sat (phep tinh): ${total - failed}/${total} dat`);
process.exit(failed ? 1 : 0);
