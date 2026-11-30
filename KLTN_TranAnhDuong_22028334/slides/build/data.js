// Số liệu cho slide, đọc thẳng từ dữ liệu đo thô trong ../data (chép từ vnu-trust/.bench).
// Mọi con số hiển thị trên slide phải đi qua tệp này để truy được về nguồn.
const fs = require("fs");
const path = require("path");

const DATA = path.join(__dirname, "..", "data");
const load = (rel) => {
  const p = path.join(DATA, rel);
  return fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, "utf8")) : null;
};
const median = (a) => { const s = [...a].sort((x, y) => x - y); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
const pct = (a, p) => { const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)]; };

/** Số kiểu Việt: 1.234,5 */
function vn(x, d = 0) {
  const s = Number(x).toFixed(d);
  const [i, f] = s.split(".");
  const ii = i.replace(/\B(?=(\d{3})+(?!\d))/g, ".");
  return f ? `${ii},${f}` : ii;
}

// ---------------------------------------------------------------- quét tải (TN F)
const sweep = load("eval-ts/sweep.json");
const ROUTES = ["/did/resolve", "/auth/me", "/holder/credentials", "verify k=1", "verify k=8"];
const ROUTE_LABEL = {
  "/did/resolve": "Phân giải DID",
  "/auth/me": "Hồ sơ đăng nhập",
  "/holder/credentials": "Ví: danh sách VC",
  "verify k=1": "Xác minh 1 VC",
  "verify k=8": "Xác minh 8 VC",
};
const sweepRows = sweep ? sweep.data : [];
const sweepConcs = sweep ? sweep.meta.concs : [];
function sweepSeries(metric, stat = "median") {
  return ROUTES.map((r) => ({
    name: ROUTE_LABEL[r],
    labels: sweepConcs.map(String),
    values: sweepConcs.map((c) => {
      const row = sweepRows.find((x) => x.route === r && x.conc === c);
      return row ? Math.round(row[metric][stat] * 10) / 10 : null;
    }),
  }));
}
const sweepTotal = sweep ? sweepRows.reduce((s, x) => s + x.runs.length * sweep.meta.n, 0) : 0;
const sweepBad = sweep ? sweepRows.reduce((s, x) => s + x.bad, 0) : 0;
const at = (r, c) => sweepRows.find((x) => x.route === r && x.conc === c);
const maxP95Upto32 = Math.max(...sweepRows.filter((x) => x.conc <= 32).map((x) => x.p95.max));
const authMe64 = at("/auth/me", 64);
const verifyRps = ["verify k=1", "verify k=8"].map((r) => Math.max(...sweepRows.filter((x) => x.route === r).map((x) => x.rps.median)));

// ---------------------------------------------------------------- quy mô dữ liệu (TN D)
const scaleOld = load("eval/scale.json");
const scaleNew = load("eval-ts/scale.json");
const p50 = (d, level, route, tag = "") => {
  const r = d && d.data.find((x) => (x.backend || "TS") === "TS" && x.level === level && x.route === route && x.tag === tag);
  return r ? r.p50 : null;
};
const LEVELS = [0, 1000, 10000, 100000];
const scale = {
  levels: LEVELS,
  oldK8: LEVELS.map((l) => p50(scaleOld, l, "verify k=8")),
  newK8: LEVELS.map((l) => p50(scaleNew, l, "verify k=8")),
  oldIdxK8: p50(scaleOld, 100000, "verify k=8", "index"),
  newIdxK8: p50(scaleNew, 100000, "verify k=8", "index"),
  scanMs: scaleNew ? scaleNew.explain.find((e) => e.level === 100000 && !e.index).execMs : null,
  idxScanMs: scaleNew ? scaleNew.explain.find((e) => e.index).execMs : null,
};

// ---------------------------------------------------------------- chuỗi (TN G) + đo mới
const chain = load("eval/chain.json");
const chainBatch = load("eval-ts/chain-batch.json");
// RTT một lời gọi view: ưu tiên lần đo mới (14/11, cùng lượt với phép đo đọc theo lô).
const rttView = chainBatch ? chainBatch.resolve_did_by_owner.p50 : (chain ? chain.data.rtt.view.p50 : 333);
const rttOld = chain ? chain.data.rtt.view.p50 : 333;
const writeLat = load("eval-ts/write-latency.json");
const tamperRaw = load("eval-ts/tamper.json");
// Nhãn ngắn cho slide; nội dung đầy đủ của từng kịch bản nằm ở trường `mota` trong JSON.
const TAMPER_LABEL = {
  S0: ["Bản trình bày gốc, nguyên vẹn", "valid"],
  S1: ["Chủ thể tự sửa một trường rồi ký lại", "fraud"],
  S2: ["Bị sửa trên đường truyền", "fraud"],
  S3: ["Chỉ đảo thứ tự khoá (không đổi nghĩa)", "valid"],
  S4: ["Unicode NFC → NFD (không đổi nghĩa)", "risk"],
  S5: ["Văn bằng đã bị thu hồi", "admin"],
  S6: ["Đơn vị cấp bị đình chỉ", "warn"],
  S7: ["Trình bày văn bằng của người khác", "http"],
};
const tamper = tamperRaw && {
  meta: tamperRaw.meta,
  scenarios: tamperRaw.scenarios.map((s) => ({ ...s, label: (TAMPER_LABEL[s.id] || [s.mota])[0], kind: (TAMPER_LABEL[s.id] || [])[1],
    httpOnly: (TAMPER_LABEL[s.id] || [])[1] === "http" || !s.stepFail })),
};
const tamperStats = tamper && (() => {
  const by = Object.fromEntries(tamper.scenarios.map((s) => [s.id, s]));
  const caught = ["S1", "S2", "S5"].reduce((a, k) => a + (by[k] ? by[k].overallValid.false : 0), 0) + (by.S7 ? (by.S7.httpStatus["403"] || 0) : 0);
  const attacks = ["S1", "S2", "S5", "S7"].reduce((a, k) => a + (by[k] ? by[k].n : 0), 0);
  const legit = ["S0", "S3"].reduce((a, k) => a + (by[k] ? by[k].n : 0), 0);
  const falseAlarm = ["S0", "S3"].reduce((a, k) => a + (by[k] ? by[k].overallValid.false : 0), 0);
  const total = tamper.scenarios.reduce((a, s) => a + s.n, 0);
  return { caught, attacks, legit, falseAlarm, total, nfd: by.S4, warn: by.S6 };
})();

// ---------------------------------------------------------------- hằng số trích từ báo cáo (đã kiểm ở Chương 5)
// Không gian và thời gian tấn công: source/v2/chart/tab-oracle.tex (sinh từ eval/oracle.json).
const ORACLE = [
  { id: "A1", who: "Biết mọi trường trừ điểm", seconds: 0.0006, label: "0,6 ms" },
  { id: "A2", who: "Biết mọi trường trừ điểm và năm", seconds: 0.0163, label: "16 ms" },
  { id: "B", who: "Biết định danh VC, người học, đơn vị", seconds: 5.5 * 86400, label: "5,5 ngày" },
  { id: "C", who: "Như B, chưa biết mã sinh viên", seconds: 1e3 * 3.156e7, label: "~10³ năm" },
  { id: "E", who: "Như A1 nhưng có muối 128 bit", seconds: 1e28 * 3.156e7, label: "~10²⁸ năm" },
  { id: "D", who: "Chỉ có dữ liệu trên chuỗi", seconds: 1e40 * 3.156e7, label: "~10⁴⁰ năm" },
];

module.exports = {
  vn, median, pct,
  sweep, sweepSeries, sweepConcs, sweepTotal, sweepBad, maxP95Upto32, authMe64, verifyRps, ROUTE_LABEL,
  scale, rttView, rttOld, chainBatch, writeLat, tamper, tamperStats, ORACLE,
  crypto: load("eval/crypto.json"),
};
