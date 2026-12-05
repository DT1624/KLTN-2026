// Đọc số liệu cho slide từ các tệp do tools/plot_v3.py (data/eval-v2) và tools/plot_live.py (vnu-trust/eval/results)
// sinh ra trong ../generated/ (và ../tables/testnums.tex). Không gõ tay con số nào: slide và báo cáo cùng một nguồn.
const fs = require("fs");
const path = require("path");
const SRC = path.join(__dirname, "..", "..");
const read = (p) => fs.readFileSync(path.join(SRC, p), "utf8");

// macro \renewcommand{\Ten}{giá trị} -> chuỗi hiển thị tiếng Việt ({,} -> ,)
const M = {};
for (const f of ["generated/eval/numbers.tex", "tables/testnums.tex", "generated/live/numbers-live.tex"]) {
  for (const m of read(f).matchAll(/\\renewcommand\{\\([A-Za-z]+)\}\{(.*)\}\s*$/gm)) M[m[1]] = m[2].replace(/\{,\}/g, ",").replace(/\\,/g, " ");
}
// tọa độ \addplot ... coordinates {(x,y) -= (0,a) += (0,b) ...}
function series(file, idx) {
  const plots = [...read(file).matchAll(/\\addplot\[[^\]]*\][^{]*coordinates \{([^}]*)\}/g)].map((m) => m[1]);
  const pts = [...plots[idx].matchAll(/\(([\d.]+),([\d.]+)\)(?:\s*-=\s*\(0,([\d.]+)\)\s*\+=\s*\(0,([\d.]+)\))?/g)];
  return pts.map((p) => ({ x: +p[1], y: +p[2], lo: p[3] ? +p[2] - +p[3] : null, hi: p[4] ? +p[2] + +p[4] : null }));
}
// hàng bảng LaTeX -> mảng ô (bỏ \textbf, $, \,)
function rows(file) {
  return read(file).split("\n").filter((l) => l.includes("&") && !l.includes("rowcolor") && l.includes("\\\\"))
    .map((l) => l.replace(/\\\\.*$/, "").split("&").map((c) => c.replace(/\\textbf\{([^}]*)\}/g, "$1").replace(/\$/g, "")
      .replace(/\{,\}/g, ",").replace(/\\,/g, " ").replace(/\\%/g, "%").replace(/--/g, "–").trim()));
}
module.exports = {
  M,
  verifyBitstring: series("generated/live/fig-verify.tex", 0),   // xác minh, đọc cả dải bit, gồm khoảng nghỉ của bộ đo (trung vị, IQR)
  verifyNet: series("generated/live/fig-verify.tex", 2),         // cùng số đo, đã trừ khoảng nghỉ (cận dưới)
  perVcMeasured: series("generated/live/fig-pervc.tex", 2),      // gas mỗi văn bằng, 10 lượt vòng đời
  perVcEmpty: series("generated/live/fig-pervc.tex", 0),         // ước lượng: dải bit còn trống
  perVcFull: series("generated/live/fig-pervc.tex", 1),          // ước lượng: mọi khối đã có
  oracle: rows("generated/eval/tab-oracle.tex"),
  crypto: rows("generated/eval/tab-crypto.tex"),
  cost: rows("generated/live/tab-cost.tex"),
  e2e: rows("generated/live/tab-e2e.tex"),                       // phát hành đầu-cuối + hộp thư (ms)
  txGas: rows("generated/live/tab-tx-gas.tex"),
};
if (require.main === module) console.log(JSON.stringify(module.exports, null, 1).slice(0, 3000));
