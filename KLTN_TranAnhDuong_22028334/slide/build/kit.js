// Bộ công cụ dựng slide (chép từ slides/build/kit.js, bản 02/12/2026: bỏ đường kẻ dưới tiêu đề, thêm biểu đồ native): nền trắng, chữ đen, một màu nhấn (xanh UET).
// Mọi lệnh vẽ đi qua đây để trace.json khớp đúng những gì ghi vào .pptx (tools/preview.py, export_pdf.py).
// Bản cũ nhiều màu, thẻ số liệu, vòng tròn: kit_cu.js + deck_cu.js.
let pptxgen;
try { pptxgen = require("pptxgenjs"); } catch (e) { pptxgen = require("../../slides/build/node_modules/pptxgenjs"); }

// ---------------------------------------------------------------- theme
const THEME = {
  name: "VNU-Trust",
  headFontFace: "Calibri",
  bodyFontFace: "Calibri",
  colors: {
    dk1: "1F2328", lt1: "FFFFFF", dk2: "1F2328", lt2: "F3F5F7",
    accent1: "034EA1", accent2: "B42318", accent3: "5F6B7A",
    accent4: "034EA1", accent5: "8A94A0", accent6: "B54708",
    hlink: "034EA1", folHlink: "5F6B7A",
  },
};
const HEX = {
  ink: "0F172A",      // chữ chính (token UET --icd-color-text)
  muted: "64748B",    // chữ phụ, chú thích (UET --icd-color-muted)
  rule: "D5DBE3",     // đường kẻ mảnh
  accent: "034EA1",   // xanh UET: tiêu đề, nhấn
  soft: "EEF3FA",     // nền rất nhạt cho khối cần tách (dùng ít)
  gold: "FFB606",     // vạch vàng UET, chỉ dùng ở khuôn trang
  red: "B42318",      // chỉ dùng cho "không hợp lệ / bị từ chối"
  white: "FFFFFF",
  // tên cũ để tools/ và đoạn mã cũ không vỡ
  navy: "0F172A", slate: "64748B", panel: "F3F5F7", line: "D5DBE3",
};

const W = 13.333, H = 7.5, MX = 0.6;
const LOGO = require("path").join(__dirname, "..", "assets", "logo-uet.png");
const TITLE = { x: MX, y: 0.36, w: W - 2 * MX - 0.85, h: 0.78 };
const RULE_Y = 1.22;
const BODY_TOP = 1.5, BODY_BOTTOM = 6.85;
const FONT = "Calibri";

function makePres() {
  const pres = new pptxgen();
  pres.layout = "LAYOUT_WIDE";
  pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
  pres.author = "Trần Ánh Dương";
  pres.company = "Trường Đại học Công nghệ, ĐHQGHN";
  pres.title = "Bảo vệ khóa luận: khung quản trị niềm tin và kiến trúc định danh số cho văn bằng số";
  pres.subject = "Khóa luận tốt nghiệp 2026";

  const footRule = { line: { x: MX, y: 7.0, w: W - 2 * MX, h: 0, line: { color: HEX.rule, width: 0.75 } } };
  const footer = { text: { text: "Trần Ánh Dương · Khóa luận tốt nghiệp ngành Khoa học máy tính · Trường Đại học Công nghệ, ĐHQGHN",
    options: { x: MX, y: 7.06, w: 10, h: 0.28, fontSize: 10, color: HEX.muted, fontFace: FONT, margin: 0 } } };
  // đường kẻ xanh dưới tiêu đề, đoạn đầu là vạch vàng ngắn (nhận diện UET)
  const headRule = [
    { line: { x: MX, y: RULE_Y, w: W - 2 * MX, h: 0, line: { color: HEX.accent, width: 1.25 } } },
    { rect: { x: MX, y: RULE_Y - 0.025, w: 0.9, h: 0.05, fill: { color: HEX.gold }, line: { color: HEX.gold, width: 0 } } },
  ];

  pres.defineSlideMaster({
    title: "TIEU_DE",
    background: { color: HEX.white },
    objects: [
      { image: { x: MX, y: 0.45, w: 0.95, h: 0.95, path: LOGO } },
      { text: { text: "ĐẠI HỌC QUỐC GIA HÀ NỘI", options: { x: MX + 1.15, y: 0.5, w: 8, h: 0.36, fontSize: 15, color: HEX.ink, fontFace: FONT, margin: 0 } } },
      { text: { text: "TRƯỜNG ĐẠI HỌC CÔNG NGHỆ", options: { x: MX + 1.15, y: 0.88, w: 8, h: 0.42, fontSize: 19, bold: true, color: HEX.accent, fontFace: FONT, margin: 0 } } },
      { line: { x: MX, y: 1.62, w: W - 2 * MX, h: 0, line: { color: HEX.accent, width: 1.25 } } },
      { rect: { x: MX, y: 1.595, w: 0.9, h: 0.05, fill: { color: HEX.gold }, line: { color: HEX.gold, width: 0 } } },
      { placeholder: { options: { name: "title", type: "title", x: MX + 0.4, y: 2.55, w: W - 2 * MX - 0.8, h: 1.45, fontFace: FONT,
        fontSize: 30, bold: true, color: HEX.accent, valign: "middle", align: "center", margin: 0 }, text: "" } },
    ],
  });
  pres.defineSlideMaster({
    title: "NOI_DUNG",
    background: { color: HEX.white },
    objects: [
      { placeholder: { options: { name: "title", type: "title", ...TITLE, fontFace: FONT, fontSize: 25, bold: true,
        color: HEX.accent, valign: "bottom", align: "left", margin: 0 }, text: "" } },
      { image: { x: W - MX - 0.62, y: 0.47, w: 0.62, h: 0.62, path: LOGO } },
      ...headRule, footRule, footer,
    ],
    slideNumber: { x: W - MX - 0.6, y: 7.06, w: 0.6, h: 0.28, fontSize: 10, color: HEX.muted, align: "right", fontFace: FONT },
  });
  pres.defineSlideMaster({
    title: "KET_THUC",
    background: { color: HEX.white },
    objects: [
      { image: { x: (W - 1.3) / 2, y: 1.15, w: 1.3, h: 1.3, path: LOGO } },
      { placeholder: { options: { name: "title", type: "title", x: MX, y: 2.85, w: W - 2 * MX, h: 0.95, fontFace: FONT,
        fontSize: 34, bold: true, color: HEX.accent, valign: "top", align: "center", margin: 0 }, text: "" } },
      { line: { x: (W - 3) / 2, y: 3.95, w: 3, h: 0, line: { color: HEX.accent, width: 1.25 } } },
      { rect: { x: (W - 3) / 2, y: 3.925, w: 0.9, h: 0.05, fill: { color: HEX.gold }, line: { color: HEX.gold, width: 0 } } },
    ],
  });
  return pres;
}

// ---------------------------------------------------------------- vết cho trình xem trước
const TRACE = [];
const LAYOUT_TITLE = {
  TIEU_DE: { x: MX + 0.4, y: 2.55, w: W - 2 * MX - 0.8, h: 1.45, size: 30, color: HEX.accent, font: FONT, bold: true, align: "center", valign: "middle" },
  NOI_DUNG: { ...TITLE, size: 25, color: HEX.accent, font: FONT, bold: true, valign: "bottom" },
  KET_THUC: { x: MX, y: 2.85, w: W - 2 * MX, h: 0.95, size: 34, color: HEX.accent, font: FONT, bold: true, align: "center" },
};

function runsOf(text, o) {
  const base = { size: o.fontSize || 16, bold: !!o.bold, italic: !!o.italic, color: o.color || HEX.ink, font: o.fontFace || FONT };
  if (typeof text === "string") return [{ text, ...base, br: false }];
  return text.map((r) => {
    const ro = r.options || {};
    return { text: r.text, size: ro.fontSize || base.size, bold: ro.bold ?? base.bold, italic: ro.italic ?? base.italic,
      color: ro.color || base.color, font: ro.fontFace || base.font, br: !!ro.breakLine, bullet: !!ro.bullet,
      after: ro.paraSpaceAfter || 0 };
  });
}

class Deck {
  constructor() { this.pres = makePres(); this.n = 0; }
  slide(master, section, title, notes) {
    const s = this.pres.addSlide({ masterName: master, sectionTitle: section });
    this.cur = { master, section, bg: HEX.white, items: [] };
    TRACE.push(this.cur);
    this.s = s; this.n++;
    if (title) {
      s.addText(title, { placeholder: "title" });
      const lt = LAYOUT_TITLE[master];
      this.cur.items.push({ k: "text", x: lt.x, y: lt.y, w: lt.w, h: lt.h, margin: 0, align: lt.align || "left",
        valign: lt.valign || "top", runs: runsOf(title, { fontSize: lt.size, bold: lt.bold, color: lt.color, fontFace: lt.font }), role: "title" });
    }
    if (master === "NOI_DUNG") this.cur.items.push({ k: "footer" });
    if (notes) s.addNotes(notes);
    return s;
  }
  section(title) { this.pres.addSection({ title }); }
  text(x, y, w, h, text, o = {}) {
    const opt = { x, y, w, h, margin: o.margin ?? 0, fontFace: o.fontFace || FONT, fontSize: o.fontSize || 18, color: o.color || HEX.ink,
      bold: o.bold, italic: o.italic, align: o.align || "left", valign: o.valign || "top", isTextBox: true,
      paraSpaceAfter: o.paraSpaceAfter, lineSpacingMultiple: o.lineSpacingMultiple, fit: "none" };
    Object.keys(opt).forEach((k) => opt[k] === undefined && delete opt[k]);
    this.s.addText(text, opt);
    this.cur.items.push({ k: "text", x, y, w, h, margin: opt.margin, align: opt.align, valign: opt.valign,
      runs: runsOf(text, opt), lsm: o.lineSpacingMultiple || 1, psa: o.paraSpaceAfter || 0, role: o.role });
  }
  box(x, y, w, h, o = {}) {
    const shape = o.shape === "oval" ? this.pres.shapes.OVAL : o.shape === "rrect" ? this.pres.shapes.ROUNDED_RECTANGLE
      : this.pres.shapes.RECTANGLE;
    const opt = { x, y, w, h, fill: o.fill ? { color: o.fill } : { type: "none" },
      line: o.line ? { color: o.line, width: o.lineW || 1, dashType: o.dash } : { type: "none" } };
    if (shape === this.pres.shapes.ROUNDED_RECTANGLE) opt.rectRadius = o.r ?? 0.06;
    this.s.addShape(shape, opt);
    this.cur.items.push({ k: o.shape === "oval" ? "oval" : o.shape === "rrect" ? "rrect" : "rect", x, y, w, h, fill: o.fill,
      line: o.line, lineW: o.lineW || 1, dash: o.dash, r: o.r ?? 0.06 });
    if (o.text !== undefined) this.text(x + (o.padX ?? 0.1), y + (o.padY ?? 0.06), w - 2 * (o.padX ?? 0.1), h - 2 * (o.padY ?? 0.06),
      o.text, { fontSize: o.fontSize || 16, color: o.color, bold: o.bold, align: o.align || "center", valign: o.valign || "middle" });
  }
  /** Đường thẳng hoặc mũi tên từ (x1,y1) tới (x2,y2). */
  line(x1, y1, x2, y2, o = {}) {
    const x = Math.min(x1, x2), y = Math.min(y1, y2), w = Math.abs(x2 - x1), h = Math.abs(y2 - y1);
    const opt = { x, y, w: w || 0.0001, h: h || 0.0001, line: { color: o.color || HEX.muted, width: o.width || 1.25,
      dashType: o.dash, endArrowType: o.arrow === false ? undefined : "triangle" }, flipH: x2 < x1, flipV: y2 < y1 };
    this.s.addShape(this.pres.shapes.LINE, opt);
    this.cur.items.push({ k: "line", x1, y1, x2, y2, color: o.color || HEX.muted, width: o.width || 1.25, dash: o.dash,
      arrow: o.arrow !== false, both: false });
  }
  image(path, x, y, w, h, altText) {
    this.s.addImage({ path, x, y, w, h, altText: altText || "" });
    this.cur.items.push({ k: "image", path, x, y, w, h });
  }
  // ---------------------------------------------------------------- thành phần
  /** Danh sách gạch đầu dòng. Mỗi mục là chuỗi, hoặc [phần đậm, phần thường]. */
  bullets(x, y, w, h, items, o = {}) {
    const size = o.fontSize || 20, runs = [];
    items.forEach((it, i) => {
      const last = i === items.length - 1;
      const common = { fontSize: size, color: o.color || HEX.ink, paraSpaceAfter: o.gap ?? 10 };
      if (Array.isArray(it)) {
        runs.push({ text: it[0], options: { ...common, bold: true, bullet: o.bullet !== false } });
        runs.push({ text: it[1], options: { ...common, breakLine: !last } });
      } else {
        runs.push({ text: it, options: { ...common, bullet: o.bullet !== false, breakLine: !last } });
      }
    });
    this.text(x, y, w, h, runs, { fontSize: size, paraSpaceAfter: o.gap ?? 10, lineSpacingMultiple: o.lsm || 1.05 });
  }
  /** Bảng kiểu ba đường kẻ, không tô nền. rows[0] là hàng tiêu đề; ô là chuỗi hoặc {text, color, bold}. */
  table(x, y, colW, rows, o = {}) {
    const size = o.fontSize || 15, heights = rows.map((_, i) => (o.heights && o.heights[i]) || o.rowH || 0.42);
    const totalW = colW.reduce((a, b) => a + b, 0);
    let yy = y;
    this.line(x, yy, x + totalW, yy, { arrow: false, color: HEX.ink, width: 1.25 });
    rows.forEach((row, i) => {
      let xx = x;
      row.forEach((cell, j) => {
        const c = typeof cell === "object" && cell !== null ? cell : { text: String(cell) };
        this.text(xx + 0.06, yy, colW[j] - 0.12, heights[i], c.text, {
          fontSize: c.fontSize || size, bold: i === 0 || !!c.bold, color: c.color || (i === 0 ? HEX.ink : HEX.ink),
          align: (o.align && o.align[j]) || "left", valign: "middle" });
        xx += colW[j];
      });
      yy += heights[i];
      if (i === 0) this.line(x, yy, x + totalW, yy, { arrow: false, color: HEX.ink, width: 0.75 });
      else if (i < rows.length - 1 && o.inner) this.line(x, yy, x + totalW, yy, { arrow: false, color: HEX.rule, width: 0.5 });
    });
    this.line(x, yy, x + totalW, yy, { arrow: false, color: HEX.ink, width: 1.25 });
    return yy;
  }
  /** Ô trong sơ đồ: nền trắng, viền xám mảnh, tên đậm và một dòng phụ. */
  node(x, y, w, h, label, sub, o = {}) {
    this.box(x, y, w, h, { shape: "rrect", r: 0.05, line: o.line || "94A3B8", lineW: o.lineW || 1, fill: o.fill || HEX.white });
    const lab = [{ text: label, options: { bold: true, fontSize: o.fontSize || 16, color: o.color || HEX.ink, breakLine: !!sub } }];
    if (sub) lab.push({ text: sub, options: { fontSize: o.subSize || 13, color: HEX.muted } });
    this.text(x + 0.08, y + 0.04, w - 0.16, h - 0.08, lab, { align: "center", valign: "middle", fontSize: o.fontSize || 16 });
  }
  /** Biểu đồ native của PowerPoint; chữ trục cùng phông, cỡ, màu trên mọi biểu đồ. */
  chart(type, data, x, y, w, h, o = {}) {
    const ax = { fontFace: FONT, color: HEX.muted };
    const opt = { x, y, w, h, chartColors: o.colors || [HEX.accent, HEX.red, HEX.muted],
      catAxisLabelFontFace: FONT, valAxisLabelFontFace: FONT, catAxisLabelFontSize: 14, valAxisLabelFontSize: 14,
      catAxisLabelColor: HEX.muted, valAxisLabelColor: HEX.muted,
      catAxisTitleFontFace: FONT, valAxisTitleFontFace: FONT, catAxisTitleFontSize: 14, valAxisTitleFontSize: 14,
      catAxisTitleColor: HEX.ink, valAxisTitleColor: HEX.ink,
      valGridLine: { color: "E3E6EA", size: 0.75 }, catGridLine: { style: "none" },
      showLegend: o.legend !== false, legendPos: o.legendPos || "t", legendFontFace: FONT, legendFontSize: 14, legendColor: HEX.ink,
      dataLabelFontFace: FONT, dataLabelFontSize: 13, dataLabelColor: HEX.ink, ...o.opt };
    this.s.addChart(type, data, opt);
    this.cur.items.push({ k: "chart", x, y, w, h });
  }
  write(file) { return this.pres.writeFile({ fileName: file }); }
}

module.exports = { Deck, THEME, HEX, W, H, MX, TITLE, LOGO, BODY_TOP, BODY_BOTTOM, TRACE, FONT };
