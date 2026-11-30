// Bộ công cụ dựng slide: theme, bố cục khung (layout), thành phần lặp lại, và bản ghi vết
// (trace) cho trình xem trước tools/preview.py. Mọi lệnh vẽ đi qua đây để trace khớp
// đúng những gì được ghi vào .pptx.
const pptxgen = require("pptxgenjs");

// ---------------------------------------------------------------- theme
// Bảng màu mang nghĩa, dùng nhất quán trên mọi slide:
//   navy = khung, chữ tiêu đề · teal = hợp lệ · đỏ dấu = gian lận/từ chối
//   vàng = số liệu cần nhớ · xanh thép = chuỗi/hạ tầng · xám = trung tính/cũ · cam = cảnh báo
const THEME = {
  name: "VNU-Trust",
  headFontFace: "Cambria",
  bodyFontFace: "Calibri",
  colors: {
    dk1: "1B2333", lt1: "FFFFFF", dk2: "1F3557", lt2: "EEF2F7",
    accent1: "0F7B63", accent2: "C0392B", accent3: "B8891E",
    accent4: "2F6690", accent5: "7D8797", accent6: "D9822B",
    hlink: "2F6690", folHlink: "6B4E9B",
  },
};
const HEX = {
  ink: THEME.colors.dk1, white: THEME.colors.lt1, navy: THEME.colors.dk2, panel: THEME.colors.lt2,
  teal: THEME.colors.accent1, red: THEME.colors.accent2, gold: THEME.colors.accent3,
  steel: THEME.colors.accent4, slate: THEME.colors.accent5, amber: THEME.colors.accent6,
  navyDeep: "152642", line: "C9D1DC", tealSoft: "DDEFEA", redSoft: "F6DEDB", amberSoft: "FBEBD8",
  goldSoft: "F4ECD7", steelSoft: "DCE7F1",
};

const W = 13.333, H = 7.5, MX = 0.6;
const TITLE = { x: MX, y: 0.62, w: W - 2 * MX, h: 0.7 };
const KICKER = { x: MX, y: 0.3, w: 6, h: 0.3 };
const BODY_TOP = 1.55, BODY_BOTTOM = 6.85;

function makePres() {
  const pres = new pptxgen();
  pres.layout = "LAYOUT_WIDE";
  pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
  pres.author = "Trần Ánh Dương";
  pres.company = "Trường Đại học Công nghệ, ĐHQGHN";
  pres.title = "Bảo vệ khoá luận: khung quản trị niềm tin và kiến trúc định danh số cho văn bằng số";
  pres.subject = "Khoá luận tốt nghiệp 2026";

  const footer = { text: "Trần Ánh Dương · Bảo vệ khoá luận tốt nghiệp · 2026",
    options: { x: MX, y: 7.05, w: 7, h: 0.3, fontSize: 10, color: HEX.slate, fontFace: "Calibri", margin: 0 } };

  pres.defineSlideMaster({
    title: "TIEU_DE",
    background: { color: HEX.navy },
    objects: [
      { placeholder: { options: { name: "title", type: "title", x: MX, y: 2.35, w: 11.2, h: 2.1, fontFace: "Cambria",
        fontSize: 34, bold: true, color: HEX.white, valign: "top", margin: 0 }, text: "" } },
    ],
  });
  pres.defineSlideMaster({
    title: "NOI_DUNG",
    background: { color: HEX.white },
    objects: [
      { placeholder: { options: { name: "title", type: "title", ...TITLE, fontFace: "Cambria", fontSize: 28, bold: true,
        color: HEX.navy, valign: "top", margin: 0 }, text: "" } },
      { text: footer },
    ],
    slideNumber: { x: W - MX - 0.6, y: 7.05, w: 0.6, h: 0.3, fontSize: 10, color: HEX.slate, align: "right", fontFace: "Calibri" },
  });
  pres.defineSlideMaster({
    title: "CHUONG",
    background: { color: HEX.navy },
    objects: [
      { placeholder: { options: { name: "title", type: "title", x: MX + 1.9, y: 2.9, w: 9.5, h: 1.2, fontFace: "Cambria",
        fontSize: 36, bold: true, color: HEX.white, valign: "middle", margin: 0 }, text: "" } },
    ],
    slideNumber: { x: W - MX - 0.6, y: 7.05, w: 0.6, h: 0.3, fontSize: 10, color: "AAB6C8", align: "right", fontFace: "Calibri" },
  });
  pres.defineSlideMaster({
    title: "KET_THUC",
    background: { color: HEX.navy },
    objects: [
      { placeholder: { options: { name: "title", type: "title", x: MX, y: 1.0, w: 12.1, h: 1.0, fontFace: "Cambria",
        fontSize: 36, bold: true, color: HEX.white, valign: "top", margin: 0 }, text: "" } },
    ],
  });
  return pres;
}

// ---------------------------------------------------------------- vết cho trình xem trước
const TRACE = [];
const LAYOUT_TITLE = {
  TIEU_DE: { x: MX, y: 2.35, w: 11.2, h: 2.1, size: 34, color: HEX.white, font: "Cambria", bold: true },
  NOI_DUNG: { ...TITLE, size: 28, color: HEX.navy, font: "Cambria", bold: true },
  CHUONG: { x: MX + 1.9, y: 2.9, w: 9.5, h: 1.2, size: 36, color: HEX.white, font: "Cambria", bold: true, valign: "middle" },
  KET_THUC: { x: MX, y: 1.0, w: 12.1, h: 1.0, size: 36, color: HEX.white, font: "Cambria", bold: true },
};
const LAYOUT_BG = { TIEU_DE: HEX.navy, NOI_DUNG: HEX.white, CHUONG: HEX.navy, KET_THUC: HEX.navy };

function runsOf(text, o) {
  const base = { size: o.fontSize || 16, bold: !!o.bold, italic: !!o.italic, color: o.color || HEX.ink,
    font: o.fontFace || "Calibri" };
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
    this.cur = { master, section, bg: LAYOUT_BG[master], items: [] };
    TRACE.push(this.cur);
    if (title) {
      s.addText(title, { placeholder: "title" });
      const lt = LAYOUT_TITLE[master];
      this.cur.items.push({ k: "text", x: lt.x, y: lt.y, w: lt.w, h: lt.h, margin: 0, align: "left", valign: lt.valign || "top",
        runs: runsOf(title, { fontSize: lt.size, bold: lt.bold, color: lt.color, fontFace: lt.font }), role: "title" });
    }
    if (notes) s.addNotes(notes);
    this.s = s; this.n++;
    if (master === "NOI_DUNG") this.cur.items.push({ k: "footer" });
    return s;
  }
  section(title) { this.pres.addSection({ title }); }
  text(x, y, w, h, text, o = {}) {
    const opt = { x, y, w, h, margin: o.margin ?? 0, fontFace: o.fontFace, fontSize: o.fontSize || 16, color: o.color || HEX.ink,
      bold: o.bold, italic: o.italic, align: o.align || "left", valign: o.valign || "top", isTextBox: true,
      paraSpaceAfter: o.paraSpaceAfter, lineSpacingMultiple: o.lineSpacingMultiple, charSpacing: o.charSpacing,
      objectName: o.name, fit: "none" };
    Object.keys(opt).forEach((k) => opt[k] === undefined && delete opt[k]);
    this.s.addText(text, opt);
    this.cur.items.push({ k: "text", x, y, w, h, margin: opt.margin, align: opt.align, valign: opt.valign,
      runs: runsOf(text, opt), lsm: o.lineSpacingMultiple || 1, psa: o.paraSpaceAfter || 0, role: o.role });
  }
  box(x, y, w, h, o = {}) {
    const shape = o.shape === "rect" ? this.pres.shapes.RECTANGLE : o.shape === "oval" ? this.pres.shapes.OVAL
      : this.pres.shapes.ROUNDED_RECTANGLE;
    const opt = { x, y, w, h, fill: o.fill ? { color: o.fill, transparency: o.transparency } : { type: "none" },
      line: o.line ? { color: o.line, width: o.lineW || 1, dashType: o.dash } : { type: "none" }, objectName: o.name };
    if (shape === this.pres.shapes.ROUNDED_RECTANGLE) opt.rectRadius = o.r ?? 0.08;
    if (o.shadow) opt.shadow = { type: "outer", color: "000000", opacity: 0.12, blur: 6, offset: 2, angle: 90 };
    this.s.addShape(shape, opt);
    this.cur.items.push({ k: o.shape === "oval" ? "oval" : o.shape === "rect" ? "rect" : "rrect", x, y, w, h, fill: o.fill,
      line: o.line, lineW: o.lineW || 1, dash: o.dash, r: o.r ?? 0.08 });
    if (o.text !== undefined) this.text(x + (o.padX ?? 0.12), y + (o.padY ?? 0.08), w - 2 * (o.padX ?? 0.12), h - 2 * (o.padY ?? 0.08),
      o.text, { fontSize: o.fontSize, color: o.color, bold: o.bold, align: o.align || "center", valign: o.valign || "middle",
        fontFace: o.fontFace, lineSpacingMultiple: o.lsm, paraSpaceAfter: o.psa });
  }
  /** Mũi tên/đường thẳng từ (x1,y1) tới (x2,y2). */
  line(x1, y1, x2, y2, o = {}) {
    const x = Math.min(x1, x2), y = Math.min(y1, y2), w = Math.abs(x2 - x1), h = Math.abs(y2 - y1);
    const opt = { x, y, w: w || 0.0001, h: h || 0.0001, line: { color: o.color || HEX.slate, width: o.width || 1.5,
      dashType: o.dash, endArrowType: o.arrow === false ? undefined : (o.arrow || "triangle"),
      beginArrowType: o.both ? "triangle" : undefined }, flipH: x2 < x1, flipV: y2 < y1 };
    this.s.addShape(this.pres.shapes.LINE, opt);
    this.cur.items.push({ k: "line", x1, y1, x2, y2, color: o.color || HEX.slate, width: o.width || 1.5, dash: o.dash,
      arrow: o.arrow !== false, both: !!o.both });
  }
  image(path, x, y, w, h, altText) {
    this.s.addImage({ path, x, y, w, h, altText: altText || "" });
    this.cur.items.push({ k: "image", path, x, y, w, h });
  }
  chart(type, data, x, y, w, h, opts) {
    // pptxgenjs sửa trực tiếp đối tượng truyền vào: ghi vết bằng bản sao, đưa cho thư viện một bản sao khác.
    const clone = (o) => JSON.parse(JSON.stringify(o));
    this.cur.items.push({ k: "chart", type, data: clone(data), x, y, w, h, opts: clone(opts) });
    this.s.addChart(this.pres.charts[type], clone(data), { x, y, w, h, ...clone(opts) });
  }
  // ---------------------------------------------------------------- thành phần
  kicker(text) { this.text(KICKER.x, KICKER.y, KICKER.w, KICKER.h, text.toUpperCase(), { fontSize: 11, bold: true, color: HEX.gold, charSpacing: 2 }); }
  /** Vòng tròn đánh số: mô-típ lặp lại của bộ slide. */
  seal(x, y, d, label, o = {}) {
    this.box(x, y, d, d, { shape: "oval", fill: o.fill || HEX.navy, line: o.ring, lineW: o.ringW || 2 });
    this.text(x, y, d, d, String(label), { fontSize: o.fontSize || Math.round(d * 30), bold: true, color: o.color || HEX.white,
      align: "center", valign: "middle", fontFace: o.fontFace || "Cambria" });
  }
  chip(x, y, w, h, text, fill, o = {}) {
    this.box(x, y, w, h, { fill, r: h / 2, text, fontSize: o.fontSize || 12, bold: true, color: o.color || HEX.white, padX: 0.08, padY: 0 });
  }
  /** Thẻ số liệu: số lớn, nhãn, dòng phụ. Cỡ số tự giảm khi thẻ thấp. */
  stat(x, y, w, h, big, label, sub, color = HEX.gold) {
    this.box(x, y, w, h, { fill: HEX.panel });
    const size = h >= 2.0 ? 44 : 34, bigH = size === 44 ? 0.85 : 0.66, top = h >= 2.0 ? 0.2 : 0.14;
    this.text(x + 0.25, y + top, w - 0.5, bigH, big, { fontSize: size, bold: true, color, fontFace: "Cambria" });
    this.text(x + 0.25, y + top + bigH + 0.05, w - 0.5, 0.42, label, { fontSize: 15, bold: true, color: HEX.navy });
    if (sub) this.text(x + 0.25, y + top + bigH + 0.5, w - 0.5, h - (top + bigH + 0.6), sub, { fontSize: 12, color: HEX.slate });
  }
  write(file) { return this.pres.writeFile({ fileName: file }); }
}

module.exports = { Deck, THEME, HEX, W, H, MX, TITLE, BODY_TOP, BODY_BOTTOM, TRACE };
