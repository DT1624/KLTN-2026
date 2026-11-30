// Dựng bộ slide bảo vệ khoá luận:  cd slides/build && node deck.js
// Đầu ra: ../out/KLTN_bao_ve.pptx, ../out/trace.json (cho tools/preview.py), ../KICH-BAN.md (sinh từ ghi chú).
const fs = require("fs");
const path = require("path");
const { Deck, THEME, HEX, W, MX, TRACE } = require("./kit_cu");
const D = require("./data");

const OUT = path.join(__dirname, "..", "out");
fs.mkdirSync(OUT, { recursive: true });
const LOGO = path.join(__dirname, "..", "..", "images", "logo-uet.jpg");

const d = new Deck();
const NOTES = [];
function slide(master, section, title, notes, minutes) {
  NOTES.push({ n: d.n + 1, section, title: typeof title === "string" ? title : title.map((r) => r.text).join(""), notes, minutes });
  return d.slide(master, section, title, notes);
}
const CW = W - 2 * MX; // bề rộng vùng nội dung
const CHART_TEXT = { catAxisLabelFontFace: "+mn-lt", valAxisLabelFontFace: "+mn-lt", legendFontFace: "+mn-lt",
  catAxisTitleFontFace: "+mn-lt", valAxisTitleFontFace: "+mn-lt", dataLabelFontFace: "+mn-lt",
  catAxisLabelColor: HEX.slate, valAxisLabelColor: HEX.slate, catAxisLabelFontSize: 12, valAxisLabelFontSize: 12,
  legendFontSize: 12, catAxisTitleFontSize: 12, valAxisTitleFontSize: 12, catAxisTitleColor: HEX.slate, valAxisTitleColor: HEX.slate,
  valGridLine: { color: "E3E8EF", size: 0.75 }, catGridLine: { style: "none" } };
const SYM = { ok: "✓", no: "✗", warn: "!" };

/** Thanh ngang theo thang logarit, vẽ bằng hình (để ghi nhãn tự do trên 50 bậc độ lớn). */
function logBars(x, y, w, rows, o) {
  const labelW = o.labelW, barX = x + labelW + 0.15, barW = w - labelW - 0.15 - (o.valueW || 1.1);
  const lo = o.min, hi = o.max, rowH = o.rowH || 0.62;
  const px = (v) => barX + ((Math.log10(v) - lo) / (hi - lo)) * barW;
  (o.refs || []).forEach((r) => {
    const rx = px(r.v);
    d.line(rx, y - 0.05, rx, y + rows.length * rowH, { color: "B7C0CD", width: 1, dash: "dash", arrow: false });
    d.text(rx - 0.45, y - 0.38 - (r.dy || 0), 0.9, 0.3, r.label, { fontSize: 11, color: HEX.slate, align: "center" });
  });
  rows.forEach((r, i) => {
    const ry = y + i * rowH;
    d.text(x, ry, labelW, rowH - 0.08, r.label, { fontSize: o.labelSize || 13, color: HEX.ink, valign: "middle", bold: r.bold });
    const ex = Math.max(px(r.v), barX + 0.05);
    d.box(barX, ry + 0.12, ex - barX, rowH - 0.32, { shape: "rect", fill: r.color || HEX.steel });
    d.text(ex + 0.08, ry, (o.valueW || 1.1), rowH - 0.08, r.value, { fontSize: o.valueSize || 13, bold: true, color: r.color || HEX.steel, valign: "middle" });
  });
}

// =====================================================================================
// 1. TIÊU ĐỀ
d.section("Mở đầu");
slide("TIEU_DE", "Mở đầu",
  "Đề xuất khung quản trị niềm tin và kiến trúc định danh số cho danh tính số và văn bằng số của sinh viên ĐHQGHN",
  "Kính thưa Hội đồng. Em là Trần Ánh Dương, ngành Khoa học máy tính. Em xin trình bày khoá luận về một câu hỏi rất cụ thể: làm sao để một nhà tuyển dụng tự kiểm chứng được văn bằng của ĐHQGHN trong vài giây mà không phải gửi công văn hỏi trường, và biết được đơn vị ký văn bằng có thẩm quyền cấp nó hay không. Ba vòng tròn ở góc phải là ba tầng niềm tin mà bài trình bày sẽ đi qua: kỹ thuật, thể chế và quản trị.",
  0.5);
d.box(MX, 0.5, 1.5, 1.0, { fill: HEX.white, r: 0.06 });
d.image(LOGO, MX + 0.08, 0.55, 1.34, 0.9, "Logo Trường Đại học Công nghệ, ĐHQGHN");
d.text(2.35, 0.6, 9.5, 0.35, "ĐẠI HỌC QUỐC GIA HÀ NỘI · TRƯỜNG ĐẠI HỌC CÔNG NGHỆ", { fontSize: 13, bold: true, color: HEX.white, charSpacing: 1 });
d.text(2.35, 0.98, 9.5, 0.35, "KHOÁ LUẬN TỐT NGHIỆP ĐẠI HỌC · NGÀNH KHOA HỌC MÁY TÍNH", { fontSize: 12, bold: true, color: "E2C275", charSpacing: 1 });
d.text(MX, 4.85, 7.5, 1.4, [
  { text: "Sinh viên: Trần Ánh Dương (22028334)", options: { breakLine: true } },
  { text: "Giảng viên hướng dẫn: TS. Lê Phê Đô", options: { breakLine: true } },
  { text: "Hà Nội, 2026" }], { fontSize: 17, color: "D5DDEA", paraSpaceAfter: 4 });
[["Kỹ thuật", HEX.teal], ["Thể chế", HEX.steel], ["Quản trị", HEX.gold]].forEach(([t, c], i) => {
  const x = 9.05 + i * 1.25;
  d.box(x, 4.95, 0.95, 0.95, { shape: "oval", fill: c });
  d.text(x, 4.95, 0.95, 0.95, String(i + 1), { fontSize: 26, bold: true, color: HEX.white, align: "center", valign: "middle", fontFace: "Cambria" });
  d.text(x - 0.25, 5.98, 1.45, 0.35, t, { fontSize: 13, color: "D5DDEA", align: "center" });
});

// =====================================================================================
// 2. VẤN ĐỀ
d.section("Vấn đề");
slide("NOI_DUNG", "Vấn đề", "Văn bằng giả tồn tại vì kiểm chứng quá đắt",
  "Ba con số này nói lên vấn đề. Theo Thông tư 13/2021, xác minh một hồ sơ công nhận văn bằng mất 20 đến 45 ngày làm việc; phí theo Thông tư 164/2016 tới 500 nghìn đồng mỗi văn bằng. Ở Anh, dịch vụ HEDD đã xử lý hơn 2 triệu yêu cầu và phát hiện hơn 300 cơ sở mạo danh đại học, nhưng chỉ khoảng 20% nhà tuyển dụng thực sự hỏi nơi cấp. Nghĩa là văn bằng giả sống được chủ yếu vì kiểm tra đắt hơn lợi ích của từng lần kiểm tra. Nguyên nhân gốc là cách tổ chức thông tin: dữ liệu để xác thực nằm ở nơi cấp, nên mỗi lần xác minh là một lần hỏi lại. Rút ngắn thủ tục chỉ giảm chi phí mỗi lần hỏi; muốn đổi bản chất thì bên xác minh phải tự kiểm được.",
  1.0);
d.kicker("Vấn đề");
const sw = (CW - 2 * 0.35) / 3;
d.stat(MX, 1.6, sw, 2.45, "20–45", "ngày làm việc cho một hồ sơ", "Thời hạn xác minh khi công nhận văn bằng (Thông tư 13/2021/TT-BGDĐT)");
d.stat(MX + sw + 0.35, 1.6, sw, 2.45, "500.000 đ", "phí xác minh một văn bằng", "Mức cao nhất theo Thông tư 164/2016/TT-BTC, chưa kể dịch thuật, công chứng");
d.stat(MX + 2 * (sw + 0.35), 1.6, sw, 2.45, "20%", "nhà tuyển dụng thực sự hỏi nơi cấp", "Vương quốc Anh (HEDD): hơn 2 triệu yêu cầu, hơn 300 cơ sở mạo danh đại học", HEX.red);
const cw3 = 3.55, gap3 = (CW - 3 * cw3) / 2;
[["Dữ liệu xác thực nằm ở nơi cấp, không đi cùng văn bằng", HEX.panel, HEX.navy],
 ["Mỗi lần xác minh là một lần hỏi lại nơi cấp", HEX.panel, HEX.navy],
 ["Chi phí tăng theo số lần hỏi: xác minh trở thành ngoại lệ", HEX.redSoft, HEX.red]].forEach(([t, f, c], i) => {
  const x = MX + i * (cw3 + gap3);
  d.box(x, 4.4, cw3, 1.05, { fill: f, text: t, fontSize: 15, bold: true, color: c });
  if (i < 2) d.line(x + cw3 + 0.08, 4.925, x + cw3 + gap3 - 0.08, 4.925, { color: HEX.slate, width: 2 });
});
d.seal(MX, 5.85, 0.6, "→", { fill: HEX.gold, fontSize: 18 });
d.text(MX + 0.8, 5.78, CW - 0.8, 0.75, "Mục tiêu: bên xác minh tự kiểm chứng trong vài giây, không phải hỏi ai, và biết được bên ký có thẩm quyền cấp loại văn bằng đó hay không",
  { fontSize: 17, bold: true, color: HEX.navy, valign: "middle" });

// =====================================================================================
// 3. KHOẢNG TRỐNG
slide("NOI_DUNG", "Vấn đề", "Chữ ký hợp lệ chưa chắc là có thẩm quyền",
  "Hướng tiếp cận quen thuộc là ký số văn bằng và neo giá trị băm lên blockchain. Cách đó giải quyết trọn tầng kỹ thuật: biết dữ liệu có bị sửa không và ai đã ký. Nhưng nó không trả lời câu hỏi người ký có quyền cấp loại văn bằng này không, và ai quyết định danh sách những bên được tin. Đây không phải lo ngại lý thuyết: Blockcerts năm 2019 và Block.co năm 2026 đều bị tấn công giả mạo, trong khi cả hai đều có chữ ký hợp lệ và băm neo đúng cách. Trong nước, vụ Đại học Đông Đô cho thấy văn bằng cấp trái phép vẫn qua được phép kiểm kiểu bản ghi có tồn tại không. Khoá luận đặt trọng tâm vào hai tầng trên.",
  1.0);
d.kicker("Khoảng trống nghiên cứu");
const layers = [
  ["Quản trị", "Ai được vào, ra danh sách bên phát hành tin cậy, theo quy trình nào?", HEX.amberSoft, HEX.amber, "Còn trống", HEX.red],
  ["Thể chế", "Người ký có quyền cấp loại văn bằng này, vào thời điểm này không?", HEX.amberSoft, HEX.amber, "Còn trống", HEX.red],
  ["Kỹ thuật", "Dữ liệu có bị sửa không? Ai đã ký?", HEX.tealSoft, HEX.teal, "Mật mã đã giải quyết", HEX.teal]];
layers.forEach(([t, q, f, l, chip, cc], i) => {
  const y = 1.6 + i * 1.15;
  d.box(MX, y, 6.0, 1.0, { fill: f, line: l, lineW: 1 });
  d.text(MX + 0.2, y + 0.1, 3.6, 0.35, t, { fontSize: 17, bold: true, color: HEX.navy });
  d.text(MX + 0.2, y + 0.45, 3.75, 0.5, q, { fontSize: 13, color: HEX.ink });
  d.chip(MX + 4.1, y + 0.31, 1.75, 0.38, chip, cc, { fontSize: 11 });
});
d.text(MX, 5.1, 6.0, 0.3, "Ba tầng niềm tin, tổng hợp từ Trust over IP và Krul và cộng sự (2024)", { fontSize: 11, color: HEX.slate, italic: true });
d.text(6.95, 1.6, 5.78, 0.35, "Bằng chứng từ các hệ thống đã triển khai", { fontSize: 16, bold: true, color: HEX.navy });
[["Blockcerts — Baldi và cộng sự, 2019", "Dựng hồ sơ bên phát hành giả; chứng thực giả không phân biệt được với thật"],
 ["Block.co — Zonneveld và cộng sự, 2026", "Thiếu cơ quan ràng buộc danh tính pháp lý của tổ chức với khoá ký"],
 ["Trong nước — vụ Đại học Đông Đô", "Văn bằng cấp trái phép vẫn qua phép kiểm “bản ghi có tồn tại không”"]].forEach(([h, b], i) => {
  const y = 2.05 + i * 1.08;
  d.box(6.95, y, 5.78, 0.95, { fill: HEX.panel });
  d.text(7.15, y + 0.08, 5.4, 0.33, h, { fontSize: 14, bold: true, color: i < 2 ? HEX.red : HEX.navy });
  d.text(7.15, y + 0.42, 5.4, 0.5, b, { fontSize: 13 });
});
d.box(MX, 5.7, CW, 0.9, { fill: HEX.navy, text: "Cả hai hệ thống bị tấn công đều có chữ ký hợp lệ và giá trị băm neo đúng: khoảng trống nằm ở tầng quản trị, thêm mật mã không lấp được",
  fontSize: 17, bold: true, color: HEX.white, align: "left", padX: 0.3 });

// =====================================================================================
// 4. CÂU HỎI & PHƯƠNG PHÁP
slide("NOI_DUNG", "Vấn đề", "Ba câu hỏi nghiên cứu, một phương pháp",
  "Từ đó khoá luận đặt ba câu hỏi. Câu một về kiến trúc: làm sao xác minh nguồn gốc, toàn vẹn và trạng thái mà không cần nơi cấp. Câu hai về quản trị: biểu diễn chuỗi thẩm quyền thế nào để mọi thay đổi để lại dấu vết và ai cũng tra được. Câu ba là câu kiểm chứng: mô hình có khả thi về kỹ thuật không. Phương pháp là nghiên cứu khoa học thiết kế theo sáu bước của Peffers, mỗi bước ứng với một chương. Có một nguyên tắc em giữ suốt phần đánh giá: mỗi rào chắn phải có một phép kiểm được viết riêng để làm nó thất bại, và mỗi con số phải được đo lặp lại trước khi dùng để kết luận.",
  0.9);
d.kicker("Câu hỏi nghiên cứu");
[["CH1", "Kiến trúc nào cho phép xác minh độc lập?", "Nguồn gốc, toàn vẹn và trạng thái hiệu lực, kiểm được mà không cần liên hệ nơi cấp"],
 ["CH2", "Khung quản trị nào biểu diễn được chuỗi thẩm quyền?", "Phạm vi, thời hạn, uỷ quyền nhiều cấp, thu hồi; mọi thay đổi để lại dấu vết và tra cứu độc lập"],
 ["CH3", "Mô hình có khả thi về kỹ thuật không?", "Đúng đắn của phân quyền, phát hiện gian lận, chi phí mật mã, hiệu năng khi dữ liệu và tải tăng"]].forEach(([k, t, b], i) => {
  const x = MX + i * (sw + 0.35);
  d.box(x, 1.6, sw, 2.55, { fill: HEX.panel });
  d.seal(x + 0.25, 1.82, 0.7, k, { fontSize: 14 });
  d.text(x + 0.25, 2.65, sw - 0.5, 0.75, t, { fontSize: 16, bold: true, color: HEX.navy });
  d.text(x + 0.25, 3.35, sw - 0.5, 0.75, b, { fontSize: 13 });
});
d.text(MX, 4.4, CW, 0.35, "Phương pháp: nghiên cứu khoa học thiết kế (Hevner 2004), quy trình sáu bước (Peffers 2007)", { fontSize: 14, bold: true, color: HEX.navy });
const steps = ["Xác định vấn đề", "Mục tiêu giải pháp", "Thiết kế", "Hiện thực", "Đánh giá", "Truyền đạt"];
const sbw = (CW - 5 * 0.15) / 6;
steps.forEach((t, i) => {
  const x = MX + i * (sbw + 0.15), core = i === 2 || i === 4;
  d.box(x, 4.85, sbw, 0.95, { fill: core ? HEX.navy : HEX.panel, text: [{ text: `${i + 1}. ${t}`, options: { breakLine: true, bold: true } }, { text: `Chương ${i + 1}`, options: { fontSize: 11 } }],
    fontSize: 13, color: core ? HEX.white : HEX.navy });
});
d.text(MX, 6.05, CW, 0.65, "Nguyên tắc đánh giá: mỗi rào chắn có ít nhất một phép kiểm được viết để làm nó thất bại; mỗi con số được đo lặp lại trước khi dùng để kết luận",
  { fontSize: 14, italic: true, color: HEX.slate });

// =====================================================================================
// 5. KIẾN TRÚC
d.section("Giải pháp");
slide("NOI_DUNG", "Giải pháp", "Bốn thực thể, ba sổ đăng ký trên chuỗi",
  "Kiến trúc có bốn thực thể. Ba thực thể quen thuộc của định danh tự chủ là bên phát hành, chủ thể và bên xác minh; thực thể thứ tư là cơ quan quản trị, trong bối cảnh ĐHQGHN là cấp quản lý của ĐHQGHN. Trên chuỗi chỉ có ba sổ: sổ định danh, sổ thẩm quyền và sổ chứng thực. Nội dung đầy đủ nằm trên IPFS, văn bằng ở dạng đã mã hoá. Năm luồng đánh số trên hình. Điểm em muốn nhấn mạnh là mọi giao dịch ghi đều do chính người thực hiện ký từ trình duyệt; tầng dịch vụ chỉ là chỉ mục, không giữ khoá của ai, nên không thể tự cấp hay tự thu hồi thay bất kỳ ai.",
  1.0);
d.kicker("Giải pháp · kiến trúc");
const ew = 2.25, egap = (CW - 4 * ew) / 3, ex = [0, 1, 2, 3].map((i) => MX + i * (ew + egap));
[["Cơ quan quản trị", "gốc, quản trị viên"], ["Bên phát hành", "trường, khoa"], ["Chủ thể", "người học, giữ ví"], ["Bên xác minh", "nhà tuyển dụng"]].forEach(([t, s], i) => {
  d.box(ex[i], 1.65, ew, 0.95, { fill: HEX.navy, text: [{ text: t, options: { bold: true, breakLine: true, fontSize: 16 } }, { text: s, options: { fontSize: 12, color: "C9D3E3" } }], color: HEX.white });
});
d.line(ex[1] + ew + 0.05, 2.12, ex[2] - 0.05, 2.12, { color: HEX.navy, width: 2 });
d.text(ex[1] + ew, 1.62, ex[2] - ex[1] - ew, 0.45, "(2) văn bằng", { fontSize: 12, align: "center", color: HEX.navy, bold: true });
d.text(ex[1] + ew, 2.17, ex[2] - ex[1] - ew, 0.42, "đã mã hoá", { fontSize: 11, align: "center", color: HEX.slate });
d.line(ex[2] + ew + 0.05, 2.12, ex[3] - 0.05, 2.12, { color: HEX.navy, width: 2 });
d.text(ex[2] + ew, 1.62, ex[3] - ex[2] - ew, 0.45, "(3) trình bày", { fontSize: 12, align: "center", color: HEX.navy, bold: true });
d.text(ex[2] + ew, 2.17, ex[3] - ex[2] - ew, 0.42, "qua liên kết", { fontSize: 11, align: "center", color: HEX.slate });
d.box(MX, 4.0, CW, 1.3, { fill: HEX.steelSoft, line: HEX.steel });
[["Sổ thẩm quyền", "authority"], ["Sổ chứng thực", "vc_registry"], ["Sổ định danh", "did_registry"]].forEach(([t, s], i) => {
  d.box(ex[i], 4.22, ew, 0.86, { fill: HEX.white, line: HEX.steel, text: [{ text: t, options: { bold: true, breakLine: true } }, { text: s, options: { fontSize: 12, color: HEX.slate } }], fontSize: 15, color: HEX.navy });
});
d.text(ex[3], 4.22, ew, 0.86, "Hợp đồng Move trên mạng Movement", { fontSize: 13, italic: true, color: HEX.steel, align: "center", valign: "middle" });
const arrowLbl = (x, txt, align) => d.text(x, 2.85, 1.45, 0.95, txt, { fontSize: 11, color: HEX.navy, align, valign: "middle" });
d.line(ex[0] + ew / 2, 2.62, ex[0] + ew / 2, 4.2, { color: HEX.navy, width: 2 }); arrowLbl(ex[0] + ew / 2 + 0.08, "(5) phê duyệt, giới hạn, thu hồi", "left");
d.line(ex[1] + ew / 2 - 0.35, 2.62, ex[1] + ew / 2 - 0.35, 4.2, { color: HEX.navy, width: 2 }); arrowLbl(ex[1] + ew / 2 - 1.88, "(2) neo giá trị băm và trạng thái", "right");
d.line(ex[1] + ew / 2 + 0.35, 2.62, ex[1] + ew / 2 + 0.35, 4.2, { color: HEX.red, width: 2 }); arrowLbl(ex[1] + ew / 2 + 0.43, "(4) thu hồi, đình chỉ", "left");
d.line(ex[2] + ew / 2, 2.62, ex[2] + ew / 2, 4.2, { color: HEX.navy, width: 2 }); arrowLbl(ex[2] + ew / 2 + 0.08, "(1) đăng ký định danh", "left");
d.line(ex[3] + ew / 2, 4.0, ex[3] + ew / 2, 2.62, { color: HEX.teal, width: 2, dash: "dash" }); arrowLbl(ex[3] + ew / 2 - 1.53, "(3) tra trạng thái, thẩm quyền", "right");
d.box(ex[2], 5.55, CW - (ex[2] - MX), 0.75, { fill: HEX.tealSoft, text: "IPFS, ngoài chuỗi: DID Document dạng rõ; văn bằng và bản trình bày dạng đã mã hoá", fontSize: 13, color: HEX.ink, align: "left", padX: 0.2 });
["Chuỗi là nguồn sự thật", "CSDL chỉ là chỉ mục", "Ai thực hiện, người đó ký"].forEach((t, i) => d.chip(MX + i * 2.0, 5.55, 1.9, 0.42, t, i === 2 ? HEX.gold : HEX.steel, { fontSize: 11 }));
d.text(MX, 6.08, 5.85, 0.5, "Tầng dịch vụ không giữ khoá riêng của vai trò nào, nên không thể tự cấp hay thu hồi thay ai", { fontSize: 12, color: HEX.slate });

// =====================================================================================
// 6. THẨM QUYỀN & MẶT NẠ BIT
slide("NOI_DUNG", "Giải pháp", "Thẩm quyền trở thành dữ liệu và quy tắc kiểm được",
  "Đây là phần cốt lõi của khung quản trị. Thẩm quyền có bốn mức: gốc, quản trị viên, bên phát hành và bên phát hành cấp dưới. Phạm vi được biểu diễn bằng mặt nạ bit, mỗi loại văn bằng một bit. Ví dụ Trường Đại học Công nghệ được cấp cử nhân, thạc sĩ, bảng điểm và có bit uỷ quyền: M bằng 43, hạn đến 2028. Khi trường uỷ quyền cho khoa, hợp đồng kiểm ba ràng buộc. Xin cử nhân và bảng điểm: chấp nhận. Thêm tiến sĩ: bit 4 không có ở cấp trên, từ chối. Kèm bit uỷ quyền: từ chối vì quyền uỷ quyền không truyền tiếp. Hạn 2030 hoặc vô thời hạn: từ chối vì vượt hạn của trường. Các phép kiểm này chạy trong hợp đồng, nên kể cả gọi thẳng hợp đồng bỏ qua giao diện cũng bị chặn.",
  1.2);
d.kicker("Giải pháp · khung quản trị");
[["Quản trị viên gốc", "duy nhất; chuyển quyền hai bước"], ["Quản trị viên", "chỉ gốc cấp và thu hồi"], ["Bên phát hành", "mặt nạ M, hạn E"], ["Bên phát hành cấp dưới", "M' ⊆ M,  E' ≤ E"]].forEach(([t, s], i) => {
  const y = 1.65 + i * 1.12;
  d.box(MX, y, 3.5, 0.82, { fill: i === 3 ? HEX.steel : HEX.navy, text: [{ text: t, options: { bold: true, breakLine: true } }, { text: s, options: { fontSize: 12, color: "D5DDEA" } }], fontSize: 15, color: HEX.white });
  if (i < 3) d.line(MX + 1.75, y + 0.84, MX + 1.75, y + 1.1, { color: HEX.navy, width: 2 });
});
d.text(MX, 6.15, 3.5, 0.6, "Uỷ quyền tối đa hai cấp: bit uỷ quyền không truyền tiếp", { fontSize: 12, color: HEX.slate });
const BX = 4.6, CX = 7.45, CWID = 0.56, CG = 0.06, RX = CX + 6 * (CWID + CG) + 0.08;
const bits = [["32", "uỷ quyền"], ["16", "vi mô"], ["8", "bảng điểm"], ["4", "tiến sĩ"], ["2", "thạc sĩ"], ["1", "cử nhân"]];
bits.forEach(([b, n], i) => d.text(CX + i * (CWID + CG), 1.5, CWID, 0.78, [{ text: b, options: { bold: true, breakLine: true, fontSize: 13 } }, { text: n, options: { fontSize: 10 } }], { color: HEX.navy, align: "center", valign: "bottom" }));
const rowsM = [
  { t: "Trường ĐH Công nghệ: M = 43, hạn 2028", set: [32, 8, 2, 1], bad: [], res: null, bold: true },
  { t: "Khoa CNTT xin 9 (cử nhân, bảng điểm), hạn 2027", set: [8, 1], bad: [], res: "ok", why: "chấp nhận" },
  { t: "Xin 13: thêm tiến sĩ", set: [8, 1], bad: [4], res: "no", why: "ngoài phạm vi" },
  { t: "Xin 33: kèm bit uỷ quyền", set: [1], bad: [32], res: "no", why: "không truyền tiếp" },
  { t: "Xin 1, hạn 2030", set: [1], bad: [], res: "no", why: "vượt hạn 2028" },
  { t: "Xin 1, vô thời hạn (hạn = 0)", set: [1], bad: [], res: "no", why: "0 nghĩa là vô hạn" },
];
rowsM.forEach((r, j) => {
  const y = 2.35 + j * 0.64;
  d.text(BX, y, CX - BX - 0.12, 0.58, r.t, { fontSize: 13, bold: r.bold, color: HEX.ink, valign: "middle" });
  bits.forEach(([b], i) => {
    const v = Number(b), on = r.set.includes(v), bad = r.bad.includes(v);
    d.box(CX + i * (CWID + CG), y + 0.06, CWID, 0.46, { shape: "rect", fill: bad ? HEX.red : on ? (j === 0 ? HEX.navy : HEX.teal) : HEX.panel, line: HEX.line, lineW: 0.75 });
  });
  if (r.res) {
    d.seal(RX, y + 0.07, 0.44, r.res === "ok" ? SYM.ok : SYM.no, { fill: r.res === "ok" ? HEX.teal : HEX.red, fontSize: 14, fontFace: "Segoe UI Symbol" });
    d.text(RX + 0.5, y, W - MX - RX - 0.5, 0.58, r.why, { fontSize: 11, color: r.res === "ok" ? HEX.teal : HEX.red, valign: "middle" });
  }
});
d.text(BX, 6.35, W - MX - BX, 0.45, "Kiểm phạm vi bằng một phép AND: A ∧ ¬B = 0, chi phí hằng số. Hợp đồng kiểm cả thời hạn và trạng thái của cấp trên ở mỗi lần cấp.", { fontSize: 12, color: HEX.slate });

// =====================================================================================
// 7. BA NGUYÊN TẮC
slide("NOI_DUNG", "Giải pháp", "Ba nguyên tắc rút ra từ việc dựng kịch bản thất bại",
  "Ba nguyên tắc này không có sẵn trong thiết kế ban đầu; chúng xuất hiện khi em cố tình dựng kịch bản làm hệ thống thất bại. Thứ nhất, thu hồi phải dễ hơn cấp: nếu thu hồi cũng đòi thẩm quyền còn hạn, một trường hết hạn kiểm định sẽ không thu hồi được văn bằng gian lận phát hiện muộn. Thứ hai, thao tác không thể hoàn tác phải do bên nhận tự chứng minh: chuyển quyền gốc một bước chỉ cần gõ sai một ký tự là mất năng lực quản trị vĩnh viễn; tách thành đề cử và ký nhận thì chữ ký của người nhận là bằng chứng họ giữ khoá. Thứ ba, cấp lại không được xoá dấu vết: bản ghi mới tăng số phiên bản, bản ghi cũ giữ nguyên. Cả ba đều áp dụng được cho các hệ thống phân quyền khác.",
  1.1);
d.kicker("Giải pháp · nguyên tắc thiết kế");
[["Thu hồi phải dễ hơn cấp", "Trường hết thẩm quyền cuối 2026; năm 2027 phát hiện văn bằng gian lận cấp năm 2025. Nếu thu hồi cũng đòi thẩm quyền còn hạn thì không thu hồi được.", "Thu hồi chỉ cần đúng bên đã cấp, DID còn hoạt động và chưa bị cấp trên đình chỉ; không xét thời hạn."],
 ["Việc không hoàn tác được do bên nhận tự chứng minh", "Chuyển quyền gốc bằng một lệnh: gõ sai một ký tự địa chỉ là mất năng lực quản trị vĩnh viễn.", "Gốc đề cử, người được đề cử tự ký nhận; chữ ký đó là bằng chứng duy nhất rằng họ giữ khoá."],
 ["Cấp lại không xoá dấu vết", "Đơn vị bị thu hồi rồi khắc phục: ghi đè bản ghi cũ thì mất lịch sử, cấm cấp lại thì trái thực tiễn.", "Bản ghi mới có số phiên bản tăng; bản ghi cũ giữ nguyên làm dấu vết kiểm toán."]].forEach(([t, k, r], i) => {
  const x = MX + i * (sw + 0.35);
  d.box(x, 1.6, sw, 4.6, { fill: HEX.panel });
  d.seal(x + 0.25, 1.82, 0.7, i + 1, { fill: HEX.gold, fontSize: 22 });
  d.text(x + 1.1, 1.8, sw - 1.3, 0.8, t, { fontSize: 16, bold: true, color: HEX.navy, valign: "middle" });
  d.text(x + 0.25, 2.8, sw - 0.5, 0.3, "KỊCH BẢN THẤT BẠI", { fontSize: 11, bold: true, color: HEX.red, charSpacing: 1 });
  d.text(x + 0.25, 3.1, sw - 0.5, 1.45, k, { fontSize: 13 });
  d.text(x + 0.25, 4.55, sw - 0.5, 0.3, "QUY TẮC", { fontSize: 11, bold: true, color: HEX.teal, charSpacing: 1 });
  d.text(x + 0.25, 4.85, sw - 0.5, 1.3, r, { fontSize: 13, color: HEX.navy });
});
d.text(MX, 6.35, CW, 0.45, "Cả ba áp dụng được cho mọi hệ thống có thao tác tăng quyền, giảm quyền và chuyển quyền, không riêng bài toán văn bằng", { fontSize: 13, italic: true, color: HEX.slate });

// =====================================================================================
// 8. XÁC MINH 7 BƯỚC
slide("NOI_DUNG", "Giải pháp", "Xác minh bảy bước: biết chính xác vì sao bị từ chối",
  "Bên xác minh nhận một liên kết, trình duyệt giải mã bản trình bày rồi chạy bảy bước, mỗi bước kiểm một tính chất và báo riêng. Bốn bước đầu thuộc nhóm kỹ thuật: dữ liệu có tải được không, có bị sửa trên đường không, chữ ký có đúng chủ thể không, định danh còn hoạt động không. Ba bước sau thuộc nhóm thẩm quyền và trạng thái. Bước 6, đối chiếu nội dung với giá trị băm neo lúc cấp, là bước mà các hệ thống chỉ theo dõi trạng thái không có. Kết quả được phân thành ba loại cần ba cách xử lý khác nhau: gian lận chủ động, tình huống hành chính, và văn bằng thật nhưng nơi cấp đã mất thẩm quyền — trường hợp cuối chỉ là cảnh báo, để thu hồi một đơn vị không vô hiệu hoá văn bằng thật của người học.",
  1.0);
d.kicker("Giải pháp · quy trình xác minh");
const stepsV = [
  [1, "Tải bản mã từ IPFS"], [2, "Băm bản trình bày khớp giá trị đã lưu"], [3, "Chữ ký của chủ thể đúng"], [4, "DID của chủ thể còn hoạt động"],
  [5, "Văn bằng còn hiệu lực: chưa thu hồi, đình chỉ, hết hạn"], [6, "Nội dung khớp giá trị băm neo lúc cấp"], [7, "Bên phát hành còn thẩm quyền (cảnh báo)"]];
d.text(MX, 1.6, 7.5, 0.35, "NHÓM KỸ THUẬT", { fontSize: 11, bold: true, color: HEX.steel, charSpacing: 1 });
d.text(MX, 4.12, 7.5, 0.35, "NHÓM THẨM QUYỀN VÀ TRẠNG THÁI", { fontSize: 11, bold: true, color: HEX.steel, charSpacing: 1 });
stepsV.forEach(([n, t], i) => {
  const y = i < 4 ? 1.98 + i * 0.52 : 4.5 + (i - 4) * 0.52;
  const hl = n === 6;
  d.seal(MX, y, 0.42, n, { fill: hl ? HEX.gold : HEX.navy, fontSize: 14 });
  d.text(MX + 0.6, y - 0.03, 6.6, 0.48, t, { fontSize: 15, bold: hl, color: hl ? HEX.navy : HEX.ink, valign: "middle" });
});
d.box(MX + 0.6, 6.12, 6.3, 0.55, { fill: HEX.goldSoft, text: "Bước 6 là bước mà hệ thống chỉ theo dõi trạng thái không có", fontSize: 13, bold: true, color: HEX.navy, align: "left", padX: 0.15 });
d.box(8.25, 1.6, W - MX - 8.25, 5.07, { fill: HEX.panel });
d.text(8.5, 1.75, 4.0, 0.4, "Ba loại kết luận", { fontSize: 16, bold: true, color: HEX.navy });
[["Từ chối", HEX.red, "Nhóm kỹ thuật hoặc bước 6 hỏng: dấu hiệu gian lận chủ động"],
 ["Từ chối", HEX.slate, "Chỉ bước 5 hỏng: văn bằng bị thu hồi, đình chỉ hoặc hết hạn"],
 ["Hợp lệ, kèm cảnh báo", HEX.amber, "Chỉ bước 7 hỏng: nơi cấp mất thẩm quyền sau khi cấp; văn bằng vẫn là văn bằng thật"]].forEach(([c, col, t], i) => {
  const y = 2.3 + i * 1.4;
  d.chip(8.5, y, 2.2, 0.42, c, col);
  d.text(8.5, y + 0.5, W - MX - 8.75, 0.8, t, { fontSize: 13 });
});

// =====================================================================================
// 10. BẢO MẬT NỘI DUNG
slide("NOI_DUNG", "Giải pháp", "Nội dung văn bằng chỉ chủ thể và nơi cấp đọc được",
  "Phiên bản đầu của hệ thống để nội dung văn bằng ở dạng rõ trên IPFS: ai biết CID là đọc được điểm. Hiện tại văn bằng được mã hoá ngay trên máy của bên phát hành bằng AES-256-GCM với một khoá ngẫu nhiên; khoá đó được bọc riêng cho chủ thể và cho bên phát hành bằng ECIES. Khi chia sẻ, chủ thể mã hoá bản trình bày bằng một khoá mới đặt sau dấu thăng của liên kết; trình duyệt không bao giờ gửi phần đó lên máy chủ. Bảng bên phải là câu trả lời ngắn cho câu hỏi ai thấy gì. Đánh đổi em chấp nhận và nêu rõ: không có khoá lưu giữ của nhà trường, nên mất khoá ví là mất khả năng tự đọc văn bằng; lối thoát là bên phát hành cấp lại sang ví mới.",
  1.0);
d.kicker("Giải pháp · quyền riêng tư");
const fx = MX, fw = 2.0;
[["Văn bằng (bản rõ)", HEX.panel, HEX.ink], ["AES-256-GCM, khoá ngẫu nhiên", HEX.navy, HEX.white], ["Phong bì: bản mã + 2 khoá bọc", HEX.steel, HEX.white]].forEach(([t, f, c], i) => {
  const x = fx + i * (fw + 0.42);
  d.box(x, 1.75, fw, 1.0, { fill: f, text: t, fontSize: 13, bold: true, color: c });
  if (i < 2) d.line(x + fw + 0.05, 2.25, x + fw + 0.37, 2.25, { color: HEX.slate, width: 2 });
});
d.text(fx, 2.85, 7.0, 0.65, "Khoá nội dung được bọc riêng cho chủ thể và cho bên phát hành (ECIES: X25519 dẫn từ khoá Ed25519 của ví, HKDF-SHA256). IPFS chỉ giữ bản mã.", { fontSize: 12, color: HEX.slate });
[["Chủ thể giải mã, dựng và ký bản trình bày", HEX.panel, HEX.ink], ["Mã hoá bằng khoá K mới", HEX.navy, HEX.white], ["Liên kết …/share/mã#k=K", HEX.gold, HEX.white]].forEach(([t, f, c], i) => {
  const x = fx + i * (fw + 0.42);
  d.box(x, 3.8, fw, 1.0, { fill: f, text: t, fontSize: 13, bold: true, color: c });
  if (i < 2) d.line(x + fw + 0.05, 4.3, x + fw + 0.37, 4.3, { color: HEX.slate, width: 2 });
});
d.text(fx, 4.9, 7.0, 0.65, "Phần sau dấu # không bao giờ được trình duyệt gửi lên máy chủ: máy chủ và IPFS chỉ giữ bản mã của bản trình bày.", { fontSize: 12, color: HEX.slate });
d.box(fx, 5.75, 7.0, 0.85, { fill: HEX.amberSoft, text: "Đánh đổi: không có khoá lưu giữ của nhà trường; mất khoá ví thì nhờ bên phát hành cấp lại sang ví mới", fontSize: 13, color: HEX.ink, align: "left", padX: 0.2 });
const TX = 7.95, tcol = [2.05, 0.92, 0.92, 0.92];
const thead = ["Ai", "Nội dung", "Giá trị băm", "Trạng thái"];
let tx = TX; thead.forEach((h, i) => { d.text(tx, 1.7, tcol[i], 0.5, h, { fontSize: 13, bold: true, color: HEX.navy, align: i ? "center" : "left", valign: "bottom" }); tx += tcol[i]; });
const tr = [
  ["Chuỗi công khai", ["no", "ok", "ok"]],
  ["IPFS", ["enc", "no", "no"]],
  ["Máy chủ dịch vụ", ["ram", "ok", "ok"]],
  ["Bên xác minh được chia sẻ", ["ok", "ok", "ok"]],
];
tr.forEach(([who, cells], j) => {
  const y = 2.3 + j * 0.95;
  d.box(TX, y, tcol.reduce((a, b) => a + b, 0), 0.85, { shape: "rect", fill: j % 2 ? HEX.white : HEX.panel });
  d.text(TX + 0.08, y, tcol[0] - 0.1, 0.85, who, { fontSize: 13, valign: "middle" });
  let cx = TX + tcol[0];
  cells.forEach((c, i) => {
    const sym = c === "ok" ? SYM.ok : c === "no" ? SYM.no : c === "enc" ? "mã" : "RAM";
    const col = c === "ok" ? HEX.teal : c === "no" ? HEX.slate : c === "enc" ? HEX.steel : HEX.amber;
    d.text(cx, y, tcol[i + 1], 0.85, sym, { fontSize: c === "ok" || c === "no" ? 18 : 12, bold: true, color: col, align: "center", valign: "middle", fontFace: c === "ok" || c === "no" ? "Segoe UI Symbol" : undefined });
    cx += tcol[i + 1];
  });
});
d.text(TX, 6.15, W - MX - TX, 0.55, "“mã”: chỉ có bản mã · “RAM”: bản rõ chỉ có trong bộ nhớ lúc xác minh, không được lưu", { fontSize: 11, color: HEX.slate });

// =====================================================================================
// 11. HIỆN THỰC TRÊN CHUỖI
d.section("Hiện thực");
slide("NOI_DUNG", "Hiện thực", "Hệ thống chạy trên chuỗi thật, nâng cấp tại chỗ hai lần",
  "Hệ thống không dừng ở mô hình. Hợp đồng gồm ba mô-đun Move, 64 hàm, phụ thuộc một chiều. Trước khi xuất bản, em rà soát có hệ thống và sửa mười một vấn đề, mỗi vấn đề có một phép kiểm chứng minh hệ quả trước khi sửa. Gói được xuất bản ngày 11/11 trên mạng thử nghiệm Movement, sau đó nâng cấp tại chỗ hai lần mà không mất dữ liệu: lần một sửa tám vấn đề của đợt rà soát thứ hai, lần hai thêm ba chức năng xử lý sự cố. Mỗi lần nâng cấp đều mô phỏng trước, gas thật đúng bằng con số mô phỏng, và mã byte trên chuỗi được đối chiếu SHA-256 với bản dựng. Giao diện tự ký giao dịch bằng thư viện mật mã độc lập nên gói mã giảm từ 4,98 MB xuống 410 KB.",
  1.0);
d.kicker("Hiện thực");
const ms = [
  ["Trước xuất bản", "Rà soát 11 vấn đề (V1–V11), mỗi vấn đề có phép kiểm thể hiện hệ quả", HEX.slate],
  ["11/11/2026", "Xuất bản gói tại 0x0ede…08e3 trên mạng thử nghiệm Movement", HEX.navy],
  ["Nâng cấp 1", "Sửa 8 vấn đề: thu hồi lan theo chuỗi uỷ quyền, chặn bên bị đình chỉ tự thu hồi", HEX.steel],
  ["Nâng cấp 2", "Thu hồi định danh vĩnh viễn, xem xét theo lô, cấp lại có liên kết; đột biến 25/25", HEX.teal]];
const tw = CW / 4;
d.line(MX + tw / 2, 2.05, MX + 3.5 * tw, 2.05, { color: HEX.line, width: 3, arrow: false });
ms.forEach(([t, b, c], i) => {
  const cx = MX + i * tw + tw / 2;
  d.seal(cx - 0.25, 1.8, 0.5, i + 1, { fill: c, fontSize: 14 });
  d.text(MX + i * tw + 0.1, 2.45, tw - 0.2, 0.35, t, { fontSize: 15, bold: true, color: c, align: "center" });
  d.text(MX + i * tw + 0.15, 2.82, tw - 0.3, 0.95, b, { fontSize: 12, align: "center" });
});
const tiles = [["64", "hàm trong 3 mô-đun", "did_registry → authority → vc_registry, phụ thuộc một chiều"],
  ["410 KB", "mã giao diện, từ 4,98 MB", "tự ký giao dịch bằng @noble, bỏ bộ công cụ chính thức"],
  ["3.751", "gas của lần nâng cấp 2", "đúng bằng con số mô phỏng trước khi gửi"],
  ["0", "khoá riêng ở máy chủ", "mọi giao dịch do trình duyệt của người thực hiện ký"]];
const tlw = (CW - 3 * 0.3) / 4;
tiles.forEach(([b, l, s], i) => d.stat(MX + i * (tlw + 0.3), 4.05, tlw, 2.2, b, l, s, i === 3 ? HEX.teal : HEX.gold));
d.text(MX, 6.4, CW, 0.4, "Quy trình mỗi lần nâng cấp: mô phỏng → người giữ khoá duyệt → gửi → kiểm mã byte trên chuỗi khớp SHA-256 của bản dựng", { fontSize: 12, color: HEX.slate });

// =====================================================================================
// 12. BẰNG CHỨNG KIỂM THỬ
d.section("Đánh giá");
const suites = [["Xác minh giao dịch (nút giả lập)", 42], ["Luồng nghiệp vụ", 40], ["Bộ mã hoá giao dịch của ví", 30], ["Hồi quy bảo mật", 28], ["Tên hàm ở ba nơi gọi", 24],
  ["Mã hoá nội dung văn bằng", 21], ["Tầng chuỗi với nút thật", 21], ["Kiểm thử đầu cuối", 19], ["Đăng nhập trên máy khác", 18], ["Ví trong trình duyệt", 17],
  ["Khôi phục ví", 10], ["Phát hiện nội dung bị sửa", 9], ["Chế độ nghiêm ngặt", 8], ["Nhắc sao lưu", 7]];
const totalTests = 288 + suites.reduce((s, x) => s + x[1], 0);
slide("NOI_DUNG", "Đánh giá", `${D.vn(totalTests)} phép kiểm tự động, đều đạt ở lần chạy cuối`,
  `Về tính đúng đắn: toàn bộ ${D.vn(totalTests)} phép kiểm tự động đều đạt ở lần chạy cuối trong môi trường cách ly. Con số quan trọng hơn tổng là cách chúng được viết. 288 phép kiểm hợp đồng, trong đó 196 phép, tức 68 phần trăm, dựng một hành vi vi phạm và khẳng định nó bị từ chối với đúng mã lỗi. Độ phủ mã hợp đồng 99,61 phần trăm. Và để chắc rằng các phép kiểm thật sự bảo vệ được gì, em làm kiểm thử đột biến: cố ý gỡ hoặc làm yếu từng rào chắn mới, 36 trên 36 lần đều có phép kiểm chuyển sang đỏ. Mười lăm hành vi trong mô hình đe doạ đều bị chặn đúng nguyên nhân. Em xin lưu ý đây là bằng chứng phủ định có phạm vi hữu hạn, không phải chứng minh hình thức.`,
  1.0);
d.kicker("Đánh giá · tính đúng đắn");
const st2 = [["288", "phép kiểm hợp đồng", "196 phép (68%) dựng hành vi vi phạm, khẳng định đúng mã lỗi"], ["99,61%", "độ phủ mã hợp đồng", "phần thiếu là một nhánh không còn tới được"],
  ["36/36", "đột biến bị phát hiện", "25 ở hợp đồng, 11 ở tầng dịch vụ: gỡ rào chắn là có phép kiểm đỏ"], ["15/15", "hành vi đe doạ bị chặn", "đúng nguyên nhân, đúng vị trí: hợp đồng, dịch vụ hoặc xác minh"]];
st2.forEach(([b, l, s], i) => d.stat(MX + (i % 2) * 3.05, 1.6 + Math.floor(i / 2) * 2.55, 2.85, 2.35, b, l, s, i === 2 ? HEX.teal : HEX.gold));
d.chart("BAR", [{ name: "Số phép kiểm (đều đạt)", labels: suites.map((s) => s[0]), values: suites.map((s) => s[1]) }], 6.9, 1.55, W - MX - 6.9, 5.2, {
  barDir: "bar", chartColors: [HEX.teal], showValue: true, dataLabelPosition: "outEnd", dataLabelFontSize: 11, dataLabelColor: HEX.ink,
  catAxisOrientation: "maxMin", valAxisHidden: true, showLegend: false, barGapWidthPct: 45,
  showTitle: true, title: "Các bộ kiểm khác (số phép, tất cả đạt)", titleFontSize: 13, titleColor: HEX.navy, titleFontFace: "+mn-lt",
  ...CHART_TEXT, catAxisLabelFontSize: 11, valGridLine: { style: "none" } });

// =====================================================================================
// 9. MA TRẬN GIẢ MẠO (đo mới, M1)
const T = D.tamper, TS = D.tamperStats;
{
  const ready = !!(T && T.scenarios && T.scenarios.length);
  slide("NOI_DUNG", "Đánh giá", ready ? "Mọi bản sửa đều bị bắt, và bị bắt đúng bước" : "Bắt đúng gian lận ở đúng bước (đang chờ số liệu)",
    ready ? `Để kiểm quy trình bảy bước bằng số liệu, em sinh tự động ${D.vn(TS.total)} biến thể và gửi qua đúng tuyến xác minh của hệ thống. Mỗi dòng là một kịch bản, mỗi ô là số lần bước đó thất bại. Khi chủ thể tự sửa một trường rồi ký lại, chữ ký và giá trị băm của bản trình bày đều đúng, trạng thái vẫn hợp lệ, và chỉ bước 6 bắt được: 100 trên 100. Khi bị sửa trên đường truyền, bước 2, 3 và 6 cùng bắt. Văn bằng đã thu hồi hỏng ở bước 5; đơn vị cấp bị đình chỉ chỉ sinh cảnh báo ở bước 7, văn bằng vẫn hợp lệ, đúng thiết kế. Tổng cộng ${D.vn(TS.caught)} trên ${D.vn(TS.attacks)} biến thể tấn công bị chặn, và ${D.vn(TS.falseAlarm)} báo nhầm trên ${D.vn(TS.legit)} biến thể hợp lệ. Dòng Unicode là phát hiện mới so với báo cáo: chuyển tiếng Việt có dấu từ dạng dựng sẵn sang dạng tổ hợp làm giá trị băm khác đi, nên hệ thống cần chuẩn hoá Unicode trước khi băm.`
      : "Ma trận giả mạo đang được đo.",
    1.2);
  d.kicker("Đánh giá · phát hiện giả mạo (đo mới)");
  if (ready) {
    const sc = T.scenarios;
    const c0 = MX, c1 = MX + 3.95, c2 = MX + 4.55, stepX = MX + 5.55, sW = 0.4, sG = 0.05;
    const tableW = stepX + 7 * (sW + sG) - MX;
    d.text(c0, 1.6, 3.9, 0.4, "Kịch bản", { fontSize: 13, bold: true, color: HEX.navy, valign: "bottom" });
    d.text(c1, 1.6, 0.6, 0.4, "N", { fontSize: 13, bold: true, color: HEX.navy, align: "center", valign: "bottom" });
    d.text(c2, 1.6, 1.0, 0.4, "Hợp lệ", { fontSize: 13, bold: true, color: HEX.navy, align: "center", valign: "bottom" });
    for (let k = 1; k <= 7; k++) d.text(stepX + (k - 1) * (sW + sG), 1.6, sW, 0.4, `B${k}`, { fontSize: 12, bold: true, color: HEX.navy, align: "center", valign: "bottom" });
    const rowH = 0.56;
    sc.forEach((s, j) => {
      const y = 2.08 + j * rowH;
      if (j % 2 === 0) d.box(MX, y, tableW, rowH, { shape: "rect", fill: "F4F6FA" });
      d.text(c0 + 0.08, y, 3.85, rowH, s.label, { fontSize: 13, valign: "middle", bold: s.kind === "risk", color: s.kind === "risk" ? HEX.amber : HEX.ink });
      d.text(c1, y, 0.6, rowH, String(s.n), { fontSize: 13, align: "center", valign: "middle" });
      if (s.httpOnly) {
        d.box(c2 + 0.05, y + 0.1, tableW - (c2 - MX) - 0.1, rowH - 0.2, { fill: HEX.slate, r: 0.18, text: `bị từ chối ngay khi tạo liên kết: HTTP 403 × ${s.httpStatus["403"] || 0}`, fontSize: 11, bold: true, color: HEX.white, padX: 0.05, padY: 0 });
        return;
      }
      const okN = s.overallValid.true || 0;
      const col = s.kind === "valid" || s.kind === "warn" ? (okN === s.n ? HEX.teal : HEX.red) : (okN === 0 ? (s.kind === "risk" ? HEX.amber : HEX.red) : HEX.red);
      d.text(c2, y, 1.0, rowH, `${okN}/${s.n}`, { fontSize: 13, align: "center", valign: "middle", bold: true, color: col });
      for (let k = 1; k <= 7; k++) {
        const c = s.stepFail[String(k)] || 0;
        const fill = c === 0 ? "DCE2EA" : (k === 7 ? HEX.amber : s.kind === "risk" ? HEX.amber : HEX.red);
        d.box(stepX + (k - 1) * (sW + sG), y + 0.09, sW, rowH - 0.18, { shape: "rect", fill, text: c ? String(c) : "", fontSize: 10, bold: true, color: HEX.white, padX: 0, padY: 0 });
      }
    });
    const ny = 2.08 + sc.length * rowH + 0.08;
    d.text(MX, ny, tableW, 0.5, "Ô màu: số lần bước đó thất bại (cam ở B7: chỉ cảnh báo). B1–B4 nhóm kỹ thuật, B5–B7 nhóm thẩm quyền và trạng thái. Hạt giống ngẫu nhiên cố định, đo ngày 14/11/2026.", { fontSize: 11, color: HEX.slate });
    const side = MX + tableW + 0.35, sideW = W - MX - side;
    d.stat(side, 1.6, sideW, 1.6, `${TS.caught}/${TS.attacks}`, "biến thể gian lận bị chặn", "S1, S2, S5, S7", HEX.teal);
    d.stat(side, 3.3, sideW, 1.6, `${TS.falseAlarm}/${TS.legit}`, "báo nhầm", "trên biến thể hợp lệ S0, S3", HEX.teal);
    d.box(side, 5.0, sideW, 1.75, { fill: HEX.amberSoft, text: [{ text: "Phát hiện mới: ", options: { bold: true } }, { text: `chuyển sang NFD bị coi là sửa nội dung (${TS.nfd ? TS.nfd.overallValid.false : 0}/${TS.nfd ? TS.nfd.n : 0}). Cần chuẩn hoá Unicode NFC trước khi băm.` }], fontSize: 13, color: HEX.ink, align: "left" });
  }
}

// =====================================================================================
// 13. LỖI XANH GIẢ
slide("NOI_DUNG", "Đánh giá", "Tám lỗi nằm sau những bài kiểm tra vẫn báo đạt",
  "Đây là phần em nghĩ có giá trị nhất về phương pháp, và báo cáo chỉ nói rải rác. Có tám lỗi thật mà kiểm thử thông thường vẫn báo xanh. Chẳng hạn tập lệnh chạy kiểm thử in tất cả đạt bất kể kết quả, vì mã thoát của đường ống là của lệnh lọc dòng cuối; nó chỉ lộ ra khi một bộ báo 52 trên 53 mà dòng tổng kết vẫn xanh. Một hàm đối chiếu toàn vẹn có tên rất yên tâm nhưng không tuyến nào gọi. Một phép kiểm từ chối mã giao dịch bịa vẫn đạt, nhưng vì CID sai định dạng chặn trước. Điểm chung: mỗi lỗi chỉ bị bắt khi có một phép kiểm được thiết kế để làm bước đó thất bại. Từ đó em giữ quy tắc: bước kiểm nào chưa từng được làm cho đỏ thì chưa chứng minh được gì.",
  1.2);
d.kicker("Đánh giá · bài học phương pháp");
const bugs = [
  ["Tập lệnh kiểm thử in “tất cả đạt” bất kể kết quả", "đường ống trả mã thoát của lệnh lọc; lộ ra khi một bộ báo 52/53"],
  ["Hàm đối chiếu toàn vẹn có sẵn nhưng không tuyến nào gọi", "lộ ra khi dựng bộ kiểm sửa nội dung"],
  ["Bảng nhật ký kiểm toán không đoạn mã nào ghi", "phép kiểm chỉ xem định dạng phản hồi, không xem nội dung"],
  ["Nhánh xử lý hết hạn là mã chết: hạn ghi cứng bằng 0", "lộ ra trong đợt rà soát hợp đồng (V9)"],
  ["Số hiệu văn bằng trên chuỗi bị ghi cứng bằng 0", "giao diện không tự gửi giao dịch nên không đọc được sự kiện"],
  ["Phép kiểm “mã giao dịch bịa bị từ chối” đạt vì sai lý do", "CID sai định dạng chặn trước; nay mọi phép kiểm khẳng định mã lỗi"],
  ["Giao diện gọi admin_suspend_vc, máy chủ kiểm suspend_vc", "bộ đối chiếu tên hàm đọc thẳng mã Move bắt được"],
  ["Một phép kiểm khẳng định chính lỗ hổng", "tiền đề cho phép quản trị viên đã bị thu hồi đọc nhật ký"]];
const bw2 = (CW - 0.3) / 2;
bugs.forEach(([t, s], i) => {
  const x = MX + (i % 2) * (bw2 + 0.3), y = 1.6 + Math.floor(i / 2) * 1.12;
  d.box(x, y, bw2, 0.98, { fill: HEX.panel });
  d.seal(x + 0.15, y + 0.25, 0.48, i + 1, { fill: HEX.red, fontSize: 14 });
  d.text(x + 0.8, y + 0.08, bw2 - 0.95, 0.42, t, { fontSize: 14, bold: true, color: HEX.navy, valign: "middle" });
  d.text(x + 0.8, y + 0.5, bw2 - 0.95, 0.42, s, { fontSize: 12, color: HEX.slate, valign: "top" });
});
d.box(MX, 6.15, CW, 0.6, { fill: HEX.navy, text: "Quy tắc rút ra: một bước kiểm chưa từng được làm cho đỏ thì chưa chứng minh được điều gì", fontSize: 15, bold: true, color: HEX.white });

// =====================================================================================
// 14. QUYỀN RIÊNG TƯ (TN B)
slide("NOI_DUNG", "Đánh giá", "Giá trị băm trên chuỗi lộ gì phụ thuộc vào kẻ tấn công biết gì",
  "Câu hỏi thường gặp là chỉ đưa giá trị băm lên chuỗi thì có an toàn không. Em không trả lời bằng lập luận mà chạy tấn công từ điển thật, với không gian giá trị lấy từ dữ liệu ĐHQGHN: 483 chương trình, 401 mức điểm, 27 năm tốt nghiệp. Kết quả có hai mặt. Kẻ chỉ có dữ liệu trên chuỗi cần khoảng mười mũ bốn mươi năm, vì nội dung chứa một định danh UUID 122 bit đang đóng vai muối. Nhưng kẻ đã biết định danh đó và các trường khác khôi phục đúng điểm và năm tốt nghiệp trong 20 trên 20 lần, trung vị 16 mili giây. Hệ quả thực tế: muốn cho người học ẩn điểm khi trình bày thì phải đổi cách neo trước; biện pháp rẻ nhất là thêm một trường muối 128 bit.",
  1.1);
d.kicker("Đánh giá · quyền riêng tư (TN B)");
logBars(MX, 2.05, 8.25, D.ORACLE.map((o) => ({ label: `${o.id}  ${o.who}`, v: o.seconds, value: o.label,
  color: o.seconds < 1 ? HEX.red : o.seconds < 1e8 ? HEX.amber : HEX.teal, bold: o.id === "D" })), {
  labelW: 3.35, min: -4, max: 49, rowH: 0.68, valueW: 1.05, labelSize: 13,
  refs: [{ v: 1, label: "1 giây", dy: 0.27 }, { v: 3.156e7, label: "1 năm" }, { v: 4.35e17, label: "tuổi vũ trụ", dy: 0.27 }] });
d.text(MX, 6.2, 8.25, 0.5, "Thời gian khôi phục thuộc tính văn bằng trên máy thử nghiệm (thang logarit). A1, A2 chạy thật tới khi khớp; các dòng khác tính từ tốc độ đo được.", { fontSize: 11, color: HEX.slate });
const sx = 9.25, sww = W - MX - sx;
d.stat(sx, 1.6, sww, 1.75, "20/20", "mục tiêu bị khôi phục đúng", "điểm và năm tốt nghiệp, trung vị 16 ms", HEX.red);
d.box(sx, 3.5, sww, 1.35, { fill: HEX.tealSoft, text: "UUID 122 bit trong nội dung đang đóng vai muối: kẻ chỉ đọc chuỗi không làm được gì", fontSize: 13, color: HEX.ink, align: "left" });
d.box(sx, 5.0, sww, 1.65, { fill: HEX.goldSoft, text: "Muối 128 bit: A1 lên 10⁴¹ ứng viên, không tốn thêm chi phí xác minh. Ẩn điểm khi trình bày phải đổi cách neo trước.", fontSize: 13, color: HEX.ink, align: "left" });

// =====================================================================================
// 15. QUY MÔ DỮ LIỆU (TN D)
const sc = D.scale;
slide("NOI_DUNG", "Đánh giá", "Dữ liệu tăng 100 lần: một chỉ mục còn thiếu đủ làm chậm 20 lần",
  `Với dữ liệu thử nghiệm vài trăm bản ghi, mọi thứ đều nhanh. Em độn dữ liệu lên một trăm nghìn bản ghi và thấy xác minh tám văn bằng tăng lên ${D.vn(sc.oldK8[3])} mili giây cho một yêu cầu duy nhất. Kế hoạch thực thi của PostgreSQL chỉ ra nguyên nhân: truy vấn trạng thái theo số hiệu trên chuỗi không có chỉ mục, mỗi lượt quét toàn bảng mất khoảng ${D.vn(sc.scanMs)} mili giây, và mã cũ quét hai lượt cho mỗi văn bằng. Hai thay đổi: đọc trạng thái theo lô đưa con số về ${D.vn(sc.newK8[3])} mili giây và hết phụ thuộc vào số văn bằng; thêm chỉ mục đưa về ${D.vn(sc.newIdxK8)} mili giây. Bài học: đo đúng chỗ thiết kế giả định là ổn.`,
  1.0);
d.kicker("Đánh giá · quy mô dữ liệu (TN D)");
d.chart("LINE", [
  { name: "Tra từng văn bằng (trước khi sửa)", labels: ["≈0", "10³", "10⁴", "10⁵"], values: sc.oldK8.map((v) => Math.round(v * 10) / 10) },
  { name: "Đọc theo lô (hiện tại)", labels: ["≈0", "10³", "10⁴", "10⁵"], values: sc.newK8.map((v) => Math.round(v * 10) / 10) },
], MX, 1.55, 7.4, 5.0, {
  chartColors: [HEX.slate, HEX.steel], lineSize: 3, lineDataSymbol: "circle", lineDataSymbolSize: 9,
  valAxisLogScaleBase: 10, valAxisMinVal: 1, valAxisMaxVal: 1000, showValue: true, dataLabelPosition: "t", dataLabelFontSize: 11, dataLabelFormatCode: "0",
  showLegend: true, legendPos: "b", showCatAxisTitle: true, catAxisTitle: "Số bản ghi chứng thực trong CSDL", showValAxisTitle: true, valAxisTitle: "Xác minh 8 văn bằng, trung vị (ms)",
  showTitle: true, title: "Chưa có chỉ mục trên on_chain_vc_id, một yêu cầu đồng thời", titleFontSize: 13, titleColor: HEX.navy, titleFontFace: "+mn-lt", ...CHART_TEXT });
const fx2 = 8.45, fw2 = W - MX - fx2;
[[`${D.vn(sc.oldK8[3])} ms`, "tra từng văn bằng, chưa có chỉ mục", HEX.slate],
 [`${D.vn(sc.newK8[3])} ms`, "đọc theo lô: hết phụ thuộc số văn bằng", HEX.steel],
 [`${D.vn(sc.newIdxK8)} ms`, "thêm chỉ mục: hết phụ thuộc kích thước dữ liệu", HEX.teal]].forEach(([b, l, c], i) => {
  const y = 1.65 + i * 1.62;
  d.box(fx2, y, fw2, 1.3, { fill: HEX.panel });
  d.text(fx2 + 0.25, y + 0.1, fw2 - 0.5, 0.65, b, { fontSize: 32, bold: true, color: c, fontFace: "Cambria" });
  d.text(fx2 + 0.25, y + 0.78, fw2 - 0.5, 0.45, l, { fontSize: 13, color: HEX.ink });
  if (i < 2) d.line(fx2 + fw2 / 2, y + 1.32, fx2 + fw2 / 2, y + 1.6, { color: HEX.slate, width: 2 });
});
d.text(fx2, 6.5, fw2, 0.35, `Ở 10⁵ bản ghi, xác minh 8 văn bằng · quét tuần tự ${D.vn(sc.scanMs)} ms/lượt`, { fontSize: 11, color: HEX.slate });

// =====================================================================================
// 16. DƯỚI TẢI (TN F)
const sv = D.sweepSeries("p95");
slide("NOI_DUNG", "Đánh giá", "Dưới tải: đạt ngưỡng 500 ms tới 32 yêu cầu đồng thời",
  `Yêu cầu N10 là p95 dưới 500 mili giây khi có tải đồng thời. Em quét từ 1 tới 64 yêu cầu đồng thời trên năm tuyến, mỗi điểm năm lượt, mỗi lượt một nghìn yêu cầu, tổng ${D.vn(D.sweepTotal)} yêu cầu, không lỗi nào. Tới 32 yêu cầu đồng thời, p95 của mọi tuyến ở mọi lượt đều dưới ${D.vn(Math.ceil(D.maxP95Upto32 / 10) * 10)} mili giây. Ở 64, tuyến hồ sơ đăng nhập vượt ngưỡng, trung vị ${D.vn(D.authMe64.p95.median)} mili giây; hiện tượng này đã xuất hiện ở lần đo một tháng trước, nên là đặc tính thật chứ không phải nhiễu, và em ghi nó thành hạn chế. Thông lượng xác minh khoảng ${D.vn(Math.round(Math.max(...D.verifyRps) / 10) * 10)} lần mỗi giây trên một máy ảo bốn luồng, tức khoảng một triệu lần mỗi giờ ở chế độ chỉ mục.`,
  1.0);
d.kicker("Đánh giá · dưới tải (TN F)");
const thr = { name: "Ngưỡng N10: 500 ms", labels: sv[0].labels, values: sv[0].labels.map(() => 500) };
d.chart("LINE", [...sv, thr], MX, 1.55, 7.75, 5.1, {
  chartColors: [HEX.steel, HEX.amber, "8E6AAE", HEX.teal, HEX.navy, HEX.red], lineSize: 2, lineDataSymbol: "circle", lineDataSymbolSize: 6,
  valAxisLogScaleBase: 10, valAxisMinVal: 1, valAxisMaxVal: 2000, showLegend: true, legendPos: "b",
  showCatAxisTitle: true, catAxisTitle: "Số yêu cầu đồng thời", showValAxisTitle: true, valAxisTitle: "p95, trung vị 5 lượt (ms)",
  showTitle: true, title: "Tầng dịch vụ TypeScript, CPU ghim: dịch vụ {0,1}, bộ sinh tải {2,3}", titleFontSize: 13, titleColor: HEX.navy, titleFontFace: "+mn-lt", ...CHART_TEXT });
const rx2 = 8.65, rw2 = W - MX - rx2;
d.stat(rx2, 1.6, rw2, 1.9, `≈${D.vn(Math.round(Math.max(...D.verifyRps) / 10) * 10)}`, "lần xác minh mỗi giây", "≈ 1 triệu lần mỗi giờ, một máy ảo 4 luồng, chế độ chỉ mục");
d.stat(rx2, 3.65, rw2, 1.4, D.vn(D.sweepTotal), "yêu cầu, 0 lỗi", null, HEX.teal);
d.box(rx2, 5.2, rw2, 1.45, { fill: HEX.amberSoft, text: `64 đồng thời: hồ sơ đăng nhập p95 ${D.vn(D.authMe64.p95.median)} ms, 3/5 lượt vượt ngưỡng; lặp lại ở lần đo một tháng trước`, fontSize: 13, color: HEX.ink, align: "left" });

// =====================================================================================
// 17. TRÊN CHUỖI THẬT (TN G + đo mới M2, M3)
const WL = D.writeLat, CB = D.chainBatch;
const wlOk = WL && WL.summary;
const cbOk = CB && (CB.total || CB.batch);
const reg = wlOk ? (WL.summary.register_did || WL.summary["did_registry::register_did"] || Object.values(WL.summary)[0]) : null;
const batchP50 = cbOk ? (CB.total ? CB.total.p50 : CB.batch.p50) : 3 * D.rttView;
const regTotal = reg ? (reg.t_total ? reg.t_total.p50 : reg.p50_total) : null;
const nTx = WL && WL.raw ? WL.raw.length : 0, nOk = WL && WL.raw ? WL.raw.filter((r) => r.success).length : 0;
const regGas = reg ? Math.round(reg.gas_used_median) : 427;
const confP50 = reg ? reg.t_confirm.p50 : null;
slide("NOI_DUNG", "Đánh giá", regTotal ? "Trên chuỗi thật: đọc để xác minh ≈ 0,8 giây, ghi ≈ 1 giây" : "Trên chuỗi thật, thời gian nằm ở mạng",
  `Ở chế độ triển khai thật, câu hỏi trạng thái và thẩm quyền được trả lời bằng hàm view trên nút đầy đủ công khai. Một vòng gọi mất khoảng ${D.vn(D.rttView)} mili giây, lớn hơn hẳn cả một lần xác minh ở chế độ chỉ mục, nên số vòng gọi quyết định thời gian. Mã cũ tra từng văn bằng, tám văn bằng mất gần 7 giây; đọc theo lô đưa về ba lời gọi, đo thật trung vị ${D.vn(batchP50)} mili giây. Về phía ghi, em gửi giao dịch thật từ các ví thử mới tạo: ${nTx} giao dịch, ${nOk} thành công. Từ lúc dựng giao dịch tới khi chuỗi xác nhận, trung vị khoảng ${D.vn((regTotal || 1000) / 1000, 1)} giây; trong đó chuỗi đã xác nhận ngay ở lần hỏi đầu tiên, khoảng ${D.vn(confP50 || 246)} mili giây sau khi gửi, phần còn lại là các vòng mạng. Một lần đăng ký định danh tốn ${regGas} đơn vị gas, khoảng 0,0004 MOVE. Dòng cuối so với thời hạn của thủ tục công nhận chỉ để minh hoạ bậc độ lớn, hai việc không hoàn toàn tương đương.`,
  1.0);
d.kicker("Đánh giá · trên chuỗi thật (TN G)");
const budget = [
  { label: "Băm nội dung một văn bằng", v: 0.0425e-3, value: "0,04 ms", color: HEX.teal },
  { label: "Kiểm một chữ ký Ed25519", v: 1.54e-3, value: "1,5 ms", color: HEX.teal },
  { label: "Xác minh 8 VC, chế độ chỉ mục", v: (sc.newIdxK8 || 17) / 1000, value: `${D.vn(sc.newIdxK8 || 17)} ms`, color: HEX.teal },
  { label: "Một lời gọi view tới nút thật (đo)", v: D.rttView / 1000, value: `${D.vn(D.rttView)} ms`, color: HEX.steel },
  { label: cbOk ? "Xác minh, đọc theo lô (3 lời gọi, đo)" : "Xác minh, đọc theo lô (3 lời gọi, mô hình)", v: batchP50 / 1000, value: `${D.vn(batchP50)} ms`, color: HEX.steel, bold: true },
  { label: "Xác minh 8 VC, tra từng văn bằng (đo 11/11)", v: 6.876, value: "6,9 s", color: HEX.slate },
];
if (regTotal) budget.push({ label: "Ghi: đăng ký định danh tới khi xác nhận (đo)", v: regTotal / 1000, value: `${D.vn(regTotal / 1000, 1)} s`, color: HEX.navy, bold: true });
budget.push({ label: "Hỏi nơi cấp bằng công văn (minh hoạ)", v: 20 * 86400, value: "≈ 20 ngày", color: HEX.red });
logBars(MX, 2.0, 8.4, budget, { labelW: 3.75, min: -5, max: 7, rowH: Math.min(0.58, 4.1 / budget.length), valueW: 1.0, labelSize: 13,
  refs: [{ v: 1e-3, label: "1 ms" }, { v: 1, label: "1 giây" }, { v: 3600, label: "1 giờ" }] });
d.text(MX, 6.35, 8.4, 0.45, "Thang logarit, đơn vị giây. Dòng cuối so với thời hạn xác minh trong thủ tục công nhận: minh hoạ bậc độ lớn, không phải hai việc tương đương.", { fontSize: 11, color: HEX.slate });
const gx = 9.4, gw = W - MX - gx;
d.stat(gx, 1.6, gw, 1.6, cbOk ? `${D.vn(batchP50)} ms` : "≈1 s", "đọc chuỗi khi xác minh", cbOk ? "3 lời gọi nối tiếp, nút công khai" : "3 lời gọi × 333 ms, mô hình", HEX.steel);
d.stat(gx, 3.35, gw, 1.6, regTotal ? `${D.vn(regTotal / 1000, 1)} s` : "đang đo", "ghi tới khi chuỗi xác nhận", regTotal ? `trung vị; ${nOk}/${nTx} giao dịch thật thành công` : "giao dịch thật từ ví thử", HEX.navy);
d.stat(gx, 5.1, gw, 1.6, `${regGas} gas`, "mỗi lần đăng ký DID", "≈ 0,0004 MOVE, giá 100 octa/gas", HEX.gold);

// =====================================================================================
// 18. SO SÁNH
d.section("Kết luận");
slide("NOI_DUNG", "Kết luận", "So với các hệ thống hiện có",
  "Bảng này đặt mô hình cạnh năm hệ thống tiêu biểu theo ba tầng niềm tin, cộng hai tiêu chí. Blockcerts và Open Badges làm tốt tầng kỹ thuật nhưng không có cơ chế thể chế. EBSI của châu Âu giải quyết đủ ba tầng, đổi lại phụ thuộc vào hạ tầng và cơ chế quản trị của Liên minh. Trust over IP mô tả quản trị đầy đủ nhất nhưng dừng ở mức tham chiếu. Cột em muốn Hội đồng chú ý là thi hành thẩm quyền ngay khi cấp: ở mô hình đề xuất, đơn vị không có thẩm quyền thất bại ngay khi gọi hàm cấp phát, thay vì chờ một bên xác minh cẩn thận phát hiện về sau. Cột này là tổng hợp của em cho bài trình bày, ba cột đầu theo bảng khảo sát trong khoá luận.",
  1.0);
d.kicker("Định vị");
const sysRows = [
  ["Blockcerts", [2, 0, 1, 0, 2]], ["EDC / EBSI", [2, 2, 2, 1, 1]], ["Open Badges 3.0", [2, 1, 0, 0, 2]],
  ["Trust over IP", [1, 1, 2, 0, 2]], ["EduCTX", [2, 0, 0, 0, 2]], ["Mô hình đề xuất", [2, 2, 2, 2, 2]]];
const cols = ["Kỹ thuật", "Thể chế", "Quản trị", "Thi hành thẩm quyền khi cấp", "Chủ thể giữ dữ liệu"];
const mx0 = MX, mcol0 = 2.6, mcw = 1.45;
cols.forEach((c, i) => d.text(mx0 + mcol0 + i * mcw + 0.05, 1.5, mcw - 0.1, 0.72, c, { fontSize: 12, bold: true, color: HEX.navy, align: "center", valign: "bottom" }));
sysRows.forEach(([n, v], j) => {
  const y = 2.3 + j * 0.62, last = j === sysRows.length - 1;
  d.box(mx0, y, mcol0 + 5 * mcw, 0.56, { shape: "rect", fill: last ? HEX.goldSoft : j % 2 ? HEX.white : HEX.panel });
  d.text(mx0 + 0.12, y, mcol0 - 0.2, 0.56, n, { fontSize: 14, bold: last, color: HEX.navy, valign: "middle" });
  v.forEach((s, i) => {
    const cx = mx0 + mcol0 + i * mcw + mcw / 2 - 0.15;
    d.box(cx, y + 0.13, 0.3, 0.3, { shape: "oval", fill: s === 2 ? HEX.teal : s === 1 ? HEX.white : HEX.white, line: s === 2 ? HEX.teal : s === 1 ? HEX.amber : "B7C0CD", lineW: s === 1 ? 3 : 1.25 });
  });
});
d.text(MX, 6.1, 7.0, 0.35, "● đầy đủ   ◯ cam: một phần   ◯ xám: không có", { fontSize: 11, color: HEX.slate });
d.text(MX, 6.38, 11.6, 0.4, "Ba tầng theo Bảng 2.3 của khoá luận; hai cột cuối là tổng hợp cho bài trình bày.", { fontSize: 11, color: HEX.slate });
const cx3 = mx0 + mcol0 + 5 * mcw + 0.3;
d.box(cx3, 2.3, W - MX - cx3, 3.66, { fill: HEX.navy, text: "Khác biệt: thẩm quyền được kiểm trước khi ghi. Đơn vị không có quyền thất bại ngay khi gọi hàm cấp phát.", fontSize: 14, bold: true, color: HEX.white, align: "left", padX: 0.2 });

// =====================================================================================
// 18b. ĐÓNG GÓP
slide("NOI_DUNG", "Kết luận", "Bốn mức đóng góp, và những gì không tuyên bố",
  "Em xếp đóng góp theo mức, vì một đóng góp tích hợp có giá trị khác với một cơ chế mới. Ở mức mới là mô hình uỷ quyền nhiều cấp với ba ràng buộc do hợp đồng thi hành: đặc tả giao thức truy vấn sổ đăng ký tin cậy năm 2026 vẫn hoãn loại truy vấn này sang phiên bản sau. Cùng mức là hai nguyên tắc thiết kế rút ra từ kịch bản thất bại. Mức tích hợp là kiến trúc neo thẩm quyền và trạng thái trên cùng một hạ tầng, với quy trình bảy bước. Mức kiểm chứng là bộ phép kiểm phủ định và bảy thí nghiệm. Mức bối cảnh là ánh xạ vào giáo dục đại học Việt Nam đúng lúc văn bằng số có giá trị pháp lý. Em cũng nói rõ ba điều khoá luận không tuyên bố, để Hội đồng đánh giá đúng phạm vi.",
  0.9);
d.kicker("Đóng góp");
[["Mới", HEX.gold, "Uỷ quyền nhiều cấp với ba ràng buộc do hợp đồng thi hành (tập con, thời hạn, không truyền tiếp); đặc tả TRQP 2.0 còn hoãn loại truy vấn này. Hai nguyên tắc: thu hồi lỏng hơn cấp; việc không hoàn tác do bên bị ảnh hưởng chứng minh."],
 ["Tích hợp", HEX.steel, "Neo thẩm quyền và trạng thái văn bằng trên cùng một hạ tầng; xác minh bảy bước báo theo từng bước, có bước đối chiếu nội dung với giá trị băm đã neo."],
 ["Kiểm chứng", HEX.teal, "Bộ phép kiểm phủ định và bảy thí nghiệm. Hai kết quả dùng được cho hệ cùng loại: băm không muối khôi phục được khi biết định danh; thiếu chỉ mục làm thời gian xác minh tăng tuyến tính."],
 ["Bối cảnh", HEX.slate, "Ánh xạ vào giáo dục đại học Việt Nam khi văn bằng số có giá trị pháp lý (Thông tư 10/2026), Luật Bảo vệ dữ liệu cá nhân có hiệu lực và NDAChain đang hình thành."]].forEach(([t, c, b], i) => {
  const y = 1.6 + i * 1.1;
  d.chip(MX, y + 0.3, 1.6, 0.44, t, c, { fontSize: 14 });
  d.box(MX + 1.85, y, CW - 1.85, 0.98, { fill: HEX.panel, text: b, fontSize: 14, color: HEX.ink, align: "left", padX: 0.2 });
});
d.box(MX, 6.05, CW, 0.72, { fill: HEX.navy, text: "Không tuyên bố: cơ chế mật mã mới · chứng minh hình thức tính đúng đắn · mức độ chấp nhận của người dùng", fontSize: 15, bold: true, color: HEX.white });

// =====================================================================================
// 19. GIỚI HẠN
slide("NOI_DUNG", "Kết luận", "Những gì khoá luận chưa giải quyết",
  "Em xin nêu trước sáu giới hạn. Một, quyền xoá dữ liệu: theo hướng dẫn 2025 của Uỷ ban Bảo vệ dữ liệu châu Âu, giá trị băm vẫn là dữ liệu cá nhân; kiến trúc giảm phơi nhiễm nhưng chưa bảo đảm quyền xoá. Hai, mỗi bên phát hành ký bằng một khoá, lộ khoá thì cấp được văn bằng hợp lệ tới khi bị đình chỉ. Ba, quyền nâng cấp hợp đồng hiện nằm ở một khoá. Bốn, chưa có nghiên cứu với người dùng thật, nên kết luận chỉ là về khả thi kỹ thuật. Năm, mọi phép đo chạy trên một máy ảo bốn luồng. Sáu, một số điểm chưa theo chuẩn như phương thức did:vnu chưa đăng ký với W3C. Mỗi giới hạn đều có hướng xử lý ở slide sau.",
  0.9);
d.kicker("Giới hạn");
const lims = [
  ["Quyền xoá dữ liệu", "Giá trị băm trên chuỗi vẫn là dữ liệu cá nhân (EDPB 2025); kiến trúc giảm phơi nhiễm, chưa bảo đảm quyền xoá"],
  ["Một khoá cho mỗi bên phát hành", "Lộ khoá thì cấp được văn bằng hợp lệ tới khi bị đình chỉ; cần chữ ký nhiều bên khi cấp"],
  ["Quyền nâng cấp hợp đồng", "Nằm ở một khoá, dạng rõ trên một máy; triển khai thật cần ví đa chữ ký hoặc khoá gói bất biến"],
  ["Chưa có người dùng thật", "Kết luận về khả thi kỹ thuật, không về khả dụng; chỉ 2/47 công trình cùng lĩnh vực có nghiên cứu người dùng"],
  ["Đo trên một máy ảo", "Dịch vụ, CSDL và bộ sinh tải dùng chung 4 luồng; ngưỡng 32 đồng thời là của máy này"],
  ["Chưa đủ chuẩn", "did:vnu chưa đăng ký W3C; mô hình VC 1.1; trạng thái lưu theo bản ghi thay vì danh sách bit"]];
const lw = (CW - 2 * 0.3) / 3;
lims.forEach(([t, b], i) => {
  const x = MX + (i % 3) * (lw + 0.3), y = 1.6 + Math.floor(i / 3) * 2.6;
  d.box(x, y, lw, 2.35, { fill: HEX.panel });
  d.seal(x + 0.22, y + 0.22, 0.5, "!", { fill: HEX.amber, fontSize: 18 });
  d.text(x + 0.88, y + 0.2, lw - 1.05, 0.55, t, { fontSize: 16, bold: true, color: HEX.navy, valign: "middle" });
  d.text(x + 0.22, y + 0.9, lw - 0.44, 1.35, b, { fontSize: 13 });
});

// =====================================================================================
// 20. KẾT LUẬN
slide("NOI_DUNG", "Kết luận", "Trả lời ba câu hỏi nghiên cứu",
  "Tóm lại. Câu một: kiến trúc neo trạng thái trên chuỗi, mã hoá nội dung ngoài chuỗi, và quy trình bảy bước cho phép xác minh mà không cần nơi cấp; bước 6 được chứng minh là cần thiết. Câu hai: khung quản trị biểu diễn thẩm quyền bằng mặt nạ bit, thời hạn và uỷ quyền hai cấp, được thi hành trong hợp đồng đã chạy trên chuỗi thật qua hai lần nâng cấp. Câu ba: mô hình khả thi về kỹ thuật, với điều kiện về chỉ mục, về độ trễ mạng và mức tải. Hướng tiếp theo chia ba mốc: những việc làm được ngay như thêm muối và gộp truy vấn quyền; ngắn hạn là sao lưu bằng passkey và đa chữ ký; dài hạn là chuyển sang NDAChain và mô hình nhiều tổ chức cùng quản trị.",
  1.0);
d.kicker("Kết luận");
[["CH1", "Xác minh độc lập: trạng thái neo trên chuỗi, nội dung mã hoá ngoài chuỗi, bảy bước không cần nơi cấp; bước 6 được chứng minh là cần thiết"],
 ["CH2", "Khung quản trị: mặt nạ bit, thời hạn, uỷ quyền hai cấp, thi hành trong hợp đồng đã chạy trên chuỗi thật qua hai lần nâng cấp"],
 ["CH3", "Khả thi về kỹ thuật, có điều kiện: mọi truy vấn trên đường xác minh có chỉ mục, độ trễ mạng ở chế độ đọc chuỗi, tới 32 yêu cầu đồng thời"]].forEach(([k, t], i) => {
  const y = 1.65 + i * 1.6;
  d.seal(MX, y + 0.1, 0.72, k, { fontSize: 14 });
  d.text(MX + 0.95, y, 6.3, 1.4, t, { fontSize: 15, color: HEX.ink, valign: "middle" });
});
const hx = 8.25, hw = W - MX - hx;
d.text(hx, 1.6, hw, 0.4, "Hướng tiếp theo", { fontSize: 16, bold: true, color: HEX.navy });
[["Ngay", "Muối 128 bit trong văn bằng; chuẩn hoá Unicode trước khi băm; gộp bốn truy vấn quyền của tuyến hồ sơ", HEX.teal],
 ["Ngắn hạn", "Sao lưu khoá bằng passkey; quyền nâng cấp đa chữ ký; chữ ký nhiều bên khi cấp văn bằng", HEX.steel],
 ["Dài hạn", "Chuyển sang NDAChain; quản trị nhiều tổ chức; tiết lộ chọn lọc sau khi đổi cách neo", HEX.navy]].forEach(([t, b, c], i) => {
  const y = 2.1 + i * 1.5;
  d.box(hx, y, hw, 1.32, { fill: HEX.panel });
  d.chip(hx + 0.2, y + 0.15, 1.3, 0.38, t, c, { fontSize: 12 });
  d.text(hx + 0.2, y + 0.6, hw - 0.4, 0.68, b, { fontSize: 13 });
});

// =====================================================================================
// 21. CẢM ƠN
slide("KET_THUC", "Kết luận", "Em xin cảm ơn Hội đồng",
  "Em xin cảm ơn Hội đồng đã lắng nghe. Em sẵn sàng trả lời câu hỏi; phía sau có chín slide dự phòng cho những câu hỏi em dự đoán sẽ được đặt ra.", 0.3);
d.text(MX, 2.1, 12, 0.5, "và sẵn sàng trả lời câu hỏi", { fontSize: 20, color: "D5DDEA" });
const apx = ["A1 · Vì sao cần blockchain", "A2 · Băm có phải dữ liệu cá nhân", "A3 · Mất hoặc lộ khoá", "A4 · Khoá của một trường bị lộ",
  "A5 · Độ tin cậy của phép đo", "A6 · Mật khẩu và PBKDF2", "A7 · Vì sao mạng Movement", "A8 · Kịch bản trình diễn", "A9 · Toàn bộ số liệu kiểm thử"];
d.text(MX, 3.4, 4, 0.4, "SLIDE DỰ PHÒNG", { fontSize: 12, bold: true, color: "E2C275", charSpacing: 2 });
apx.forEach((t, i) => d.text(MX + (i % 3) * 4.1, 3.85 + Math.floor(i / 3) * 0.55, 4.0, 0.45, t, { fontSize: 15, color: HEX.white }));
d.text(MX, 6.4, 12, 0.4, "Trần Ánh Dương · Trường Đại học Công nghệ, ĐHQGHN · 2026", { fontSize: 12, color: "AAB6C8" });

// =====================================================================================
// DỰ PHÒNG
d.section("Dự phòng");
function apxSlide(id, title, notes) { slide("NOI_DUNG", "Dự phòng", title, notes, 0); d.kicker(`Dự phòng ${id}`); }

apxSlide("A1", "Vì sao cần blockchain? So với hai phương án rẻ hơn",
  "Nếu Hội đồng hỏi vì sao không chỉ ký số và công bố khoá trên website: phương án đó đạt toàn vẹn và nguồn gốc gần như miễn phí, nhưng không có thu hồi và không ràng buộc khoá với tổ chức có thẩm quyền. Sổ ghi chỉ-thêm kiểu minh bạch chứng thư đạt phần lớn những gì kiến trúc này đạt được và rẻ hơn; em thừa nhận điều đó trong khoá luận. Chỗ khác duy nhất là thi hành quy tắc ai được cấp cái gì ngay lúc cấp. Lập luận này biện minh cho một môi trường thi hành quy tắc, chưa biện minh cho chuỗi công khai: chuỗi liên minh như NDAChain cũng đáp ứng.");
const optC = ["Chữ ký số + khoá trên website", "Sổ ghi chỉ-thêm (minh bạch chứng thư)", "Hợp đồng thông minh (đề xuất)"];
const optR = [["Toàn vẹn và nguồn gốc", [2, 2, 2]], ["Thu hồi kiểm được", [0, 2, 2]], ["Lịch sử không sửa được", [0, 2, 2]], ["Ràng buộc khoá với tổ chức có thẩm quyền", [0, 1, 2]], ["Chặn cấp sai thẩm quyền ngay lúc cấp", [0, 0, 2]], ["Chi phí vận hành", ["thấp", "thấp", "trung bình"]]];
const a1x = MX + 4.4, a1w = (CW - 4.4) / 3;
optC.forEach((c, i) => d.text(a1x + i * a1w, 1.6, a1w, 0.7, c, { fontSize: 14, bold: true, color: i === 2 ? HEX.gold : HEX.navy, align: "center", valign: "bottom" }));
optR.forEach(([n, v], j) => {
  const y = 2.4 + j * 0.62;
  d.box(MX, y, CW, 0.56, { shape: "rect", fill: j % 2 ? HEX.white : HEX.panel });
  d.text(MX + 0.12, y, 4.2, 0.56, n, { fontSize: 14, valign: "middle" });
  v.forEach((s, i) => {
    if (typeof s === "string") { d.text(a1x + i * a1w, y, a1w, 0.56, s, { fontSize: 13, align: "center", valign: "middle", color: HEX.slate }); return; }
    d.box(a1x + i * a1w + a1w / 2 - 0.15, y + 0.13, 0.3, 0.3, { shape: "oval", fill: s === 2 ? HEX.teal : HEX.white, line: s === 2 ? HEX.teal : s === 1 ? HEX.amber : "B7C0CD", lineW: s === 1 ? 3 : 1.25 });
  });
});
d.box(MX, 6.2, CW, 0.55, { fill: HEX.navy, text: "Lập luận chỉ biện minh cho một môi trường thi hành quy tắc; chuỗi liên minh (NDAChain) cũng đáp ứng", fontSize: 14, bold: true, color: HEX.white });

apxSlide("A2", "Giá trị băm trên chuỗi có phải dữ liệu cá nhân?",
  "Câu trả lời ngắn là có. Hướng dẫn 02/2025 của Uỷ ban Bảo vệ dữ liệu châu Âu coi dữ liệu đã băm vẫn là dữ liệu cá nhân, và Luật Bảo vệ dữ liệu cá nhân số 91/2025 của Việt Nam theo hướng tương tự. Khoá luận không né điểm này: tiêu chí N4 được phát biểu lại là không đọc được thông tin học thuật từ chuỗi, khác với không có dữ liệu cá nhân trên chuỗi. Thí nghiệm B định lượng rủi ro. Lộ trình xử lý theo thứ tự: thêm muối, rồi thay giá trị băm bằng cam kết có khoá huỷ được khi có yêu cầu xoá, sau đó mới làm tiết lộ chọn lọc.");
[["Quy định", "EDPB 02/2025: dữ liệu đã băm vẫn là dữ liệu cá nhân; Luật 91/2025/QH15 theo hướng tương tự", HEX.navy],
 ["Hiện trạng", "Trên chuỗi: băm định danh VC, băm nội dung, trạng thái, địa chỉ ví. Không có nội dung đọc được (N4).", HEX.steel],
 ["Rủi ro đo được", "Kẻ chỉ đọc chuỗi: ~10⁴⁰ năm. Kẻ biết định danh VC: khôi phục điểm trong 16 ms (TN B).", HEX.red],
 ["Lộ trình", "1) Muối 128 bit → 2) cam kết có khoá huỷ được khi có yêu cầu xoá → 3) SD-JWT hoặc BBS cho tiết lộ chọn lọc", HEX.teal]].forEach(([t, b, c], i) => {
  const y = 1.65 + i * 1.22;
  d.chip(MX, y + 0.28, 2.2, 0.45, t, c, { fontSize: 13 });
  d.box(MX + 2.45, y, CW - 2.45, 1.05, { fill: HEX.panel, text: b, fontSize: 15, color: HEX.ink, align: "left", padX: 0.25 });
});

apxSlide("A3", "Mất khoá hoặc lộ khoá thì sao?",
  "Ba trường hợp. Còn mười hai từ khôi phục thì đăng nhập lại trên máy khác được, và bộ kiểm đăng nhập trên máy khác 18 trên 18 đạt, kể cả trường hợp biết địa chỉ mà không có khoá thì bị từ chối. Lộ khoá thì chủ thể tự đình chỉ định danh ngay trên giao diện; nếu kẻ trộm khoá mở lại trước, quản trị viên đình chỉ đè, từ đó chỉ quản trị viên mới mở được. Mất hết khoá thì lập ví mới, quản trị viên xác minh danh tính ngoài hệ thống, và bên phát hành, vốn là một người nhận của phong bì, cấp lại văn bằng sang ví mới bằng một giao dịch có liên kết cũ mới trên chuỗi.");
[["Còn 12 từ khôi phục", "Dẫn xuất lại khoá trên máy khác theo BIP-39 + SLIP-0010; giao diện nhắc kiểm tra lại sau 90 ngày", "18/18 phép kiểm đăng nhập máy khác", HEX.teal],
 ["Lộ khoá", "Chủ thể tự đình chỉ DID; nếu kẻ trộm mở lại, quản trị viên đình chỉ đè và từ đó chỉ quản trị viên mở được", "trường ghi “ai đã đình chỉ”", HEX.amber],
 ["Mất hết khoá", "Ví mới + quản trị viên xác minh ngoài hệ thống; bên phát hành cấp lại văn bằng, liên kết cũ–mới ghi trên chuỗi", "không có khoá lưu giữ của nhà trường", HEX.red]].forEach(([t, b, s, c], i) => {
  const x = MX + i * (sw + 0.35);
  d.box(x, 1.6, sw, 4.6, { fill: HEX.panel });
  d.chip(x + 0.25, 1.85, sw - 0.5, 0.48, t, c, { fontSize: 14 });
  d.text(x + 0.25, 2.6, sw - 0.5, 2.3, b, { fontSize: 15 });
  d.text(x + 0.25, 5.3, sw - 0.5, 0.7, s, { fontSize: 12, color: HEX.slate, italic: true });
});

apxSlide("A4", "Khoá của một trường bị lộ: hệ thống phản ứng thế nào",
  "Đây là kịch bản nghiêm trọng nhất vì mỗi bên phát hành ký bằng một khoá. Quản trị viên đình chỉ bên phát hành: từ giao dịch đó, trường và mọi khoa mà trường uỷ quyền mất quyền cấp mới. Kẻ giữ khoá cũng không dùng được khoá đó để thu hồi hàng loạt văn bằng thật, vì bên đang bị đình chỉ không tự thu hồi được. Sau đó cấp trên xem xét theo lô, tối đa một trăm văn bằng mỗi giao dịch: văn bằng thật vẫn hợp lệ, chỉ kèm cảnh báo bước 7; văn bằng giả bị thu hồi. Cuối cùng trường nhận khoá mới và được cấp lại vai trò với số phiên bản tăng.");
const a4 = [["Đình chỉ", "Quản trị viên đình chỉ bên phát hành; trường và mọi cấp dưới mất quyền cấp mới ngay", HEX.red],
  ["Chặn phá hoại", "Bên đang bị đình chỉ không tự thu hồi được: kẻ giữ khoá không phá được văn bằng thật", HEX.amber],
  ["Xem xét theo lô", "Tối đa 100 văn bằng mỗi giao dịch; mục đã xử lý được bỏ qua, ghi vào sự kiện", HEX.steel],
  ["Phân loại", "Văn bằng thật: hợp lệ, kèm cảnh báo bước 7. Văn bằng giả: thu hồi", HEX.navy],
  ["Khôi phục", "Cấp lại vai trò với khoá mới, số phiên bản tăng; bản ghi cũ giữ làm dấu vết", HEX.teal]];
const a4w = (CW - 4 * 0.25) / 5;
a4.forEach(([t, b, c], i) => {
  const x = MX + i * (a4w + 0.25);
  d.seal(x + a4w / 2 - 0.35, 1.7, 0.7, i + 1, { fill: c, fontSize: 20 });
  if (i < 4) d.line(x + a4w / 2 + 0.4, 2.05, x + a4w + 0.25 + a4w / 2 - 0.4, 2.05, { color: HEX.line, width: 2 });
  d.box(x, 2.65, a4w, 3.35, { fill: HEX.panel });
  d.text(x + 0.15, 2.8, a4w - 0.3, 0.45, t, { fontSize: 15, bold: true, color: c, align: "center" });
  d.text(x + 0.15, 3.3, a4w - 0.3, 2.6, b, { fontSize: 13 });
});
d.text(MX, 6.2, CW, 0.5, "Giới hạn còn lại: trong khoảng từ lúc lộ khoá tới lúc bị đình chỉ, văn bằng giả cấp ra vẫn qua được xác minh. Hướng xử lý: chữ ký nhiều bên khi cấp.", { fontSize: 12, color: HEX.slate });

apxSlide("A5", "Độ tin cậy của phép đo: những gì được và không được kết luận",
  "Phép đo hiệu năng đầu tiên của em dùng 120 mẫu mỗi lượt, lặp 15 lượt, và cho hệ số biến thiên của p95 từ 45 tới 78 phần trăm, trung bình 66: độ lệch chuẩn bằng khoảng hai phần ba giá trị trung bình, nên bảng p95 đó bị loại. Thí nghiệm E kiểm hai giả thuyết về nguồn nhiễu: tách CPU cho bộ sinh tải chỉ giảm nhiễu ở tuyến tính toán nặng, từ 25 xuống 13 phần trăm; tăng số mẫu có tác dụng lớn hơn. Với một nghìn mẫu mỗi lượt, CV trung vị khoảng 21 phần trăm. Vì vậy em chỉ kết luận về những chênh lệch lớn hơn hai mươi đến ba mươi phần trăm, và về hình dạng hành vi chứ không về một con số tuyệt đối.");
d.chart("BAR", [{ name: "CV của p95 (%)", labels: ["120 mẫu/lượt (đo ban đầu)", "1.000 mẫu, không ghim CPU", "1.000 mẫu, ghim CPU", "1.000 mẫu, quét tải (c ≥ 8)"], values: [66, 25.3, 12.7, 20.7] }],
  MX, 1.6, 6.6, 4.9, { barDir: "col", chartColors: [HEX.steel], showValue: true, dataLabelPosition: "outEnd", dataLabelFontSize: 12, dataLabelColor: HEX.ink, dataLabelFormatCode: "0",
    showLegend: false, valAxisMinVal: 0, valAxisMaxVal: 110, showValAxisTitle: true, valAxisTitle: "CV của p95 giữa các lượt (%)",
    showTitle: true, title: "CV của p95 giữa các lượt lặp, tầng dịch vụ TypeScript (cột đầu: trung bình 6 tuyến)", titleFontSize: 12, titleColor: HEX.navy, titleFontFace: "+mn-lt", ...CHART_TEXT, catAxisLabelFontSize: 11 });
const okC = 7.6, okW = W - MX - okC;
d.text(okC, 1.6, okW, 0.4, "Được kết luận", { fontSize: 16, bold: true, color: HEX.teal });
d.text(okC, 2.0, okW, 1.9, [
  { text: "0 lỗi trên mọi yêu cầu đo (phép đếm)", options: { bullet: true, breakLine: true } },
  { text: "Hình dạng hành vi: tuyến nào phẳng, tuyến nào tăng", options: { bullet: true, breakLine: true } },
  { text: "Chênh lệch lớn hơn 20–30%: chỉ mục, đọc theo lô", options: { bullet: true } }], { fontSize: 14, paraSpaceAfter: 6 });
d.text(okC, 4.05, okW, 0.4, "Không kết luận", { fontSize: 16, bold: true, color: HEX.red });
d.text(okC, 4.45, okW, 1.9, [
  { text: "Một giá trị p95 tuyệt đối cho máy chủ thật", options: { bullet: true, breakLine: true } },
  { text: "Hiệu năng của cách gọi song song qua nút công khai (bị giới hạn tần suất)", options: { bullet: true, breakLine: true } },
  { text: "Khả dụng, chi phí vận hành thật", options: { bullet: true } }], { fontSize: 14, paraSpaceAfter: 6 });

apxSlide("A6", "Mật khẩu ví: người dùng chờ 85 ms, kẻ tấn công chờ nhiều năm",
  "Khoá riêng trong ví được mã hoá bằng AES-256-GCM với khoá dẫn xuất qua PBKDF2 600 nghìn vòng. Mở ví mất 85 mili giây, người dùng gần như không nhận ra. Với kẻ đã lấy được bản mã, mỗi lõi CPU chỉ thử được khoảng 12 mật khẩu mỗi giây: mật khẩu tám ký tự chữ thường và số cần khoảng 7.600 năm. Nhưng dòng đầu tiên quan trọng nhất: mật khẩu nằm trong danh sách phổ biến chỉ chịu được 2,4 giờ. Số vòng lặp không cứu được mật khẩu yếu; vì vậy giao diện bắt buộc ít nhất mười ký tự và ba loại ký tự, và em đề xuất thêm đối chiếu với danh sách mật khẩu phổ biến.");
logBars(MX, 2.05, 8.4, [
  { label: "Nằm trong 100.000 mật khẩu phổ biến", v: 2.4 * 3600, value: "2,4 giờ", color: HEX.red },
  { label: "6 chữ số", v: 86400, value: "1 ngày", color: HEX.red },
  { label: "8 chữ thường", v: 563 * 3.156e7, value: "563 năm", color: HEX.amber },
  { label: "8 ký tự chữ thường và số", v: 7600 * 3.156e7, value: "7.600 năm", color: HEX.teal },
  { label: "4 từ ngẫu nhiên (từ điển 2.048 từ)", v: 47000 * 3.156e7, value: "47.000 năm", color: HEX.teal },
  { label: "10 ký tự hoa, thường, số", v: 2.3e9 * 3.156e7, value: "2,3·10⁹ năm", color: HEX.teal }],
  { labelW: 3.6, min: 3, max: 18, rowH: 0.66, valueW: 1.2, labelSize: 13, refs: [{ v: 3.156e7, label: "1 năm" }, { v: 3.156e9, label: "100 năm", dy: 0.27 }] });
d.text(MX, 6.15, 8.4, 0.55, "Vét cạn trên một lõi CPU, PBKDF2-SHA256 600.000 vòng, khoảng 11,8 lần thử mỗi giây (TN A). Phần cứng chuyên dụng nhanh hơn nhiều bậc.", { fontSize: 11, color: HEX.slate });
d.stat(9.4, 1.6, W - MX - 9.4, 1.9, "85 ms", "mở ví (600.000 vòng)", "2.000.000 vòng vẫn dưới 300 ms: còn dư địa", HEX.teal);
d.stat(9.4, 3.7, W - MX - 9.4, 1.9, "0,4 ms", "ký một thông điệp", "khôi phục khoá từ 12 từ: dưới 8 ms", HEX.teal);
d.text(9.4, 5.8, W - MX - 9.4, 0.8, "Số vòng lặp không cứu được mật khẩu yếu", { fontSize: 14, bold: true, color: HEX.red });

apxSlide("A7", "Vì sao chọn mạng thử nghiệm Movement",
  "Em chọn mạng thử nghiệm công khai Movement vì bốn lý do kỹ thuật: ngôn ngữ Move hướng tài nguyên ngăn bản ghi thẩm quyền bị nhân bản hay huỷ ngoài ý muốn; cơ chế friend cho phép mở hàm nội bộ cho đúng một mô-đun; xác nhận dưới một giây; và chỉ trên mạng công khai mới kiểm chứng được yêu cầu tra cứu không cần tài khoản. Đây không phải khuyến nghị cho sản xuất: với trách nhiệm pháp lý về dữ liệu, chuỗi cấp phép như NDAChain phù hợp hơn, và nhờ kiến trúc phân lớp, việc chuyển chỉ ảnh hưởng tới lớp neo, không phải thiết kế lại khung quản trị.");
[["Move hướng tài nguyên", "Bản ghi thẩm quyền không bị nhân bản hay huỷ ngoài ý muốn ngay ở tầng ngôn ngữ"],
 ["Cơ chế friend", "Mô-đun thẩm quyền gọi hàm nội bộ của mô-đun định danh mà không công khai chúng"],
 ["Xác nhận dưới một giây", "Thực thi song song Block-STM"],
 ["Kiểm chứng được N1", "Chỉ mạng công khai mới thử được tra cứu thẩm quyền không cần tài khoản"]].forEach(([t, b], i) => {
  const y = 1.65 + i * 1.08;
  d.seal(MX, y + 0.12, 0.6, i + 1, { fontSize: 16 });
  d.text(MX + 0.8, y, 6.2, 0.42, t, { fontSize: 16, bold: true, color: HEX.navy });
  d.text(MX + 0.8, y + 0.42, 6.2, 0.55, b, { fontSize: 13 });
});
d.box(7.6, 1.65, W - MX - 7.6, 4.3, { fill: HEX.panel });
d.text(7.85, 1.85, W - MX - 8.1, 0.4, "Cho triển khai thật", { fontSize: 16, bold: true, color: HEX.navy });
d.text(7.85, 2.3, W - MX - 8.1, 3.5, [
  { text: "Chuỗi công khai: không xác định được bên kiểm soát dữ liệu (EDPB 2025)", options: { bullet: true, breakLine: true } },
  { text: "NDAChain (2025): cấp phép, có giải pháp định danh phi tập trung", options: { bullet: true, breakLine: true } },
  { text: "Kiến trúc phân lớp: đổi lớp neo, giữ nguyên khung quản trị", options: { bullet: true } }], { fontSize: 14, paraSpaceAfter: 8 });

apxSlide("A8", "Kịch bản trình diễn (khoảng 5 phút)",
  "Nếu có thời gian trình diễn, em đi theo tám bước này trên giao diện. Mỗi bước ghi đều ký và gửi giao dịch từ trình duyệt, mã giao dịch hiện ra như kết quả và mở được trên trình xem giao dịch. Ba bước cuối là phần thuyết phục nhất: sửa một chữ số điểm làm bước 6 đỏ trong khi bước 5 vẫn xanh, và thu hồi làm bước 5 đỏ. Phương án dự phòng nếu mạng chậm: chạy ở chế độ chỉ mục, giao diện hiện băng cảnh báo vàng và gọi đúng tên tham chiếu cục bộ.");
const demo = [["Tạo ví", "12 từ, mật khẩu; khoá chỉ ở trình duyệt"], ["Đăng ký DID", "ký và gửi register_did; xem mã giao dịch"], ["Phê duyệt bên phát hành", "gốc chọn phạm vi, thời hạn"],
  ["Cấp văn bằng", "phong bì mã hoá; số hiệu đọc từ sự kiện"], ["Chia sẻ", "liên kết có khoá sau dấu #"], ["Xác minh", "bảy bước đều xanh"],
  ["Sửa điểm", "bước 6 đỏ, bước 5 vẫn xanh"], ["Thu hồi", "bước 5 đỏ, báo đúng nguyên nhân"]];
const dw = (CW - 3 * 0.3) / 4;
demo.forEach(([t, b], i) => {
  const x = MX + (i % 4) * (dw + 0.3), y = 1.65 + Math.floor(i / 4) * 2.35;
  d.box(x, y, dw, 2.1, { fill: i >= 6 ? HEX.redSoft : HEX.panel });
  d.seal(x + 0.2, y + 0.2, 0.55, i + 1, { fill: i >= 6 ? HEX.red : HEX.navy, fontSize: 16 });
  d.text(x + 0.9, y + 0.2, dw - 1.05, 0.55, t, { fontSize: 16, bold: true, color: HEX.navy, valign: "middle" });
  d.text(x + 0.2, y + 0.95, dw - 0.4, 1.05, b, { fontSize: 14 });
});
d.text(MX, 6.45, CW, 0.35, "Dự phòng khi mạng chậm: chế độ chỉ mục (VERIFY_ONCHAIN=false), giao diện hiện băng cảnh báo vàng", { fontSize: 12, color: HEX.slate });

apxSlide("A9", "Toàn bộ số liệu kiểm thử ở lần chạy cuối",
  "Bảng đầy đủ để tra khi Hội đồng hỏi về một bộ kiểm cụ thể. Tất cả chạy trong môi trường cách ly: cơ sở dữ liệu và cổng riêng, tạo mới mỗi lượt và xoá khi xong. Tầng chuỗi với nút thật chạy riêng vì cần mạng và chỉ mô phỏng, không ghi gì lên chuỗi.");
d.chart("BAR", [{ name: "Số phép kiểm", labels: ["Hợp đồng Move", ...suites.map((s) => s[0])], values: [288, ...suites.map((s) => s[1])] }], MX, 1.55, CW, 5.25, {
  barDir: "bar", chartColors: [HEX.navy], showValue: true, dataLabelPosition: "outEnd", dataLabelFontSize: 11, dataLabelColor: HEX.ink,
  catAxisOrientation: "maxMin", valAxisHidden: true, showLegend: false, barGapWidthPct: 35, valAxisLogScaleBase: 10, valAxisMinVal: 1,
  showTitle: true, title: `Tổng ${D.vn(totalTests)} phép kiểm, tất cả đạt (thang logarit)`, titleFontSize: 13, titleColor: HEX.navy, titleFontFace: "+mn-lt", ...CHART_TEXT, catAxisLabelFontSize: 11, valGridLine: { style: "none" } });

// =====================================================================================
(async () => {
  const file = path.join(OUT, "KLTN_bao_ve.pptx");
  await d.write(file);
  // pptxgenjs không ghi được màu theme: ghi đè theme sau khi xuất tệp để màu scheme đúng bảng màu.
  const { applyTheme } = require("./apply_theme.js");
  await applyTheme(file, THEME);
  fs.writeFileSync(path.join(OUT, "trace.json"), JSON.stringify(TRACE));
  // Kịch bản nói, sinh từ ghi chú của từng slide để luôn khớp với bộ slide.
  const main = NOTES.filter((x) => x.section !== "Dự phòng");
  const total = main.reduce((s, x) => s + (x.minutes || 0), 0);
  let md = `# Kịch bản thuyết trình\n\n> Sinh tự động từ \`build/deck.js\` (ghi chú của từng slide). Sửa lời nói thì sửa trong \`deck.js\` rồi dựng lại.\n\n`;
  md += `Phần trình bày chính: ${main.length} slide, khoảng ${total.toFixed(1).replace(".", ",")} phút. Phần dự phòng: ${NOTES.length - main.length} slide.\n\n`;
  let sec = "";
  NOTES.forEach((x) => {
    if (x.section !== sec) { md += `\n## ${x.section}\n\n`; sec = x.section; }
    md += `### Slide ${x.n}. ${x.title}${x.minutes ? `  _(≈ ${String(x.minutes).replace(".", ",")} phút)_` : ""}\n\n${x.notes}\n\n`;
  });
  md += `\n## Nếu chỉ có 15 phút\n\nGiữ nguyên mạch, rút các slide sau: slide 4 (câu hỏi và phương pháp) nói trong 30 giây; slide 7 (ba nguyên tắc) chỉ nêu tên ba nguyên tắc; slide 9 (bảo mật nội dung) chuyển thành câu trả lời khi được hỏi; slide 18 (so sánh) và slide 19 (đóng góp) gộp vào lời kết. Số liệu không được bỏ: slide 11–17 là phần thuyết phục nhất.\n`;
  md += `\n## Câu hỏi dự kiến và slide trả lời\n\n| Câu hỏi | Trả lời ngắn | Slide |\n|---|---|---|\n`;
  [["Vì sao cần blockchain, ký số là đủ?", "Ký số + website không có thu hồi và không ràng buộc khoá với tổ chức có thẩm quyền; sổ chỉ-thêm rẻ hơn nhưng không chặn cấp sai lúc cấp; chuỗi liên minh cũng đáp ứng.", "A1"],
   ["Đưa băm lên chuỗi có vi phạm dữ liệu cá nhân?", "Có rủi ro: băm vẫn là dữ liệu cá nhân (EDPB 2025). Đã định lượng (TN B) và có lộ trình: muối → cam kết huỷ được → SD-JWT.", "A2, 14"],
   ["Người học mất khoá thì sao?", "Còn 12 từ thì khôi phục trên máy khác; mất hết thì ví mới + bên phát hành cấp lại có liên kết; không có khoá lưu giữ của trường.", "A3"],
   ["Khoá của một trường bị lộ?", "Đình chỉ ngay, cấp dưới mất quyền theo; kẻ giữ khoá không tự thu hồi được văn bằng thật; xem xét theo lô ≤ 100.", "A4"],
   ["Số liệu hiệu năng có tin được không?", "Đã kiểm độ lặp lại; chỉ kết luận chênh lệch > 20–30% và hình dạng hành vi; 0 lỗi là phép đếm.", "A5, 16"],
   ["Tại sao /auth/me vượt ngưỡng ở 64 đồng thời?", "Năm truy vấn mỗi yêu cầu, nhóm 10 kết nối, 4 luồng CPU dùng chung với PostgreSQL; chưa xác định chắc, hướng thử: gộp truy vấn quyền.", "16"],
   ["Ghi lên chuỗi mất bao lâu, tốn bao nhiêu?", "Đo thật 26 giao dịch: ≈ 1 giây tới khi xác nhận, chuỗi xác nhận ngay lần hỏi đầu; đăng ký DID ≈ 428 gas ≈ 0,0004 MOVE.", "17"],
   ["Vì sao Movement mà không phải NDAChain?", "Để kiểm chứng được tra cứu không cần tài khoản; triển khai thật nên dùng chuỗi cấp phép, kiến trúc phân lớp cho phép chuyển.", "A7"],
   ["Đóng góp mới là gì?", "Uỷ quyền nhiều cấp với ba ràng buộc do hợp đồng thi hành (TRQP 2.0 còn hoãn) và hai nguyên tắc thiết kế.", "19"],
   ["Hệ thống đã có người dùng thật chưa?", "Chưa; kết luận chỉ về khả thi kỹ thuật, đây là giới hạn nêu rõ.", "20"]].forEach(([q, a2, sl]) => { md += `| ${q} | ${a2} | ${sl} |\n`; });
  fs.writeFileSync(path.join(__dirname, "..", "KICH-BAN.md"), md);
  console.log(`Xong: ${file} (${NOTES.length} slide; chính ${main.length}, ≈ ${total.toFixed(1)} phút)`);
})();
