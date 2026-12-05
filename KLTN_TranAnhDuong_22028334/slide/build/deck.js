// Slide bảo vệ khoá luận, khoảng 20 phút trình bày + slide dự phòng.
//   cd slide && node build/deck.js   -> slide/slides.pptx, slide/script.md
// Bản 05/12/2026: khuôn trang theo nhận diện UET (logo, xanh 034EA1, vạch vàng), thêm mục lục và slide định danh số,
// sơ đồ vẽ lại theo bảng màu của báo cáo, nội dung khớp khoá luận đã sửa. Bản trước: backup-0512/.
// Số liệu đọc qua build/data.js (cùng nguồn với báo cáo); ảnh giao diện cắt sẵn ở assets/ (tools/crop_ui.py).
const path = require("path");
const fs = require("fs");
const { Deck, THEME, HEX, W, MX, FONT, TRACE } = require("./kit");
const { applyTheme } = require("./apply_theme");
const D = require("./data");
const M = D.M;
const A = (f) => path.join(__dirname, "..", "assets", f);
const OUT = path.join(__dirname, "..");

const d = new Deck();
const SCRIPT = [];   // cho script.md
/** Ghi chú người nói: ý chính, nhấn, mở rộng, rút gọn, chuyển slide; phút dự kiến. */
function notes(min, o) {
  SCRIPT.push({ n: d.n, title: d.curTitle, min, ...o });
  d.s.addNotes([`Ý chính: ${o.say}`, `Nhấn vào: ${o.stress}`, `Nếu còn thời gian: ${o.more}`,
    `Nếu thiếu thời gian: ${o.less}`, `Chuyển slide: ${o.next}`].join("\n\n"));
}
function slide(master, section, title) { d.curTitle = title; return d.slide(master, section, title); }
const CW = W - 2 * MX;           // bề rộng vùng nội dung
const small = { fontSize: 14, color: HEX.muted };
// bảng màu sơ đồ, giống hình trong báo cáo
const C = { actor: "E8EEF7", chain: "E4F1EA", svc: "F1F1F1", line: "3E4C5E" };
const arrow = (x1, y1, x2, y2, o = {}) => d.line(x1, y1, x2, y2, { color: o.color || "334155", width: o.width || 1.25, dash: o.dash });

// ======================================================================= MỞ ĐẦU
d.section("Mở đầu");
slide("TIEU_DE", "Mở đầu", "Đề xuất khung quản trị niềm tin và kiến trúc định danh số cho danh tính số và văn bằng số của sinh viên ĐHQGHN");
d.text(MX, 4.25, CW, 0.4, "KHOÁ LUẬN TỐT NGHIỆP ĐẠI HỌC HỆ CHÍNH QUY · Ngành Khoa học máy tính", { fontSize: 16, color: HEX.muted, align: "center" });
d.text(3.9, 5.0, 2.6, 0.9, [
  { text: "Sinh viên", options: { color: HEX.muted, fontSize: 15, breakLine: true } },
  { text: "Cán bộ hướng dẫn", options: { color: HEX.muted, fontSize: 15 } },
], { fontSize: 15, align: "right", paraSpaceAfter: 6 });
d.text(6.8, 5.0, 4.5, 0.9, [
  { text: "Trần Ánh Dương", options: { bold: true, fontSize: 18, breakLine: true } },
  { text: "TS. Lê Phê Đô", options: { bold: true, fontSize: 18 } },
], { fontSize: 18, paraSpaceAfter: 2 });
d.text(MX, 6.55, CW, 0.4, "Hà Nội, 12/2026", { fontSize: 15, color: HEX.muted, align: "center" });
notes(0.5, {
  say: "Chào hội đồng, giới thiệu tên đề tài và người hướng dẫn. Một câu tóm tắt: em xây một lớp xác minh văn bằng bằng mật mã, trong đó bên xác minh tự kiểm được cả nội dung lẫn thẩm quyền của nơi cấp, mà chuỗi khối không ghi lại ai nhận văn bằng nào.",
  stress: "Hai chữ 'thẩm quyền' và 'không lộ người nhận' là hai điểm khác biệt sẽ quay lại suốt bài.",
  more: "Nói thêm hệ thống tên là VNU-Trust, đã chạy trên mạng thử nghiệm Movement với dịch vụ và giao diện công khai.",
  less: "Chỉ chào và đọc tên đề tài.",
  next: "Trình tự bài trình bày.",
});

slide("NOI_DUNG", "Mở đầu", "Nội dung trình bày");
const agenda = [
  ["1", "Đặt vấn đề", "Vì sao văn bằng số vẫn khó kiểm chứng; khoảng trống về thẩm quyền; ba mục tiêu"],
  ["2", "Giải pháp đề xuất", "Kiến trúc ba lớp, định danh số did:vnu, khung quản trị niềm tin, neo theo lô, hộp thư mù, xác minh"],
  ["3", "Thực nghiệm và đánh giá", "Tính đúng: kiểm thử, đột biến, ma trận giả mạo; chi phí và hiệu năng trên mạng thử nghiệm"],
  ["4", "Kết luận", "Đối chiếu mục tiêu, hạn chế, hướng phát triển gắn với hạ tầng văn bằng số Việt Nam"],
];
agenda.forEach(([n, t, s], i) => {
  const y = 1.75 + i * 1.18;
  d.text(MX + 0.2, y, 0.8, 0.9, n, { fontSize: 40, bold: true, color: HEX.accent, valign: "middle" });
  d.text(MX + 1.2, y + 0.08, 10.6, 0.45, t, { fontSize: 22, bold: true });
  d.text(MX + 1.2, y + 0.52, 10.6, 0.4, s, { fontSize: 16, color: HEX.muted });
  if (i < agenda.length - 1) d.line(MX + 1.2, y + 1.05, W - MX, y + 1.05, { arrow: false, color: HEX.rule, width: 0.75 });
});
notes(0.25, {
  say: "Bài gồm bốn phần, theo đúng cấu trúc khoá luận.",
  stress: "Phần giải pháp và phần đánh giá là trọng tâm.",
  more: "-", less: "Bỏ qua, chỉ nói 'bốn phần'.",
  next: "Bắt đầu từ việc xác minh văn bằng hiện nay.",
});

d.section("Đặt vấn đề");
slide("NOI_DUNG", "Đặt vấn đề", "Xác minh văn bằng hôm nay vẫn là một thủ tục tra cứu");
d.node(MX, 1.95, 2.6, 0.95, "Bên xác minh", "nhà tuyển dụng", { fill: C.actor });
d.node(MX + 4.0, 1.55, 3.0, 0.8, "Nơi cấp", "công văn, chờ phản hồi");
d.node(MX + 4.0, 2.6, 3.0, 0.8, "CSDL trung tâm", "tra cứu, tin câu trả lời");
arrow(MX + 2.6, 2.3, MX + 4.0, 1.95);
arrow(MX + 2.6, 2.55, MX + 4.0, 3.0);
d.bullets(MX, 3.85, 7.2, 2.9, [
  "37.436 hồ sơ công nhận văn bằng nước ngoài (2017–2023), 4,74 % không được công nhận",
  "Phải xác minh với cơ sở nước ngoài: tối đa 30 ngày làm việc (TT 65/2026)",
  "Năm 2026, một đường dây làm giả hàng nghìn bằng cấp liên quan khoảng 100 cơ quan, tổ chức",
], { fontSize: 17, gap: 8 });
d.line(8.25, 1.6, 8.25, 6.6, { arrow: false, color: HEX.rule, width: 0.75 });
d.text(8.55, 1.6, 4.2, 5.1, [
  { text: "Hạ tầng số đang hình thành", options: { bold: true, fontSize: 18, breakLine: true } },
  { text: "TT 10/2026: CSDL văn bằng dùng chung, giá trị như sổ gốc", options: { bullet: true, breakLine: true } },
  { text: "HEMIS: 3,9 / 7 triệu văn bằng đã số hoá", options: { bullet: true, breakLine: true } },
  { text: "VNeID: hơn 900.000 văn bằng đã đồng bộ", options: { bullet: true, breakLine: true } },
  { text: "Nhưng vẫn là mô hình tra cứu: bên xác minh tin hệ thống trả lời, không tự kiểm được dữ liệu", options: { color: HEX.accent, bold: true } },
], { fontSize: 16, paraSpaceAfter: 9 });
notes(0.75, {
  say: "Mỗi lần kiểm một văn bằng là một lần hỏi lại nơi cấp hoặc một hệ thống trung tâm, tốn thời gian, nên văn bằng giả vẫn có thị trường. Hạ tầng quốc gia đang số hoá rất nhanh, nhưng về bản chất vẫn là tra cứu.",
  stress: "Câu cuối bên phải: tra cứu thì bên xác minh phải tin hệ thống trả lời.",
  more: "Nêu ví dụ Đà Nẵng (DNC-Chain) cũng xác định blockchain là 'lớp hỗ trợ xác minh', đúng vị trí của khoá luận.",
  less: "Chỉ đọc ba gạch đầu dòng bên trái và câu kết luận bên phải.",
  next: "Vậy mô hình tra cứu còn thiếu những gì?",
});

slide("NOI_DUNG", "Đặt vấn đề", "Chữ ký số trả lời “có bị sửa không”, chưa trả lời “ai có quyền cấp”");
const g3 = [
  ["Không tự kiểm được", "Kết luận chỉ đúng khi hệ thống trung tâm sẵn sàng và kênh tra cứu không bị giả mạo", "chữ ký số giải quyết"],
  ["Để lại dấu vết", "Mỗi lần tra cứu, nơi vận hành biết ai đang được kiểm, bởi ai, lúc nào", "chữ ký số giải quyết"],
  ["Không biểu diễn thẩm quyền", "Biết “bản ghi có tồn tại”, không biết “đơn vị đó có quyền cấp loại văn bằng này lúc đó”", "còn bỏ ngỏ"],
];
g3.forEach(([h, b, f], i) => {
  const x = MX + i * 4.1;
  if (i > 0) d.line(x - 0.2, 1.65, x - 0.2, 3.85, { arrow: false, color: HEX.rule, width: 0.75 });
  d.text(x, 1.6, 3.8, 0.5, h, { bold: true, fontSize: 20, color: i === 2 ? HEX.accent : HEX.ink });
  d.text(x, 2.2, 3.8, 1.2, b, { fontSize: 16 });
  d.text(x, 3.4, 3.8, 0.4, f, { fontSize: 15, italic: true, color: i === 2 ? HEX.accent : HEX.muted });
});
d.line(MX, 4.2, W - MX, 4.2, { arrow: false, color: HEX.rule, width: 0.75 });
d.bullets(MX, 4.45, CW, 2.3, [
  ["Blockcerts: ", "chữ ký hợp lệ, băm được neo đúng, nhưng không chứng nhận ánh xạ từ khoá tới tổ chức; Baldi và cộng sự đã mạo danh được bên phát hành (2019)"],
  ["Rà soát 63 bài về blockchain trong công nhận văn bằng: ", "vấn đề chính là thiếu khung quản trị (de Alwis 2025)"],
  ["Khoảng trống khoá luận nhắm tới: ", "biểu diễn thẩm quyền thành quy tắc bên thứ ba tự tra được, và neo văn bằng mà không để lại dấu vết người nhận"],
], { fontSize: 16, gap: 8 });
notes(1.0, {
  say: "Ba giới hạn của mô hình tra cứu. Mật mã giải quyết hai giới hạn đầu: bên xác minh tự kiểm, không qua trung tâm. Giới hạn thứ ba là thẩm quyền: một chữ ký hợp lệ chỉ chứng minh người giữ khoá đã ký, không chứng minh người đó có quyền cấp.",
  stress: "Ví dụ Blockcerts: mọi thứ mật mã đều đúng mà vẫn bị mạo danh.",
  more: "Kể ngắn cách tấn công Baldi: bên xác minh đối chiếu danh tính với một hồ sơ do chính bên phát hành tự công bố.",
  less: "Chỉ nói ba cột và dòng khoảng trống.",
  next: "Từ đó, khoá luận đặt ra ba mục tiêu.",
});

slide("NOI_DUNG", "Đặt vấn đề", "Ba mục tiêu, mỗi mục tiêu có tiêu chí kiểm được đặt trước khi thiết kế");
d.table(MX, 1.6, [3.6, 8.5], [
  ["Mục tiêu", "Tiêu chí hoàn thành"],
  ["1. Kiến trúc trọn vòng đời", "Chạy từ đăng ký định danh tới thu hồi trên mạng thử nghiệm; chuỗi không chứa người nhận hay băm từng văn bằng"],
  ["2. Khung quản trị niềm tin", "Phạm vi, thời hạn, uỷ quyền, thu hồi viết thành mã hợp đồng; mỗi quy tắc có phép kiểm làm nó thất bại"],
  ["3. Hiện thực và đánh giá", "Gian lận định nghĩa trước bị phát hiện đúng nguyên nhân; chi phí, hiệu năng đo lặp nhiều lượt"],
], { fontSize: 17, heights: [0.5, 0.85, 0.85, 0.85], inner: true });
d.text(MX, 5.0, CW, 1.6, [
  { text: "Phạm vi: ", options: { bold: true } },
  { text: "trường hợp nghiên cứu ĐHQGHN (một gốc uỷ quyền cho nhiều trường thành viên); văn bằng đại học; kiểm chứng khái niệm trên mạng thử nghiệm Movement; chưa tích hợp hệ thống đào tạo thật, chưa nghiên cứu với người dùng.", options: { breakLine: true } },
  { text: "Phương pháp: ", options: { bold: true } },
  { text: "khoa học thiết kế (Peffers 2007)." },
], { fontSize: 16, paraSpaceAfter: 6 });
notes(0.75, {
  say: "Ba mục tiêu tương ứng ba câu hỏi: kiến trúc có trọn vòng đời mà tối thiểu dữ liệu không; thẩm quyền có viết thành mã được không; và có khả thi về chi phí, hiệu năng không.",
  stress: "Tiêu chí được đặt trước khi thiết kế, để cuối bài đối chiếu lại.",
  more: "Giải thích vì sao chọn ĐHQGHN: cấu trúc một gốc nhiều đơn vị cấp giống hệ thống giáo dục cấp quốc gia.",
  less: "Chỉ đọc cột mục tiêu.",
  next: "Sang giải pháp, bắt đầu từ kiến trúc tổng thể.",
});

// ======================================================================= GIẢI PHÁP
d.section("Giải pháp");
slide("NOI_DUNG", "Giải pháp", "Kiến trúc ba lớp: dịch vụ trung gian không nằm trên đường tin cậy");
const bandX = MX, bandW = 10.0, modX = MX + 2.65, modW = 1.75, gap = 0.08;
const bands = [
  { y: 1.55, fill: C.chain, name: "Hợp đồng Move", sub: "công khai, bất biến; quy tắc thi hành ở đây",
    mods: [["did_registry", "định danh"], ["authority", "thẩm quyền"], ["status_list", "dải bit trạng thái"], ["vc_anchor", "gốc Merkle theo lô"]] },
  { y: 3.25, fill: C.svc, name: "Dịch vụ Go", sub: "bị chiếm: chỉ từ chối phục vụ được",
    mods: [["Chỉ mục", "ghi sau khi đối chiếu chuỗi"], ["Hộp thư mù", "phong bì theo thẻ"], ["Kho chia sẻ", "bản mã có hạn"], ["Nhật ký", "chuỗi băm"]] },
  { y: 4.95, fill: C.actor, name: "Trình duyệt", sub: "nơi duy nhất có khoá và bản rõ",
    mods: [["Bộ xác minh", "ba nhóm phép kiểm"], ["Ví", "tự ký, không lưu ký"], ["Két văn bằng", "mã hoá trên máy"], ["Tầng chuỗi", "ký, gửi giao dịch"]] },
];
bands.forEach((b) => {
  d.box(bandX, b.y, bandW, 1.35, { shape: "rrect", r: 0.04, fill: b.fill, line: "B6C2CF", lineW: 0.75 });
  d.text(bandX + 0.18, b.y + 0.2, 2.45, 1.0, [
    { text: b.name, options: { bold: true, fontSize: 17, breakLine: true } },
    { text: b.sub, options: { fontSize: 13, color: HEX.muted } }], { fontSize: 16, valign: "middle" });
  b.mods.forEach(([t, s], j) => d.node(modX + j * (modW + gap), b.y + 0.2, modW, 0.95, t, s,
    { fontSize: 14, subSize: 12, line: "B6C2CF" }));
});
// hai đường đi thẳng trình duyệt -> chuỗi, chạy ở hành lang bên phải
arrow(10.95, 4.95, 10.95, 2.9, { color: HEX.accent, width: 2 });
arrow(12.55, 2.9, 12.55, 4.95, { color: HEX.accent, width: 2, dash: "dash" });
d.text(11.05, 3.3, 1.4, 0.6, "giao dịch đã ký", { fontSize: 13, color: HEX.accent, align: "left", valign: "middle" });
d.text(11.05, 4.05, 1.4, 0.6, "đọc trạng thái", { fontSize: 13, color: HEX.accent, align: "right", valign: "middle" });
d.text(MX, 6.45, CW, 0.45, [
  { text: "Tiêu chí phân lớp: ", options: { bold: true } },
  { text: "nếu thành phần này bị chiếm, kẻ tấn công làm được gì? Dịch vụ bị chiếm không biến được văn bằng giả thành hợp lệ." },
], { fontSize: 15 });
notes(1.25, {
  say: "Ba lớp được tách theo câu hỏi: nếu bị chiếm thì mất gì. Chuỗi giữ quy tắc; dịch vụ chỉ là chỉ mục và hộp thư; trình duyệt giữ khoá và bản rõ. Hai mũi tên xanh bên phải: trình duyệt nói chuyện thẳng với chuỗi, không qua dịch vụ, nên dịch vụ thay thế được.",
  stress: "Dịch vụ bị chiếm cũng không biến được văn bằng giả thành hợp lệ.",
  more: "Nhắc nguyên tắc 'chuỗi là nguồn sự thật, CSDL chỉ là chỉ mục': mọi ghi phải kèm mã giao dịch, dịch vụ kiểm giao dịch đúng hàm, đúng người gửi, đúng tham số rồi hỏi lại trạng thái hiện tại để chống phát lại.",
  less: "Chỉ chỉ vào ba lớp và hai mũi tên xanh.",
  next: "Mỗi thực thể trong hệ thống bắt đầu bằng một định danh số.",
});

slide("NOI_DUNG", "Giải pháp", "Định danh số did:vnu: sổ định danh nằm cùng chỗ với sổ thẩm quyền");
d.text(MX, 1.55, 5.6, 0.4, "Cú pháp", { bold: true, fontSize: 18 });
d.box(MX, 2.0, 5.6, 0.7, { shape: "rrect", r: 0.04, fill: HEX.soft, line: "B6C2CF", lineW: 0.75 });
d.text(MX + 0.2, 2.0, 5.2, 0.7, "did:vnu:0x<64 ký tự hex>", { fontSize: 20, bold: true, valign: "middle", color: HEX.accent });
d.bullets(MX, 2.95, 5.6, 2.9, [
  "Phần cuối chính là địa chỉ ví: hợp đồng chỉ cho người ký đăng ký định danh của chính mình",
  "DID Document (khoá Ed25519, không dữ liệu cá nhân) nằm ngoài chuỗi; chuỗi giữ giá trị băm và phiên bản",
  "Bên tra cứu tự tải tài liệu, tính lại băm, khớp mới dùng khoá",
], { fontSize: 16, gap: 8 });
d.table(6.5, 1.6, [1.35, 2.05, 2.8], [
  ["Thao tác", "Ai thực hiện", "Ràng buộc chính"],
  ["Tạo", "chủ địa chỉ", "mỗi địa chỉ một định danh"],
  ["Đọc", "bất kỳ ai", "không cần tài khoản"],
  ["Cập nhật", "chủ địa chỉ", "phiên bản phải khớp"],
  ["Tạm ngưng", "chủ, quản trị viên", "chủ chỉ mở khoá của mình"],
  ["Thu hồi", "chỉ thực thể gốc", "vĩnh viễn, không lùi được"],
], { fontSize: 15, rowH: 0.52, heights: [0.5], inner: true });
d.text(MX, 6.05, CW, 0.8, [
  { text: "Vì sao cùng chỗ: ", options: { bold: true, color: HEX.accent } },
  { text: "một lần đọc chuỗi trả lời cả “khoá này của ai” lẫn “đơn vị này có quyền gì”; xoay khoá chưa hiện thực, có thể bổ sung bằng thao tác cập nhật tài liệu." },
], { fontSize: 16 });
notes(1.0, {
  say: "Phương thức did:vnu được đặc tả theo DID Core với đủ bốn thao tác. Định danh gắn với địa chỉ ví, nên hợp đồng tự kiểm được người đăng ký là chủ địa chỉ. Tài liệu DID nằm ngoài chuỗi, chuỗi chỉ giữ băm; bên tra cứu không phải tin kho tài liệu.",
  stress: "Sổ định danh và sổ thẩm quyền ở cùng một hợp đồng: không cần dịch vụ trung gian để nối 'khoá' với 'quyền'.",
  more: "Thừa nhận: tên đơn vị cấp hiện là nhãn tự khai, chưa được xác nhận trên chuỗi; DID chưa đăng ký với W3C; khoá gắn cứng với định danh nên lộ khoá phải chuyển sang định danh mới.",
  less: "Chỉ đọc cú pháp và câu cuối.",
  next: "Định danh cho biết khoá của ai; khung quản trị cho biết người đó được làm gì.",
});

slide("NOI_DUNG", "Giải pháp", "Thẩm quyền được viết thành quy tắc mà hợp đồng thi hành");
const chain = [["Thực thể gốc", "ĐHQGHN"], ["Quản trị viên", "do gốc chỉ định"], ["Đơn vị cấp", "phạm vi M, thời hạn E"], ["Đơn vị cấp dưới", "tối đa hai cấp"]];
chain.forEach(([a, b], i) => {
  const y = 1.6 + i * 1.25;
  d.node(MX, y, 3.3, 0.9, a, b, { fontSize: 17, subSize: 13, fill: i === 0 ? C.actor : HEX.white });
  if (i < chain.length - 1) arrow(MX + 1.65, y + 0.9, MX + 1.65, y + 1.25);
});
d.text(4.4, 1.55, 8.3, 0.5, "Ba ràng buộc khi uỷ quyền lại (đều do hợp đồng kiểm)", { bold: true, fontSize: 18 });
d.bullets(4.4, 2.05, 8.3, 1.4, [
  "Phạm vi con là tập con: mặt nạ bit, M′ ∧ ¬M = 0",
  "Thời hạn không vượt thời hạn bên uỷ quyền (0 nghĩa là vô hạn, nên bị từ chối)",
  "Quyền uỷ quyền lại không truyền tiếp",
], { fontSize: 16, gap: 4 });
d.table(4.4, 3.65, [3.6, 1.2, 1.0, 2.5], [
  ["Yêu cầu của Khoa (cha: M = 43, hạn 2028)", "Mặt nạ", "Hạn", "Hợp đồng"],
  ["Cử nhân và bảng điểm", "9", "2027", { text: "chấp nhận", color: HEX.accent, bold: true }],
  ["Thêm bằng tiến sĩ", "13", "2027", { text: "từ chối: vượt phạm vi", color: HEX.red }],
  ["Cử nhân, vô thời hạn", "1", "0", { text: "từ chối: vượt hạn", color: HEX.red }],
], { fontSize: 15, rowH: 0.48, heights: [0.6], inner: true });
d.text(4.4, 5.85, 8.3, 1.0, "Thu hồi lan xuống cấp dưới nhưng không vô hiệu hoá văn bằng đã cấp đúng thẩm quyền; thao tác không lùi được chỉ thực thể gốc làm; chuyển quyền gốc qua hai bước.", { fontSize: 15, color: HEX.muted });
notes(1.0, {
  say: "Chuỗi thẩm quyền bốn vai trò. Phạm vi là mặt nạ bit theo loại văn bằng; kiểm tập con chỉ là một phép AND. Bảng là ví dụ thật của hợp đồng: dòng cuối là trường hợp biên dễ bỏ sót vì 0 nghĩa là vô hạn.",
  stress: "Câu 'đơn vị này có đang được uỷ quyền cấp loại văn bằng này không' trở thành câu hỏi bên xác minh tự tra được.",
  more: "Nói về bất đối xứng: thu hồi dễ hơn cấp, nhưng vai trò đang bị tạm ngưng thì không tự thu hồi được, để kẻ giữ khoá lộ không thu hồi hàng loạt văn bằng thật. Phạm vi chia theo loại văn bằng, chưa theo ngành; đơn vị sâu hơn khoa được quản trị viên phê duyệt trực tiếp.",
  less: "Bỏ bảng, chỉ nói chuỗi bốn vai trò và ba ràng buộc.",
  next: "Còn văn bằng thì được ghi lên chuỗi thế nào mà không lộ người nhận?",
});

slide("NOI_DUNG", "Giải pháp", "Neo theo lô: chuỗi chỉ thấy một gốc Merkle cho cả đợt cấp");
// cây Merkle 4 lá
const lx = MX + 0.1, sp = 1.55, vcY = 4.35, leafY = 3.45, midY = 2.55, rootY = 1.65;
for (let i = 0; i < 4; i++) {
  const x = lx + i * sp;
  d.node(x, vcY, 1.3, 0.62, `VC${i + 1}`, null, { fontSize: 15, fill: C.actor });
  d.node(x, leafY, 1.3, 0.55, `ℓ${i + 1}`, null, { fontSize: 15, line: i === 0 ? HEX.red : undefined, lineW: i === 0 ? 2 : 1 });
  arrow(x + 0.65, vcY, x + 0.65, leafY + 0.55);
}
for (let j = 0; j < 2; j++) {
  const x = lx + 0.775 + j * 3.1;
  d.node(x, midY, 1.3, 0.55, j ? "n34" : "n12", null, { fontSize: 15, line: j ? HEX.red : undefined, lineW: j ? 2 : 1 });
  arrow(lx + j * 3.1 + 0.65, leafY, x + 0.4, midY + 0.55);
  arrow(lx + j * 3.1 + 2.2, leafY, x + 0.9, midY + 0.55);
}
d.node(lx + 2.2, rootY, 1.8, 0.58, "gốc R", null, { fontSize: 16, fill: C.chain, line: C.line });
arrow(lx + 1.425, midY, lx + 2.7, rootY + 0.58);
arrow(lx + 4.525, midY, lx + 3.5, rootY + 0.58);
d.text(MX, 5.2, 6.4, 0.4, "Bằng chứng của VC2: [ℓ1, n34] (viền đỏ), đi theo văn bằng tới ví", { fontSize: 14, color: HEX.red });
// dải bit
d.text(MX, 5.7, 6.4, 0.35, "Dải bit “đã dùng” của đơn vị cấp", { fontSize: 14, bold: true });
const on = [2, 7, 12, 17];
for (let k = 0; k < 22; k++) d.box(MX + 0.05 + k * 0.28, 6.1, 0.25, 0.32, { fill: on.includes(k) ? C.line : HEX.white, line: "94A3B8", lineW: 0.5 });
on.forEach((k, i) => d.text(MX + 0.05 + k * 0.28 - 0.1, 6.45, 0.45, 0.3, `s${i + 1}`, { fontSize: 12, align: "center", color: HEX.muted }));
d.line(7.2, 1.6, 7.2, 6.75, { arrow: false, color: HEX.rule, width: 0.75 });
d.text(7.5, 1.6, 5.25, 5.2, [
  { text: "Trên chuỗi chỉ có", options: { bold: true, breakLine: true } },
  { text: "Gốc R, đơn vị cấp, một loại văn bằng, số lượng, thời điểm, danh sách chỉ số của lô", options: { bullet: true, breakLine: true } },
  { text: "Ba dải bit 131.072 vị trí mỗi đơn vị: đã dùng, thu hồi, tạm ngưng; chỉ số chọn ngẫu nhiên", options: { bullet: true, breakLine: true } },
  { text: "Không có", options: { bold: true, breakLine: true } },
  { text: "Người nhận, nội dung, định danh hay băm của từng văn bằng", options: { bullet: true, breakLine: true } },
  { text: "Một giao dịch cho tới 256 văn bằng; bằng chứng tối đa 8 nút", options: { color: HEX.accent, bold: true } },
], { fontSize: 16, paraSpaceAfter: 8 });
notes(1.25, {
  say: "Đơn vị cấp gom tối đa 256 văn bằng cùng loại thành một cây Merkle và chỉ ghi gốc lên chuỗi, cùng danh sách chỉ số trạng thái của lô. Trạng thái dùng dải bit theo chuẩn W3C. Người học giữ bằng chứng; bên xác minh cần cả văn bằng lẫn bằng chứng mới kiểm được.",
  stress: "Đảo ngược so với neo từng văn bằng: chuỗi không còn là 'máy xác nhận' nội dung. Thí nghiệm C sẽ đo điều này.",
  more: "Giải thích hai byte tiền tố tách miền lá và nút trong, vì sao chỉ số chọn ngẫu nhiên (không lộ thứ tự cấp), và cái giá: danh sách chỉ số công khai nên tập ẩn danh của một văn bằng là lô. Thực thể gốc thu hồi cả lô bằng một giao dịch, lật bit mọi chỉ số nên lá cũ không neo lại được.",
  less: "Chỉ nói cây và hai khối 'có / không có'.",
  next: "Văn bằng được giao tới người học qua đâu?",
});

slide("NOI_DUNG", "Giải pháp", "Hộp thư mù: dịch vụ giữ phong bì mà không biết ai là người nhận");
d.node(MX, 1.75, 3.0, 1.0, "Đơn vị cấp", "trình duyệt", { fontSize: 18, fill: C.actor });
d.node(MX + 4.55, 1.75, 3.0, 1.0, "Dịch vụ", "hộp thư mù", { fontSize: 18, fill: C.svc });
d.node(MX + 9.1, 1.75, 3.0, 1.0, "Ví người học", "trình duyệt", { fontSize: 18, fill: C.actor });
arrow(MX + 3.0, 2.15, MX + 4.55, 2.15);
arrow(MX + 9.1, 2.15, MX + 7.55, 2.15);
arrow(MX + 7.55, 2.45, MX + 9.1, 2.45, { dash: "dash" });
d.text(MX + 3.0, 1.55, 1.55, 0.5, "phong bì + thẻ", { fontSize: 13, align: "center", color: HEX.muted });
d.text(MX + 7.55, 1.55, 1.55, 0.5, "quét, mở", { fontSize: 13, align: "center", color: HEX.muted });
d.text(MX + 7.55, 2.5, 1.55, 0.5, "bản mã", { fontSize: 13, align: "center", color: HEX.muted });
const col = (x, head, items) => d.text(x, 3.15, 3.0, 3.0, [
  { text: head, options: { bold: true, breakLine: true } },
  ...items.map((t, i) => ({ text: t, options: { bullet: true, breakLine: i < items.length - 1 } }))], { fontSize: 15, paraSpaceAfter: 6 });
col(MX, "Niêm phong", ["mã hoá nội dung một lần", "bọc khoá cho người học và chính mình (X25519, HKDF)", "người nhận ghi bằng thẻ mù"]);
col(MX + 4.55, "Chỉ lưu", ["phong bì theo thẻ, không cột người nhận", "băm của bí mật nhận", "đặt hạn xoá 30 ngày sau khi nhận"]);
col(MX + 9.1, "Tự dò", ["tải mọi cặp (khoá tạm, thẻ), tự tính thẻ, so cục bộ", "mở phong bì khớp kèm bí mật nhận", "tự kiểm với chuỗi, cất vào két"]);
d.line(MX, 6.05, W - MX, 6.05, { arrow: false, color: HEX.rule, width: 0.75 });
d.text(MX, 6.15, CW, 0.7, "Trả cả danh sách thẻ là có chủ đích: nếu ví hỏi “thẻ này có phong bì không”, nhịp truy vấn đã lộ ví nào nhận bao nhiêu văn bằng.", { fontSize: 15, color: HEX.muted });
notes(0.75, {
  say: "Văn bằng được mã hoá đầu cuối cho người học và đơn vị cấp. Thay vì ghi địa chỉ người học, phong bì mang một thẻ chỉ hai bên tính được. Ví tự dò hộp thư, rồi mở các phong bì của mình kèm bí mật nhận mà dịch vụ chỉ giữ giá trị băm.",
  stress: "Thiết kế 'mù' phải mù cả ở đường truy vấn, không chỉ ở dữ liệu lưu.",
  more: "Cái giá: mỗi ví phải tính một phép X25519 cho mọi phong bì của toàn hệ thống từ con trỏ lần trước, chưa đo ở quy mô lớn; phong bì chưa nhận hiện chưa có hạn xoá. Không có khoá lưu giữ của trường: mất khoá thì đơn vị cấp cấp lại.",
  less: "Chỉ nói sơ đồ trên và cột giữa.",
  next: "Cuối vòng đời là xác minh.",
});

slide("NOI_DUNG", "Giải pháp", "Bên xác minh tự kết luận trong trình duyệt, theo ba nhóm phép kiểm");
d.node(MX, 2.95, 2.5, 1.2, "Bản trình bày", "liên kết có hạn hoặc mã QR", { fontSize: 17, fill: C.actor });
const groups = [
  ["Toàn vẹn", "cục bộ: chữ ký, bằng chứng Merkle", "sửa nội dung"],
  ["Đơn vị cấp", "hỏi chuỗi: gốc R do đúng đơn vị neo, đúng loại", "mạo danh"],
  ["Hiệu lực", "hỏi chuỗi: bit thu hồi, tạm ngưng; thời hạn; đúng người", "đã thu hồi, hết hạn"],
];
groups.forEach(([g, c, f], i) => {
  const y = 1.6 + i * 1.45;
  d.node(MX + 3.3, y, 4.6, 1.15, g, c, { fontSize: 17, subSize: 14 });
  arrow(MX + 2.5, 3.55, MX + 3.3, y + 0.58);
  arrow(MX + 7.9, y + 0.58, MX + 8.65, 3.55);
  d.text(MX + 3.3, y + 1.15, 4.6, 0.3, `hỏng → ${f}`, { fontSize: 13, color: HEX.red, align: "right" });
});
d.node(MX + 8.65, 2.75, 3.45, 1.6, "Kết luận", "hợp lệ · không hợp lệ (nêu nhóm hỏng) · chưa xác minh được", { fontSize: 18, subSize: 14, fill: C.chain });
d.text(MX, 6.05, CW, 0.8, [
  { text: "Chuỗi không trả lời thì không bao giờ tính là đạt. ", options: { bold: true } },
  { text: "Bộ xác minh tải nguyên dải bit của đơn vị và chỉ gửi gốc R, nên nút đầy đủ không biết văn bằng nào đang được kiểm. Báo cáo của máy chủ chỉ để tham khảo, mặc định tắt." },
], { fontSize: 15 });
notes(1.0, {
  say: "Bộ xác minh chạy trên máy bên xác minh, chỉ cần nút đầy đủ của chuỗi. Ba nhóm phép kiểm cho biết văn bằng hỏng vì sao: sửa nội dung, mạo danh, hay đã bị thu hồi.",
  stress: "Không trả lời thì không đạt; đọc cả dải bit nên không lộ văn bằng đang kiểm; máy chủ chỉ tham khảo.",
  more: "Phép 'đơn vị còn được tin cậy' chỉ để tham khảo: thu hồi một đơn vị không làm mất hiệu lực văn bằng thật đã cấp đúng thẩm quyền. Bản trình bày chưa gắn với bên xác minh nên liên kết bị chuyển tiếp vẫn cho kết luận hợp lệ (nêu ở hạn chế).",
  less: "Chỉ nói ba nhóm và câu in đậm.",
  next: "Hệ thống chạy thật trông như thế nào.",
});

// ======================================================================= GIAO DIỆN
// Ảnh giao diện chụp trên hệ thống thật, cắt bằng tools/crop_ui.py.
d.section("Giao diện");
const framed = (f, x, y, w, h, alt) => { d.image(A(f), x, y, w, h, alt); d.box(x, y, w, h, { line: HEX.rule, lineW: 0.75 }); };
slide("NOI_DUNG", "Giao diện", "Mỗi vai trò chỉ thấy thao tác mình được phép, và tự ký trên chuỗi");
framed("issuer.png", MX, 1.5, 5.9, 4.89, "Biểu mẫu cấp lô của đơn vị cấp");
d.text(MX, 6.45, 5.9, 0.4, "Đơn vị cấp: một loại văn bằng, tối đa 256 người nhận, một lần ký", small);
framed("admin.png", 6.85, 1.5, 5.9, 3.07, "Bảng đơn vị cấp của quản trị viên");
d.text(6.85, 4.63, 5.9, 0.4, "Quản trị viên: cột “Trên chuỗi” đọc thẳng từ hợp đồng", small);
d.text(6.85, 5.2, 5.9, 1.65, "Không có ô “dán mã giao dịch”: ví trong trình duyệt ký và gửi, dịch vụ chỉ ghi chỉ mục sau khi đối chiếu giao dịch với chuỗi.", { fontSize: 16 });
notes(1.0, {
  say: "Ảnh chụp trên hệ thống đang chạy, nối mạng thử nghiệm Movement. Bên trái: đơn vị cấp lập một lô; bên phải: quản trị viên xem đơn vị cấp, trạng thái đọc thẳng từ hợp đồng.",
  stress: "Người thực hiện thao tác là người ký; dịch vụ không giữ khoá nào.",
  more: "Nếu có máy, mở trang công khai để chạy luồng thật (cần mạng; nút đầy đủ công khai có giới hạn tần suất).",
  less: "Chỉ chỉ vào ảnh bên trái.",
  next: "Ở đầu bên kia, người học và nhà tuyển dụng thấy gì.",
});

slide("NOI_DUNG", "Giao diện", "Người học giữ văn bằng trong két; nhà tuyển dụng thấy kết luận và lý do");
framed("vault.png", MX, 1.5, 5.9, 3.75, "Két văn bằng của người học");
d.text(MX, 5.35, 5.9, 0.95, "Người học: văn bằng đọc từ két trên máy, trạng thái hỏi thẳng chuỗi; chia sẻ bằng liên kết có hạn hoặc mã QR", small);
framed("verify-ok.png", 6.85, 1.5, 3.45, 2.86, "Báo cáo xác minh hợp lệ");
d.text(10.5, 1.55, 2.25, 2.8, "Hợp lệ: kết luận trên đầu, rồi ba nhóm phép kiểm", { fontSize: 15, color: HEX.muted });
framed("verify-revoked-top.png", 6.85, 4.6, 5.9, 0.81, "Kết luận văn bằng đã bị thu hồi");
d.text(6.85, 5.5, 5.9, 0.9, "Văn bằng đã bị thu hồi: chữ ký vẫn đúng, chỉ phép “chưa bị thu hồi” hỏng", small);
notes(1.0, {
  say: "Người học mở két, chọn văn bằng, tạo liên kết hoặc mã QR. Nhà tuyển dụng mở liên kết hay quét mã, không cần tài khoản; trình duyệt tự xác minh và hiện kết luận cùng nhóm phép kiểm.",
  stress: "Với văn bằng bị thu hồi, chữ ký vẫn hợp lệ về toán học; chỉ trạng thái trên chuỗi khác. Đây là lý do cần cả ba nhóm.",
  more: "Kể tình huống nút đầy đủ không trả lời: các phép cần chuỗi hiện 'không kiểm được', kết luận là chưa xác minh được (ảnh ở phụ lục báo cáo).",
  less: "Chỉ chỉ hai ảnh và đọc chú thích.",
  next: "Hệ thống chạy được; câu hỏi tiếp theo là nó có đúng và có đắt không.",
});

// ======================================================================= THỰC NGHIỆM
d.section("Thực nghiệm");
slide("NOI_DUNG", "Thực nghiệm", "13 lớp giả mạo bị từ chối đúng nhóm; mỗi rào chắn có phép kiểm riêng");
d.table(MX, 1.6, [4.0, 2.4, 5.7], [
  ["Phép kiểm", "Kết quả", "Ý nghĩa"],
  ["Ma trận giả mạo bộ xác minh", `${M.HTOTAL} / ${M.HTOTAL}`, `13 lớp giả mạo, 2 lớp đối chứng × ${M.HREPS} biến thể; bị bắt ở đúng nhóm`],
  ["Kiểm thử hợp đồng Move", `${M.MOVEN} / ${M.MOVEN}`, `${M.MOVEVIOL} phép dựng hành vi vi phạm, đúng mã lỗi`],
  ["Đột biến: hợp đồng · dịch vụ · giao diện", `${M.MUTMOVE} · ${M.MUTGO} · ${M.MUTUI}`, "Gỡ một rào chắn thì có phép chuyển sang thất bại; mẫu sống sót là đột biến tương đương"],
  ["Đối chiếu giao dịch với chuỗi", M.GOTXB.replace("/", " / "), "Đúng hàm, người gửi, tham số; hỏi lại trạng thái hiện tại"],
  ["Luồng nghiệp vụ trên mạng thử nghiệm", `${M.LvFlowBiz} / ${M.LvFlowBiz}`, `Mỗi vai trò, mỗi nhánh từ chối, giao dịch thật; thêm ${M.LvFlowHarness} phép kiểm khung`],
  ["Quản trị theo lô trên mạng thử nghiệm", `${M.LvNewPass} / ${M.LvNewN}`, "Gia hạn; chỉ gốc thu hồi lô và DID; tạm ngưng cả lô"],
  ["Giao diện công khai", `${M.LvUiN} / ${M.LvUiRuns} lượt`, "Hợp lệ, đã thu hồi, nút bị chặn: kết luận đúng mọi lượt"],
], { fontSize: 15, rowH: 0.56, heights: [0.48], inner: true, align: ["left", "center", "left"] });
d.text(MX, 6.1, CW, 0.75, [
  { text: "Hai lớp khó nhất: ", options: { bold: true } },
  { text: "sửa điểm rồi tự ký lại (chỉ bị bắt ở bằng chứng Merkle) và mạo danh đơn vị cấp bằng khoá tự sinh (chỉ bị bắt khi hỏi chuỗi gốc do ai neo), đúng dạng tấn công đã làm được trên Blockcerts." },
], { fontSize: 15 });
notes(1.25, {
  say: "Tính đúng kiểm theo hai tầng. Trong môi trường cách ly: ma trận giả mạo trên bộ xác minh với một bản giả của chuỗi, kiểm thử hợp đồng, và kiểm thử đột biến ở cả ba lớp. Trên mạng thử nghiệm: luồng nghiệp vụ bằng giao dịch thật, chức năng quản trị theo lô, và giao diện công khai.",
  stress: "Một phép kiểm luôn xanh không cho biết gì; đột biến trả lời câu hỏi đó.",
  more: `9.000 biến thể là phủ các lớp tấn công đã định nghĩa, không phải mẫu thống kê về tỉ lệ phát hiện; mô hình đe doạ do chính nghiên cứu định nghĩa, chưa kiểm thử xâm nhập độc lập. Ngoài ra có ${M.LvFlowObs} hành vi chỉ ghi nhận.`,
  less: "Chỉ đọc dòng đầu, dòng đột biến và dòng luồng nghiệp vụ.",
  next: "Chuyển sang câu hỏi quyền riêng tư: chuỗi có lộ gì không.",
});

slide("NOI_DUNG", "Thực nghiệm", "Định danh và băm từng văn bằng trên chuỗi lộ nội dung; gốc lô thì không");
const or = D.oracle;
d.table(MX, 1.6, [4.9, 2.4, 2.2, 2.6], [
  ["Thứ có trên chuỗi", "Kẻ tấn công", "Số lần thử", "Thời gian (ms)"],
  ...or.slice(1).map((r) => [r[0].replace("Neo từng văn bằng: băm công khai", "Neo từng văn bằng (định danh + băm)"),
    { text: r[1], color: r[1].startsWith("khôi") ? HEX.red : HEX.accent, bold: true }, r[2], r[3]]),
], { fontSize: 17, rowH: 0.55, heights: [0.5], inner: true, align: ["left", "center", "right", "right"] });
d.text(MX, 5.0, CW, 1.8, [
  { text: `Kẻ tấn công biết mẫu và định danh văn bằng, dò xếp loại, năm tốt nghiệp, điểm (${M.BSPACE} tổ hợp). `, options: {} },
  { text: "Ngoại lệ: ", options: { bold: true } },
  { text: "lô một văn bằng (gồm mọi lần cấp lại) có gốc bằng chính lá; vì định danh không lên chuỗi, chỉ ai đã biết định danh mới dò được. Khắc phục: lá đệm ngẫu nhiên, không đổi hợp đồng.", options: { breakLine: true } },
  { text: "Kết quả không áp dụng cho bên nắm CSDL dịch vụ: chỉ mục lưu sẵn định danh và băm.", options: { color: HEX.muted } },
], { fontSize: 16, paraSpaceAfter: 6 });
notes(1.0, {
  say: "Thí nghiệm C dựng một tấn công dò thật. Với cách neo từng văn bằng, bản ghi trên chuỗi có sẵn định danh cạnh giá trị băm, nên kẻ biết mẫu khôi phục đúng cả ba thuộc tính dưới một giây. Với gốc của lô từ hai văn bằng trở lên, thử hết không gian vẫn thất bại, vì thiếu các nút anh em.",
  stress: "Khác biệt là định tính, không phải mức độ. Định danh UUID ngẫu nhiên đóng vai trò muối khi còn kín, nhưng cấu trúc lô bảo vệ mà không phụ thuộc vào điều đó.",
  more: "Hướng dẫn EDPB 02/2025 coi băm không muối của dữ liệu cá nhân là nhìn chung không đủ. Ở tầng dịch vụ, chỉ mục còn lưu băm từng văn bằng, nên ai chiếm CSDL không cần dò.",
  less: "Chỉ so dòng đầu và dòng N=2.",
  next: "Quyền riêng tư phía đọc có làm chậm xác minh không?",
});

slide("NOI_DUNG", "Thực nghiệm", "Xác minh giữ kín văn bằng đang kiểm và không chậm đi khi số văn bằng tăng");
const vcIn = { 64: M.LvVerVcd, 256: M.LvVerVce };
const kLab = D.verifyBitstring.map((p) => (vcIn[p.x] ? `${p.x} (${vcIn[p.x]})` : String(p.x)));
d.chart("line", [
  { name: "Trung vị đo, gồm khoảng nghỉ của bộ đo", labels: kLab, values: D.verifyBitstring.map((p) => +p.y.toFixed(2)) },
  { name: "Đã trừ khoảng nghỉ (cận dưới)", labels: kLab, values: D.verifyNet.map((p) => +p.y.toFixed(2)) },
], MX, 1.55, 7.8, 5.2, { colors: [HEX.accent, "94A3B8"], opt: {
  lineSize: 2.5, lineDataSymbol: "circle", lineDataSymbolSize: 8, showValue: false,
  showCatAxisTitle: true, catAxisTitle: "Kích thước lô k (số văn bằng trong bản trình bày)", showValAxisTitle: true, valAxisTitle: "Giây",
  valAxisMinVal: 0, valAxisMaxVal: 5, valAxisMajorUnit: 1, valAxisLabelFormatCode: "0" } });
d.text(8.8, 1.6, 3.95, 5.25, [
  { text: `${M.LvVerMinAll}–${M.LvVerMaxAll} s`, options: { bold: true, fontSize: 22, color: HEX.accent, breakLine: true } },
  { text: `trên nút đầy đủ công khai, ${M.LvVerRounds} lượt mỗi điểm; ${M.LvVerViews} lời gọi mỗi lần dù bản trình bày có 1 hay ${M.LvVerVce} văn bằng`, options: { breakLine: true } },
  { text: "Giao diện công khai", options: { bold: true, breakLine: true } },
  { text: `lần đầu ${M.LvUiVer} s, tải lại ${M.LvUiWarm} s (${M.LvUiRuns} lượt)`, options: { breakLine: true } },
  { text: `chặn nút đầy đủ: “chưa xác minh được” sau ${M.LvUiDown} s, không bao giờ là hợp lệ`, options: { breakLine: true } },
  { text: "Không đặt ngưỡng trước cho chỉ số này; mốc so sánh là thủ tục đối chiếu tính bằng ngày", options: { color: HEX.muted, fontSize: 14 } },
], { fontSize: 16, paraSpaceAfter: 9 });
notes(1.0, {
  say: `Thí nghiệm B đo trên hợp đồng đang chạy. Bộ xác minh tải cả ba dải bit một lần và hỏi gốc cùng danh sách chỉ số của lô, nên luôn là ${M.LvVerViews} lời gọi; đường gần như phẳng theo k.`,
  stress: "Tính chất riêng tư không phải trả bằng thời gian: thời gian không tăng theo số văn bằng.",
  more: `Con số đã trừ khoảng nghỉ (${M.LvVerNetMinAll}–${M.LvVerNetMaxAll} s) là cận dưới; bộ đo chèn khoảng nghỉ để không chạm hạn mức của nút công khai. Điểm k = 1 chậm nhất có thể do khởi động lạnh kết nối, chưa kiểm.`,
  less: "Chỉ đọc con số bên phải và dòng chặn nút đầy đủ.",
  next: "Còn chi phí ghi lên chuỗi thì sao?",
});

slide("NOI_DUNG", "Thực nghiệm", `Neo theo lô rẻ hơn neo từng văn bằng khoảng ${M.LvRatioMeas} lần`);
const cost = D.cost.filter((r) => r[1].startsWith("đo") && !r[0].includes("lô đầu tiên"));
const costLab = cost.map((r) => r[0].replace(/Neo từng văn bằng \(k=1\).*/, "Neo lẻ (k = 1)").replace(/Neo lô, k=(\d+)/, "Lô k = $1"));
const costVal = cost.map((r) => +r[2].replace(/\./g, ""));
d.chart("bar", [{ name: "Gas mỗi văn bằng (trung vị đo)", labels: costLab, values: costVal }],
  MX, 1.55, 7.2, 5.2, { legend: false, colors: [HEX.accent], opt: {
    barDir: "col", showValue: true, dataLabelPosition: "outEnd", dataLabelFormatCode: "#,##0", barGapWidthPct: 70,
    showValAxisTitle: true, valAxisTitle: "Gas mỗi văn bằng (trung vị đo)", valAxisMinVal: 0, valAxisLabelFormatCode: "#,##0" } });
d.text(8.2, 1.6, 4.55, 5.25, [
  { text: `Lô 256: ${M.LvPere} gas mỗi văn bằng`, options: { bold: true, fontSize: 20, color: HEX.accent, breakLine: true } },
  { text: `neo lẻ trên đơn vị đã có dải bit: ${M.LvSingle} gas`, options: { breakLine: true } },
  { text: `Mô hình gas (${M.LvRegN} giao dịch neo, R² = ${M.LvTotRsq})`, options: { bold: true, breakLine: true } },
  { text: `gas ≈ ${M.LvTotA} + ${M.LvTotK}·k + ${M.LvTotC}·c + ${M.LvTotF}·f`, options: { breakLine: true } },
  { text: "c: số khối dải bit mới; f: lô đầu tiên của đơn vị. Mở một khối mới đắt gần gấp mười tám lần thêm một văn bằng.", options: { fontSize: 14, color: HEX.muted, breakLine: true } },
  { text: `Một đợt ${M.LvCohort} người`, options: { bold: true, breakLine: true } },
  { text: `${M.LvCohortBatches} giao dịch, không quá khoảng ${M.LvCohortBatchMove} MOVE; neo lẻ cần ${M.LvCohort} giao dịch, khoảng ${M.LvCohortSingleMove} MOVE`, options: {} },
], { fontSize: 16, paraSpaceAfter: 7 });
notes(1.0, {
  say: `Thí nghiệm E dùng ${M.LvTxN} giao dịch thật của ${M.LvRoundsAll} lượt chạy trọn vòng đời. Gas mỗi văn bằng giảm mạnh khi lô lớn: neo lẻ ${M.LvSingle} gas, lô 256 chỉ ${M.LvPere} gas, rẻ hơn khoảng ${M.LvRatioMeas} lần.`,
  stress: "Phần đắt là phí lưu trữ khi tạo khối dải bit mới, do chỉ số chọn ngẫu nhiên; đó là cái giá đo được của việc không lộ thứ tự cấp.",
  more: `Theo mô hình, lô 256 không quá khoảng ${M.LvWcPere} gas mỗi văn bằng ngay cả khi dải bit còn trống (ngoại suy). MOVE là đồng tiền gốc của mạng; trên mạng thử nghiệm không có giá, nên khoá luận không quy ra tiền.`,
  less: "Chỉ đọc cột lô 256 và câu một đợt 5.000 người.",
  next: "Từ góc người dùng: phát hành và các thao tác ghi mất bao lâu.",
});

slide("NOI_DUNG", "Thực nghiệm", `Phát hành một lô 256 văn bằng mất ${M.LvIsse} s, từ dựng lô tới ghi xong chỉ mục`);
d.table(MX, 1.6, [0.9, 1.45, 1.25, 1.45, 1.3, 1.45], [
  ["k", "Dựng lô", "Neo", "Chỉ mục", "Tổng", "Hộp thư"],
  ...D.e2e.slice(1).map((r) => [r[0], r[1], r[2], r[3], { text: r[4], bold: true }, r[5]]),
], { fontSize: 16, rowH: 0.55, heights: [0.5], inner: true, align: ["center", "right", "right", "right", "right", "right"] });
d.text(MX, 5.0, 7.8, 1.9, "Trung vị theo ms, 10 lượt. Dựng lô: ký, dựng cây, niêm phong trong trình duyệt. Neo: từ lúc ký tới khi chuỗi xác nhận. Hộp thư: tới khi ví người học thấy phong bì đầu tiên.", { fontSize: 14, color: HEX.muted });
const tx = (name) => (D.txGas.find((r) => r[0].startsWith(name)) || [])[2];
d.line(8.45, 1.6, 8.45, 6.6, { arrow: false, color: HEX.rule, width: 0.75 });
d.text(8.75, 1.6, 4.0, 5.25, [
  { text: "Mọi thao tác ghi", options: { bold: true, breakLine: true } },
  { text: `trung vị ${M.LvLatP} s từ lúc ví chuẩn bị tới khi chuỗi xác nhận`, options: { breakLine: true } },
  { text: "Gas các giao dịch quản trị", options: { bold: true, breakLine: true } },
  { text: `Thu hồi cả lô: ${M.LvRootRev}`, options: { bullet: true, breakLine: true } },
  { text: `Gia hạn đơn vị cấp: ${M.LvRenew}`, options: { bullet: true, breakLine: true } },
  { text: `Cấp lại một văn bằng: ${M.LvReissue}`, options: { bullet: true, breakLine: true } },
  { text: `Tạm ngưng lô 64 chỉ số: ${tx("Tạm ngưng lô 64")}`, options: { bullet: true, breakLine: true } },
  { text: "Với lô lớn, phần lớn thời gian nằm ở dịch vụ: tối ưu nên bắt đầu từ đó", options: { color: HEX.accent } },
], { fontSize: 16, paraSpaceAfter: 7 });
notes(0.75, {
  say: `Phát hành một văn bằng mất ${M.LvIssa} giây, một lô 256 văn bằng ${M.LvIsse} giây. Lô nhỏ thì giao dịch neo chiếm phần lớn; lô 256 thì phần lớn là bước dịch vụ kiểm và ghi chỉ mục.`,
  stress: "Người dùng chờ khoảng một tới hai giây cho mọi thao tác ghi.",
  more: `Với lô 64 và 256, thời gian tới khi ví thấy phong bì phân tán lớn giữa các người học (trung vị ${M.LvInbd} và ${M.LvInbe} ms), chưa tách được nguyên nhân; ghi nhận như yếu tố chưa kiểm soát.`,
  less: "Chỉ đọc cột Tổng và dòng 'mọi thao tác ghi'.",
  next: "Tổng hợp lại so với mục tiêu ban đầu.",
});

// ======================================================================= KẾT LUẬN
d.section("Kết luận");
slide("NOI_DUNG", "Kết luận", "Ba mục tiêu đạt ở mức kiểm chứng khái niệm");
d.table(MX, 1.6, [3.0, 6.0, 3.1], [
  ["Mục tiêu", "Bằng chứng", "Mức độ"],
  ["1. Kiến trúc trọn vòng đời", "Vòng đời đầy đủ trên mạng thử nghiệm; chuỗi không chứa người nhận; tấn công dò thất bại với lô từ hai văn bằng", "Đạt ở tầng chuỗi; tầng dịch vụ còn lộ siêu dữ liệu"],
  ["2. Khung quản trị niềm tin", "Phạm vi, thời hạn, uỷ quyền hai cấp, thu hồi trong hợp đồng; mỗi rào chắn có phép kiểm làm nó thất bại", { text: "Đạt", color: HEX.accent, bold: true }],
  ["3. Hiện thực, đánh giá", `${M.LvFlowPass} phép kiểm luồng trên hệ thống thật; chi phí, độ trễ đo ${M.LvRoundsAll} lượt, báo trung vị kèm độ phân tán`, "Đạt; chưa đánh giá với người dùng thật"],
], { fontSize: 16, rowH: 1.0, heights: [0.5], inner: true });
d.text(MX, 5.2, CW, 1.65, [
  { text: "Điểm mới: ", options: { bold: true, color: HEX.accent } },
  { text: "không phải một nguyên thuỷ mật mã mới, mà là cách ghép để trả lời cùng lúc ba câu hỏi: nội dung có bị sửa không, đơn vị có thẩm quyền không, và hạ tầng công khai có biết ai nhận văn bằng nào không." },
], { fontSize: 17 });
notes(1.0, {
  say: "Đối chiếu với tiêu chí đặt từ đầu. Mục tiêu một đạt ở tầng chuỗi; ở tầng dịch vụ còn lộ siêu dữ liệu. Mục tiêu hai đạt. Mục tiêu ba đạt ở mức kiểm chứng khái niệm.",
  stress: "Đóng góp nằm ở cách ghép: thẩm quyền kiểm chứng được cộng với lớp neo không biết người nhận.",
  more: "Truy vấn uỷ quyền là phần mà giao thức sổ đăng ký tin cậy của Trust over IP (TRQP 2.0) còn để cho phiên bản sau. Khoảng trống G2–G5 xử lý; G6 (nghiên cứu với người dùng) còn để ngỏ.",
  less: "Chỉ đọc cột mức độ.",
  next: "Những gì chưa làm được.",
});

slide("NOI_DUNG", "Kết luận", "Hạn chế, sắp theo mức ảnh hưởng tới luận điểm chính");
d.table(MX, 1.6, [4.7, 7.4], [
  ["Hạn chế", "Hệ quả và hướng xử lý"],
  ["Ba điểm còn phải tin: nút đầy đủ, khoá gốc, nơi phục vụ mã giao diện", "Bị chiếm thì kết luận sai → đối chiếu nhiều nút, ví đa chữ ký cho gốc, giảm tin vào nơi phục vụ"],
  ["Tên đơn vị cấp chưa được xác nhận trên chuỗi", "Kiểm được “đơn vị được uỷ quyền”, chưa kiểm được “đơn vị nào” → thêm tên, mã cơ sở vào chứng thư phê duyệt"],
  ["Lô một văn bằng; tập ẩn danh là lô", "Ai biết định danh thì dò được → lá đệm ngẫu nhiên, không đổi hợp đồng"],
  ["Siêu dữ liệu ở tầng dịch vụ", "Chỉ mục còn băm từng văn bằng; phong bì chưa nhận chưa có hạn xoá → xoá sau khi nhận"],
  ["Bản trình bày chưa gắn bên xác minh", "Liên kết bị chuyển tiếp vẫn hợp lệ → thách thức dùng một lần (OID4VP)"],
  ["Chưa tích hợp CSDL quốc gia, chưa có người dùng thật", "Vai trò “lớp bổ trợ” mới ở mức kiến trúc; khả dụng chưa đo"],
], { fontSize: 15, rowH: 0.7, heights: [0.48], inner: true });
notes(1.0, {
  say: "Các hạn chế sắp theo mức ảnh hưởng tới luận điểm. Lớn nhất là ba điểm còn phải tin: kết luận của bên xác minh chỉ đứng vững khi nút đầy đủ, khoá gốc và nơi phục vụ mã giao diện không bị chiếm.",
  stress: "Các hạn chế ảnh hưởng tới quyền riêng tư ở tầng dịch vụ, tính sẵn sàng hoặc phạm vi chứng minh; chúng được nêu thẳng, không ẩn đi.",
  more: "Thêm: mỗi đơn vị cấp ký bằng một khoá; DID chưa xoay khoá được; mức tuân thủ chuẩn mới ở mô hình dữ liệu; chi phí quét hộp thư tăng theo tổng số phong bì; phạm vi thẩm quyền theo loại văn bằng, chưa theo ngành.",
  less: "Đọc ba dòng đầu.",
  next: "Hướng phát triển gắn với hạ tầng Việt Nam.",
});

slide("NOI_DUNG", "Kết luận", "Hướng phát triển: bổ trợ, không thay thế, hạ tầng văn bằng quốc gia");
d.node(MX, 1.65, 3.6, 1.0, "CSDL văn bằng quốc gia", "HEMIS, VNeID: nguồn thẩm quyền", { fontSize: 17, fill: C.svc });
d.node(MX + 4.65, 1.65, 3.0, 1.0, "Bộ chuyển đổi", "đợt tốt nghiệp → lô VC 2.0", { fontSize: 17 });
d.node(MX + 8.7, 1.65, 3.4, 1.0, "Lớp neo cắm được", "Movement, NDAChain, VBSN", { fontSize: 17, fill: C.chain });
arrow(MX + 3.6, 2.15, MX + 4.65, 2.15);
arrow(MX + 7.65, 2.15, MX + 8.7, 2.15);
const fut = [
  ["Ngắn hạn", ["xác nhận tên đơn vị cấp", "lá đệm cho lô một văn bằng", "gắn bản trình bày với bên xác minh", "đánh giá với người học, nhà tuyển dụng"]],
  ["Hợp đồng", ["xét đơn vị cấp theo thời điểm neo", "tạm ngưng, mở lại cả gốc", "đa chữ ký cho gốc, ký ngưỡng cho đơn vị cấp"]],
  ["Dài hạn", ["mã hồ sơ học tập chỉ trong nội dung mã hoá", "giữ VC 2.0, Bitstring Status List", "gắn khoá ký với chứng thư chữ ký số"]],
];
fut.forEach(([h, items], i) => {
  const x = MX + i * 4.1;
  if (i > 0) d.line(x - 0.2, 3.05, x - 0.2, 5.75, { arrow: false, color: HEX.rule, width: 0.75 });
  d.text(x, 3.0, 3.85, 0.45, h, { bold: true, fontSize: 18 });
  d.bullets(x, 3.5, 3.85, 2.4, items, { fontSize: 15, gap: 5 });
});
d.text(MX, 6.05, CW, 0.8, "Nguyên tắc: hạ tầng nhà nước giữ thẩm quyền; lớp mật mã làm cho quyết định đó kiểm chứng được mà không để lại dấu vết ai đang được kiểm.", { fontSize: 16, color: HEX.accent, bold: true });
notes(0.75, {
  say: "Ba nhóm hướng: các sửa đổi ngắn hạn trong tầm tay hệ thống; các thay đổi hợp đồng đã thiết kế nhưng chưa hiện thực; và dài hạn là đặt VNU-Trust thành lớp xác minh bổ trợ cho CSDL văn bằng quốc gia.",
  stress: "Hướng dài hạn phụ thuộc điều kiện ngoài khoá luận (chưa có API công khai được xác minh).",
  more: "Văn bằng trong ví là bằng chứng kỹ thuật, không thay bản gốc hay thông tin trích xuất từ CSDL quốc gia (TT 10/2026). Chuyển sang chuỗi cấp phép như NDAChain dễ được công nhận pháp lý, nhưng niềm tin vào lớp neo quay về các bên vận hành nút.",
  less: "Chỉ đọc câu nguyên tắc cuối.",
  next: "Kết thúc và cảm ơn.",
});

slide("KET_THUC", "Kết luận", "Em xin cảm ơn hội đồng và thầy hướng dẫn");
d.text(MX, 4.3, CW, 1.0, "Bên xác minh tự kiểm được nội dung và thẩm quyền, còn chuỗi không biết ai nhận văn bằng nào", { fontSize: 20, align: "center", color: HEX.muted });
notes(0.25, {
  say: "Nhắc lại câu tóm tắt và cảm ơn. Sẵn sàng nhận câu hỏi.",
  stress: "Câu tóm tắt.",
  more: "Mời hội đồng xem trực tiếp hệ thống nếu có mạng.",
  less: "Chỉ cảm ơn.",
  next: "Các slide dự phòng chỉ mở khi được hỏi.",
});

// ======================================================================= DỰ PHÒNG
d.section("Dự phòng");
slide("NOI_DUNG", "Dự phòng", "Dự phòng: vì sao cần blockchain, và vì sao chuỗi công khai");
d.table(MX, 1.6, [3.6, 8.5], [
  ["Phương án", "Thiếu gì"],
  ["Trường ký, công khai khoá trên web", "Phải lấy khoá từ nơi cấp; không có thu hồi; không gì ràng buộc khoá với tổ chức có thẩm quyền"],
  ["Sổ ghi chỉ-thêm (kiểu Certificate Transparency)", "Ghi nhận cái đã công bố, nhưng không từ chối được thao tác sai ngay lúc xảy ra"],
  ["Hợp đồng thông minh", "Đơn vị không có thẩm quyền thất bại ngay khi gọi hàm cấp; ai cũng đọc được"],
], { fontSize: 16, rowH: 0.85, heights: [0.5], inner: true });
d.text(MX, 5.0, CW, 1.7, "Lập luận này biện minh cho một môi trường thi hành quy tắc, chưa biện minh cho chuỗi công khai; chuỗi liên minh như NDAChain cũng đáp ứng. Bản thử dùng mạng công khai vì chỉ ở đó mới kiểm được tính chất “xác minh không cần xin phép”.", { fontSize: 17 });
notes(0, { say: "Dùng khi hội đồng hỏi 'có cần blockchain không'.", stress: "Câu cuối: không khuyến nghị mạng công khai cho vận hành thật.", more: "-", less: "-", next: "Quay lại slide đang thảo luận." });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: chi phí mật mã phía người dùng nhỏ hơn ngưỡng đặt ra");
const cr = D.crypto;
d.table(MX, 1.6, [7.4, 1.6, 2.2, 0.9], [
  ["Thao tác (20 lượt, trung vị theo ms)", "p50", "min–max", "CV"],
  ...cr.filter((r, i) => [1, 2, 3, 5, 6, 7].includes(i)).map((r) => [r[0], r[1], r[2], r[4]]),
], { fontSize: 16, rowH: 0.55, heights: [0.5], inner: true, align: ["left", "right", "right", "right"] });
d.text(MX, 5.6, CW, 1.1, `Mở ví chậm nhất (${M.APBKDF} ms) gần như toàn bộ là 600.000 vòng PBKDF2 có chủ đích; niêm phong cả lô 256 văn bằng khoảng một giây phía đơn vị cấp.`, { fontSize: 16 });
notes(0, { say: "Dùng khi hỏi về hiệu năng phía trình duyệt hoặc vì sao 600.000 vòng.", stress: "Khuyến nghị OWASP; đánh đổi có chủ đích.", more: "-", less: "-", next: "Quay lại." });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: mất khoá, lộ khoá được xử lý ra sao");
d.table(MX, 1.6, [2.6, 9.5], [
  ["Tình huống", "Xử lý"],
  ["Lộ khoá người học", "Tự tạm ngưng định danh; nếu kẻ trộm mở lại trước, quản trị viên tạm ngưng đè lên và chỉ quản trị viên mở được"],
  ["Lộ khoá đơn vị cấp", "Quản trị viên tạm ngưng vai trò (khi đó khoá lộ không tự thu hồi được) và tạm ngưng cả lô nghi vấn; thực thể gốc thu hồi cả lô bằng một giao dịch"],
  ["Mất máy", "Khôi phục ví bằng 12 từ, két bằng tệp sao lưu mã hoá"],
  ["Mất hết khoá", "Ví mới; đơn vị cấp (người nhận thứ hai của phong bì) cấp lại bằng một giao dịch nguyên tử"],
  ["Cả hai bên mất khoá", "Không khôi phục được nội dung: cái giá có chủ đích của việc không có khoá lưu giữ của trường"],
], { fontSize: 16, rowH: 0.8, heights: [0.5], inner: true });
d.text(MX, 6.25, CW, 0.6, "Xoay khoá DID chưa hiện thực: lộ khoá thì chuyển sang định danh mới", { fontSize: 15, color: HEX.muted });
notes(0, { say: "Dùng khi hỏi về gánh nặng giữ khoá của người học hoặc lộ khoá đơn vị cấp.", stress: "Không có khoá lưu giữ là lựa chọn có chủ đích; thao tác không lùi được chỉ thực thể gốc làm.", more: "-", less: "-", next: "Quay lại." });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: kết quả đo cho phép và không cho phép kết luận gì");
d.text(MX, 1.6, 5.9, 5.1, [
  { text: "Cho phép kết luận", options: { bold: true, color: HEX.accent, breakLine: true } },
  { text: "Quy tắc phân quyền không bị vi phạm trong các kịch bản đã kiểm", options: { bullet: true, breakLine: true } },
  { text: "13 lớp giả mạo định nghĩa trước bị từ chối đúng nhóm", options: { bullet: true, breakLine: true } },
  { text: "Kẻ chỉ đọc chuỗi không khôi phục được thuộc tính văn bằng với lô từ hai văn bằng", options: { bullet: true, breakLine: true } },
  { text: "Chi phí gas và độ trễ ở mức chấp nhận được trên mạng thử nghiệm", options: { bullet: true } },
], { fontSize: 17, paraSpaceAfter: 8 });
d.line(6.65, 1.65, 6.65, 6.5, { arrow: false, color: HEX.rule, width: 0.75 });
d.text(6.95, 1.6, 5.8, 5.1, [
  { text: "Chưa cho phép kết luận", options: { bold: true, color: HEX.red, breakLine: true } },
  { text: "Mức an toàn tuyệt đối: mô hình đe doạ do chính nghiên cứu định nghĩa, chưa kiểm thử xâm nhập độc lập", options: { bullet: true, breakLine: true } },
  { text: "Tính khả dụng, mức chấp nhận của người dùng", options: { bullet: true, breakLine: true } },
  { text: "Chi phí vận hành thật bằng tiền trên mạng chính", options: { bullet: true, breakLine: true } },
  { text: "Hành vi ở quy mô triển khai thật", options: { bullet: true } },
], { fontSize: 17, paraSpaceAfter: 8 });
notes(0, { say: "Dùng khi hỏi về độ tin cậy của đánh giá.", stress: "Kiểm thử là bằng chứng có phạm vi hữu hạn, không phải chứng minh hình thức.", more: "-", less: "-", next: "Quay lại." });

// ======================================================================= ghi
(async () => {
  const file = path.join(OUT, "slides.pptx");
  await d.write(file);
  await applyTheme(file, THEME);
  if (process.env.TRACE_OUT) fs.writeFileSync(process.env.TRACE_OUT, JSON.stringify(TRACE));
  const main = SCRIPT.filter((s) => s.min > 0), backup = SCRIPT.filter((s) => s.min === 0);
  const total = main.reduce((a, s) => a + s.min, 0);
  let md = `# Kịch bản trình bày bảo vệ khoá luận\n\nSinh tự động từ \`build/deck.js\` (ghi chú người nói trong từng slide). ` +
    `${main.length} slide chính, dự kiến khoảng ${Math.round(total)} phút; ${backup.length} slide dự phòng chỉ mở khi được hỏi.\n\n` +
    `Nguyên tắc: mỗi slide một thông điệp (chính là tiêu đề). Nếu bị giới hạn thời gian, đi theo dòng "Nếu thiếu thời gian".\n\n`;
  for (const s of SCRIPT) {
    md += `## Slide ${s.n}. ${s.title}${s.min ? ` (khoảng ${String(s.min).replace(".", ",")} phút)` : " (dự phòng)"}\n\n` +
      `- **Ý chính:** ${s.say}\n- **Nhấn vào:** ${s.stress}\n` +
      (s.more !== "-" ? `- **Nếu còn thời gian:** ${s.more}\n- **Nếu thiếu thời gian:** ${s.less}\n` : "") +
      `- **Chuyển sang slide sau:** ${s.next}\n\n`;
  }
  md += fs.readFileSync(path.join(__dirname, "hoi-dap.md"), "utf8");
  fs.writeFileSync(path.join(OUT, "script.md"), md);
  console.log(`-> ${file} (${d.n} slide), script.md (${total} phút)`);
})();
