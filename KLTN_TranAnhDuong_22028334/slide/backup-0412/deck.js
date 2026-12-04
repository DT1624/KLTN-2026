// Slide bảo vệ khoá luận (bản 02/12/2026), khoảng 15 phút trình bày + slide dự phòng.
//   cd slide && node build/deck.js        -> slide/slides.pptx, slide/script.md
// Số liệu đọc qua build/data.js (cùng nguồn với báo cáo); ảnh giao diện cắt sẵn ở assets/ (tools/crop_ui.py).
const path = require("path");
const fs = require("fs");
const { Deck, THEME, HEX, W, MX, FONT } = require("./kit");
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
const T = 1.45;                  // mép trên vùng nội dung
const small = { fontSize: 14, color: HEX.muted };

// ======================================================================= MỞ ĐẦU
d.section("Mở đầu");
slide("TIEU_DE", "Mở đầu", "Đề xuất khung quản trị niềm tin và kiến trúc định danh số cho danh tính số và văn bằng số của sinh viên ĐHQGHN");
d.text(MX, 4.55, CW, 1.4, [
  { text: "Trần Ánh Dương", options: { bold: true, fontSize: 20, breakLine: true } },
  { text: "Cán bộ hướng dẫn: TS. Lê Phê Đô", options: { fontSize: 18, breakLine: true } },
  { text: "Khoá luận tốt nghiệp, ngành Khoa học máy tính · Trường Đại học Công nghệ, ĐHQGHN · 2026", options: { fontSize: 16, color: HEX.muted } },
], { fontSize: 18 });
notes(0.5, {
  say: "Chào hội đồng, giới thiệu tên đề tài và người hướng dẫn. Một câu tóm tắt: em xây một lớp xác minh văn bằng bằng mật mã, trong đó bên xác minh tự kiểm được cả nội dung lẫn thẩm quyền của nơi cấp, mà chuỗi khối không ghi lại ai nhận văn bằng nào.",
  stress: "Hai chữ 'thẩm quyền' và 'không lộ người nhận' là hai điểm khác biệt sẽ quay lại suốt bài.",
  more: "Nói thêm hệ thống tên là VNU-Trust, đã chạy trên mạng thử nghiệm Movement.",
  less: "Chỉ chào và đọc tên đề tài.",
  next: "Bắt đầu từ việc xác minh văn bằng hiện nay diễn ra thế nào.",
});

slide("NOI_DUNG", "Mở đầu", "Xác minh văn bằng hôm nay vẫn là một thủ tục hành chính");
// sơ đồ: bên xác minh -> hỏi nơi cấp / CSDL trung tâm
d.node(MX, 2.0, 2.6, 1.0, "Bên xác minh", "nhà tuyển dụng");
d.node(MX + 4.3, 1.55, 3.0, 0.9, "Nơi cấp", "công văn, chờ phản hồi");
d.node(MX + 4.3, 2.75, 3.0, 0.9, "CSDL trung tâm", "tra cứu, tin câu trả lời");
d.line(MX + 2.6, 2.4, MX + 4.3, 2.0);
d.line(MX + 2.6, 2.6, MX + 4.3, 3.2);
d.text(MX, 4.05, 7.3, 2.6, [
  { text: "Công nhận văn bằng nước ngoài: tối đa 30 ngày làm việc khi phải xác minh với nơi cấp (TT 65/2026)", options: { bullet: true, breakLine: true } },
  { text: "Phí xác minh 250.000–500.000 đồng mỗi văn bằng (TT 164/2016)", options: { bullet: true, breakLine: true } },
  { text: "Năm 2026: một đường dây làm giả giấy tờ của khoảng 110 cơ quan, trong đó có 53 trường", options: { bullet: true } },
], { fontSize: 18, paraSpaceAfter: 8 });
d.text(8.55, 1.55, 4.2, 5.0, [
  { text: "Hạ tầng số đang hình thành", options: { bold: true, fontSize: 18, breakLine: true } },
  { text: "TT 10/2026: CSDL văn bằng dùng chung, giá trị như sổ gốc", options: { bullet: true, breakLine: true } },
  { text: "HEMIS: 3,9 / 7 triệu văn bằng đã số hoá", options: { bullet: true, breakLine: true } },
  { text: "VNeID: hơn 900.000 văn bằng đã đồng bộ", options: { bullet: true, breakLine: true } },
  { text: "Nhưng vẫn là mô hình tra cứu: bên xác minh tin hệ thống trả lời, không tự kiểm được dữ liệu", options: { breakLine: false, color: HEX.accent, bold: true } },
], { fontSize: 16, paraSpaceAfter: 8 });
notes(1.0, {
  say: "Mỗi lần kiểm một văn bằng là một lần hỏi lại nơi cấp hoặc một hệ thống trung tâm, tốn thời gian và tiền, nên văn bằng giả vẫn có thị trường. Hạ tầng quốc gia đang số hoá rất nhanh, nhưng về bản chất vẫn là tra cứu.",
  stress: "Câu cuối khung phải: tra cứu thì bên xác minh phải tin hệ thống trả lời.",
  more: "Nêu ví dụ Đà Nẵng (DNC-Chain) cũng xác định blockchain là 'lớp hỗ trợ xác minh', đúng vị trí của khoá luận.",
  less: "Chỉ đọc ba gạch đầu dòng bên trái và câu kết luận bên phải.",
  next: "Vậy mô hình tra cứu còn thiếu những gì?",
});

slide("NOI_DUNG", "Mở đầu", "Chữ ký số trả lời “có bị sửa không”, chưa trả lời “ai có quyền cấp”");
const g3 = [
  ["Không tự kiểm được", "Kết luận chỉ đúng khi hệ thống trung tâm sẵn sàng và kênh tra cứu không bị giả mạo"],
  ["Để lại dấu vết", "Mỗi lần tra cứu, nơi vận hành biết ai đang được kiểm, bởi ai, lúc nào"],
  ["Không biểu diễn thẩm quyền", "Biết “bản ghi có tồn tại”, không biết “đơn vị đó có quyền cấp loại văn bằng này lúc đó”"],
];
g3.forEach(([h, b], i) => {
  const x = MX + i * 4.1;
  d.box(x, 1.6, 3.85, 2.3, { line: HEX.rule });
  d.text(x + 0.2, 1.75, 3.45, 0.5, h, { bold: true, fontSize: 19 });
  d.text(x + 0.2, 2.3, 3.45, 1.5, b, { fontSize: 16 });
});
d.text(MX, 4.25, CW, 0.5, "Chữ ký số và blockchain giải quyết hai giới hạn đầu, nhưng không giải quyết giới hạn thứ ba", { fontSize: 18, bold: true, color: HEX.accent });
d.text(MX, 4.85, CW, 1.9, [
  { text: "Blockcerts: chữ ký hợp lệ, băm được neo đúng, nhưng “không chứng nhận ánh xạ từ khoá công khai tới tổ chức”; Baldi và cộng sự đã mạo danh được bên phát hành (2019), cùng nhóm lặp lại trên Block.co (2026)", options: { bullet: true, breakLine: true } },
  { text: "Rà soát 63 bài về blockchain trong công nhận văn bằng: vấn đề chính là thiếu khung quản trị (de Alwis 2025)", options: { bullet: true } },
], { fontSize: 16, paraSpaceAfter: 8 });
notes(1.0, {
  say: "Ba giới hạn của mô hình tra cứu. Mật mã giải quyết hai giới hạn đầu: bên xác minh tự kiểm, không qua trung tâm. Giới hạn thứ ba là thẩm quyền: một chữ ký hợp lệ chỉ chứng minh người giữ khoá đã ký, không chứng minh người đó có quyền cấp.",
  stress: "Ví dụ Blockcerts: mọi thứ mật mã đều đúng mà vẫn bị mạo danh. Đó là khoảng trống khoá luận nhắm vào.",
  more: "Kể ngắn cách tấn công Baldi: bên xác minh đối chiếu danh tính với một hồ sơ do chính bên phát hành tự công bố.",
  less: "Bỏ khung dưới, chỉ nói ba ô và câu màu xanh.",
  next: "Từ đó, khoá luận đặt ra ba mục tiêu.",
});

slide("NOI_DUNG", "Mở đầu", "Ba mục tiêu, mỗi mục tiêu có tiêu chí kiểm được đặt trước khi thiết kế");
d.table(MX, 1.6, [3.6, 8.5], [
  ["Mục tiêu", "Tiêu chí hoàn thành"],
  ["1. Kiến trúc trọn vòng đời", "Chạy từ đăng ký định danh tới thu hồi trên chuỗi thật; chuỗi không chứa người nhận hay băm từng văn bằng"],
  ["2. Khung quản trị niềm tin", "Phạm vi, thời hạn, uỷ quyền, thu hồi viết thành mã hợp đồng; mỗi quy tắc có phép kiểm làm nó thất bại"],
  ["3. Hiện thực và đánh giá", "Gian lận định nghĩa trước bị phát hiện đúng nguyên nhân; chi phí đo lặp nhiều lượt"],
], { fontSize: 17, heights: [0.5, 0.85, 0.85, 0.85], inner: true });
d.text(MX, 5.0, CW, 1.6, [
  { text: "Phạm vi: ", options: { bold: true } },
  { text: "trường hợp nghiên cứu ĐHQGHN (một gốc uỷ quyền cho nhiều trường thành viên); văn bằng đại học; kiểm chứng khái niệm trên mạng thử nghiệm Movement; chưa tích hợp hệ thống đào tạo thật, chưa nghiên cứu với người dùng. Phương pháp: khoa học thiết kế (Peffers 2007)." },
], { fontSize: 16 });
notes(0.75, {
  say: "Ba mục tiêu tương ứng ba câu hỏi: kiến trúc có trọn vòng đời mà tối thiểu dữ liệu không; thẩm quyền có viết thành mã được không; và có khả thi về chi phí, hiệu năng không.",
  stress: "Tiêu chí được đặt trước khi thiết kế, đúng yêu cầu của khoa học thiết kế, để cuối bài đối chiếu lại.",
  more: "Giải thích vì sao chọn ĐHQGHN: cấu trúc một gốc nhiều đơn vị cấp giống hệ thống giáo dục cấp quốc gia.",
  less: "Chỉ đọc cột mục tiêu.",
  next: "Sang giải pháp, bắt đầu từ kiến trúc tổng thể.",
});

// ======================================================================= GIẢI PHÁP
d.section("Giải pháp");
slide("NOI_DUNG", "Giải pháp", "Kiến trúc ba lớp: dịch vụ trung gian không nằm trên đường tin cậy");
const layers = [
  ["Trình duyệt (lớp biên)", "Ví tự ký, két văn bằng mã hoá, bộ xác minh", "Nơi duy nhất có khoá riêng và bản rõ"],
  ["Dịch vụ Go + PostgreSQL", "Chỉ mục, hộp thư mù, kho chia sẻ có hạn, nhật ký chuỗi băm", "Bị chiếm: chỉ từ chối phục vụ được; không đọc nội dung, không biết người nhận"],
  ["Hợp đồng Move (Movement)", "Sổ định danh, sổ thẩm quyền, gốc Merkle theo lô, dải bit trạng thái", "Công khai, bất biến; mọi quy tắc phân quyền thi hành ở đây"],
];
layers.forEach(([n, s, r], i) => {
  const y = 1.6 + i * 1.6;
  d.node(MX, y, 4.6, 1.25, n, s, { fontSize: 18, subSize: 14 });
  d.text(MX + 5.0, y + 0.1, 3.6, 1.1, r, { fontSize: 16, valign: "middle" });
});
d.line(MX + 2.3, 2.85, MX + 2.3, 3.2, { arrow: false });
d.line(MX + 2.3, 4.45, MX + 2.3, 4.8, { arrow: false });
// đường thẳng trình duyệt -> chuỗi, bỏ qua dịch vụ
d.line(MX + 4.75, 2.25, MX + 4.75, 5.4, { color: HEX.accent, width: 2 });
d.text(9.3, 1.6, 3.45, 4.6, [
  { text: "Hai đường đi thẳng trình duyệt → chuỗi", options: { bold: true, color: HEX.accent, breakLine: true } },
  { text: "Gửi giao dịch đã ký", options: { bullet: true, breakLine: true } },
  { text: "Đọc trạng thái khi xác minh", options: { bullet: true, breakLine: true } },
  { text: "Tiêu chí phân lớp: nếu thành phần này bị chiếm, kẻ tấn công làm được gì?", options: { italic: true, color: HEX.muted } },
], { fontSize: 17, paraSpaceAfter: 10 });
notes(1.25, {
  say: "Ba lớp được tách theo câu hỏi: nếu bị chiếm thì mất gì. Chuỗi giữ quy tắc; dịch vụ chỉ là chỉ mục và hộp thư; trình duyệt giữ khoá và bản rõ. Đường xanh: trình duyệt nói chuyện thẳng với chuỗi, nên dịch vụ thay thế được.",
  stress: "Dịch vụ bị chiếm cũng không biến được văn bằng giả thành hợp lệ.",
  more: "Nhắc nguyên tắc 'chuỗi là nguồn sự thật, CSDL chỉ là chỉ mục': mọi ghi phải kèm mã giao dịch, dịch vụ kiểm năm điều rồi hỏi lại trạng thái hiện tại để chống phát lại.",
  less: "Chỉ chỉ vào ba lớp và đường xanh.",
  next: "Lớp chuỗi giữ thứ quan trọng nhất: sổ thẩm quyền.",
});

slide("NOI_DUNG", "Giải pháp", "Thẩm quyền được viết thành quy tắc mà hợp đồng thi hành");
const chain = [["Thực thể gốc", "ĐHQGHN"], ["Quản trị viên", "do gốc chỉ định"], ["Đơn vị cấp", "phạm vi + thời hạn"], ["Đơn vị cấp dưới", "tối đa 2 cấp"]];
chain.forEach(([a, b], i) => {
  const y = 1.6 + i * 1.25;
  d.node(MX, y, 3.3, 0.9, a, b, { fontSize: 17, subSize: 13 });
  if (i < chain.length - 1) d.line(MX + 1.65, y + 0.9, MX + 1.65, y + 1.25);
});
d.text(4.4, 1.55, 8.3, 0.5, "Ba ràng buộc khi uỷ quyền lại (đều do hợp đồng kiểm)", { bold: true, fontSize: 18 });
d.text(4.4, 2.05, 8.3, 1.4, [
  { text: "Phạm vi con là tập con: mặt nạ bit, A ∧ ¬B = 0", options: { bullet: true, breakLine: true } },
  { text: "Thời hạn không vượt thời hạn bên uỷ quyền (0 nghĩa là vô hạn, nên bị từ chối)", options: { bullet: true, breakLine: true } },
  { text: "Bit uỷ quyền không truyền tiếp", options: { bullet: true } },
], { fontSize: 16, paraSpaceAfter: 4 });
d.table(4.4, 3.65, [3.6, 1.2, 1.0, 2.5], [
  ["Yêu cầu của Khoa (cha có mặt nạ 43, hạn 2028)", "Mặt nạ", "Hạn", "Hợp đồng"],
  ["Cử nhân và bảng điểm", "9", "2027", { text: "chấp nhận", color: HEX.accent, bold: true }],
  ["Thêm bằng tiến sĩ", "13", "2027", { text: "từ chối: vượt phạm vi", color: HEX.red }],
  ["Cử nhân, vô thời hạn", "1", "0", { text: "từ chối: vượt hạn", color: HEX.red }],
], { fontSize: 15, rowH: 0.48, heights: [0.6], inner: true });
d.text(4.4, 5.95, 8.3, 0.8, "Thu hồi lan xuống cấp dưới nhưng không vô hiệu hoá văn bằng đã cấp đúng thẩm quyền; chuyển quyền gốc qua hai bước đề cử và ký nhận", { fontSize: 15, color: HEX.muted });
notes(1.25, {
  say: "Chuỗi thẩm quyền bốn mức. Phạm vi là mặt nạ bit theo loại văn bằng; kiểm tập con chỉ là một phép AND. Bảng bên phải là ví dụ thật của hợp đồng: dòng cuối là trường hợp biên dễ bỏ sót vì 0 nghĩa là vô hạn.",
  stress: "Câu 'đơn vị này có đang được uỷ quyền cấp loại văn bằng này không' trở thành câu hỏi bên xác minh tự tra được.",
  more: "Nói về bất đối xứng: thu hồi dễ hơn cấp, nhưng vai trò đang bị tạm ngưng thì không tự thu hồi được, để kẻ giữ khoá lộ không thu hồi hàng loạt văn bằng thật.",
  less: "Bỏ bảng, chỉ nói chuỗi bốn mức và ba ràng buộc.",
  next: "Còn văn bằng thì được ghi lên chuỗi thế nào mà không lộ người nhận?",
});

slide("NOI_DUNG", "Giải pháp", "Neo theo lô: chuỗi chỉ thấy một gốc Merkle cho cả đợt cấp");
// cây Merkle 4 lá
const leafY = 4.3, midY = 3.2, rootY = 2.1, lx = MX + 0.2;
for (let i = 0; i < 4; i++) {
  d.node(lx + i * 1.55, leafY + 1.05, 1.3, 0.6, `VC${i + 1}`, null, { fontSize: 15 });
  d.node(lx + i * 1.55, leafY, 1.3, 0.6, `lá ℓ${i + 1}`, null, { fontSize: 15 });
  d.line(lx + i * 1.55 + 0.65, leafY + 1.05, lx + i * 1.55 + 0.65, leafY + 0.6);
}
for (let j = 0; j < 2; j++) {
  const x = lx + 0.775 + j * 3.1;
  d.node(x, midY, 1.3, 0.6, "nút", null, { fontSize: 15 });
  d.line(lx + j * 3.1 + 0.65, leafY, x + 0.4, midY + 0.6);
  d.line(lx + j * 3.1 + 2.2, leafY, x + 0.9, midY + 0.6);
}
d.box(lx + 2.15, rootY, 1.9, 0.6, { line: HEX.accent, lineW: 2, text: "gốc R → chuỗi", bold: true, color: HEX.accent, fontSize: 15 });
d.line(lx + 1.425, midY, lx + 2.6, rootY + 0.6);
d.line(lx + 4.525, midY, lx + 3.6, rootY + 0.6);
d.text(MX, 6.15, 6.3, 0.6, "ℓ = H(0x00 ‖ H(VC)),  nút = H(0x01 ‖ min ‖ max),  H = SHA3-256", { fontSize: 14, color: HEX.muted });
d.text(7.2, 1.6, 5.5, 5.1, [
  { text: "Trên chuỗi chỉ có", options: { bold: true, breakLine: true } },
  { text: "Gốc R, đơn vị cấp, loại, số lượng, thời điểm", options: { bullet: true, breakLine: true } },
  { text: "Ba dải bit 131.072 vị trí mỗi đơn vị: đã dùng, thu hồi, tạm ngưng; chỉ số chọn ngẫu nhiên", options: { bullet: true, breakLine: true } },
  { text: "Không có", options: { bold: true, breakLine: true } },
  { text: "Người nhận, nội dung, băm từng văn bằng", options: { bullet: true, breakLine: true } },
  { text: "Bằng chứng Merkle (tối đa 8 nút cho lô 256) đi theo văn bằng tới tay người học; chuỗi không tự trả lời được “văn bằng có nội dung X có tồn tại không”", options: { color: HEX.accent } },
], { fontSize: 17, paraSpaceAfter: 8 });
notes(1.25, {
  say: "Đơn vị cấp gom tối đa 256 văn bằng cùng loại thành một cây Merkle và chỉ ghi gốc lên chuỗi. Trạng thái dùng dải bit theo chuẩn W3C. Người học giữ bằng chứng; bên xác minh cần cả văn bằng lẫn bằng chứng mới kiểm được.",
  stress: "Đảo ngược so với neo từng văn bằng: chuỗi không còn là 'máy xác nhận' nội dung. Thí nghiệm C sẽ đo điều này.",
  more: "Giải thích hai byte tiền tố tách miền lá và nút trong (như Certificate Transparency) và vì sao chỉ số chọn ngẫu nhiên: để không lộ thứ tự cấp.",
  less: "Chỉ nói cây và hai khối 'có / không có'.",
  next: "Văn bằng được giao tới người học qua đâu?",
});

slide("NOI_DUNG", "Giải pháp", "Hộp thư mù: dịch vụ giữ phong bì mà không biết ai là người nhận");
const steps = [
  ["Đơn vị cấp", "mã hoá nội dung một lần, bọc khoá cho người học và chính mình (X25519 + HKDF)"],
  ["Dịch vụ", "lưu phong bì theo thẻ mù 16 byte, không có cột người nhận"],
  ["Ví người học", "tải danh sách (số thứ tự, khoá tạm, thẻ), tự tính thẻ, so cục bộ, chỉ tải phong bì khớp"],
  ["Ví người học", "giải mã, tự kiểm với chuỗi, cất vào két; gửi bí mật nhận để dịch vụ xoá sau 30 ngày"],
];
steps.forEach(([a, b], i) => {
  const y = 1.6 + i * 1.22;
  d.box(MX, y, 0.55, 0.55, { shape: "oval", line: HEX.accent, lineW: 1.5, text: String(i + 1), bold: true, color: HEX.accent, fontSize: 16, padX: 0, padY: 0 });
  d.text(MX + 0.8, y - 0.02, 2.3, 0.6, a, { bold: true, fontSize: 17, valign: "middle" });
  d.text(MX + 3.1, y - 0.05, 5.2, 1.0, b, { fontSize: 16 });
});
d.text(9.0, 1.6, 3.75, 4.9, [
  { text: "Vì sao trả kèm thẻ?", options: { bold: true, breakLine: true } },
  { text: "Nếu ví phải hỏi dịch vụ “thẻ này có phong bì không”, chính nhịp truy vấn đã lộ ví nào đang nhận bao nhiêu văn bằng. Trả cả danh sách, ví so cục bộ.", options: { breakLine: true } },
  { text: "Không có khoá lưu giữ của trường: mất khoá thì đơn vị cấp cấp lại bằng một giao dịch nguyên tử.", options: { color: HEX.muted } },
], { fontSize: 16, paraSpaceAfter: 12 });
notes(0.75, {
  say: "Văn bằng được mã hoá đầu cuối cho người học và đơn vị cấp. Thay vì ghi địa chỉ người học, phong bì mang một thẻ chỉ hai bên tính được. Ví tự dò hộp thư mà không cần đăng nhập.",
  stress: "Thiết kế 'mù' phải mù cả ở đường truy vấn, không chỉ ở dữ liệu lưu.",
  more: "Nói về két văn bằng: IndexedDB mã hoá cả siêu dữ liệu, xuất được tệp sao lưu; khôi phục bằng 12 từ và tệp đó.",
  less: "Chỉ nói bước 2 và bước 3.",
  next: "Cuối vòng đời là xác minh.",
});

slide("NOI_DUNG", "Giải pháp", "Bên xác minh tự kết luận trong trình duyệt, theo ba nhóm phép kiểm");
const groups = [
  ["Toàn vẹn", "cục bộ", "chữ ký người học, bằng chứng Merkle, chữ ký đơn vị cấp", "gian lận chủ động"],
  ["Đơn vị cấp", "hỏi chuỗi", "gốc R tồn tại, do đúng đơn vị neo, đúng loại", "mạo danh"],
  ["Hiệu lực", "hỏi chuỗi", "bit thu hồi, tạm ngưng, cả lô; thời hạn; đúng người trình bày", "tình huống hành chính"],
];
groups.forEach(([g, w, c, f], i) => {
  const x = MX + i * 4.1;
  d.box(x, 1.6, 3.85, 2.35, { line: HEX.rule });
  d.text(x + 0.2, 1.72, 3.45, 0.45, [{ text: g, options: { bold: true, fontSize: 19 } }, { text: `  (${w})`, options: { fontSize: 15, color: HEX.muted } }]);
  d.text(x + 0.2, 2.25, 3.45, 1.05, c, { fontSize: 16 });
  d.text(x + 0.2, 3.35, 3.45, 0.5, `Hỏng → ${f}`, { fontSize: 15, color: HEX.red });
});
d.text(MX, 4.25, CW, 2.5, [
  { text: "Chuỗi không trả lời thì không bao giờ tính là đạt: ", options: { bold: true } },
  { text: "phép kiểm mang trạng thái “không xác định”, kết luận là chưa xác minh được.", options: { breakLine: true } },
  { text: "Không lộ văn bằng đang được kiểm: ", options: { bold: true } },
  { text: "tải nguyên ba dải bit của đơn vị cấp (get_status_list) rồi tra bit cục bộ; nút đầy đủ chỉ biết bên xác minh kiểm một văn bằng nào đó của đơn vị.", options: { breakLine: true } },
  { text: "Báo cáo của máy chủ chỉ để tham khảo: ", options: { bold: true } },
  { text: "nếu dịch vụ kết luận, dịch vụ bị chiếm có thể trả “hợp lệ” cho văn bằng giả." },
], { fontSize: 17, paraSpaceAfter: 10 });
notes(1.0, {
  say: "Bộ xác minh chạy trên máy bên xác minh, chỉ cần nút đầy đủ của chuỗi. Ba nhóm phép kiểm cho biết văn bằng hỏng vì sao: sửa nội dung, mạo danh, hay đã bị thu hồi.",
  stress: "Ba nguyên tắc ở dưới: không trả lời thì không đạt; đọc cả dải bit để không lộ văn bằng; máy chủ chỉ tham khảo.",
  more: "Phép 'đơn vị còn được tin cậy' chỉ là cảnh báo: thu hồi một đơn vị không làm mất hiệu lực văn bằng thật đã cấp.",
  less: "Chỉ nói ba ô và nguyên tắc đầu tiên.",
  next: "Hệ thống chạy thật trông như thế nào.",
});

// ======================================================================= DEMO
d.section("Luồng theo vai trò");
slide("NOI_DUNG", "Luồng theo vai trò", "Mỗi vai trò chỉ thấy thao tác mình được phép, và tự ký trên chuỗi");
d.image(A("issuer.png"), MX, 1.55, 5.9, 4.89, "Biểu mẫu cấp lô của đơn vị cấp");
d.text(MX, 6.5, 5.9, 0.4, "Đơn vị cấp: một loại văn bằng, tối đa 256 người nhận, một lần ký", small);
d.image(A("admin.png"), 6.85, 1.55, 5.9, 3.07, "Bảng đơn vị cấp của quản trị viên");
d.text(6.85, 4.68, 5.9, 0.4, "Quản trị viên: cột “Trên chuỗi” đọc thẳng từ hợp đồng", small);
d.text(6.85, 5.25, 5.9, 1.5, [
  { text: "Không có ô “dán mã giao dịch”: ví trong trình duyệt ký và gửi, dịch vụ chỉ ghi chỉ mục sau khi đối chiếu giao dịch với chuỗi.", options: {} },
], { fontSize: 16 });
notes(1.0, {
  say: "Ảnh chụp trên hệ thống đang chạy, nối Movement testnet. Bên trái: đơn vị cấp lập một lô; bên phải: quản trị viên xem đơn vị cấp, trạng thái đọc thẳng từ hợp đồng.",
  stress: "Người thực hiện thao tác là người ký; dịch vụ không giữ khoá nào.",
  more: "Nếu có máy, mở trang công khai để chạy luồng thật (cần mạng; nút đầy đủ công khai có giới hạn tần suất).",
  less: "Chỉ chỉ vào ảnh bên trái.",
  next: "Ở đầu bên kia, người học và nhà tuyển dụng thấy gì.",
});

slide("NOI_DUNG", "Luồng theo vai trò", "Người học giữ văn bằng trong két; nhà tuyển dụng thấy kết luận và lý do");
d.image(A("vault.png"), MX, 1.55, 5.9, 3.75, "Két văn bằng của người học");
d.text(MX, 5.35, 5.9, 0.7, "Người học: văn bằng đọc từ két trên máy, trạng thái hỏi thẳng chuỗi; chọn văn bằng để tạo liên kết chia sẻ có hạn", small);
d.image(A("verify-ok.png"), 6.85, 1.55, 3.45, 2.86, "Báo cáo xác minh hợp lệ");
d.image(A("verify-revoked-top.png"), 6.85, 4.55, 5.9, 0.81, "Kết luận văn bằng đã bị thu hồi");
d.text(10.45, 1.6, 2.3, 2.8, "Hợp lệ: kết luận trên đầu, rồi ba nhóm phép kiểm", { fontSize: 15, color: HEX.muted });
d.text(6.85, 5.45, 5.9, 0.9, "Văn bằng đã bị thu hồi: chữ ký vẫn đúng, chỉ phép “chưa bị thu hồi” hỏng", small);
notes(1.0, {
  say: "Người học mở két, chọn văn bằng, tạo liên kết. Nhà tuyển dụng mở liên kết không cần tài khoản; trình duyệt tự xác minh và hiện kết luận cùng nhóm phép kiểm.",
  stress: "Với văn bằng bị thu hồi, chữ ký vẫn hợp lệ về toán học; chỉ trạng thái trên chuỗi khác. Đây là lý do cần cả ba nhóm.",
  more: "Kể tình huống nút đầy đủ không trả lời: các phép cần chuỗi hiện 'không kiểm được', kết luận là chưa xác minh được (ảnh ở phụ lục báo cáo).",
  less: "Chỉ chỉ hai ảnh và đọc chú thích.",
  next: "Hệ thống chạy được; câu hỏi tiếp theo là nó có đúng và có đắt không.",
});

// ======================================================================= THỰC NGHIỆM
d.section("Thực nghiệm");
slide("NOI_DUNG", "Thực nghiệm", "Mọi lớp giả mạo bị từ chối, và bị từ chối đúng nguyên nhân");
d.table(MX, 1.6, [4.3, 2.0, 5.8], [
  ["Phép kiểm", "Kết quả", "Ý nghĩa"],
  ["Ma trận giả mạo bộ xác minh", `${M.HTOTAL} / ${M.HTOTAL}`, `15 lớp × ${M.HREPS} biến thể; mỗi lớp bị bắt ở đúng nhóm`],
  ["Kiểm thử hợp đồng Move", "302 / 302", "197 phép dựng hành vi vi phạm, khẳng định đúng mã lỗi"],
  ["Đột biến hợp đồng; dịch vụ Go", `${M.MUTMOVE}; ${M.MUTGO}`, "Gỡ một rào chắn thì có phép kiểm chuyển sang thất bại"],
  ["Đối chiếu giao dịch (Go)", M.GOTXB, "Đúng hàm, người gửi, tham số; hỏi lại trạng thái hiện tại"],
  ["Luồng nghiệp vụ trên chuỗi thật", `${M.LvFlowPass} / ${M.LvFlowPass}`, `${M.LvFlowBiz} ca theo vai trò và ${M.LvFlowHarness} phép kiểm khung, giao dịch thật`],
], { fontSize: 16, rowH: 0.62, heights: [0.5], inner: true, align: ["left", "center", "left"] });
d.text(MX, 5.6, CW, 1.2, [
  { text: "Hai lớp khó nhất: ", options: { bold: true } },
  { text: "người học sửa điểm rồi tự ký lại (chỉ bị bắt ở bằng chứng Merkle) và mạo danh đơn vị cấp bằng khoá tự sinh (chỉ bị bắt khi hỏi chuỗi gốc do ai neo), đúng dạng tấn công đã làm được trên Blockcerts." },
], { fontSize: 16 });
notes(1.0, {
  say: "Tính đúng đắn kiểm theo ba cách: ma trận giả mạo trên bộ xác minh, kiểm thử hợp đồng, và kiểm thử đột biến để chứng minh mỗi phép kiểm thật sự chặn được gì. Cuối cùng chạy luồng nghiệp vụ bằng giao dịch thật.",
  stress: "Một phép kiểm luôn xanh không cho biết gì; đột biến trả lời câu hỏi đó.",
  more: "Giải thích 9.000 biến thể là phủ các lớp tấn công đã định nghĩa, không phải mẫu thống kê về tỉ lệ phát hiện.",
  less: "Chỉ đọc dòng đầu và dòng đột biến.",
  next: "Chuyển sang câu hỏi quyền riêng tư: chuỗi có lộ gì không.",
});

slide("NOI_DUNG", "Thực nghiệm", "Băm từng văn bằng trên chuỗi để lộ nội dung; gốc của lô thì không");
const or = D.oracle;
d.table(MX, 1.6, [4.6, 2.6, 2.2, 2.7], [
  ["Thứ có trên chuỗi", "Kẻ tấn công", "Số lần thử", "Thời gian (ms)"],
  ...or.map((r) => [r[0].replace("Neo từng văn bằng: băm công khai", "Băm từng văn bằng (neo lẻ)"),
    { text: r[1].replace("khôi phục", "khôi phục"), color: r[1].startsWith("khôi") ? HEX.red : HEX.accent, bold: true }, r[2], r[3]]),
], { fontSize: 17, rowH: 0.55, heights: [0.5], inner: true, align: ["left", "center", "right", "right"] });
d.text(MX, 5.05, CW, 1.7, [
  { text: `Kẻ biết mẫu văn bằng dò xếp loại, năm tốt nghiệp, điểm (${M.BSPACE} tổ hợp), 20 lượt. `, options: {} },
  { text: "Ngoại lệ thật: ", options: { bold: true } },
  { text: "lô một văn bằng (gồm mọi lần cấp lại) có gốc bằng chính lá; khắc phục rẻ bằng lá đệm ngẫu nhiên hoặc trường muối." },
], { fontSize: 16 });
notes(1.0, {
  say: "Thí nghiệm C dựng một tấn công dò thật. Với băm công khai của từng văn bằng, kẻ biết mẫu khôi phục đúng cả ba thuộc tính dưới một giây. Với gốc của lô từ hai văn bằng trở lên, thử hết không gian vẫn thất bại, vì thiếu các nút anh em.",
  stress: "Khác biệt là định tính, không phải mức độ. Hướng dẫn EDPB 02/2025 cũng coi băm không muối của dữ liệu cá nhân là không đủ.",
  more: "Nói thẳng hạn chế lô một phần tử và cách sửa không cần đổi hợp đồng.",
  less: "Chỉ so dòng đầu và dòng N=2.",
  next: "Quyền riêng tư phía đọc có làm chậm xác minh không?",
});

slide("NOI_DUNG", "Thực nghiệm", "Đọc cả dải bit giữ kín văn bằng đang kiểm mà không làm chậm xác minh");
const kLab = D.verifyBitstring.map((p) => String(p.x));
const per = D.verifyPerIndex;
d.chart("line", [
  { name: "Đọc cả dải bit (hệ thống dùng)", labels: kLab, values: D.verifyBitstring.map((p) => +p.y.toFixed(2)) },
  { name: "Đọc từng chỉ số", labels: kLab, values: kLab.map((k) => { const p = per.find((q) => String(q.x) === k); return p ? +p.y.toFixed(2) : null; }) },
], MX, 1.55, 8.0, 5.2, { colors: [HEX.accent, HEX.red], opt: {
  lineSize: 2.5, lineDataSymbol: "circle", lineDataSymbolSize: 8, showValue: false,
  showCatAxisTitle: true, catAxisTitle: "Số văn bằng trong bản trình bày k", showValAxisTitle: true, valAxisTitle: "Giây (trung vị)",
  valAxisMinVal: 0, valAxisMaxVal: 12, valAxisMajorUnit: 2, valAxisLabelFormatCode: "0", displayBlanksAs: "gap" } });
d.text(9.0, 1.6, 3.75, 5.1, [
  { text: `${M.LvVerMinAll}–${M.LvVerMaxAll} s`, options: { bold: true, fontSize: 26, color: HEX.accent, breakLine: true } },
  { text: "trên nút đầy đủ công khai, không tăng theo k tới 256", options: { breakLine: true } },
  { text: `chậm hơn ${M.LvOldRatio} lần`, options: { bold: true, fontSize: 22, color: HEX.red, breakLine: true } },
  { text: "nếu đọc từng chỉ số ở k = 16, mà còn lộ văn bằng nào đang được kiểm", options: { breakLine: true } },
  { text: "Số đo gồm khoảng nghỉ 250 ms bộ đo chèn giữa các lời gọi; trung vị nhiều lượt", options: { color: HEX.muted, fontSize: 14 } },
], { fontSize: 16, paraSpaceAfter: 10 });
notes(1.0, {
  say: "Thí nghiệm B đo trên hợp đồng đang chạy. Đọc cả dải bit luôn cần bảy lời gọi, nên đường xanh gần như phẳng; đọc từng chỉ số cần k+4 lời gọi nên tăng theo k.",
  stress: "Tính chất riêng tư không phải trả bằng thời gian: từ bốn văn bằng trở lên, cách giữ kín còn nhanh hơn.",
  more: "Giải thích con số đã trừ khoảng nghỉ là cận dưới, khoảng 0,9–2,4 s, và k=256 chỉ để thử quy mô vì giao diện giới hạn 20 văn bằng.",
  less: "Chỉ đọc hai con số bên phải.",
  next: "Còn chi phí ghi lên chuỗi thì sao?",
});

slide("NOI_DUNG", "Thực nghiệm", "Neo theo lô rẻ hơn neo từng văn bằng khoảng mười lần");
const cost = D.cost.filter((r) => r[1].startsWith("đo"));
const costLab = cost.map((r) => r[0].replace("Neo từng văn bằng (k=1), lô đầu tiên của đơn vị", "Lẻ, lần đầu").replace("Neo từng văn bằng (k=1), đơn vị đã có dải bit", "Lẻ (k = 1)").replace("Neo lô, ", "Lô "));
const costVal = cost.map((r) => +r[2].replace(/\./g, ""));
const keep = costLab.map((l, i) => i).filter((i) => !costLab[i].startsWith("Lẻ, lần đầu"));
d.chart("bar", [{ name: "Gas mỗi văn bằng (trung vị đo)", labels: keep.map((i) => costLab[i]), values: keep.map((i) => costVal[i]) }],
  MX, 1.55, 7.6, 5.2, { legend: false, colors: [HEX.accent], opt: {
    barDir: "col", showValue: true, dataLabelPosition: "outEnd", dataLabelFormatCode: "#,##0", barGapWidthPct: 70,
    showValAxisTitle: true, valAxisTitle: "Gas mỗi văn bằng", valAxisMinVal: 0, valAxisLabelFormatCode: "#,##0" } });
d.text(8.6, 1.6, 4.15, 5.1, [
  { text: `Lô 256: ${M.LvPere} gas / văn bằng`, options: { bold: true, fontSize: 20, color: HEX.accent, breakLine: true } },
  { text: `không quá khoảng ${M.LvWcPere} gas ngay cả khi dải bit còn trống (mô hình hồi quy, R² = ${M.LvTotRsq})`, options: { breakLine: true } },
  { text: `Một đợt ${M.LvCohort} người`, options: { bold: true, fontSize: 18, breakLine: true } },
  { text: `${M.LvCohortBatches} giao dịch, không quá khoảng ${M.LvCohortBatchMove} MOVE; neo lẻ cần ${M.LvCohort} giao dịch, khoảng ${M.LvCohortSingleMove} MOVE`, options: { breakLine: true } },
  { text: `Thao tác ghi mất trung vị ${M.LvLatP} s từ lúc ví chuẩn bị tới khi chuỗi xác nhận; mở ví ${M.APBKDF} ms`, options: { color: HEX.muted, fontSize: 15 } },
], { fontSize: 16, paraSpaceAfter: 10 });
notes(1.25, {
  say: `Thí nghiệm E dùng ${M.LvTxN} giao dịch thật. Gas mỗi văn bằng giảm mạnh khi lô lớn: neo lẻ trên đơn vị đã có dải bit ${M.LvSingle} gas, lô 256 chỉ ${M.LvPere} gas, rẻ hơn khoảng ${M.LvRatioMeas} lần.`,
  stress: "Phần đắt là phí lưu trữ khi tạo khối dải bit mới, do chỉ số chọn ngẫu nhiên; đó là cái giá đo được của việc không lộ thứ tự cấp.",
  more: "Giải thích mô hình gas ≈ hệ số chặn + 21,3k + 370c + 2.772f; c là số khối mới. Phương án trung gian: chọn ngẫu nhiên một khối rồi ngẫu nhiên trong khối, mỗi lô tạo tối đa một khối mới.",
  less: "Chỉ đọc cột lô 256 và câu một đợt 5.000 người.",
  next: "Tổng hợp lại so với mục tiêu ban đầu.",
});

// ======================================================================= KẾT LUẬN
d.section("Kết luận");
slide("NOI_DUNG", "Kết luận", "Ba mục tiêu đạt ở mức kiểm chứng khái niệm");
d.table(MX, 1.6, [3.3, 6.5, 2.3], [
  ["Mục tiêu", "Bằng chứng", "Mức độ"],
  ["1. Kiến trúc trọn vòng đời", "Vòng đời đầy đủ trên chuỗi thật, mọi giao dịch thành công; chuỗi không chứa người nhận", { text: "Đạt, trừ lô một phần tử", color: HEX.ink }],
  ["2. Khung quản trị niềm tin", "Phạm vi, thời hạn, uỷ quyền hai cấp, thu hồi lan truyền trong hợp đồng; đột biến bị bắt hết", { text: "Đạt", color: HEX.accent, bold: true }],
  ["3. Hiện thực, đánh giá", "Ma trận giả mạo đúng nhóm; chi phí, độ trễ đo nhiều lượt trên chuỗi thật", { text: "Đạt, chưa có người dùng thật", color: HEX.ink }],
], { fontSize: 16, rowH: 0.8, heights: [0.5], inner: true });
d.text(MX, 4.75, CW, 2.0, [
  { text: "Điểm mới: ", options: { bold: true } },
  { text: "không phải một nguyên thuỷ mật mã mới, mà là cách ghép để trả lời cùng lúc ba câu hỏi: nội dung có bị sửa không, đơn vị có thẩm quyền không, và hạ tầng công khai có biết ai nhận văn bằng nào không. Truy vấn uỷ quyền là phần mà giao thức sổ đăng ký tin cậy của Trust over IP (TRQP 2.0) còn để cho phiên bản sau." },
], { fontSize: 17 });
notes(1.0, {
  say: "Đối chiếu với tiêu chí đặt từ đầu: mục tiêu một đạt trừ ngoại lệ lô một phần tử; mục tiêu hai đạt; mục tiêu ba đạt ở mức kiểm chứng khái niệm.",
  stress: "Đóng góp nằm ở cách ghép: thẩm quyền kiểm chứng được cộng với lớp neo không biết người nhận.",
  more: "Liên hệ khoảng trống G2–G5 đã nêu ở chương 2.",
  less: "Chỉ đọc cột mức độ.",
  next: "Những gì chưa làm được.",
});

slide("NOI_DUNG", "Kết luận", "Hạn chế được nêu kèm hệ quả, và đều có hướng khắc phục");
d.table(MX, 1.6, [4.3, 7.8], [
  ["Hạn chế", "Hệ quả và hướng xử lý"],
  ["Khoá gốc cũng là khoá nâng cấp mã", "Ai chiếm được có thể đổi quy tắc → ví đa chữ ký, khoá bất biến gói khi ổn định"],
  ["Mỗi đơn vị cấp một khoá", "Lộ khoá thì cấp được văn bằng hợp lệ tới khi bị thu hồi → ký ngưỡng nhiều khoá"],
  ["Lô một văn bằng", "Gốc bằng lá, lại thành máy xác nhận → lá đệm ngẫu nhiên, không đổi hợp đồng"],
  ["Phụ thuộc nút đầy đủ công khai", "Quá tải thì bên xác minh không có kết luận → nút riêng, thử lại có giới hạn"],
  ["Chưa tích hợp CSDL quốc gia, chưa có người dùng thật", "Vai trò “lớp bổ trợ” mới ở mức kiến trúc; khả dụng chưa đo"],
], { fontSize: 16, rowH: 0.72, heights: [0.5], inner: true });
notes(1.0, {
  say: "Các hạn chế sắp theo mức ảnh hưởng tới luận điểm. Hạn chế lớn nhất là thẩm quyền gốc vẫn tập trung và khoá gốc cũng là khoá nâng cấp.",
  stress: "Không hạn chế nào làm một văn bằng không hợp lệ được chấp nhận; chúng ảnh hưởng tới tính sẵn sàng hoặc phạm vi chứng minh.",
  more: "Nhắc thêm hai hành vi dịch vụ chỉ ở dạng quan sát cần ghi thành đặc tả.",
  less: "Đọc ba dòng đầu.",
  next: "Hướng phát triển gắn với hạ tầng Việt Nam.",
});

slide("NOI_DUNG", "Kết luận", "Hướng phát triển: bổ trợ, không thay thế, hạ tầng văn bằng quốc gia");
d.node(MX, 1.7, 3.6, 1.1, "CSDL văn bằng quốc gia", "HEMIS, VNeID: nguồn thẩm quyền", { fontSize: 17 });
d.node(MX + 4.65, 1.7, 3.0, 1.1, "Bộ chuyển đổi", "đợt tốt nghiệp → lô VC 2.0", { fontSize: 17 });
d.node(MX + 8.7, 1.7, 3.4, 1.1, "Lớp neo cắm được", "Movement, NDAChain, VBSN", { fontSize: 17 });
d.line(MX + 3.6, 2.25, MX + 4.65, 2.25);
d.line(MX + 7.65, 2.25, MX + 8.7, 2.25);
d.text(MX, 3.25, CW, 3.4, [
  { text: "Ngắn hạn: ", options: { bold: true } },
  { text: "lá đệm cho lô một phần tử; chọn chỉ số theo khối để giảm phí; ví đa chữ ký cho gốc; tiết lộ chọn lọc (SD-JWT, BBS); đánh giá với người học và nhà tuyển dụng.", options: { breakLine: true } },
  { text: "Dài hạn: ", options: { bold: true } },
  { text: "mỗi văn bằng số kèm bằng chứng tự kiểm được; mã hồ sơ học tập (NĐ 88/2026) chỉ nằm trong nội dung mã hoá, không lên chuỗi; giữ VC 2.0 và Bitstring Status List làm chuẩn chung để đổi lớp neo không phải cấp lại văn bằng.", options: { breakLine: true } },
  { text: "Nguyên tắc: hạ tầng nhà nước giữ thẩm quyền; lớp mật mã làm cho quyết định đó kiểm chứng được mà không để lại dấu vết ai đang được kiểm.", options: { color: HEX.accent, bold: true } },
], { fontSize: 17, paraSpaceAfter: 12 });
notes(0.75, {
  say: "Ngắn hạn là các sửa đổi trong tầm tay hệ thống. Dài hạn là đặt VNU-Trust thành lớp xác minh bổ trợ cho CSDL văn bằng quốc gia.",
  stress: "Đây là hướng nghiên cứu, mỗi hướng phụ thuộc một điều kiện ngoài khoá luận (chưa có API công khai được xác minh).",
  more: "Nói về đánh đổi khi chuyển sang chuỗi cấp phép như NDAChain: dễ được công nhận pháp lý, nhưng niềm tin vào lớp neo quay về các bên vận hành nút.",
  less: "Chỉ đọc câu nguyên tắc cuối.",
  next: "Kết thúc và cảm ơn.",
});

slide("KET_THUC", "Kết luận", "Em xin cảm ơn hội đồng và thầy hướng dẫn");
d.text(MX, 4.0, CW, 1.2, "Bên xác minh tự kiểm được nội dung và thẩm quyền, còn chuỗi không biết ai nhận văn bằng nào", { fontSize: 20, align: "center", color: HEX.muted });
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
  ...cr.filter((r, i) => [0, 1, 2, 4, 5, 6].includes(i)).map((r) => [r[0], r[1], r[2], r[4]]),
], { fontSize: 16, rowH: 0.55, heights: [0.5], inner: true, align: ["left", "right", "right", "right"] });
d.text(MX, 5.6, CW, 1.1, `Mở ví chậm nhất (${M.APBKDF} ms) gần như toàn bộ là 600.000 vòng PBKDF2 có chủ đích; niêm phong cả lô 256 văn bằng khoảng một giây phía đơn vị cấp.`, { fontSize: 16 });
notes(0, { say: "Dùng khi hỏi về hiệu năng phía trình duyệt hoặc vì sao 600.000 vòng.", stress: "Khuyến nghị OWASP; đánh đổi có chủ đích.", more: "-", less: "-", next: "Quay lại." });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: mất khoá, lộ khoá được xử lý ra sao");
d.table(MX, 1.6, [2.6, 9.5], [
  ["Tình huống", "Xử lý"],
  ["Lộ khoá", "Tự tạm ngưng định danh; nếu kẻ trộm mở lại trước, quản trị viên tạm ngưng đè lên và chỉ quản trị viên mở được"],
  ["Mất máy", "Khôi phục ví bằng 12 từ, két bằng tệp sao lưu mã hoá"],
  ["Mất hết khoá", "Ví mới; quản trị viên xác minh danh tính ngoài hệ thống; đơn vị cấp (người nhận thứ hai của phong bì) cấp lại bằng giao dịch nguyên tử reissue"],
  ["Cả hai bên mất khoá", "Không khôi phục được nội dung: cái giá có chủ đích của việc không có khoá lưu giữ của trường"],
], { fontSize: 16, rowH: 0.85, heights: [0.5], inner: true });
d.text(MX, 6.0, CW, 0.7, "Liên kết giữa ví cũ và ví mới không ghi lên chuỗi, để không tạo mối nối công khai vĩnh viễn giữa hai danh tính", { fontSize: 15, color: HEX.muted });
notes(0, { say: "Dùng khi hỏi về gánh nặng giữ khoá của người học.", stress: "Không có khoá lưu giữ là lựa chọn có chủ đích.", more: "-", less: "-", next: "Quay lại." });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: kết quả đo cho phép và không cho phép kết luận gì");
d.text(MX, 1.6, 6.0, 5.1, [
  { text: "Cho phép kết luận", options: { bold: true, color: HEX.accent, breakLine: true } },
  { text: "Quy tắc phân quyền không bị vi phạm trong các kịch bản đã kiểm, cả trên chuỗi thật", options: { bullet: true, breakLine: true } },
  { text: "Mọi lớp giả mạo định nghĩa trước bị từ chối đúng nhóm", options: { bullet: true, breakLine: true } },
  { text: "Chuỗi không cho khôi phục thuộc tính văn bằng với lô từ hai phần tử", options: { bullet: true, breakLine: true } },
  { text: "Chi phí gas và độ trễ ở mức chấp nhận được trên mạng thử nghiệm", options: { bullet: true } },
], { fontSize: 17, paraSpaceAfter: 8 });
d.text(6.85, 1.6, 5.9, 5.1, [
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
  // script.md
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
  console.log(`-> ${file} (${d.n} slide), script.md (${Math.round(total)} phút)`);
})();
