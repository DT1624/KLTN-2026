// Slide bảo vệ khóa luận, khoảng 20 phút trình bày + slide dự phòng.
//   cd slide && node build/deck.js   -> slide/slides.pptx, slide/script.md
// Bản 06/12/2026: rút gọn cho giống slide tự làm: tiêu đề ngắn theo mục, bỏ câu chốt và chú thích xám, chữ tối thiểu 16pt;
// lời dẫn để trong ghi chú người nói. Bản trước: backup-0612/ (05/12), backup-0512/.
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
const B = 18;                    // cỡ chữ thân bài
const T = 17;                    // cỡ chữ bảng
const bl = (x, y, w, h, items, size = B, gap = 10) => d.bullets(x, y, w, h, items, { fontSize: size, gap });
const head = (x, y, w, t) => d.text(x, y, w, 0.45, t, { bold: true, fontSize: 20 });

d.section("Mở đầu");
slide("TIEU_DE", "Mở đầu", "Đề xuất khung quản trị niềm tin và kiến trúc định danh số cho danh tính số và văn bằng số của sinh viên ĐHQGHN");
d.text(MX, 4.25, CW, 0.4, "KHÓA LUẬN TỐT NGHIỆP ĐẠI HỌC HỆ CHÍNH QUY · Ngành Khoa học máy tính", { fontSize: 16, color: HEX.muted, align: "center" });
d.text(3.9, 5.0, 2.6, 0.9, [
  { text: "Sinh viên", options: { color: HEX.muted, fontSize: 16, breakLine: true } },
  { text: "Cán bộ hướng dẫn", options: { color: HEX.muted, fontSize: 16 } },
], { fontSize: 16, align: "right", paraSpaceAfter: 6 });
d.text(6.8, 5.0, 4.5, 0.9, [
  { text: "Trần Ánh Dương", options: { bold: true, fontSize: 18, breakLine: true } },
  { text: "TS. Lê Phê Đô", options: { bold: true, fontSize: 18 } },
], { fontSize: 18, paraSpaceAfter: 2 });
d.text(MX, 6.55, CW, 0.4, "Hà Nội, 12/2026", { fontSize: 16, color: HEX.muted, align: "center" });
notes(0.5, {
  say: "Chào hội đồng, giới thiệu tên đề tài và người hướng dẫn. Một câu tóm tắt: em xây một lớp xác minh văn bằng bằng mật mã, trong đó bên xác minh tự kiểm được cả nội dung lẫn thẩm quyền của nơi cấp, mà chuỗi khối không ghi lại ai nhận văn bằng nào.",
  stress: "Hai ý 'thẩm quyền' và 'không lộ người nhận' sẽ quay lại suốt bài.",
  more: "Hệ thống tên là VNU-Trust, đã chạy trên mạng thử nghiệm Movement với dịch vụ và giao diện công khai.",
  less: "Chỉ chào và đọc tên đề tài.",
  next: "Trình tự bài trình bày.",
});

slide("NOI_DUNG", "Mở đầu", "Nội dung trình bày");
["Đặt vấn đề", "Giải pháp đề xuất", "Thực nghiệm và đánh giá", "Kết luận"].forEach((t, i) => {
  const y = 1.9 + i * 1.1;
  d.text(MX + 0.3, y, 0.7, 0.7, String(i + 1), { fontSize: 30, bold: true, color: HEX.accent, valign: "middle" });
  d.text(MX + 1.2, y, 9, 0.7, t, { fontSize: 24, valign: "middle" });
});
notes(0.25, {
  say: "Bài gồm bốn phần, theo đúng cấu trúc khóa luận.",
  stress: "Phần giải pháp và phần đánh giá là trọng tâm.",
  more: "-", less: "Bỏ qua, chỉ nói 'bốn phần'.",
  next: "Bắt đầu từ việc xác minh văn bằng hiện nay.",
});

d.section("Đặt vấn đề");
slide("NOI_DUNG", "Đặt vấn đề", "Bối cảnh");
d.node(MX, 1.9, 2.6, 0.9, "Bên xác minh", null, { fill: C.actor, fontSize: 18 });
d.node(MX + 4.0, 1.55, 3.0, 0.75, "Hỏi nơi cấp", null, { fontSize: 17 });
d.node(MX + 4.0, 2.5, 3.0, 0.75, "Tra CSDL trung tâm", null, { fontSize: 17 });
arrow(MX + 2.6, 2.25, MX + 4.0, 1.92);
arrow(MX + 2.6, 2.45, MX + 4.0, 2.87);
bl(MX, 3.7, 7.2, 3.0, [
  "37.436 hồ sơ công nhận văn bằng nước ngoài (2017–2023), 4,74 % không được công nhận",
  "Xác minh với cơ sở nước ngoài: tới 30 ngày làm việc (TT 65/2026)",
  "2026: đường dây làm giả hàng nghìn bằng cấp, liên quan khoảng 100 cơ quan",
]);
d.line(8.25, 1.6, 8.25, 6.6, { arrow: false, color: HEX.rule, width: 0.75 });
head(8.55, 1.55, 4.2, "Hạ tầng văn bằng số");
bl(8.55, 2.1, 4.2, 4.5, [
  "TT 10/2026: CSDL văn bằng dùng chung",
  "HEMIS: 3,9 / 7 triệu văn bằng đã số hóa",
  "VNeID: hơn 900.000 văn bằng",
  "Vẫn là mô hình tra cứu",
]);
notes(0.75, {
  say: "Mỗi lần kiểm một văn bằng là một lần hỏi lại nơi cấp hoặc một hệ thống trung tâm, tốn thời gian, nên văn bằng giả vẫn có thị trường. Hạ tầng quốc gia đang số hóa rất nhanh, nhưng về bản chất vẫn là tra cứu: bên xác minh phải tin hệ thống trả lời.",
  stress: "Tra cứu thì bên xác minh phải tin hệ thống trả lời, không tự kiểm được dữ liệu.",
  more: "Đà Nẵng (DNC-Chain) cũng xác định blockchain là 'lớp hỗ trợ xác minh', đúng vị trí của khóa luận.",
  less: "Chỉ đọc ba gạch đầu dòng bên trái và dòng cuối bên phải.",
  next: "Vậy mô hình tra cứu còn thiếu những gì?",
});

slide("NOI_DUNG", "Đặt vấn đề", "Vấn đề và khoảng trống nghiên cứu");
d.table(MX, 1.6, [6.2, 5.9], [
  ["Hạn chế của mô hình tra cứu", "Chữ ký số đã giải quyết?"],
  ["Bên xác minh không tự kiểm được", "Có"],
  ["Mỗi lần tra cứu để lại dấu vết ai được kiểm", "Có"],
  ["Không biểu diễn “đơn vị nào có quyền cấp loại văn bằng nào”", { text: "Chưa", color: HEX.red, bold: true }],
], { fontSize: T, rowH: 0.55, heights: [0.5], inner: true });
bl(MX, 4.05, CW, 2.8, [
  ["Blockcerts: ", "chữ ký và gốc neo đều đúng nhưng vẫn bị mạo danh bên phát hành (Baldi 2019)"],
  ["EBSI, Indy/Sovrin, ví EUDI: ", "thẩm quyền nằm ngoài chuỗi hoặc chỉ ở cấp quốc gia"],
  ["Khoảng trống: ", "thẩm quyền kiểm chứng được, và neo văn bằng không lộ người nhận"],
]);
notes(1.0, {
  say: "Ba giới hạn của mô hình tra cứu. Mật mã giải quyết hai giới hạn đầu: bên xác minh tự kiểm, không qua trung tâm. Giới hạn thứ ba là thẩm quyền: một chữ ký hợp lệ chỉ chứng minh người giữ khóa đã ký, không chứng minh người đó có quyền cấp.",
  stress: "Ví dụ Blockcerts: mọi thứ mật mã đều đúng mà vẫn bị mạo danh.",
  more: "EBSI: bên xác minh lần ngược chuỗi công nhận, việc cấp không đi qua sổ cái. Indy: vai endorser chỉ là quyền ghi sổ, không phải quyền cấp theo loại văn bằng. EUDI: danh sách tin cậy cấp quốc gia, không mô tả cơ cấu ủy quyền trong một trường. Rà soát 63 bài (de Alwis 2025): vấn đề chính là thiếu khung quản trị.",
  less: "Chỉ nói dòng 'Chưa' của bảng và dòng khoảng trống.",
  next: "Từ đó, khóa luận đặt ra ba mục tiêu.",
});

slide("NOI_DUNG", "Đặt vấn đề", "Mục tiêu, phạm vi và phương pháp");
d.table(MX, 1.6, [3.6, 8.5], [
  ["Mục tiêu", "Tiêu chí hoàn thành"],
  ["1. Kiến trúc trọn vòng đời", "Chạy từ đăng ký định danh tới thu hồi; chuỗi không chứa người nhận"],
  ["2. Khung quản trị niềm tin", "Phạm vi, thời hạn, ủy quyền, thu hồi do hợp đồng thi hành"],
  ["3. Hiện thực và đánh giá", "Giả mạo bị phát hiện đúng nguyên nhân; chi phí, hiệu năng đo nhiều lượt"],
], { fontSize: T, rowH: 0.7, heights: [0.5], inner: true });
bl(MX, 4.6, CW, 2.2, [
  ["Phạm vi: ", "ĐHQGHN (một gốc, nhiều trường thành viên); văn bằng đại học; mạng thử nghiệm Movement"],
  ["Phương pháp: ", "khoa học thiết kế (Peffers 2007)"],
]);
notes(0.75, {
  say: "Ba mục tiêu tương ứng ba câu hỏi: kiến trúc có trọn vòng đời mà tối thiểu dữ liệu không; thẩm quyền có viết thành mã được không; và có khả thi về chi phí, hiệu năng không. Chưa tích hợp hệ thống đào tạo thật, chưa nghiên cứu với người dùng.",
  stress: "Tiêu chí được đặt trước khi thiết kế, để cuối bài đối chiếu lại.",
  more: "Chọn ĐHQGHN vì cấu trúc một gốc nhiều đơn vị cấp giống hệ thống giáo dục cấp quốc gia.",
  less: "Chỉ đọc cột mục tiêu.",
  next: "Sang giải pháp, bắt đầu từ kiến trúc tổng thể.",
});

// ======================================================================= GIẢI PHÁP
d.section("Giải pháp");
slide("NOI_DUNG", "Giải pháp", "Kiến trúc hệ thống");
const bandX = MX, bandW = 10.0, modX = MX + 2.5, modW = 1.8, gap = 0.1;
const bands = [
  { y: 1.6, fill: C.chain, name: "Hợp đồng Move", mods: ["did_registry", "authority", "status_list", "vc_anchor"] },
  { y: 3.35, fill: C.svc, name: "Dịch vụ Go", mods: ["Chỉ mục", "Hộp thư mù", "Kho chia sẻ", "Nhật ký"] },
  { y: 5.1, fill: C.actor, name: "Trình duyệt", mods: ["Ví", "Két văn bằng", "Bộ xác minh", "Ký giao dịch"] },
];
bands.forEach((b) => {
  d.box(bandX, b.y, bandW, 1.3, { shape: "rrect", r: 0.04, fill: b.fill, line: "B6C2CF", lineW: 0.75 });
  d.text(bandX + 0.2, b.y, 2.3, 1.3, b.name, { bold: true, fontSize: 19, valign: "middle" });
  b.mods.forEach((t, j) => d.node(modX + j * (modW + gap), b.y + 0.25, modW, 0.8, t, null, { fontSize: 16, line: "B6C2CF" }));
});
arrow(10.95, 5.1, 10.95, 2.9, { color: HEX.accent, width: 2 });
arrow(12.55, 2.9, 12.55, 5.1, { color: HEX.accent, width: 2, dash: "dash" });
d.text(11.05, 3.35, 1.45, 0.7, "gửi giao dịch", { fontSize: 16, color: HEX.accent, valign: "middle" });
d.text(11.05, 4.15, 1.45, 0.7, "đọc trạng thái", { fontSize: 16, color: HEX.accent, align: "right", valign: "middle" });
notes(1.25, {
  say: "Ba lớp được tách theo câu hỏi: nếu bị chiếm thì mất gì. Chuỗi giữ quy tắc; dịch vụ chỉ là chỉ mục và hộp thư, không giữ khóa, không đọc nội dung; trình duyệt giữ khóa và bản rõ. Hai mũi tên bên phải: trình duyệt nói chuyện thẳng với chuỗi, không qua dịch vụ.",
  stress: "Dịch vụ bị chiếm chỉ từ chối phục vụ được, không biến được văn bằng giả thành hợp lệ.",
  more: "Chuỗi là nguồn sự thật, CSDL chỉ là chỉ mục: mọi ghi phải kèm mã giao dịch; dịch vụ kiểm giao dịch đúng hàm, đúng người gửi, đúng tham số rồi hỏi lại trạng thái hiện tại để chống phát lại.",
  less: "Chỉ chỉ vào ba lớp và hai mũi tên.",
  next: "Mỗi thực thể bắt đầu bằng một định danh số.",
});

slide("NOI_DUNG", "Giải pháp", "Định danh số did:vnu");
d.box(MX, 1.65, 5.6, 0.75, { shape: "rrect", r: 0.04, fill: HEX.soft, line: "B6C2CF", lineW: 0.75 });
d.text(MX + 0.2, 1.65, 5.2, 0.75, "did:vnu:0x<64 ký tự hex>", { fontSize: 22, bold: true, valign: "middle", color: HEX.accent });
bl(MX, 2.75, 5.6, 4.0, [
  "Phần cuối là địa chỉ ví: chỉ chủ địa chỉ đăng ký được",
  "DID Document nằm ngoài chuỗi, chuỗi giữ giá trị băm",
  "Cùng hợp đồng với sổ thẩm quyền",
]);
d.table(6.5, 1.65, [1.5, 2.1, 2.6], [
  ["Thao tác", "Ai thực hiện", "Ràng buộc"],
  ["Tạo", "chủ địa chỉ", "mỗi địa chỉ một DID"],
  ["Đọc", "bất kỳ ai", "không cần tài khoản"],
  ["Cập nhật", "chủ địa chỉ", "phiên bản phải khớp"],
  ["Tạm ngưng", "chủ, quản trị viên", "chủ chỉ mở khóa của mình"],
  ["Thu hồi", "thực thể gốc", "vĩnh viễn"],
], { fontSize: 16, rowH: 0.6, heights: [0.5], inner: true });
notes(1.0, {
  say: "Phương thức did:vnu được đặc tả theo DID Core với đủ bốn thao tác. Định danh gắn với địa chỉ ví, nên hợp đồng tự kiểm được người đăng ký là chủ địa chỉ. Tài liệu DID nằm ngoài chuỗi, chuỗi chỉ giữ băm; bên tra cứu tự tải tài liệu, tính lại băm, khớp mới dùng khóa.",
  stress: "Sổ định danh và sổ thẩm quyền cùng một hợp đồng: một lần đọc chuỗi trả lời cả 'khóa này của ai' lẫn 'đơn vị này có quyền gì'.",
  more: "Thừa nhận: tên đơn vị cấp hiện là nhãn tự khai, chưa được xác nhận trên chuỗi; DID chưa đăng ký với W3C; xoay khóa chưa hiện thực nên lộ khóa phải chuyển sang định danh mới.",
  less: "Chỉ đọc cú pháp và gạch đầu dòng thứ nhất.",
  next: "Định danh cho biết khóa của ai; khung quản trị cho biết người đó được làm gì.",
});

slide("NOI_DUNG", "Giải pháp", "Khung quản trị thẩm quyền");
["Thực thể gốc (ĐHQGHN)", "Quản trị viên", "Đơn vị cấp", "Đơn vị cấp dưới"].forEach((a, i) => {
  const y = 1.65 + i * 1.25;
  d.node(MX, y, 3.3, 0.8, a, null, { fontSize: 17, fill: i === 0 ? C.actor : HEX.white });
  if (i < 3) arrow(MX + 1.65, y + 0.8, MX + 1.65, y + 1.25);
});
head(4.4, 1.6, 8.3, "Hợp đồng kiểm khi ủy quyền lại");
bl(4.4, 2.1, 8.3, 1.6, [
  "Phạm vi con ⊆ phạm vi cha (mặt nạ bit theo loại văn bằng)",
  "Thời hạn không vượt thời hạn của bên ủy quyền",
  "Tối đa hai cấp, quyền ủy quyền không truyền tiếp",
], B, 4);
d.table(4.4, 3.95, [3.4, 1.2, 1.0, 2.7], [
  ["Yêu cầu (cha: M = 43, hạn 2028)", "Mặt nạ", "Hạn", "Kết quả"],
  ["Cử nhân và bảng điểm", "9", "2027", { text: "chấp nhận", color: HEX.accent, bold: true }],
  ["Thêm bằng tiến sĩ", "13", "2027", { text: "từ chối: vượt phạm vi", color: HEX.red }],
  ["Cử nhân, vô thời hạn", "1", "0", { text: "từ chối: vượt hạn", color: HEX.red }],
], { fontSize: 16, rowH: 0.55, heights: [0.55], inner: true });
notes(1.0, {
  say: "Chuỗi thẩm quyền bốn vai trò. Phạm vi là mặt nạ bit theo loại văn bằng; kiểm tập con chỉ là một phép AND. Bảng là ví dụ thật của hợp đồng: dòng cuối là trường hợp biên dễ bỏ sót vì 0 nghĩa là vô hạn.",
  stress: "Câu 'đơn vị này có đang được ủy quyền cấp loại văn bằng này không' trở thành câu hỏi bên xác minh tự tra được.",
  more: "Thu hồi lan xuống cấp dưới nhưng không vô hiệu hóa văn bằng đã cấp đúng thẩm quyền. Thu hồi dễ hơn cấp, nhưng vai trò đang bị tạm ngưng thì không tự thu hồi được. Thao tác không lùi được chỉ thực thể gốc làm; chuyển quyền gốc qua hai bước. Phạm vi theo loại văn bằng, chưa theo ngành.",
  less: "Bỏ bảng, chỉ nói chuỗi bốn vai trò và ba ràng buộc.",
  next: "Văn bằng được ghi lên chuỗi thế nào mà không lộ người nhận?",
});

slide("NOI_DUNG", "Giải pháp", "Neo văn bằng theo lô");
const lx = MX + 0.1, sp = 1.55, vcY = 4.6, leafY = 3.65, midY = 2.7, rootY = 1.75;
for (let i = 0; i < 4; i++) {
  const x = lx + i * sp;
  d.node(x, vcY, 1.3, 0.62, `VC${i + 1}`, null, { fontSize: 16, fill: C.actor });
  d.node(x, leafY, 1.3, 0.55, `ℓ${i + 1}`, null, { fontSize: 16, line: i === 0 ? HEX.red : undefined, lineW: i === 0 ? 2 : 1 });
  arrow(x + 0.65, vcY, x + 0.65, leafY + 0.55);
}
for (let j = 0; j < 2; j++) {
  const x = lx + 0.775 + j * 3.1;
  d.node(x, midY, 1.3, 0.55, j ? "n34" : "n12", null, { fontSize: 16, line: j ? HEX.red : undefined, lineW: j ? 2 : 1 });
  arrow(lx + j * 3.1 + 0.65, leafY, x + 0.4, midY + 0.55);
  arrow(lx + j * 3.1 + 2.2, leafY, x + 0.9, midY + 0.55);
}
d.node(lx + 2.2, rootY, 1.8, 0.58, "gốc R", null, { fontSize: 17, fill: C.chain, line: C.line });
arrow(lx + 1.425, midY, lx + 2.7, rootY + 0.58);
arrow(lx + 4.525, midY, lx + 3.5, rootY + 0.58);
d.text(MX, 5.55, 6.4, 0.45, "Bằng chứng của VC2: ℓ1, n34", { fontSize: 17, color: HEX.red });
d.line(7.2, 1.6, 7.2, 6.75, { arrow: false, color: HEX.rule, width: 0.75 });
head(7.5, 1.6, 5.25, "Trên chuỗi");
bl(7.5, 2.1, 5.25, 1.9, [
  "Gốc R, đơn vị cấp, loại văn bằng, chỉ số trạng thái của lô",
  "Dải bit: đã dùng, thu hồi, tạm ngưng",
]);
head(7.5, 4.1, 5.25, "Không có");
bl(7.5, 4.6, 5.25, 1.2, ["Người nhận, nội dung, băm từng văn bằng"]);
d.text(7.5, 5.6, 5.25, 0.9, "Tới 256 văn bằng mỗi giao dịch", { fontSize: B });
notes(1.25, {
  say: "Đơn vị cấp gom tối đa 256 văn bằng cùng loại thành một cây Merkle và chỉ ghi gốc lên chuỗi, cùng danh sách chỉ số trạng thái của lô. Trạng thái dùng dải bit theo chuẩn W3C, mỗi đơn vị 131.072 chỉ số, không tái sử dụng. Người học giữ bằng chứng (các nút viền đỏ, tối đa 8 nút); bên xác minh cần cả văn bằng lẫn bằng chứng mới kiểm được.",
  stress: "Chuỗi không còn là 'máy xác nhận' nội dung. Thí nghiệm C sẽ đo điều này.",
  more: "Hai byte tiền tố tách miền lá và nút trong; chỉ số chọn ngẫu nhiên để không lộ thứ tự cấp; cái giá là danh sách chỉ số công khai nên tập ẩn danh của một văn bằng là lô. Thực thể gốc thu hồi cả lô bằng một giao dịch. Dải đầy (5.000 văn bằng/năm thì khoảng 26 năm) thì phê duyệt địa chỉ ký mới.",
  less: "Chỉ nói cây và hai khối 'trên chuỗi / không có'.",
  next: "Văn bằng được giao tới người học qua đâu?",
});

slide("NOI_DUNG", "Giải pháp", "Hộp thư mù");
d.node(MX, 1.75, 3.0, 0.9, "Đơn vị cấp", null, { fontSize: 18, fill: C.actor });
d.node(MX + 4.55, 1.75, 3.0, 0.9, "Dịch vụ", null, { fontSize: 18, fill: C.svc });
d.node(MX + 9.1, 1.75, 3.0, 0.9, "Ví người học", null, { fontSize: 18, fill: C.actor });
arrow(MX + 3.0, 2.2, MX + 4.55, 2.2);
arrow(MX + 9.1, 2.05, MX + 7.55, 2.05);
arrow(MX + 7.55, 2.4, MX + 9.1, 2.4, { dash: "dash" });
d.text(MX + 3.0, 1.35, 1.55, 0.4, "phong bì", { fontSize: 16, align: "center" });
d.text(MX + 7.55, 1.35, 1.55, 0.4, "quét", { fontSize: 16, align: "center" });
d.text(MX + 7.55, 2.5, 1.55, 0.4, "bản mã", { fontSize: 16, align: "center" });
const col = (x, h, items) => { head(x, 3.2, 3.6, h); bl(x, 3.7, 3.6, 3.0, items, 17, 8); };
col(MX, "Niêm phong", ["Mã hóa nội dung một lần", "Bọc khóa cho người học và chính mình", "Ghi người nhận bằng thẻ mù"]);
col(MX + 4.55, "Dịch vụ lưu", ["Phong bì theo thẻ", "Không lưu người nhận", "Xóa 30 ngày sau khi nhận"]);
col(MX + 9.1, "Ví tự dò", ["Tải mọi thẻ, tự so trên máy", "Mở phong bì của mình", "Kiểm với chuỗi, cất vào két"]);
notes(0.75, {
  say: "Văn bằng được mã hóa đầu cuối cho người học và đơn vị cấp (X25519, HKDF). Thay vì ghi địa chỉ người học, phong bì mang một thẻ chỉ hai bên tính được. Ví tải cả danh sách thẻ và tự so trên máy, rồi mở các phong bì của mình kèm bí mật nhận mà dịch vụ chỉ giữ giá trị băm.",
  stress: "Trả cả danh sách thẻ là có chủ đích: nếu ví hỏi 'thẻ này có phong bì không', nhịp truy vấn đã lộ ví nào nhận bao nhiêu văn bằng.",
  more: `Cái giá: chi phí quét tăng theo tổng số phong bì của hệ thống, khoảng ${M.IBPER} ms mỗi phong bì; khôi phục ví với ${M.IBNMAX} phong bì mất khoảng ${M.IBTMAX} s trên máy tính. Phong bì đã nhận bị xóa sau 30 ngày, nhưng phong bì chưa nhận chưa có hạn xóa. Không có khóa lưu giữ của trường: mất khóa thì đơn vị cấp cấp lại.`,
  less: "Chỉ nói sơ đồ trên và cột giữa.",
  next: "Cuối vòng đời là xác minh.",
});

slide("NOI_DUNG", "Giải pháp", "Xác minh trong trình duyệt");
d.table(MX, 1.65, [2.6, 5.9, 3.6], [
  ["Nhóm phép kiểm", "Kiểm gì", "Hỏng nghĩa là"],
  ["Toàn vẹn", "Chữ ký người học, bằng chứng Merkle", { text: "nội dung bị sửa", color: HEX.red }],
  ["Đơn vị cấp", "Chữ ký đơn vị cấp; gốc R do đúng đơn vị neo", { text: "mạo danh", color: HEX.red }],
  ["Hiệu lực", "Bit thu hồi, tạm ngưng; thời hạn; đúng người", { text: "đã thu hồi, hết hạn", color: HEX.red }],
], { fontSize: T, rowH: 0.75, heights: [0.5], inner: true });
bl(MX, 4.6, CW, 2.2, [
  "Kết luận: hợp lệ, không hợp lệ (kèm nhóm hỏng), hoặc chưa xác minh được",
  "Chuỗi không trả lời thì không bao giờ tính là đạt",
  "Tải cả dải bit, không gửi chỉ số văn bằng đang kiểm",
]);
notes(1.0, {
  say: "Bộ xác minh chạy trên máy bên xác minh, chỉ cần nút đầy đủ của chuỗi. Ba nhóm phép kiểm cho biết văn bằng hỏng vì sao: sửa nội dung, mạo danh, hay đã bị thu hồi.",
  stress: "Không trả lời thì không đạt; đọc cả dải bit nên nút đầy đủ không biết văn bằng nào đang được kiểm; báo cáo của máy chủ chỉ để tham khảo, mặc định tắt.",
  more: "Phép 'đơn vị còn được tin cậy' chỉ là cảnh báo: đơn vị bị tạm ngưng sau khi cấp thì văn bằng thật vẫn hợp lệ. Bản trình bày chưa gắn với bên xác minh nên liên kết bị chuyển tiếp vẫn hợp lệ (nêu ở hạn chế).",
  less: "Chỉ nói ba nhóm và dòng 'không trả lời thì không đạt'.",
  next: "Hệ thống chạy thật trông như thế nào.",
});

// ======================================================================= GIAO DIỆN
// Ảnh giao diện chụp trên hệ thống thật, cắt bằng tools/crop_ui.py.
d.section("Giao diện");
const framed = (f, x, y, w, h, alt) => { d.image(A(f), x, y, w, h, alt); d.box(x, y, w, h, { line: HEX.rule, lineW: 0.75 }); };
slide("NOI_DUNG", "Giao diện", "Giao diện: đơn vị cấp và quản trị viên");
d.text(MX, 1.45, 5.9, 0.4, "Đơn vị cấp lập lô", { fontSize: 17, bold: true });
framed("issuer.png", MX, 1.9, 5.9, 4.89, "Biểu mẫu cấp lô của đơn vị cấp");
d.text(6.85, 1.45, 5.9, 0.4, "Quản trị viên phê duyệt đơn vị cấp", { fontSize: 17, bold: true });
framed("admin.png", 6.85, 1.9, 5.9, 3.07, "Bảng đơn vị cấp của quản trị viên");
notes(1.0, {
  say: "Ảnh chụp trên hệ thống đang chạy, nối mạng thử nghiệm Movement. Bên trái: đơn vị cấp lập một lô, một loại văn bằng, tối đa 256 người nhận, một lần ký. Bên phải: quản trị viên xem đơn vị cấp, cột trạng thái đọc thẳng từ hợp đồng.",
  stress: "Không có ô 'dán mã giao dịch': ví trong trình duyệt ký và gửi; dịch vụ chỉ ghi chỉ mục sau khi đối chiếu giao dịch với chuỗi.",
  more: "Nếu có máy, mở trang công khai để chạy luồng thật (cần mạng; nút đầy đủ công khai có giới hạn tần suất).",
  less: "Chỉ chỉ vào ảnh bên trái.",
  next: "Ở đầu bên kia, người học và nhà tuyển dụng thấy gì.",
});

slide("NOI_DUNG", "Giao diện", "Giao diện: người học và bên xác minh");
d.text(MX, 1.45, 5.9, 0.4, "Két văn bằng, chia sẻ bằng liên kết hoặc QR", { fontSize: 17, bold: true });
framed("vault.png", MX, 1.9, 5.9, 3.75, "Két văn bằng của người học");
d.text(6.85, 1.45, 5.9, 0.4, "Kết quả xác minh", { fontSize: 17, bold: true });
framed("verify-ok.png", 6.85, 1.9, 3.45, 2.86, "Báo cáo xác minh hợp lệ");
framed("verify-revoked-top.png", 6.85, 5.0, 5.9, 0.81, "Kết luận văn bằng đã bị thu hồi");
notes(1.0, {
  say: "Người học mở két, chọn văn bằng, tạo liên kết có hạn hoặc mã QR. Nhà tuyển dụng mở liên kết hay quét mã, không cần tài khoản; trình duyệt tự xác minh và hiện kết luận cùng nhóm phép kiểm. Ảnh dưới: văn bằng đã bị thu hồi.",
  stress: "Với văn bằng bị thu hồi, chữ ký vẫn hợp lệ về toán học; chỉ trạng thái trên chuỗi khác. Đây là lý do cần cả ba nhóm.",
  more: "Khi nút đầy đủ không trả lời: các phép cần chuỗi hiện 'không kiểm được', kết luận là chưa xác minh được (ảnh ở phụ lục báo cáo).",
  less: "Chỉ chỉ hai ảnh.",
  next: "Hệ thống chạy được; câu hỏi tiếp theo là nó có đúng và có đắt không.",
});

// ======================================================================= THỰC NGHIỆM
d.section("Thực nghiệm");
slide("NOI_DUNG", "Thực nghiệm", "Đánh giá tính đúng");
d.table(MX, 1.6, [6.3, 2.6, 3.2], [
  ["Phép kiểm", "Kết quả", "Môi trường"],
  ["Ma trận giả mạo bộ xác minh (15 lớp)", `${M.HTOTAL} / ${M.HTOTAL}`, "cách ly"],
  ["Kiểm thử hợp đồng Move", `${M.MOVEN} / ${M.MOVEN}`, "cách ly"],
  ["Đột biến: hợp đồng · dịch vụ · giao diện", `${M.MUTMOVE} · ${M.MUTGO} · ${M.MUTUI}`, "cách ly"],
  ["Đối chiếu giao dịch với chuỗi", M.GOTXB.replace("/", " / "), "cách ly"],
  ["Luồng nghiệp vụ", `${M.LvFlowBiz} / ${M.LvFlowBiz}`, "mạng thử nghiệm"],
  ["Quản trị theo lô", `${M.LvNewPass} / ${M.LvNewN}`, "mạng thử nghiệm"],
  ["Giao diện công khai", `${M.LvUiN} / ${M.LvUiRuns} lượt`, "mạng thử nghiệm"],
], { fontSize: T, rowH: 0.6, heights: [0.5], inner: true, align: ["left", "center", "left"] });
notes(1.25, {
  say: `Tính đúng kiểm theo hai tầng. Trong môi trường cách ly: ma trận giả mạo (13 lớp giả mạo, 2 lớp đối chứng, mỗi lớp ${M.HREPS} biến thể) trên bộ xác minh với một bản giả của chuỗi, kiểm thử hợp đồng (${M.MOVEVIOL} phép dựng hành vi vi phạm), và kiểm thử đột biến ở cả ba lớp. Trên mạng thử nghiệm: luồng nghiệp vụ bằng giao dịch thật, quản trị theo lô và giao diện công khai.`,
  stress: "Mỗi lớp bị từ chối ở đúng nhóm phép kiểm. Hai lớp khó nhất: sửa điểm rồi tự ký lại (chỉ bị bắt ở bằng chứng Merkle và chữ ký đơn vị cấp) và mạo danh đơn vị cấp bằng khóa tự sinh (chỉ bị bắt khi hỏi chuỗi gốc do ai neo).",
  more: `Đột biến viết tay, gỡ từng rào chắn một rồi đòi phải có phép kiểm chuyển sang thất bại; mẫu sống sót là đột biến tương đương. 9.000 biến thể phủ các lớp đã định nghĩa, không phải tỉ lệ phát hiện; chưa kiểm thử xâm nhập độc lập. Ngoài ra có ${M.LvFlowObs} hành vi chỉ ghi nhận.`,
  less: "Chỉ đọc dòng đầu, dòng đột biến và dòng luồng nghiệp vụ.",
  next: "Chuỗi có lộ gì về văn bằng không?",
});

slide("NOI_DUNG", "Thực nghiệm", "Thí nghiệm C: tấn công dò trên dữ liệu chuỗi");
const or = D.oracle;
d.table(MX, 1.6, [4.9, 2.4, 2.2, 2.6], [
  ["Thứ có trên chuỗi", "Kết quả dò", "Số lần thử", "Thời gian (ms)"],
  ...or.slice(1).map((r) => [r[0].replace("Neo từng văn bằng: băm công khai", "Neo từng văn bằng (định danh + băm)"),
    { text: r[1], color: r[1].startsWith("khôi") ? HEX.red : HEX.accent, bold: true }, r[2], r[3]]),
], { fontSize: T, rowH: 0.55, heights: [0.5], inner: true, align: ["left", "center", "right", "right"] });
bl(MX, 5.05, CW, 1.8, [
  `Kẻ tấn công biết mẫu văn bằng, dò ${M.BSPACE} tổ hợp xếp loại, năm, điểm`,
  "Lô một văn bằng: gốc chính là lá, dò được nếu biết định danh",
]);
notes(1.0, {
  say: "Thí nghiệm C dựng một tấn công dò thật. Với cách neo từng văn bằng, bản ghi trên chuỗi có sẵn định danh cạnh giá trị băm, nên kẻ biết mẫu khôi phục đúng các thuộc tính dưới một giây. Với gốc của lô từ hai văn bằng trở lên, thử hết không gian vẫn thất bại, vì thiếu các nút anh em.",
  stress: "Khác biệt là định tính, không phải mức độ.",
  more: "Lô một văn bằng gồm cả mọi lần cấp lại; khắc phục bằng lá đệm ngẫu nhiên, không đổi hợp đồng. Hướng dẫn EDPB 02/2025 coi băm không muối của dữ liệu cá nhân là nhìn chung không đủ. Kết quả không áp dụng cho bên nắm CSDL dịch vụ, vì chỉ mục còn lưu định danh và băm.",
  less: "Chỉ so dòng đầu và dòng N=2.",
  next: "Giữ kín như vậy có làm chậm xác minh không?",
});

slide("NOI_DUNG", "Thực nghiệm", "Thí nghiệm B: thời gian xác minh");
const vcIn = { 64: M.LvVerVcd, 256: M.LvVerVce };
const kLab = D.verifyBitstring.map((p) => (vcIn[p.x] ? `${p.x} (${vcIn[p.x]})` : String(p.x)));
d.chart("line", [
  { name: "Trung vị đo", labels: kLab, values: D.verifyBitstring.map((p) => +p.y.toFixed(2)) },
  { name: "Đã trừ khoảng nghỉ của bộ đo", labels: kLab, values: D.verifyNet.map((p) => +p.y.toFixed(2)) },
], MX, 1.55, 7.8, 5.2, { colors: [HEX.accent, "94A3B8"], opt: {
  lineSize: 2.5, lineDataSymbol: "circle", lineDataSymbolSize: 8, showValue: false,
  showCatAxisTitle: true, catAxisTitle: "Kích thước lô k (số văn bằng trong bản trình bày)", showValAxisTitle: true, valAxisTitle: "Giây",
  valAxisMinVal: 0, valAxisMaxVal: 5, valAxisMajorUnit: 1, valAxisLabelFormatCode: "0" } });
bl(8.8, 1.7, 3.95, 5.0, [
  `${M.LvVerMinAll}–${M.LvVerMaxAll} s trên nút công khai`,
  `${M.LvVerViews} lời gọi chuỗi, không phụ thuộc số văn bằng`,
  `Giao diện công khai: ${M.LvUiVer} s lần đầu`,
  "Chặn nút đầy đủ: chưa xác minh được",
]);
notes(1.0, {
  say: `Thí nghiệm B đo trên hợp đồng đang chạy, ${M.LvVerRounds} lượt mỗi điểm. Bộ xác minh tải cả ba dải bit một lần và hỏi gốc cùng danh sách chỉ số của lô, nên luôn là ${M.LvVerViews} lời gọi dù bản trình bày có 1 hay ${M.LvVerVce} văn bằng; đường gần như phẳng.`,
  stress: "Tính chất riêng tư không phải trả bằng thời gian. Chặn nút đầy đủ thì sau khoảng " + M.LvUiDown + " s kết luận là chưa xác minh được, không bao giờ là hợp lệ.",
  more: `Đường xám (${M.LvVerNetMinAll}–${M.LvVerNetMaxAll} s) là cận dưới; bộ đo chèn khoảng nghỉ để không chạm hạn mức của nút công khai. Tải lại giao diện ${M.LvUiWarm} s. Điểm k = 1 chậm nhất có thể do khởi động lạnh kết nối, chưa kiểm.`,
  less: "Chỉ đọc hai dòng đầu bên phải.",
  next: "Còn chi phí ghi lên chuỗi thì sao?",
});

slide("NOI_DUNG", "Thực nghiệm", "Thí nghiệm E: chi phí gas");
const cost = D.cost.filter((r) => r[1].startsWith("đo") && !r[0].includes("lô đầu tiên"));
const costLab = cost.map((r) => r[0].replace(/Neo từng văn bằng \(k=1\).*/, "Neo lẻ (k = 1)").replace(/Neo lô, k=(\d+)/, "Lô k = $1"));
const costVal = cost.map((r) => +r[2].replace(/\./g, ""));
d.chart("bar", [{ name: "Gas mỗi văn bằng (trung vị đo)", labels: costLab, values: costVal }],
  MX, 1.55, 7.2, 5.2, { legend: false, colors: [HEX.accent], opt: {
    barDir: "col", showValue: true, dataLabelPosition: "outEnd", dataLabelFormatCode: "#,##0", barGapWidthPct: 70,
    showValAxisTitle: true, valAxisTitle: "Gas mỗi văn bằng", valAxisMinVal: 0, valAxisLabelFormatCode: "#,##0" } });
bl(8.2, 1.7, 4.55, 5.0, [
  `Neo lẻ: ${M.LvSingle} gas`,
  `Lô 256: ${M.LvPere} gas mỗi văn bằng`,
  `Rẻ hơn khoảng ${M.LvRatioMeas} lần`,
  `Đợt ${M.LvCohort} người: ${M.LvCohortBatches} giao dịch, khoảng ${M.LvCohortBatchMove} MOVE`,
]);
notes(1.0, {
  say: `Thí nghiệm E dùng ${M.LvTxN} giao dịch thật của ${M.LvRoundsAll} lượt chạy trọn vòng đời. Gas mỗi văn bằng giảm mạnh khi lô lớn: neo lẻ ${M.LvSingle} gas, lô 256 chỉ ${M.LvPere} gas. Một đợt ${M.LvCohort} người neo lẻ cần ${M.LvCohort} giao dịch, khoảng ${M.LvCohortSingleMove} MOVE.`,
  stress: `Phần đắt là phí lưu trữ khi tạo khối dải bit mới, do chỉ số chọn ngẫu nhiên; đó là cái giá đo được của việc không lộ thứ tự cấp. Mô hình gas: ${M.LvTotA} + ${M.LvTotK}·k + ${M.LvTotC}·c + ${M.LvTotF}·f, R² = ${M.LvTotRsq} trên ${M.LvRegN} giao dịch.`,
  more: `Theo mô hình, lô 256 không quá khoảng ${M.LvWcPere} gas mỗi văn bằng ngay cả khi dải bit còn trống (ngoại suy). MOVE trên mạng thử nghiệm không có giá, nên khóa luận không quy ra tiền.`,
  less: "Chỉ đọc dòng lô 256 và dòng đợt 5.000 người.",
  next: "Từ góc người dùng: phát hành mất bao lâu.",
});

slide("NOI_DUNG", "Thực nghiệm", "Thời gian phát hành một lô");
d.table(MX, 1.6, [0.9, 1.45, 1.25, 1.45, 1.3, 1.45], [
  ["k", "Dựng lô", "Neo", "Chỉ mục", "Tổng", "Hộp thư"],
  ...D.e2e.slice(1).map((r) => [r[0], r[1], r[2], r[3], { text: r[4], bold: true }, r[5]]),
], { fontSize: T, rowH: 0.55, heights: [0.5], inner: true, align: ["center", "right", "right", "right", "right", "right"] });
d.text(MX, 5.1, 7.8, 0.4, "Trung vị, mili giây, 10 lượt", { fontSize: 16 });
const tx = (name) => (D.txGas.find((r) => r[0].startsWith(name)) || [])[2];
d.line(8.45, 1.6, 8.45, 6.6, { arrow: false, color: HEX.rule, width: 0.75 });
head(8.75, 1.6, 4.0, "Gas giao dịch quản trị");
bl(8.75, 2.15, 4.0, 3.2, [
  `Thu hồi cả lô: ${M.LvRootRev}`,
  `Gia hạn đơn vị cấp: ${M.LvRenew}`,
  `Cấp lại một văn bằng: ${M.LvReissue}`,
  `Tạm ngưng lô 64: ${tx("Tạm ngưng lô 64")}`,
]);
d.text(8.75, 4.5, 4.0, 0.9, `Mỗi thao tác ghi: ${M.LvLatP} s`, { fontSize: B, bold: true });
notes(0.75, {
  say: `Phát hành một văn bằng mất ${M.LvIssa} giây, một lô 256 văn bằng ${M.LvIsse} giây. Dựng lô: ký, dựng cây, niêm phong trong trình duyệt. Neo: từ lúc ký tới khi chuỗi xác nhận. Hộp thư: tới khi ví người học thấy phong bì đầu tiên.`,
  stress: `Mọi thao tác ghi mất trung vị ${M.LvLatP} s từ lúc ví chuẩn bị tới khi chuỗi xác nhận. Với lô lớn, phần lớn thời gian nằm ở bước dịch vụ kiểm và ghi chỉ mục.`,
  more: `Với lô 64 và 256, thời gian tới khi ví thấy phong bì phân tán lớn (trung vị ${M.LvInbd} và ${M.LvInbe} ms), chưa tách được nguyên nhân.`,
  less: "Chỉ đọc cột Tổng.",
  next: "Tổng hợp lại so với mục tiêu ban đầu.",
});

// ======================================================================= KẾT LUẬN
d.section("Kết luận");
slide("NOI_DUNG", "Kết luận", "Đối chiếu mục tiêu");
d.table(MX, 1.6, [3.3, 5.6, 3.2], [
  ["Mục tiêu", "Kết quả", "Mức độ"],
  ["1. Kiến trúc trọn vòng đời", "Chạy trên mạng thử nghiệm; chuỗi không chứa người nhận", "Đạt ở tầng chuỗi"],
  ["2. Khung quản trị niềm tin", "Phạm vi, thời hạn, ủy quyền, thu hồi trong hợp đồng", { text: "Đạt", color: HEX.accent, bold: true }],
  ["3. Hiện thực, đánh giá", `${M.LvFlowPass} phép kiểm luồng; số đo ${M.LvRoundsAll} lượt`, "Đạt, chưa thử với người dùng"],
], { fontSize: T, rowH: 0.85, heights: [0.5], inner: true });
bl(MX, 5.1, CW, 1.7, [
  ["Đóng góp: ", "ghép thẩm quyền kiểm chứng được trên chuỗi với neo theo lô không lộ người nhận"],
]);
notes(1.0, {
  say: "Đối chiếu với tiêu chí đặt từ đầu. Mục tiêu một đạt ở tầng chuỗi; tầng dịch vụ còn lộ siêu dữ liệu. Mục tiêu hai đạt. Mục tiêu ba đạt ở mức kiểm chứng khái niệm.",
  stress: "Điểm mới không phải một nguyên thủy mật mã mới, mà là cách ghép để trả lời cùng lúc: nội dung có bị sửa không, đơn vị có thẩm quyền không, hạ tầng công khai có biết ai nhận văn bằng nào không.",
  more: "Truy vấn ủy quyền là phần mà TRQP 2.0 của Trust over IP còn để cho phiên bản sau. Khoảng trống G6 (nghiên cứu với người dùng) còn để ngỏ.",
  less: "Chỉ đọc cột mức độ.",
  next: "Những gì chưa làm được.",
});

slide("NOI_DUNG", "Kết luận", "Hạn chế");
d.table(MX, 1.6, [5.6, 6.5], [
  ["Hạn chế", "Hướng xử lý"],
  ["Còn phải tin nút đầy đủ, khóa gốc, nơi phục vụ giao diện", "Đối chiếu nhiều nút; đa chữ ký cho gốc"],
  ["Tên đơn vị cấp chưa xác nhận trên chuỗi", "Đưa tên, mã cơ sở vào chứng thư phê duyệt"],
  ["Văn bằng gửi đi đủ mọi trường (cả ngày sinh)", "Tiết lộ chọn lọc (SD-JWT, BBS)"],
  ["Lô một văn bằng dò được", "Lá đệm ngẫu nhiên"],
  ["Bản trình bày chưa gắn bên xác minh", "Thách thức dùng một lần (OpenID4VP)"],
  ["Chưa đo trên điện thoại, chưa có người dùng thật", "Đo trên di động, đánh giá khả dụng"],
], { fontSize: 16, rowH: 0.62, heights: [0.5], inner: true });
notes(1.0, {
  say: "Các hạn chế sắp theo mức ảnh hưởng tới luận điểm. Lớn nhất là ba điểm còn phải tin: kết luận của bên xác minh chỉ đứng vững khi nút đầy đủ, khóa gốc và nơi phục vụ mã giao diện không bị chiếm.",
  stress: "Tên đơn vị cấp: chuỗi đã có chỗ lưu băm chứng thư phê duyệt, phần còn thiếu là quy trình xác nhận tên của ĐHQGHN. Ngày sinh: chữ ký phủ toàn bộ nội dung nên muốn ẩn trường phải đổi cách ký từ lúc cấp.",
  more: "Thêm: chỉ mục dịch vụ còn băm từng văn bằng; phong bì chưa nhận chưa có hạn xóa; quét hộp thư khoảng 1 ms mỗi phong bì, khôi phục ví với 100.000 phong bì mất khoảng 1,5 phút; DID chưa xoay khóa được; phạm vi thẩm quyền theo loại văn bằng, chưa theo ngành; số đo mật mã chạy bằng Node.js trên máy tính.",
  less: "Đọc ba dòng đầu.",
  next: "Hướng phát triển.",
});

slide("NOI_DUNG", "Kết luận", "Hướng phát triển");
const fut = [
  ["Ngắn hạn", ["Xác nhận tên đơn vị cấp", "Lá đệm cho lô một văn bằng", "OpenID4VCI, OpenID4VP", "Đánh giá với người dùng"]],
  ["Hợp đồng", ["Xét đơn vị cấp theo thời điểm neo", "Tạm ngưng, mở lại cả gốc", "Đa chữ ký, ký ngưỡng"]],
  ["Dài hạn", ["Bổ trợ CSDL văn bằng quốc gia", "HEMIS sang VC 2.0", "Neo trên NDAChain, DNC-Chain", "eKYC qua VNeID", "Chứng minh không tiết lộ (ZKP)", "Chứng chỉ, lĩnh vực khác"]],
];
fut.forEach(([h, items], i) => {
  const x = MX + i * 4.1;
  if (i > 0) d.line(x - 0.2, 1.7, x - 0.2, 6.5, { arrow: false, color: HEX.rule, width: 0.75 });
  head(x, 1.6, 3.85, h);
  bl(x, 2.15, 3.85, 4.5, items);
});
notes(0.75, {
  say: "Ba nhóm hướng: các sửa đổi ngắn hạn trong tầm tay hệ thống; các thay đổi hợp đồng đã thiết kế nhưng chưa hiện thực; và dài hạn là đặt VNU-Trust thành lớp xác minh bổ trợ cho CSDL văn bằng quốc gia.",
  stress: "Hạ tầng nhà nước giữ thẩm quyền; lớp mật mã làm cho quyết định đó kiểm chứng được mà không để lại dấu vết ai đang được kiểm.",
  more: "Văn bằng trong ví là bằng chứng kỹ thuật, không thay bản gốc hay thông tin trích xuất từ CSDL quốc gia (TT 10/2026). OpenID4VCI làm kênh nhận song song hộp thư mù để ví của bên thứ ba dùng được. Chuyển sang chuỗi cấp phép như NDAChain là viết lại bốn mô-đun neo. eKYC qua VNeID lúc tạo ví thay cho giả định tài khoản đào tạo; ZKP cho mệnh đề như 'loại khá trở lên' mà không lộ điểm; khung thẩm quyền áp được cho chứng chỉ khác và chứng chỉ hành nghề.",
  less: "Chỉ đọc cột dài hạn.",
  next: "Kết thúc và cảm ơn.",
});

slide("KET_THUC", "Kết luận", "Em xin cảm ơn hội đồng và thầy hướng dẫn");
notes(0.25, {
  say: "Nhắc lại câu tóm tắt: bên xác minh tự kiểm được nội dung và thẩm quyền, còn chuỗi không biết ai nhận văn bằng nào. Cảm ơn và sẵn sàng nhận câu hỏi.",
  stress: "Câu tóm tắt.",
  more: "Mời hội đồng xem trực tiếp hệ thống nếu có mạng.",
  less: "Chỉ cảm ơn.",
  next: "Các slide dự phòng chỉ mở khi được hỏi.",
});

// ======================================================================= DỰ PHÒNG
d.section("Dự phòng");
slide("NOI_DUNG", "Dự phòng", "Dự phòng: vì sao dùng blockchain");
d.table(MX, 1.6, [4.3, 7.8], [
  ["Phương án", "Thiếu gì"],
  ["Trường ký, công khai khóa trên web", "Không thu hồi được; khóa không gắn với thẩm quyền"],
  ["Sổ ghi chỉ-thêm (Certificate Transparency)", "Chỉ ghi nhận, không chặn thao tác sai lúc xảy ra"],
  ["Hợp đồng thông minh", "Chặn ngay đơn vị không có thẩm quyền; ai cũng đọc được"],
], { fontSize: T, rowH: 0.75, heights: [0.5], inner: true });
bl(MX, 4.6, CW, 2.0, [
  "Chuỗi liên minh như NDAChain cũng đáp ứng",
  "Bản thử dùng mạng công khai để kiểm “xác minh không cần xin phép”",
]);
notes(0, { say: "Dùng khi hội đồng hỏi 'có cần blockchain không', 'vì sao chuỗi công khai'.", stress: "Lập luận biện minh cho một môi trường thi hành quy tắc, chưa biện minh cho chuỗi công khai; không khuyến nghị mạng công khai cho vận hành thật.", more: "-", less: "-", next: "Quay lại slide đang thảo luận." });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: so sánh với EBSI, Indy/Sovrin, ví EUDI");
d.table(MX, 1.6, [3.2, 4.6, 4.3], [
  ["Hệ thống", "Thẩm quyền bên phát hành", "Thi hành lúc nào"],
  ["EBSI", "Tổ chức kiểm định công nhận", "Bên xác minh lần ngược khi kiểm"],
  ["Indy/Sovrin", "Vai ghi sổ (endorser)", "Quyền cấp theo loại nằm ngoài sổ"],
  ["Ví EUDI", "Danh sách tin cậy cấp quốc gia", "Không mô tả ủy quyền trong trường"],
  [{ text: "Khóa luận", bold: true }, "Mặt nạ bit, thời hạn, ủy quyền hai cấp", "Hợp đồng chặn ngay lúc neo"],
], { fontSize: T, rowH: 0.7, heights: [0.5], inner: true });
notes(0, { say: "Dùng khi hỏi 'khác gì EBSI, Indy, EUDI'.", stress: "Khác ở thời điểm thi hành và độ mịn: phạm vi, thời hạn, giới hạn ủy quyền được hợp đồng kiểm ngay lúc neo, nên đơn vị vượt quyền bị từ chối từ đầu thay vì bị phát hiện về sau.", more: "-", less: "-", next: "Quay lại." });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: chi phí mật mã phía người dùng");
const cr = D.crypto;
d.table(MX, 1.6, [7.4, 1.6, 2.2, 0.9], [
  ["Thao tác (20 lượt, ms)", "p50", "min–max", "CV"],
  ...cr.filter((r, i) => [1, 2, 3, 5, 6, 7].includes(i)).map((r) => [r[0], r[1], r[2], r[4]]),
], { fontSize: T, rowH: 0.58, heights: [0.5], inner: true, align: ["left", "right", "right", "right"] });
d.text(MX, 5.85, CW, 0.5, `Quét hộp thư khi khôi phục ví: ${M.IBPER} ms mỗi phong bì; ${M.IBNMAX} phong bì ≈ ${M.IBTMAX} s`, { fontSize: B });
notes(0, { say: "Dùng khi hỏi về hiệu năng phía trình duyệt hoặc vì sao 600.000 vòng.", stress: `Mở ví chậm nhất (${M.APBKDF} ms) gần như toàn bộ là 600.000 vòng PBKDF2 có chủ đích (khuyến nghị OWASP). Đo bằng Node.js trên máy tính, chưa đo trên điện thoại.`, more: "-", less: "-", next: "Quay lại." });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: mất khóa, lộ khóa");
d.table(MX, 1.6, [3.0, 9.1], [
  ["Tình huống", "Xử lý"],
  ["Lộ khóa người học", "Tự tạm ngưng định danh; quản trị viên tạm ngưng đè lên"],
  ["Lộ khóa đơn vị cấp", "Tạm ngưng vai trò và lô nghi vấn; gốc thu hồi cả lô"],
  ["Mất máy", "Khôi phục ví bằng 12 từ, két bằng tệp sao lưu"],
  ["Mất hết khóa", "Đơn vị cấp cấp lại bằng một giao dịch"],
  ["Cả hai bên mất khóa", "Không khôi phục được nội dung"],
], { fontSize: T, rowH: 0.7, heights: [0.5], inner: true });
notes(0, { say: "Dùng khi hỏi về gánh nặng giữ khóa của người học hoặc lộ khóa đơn vị cấp.", stress: "Khi vai trò bị tạm ngưng, khóa lộ không tự thu hồi được văn bằng thật. Không có khóa lưu giữ của trường là lựa chọn có chủ đích. Xoay khóa DID chưa hiện thực.", more: "-", less: "-", next: "Quay lại." });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: phạm vi kết luận của đánh giá");
head(MX, 1.6, 5.9, "Kết luận được");
bl(MX, 2.15, 5.9, 4.6, [
  "Quy tắc phân quyền đúng trong các kịch bản đã kiểm",
  "13 lớp giả mạo bị từ chối đúng nhóm",
  "Chỉ đọc chuỗi không dò được văn bằng (lô ≥ 2)",
  "Gas và độ trễ chấp nhận được trên mạng thử nghiệm",
]);
d.line(6.65, 1.65, 6.65, 6.5, { arrow: false, color: HEX.rule, width: 0.75 });
d.text(6.95, 1.6, 5.8, 0.45, "Chưa kết luận được", { bold: true, fontSize: 20, color: HEX.red });
bl(6.95, 2.15, 5.8, 4.6, [
  "An toàn tuyệt đối (chưa kiểm thử xâm nhập độc lập)",
  "Khả dụng với người dùng",
  "Chi phí thật trên mạng chính",
  "Hành vi ở quy mô triển khai thật",
]);
notes(0, { say: "Dùng khi hỏi về độ tin cậy của đánh giá.", stress: "Kiểm thử là bằng chứng có phạm vi hữu hạn, không phải chứng minh hình thức; mô hình đe dọa do chính nghiên cứu định nghĩa.", more: "-", less: "-", next: "Quay lại." });

// ======================================================================= ghi
(async () => {
  const file = path.join(OUT, "slides.pptx");
  await d.write(file);
  await applyTheme(file, THEME);
  if (process.env.TRACE_OUT) fs.writeFileSync(process.env.TRACE_OUT, JSON.stringify(TRACE));
  const main = SCRIPT.filter((s) => s.min > 0), backup = SCRIPT.filter((s) => s.min === 0);
  const total = main.reduce((a, s) => a + s.min, 0);
  let md = `# Kịch bản trình bày bảo vệ khóa luận\n\nSinh tự động từ \`build/deck.js\` (ghi chú người nói trong từng slide). ` +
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
