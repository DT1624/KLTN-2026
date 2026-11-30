// Dựng bộ slide bảo vệ khoá luận (bản đơn giản, bám khoá luận v3):  cd slides/build && node deck.js
// Đầu ra: ../out/KLTN_bao_ve.pptx, ../out/trace.json (cho tools/preview.py, export_pdf.py), ../KICH-BAN.md.
// Bản cũ (31 trang, nhiều màu): deck_cu.js, đầu ra cũ chép ở ../out/cu/.
const fs = require("fs");
const path = require("path");
const { Deck, THEME, HEX, W, MX, TRACE } = require("./kit");
const D = require("./data");

const OUT = path.join(__dirname, "..", "out");
fs.mkdirSync(OUT, { recursive: true });
const ROOT = path.join(__dirname, "..", "..");
const LOGO = path.join(ROOT, "images", "logo-uet.jpg");
const IMG = (f) => path.join(__dirname, "..", "data", "giao-dien", f);
const IMG_HOLDER = path.join(ROOT, "images", "giao-dien", "van-bang-cua-toi.png");

const d = new Deck();
const NOTES = [];
const CW = W - 2 * MX;
function slide(master, section, title, notes, minutes) {
  NOTES.push({ n: d.n + 1, section, title, notes, minutes });
  return d.slide(master, section, title, notes);
}
const ms = (x) => D.vn(x, x < 100 ? 1 : 0);
const NOTE = (x, y, w, h, t, o = {}) => d.text(x, y, w, h, t, { fontSize: o.fontSize || 14, color: HEX.muted, ...o });
const R = (t) => ({ text: t, color: HEX.red, bold: true });
const A = (t) => ({ text: t, color: HEX.accent, bold: true });

// ===================================================================================== 1. Bìa
d.section("Mở đầu");
slide("TIEU_DE", "Mở đầu", "Đề xuất khung quản trị niềm tin và kiến trúc định danh số cho danh tính số và văn bằng số của sinh viên ĐHQGHN",
  "Em xin chào thầy cô và Hội đồng. Em là Trần Ánh Dương, khoá luận của em đề xuất một khung quản trị niềm tin và một kiến trúc định danh số cho văn bằng số, lấy Đại học Quốc gia Hà Nội làm trường hợp nghiên cứu.", 0.5);
d.image(LOGO, MX, 0.55, 1.35, 0.9, "Logo Trường Đại học Công nghệ");
d.text(MX + 1.6, 0.65, 8, 0.75, [
  { text: "ĐẠI HỌC QUỐC GIA HÀ NỘI", options: { bold: true, fontSize: 15, breakLine: true } },
  { text: "TRƯỜNG ĐẠI HỌC CÔNG NGHỆ", options: { bold: true, fontSize: 15 } }], { fontSize: 15 });
d.text(MX, 2.05, 12, 0.4, "Khoá luận tốt nghiệp đại học hệ chính quy, ngành Khoa học máy tính", { fontSize: 17, color: HEX.muted });
d.line(MX, 4.45, MX + 1.6, 4.45, { arrow: false, color: HEX.accent, width: 2 });
d.text(MX, 4.7, 9, 1.3, [
  { text: "Sinh viên: Trần Ánh Dương (22028334)", options: { breakLine: true } },
  { text: "Giảng viên hướng dẫn: TS. Lê Phê Đô", options: { breakLine: true } },
  { text: "Hà Nội, 2026" }], { fontSize: 18, lineSpacingMultiple: 1.15 });

// ===================================================================================== 2. Nội dung
slide("NOI_DUNG", "Mở đầu", "Nội dung trình bày",
  "Phần trình bày gồm năm phần, đúng theo cấu trúc của khoá luận: giới thiệu bài toán, cơ sở lý thuyết, giải pháp đề xuất, thực nghiệm và đánh giá, cuối cùng là kết luận.", 0.3);
[["1", "Giới thiệu", "Động lực, bài toán, mục tiêu và phạm vi"],
 ["2", "Cơ sở lý thuyết", "Định danh tự chủ, DID, VC, blockchain; các hệ thống liên quan"],
 ["3", "Giải pháp đề xuất", "Kiến trúc, khung quản trị niềm tin, xác minh bảy bước, hiện thực hoá"],
 ["4", "Thực nghiệm và đánh giá", "Kiểm thử chức năng, ma trận giả mạo, bảy thí nghiệm định lượng"],
 ["5", "Kết luận", "Đóng góp, hạn chế, hướng phát triển"]].forEach(([n, t, s], i) => {
  const y = 1.75 + i * 0.95;
  d.text(MX, y, 0.6, 0.6, n, { fontSize: 26, bold: true, color: HEX.accent });
  d.text(MX + 0.7, y, 10, 0.4, t, { fontSize: 22, bold: true });
  d.text(MX + 0.7, y + 0.42, 10, 0.35, s, { fontSize: 16, color: HEX.muted });
});

// ===================================================================================== 3. Động lực
d.section("Giới thiệu");
slide("NOI_DUNG", "Giới thiệu", "Văn bằng giả tồn tại vì kiểm chứng tốn kém",
  "Hiện nay muốn xác minh một văn bằng thì phải hỏi lại nơi cấp. Với hồ sơ công nhận văn bằng nước ngoài, thời hạn là 20 ngày làm việc và có thể tới 45 ngày, phí 250 đến 500 nghìn đồng mỗi văn bằng. Ở Anh, chỉ khoảng 20% nhà tuyển dụng thực sự đối chiếu. Tức là văn bằng giả tồn tại vì kiểm tra đắt, chứ không phải vì không phát hiện được. Về pháp lý, Thông tư 10/2026 đã công nhận văn bằng số, nhưng Luật Bảo vệ dữ liệu cá nhân đặt thêm ràng buộc khi đưa dữ liệu lên hạ tầng công khai.", 1.2);
d.text(MX, 1.55, 5.8, 0.4, "Chi phí của một lần xác minh", { fontSize: 20, bold: true });
d.bullets(MX, 2.05, 5.8, 3.0, [
  "Công nhận văn bằng nước ngoài: 20 ngày làm việc, có thể tới 45 ngày (TT 13/2021)",
  "Phí xác minh 250.000 hoặc 500.000 đồng mỗi văn bằng (TT 164/2016)",
  "Vương quốc Anh: chỉ khoảng 20% nhà tuyển dụng đối chiếu bằng cấp với nơi cấp",
], { fontSize: 18 });
d.text(6.9, 1.55, 5.8, 0.4, "Khung pháp lý", { fontSize: 20, bold: true });
d.bullets(6.9, 2.05, 5.8, 3.0, [
  "Thông tư 10/2026/TT-BGDĐT: văn bằng số có giá trị như văn bằng giấy",
  "Luật Giao dịch điện tử 2023: công nhận chữ ký điện tử",
  "Luật Bảo vệ dữ liệu cá nhân 2025: thận trọng khi đưa dữ liệu học tập lên hạ tầng công khai",
], { fontSize: 18 });
d.line(MX, 4.55, W - MX, 4.55, { arrow: false, color: HEX.rule, width: 0.75 });
d.text(MX, 4.75, CW, 0.9, "Mục tiêu: bên xác minh tự kiểm chứng văn bằng trong vài giây, không phải hỏi nơi cấp, và biết được đơn vị đã ký có thẩm quyền hay không.",
  { fontSize: 19, bold: true });

// ===================================================================================== 4. Ba hạn chế
slide("NOI_DUNG", "Giới thiệu", "Ba hạn chế của mô hình xác minh tập trung",
  "Các nền tảng tập trung đã số hoá dữ liệu, nhưng bên xác minh vẫn tin vào tổ chức vận hành chứ không tin vào dữ liệu. Từ đó có ba hạn chế. Hai hạn chế đầu được giải quyết bằng chữ ký số và blockchain. Hạn chế thứ ba thì chưa: Blockcerts năm 2019 và Block.co năm 2026 đều bị tấn công mạo danh bên phát hành, dù chữ ký hợp lệ và giá trị băm được neo đúng. Khoảng trống nằm ở quản trị thẩm quyền, không ở mật mã.", 1.2);
[["1", "Phụ thuộc nơi cấp", "Đơn vị cấp không phản hồi, đã sáp nhập hay thất lạc hồ sơ thì văn bằng thật cũng không kiểm chứng được."],
 ["2", "Không có định danh liên thông", "Mỗi trường cấp một mã sinh viên riêng; người học qua nhiều chương trình có nhiều hồ sơ rời rạc."],
 ["3", "Không biểu diễn được thẩm quyền", "Cơ sở dữ liệu trả lời \"bản ghi có tồn tại không\", không trả lời \"đơn vị có quyền cấp loại văn bằng này không\". Ví dụ: văn bằng cấp trái phép ở ĐH Đông Đô vẫn qua mọi phép tra cứu."],
].forEach(([n, t, s], i) => {
  const y = 1.6 + i * 1.2;
  d.text(MX, y, 0.5, 0.5, n, { fontSize: 24, bold: true, color: HEX.accent });
  d.text(MX + 0.6, y, 11.4, 0.4, t, { fontSize: 20, bold: true });
  d.text(MX + 0.6, y + 0.42, 11.4, 0.72, s, { fontSize: 17, color: HEX.ink });
});
d.line(MX, 5.3, W - MX, 5.3, { arrow: false, color: HEX.rule, width: 0.75 });
d.text(MX, 5.45, CW, 1.2, [
  { text: "Chữ ký số và blockchain giải quyết hạn chế 1 và 2. ", options: { bold: true } },
  { text: "Hạn chế 3 vẫn còn: Blockcerts (2019) và Block.co (2026) đều bị tấn công mạo danh bên phát hành dù chữ ký hợp lệ và giá trị băm được neo đúng." }],
  { fontSize: 18 });

// ===================================================================================== 5. Phát biểu bài toán
slide("NOI_DUNG", "Giới thiệu", "Phát biểu bài toán",
  "Trường hợp nghiên cứu là ĐHQGHN: một pháp nhân, 12 đơn vị đào tạo cùng cấp văn bằng dưới thẩm quyền của cấp trên. Hệ thống có bốn tác nhân. Bài toán có hai luồng. Khi cấp: đầu vào là nội dung văn bằng, đầu ra là chứng thực đã ký, giá trị băm và trạng thái neo trên chuỗi, nội dung chỉ người học và đơn vị cấp đọc được; đơn vị không có thẩm quyền thì bị từ chối ngay lúc cấp. Khi xác minh: đầu vào là bản trình bày người học gửi, đầu ra là báo cáo từng điều kiện, không cần hỏi nơi cấp. Ngoài ra, thực thể gốc phải uỷ quyền, giới hạn và thu hồi được thẩm quyền.", 1.3);
d.text(MX, 1.5, CW, 0.75, [
  { text: "Tác nhân: ", options: { bold: true } },
  { text: "thực thể gốc (ĐHQGHN) và quản trị viên; đơn vị cấp bằng; người học; bên xác minh (nhà tuyển dụng)." }], { fontSize: 18 });
const col = (x, head, rows) => {
  d.text(x, 2.2, 5.8, 0.4, head, { fontSize: 20, bold: true, color: HEX.accent });
  d.text(x, 2.7, 5.8, 3.2, rows.flatMap(([k, v], i) => [
    { text: k + " ", options: { bold: true, fontSize: 17 } },
    { text: v, options: { fontSize: 17, breakLine: i < rows.length - 1, paraSpaceAfter: 10 } }]), { fontSize: 17, paraSpaceAfter: 10 });
};
col(MX, "Luồng cấp văn bằng", [
  ["Đầu vào:", "nội dung văn bằng do đơn vị cấp lập cho một người học đã có định danh."],
  ["Đầu ra:", "chứng thực đã ký; giá trị băm và trạng thái neo trên chuỗi; nội dung chỉ người học và đơn vị cấp đọc được."],
  ["Điều kiện:", "từ chối nếu đơn vị không có thẩm quyền với loại văn bằng đó tại thời điểm cấp."]]);
col(6.9, "Luồng xác minh", [
  ["Đầu vào:", "bản trình bày do người học tạo từ văn bằng của mình và gửi cho bên xác minh."],
  ["Đầu ra:", "báo cáo từng điều kiện: còn nguyên vẹn, đúng người ký, định danh còn hoạt động, văn bằng còn hiệu lực, nội dung khớp bản neo, đơn vị cấp còn được tin cậy."],
  ["Điều kiện:", "không liên hệ nơi cấp; chỉ ra nguyên nhân khi không hợp lệ."]]);
d.line(MX, 6.0, W - MX, 6.0, { arrow: false, color: HEX.rule, width: 0.75 });
d.text(MX, 6.1, CW, 0.7, [
  { text: "Quản trị: ", options: { bold: true } },
  { text: "thực thể gốc uỷ quyền, giới hạn phạm vi, đặt thời hạn và thu hồi thẩm quyền; mọi thay đổi để lại dấu vết tra cứu được." }], { fontSize: 17 });

// ===================================================================================== 6. Mục tiêu
slide("NOI_DUNG", "Giới thiệu", "Mục tiêu và phạm vi",
  "Khoá luận có ba mục tiêu, mỗi mục tiêu có tiêu chí hoàn thành kiểm tra được. Phần kết luận sẽ đối chiếu lại từng mục tiêu. Phạm vi dừng ở mức kiểm chứng khái niệm trên mạng thử nghiệm.", 0.8);
d.table(MX, 1.6, [4.6, 7.5], [
  ["Mục tiêu", "Tiêu chí hoàn thành"],
  ["1. Kiến trúc trọn vòng đời văn bằng theo chuẩn W3C", "Chạy được từ đăng ký định danh tới thu hồi; xác minh chỉ rõ bước nào không đạt"],
  ["2. Khung quản trị niềm tin nhiều cấp", "Quy tắc phân quyền do hợp đồng thông minh thi hành; mỗi quy tắc có phép kiểm chứng minh nó chặn được vi phạm"],
  ["3. Hiện thực hoá và đánh giá khả thi", "Kịch bản chạy đầu cuối; gian lận bị phát hiện đúng nguyên nhân; phép đo lặp lại được"],
], { fontSize: 17, heights: [0.5, 0.85, 0.85, 0.85], inner: true });
d.text(MX, 4.9, CW, 0.4, "Phạm vi", { fontSize: 20, bold: true });
d.bullets(MX, 5.35, CW, 1.4, [
  "Văn bằng và chứng chỉ đại học; chuẩn mở DID, VC; nguyên thuỷ mật mã đã chuẩn hoá",
  "Kiểm chứng khái niệm trên Movement testnet; chưa tích hợp hệ thống đào tạo thật, chưa nghiên cứu với người dùng",
], { fontSize: 17, gap: 6 });

// ===================================================================================== 7. Cơ sở lý thuyết
d.section("Cơ sở lý thuyết");
slide("NOI_DUNG", "Cơ sở lý thuyết", "Định danh tự chủ: dữ liệu ở người học, niềm tin do bên xác minh tự tra",
  "Mô hình định danh tự chủ có ba bên. Bên phát hành ký chứng thực, người học giữ và quyết định trình bày, bên xác minh tự tra cứu sổ đăng ký công khai. Dữ liệu và niềm tin đi hai đường khác nhau. Về kỹ thuật, khoá luận dùng Ed25519 để ký, SHA3-256 để băm, AES-GCM với PBKDF2 để bảo vệ khoá. Blockchain chỉ giữ giá trị băm và trạng thái. Điểm quan trọng: mật mã giải quyết niềm tin kỹ thuật, nhưng niềm tin thể chế và quản trị cần một khung quản trị riêng.", 1.2);
d.node(MX, 1.7, 3.0, 0.9, "Bên phát hành", "đơn vị cấp bằng, ký chứng thực");
d.node(4.75, 1.7, 3.0, 0.9, "Người học", "giữ văn bằng trong ví");
d.node(8.9, 1.7, 3.0, 0.9, "Bên xác minh", "nhà tuyển dụng");
d.line(3.6, 2.15, 4.75, 2.15, { color: HEX.ink });
d.line(7.75, 2.15, 8.9, 2.15, { color: HEX.ink });
NOTE(3.6, 1.72, 1.15, 0.35, "VC", { align: "center", fontSize: 14 });
NOTE(7.75, 1.72, 1.15, 0.35, "VP", { align: "center", fontSize: 14 });
d.node(MX, 3.35, 11.3, 0.7, "Sổ đăng ký công khai (blockchain)", "định danh, thẩm quyền, giá trị băm và trạng thái văn bằng", { fontSize: 15, subSize: 13 });
d.line(2.1, 2.6, 2.1, 3.35, { color: HEX.muted, dash: "dash" });
d.line(10.4, 3.35, 10.4, 2.6, { color: HEX.muted, dash: "dash" });
NOTE(2.2, 2.75, 2.2, 0.4, "neo giá trị băm", { fontSize: 13 });
NOTE(10.5, 2.75, 2.2, 0.4, "tự tra cứu", { fontSize: 13 });
d.bullets(MX, 4.35, CW, 2.5, [
  ["DID, VC, VP: ", "định danh do người giữ khoá kiểm soát; chứng thực có chữ ký; bản trình bày do người học ký lại"],
  ["Mật mã: ", "Ed25519 để ký, SHA3-256 để băm, AES-256-GCM với PBKDF2 600.000 vòng để bảo vệ khoá trong trình duyệt"],
  ["Blockchain là lớp neo: ", "chỉ lưu giá trị băm và trạng thái; nội dung nằm trên IPFS và được mã hoá"],
  ["Ba tầng niềm tin: ", "kỹ thuật (mật mã giải quyết được); thể chế và quản trị (cần khung quản trị)"],
], { fontSize: 17, gap: 6 });

// ===================================================================================== 8. Giải pháp liên quan
slide("NOI_DUNG", "Cơ sở lý thuyết", "Các hệ thống hiện có còn trống ở tầng thẩm quyền",
  "Bảng tổng hợp năm hệ thống theo ba tầng niềm tin. Blockcerts đủ tầng kỹ thuật nhưng không có tầng thể chế và đã bị khai thác. EBSI của châu Âu đủ cả ba tầng nhưng phụ thuộc hạ tầng của Liên minh. Đặc tả giao thức sổ đăng ký tin cậy TRQP 2.0 ra tháng 4/2026 vẫn hoãn phần uỷ quyền nhiều cấp. Đó là khoảng trống khoá luận nhắm tới.", 1.0);
d.table(MX, 1.55, [2.6, 3.1, 3.2, 3.2], [
  ["Hệ thống", "Kỹ thuật", "Thể chế", "Quản trị"],
  ["Blockcerts", "Đầy đủ", "Không có; đã bị khai thác", "Danh sách do bên phát hành tự giữ"],
  ["EDC / EBSI", "Đầy đủ", "Qua tổ chức kiểm định", "Đầy đủ, phụ thuộc hạ tầng EU"],
  ["Open Badges 3.0", "Đầy đủ", "Dựa vào uy tín xã hội", "Không có khung thống nhất"],
  ["Trust over IP", "Mức tham chiếu", "Mô tả khái niệm", "Đầy đủ nhất, chưa triển khai"],
  ["EduCTX", "Đầy đủ cho tín chỉ", "Không phải trọng tâm", "Không thu hồi được thẩm quyền"],
  [{ text: "Mô hình đề xuất", bold: true }, { text: "Có bước đối chiếu nội dung", bold: true }, { text: "Thẩm quyền thành mã thi hành", bold: true }, { text: "Công khai trên chuỗi, có dấu vết", bold: true }],
], { fontSize: 16, heights: [0.5, 0.62, 0.62, 0.62, 0.62, 0.62, 0.62], inner: true });
d.text(MX, 5.95, CW, 0.8, [
  { text: "Khoảng trống: ", options: { bold: true } },
  { text: "biểu diễn thẩm quyền có phạm vi, thời hạn, nhiều cấp và kiểm chứng được độc lập. TRQP 2.0 (4/2026) còn hoãn phần uỷ quyền nhiều cấp." }], { fontSize: 17 });

// ===================================================================================== 9. Kiến trúc
d.section("Giải pháp đề xuất");
slide("NOI_DUNG", "Giải pháp đề xuất", "Kiến trúc tổng thể: chuỗi là nguồn sự thật, người làm là người ký",
  "Hệ thống có bốn thực thể. Mỗi thực thể tự ký giao dịch bằng ví của mình: cơ quan quản trị phê duyệt và thu hồi đơn vị cấp, đơn vị cấp neo giá trị băm và trạng thái văn bằng, người học đăng ký định danh. Bên xác minh chỉ đọc chuỗi, không cần tài khoản. Hợp đồng có ba sổ: thẩm quyền, văn bằng, định danh. IPFS giữ DID Document và bản mã văn bằng. Tầng dịch vụ chỉ là chỉ mục, không giữ khoá của ai, nên không tự thay đổi được trạng thái.", 1.2);
const AX = [MX, 3.85, 7.1, 10.35], AW = 2.3;
[["Cơ quan quản trị", "gốc, quản trị viên"], ["Đơn vị cấp bằng", "trường, khoa"], ["Người học", "ví trong trình duyệt"], ["Bên xác minh", "nhà tuyển dụng"]]
  .forEach(([t, s], i) => d.node(AX[i], 1.65, AW, 0.85, t, s));
[["phê duyệt", 0], ["văn bằng (mã hoá)", 1], ["liên kết chia sẻ", 2]].forEach(([t, i]) => {
  d.line(AX[i] + AW, 2.07, AX[i + 1], 2.07, { color: HEX.ink });
  NOTE(AX[i] + AW - 0.4, 1.3, 1.75, 0.32, t, { align: "center", fontSize: 13 });
});
d.box(0.5, 3.1, 12.25, 2.15, { line: HEX.accent, lineW: 1.25 });
d.text(0.65, 4.82, 9, 0.35, "Hợp đồng thông minh Move trên Movement testnet", { fontSize: 15, bold: true, color: HEX.accent });
[["Sổ thẩm quyền", "authority"], ["Sổ văn bằng", "vc_registry"], ["Sổ định danh", "did_registry"]].forEach(([t, s], i) => d.node(AX[i], 3.85, AW, 0.85, t, s));
NOTE(AX[3], 3.95, AW, 0.75, "đọc qua hàm view, không cần tài khoản", { align: "center", fontSize: 13 });
[["phê duyệt, thu hồi", 0], ["neo băm, trạng thái", 1], ["đăng ký định danh", 2]].forEach(([t, i]) => {
  d.line(AX[i] + AW / 2, 2.5, AX[i] + AW / 2, 3.85, { color: HEX.ink });
  NOTE(AX[i] + AW / 2 + 0.1, 2.68, 1.9, 0.32, t, { fontSize: 13 });
});
d.line(AX[3] + AW / 2, 3.1, AX[3] + AW / 2, 2.5, { color: HEX.ink });
NOTE(AX[3] + AW / 2 + 0.1, 2.68, 1.2, 0.32, "tra cứu", { fontSize: 13 });
d.node(MX, 5.55, 5.9, 0.75, "IPFS", "DID Document và bản mã văn bằng", { fontSize: 15 });
d.node(6.85, 5.55, 5.8, 0.75, "Tầng dịch vụ TypeScript", "chỉ mục, xác minh giao dịch; không giữ khoá", { fontSize: 15 });

// ===================================================================================== 10. Khung quản trị
slide("NOI_DUNG", "Giải pháp đề xuất", "Khung quản trị: thẩm quyền trở thành dữ liệu kiểm được",
  "Thẩm quyền là một chuỗi bốn mức. Phạm vi của mỗi đơn vị là một mặt nạ bit, mỗi loại văn bằng một bit, nên kiểm tra quyền chỉ là một phép AND. Khi uỷ quyền lại có ba ràng buộc do hợp đồng thi hành: phạm vi con là tập con, hạn không vượt cấp trên, và bit uỷ quyền không truyền tiếp nên chuỗi tối đa hai cấp. Ví dụ: Trường Đại học Công nghệ có phạm vi 43, hạn 2028. Xin uỷ quyền cử nhân và bảng điểm thì chấp nhận; thêm tiến sĩ, hạn vượt 2028, kèm bit uỷ quyền, hay vô thời hạn đều bị từ chối. Dòng cuối là trường hợp biên: số 0 nghĩa là vô hạn, nếu so sánh số học thông thường sẽ lọt qua.", 1.5);
[["Quản trị viên gốc", "duy nhất; chuyển quyền hai bước"], ["Quản trị viên", "do gốc cấp và thu hồi"], ["Đơn vị cấp bằng", "phạm vi M, hạn E"], ["Đơn vị cấp dưới", "phạm vi con của M, hạn ≤ E"]]
  .forEach(([t, s], i) => {
    d.node(MX, 1.65 + i * 1.2, 3.5, 0.8, t, s, { fontSize: 15 });
    if (i < 3) d.line(MX + 1.75, 2.45 + i * 1.2, MX + 1.75, 2.85 + i * 1.2, { color: HEX.ink });
  });
d.text(4.7, 1.6, 8.0, 0.75, [
  { text: "Phạm vi là mặt nạ bit. ", options: { bold: true } },
  { text: "Cử nhân (1) + thạc sĩ (2) + bảng điểm (8) + quyền uỷ quyền (32) cho M = 43. Kiểm quyền cấp loại T chỉ là một phép AND trên bit." }], { fontSize: 17 });
d.text(4.7, 2.45, 8.0, 0.4, "Ba ràng buộc khi uỷ quyền lại, do hợp đồng thi hành:", { fontSize: 17, bold: true });
d.bullets(4.7, 2.85, 8.0, 1.25, [
  "Phạm vi con là tập con của phạm vi cha",
  "Thời hạn không vượt thời hạn của cấp trên",
  "Bit uỷ quyền không truyền tiếp, chuỗi tối đa hai cấp",
], { fontSize: 16, gap: 2 });
d.table(4.7, 4.2, [3.7, 1.1, 1.0, 2.1], [
  ["Yêu cầu (cha: M = 43, hạn 2028)", "Mặt nạ", "Hạn", "Kết quả"],
  ["Cử nhân và bảng điểm", "9", "2027", "Chấp nhận"],
  ["Thêm bằng tiến sĩ", "13", "2027", R("Từ chối")],
  ["Cử nhân, hạn 2030", "1", "2030", R("Từ chối")],
  ["Kèm bit uỷ quyền", "33", "2027", R("Từ chối")],
  ["Vô thời hạn", "1", "0", R("Từ chối")],
], { fontSize: 14, rowH: 0.36, heights: [0.42], align: ["left", "right", "right", "left"] });

// ===================================================================================== 11. Hai nguyên tắc
slide("NOI_DUNG", "Giải pháp đề xuất", "Hai nguyên tắc thiết kế rút ra từ kịch bản thất bại",
  "Hai nguyên tắc này có được nhờ dựng kịch bản làm hệ thống thất bại. Nguyên tắc thứ nhất: thu hồi phải dễ hơn cấp. Nếu thiết kế đối xứng, một trường hết thẩm quyền năm 2026 mà năm 2027 phát hiện văn bằng gian lận thì không thu hồi được. Nguyên tắc thứ hai: thao tác không hoàn tác phải được bên bị ảnh hưởng chứng minh. Chuyển quyền gốc một bước thì gõ nhầm một ký tự là mất quyền quản trị vĩnh viễn; tách thành đề cử và ký nhận thì chữ ký nhận chứng minh người nhận giữ khoá.", 1.3);
const principle = (x, n, head, lines) => {
  d.text(x, 1.55, 5.8, 0.75, [{ text: n + " ", options: { bold: true, color: HEX.accent } }, { text: head, options: { bold: true } }], { fontSize: 21 });
  d.bullets(x, 2.4, 5.8, 2.4, lines, { fontSize: 17, gap: 8 });
};
principle(MX, "1.", "Thu hồi phải dễ hơn cấp", [
  "Kịch bản: thẩm quyền hết năm 2026, năm 2027 phát hiện văn bằng gian lận cấp năm 2025",
  ["Cấp: ", "cần thẩm quyền còn hiệu lực và loại văn bằng trong phạm vi"],
  ["Thu hồi: ", "chỉ cần đúng bên đã cấp, định danh còn hoạt động, chưa bị cấp trên đình chỉ"],
]);
principle(6.9, "2.", "Thao tác không hoàn tác phải do bên bị ảnh hưởng chứng minh", [
  "Chuyển quyền gốc một bước: gõ nhầm một ký tự là mất quyền quản trị vĩnh viễn",
  ["Hai bước: ", "gốc đề cử, người được đề cử tự ký nhận, có thể huỷ đề cử"],
  "Chữ ký nhận là bằng chứng duy nhất người nhận giữ khoá",
]);
d.node(6.9, 5.25, 1.75, 0.8, "Đề cử", "gốc hiện tại", { fontSize: 15 });
d.node(8.95, 5.25, 1.75, 0.8, "Ký nhận", "người được đề cử", { fontSize: 15 });
d.node(11.0, 5.25, 1.7, 0.8, "Chuyển quyền", "trên chuỗi", { fontSize: 15 });
d.line(8.65, 5.65, 8.95, 5.65, { color: HEX.ink });
d.line(10.7, 5.65, 11.0, 5.65, { color: HEX.ink });

// ===================================================================================== 12. Xác minh bảy bước
slide("NOI_DUNG", "Giải pháp đề xuất", "Xác minh bảy bước, báo kết quả từng bước",
  "Mỗi bước kiểm một tính chất và báo kết quả riêng. Bốn bước đầu là nhóm kỹ thuật, ba bước sau là thẩm quyền và trạng thái. Bước 6 là điểm khác biệt: đối chiếu nội dung với giá trị băm đã neo. Nếu người học tự sửa điểm rồi ký lại, chữ ký và trạng thái vẫn đạt, chỉ bước 6 phát hiện. Bước 7 chỉ là cảnh báo: thu hồi một đơn vị không làm mất hiệu lực văn bằng thật mà đơn vị đó đã cấp đúng thẩm quyền. Ảnh bên phải là biên bản xác minh trên giao diện.", 1.3);
d.table(MX, 1.55, [0.7, 4.6, 1.6], [
  ["Bước", "Kiểm tra", "Nhóm"],
  ["1", "Lấy được bản trình bày đã mã hoá", "Kỹ thuật"],
  ["2", "Bản trình bày còn nguyên vẹn", ""],
  ["3", "Chữ ký người trình bày hợp lệ", ""],
  ["4", "Định danh người trình bày còn hoạt động", ""],
  ["5", "Văn bằng chưa bị thu hồi, tạm ngưng, hết hạn", "Trạng thái"],
  [A("6"), A("Nội dung khớp bản neo trên chuỗi"), ""],
  ["7", "Đơn vị cấp còn được tin cậy (cảnh báo)", "Thẩm quyền"],
], { fontSize: 15, rowH: 0.45, heights: [0.45], align: ["center", "left", "left"] });
d.image(IMG("bien-ban.png"), 7.75, 1.6, 4.98, 3.23, "Biên bản xác minh trên giao diện");
NOTE(7.75, 4.9, 4.98, 0.35, "Biên bản xác minh trên giao diện (môi trường kiểm thử)", { fontSize: 13 });
d.line(MX, 5.4, W - MX, 5.4, { arrow: false, color: HEX.rule, width: 0.75 });
d.text(MX, 5.52, CW, 1.25, [
  { text: "Hợp lệ khi và chỉ khi sáu bước đầu đạt. ", options: { bold: true } },
  { text: "Người học tự sửa điểm rồi ký lại thì bước 2, 3, 5 vẫn đạt, chỉ bước 6 phát hiện. Bước 7 chỉ cảnh báo: thu hồi một đơn vị không làm mất hiệu lực văn bằng thật đã cấp đúng thẩm quyền." }],
  { fontSize: 17 });

// ===================================================================================== 13. Hiện thực
slide("NOI_DUNG", "Giải pháp đề xuất", "Hiện thực hoá hệ thống VNU-Trust",
  "Hệ thống gồm năm phần. Hợp đồng Move ba mô-đun đã xuất bản và nâng cấp hai lần trên testnet. Tầng dịch vụ TypeScript chỉ là chỉ mục; trước khi ghi, nó kiểm bốn điều của giao dịch với nút đầy đủ và hỏi lại chuỗi để chống phát lại. Ví chạy trong trình duyệt, tự ký và gửi giao dịch mà không cần bộ công cụ của nền tảng, nên gói giao diện chỉ khoảng 410 KB thay vì gần 5 MB. Nội dung văn bằng được mã hoá cho đúng người học và đơn vị cấp.", 1.2);
d.table(MX, 1.6, [2.9, 9.2], [
  ["Thành phần", "Công nghệ và điểm chính"],
  ["Hợp đồng thông minh", "Move, ba mô-đun did_registry, authority, vc_registry; xuất bản và nâng cấp tương thích hai lần trên Movement testnet"],
  ["Tầng dịch vụ", "TypeScript, Express, PostgreSQL; chỉ là chỉ mục; kiểm giao dịch tồn tại, thành công, đúng hàm, đúng người gửi; hỏi lại chuỗi để chống phát lại"],
  ["Ví định danh", "Trong trình duyệt; khoá Ed25519 mã hoá AES-256-GCM, PBKDF2 600.000 vòng; tự ký giao dịch không cần SDK: 410 KB thay vì 4,98 MB"],
  ["Mã hoá văn bằng", "AES-256-GCM, khoá bọc ECIES cho người học và đơn vị cấp; IPFS chỉ giữ bản mã; chia sẻ bằng khoá trong phần # của liên kết"],
  ["Giao diện", "React; mỗi vai trò chỉ thấy thao tác được phép trên chuỗi; mỗi giao dịch hiện năm bước từ chuẩn bị tới ghi chỉ mục"],
], { fontSize: 16, heights: [0.5, 0.88, 0.88, 0.88, 0.88, 0.88], inner: true });

// ===================================================================================== 14. Giao diện
slide("NOI_DUNG", "Giải pháp đề xuất", "Giao diện theo vai trò",
  "Giao diện có hai vùng. Vùng công khai gồm tra cứu và xác minh, không cần ví: nhà tuyển dụng chỉ dán liên kết người học gửi. Ảnh trái là trang chủ khi nối với testnet thật, số liệu đọc từ hợp đồng. Khi mở ví, thanh bên chia mục theo ba nhóm, nhóm Nhà trường chỉ hiện khi ví có quyền tương ứng trên chuỗi. Ảnh phải là ví của người học, chụp ở môi trường kiểm thử nên có băng cảnh báo vàng.", 0.8);
d.image(IMG("trang-chu.png"), MX, 1.6, 5.9, 3.78, "Trang chủ công khai");
d.image(IMG_HOLDER, 6.83, 1.6, 5.9, 3.9, "Màn hình văn bằng của người học");
NOTE(MX, 5.55, 5.9, 0.6, "Trang chủ công khai, số liệu đọc từ hợp đồng trên Movement testnet", { fontSize: 14 });
NOTE(6.83, 5.55, 5.9, 0.6, "Ví của người học: thanh bên theo vai trò (môi trường kiểm thử, có băng cảnh báo)", { fontSize: 14 });
d.text(MX, 6.2, CW, 0.6, "Vùng công khai dùng không cần ví; khi mở ví, thanh bên chỉ hiện các mục mà vai trò đó được phép trên chuỗi.", { fontSize: 17 });

// ===================================================================================== 15. Thiết lập + kiểm thử
d.section("Thực nghiệm và đánh giá");
slide("NOI_DUNG", "Thực nghiệm và đánh giá", "Thiết lập đánh giá và kết quả kiểm thử chức năng",
  "Mọi bộ kiểm chạy trong môi trường cách ly với cơ sở dữ liệu và cổng riêng. Nguyên tắc chính: mỗi rào chắn phải có ít nhất một phép kiểm được viết để làm nó thất bại, vì một bước luôn báo đạt không chứng minh được gì. 196 trong 288 phép kiểm hợp đồng là phép dựng hành vi vi phạm. Kiểm thử đột biến gỡ từng rào chắn và xác nhận có phép kiểm chuyển sang đỏ. Ngoài kiểm thử chức năng có bảy thí nghiệm định lượng từ A đến G.", 1.0);
d.text(MX, 1.55, 5.0, 0.4, "Thiết lập", { fontSize: 20, bold: true });
d.bullets(MX, 2.05, 5.0, 4.6, [
  "Cơ sở dữ liệu và cổng riêng, tạo mới mỗi lượt, xoá khi xong",
  "Mỗi rào chắn có ít nhất một phép kiểm viết để làm nó thất bại",
  "Bảy thí nghiệm A–G: mật mã, quyền riêng tư, trạng thái, quy mô dữ liệu, nhiễu đo, tải, chuỗi thật",
  "Kết quả không thuận lợi được giữ nguyên",
], { fontSize: 17, gap: 10 });
d.table(6.0, 1.6, [3.6, 3.1], [
  ["Bộ kiểm", "Kết quả"],
  ["Hợp đồng Move", "288/288"],
  ["   trong đó phép kiểm vi phạm", "196 (độ phủ 99,61%)"],
  ["Kiểm thử đột biến", "25/25 và 11/11"],
  ["Luồng nghiệp vụ", "40/40"],
  ["Kiểm thử đầu cuối", "19/19"],
  ["Xác minh giao dịch", "42/42"],
  ["Hồi quy bảo mật", "28/28"],
  ["Chế độ nghiêm ngặt", "8/8"],
  ["Tầng chuỗi với nút thật", "21/21 (mô phỏng)"],
], { fontSize: 16, rowH: 0.46, heights: [0.48] });

// ===================================================================================== 16. Ma trận giả mạo
slide("NOI_DUNG", "Thực nghiệm và đánh giá", `Ma trận giả mạo: ${D.vn(D.tamperStats.total)} biến thể, kết luận đúng ở mọi kịch bản`,
  "Ma trận giả mạo gồm tám kịch bản, 390 biến thể sinh ngẫu nhiên với hạt giống cố định. Mọi tấn công đều bị chặn, mọi trường hợp hợp lệ đều được chấp nhận. Kịch bản S1 quan trọng nhất: người học tự sửa rồi ký lại, chỉ bước 6 phát hiện. S3 cho thấy đổi thứ tự khoá không bị coi là sửa. S4 là phát hiện cần lưu ý: chuỗi giống hệt khi hiển thị nhưng khác dạng chuẩn hoá Unicode bị coi là nội dung khác, nên cần quy định chuẩn hoá NFC trước khi băm và ký.", 1.2);
const TL = { S0: "Bản trình bày nguyên vẹn", S1: "Người học sửa một trường rồi ký lại", S2: "Sửa trên đường truyền", S3: "Đảo thứ tự khoá (không đổi nghĩa)",
  S4: "Đổi Unicode NFC sang NFD", S5: "Văn bằng đã bị thu hồi", S6: "Đơn vị cấp bị đình chỉ", S7: "Trình bày văn bằng của người khác" };
const rowsT = D.tamper.scenarios.map((s) => {
  const fails = Object.entries(s.stepFail || {}).filter(([, v]) => v > 0).map(([k]) => k);
  const valid = s.overallValid.true, inval = s.overallValid.false;
  let verdict, steps;
  if (s.id === "S7") { verdict = R(`Bị từ chối, mã ${Object.keys(s.httpStatus)[0]}`); steps = "Khi tạo liên kết"; }
  else if (inval === s.n) { verdict = R(`Không hợp lệ ${inval}/${s.n}`); steps = fails.join(", "); }
  else { verdict = `Hợp lệ ${valid}/${s.n}`; steps = fails.length ? fails.join(", ") + " (cảnh báo)" : "Không có"; }
  return [s.id, TL[s.id] || s.mota, String(s.n), verdict, steps];
});
d.table(MX, 1.55, [0.7, 5.3, 1.2, 2.9, 2.0], [["", "Kịch bản", "Số mẫu", "Kết luận", "Bước hỏng"], ...rowsT],
  { fontSize: 16, rowH: 0.45, heights: [0.46], align: ["left", "left", "right", "left", "left"] });
d.text(MX, 5.85, CW, 0.95, [
  { text: "S1: ", options: { bold: true } }, { text: "chỉ bước 6 phát hiện, bước kiểm trạng thái vẫn đạt. " },
  { text: "S4: ", options: { bold: true } }, { text: "đổi dạng chuẩn hoá Unicode bị coi là sửa nội dung, cần chuẩn hoá NFC trước khi băm và ký." }],
  { fontSize: 17 });

// ===================================================================================== 17. Hiệu năng
const p95cap = Math.ceil(D.maxP95Upto32 / 10) * 10;
slide("NOI_DUNG", "Thực nghiệm và đánh giá", "Hiệu năng: một chỉ mục còn thiếu quan trọng hơn mọi phép mật mã",
  `Bảng trái: khi dữ liệu tăng tới 10 mũ 5 bản ghi, xác minh tám văn bằng ở phiên bản tra từng văn bằng mất ${ms(D.scale.oldK8[3])} mili giây ngay với một yêu cầu, do truy vấn trạng thái quét tuần tự. Đọc theo lô đưa về ${ms(D.scale.newK8[3])}, thêm chỉ mục còn ${ms(D.scale.newIdxK8)}. Bên phải: dưới tải, tới 32 yêu cầu đồng thời p95 của mọi tuyến dưới ${p95cap} mili giây. Ở 64 đồng thời, tuyến hồ sơ đăng nhập vượt ngưỡng 500, hiện tượng lặp lại ở hai lần đo cách nhau một tháng. Phép mật mã của ví thì rất rẻ: mở ví 85 mili giây.`, 1.3);
d.text(MX, 1.55, 5.9, 0.75, "Xác minh 8 văn bằng khi dữ liệu tăng (ms, 1 yêu cầu)", { fontSize: 18, bold: true });
const lv = ["≈ 0", "10³", "10⁴", "10⁵"];
d.table(MX, 2.35, [2.3, 1.8, 1.8], [
  ["Số bản ghi", "Tra từng VC", "Đọc theo lô"],
  ...lv.map((l, i) => [l, ms(D.scale.oldK8[i]), ms(D.scale.newK8[i])]),
  [{ text: "10⁵, có chỉ mục", bold: true }, ms(D.scale.oldIdxK8), { text: ms(D.scale.newIdxK8), bold: true }],
], { fontSize: 16, rowH: 0.44, align: ["left", "right", "right"] });
NOTE(MX, 5.1, 5.9, 0.9, `Nguyên nhân: truy vấn trạng thái quét tuần tự, ${ms(D.scale.scanMs)} ms mỗi lượt ở 10⁵ bản ghi; có chỉ mục còn ${D.vn(D.scale.idxScanMs, 1)} ms.`, { fontSize: 15 });
d.text(6.9, 1.55, 5.8, 0.4, `Dưới tải (${D.vn(D.sweepTotal)} yêu cầu, ${D.sweepBad} lỗi)`, { fontSize: 18, bold: true });
d.bullets(6.9, 2.1, 5.8, 3.2, [
  `Thông lượng bão hoà từ 8 yêu cầu đồng thời; xác minh 1 VC khoảng ${Math.round(D.verifyRps[0] / 10) * 10} yêu cầu/giây`,
  `Tới 32 đồng thời: p95 mọi tuyến dưới ${p95cap} ms (ngưỡng 500 ms)`,
  `64 đồng thời: hồ sơ đăng nhập p95 ${Math.round(D.authMe64.p95.median)} ms, vượt ngưỡng`,
  "Mở ví 85 ms; ký một thông điệp 0,4 ms",
], { fontSize: 17, gap: 10 });

// ===================================================================================== 18. Chuỗi thật + quyền riêng tư
slide("NOI_DUNG", "Thực nghiệm và đánh giá", "Trên chuỗi thật: xác minh khoảng 0,8 giây, ghi khoảng 1 giây",
  `Bảng trái đo trên Movement testnet. Một lời gọi view mất khoảng 250 đến 330 mili giây, chủ yếu là độ trễ mạng. Đọc theo lô đưa một lần xác minh về ba lời gọi, đo thật ${ms(D.chainBatch.total.p50)} mili giây. Về ghi, 26 giao dịch thật từ ví thử đều thành công, trung vị khoảng 1 giây, phí dưới 0,0005 MOVE. Bảng phải là thí nghiệm quyền riêng tư: giá trị băm không muối trên chuỗi an toàn với người chỉ đọc chuỗi, nhưng ai biết định danh văn bằng thì khôi phục điểm và năm tốt nghiệp trong 16 mili giây. Khắc phục rẻ: thêm một trường muối 128 bit.`, 1.3);
const wl = D.writeLat.raw;
d.text(MX, 1.55, 5.9, 0.4, "Movement testnet", { fontSize: 18, bold: true });
d.table(MX, 2.05, [3.6, 2.3], [
  ["Thao tác", "Đo được"],
  ["Một lời gọi view", `${Math.round(D.rttView)}–${Math.round(D.rttOld)} ms`],
  ["Xác minh, đọc theo lô (3 lời gọi)", `${ms(D.chainBatch.total.p50)} ms`],
  ["Xác minh, tra từng VC (k = 8)", "6,9 s"],
  [`Ghi giao dịch (${wl.filter((r) => r.success).length}/${wl.length} thành công)`, `${D.vn(D.median(wl.map((r) => r.t_total)) / 1000, 2)} s`],
  ["Gas mỗi giao dịch", "171–428"],
], { fontSize: 16, rowH: 0.46, align: ["left", "right"] });
d.text(6.9, 1.55, 5.8, 0.4, "Giá trị băm không muối trên chuỗi", { fontSize: 18, bold: true });
const OR = Object.fromEntries(D.ORACLE.map((o) => [o.id, o]));
d.table(6.9, 2.05, [3.5, 2.3], [
  ["Kẻ tấn công đã biết", "Thời gian khôi phục"],
  ["Mọi trường trừ điểm và năm", R(OR.A2.label)],
  ["Định danh VC, người học, đơn vị", OR.B.label],
  ["Như hàng đầu, có muối 128 bit", OR.E.label],
  ["Chỉ dữ liệu trên chuỗi", OR.D.label],
], { fontSize: 16, rowH: 0.46, align: ["left", "right"] });
d.line(MX, 5.35, W - MX, 5.35, { arrow: false, color: HEX.rule, width: 0.75 });
d.text(MX, 5.5, CW, 1.2, "Định danh văn bằng (UUID 122 bit) đóng vai trò muối với người chỉ đọc chuỗi, nhưng xuất hiện trong liên kết chia sẻ và nhật ký; thêm một trường muối riêng sẽ khắc phục mà không tăng chi phí xác minh.",
  { fontSize: 17 });

// ===================================================================================== 19. Kết luận
d.section("Kết luận");
slide("NOI_DUNG", "Kết luận", "Kết luận: ba mục tiêu đều đạt, hiệu năng có điều kiện",
  "Tóm lại, khoá luận đạt cả ba mục tiêu. Kiến trúc chạy trọn vòng đời văn bằng và bước đối chiếu nội dung được chứng minh là cần thiết. Khung quản trị với uỷ quyền nhiều cấp và hai nguyên tắc thiết kế được hợp đồng thi hành và kiểm bằng 288 phép kiểm. Hệ thống chạy được trên testnet với thời gian xác minh khoảng 0,8 giây. Hai phát hiện có thể áp dụng cho các hệ thống cùng loại: giá trị băm không muối khôi phục được khi biết định danh văn bằng, và một chỉ mục thiếu làm thời gian xác minh tăng tuyến tính.", 1.2);
d.table(MX, 1.55, [3.3, 6.9, 1.9], [
  ["Đóng góp", "Bằng chứng", "Mục tiêu"],
  ["Kiến trúc, xác minh bảy bước", "Luồng nghiệp vụ 40/40; S1: 100/100 chỉ bước 6 phát hiện; 390 biến thể đúng thiết kế", "1: đạt"],
  ["Khung quản trị niềm tin", "Uỷ quyền nhiều cấp với ba ràng buộc; hai nguyên tắc thiết kế; 288 phép kiểm, đột biến 25/25", "2: đạt"],
  ["Hiện thực và đánh giá", "Ví tự ký không SDK; mã hoá văn bằng; testnet: xác minh 0,8 s, ghi 1 s; p95 < 500 ms tới 32 đồng thời", "3: đạt, có điều kiện"],
], { fontSize: 16, heights: [0.5, 0.9, 0.9, 0.9], inner: true });
d.text(MX, 5.05, CW, 0.4, "Hai phát hiện dùng được cho các hệ thống cùng loại", { fontSize: 18, bold: true });
d.bullets(MX, 5.5, CW, 1.3, [
  "Giá trị băm không muối trên chuỗi: biết định danh văn bằng thì khôi phục điểm và năm trong 16 ms",
  "Một truy vấn thiếu chỉ mục trên đường xác minh làm thời gian xác minh tăng tuyến tính theo dữ liệu",
], { fontSize: 17, gap: 6 });

// ===================================================================================== 20. Hạn chế, hướng phát triển
slide("NOI_DUNG", "Kết luận", "Hạn chế và hướng phát triển",
  "Về hạn chế: gốc niềm tin vẫn dựa vào công nhận pháp lý; người dùng phải tự giữ khoá; mỗi đơn vị cấp ký bằng một khoá; kiến trúc giảm phơi nhiễm dữ liệu nhưng không bảo đảm quyền xoá; và chưa có nghiên cứu với người dùng thật. Về hướng phát triển, ba việc chi phí thấp có thể làm ngay: thêm muối, chuẩn hoá Unicode, và tìm nguyên nhân tuyến hồ sơ đăng nhập chậm khi tải cao. Xa hơn là quản trị nhiều tổ chức, tích hợp NDAChain và định danh điện tử công dân, và tiết lộ chọn lọc.", 1.1);
d.text(MX, 1.55, 5.8, 0.4, "Hạn chế", { fontSize: 20, bold: true });
d.bullets(MX, 2.05, 5.8, 4.7, [
  "Gốc niềm tin dựa vào công nhận pháp lý bên ngoài hệ thống",
  "Người dùng tự giữ khoá; mất khoá thì phải cấp lại",
  "Một khoá cho mỗi đơn vị cấp; một khoá giữ quyền nâng cấp hợp đồng",
  "Không bảo đảm quyền xoá dữ liệu cá nhân",
  "Chưa nghiên cứu với người dùng; đo trên một máy ảo bốn luồng",
], { fontSize: 17, gap: 8 });
d.text(6.9, 1.55, 5.8, 0.4, "Hướng phát triển", { fontSize: 20, bold: true });
d.bullets(6.9, 2.05, 5.8, 4.7, [
  "Thêm muối 128 bit; chuẩn hoá Unicode NFC trước khi băm",
  "Sao lưu khoá bằng passkey; quyền nâng cấp đa chữ ký",
  "Quản trị nhiều tổ chức theo giao thức TRQP",
  "Tích hợp NDAChain và định danh điện tử công dân",
  "Cam kết có khoá, rồi tiết lộ chọn lọc (SD-JWT, BBS)",
], { fontSize: 17, gap: 8 });

// ===================================================================================== 21. Cảm ơn
slide("KET_THUC", "Kết luận", "Em xin cảm ơn thầy cô và Hội đồng đã lắng nghe",
  "Em xin cảm ơn thầy cô và Hội đồng đã lắng nghe. Em rất mong nhận được câu hỏi và góp ý.", 0.2);
d.text(MX, 3.9, 12.1, 0.5, "Trần Ánh Dương (22028334)", { fontSize: 18, color: HEX.muted, align: "center" });

// ===================================================================================== Dự phòng
d.section("Dự phòng");
slide("NOI_DUNG", "Dự phòng", "Dự phòng: vì sao cần blockchain",
  "Nếu Hội đồng hỏi vì sao không chỉ ký số. Ký số rồi công bố khoá trên website thì vẫn phải lấy khoá từ nơi cấp, không có thu hồi, và không ràng buộc khoá với tổ chức có thẩm quyền. Sổ ghi chỉ-thêm thì đủ cho ba thuộc tính tin cậy nhưng chỉ ghi nhận, không chặn được việc cấp sai ngay lúc cấp. Hợp đồng thông minh làm được điều đó. Chuỗi liên minh như NDAChain cũng đáp ứng; testnet công khai được dùng để kiểm chứng tính chất xác minh không cần xin phép.");
d.table(MX, 1.6, [3.6, 8.5], [
  ["Phương án", "Hạn chế"],
  ["Ký số, công bố khoá trên website", "Vẫn lấy khoá từ nơi cấp; không có thu hồi; không ràng buộc khoá với tổ chức có thẩm quyền"],
  ["Sổ ghi chỉ-thêm (minh bạch chứng thư)", "Đủ cho nguồn gốc, toàn vẹn, trạng thái; nhưng chỉ ghi nhận, không chặn được cấp sai lúc cấp"],
  ["Hợp đồng thông minh (đề xuất)", "Đơn vị không có thẩm quyền thất bại ngay khi gọi hàm cấp; cái giá là phí giao dịch và trạng thái quản trị công khai"],
], { fontSize: 17, heights: [0.5, 0.9, 0.9, 0.9], inner: true });
d.text(MX, 5.0, CW, 1.2, "Lập luận này cần một môi trường thi hành quy tắc, chưa đòi hỏi chuỗi công khai: chuỗi liên minh như NDAChain cũng đáp ứng. Testnet công khai được chọn để kiểm chứng việc xác minh không cần xin phép.", { fontSize: 17 });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: khi người dùng mất hoặc lộ khoá",
  "Còn mười hai từ thì khôi phục được trên máy bất kỳ. Lộ khoá thì người dùng tự đình chỉ định danh; nếu kẻ trộm mở lại thì quản trị viên đình chỉ đè. Mất hết khoá thì lập ví mới, quản trị viên xác minh danh tính ngoài hệ thống, đơn vị cấp giải mã văn bằng cũ và cấp lại có liên kết. Hệ thống cố ý không có khoá lưu giữ của nhà trường, vì người giữ khoá đó đọc được mọi văn bằng.");
d.bullets(MX, 1.6, CW, 5.0, [
  ["Còn 12 từ: ", "khôi phục trên máy bất kỳ, đường dẫn m/44'/637'/0'/0'/0' giống các ví Move phổ thông"],
  ["Lộ khoá: ", "tự đình chỉ định danh ngay trên giao diện; kẻ trộm mở lại thì quản trị viên đình chỉ đè, từ đó chỉ quản trị viên mở được"],
  ["Mất hết khoá: ", "ví mới; quản trị viên xác minh danh tính ngoài hệ thống; đơn vị cấp giải mã văn bằng cũ và cấp lại, liên kết cũ–mới ghi trên chuỗi"],
  ["Không có khoá lưu giữ của trường: ", "đánh đổi có chủ đích; người giữ khoá đó sẽ đọc được mọi văn bằng"],
  ["Nhắc sao lưu: ", "khi ví chưa có cách khôi phục, và nhắc kiểm tra lại 12 từ sau 90 ngày"],
], { fontSize: 18, gap: 12 });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: thời gian vét cạn mật khẩu ví",
  "PBKDF2 600.000 vòng làm mỗi lần đoán mật khẩu tốn khoảng 85 mili giây trên một lõi. Dòng đầu là dòng quan trọng nhất: một mật khẩu phổ biến chỉ chịu được vài giờ, nên số vòng lặp không bù được mật khẩu yếu. Giao diện bắt buộc mật khẩu ít nhất 10 ký tự và ba trong bốn loại ký tự.");
d.table(MX, 1.6, [7.0, 2.4, 2.7], [
  ["Kiểu mật khẩu", "Số khả năng", "Thời gian (1 lõi)"],
  ["Nằm trong 100.000 mật khẩu phổ biến nhất", "10⁵", R("2,4 giờ")],
  ["8 chữ thường", "2,1 × 10¹¹", "563 năm"],
  ["8 ký tự gồm chữ thường và chữ số", "2,8 × 10¹²", "7.600 năm"],
  ["10 ký tự gồm chữ hoa, chữ thường, chữ số", "8,4 × 10¹⁷", "2,3 × 10⁹ năm"],
], { fontSize: 17, rowH: 0.52, align: ["left", "right", "right"] });
d.text(MX, 4.6, CW, 1.2, "PBKDF2 600.000 vòng: khoảng 11,8 lần thử mỗi giây trên một lõi CPU. Số vòng lặp không bù được mật khẩu yếu; giao diện yêu cầu ít nhất 10 ký tự và ba trong bốn loại ký tự.", { fontSize: 17 });

slide("NOI_DUNG", "Dự phòng", "Dự phòng: số lần gọi nút đầy đủ trước và sau khi đọc theo lô",
  "Đo trên nút đầy đủ giả lập có bộ đếm, độ trễ cố định 30 mili giây. Danh sách hai mươi văn bằng từ hai mươi lời gọi xuống một. Xác minh tám văn bằng từ hai mươi lăm xuống ba. Tuyến danh sách đơn vị cấp dưới vẫn hai mươi hai lời gọi vì chuỗi không có hàm liệt kê theo bên uỷ quyền, nhưng chạy song song nên nhanh hơn khoảng sáu lần.");
d.table(MX, 1.6, [5.4, 1.4, 1.4, 3.9], [
  ["Yêu cầu", "Trước", "Sau", "Ghi chú"],
  ["Danh sách 20 văn bằng của người học", "20", "1", ""],
  ["Xác minh bản trình bày 8 văn bằng", "25", "3", "đo thật: 772 ms"],
  ["Hồ sơ đăng nhập (quản trị viên)", "4", "4", ""],
  ["Danh sách 10 đơn vị cấp dưới", "22", "22", "song song: 674 → 106 ms"],
], { fontSize: 17, rowH: 0.52, align: ["left", "right", "right", "left"] });
NOTE(MX, 4.5, CW, 0.6, "Nút đầy đủ giả lập có bộ đếm, 30 ms mỗi lời gọi, 30 yêu cầu tuần tự mỗi tuyến.", { fontSize: 15 });

// =====================================================================================
(async () => {
  const file = path.join(OUT, "KLTN_bao_ve.pptx");
  await d.write(file);
  const { applyTheme } = require("./apply_theme.js");
  await applyTheme(file, THEME);
  fs.writeFileSync(path.join(OUT, "trace.json"), JSON.stringify(TRACE));
  const main = NOTES.filter((x) => x.section !== "Dự phòng");
  const total = main.reduce((s, x) => s + (x.minutes || 0), 0);
  let md = `# Kịch bản thuyết trình\n\n> Sinh tự động từ \`build/deck.js\` (ghi chú của từng slide). Sửa lời nói thì sửa trong \`deck.js\` rồi dựng lại.\n> Bản cũ (31 slide) ở \`out/cu/KICH-BAN-cu.md\`.\n\n`;
  md += `Phần trình bày chính: ${main.length} slide, khoảng ${total.toFixed(1).replace(".", ",")} phút. Phần dự phòng: ${NOTES.length - main.length} slide.\n\n`;
  let sec = "";
  NOTES.forEach((x) => {
    if (x.section !== sec) { md += `\n## ${x.section}\n\n`; sec = x.section; }
    md += `### Slide ${x.n}. ${x.title}${x.minutes ? `  _(≈ ${String(x.minutes).replace(".", ",")} phút)_` : ""}\n\n${x.notes}\n\n`;
  });
  md += `\n## Câu hỏi dự kiến và slide trả lời\n\n| Câu hỏi | Trả lời ngắn | Slide |\n|---|---|---|\n`;
  [["Vì sao cần blockchain, ký số là đủ?", "Ký số và công bố khoá không có thu hồi, không ràng buộc khoá với tổ chức có thẩm quyền; sổ chỉ-thêm không chặn cấp sai lúc cấp; chuỗi liên minh cũng đáp ứng.", "22"],
   ["Đưa giá trị băm lên chuỗi có vi phạm dữ liệu cá nhân?", "Có rủi ro, đã định lượng ở thí nghiệm B; lộ trình: thêm muối, cam kết có khoá, rồi tiết lộ chọn lọc.", "18, 20"],
   ["Người học mất khoá thì sao?", "Còn 12 từ thì khôi phục trên máy khác; mất hết thì ví mới và đơn vị cấp cấp lại có liên kết.", "23"],
   ["Khoá của một trường bị lộ?", "Đình chỉ ngay, cấp dưới mất quyền theo; kẻ giữ khoá không tự thu hồi được văn bằng thật; xem xét theo lô tối đa 100 văn bằng.", "10, 11"],
   ["Số liệu hiệu năng có tin được không?", "Đã kiểm độ lặp lại; chỉ kết luận chênh lệch lớn hơn 20–30% và hình dạng hành vi; 0 lỗi là phép đếm.", "17"],
   ["Ghi lên chuỗi mất bao lâu, tốn bao nhiêu?", "Đo thật 26 giao dịch: khoảng 1 giây tới khi xác nhận, 171–428 gas, dưới 0,0005 MOVE.", "18"],
   ["Vì sao Movement mà không phải NDAChain?", "Để kiểm chứng việc tra cứu không cần tài khoản; triển khai thật nên dùng chuỗi cấp phép, kiến trúc cho phép chuyển.", "22"],
   ["Đóng góp mới là gì?", "Uỷ quyền nhiều cấp với ba ràng buộc do hợp đồng thi hành (TRQP 2.0 còn hoãn) và hai nguyên tắc thiết kế.", "10, 11, 19"],
   ["Hệ thống đã có người dùng thật chưa?", "Chưa; kết luận chỉ về khả thi kỹ thuật, đây là hạn chế nêu rõ.", "20"]].forEach(([q, a2, sl]) => { md += `| ${q} | ${a2} | ${sl} |\n`; });
  fs.writeFileSync(path.join(__dirname, "..", "KICH-BAN.md"), md);
  console.log(`Xong: ${file} (${NOTES.length} slide; chính ${main.length}, ≈ ${total.toFixed(1)} phút)`);
})();
