/**
 * Mã ổn định của từng phép kiểm. Mọi chỗ cần nhận ra một phép kiểm (kết luận, đối chiếu yêu cầu, giao diện, bản dịch) so theo MÃ;
 * tên tiếng Việt chỉ để hiển thị nên sửa chữ không làm lệch kết luận.
 */
export const CHECK_NAMES = {
  "holder-signature": "Chữ ký người trình bày",
  "vp-structure": "Cấu trúc bản trình bày",
  "holder-did-active": "DID người trình bày còn hoạt động",
  "vp-audience": "Bản trình bày dành cho bên xác minh này",
  "vp-challenge-unused": "Mã dùng một lần chưa được dùng",
  "request-answered": "Bản trình bày đáp ứng đúng yêu cầu",
  "vc-structure": "Cấu trúc văn bằng và bằng chứng",
  "vc-merkle": "Văn bằng khớp gốc Merkle",
  "vc-disclosures": "Thuộc tính được tiết lộ khớp văn bằng",
  "issuer-signature": "Chữ ký của đơn vị cấp",
  "issuer-key-time": "Thời điểm dùng khoá của đơn vị cấp được ghi nhận",
  "root-anchored": "Gốc Merkle do đơn vị cấp neo trên chuỗi",
  "vc-type": "Loại văn bằng khớp loại đã neo",
  "issuer-window": "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo",
  "issuer-trusted": "Đơn vị cấp còn được tin cậy",
  "issuer-name": "Tên đơn vị cấp đã được phê duyệt",
  "root-not-revoked": "Gốc Merkle chưa bị thu hồi",
  "root-not-held": "Gốc Merkle không bị tạm ngưng",
  "status-index": "Chỉ số trạng thái hợp lệ",
  "vc-not-revoked": "Văn bằng chưa bị thu hồi",
  "vc-not-suspended": "Văn bằng không bị tạm ngưng",
  "vc-dates": "Văn bằng trong thời hạn hiệu lực",
  "vc-subject": "Văn bằng cấp cho đúng người giữ",
  "chain-sources": "Đối chiếu hai nguồn dữ liệu chuỗi",
} as const;
export type CheckId = keyof typeof CHECK_NAMES;
