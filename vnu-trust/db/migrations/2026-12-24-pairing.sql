-- Áp tay cho CSDL đã có (vd. Neon, vnu_trust_dev). Chạy lại được (IF NOT EXISTS); chỉ thêm bảng mới, không đụng dữ liệu cũ.

-- ---------- Ghép mã sinh viên với ví: hộp trả lời mù theo đợt ----------
-- Đơn vị cấp mở một đợt gồm nhiều hộp; mỗi sinh viên nộp MỘT trả lời đã mã hoá cho khoá của đợt. Bảng không giữ ai tạo đợt,
-- mã sinh viên hay ví: chỉ mã hộp (băm của mã ngẫu nhiên trong liên kết), mã đợt ngẫu nhiên, băm bí mật đọc, hạn và bản mã.
-- Hàng bị xoá khi đơn vị cấp xác nhận đã lưu, khi huỷ liên kết, hoặc 14 ngày sau hạn.
CREATE TABLE IF NOT EXISTS pair_boxes (
  id          TEXT        PRIMARY KEY,
  batch_id    TEXT        NOT NULL,
  read_hash   TEXT        NOT NULL,
  blob        JSONB,
  expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pair_boxes_batch ON pair_boxes(batch_id, id);
CREATE INDEX IF NOT EXISTS idx_pair_boxes_expires ON pair_boxes(expires_at);
