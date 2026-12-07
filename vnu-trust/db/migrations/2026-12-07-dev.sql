-- Áp tay cho CSDL đã có (vd. Neon). Chạy lại được (IF NOT EXISTS).
-- Dọn phong bì chưa ai nhận theo created_at, khỏi quét toàn bảng.
CREATE INDEX IF NOT EXISTS idx_vc_envelopes_unclaimed ON vc_envelopes(created_at) WHERE delivered_at IS NULL;
