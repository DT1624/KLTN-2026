-- Áp tay cho CSDL đã có (vd. Neon, vnu_trust_dev). Chạy lại được (IF NOT EXISTS).

-- Vòi phí giao dịch: sổ mỗi lần dịch vụ cấp một lượng APT nhỏ cho CHÍNH ví đang đăng nhập (Aptos testnet không có
-- faucet gọi bằng máy). Chỉ phục vụ hạn mức theo ví / mạng / ngày: ip_hash là HMAC cắt ngắn đổi theo ngày, không
-- lưu IP gốc; hàng quá 7 ngày bị dọn.
CREATE TABLE IF NOT EXISTS gas_drips (
  id            BIGSERIAL   PRIMARY KEY,
  address       TEXT        NOT NULL,
  ip_hash       TEXT        NOT NULL,
  amount_octas  BIGINT      NOT NULL,
  tx_hash       TEXT,
  status        TEXT        NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_gas_drips_addr ON gas_drips(address, created_at);
CREATE INDEX IF NOT EXISTS idx_gas_drips_ip ON gas_drips(ip_hash, created_at);
-- Mỗi ví tối đa một lần cấp đang chạy.
CREATE UNIQUE INDEX IF NOT EXISTS uq_gas_drips_pending ON gas_drips(address) WHERE status = 'pending';
