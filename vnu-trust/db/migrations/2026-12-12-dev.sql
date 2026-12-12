-- Áp tay cho CSDL đã có (vd. Neon, vnu_trust_dev). Chạy lại được (IF NOT EXISTS).

-- Dải bit trạng thái do ĐƠN VỊ CẤP ký (BitstringStatusListCredential, công khai): mỗi (đơn vị, mục
-- đích) một bản mới nhất. Chỉ là bản phát lại; khi phục vụ luôn so lại với dải bit trên chuỗi.
CREATE TABLE IF NOT EXISTS status_list_signed (
  issuer_address TEXT        NOT NULL,
  purpose        TEXT        NOT NULL CHECK (purpose IN ('revocation', 'suspension')),
  document       JSONB       NOT NULL,
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer_address, purpose)
);

-- Yêu cầu xác minh: hộp trả lời mù.
CREATE TABLE IF NOT EXISTS vp_requests (
  id          TEXT        PRIMARY KEY,
  read_hash   TEXT        NOT NULL,
  blob        JSONB,
  expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vp_requests_expires ON vp_requests(expires_at);
