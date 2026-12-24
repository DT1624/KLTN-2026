-- Áp tay cho CSDL đã có (vd. Neon, vnu_trust_dev). Chạy lại được (IF NOT EXISTS).

-- Lô lạ: dải chỉ số đã dùng trên chuỗi mà chỉ mục vc_batches không có (dịch vụ tự quét). Một hàng = một dải của một
-- đơn vị theo gói hợp đồng; root/tx_hash NULL khi chưa tìm được giao dịch neo. indexed: lô đã vào chỉ mục;
-- revoked: gốc đã bị thu hồi trên chuỗi. Không xoá hàng.
CREATE TABLE IF NOT EXISTS chain_alerts (
  id             BIGSERIAL   PRIMARY KEY,
  contract       TEXT        NOT NULL,
  issuer_address TEXT        NOT NULL,
  start_index    INTEGER     NOT NULL,
  item_count     INTEGER     NOT NULL,
  root           TEXT,
  tx_hash        TEXT,
  anchored_at    TIMESTAMPTZ,
  first_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
  resolved_at    TIMESTAMPTZ,
  state          TEXT        NOT NULL CHECK (state IN ('open', 'indexed', 'revoked')),
  UNIQUE (contract, issuer_address, start_index)
);
CREATE INDEX IF NOT EXISTS idx_chain_alerts_issuer ON chain_alerts(issuer_address, state);
-- Lượt quét gần nhất theo gói: batch_count của lượt THÀNH CÔNG gần nhất (-1 = chưa có), giờ và kết quả lượt cuối.
CREATE TABLE IF NOT EXISTS chain_watch (
  contract    TEXT        PRIMARY KEY,
  batch_count BIGINT      NOT NULL,
  scanned_at  TIMESTAMPTZ NOT NULL,
  ok          BOOLEAN     NOT NULL
);
