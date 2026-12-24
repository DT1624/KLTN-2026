-- Số đo vận hành gộp theo ô 15 phút cho tab "Giám sát". Áp lên CSDL đã có (psql -v ON_ERROR_STOP=1 -f ...);
-- chạy lại là an toàn.

-- Chỉ có con số: không IP, ví, đường dẫn hay token. Hàng quá 30 ngày bị dọn. latency_hist: số yêu cầu theo khoảng
-- độ trễ (cận trên 5,10,25,50,100,250,500,1000,2500,5000,10000 ms, ô cuối là lớn hơn).
CREATE TABLE IF NOT EXISTS metrics_15m (
  bucket_start   TIMESTAMPTZ PRIMARY KEY,
  requests       BIGINT      NOT NULL,
  client_errors  BIGINT      NOT NULL,
  limited        BIGINT      NOT NULL,
  server_errors  BIGINT      NOT NULL,
  latency_hist   BIGINT[]    NOT NULL,
  active_wallets BIGINT      NOT NULL,
  chain_calls    BIGINT      NOT NULL,
  chain_errors   BIGINT      NOT NULL
);
