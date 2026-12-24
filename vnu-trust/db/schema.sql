-- ============================================================
-- VNU-Trust v3 — lược đồ CSDL của dịch vụ Go.
-- v3, KHÔNG TƯƠNG THÍCH DỮ LIỆU CŨ: viết lại sạch cho chuỗi mới + CSDL mới, không có migration
-- từ bản v1/v2 (không còn ALTER/DROP lịch sử, không còn cột của gói cũ).
-- Nguyên tắc: blockchain là nguồn sự thật. Bảng ở đây chỉ là chỉ mục
-- để truy vấn nhanh; mọi bản ghi tham chiếu on-chain đều lưu tx_hash
-- đã được backend xác minh với fullnode trước khi ghi.
-- Chạy lại tệp này lên CSDL đã có là an toàn (CREATE ... IF NOT EXISTS).
-- ============================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------- Kiểu liệt kê ----------
DO $$ BEGIN
  CREATE TYPE entity_role   AS ENUM ('root','admin','issuer','holder','verifier');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE did_status    AS ENUM ('active','suspended','revoked');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE vc_status     AS ENUM ('active','suspended','expired','revoked');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

-- ---------- Thực thể ----------
-- Một địa chỉ ví = một thực thể. public_key_hex dùng để xác minh chữ ký
-- challenge khi đăng nhập; khóa riêng KHÔNG BAO GIỜ rời khỏi trình duyệt.
CREATE TABLE IF NOT EXISTS entities (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  address         TEXT        NOT NULL UNIQUE,
  public_key_hex  TEXT        NOT NULL,
  did             TEXT        NOT NULL UNIQUE,
  role            entity_role NOT NULL,
  label           TEXT        NOT NULL,
  email           TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_entities_role ON entities(role);

-- ---------- Challenge đăng nhập ----------
CREATE TABLE IF NOT EXISTS auth_challenges (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  address     TEXT        NOT NULL,
  nonce       TEXT        NOT NULL UNIQUE,
  used        BOOLEAN     NOT NULL DEFAULT FALSE,
  expires_at  TIMESTAMPTZ NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_challenges_lookup
  ON auth_challenges(address, used, expires_at DESC);

-- ---------- Tài liệu DID ----------
CREATE TABLE IF NOT EXISTS did_documents (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  entity_id     UUID        NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  did           TEXT        NOT NULL UNIQUE,
  document_cid  TEXT        NOT NULL,
  document_hash TEXT        NOT NULL,
  doc_json      JSONB       NOT NULL,
  version       INTEGER     NOT NULL DEFAULT 1,
  status        did_status  NOT NULL DEFAULT 'active',
  tx_hash       TEXT        NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- Lô văn bằng (vc_anchor::anchor_batch) ----------
-- Một hàng = một gốc Merkle đã neo, phủ dải chỉ số liên tục [start_index, start_index + item_count)
-- trong danh sách trạng thái của đơn vị cấp (chuỗi bắt start == next_index, 1..1024 văn bằng).
-- Lô được đăng ký TRƯỚC (đối chiếu giao dịch neo), phong bì và bằng chứng từng văn bằng tải sau theo
-- phần ≤ 128 mục (bảng credentials): "đã nhận" = số hàng credentials của lô, có thể < item_count.
-- Chuỗi không có người nhận, nội dung hay băm từng văn bằng.
CREATE TABLE IF NOT EXISTS vc_batches (
  merkle_root     TEXT        PRIMARY KEY,
  issuer_address  TEXT        NOT NULL,
  issuer_did      TEXT        NOT NULL,
  vc_type         INTEGER     NOT NULL,
  start_index     INTEGER     NOT NULL,
  item_count      INTEGER     NOT NULL,
  anchor_tx_hash  TEXT        NOT NULL,
  anchored_at     TIMESTAMPTZ NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT vc_batches_range CHECK (start_index >= 0 AND item_count BETWEEN 1 AND 1024
                                     AND start_index + item_count <= 131072)
);
-- Hai lô của một đơn vị không bao giờ bắt đầu cùng chỉ số (chuỗi cấp dải liên tục không chồng nhau).
CREATE UNIQUE INDEX IF NOT EXISTS uq_vc_batches_issuer_start ON vc_batches(issuer_address, start_index);

-- ---------- Chứng chỉ khả kiểm (VC) ----------
-- Mỗi hàng là một văn bằng ĐÃ TẢI của một lô: chỉ số trạng thái nằm trong dải của lô, bằng chứng
-- Merkle dẫn lên gốc. tx_hash = anchor_tx_hash = giao dịch neo của lô; status_tx_hash = giao dịch
-- đổi trạng thái gần nhất.
CREATE TABLE IF NOT EXISTS credentials (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vc_id            TEXT        NOT NULL UNIQUE,
  issuer_did       TEXT        NOT NULL,
  issuer_address   TEXT        NOT NULL,
  vc_type          INTEGER     NOT NULL,
  content_hash     TEXT        NOT NULL,
  proof_value      TEXT        NOT NULL,
  status           vc_status   NOT NULL DEFAULT 'active',
  status_reason    TEXT,
  issued_at        TIMESTAMPTZ NOT NULL,
  expires_at       TIMESTAMPTZ,
  tx_hash          TEXT        NOT NULL,
  status_tx_hash   TEXT,
  -- C3: liên kết cấp lại (chỉ mục; chuỗi không lưu liên kết cũ -> mới).
  replaces_vc_id    TEXT,
  replaced_by_vc_id TEXT,
  status_index     INTEGER     NOT NULL,
  merkle_root      TEXT        NOT NULL REFERENCES vc_batches(merkle_root),
  merkle_proof     JSONB       NOT NULL,
  anchor_tx_hash   TEXT        NOT NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_vc_issuer ON credentials(issuer_did, status);
CREATE INDEX IF NOT EXISTS idx_vc_issuer_address ON credentials(issuer_address, status);
CREATE INDEX IF NOT EXISTS idx_vc_merkle_root ON credentials(merkle_root);
-- Mỗi chỉ số của một đơn vị chỉ gắn với MỘT văn bằng.
CREATE UNIQUE INDEX IF NOT EXISTS uq_vc_issuer_status_index ON credentials(issuer_address, status_index);

-- Phong bì mã hoá của văn bằng: dữ liệu RIÊNG TƯ, không lên IPFS, không có trên chuỗi. Máy chủ chỉ biết
-- thẻ hộp thư (inbox_tag) và băm bí mật nhận (ack_hash), không biết người nhận.
--   seq           số thứ tự tăng dần để bên quét "after=<seq>" (không lộ thẻ)
--   ack_hash      SHA3-256 của bí mật nhận (ackSecret, 32 byte thô): 0x + 64 hex
--   delivered_at / purge_after  vòng đời sau khi người học xác nhận đã nhận
CREATE TABLE IF NOT EXISTS vc_envelopes (
  vc_id         TEXT        PRIMARY KEY REFERENCES credentials(vc_id) ON DELETE CASCADE,
  envelope      JSONB       NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  seq           BIGSERIAL,
  inbox_tag     TEXT,
  ack_hash      TEXT,
  delivered_at  TIMESTAMPTZ,
  purge_after   TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vc_envelopes_inbox_tag ON vc_envelopes(inbox_tag);
CREATE INDEX IF NOT EXISTS idx_vc_envelopes_seq ON vc_envelopes(seq);
CREATE INDEX IF NOT EXISTS idx_vc_envelopes_purge ON vc_envelopes(purge_after) WHERE purge_after IS NOT NULL;
-- Dọn phong bì chưa ai nhận (delivered_at NULL) theo created_at, khỏi quét toàn bảng.
CREATE INDEX IF NOT EXISTS idx_vc_envelopes_unclaimed ON vc_envelopes(created_at) WHERE delivered_at IS NULL;

-- ---------- Bản trình bày khả kiểm (VP) ----------
CREATE TABLE IF NOT EXISTS presentations (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vp_id         TEXT        NOT NULL UNIQUE,
  holder_did    TEXT        NOT NULL,
  verifier_did  TEXT,
  ipfs_cid      TEXT,
  vp_hash       TEXT        NOT NULL,
  proof_value   TEXT        NOT NULL,
  challenge     TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_vp_holder ON presentations(holder_did);

-- ---------- Liên kết chia sẻ (QR) ----------
CREATE TABLE IF NOT EXISTS share_tokens (
  token       TEXT PRIMARY KEY,
  vp_id       TEXT        NOT NULL REFERENCES presentations(vp_id) ON DELETE CASCADE,
  holder_did  TEXT        NOT NULL,
  ipfs_cid    TEXT,
  expires_at  TIMESTAMPTZ NOT NULL,
  revoked_at  TIMESTAMPTZ,
  view_count  INTEGER     NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_share_holder ON share_tokens(holder_did);

-- Kho chia sẻ CÓ HẠN: bản trình bày đã mã hoá ({v, alg, iv, ct}) nằm ở đây (không lên IPFS); bị XOÁ
-- khi thu hồi / hết hạn / dọn định kỳ.
CREATE TABLE IF NOT EXISTS share_blobs (
  token       TEXT        PRIMARY KEY REFERENCES share_tokens(token) ON DELETE CASCADE,
  blob        JSONB       NOT NULL,
  expires_at  TIMESTAMPTZ NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_share_blobs_expires ON share_blobs(expires_at);

-- ---------- Kết quả xác minh ----------
CREATE TABLE IF NOT EXISTS verifications (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vp_id             TEXT        NOT NULL,
  verifier_address  TEXT        NOT NULL,
  overall_valid     BOOLEAN     NOT NULL,
  report            JSONB       NOT NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_verif_verifier ON verifications(verifier_address, created_at DESC);

-- ---------- Nội dung IPFS ----------
-- Lưu nội dung đã ghim vào CSDL dùng chung: định địa chỉ theo nội dung, bền, ai cũng đọc được.
-- Khi IPFS_PROVIDER=pinata, bảng này là bản sao dự phòng / bộ đệm của nội dung đã ghim
-- (không phải nguồn chính).
CREATE TABLE IF NOT EXISTS ipfs_objects (
  cid         TEXT        PRIMARY KEY,
  content     JSONB       NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- Nhật ký kiểm toán ----------
-- Chuỗi băm: prev_hash = row_hash của hàng liền trước; row_hash = SHA3-256 tuần tự hoá tất định
-- (actor, action, target, detail, created_at ISO mili giây UTC, prev). Ghi tuần tự qua
-- pg_advisory_xact_lock(727274).
CREATE TABLE IF NOT EXISTS audit_log (
  id          BIGSERIAL PRIMARY KEY,
  actor       TEXT        NOT NULL,
  action      TEXT        NOT NULL,
  target      TEXT,
  detail      JSONB,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  prev_hash   TEXT,
  row_hash    TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor, created_at DESC);

-- ---------- Chuyển danh tính (P4.2) ----------
-- Holder mất khoá lập ví mới; admin xác minh danh tính ngoài hệ thống rồi ghi liên kết ví cũ -> ví mới
-- ở ĐÂY (không ghi lên chuỗi: một mối nối công khai vĩnh viễn giữa hai ví của cùng một người là
-- thông tin cá nhân).
CREATE TABLE IF NOT EXISTS identity_migrations (
  id           BIGSERIAL   PRIMARY KEY,
  old_address  TEXT        NOT NULL UNIQUE,
  new_address  TEXT        NOT NULL,
  old_did      TEXT        NOT NULL,
  new_did      TEXT        NOT NULL,
  recorded_by  TEXT        NOT NULL,
  note         TEXT        NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_migration_new ON identity_migrations(new_address);

-- ---------- Bản ký của danh sách trạng thái ----------
-- Dải bit trạng thái do ĐƠN VỊ CẤP ký (BitstringStatusListCredential, công khai): mỗi (đơn vị, mục
-- đích) một bản mới nhất. Chỉ là bản phát lại; khi phục vụ luôn so lại với dải bit trên chuỗi.
CREATE TABLE IF NOT EXISTS status_list_signed (
  issuer_address TEXT        NOT NULL,
  purpose        TEXT        NOT NULL CHECK (purpose IN ('revocation', 'suspension')),
  document       JSONB       NOT NULL,
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer_address, purpose)
);

-- ---------- Yêu cầu xác minh: hộp trả lời mù ----------
-- Bên xác minh phát yêu cầu (nằm trọn trong phần # của liên kết, máy chủ không thấy); người học nộp MỘT trả lời đã mã hoá
-- cho khoá tạm trong yêu cầu. Bảng chỉ giữ mã yêu cầu ngẫu nhiên, băm bí mật đọc, hạn và bản mã: không giữ ai hỏi, ai trả lời.
-- Hàng bị xoá ngay khi bên xác minh đọc, hoặc khi dọn hàng quá hạn.
CREATE TABLE IF NOT EXISTS vp_requests (
  id          TEXT        PRIMARY KEY,
  read_hash   TEXT        NOT NULL,
  blob        JSONB,
  expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vp_requests_expires ON vp_requests(expires_at);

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

-- ---------- Danh mục ngành của đơn vị cấp ----------
-- Mã ngành 7 chữ số + tên do đơn vị tự khai; công khai để giao diện gợi ý khi lập văn bằng. Chỉ là danh mục tra cứu,
-- không nằm trong nội dung văn bằng và không phải nguồn sự thật về quyền.
CREATE TABLE IF NOT EXISTS issuer_majors (
  issuer_address TEXT        NOT NULL,
  code           CHAR(7)     NOT NULL CHECK (code ~ '^[0-9]{7}$'),
  name           TEXT        NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer_address, code)
);

-- ---------- Vòi phí giao dịch ----------
-- Sổ mỗi lần dịch vụ cấp một lượng APT nhỏ cho CHÍNH ví đang đăng nhập (Aptos testnet không có faucet gọi bằng máy).
-- Chỉ phục vụ hạn mức theo ví / mạng / ngày: ip_hash là HMAC cắt ngắn đổi theo ngày, không lưu IP gốc; hàng quá 7 ngày bị dọn.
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

-- ---------- Cảnh báo lô lạ ----------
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

-- ---------- Số đo vận hành ----------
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
