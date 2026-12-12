-- ============================================================
-- VNU-Trust — lược đồ CSDL dùng chung cho backend TypeScript và Go
-- Nguyên tắc: blockchain là nguồn sự thật. Bảng ở đây chỉ là chỉ mục
-- để truy vấn nhanh; mọi bản ghi tham chiếu on-chain đều lưu tx_hash
-- đã được backend xác minh với fullnode trước khi ghi.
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

-- ---------- Chứng chỉ khả kiểm (VC) ----------
CREATE TABLE IF NOT EXISTS credentials (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vc_id            TEXT        NOT NULL UNIQUE,
  on_chain_vc_id   BIGINT,
  issuer_did       TEXT        NOT NULL,
  issuer_address   TEXT        NOT NULL,
  vc_type          INTEGER     NOT NULL,
  ipfs_cid         TEXT        NOT NULL,
  vc_id_hash       TEXT        NOT NULL,
  content_hash     TEXT        NOT NULL,
  proof_value      TEXT        NOT NULL,
  status           vc_status   NOT NULL DEFAULT 'active',
  status_reason    TEXT,
  issued_at        TIMESTAMPTZ NOT NULL,
  expires_at       TIMESTAMPTZ,
  tx_hash          TEXT        NOT NULL,
  status_tx_hash   TEXT,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_vc_issuer ON credentials(issuer_did, status);

-- ---------- Bản trình bày khả kiểm (VP) ----------
CREATE TABLE IF NOT EXISTS presentations (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vp_id         TEXT        NOT NULL UNIQUE,
  holder_did    TEXT        NOT NULL,
  verifier_did  TEXT,
  ipfs_cid      TEXT        NOT NULL,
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
  ipfs_cid    TEXT        NOT NULL,
  expires_at  TIMESTAMPTZ NOT NULL,
  revoked_at  TIMESTAMPTZ,
  view_count  INTEGER     NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_share_holder ON share_tokens(holder_did);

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

-- ---------- Nội dung IPFS ở chế độ mock ----------
-- Chế độ IPFS_PROVIDER=mock trước đây giữ nội dung đã ghim trong BỘ NHỚ TIẾN
-- TRÌNH. Hệ quả là hai lỗi thật, cùng một gốc:
--   1. Khởi động lại backend là mất sạch nội dung đã ghim, nên mọi DID/VC cũ
--      resolve ra `integrityOk: null` — giao diện báo "không kiểm được toàn vẹn"
--      cho đúng thứ mà cả hệ thống sinh ra để bảo đảm.
--   2. Nội dung ghim qua backend TypeScript thì backend Go không thấy và ngược
--      lại, nên hai backend KHÔNG thực sự thay thế được cho nhau.
-- Lưu vào CSDL dùng chung là cách khôi phục đúng tính chất của IPFS thật:
-- định địa chỉ theo nội dung, bền, và ai cũng đọc được.
-- Khi IPFS_PROVIDER=pinata, bảng này là bản sao dự phòng / bộ đệm của nội dung đã ghim
-- (không phải nguồn chính).
CREATE TABLE IF NOT EXISTS ipfs_objects (
  cid         TEXT        PRIMARY KEY,
  content     JSONB       NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- Nhật ký kiểm toán ----------
CREATE TABLE IF NOT EXISTS audit_log (
  id          BIGSERIAL PRIMARY KEY,
  actor       TEXT        NOT NULL,
  action      TEXT        NOT NULL,
  target      TEXT,
  detail      JSONB,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor, created_at DESC);

-- ---------- Nâng cấp 13/11/2026: cấp lại văn bằng (C3) và chuyển danh tính (P4.2) ----------
-- Thêm bằng ALTER … IF NOT EXISTS để chạy lại tệp này lên CSDL đang có dữ liệu
-- mà không phải xoá volume. Liên kết cũ ↔ mới là CHỈ MỤC: nguồn sự thật là
-- ReplacementRegistry trên chuỗi (vc_registry::get_replacement / get_replaced).
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS replaces_vc_id    TEXT;
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS replaced_by_vc_id TEXT;
CREATE INDEX IF NOT EXISTS idx_vc_issuer_address ON credentials(issuer_address, status);
-- Chế độ chỉ mục CSDL (VERIFY_ONCHAIN=false) tra trạng thái / toàn vẹn / cấp lại theo số hiệu
-- on-chain (chain/offline.ts, chain/offline.go); thiếu chỉ mục thì mỗi lượt là quét toàn bảng.
-- Không UNIQUE: ở chế độ đó giao diện gửi số hiệu 0 cho mọi văn bằng.
CREATE INDEX IF NOT EXISTS idx_vc_onchain ON credentials(on_chain_vc_id);

-- Holder mất khoá lập ví mới; admin xác minh danh tính ngoài hệ thống rồi ghi
-- liên kết ví cũ → ví mới ở ĐÂY (không ghi lên chuỗi: một mối nối công khai
-- vĩnh viễn giữa hai ví của cùng một người là thông tin cá nhân — xem C3).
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

-- ---------- P3 (13/11/2026): máy chủ KHÔNG giữ nội dung văn bằng dạng rõ ----------
-- Nội dung nằm trong phong bì mã hoá trên IPFS (ipfs_cid); chỉ holder và issuer giải
-- mã được trên thiết bị. Bỏ hẳn cột thay vì để trống: không còn chỗ nào để một đường
-- mã tương lai lỡ ghi bản rõ vào.
ALTER TABLE credentials DROP COLUMN IF EXISTS vc_json;

-- ---------- Gói v2 (25/11/2026): neo gốc Merkle theo lô + danh sách trạng thái ----------
-- Chuỗi không còn biết holder, CID hay hash từng văn bằng: chỉ có gốc Merkle của lô
-- (vc_anchor) và bitstring thu hồi / tạm ngưng theo CHỈ SỐ (status_list). Chỉ mục
-- này giữ phần còn lại: chỉ số của từng văn bằng trong danh sách của issuer, gốc và
-- bằng chứng Merkle của nó. on_chain_vc_id / ipfs_cid / vc_id_hash thuộc gói v1: để
-- NULL ở đường mới, cột giữ lại cho dữ liệu cũ.
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS status_index   INTEGER;
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS merkle_root    TEXT;
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS merkle_proof   JSONB;
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS anchor_tx_hash TEXT;
ALTER TABLE credentials ALTER COLUMN on_chain_vc_id DROP NOT NULL;
ALTER TABLE credentials ALTER COLUMN ipfs_cid       DROP NOT NULL;
ALTER TABLE credentials ALTER COLUMN vc_id_hash     DROP NOT NULL;
-- Mỗi chỉ số của một issuer chỉ cấp cho MỘT văn bằng (hợp đồng: E_INDEX_USED).
CREATE UNIQUE INDEX IF NOT EXISTS uq_vc_issuer_status_index
  ON credentials(issuer_address, status_index) WHERE status_index IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_vc_merkle_root ON credentials(merkle_root);

-- Phong bì mã hoá của văn bằng: dữ liệu RIÊNG TƯ, không lên IPFS, không có trên chuỗi.
-- Đọc qua tuyến có xác thực (chỉ holder / issuer của văn bằng); xoá được theo văn bằng.
CREATE TABLE IF NOT EXISTS vc_envelopes (
  vc_id       TEXT        PRIMARY KEY REFERENCES credentials(vc_id) ON DELETE CASCADE,
  envelope    JSONB       NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Kho chia sẻ CÓ HẠN (docs/DESIGN_HOLDER_CUSTODY.md, Phụ lục C, mục C4): bản trình bày đã
-- mã hoá ({v, alg, iv, ct}) nằm ở đây thay vì IPFS; bị XOÁ khi thu hồi / hết hạn / dọn định
-- kỳ. ipfs_cid của presentations và share_tokens giữ lại cho dữ liệu cũ, để NULL ở đường mới.
CREATE TABLE IF NOT EXISTS share_blobs (
  token       TEXT        PRIMARY KEY REFERENCES share_tokens(token) ON DELETE CASCADE,
  blob        JSONB       NOT NULL,
  expires_at  TIMESTAMPTZ NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_share_blobs_expires ON share_blobs(expires_at);
ALTER TABLE presentations ALTER COLUMN ipfs_cid DROP NOT NULL;
ALTER TABLE share_tokens  ALTER COLUMN ipfs_cid DROP NOT NULL;

-- ---------- Hop thu mu (docs/DESIGN_HOLDER_CUSTODY.md, Phu luc D, GD4) ----------
-- CANH BAO: phan DROP COLUMN duoi day XOA VINH VIEN lien ket holder <-> van bang
-- (credentials.holder_did / holder_address) va presentations.vc_ids. Chay len CSDL dev hoac
-- Neon la mat du lieu do: PHAI HOI NGUOI DUNG truoc. CSDL moi khong bi anh huong (cac cot
-- nay da bo khoi CREATE TABLE o tren, DROP ... IF EXISTS la no-op).
-- Phong bi nhan dang theo inbox_tag (kid cua muc holder) thay vi dia chi/DID holder:
--   seq         thu tu tang dan de ben quet "after=<seq>" (khong lo tag)
--   ack_hash    SHA3-256 cua bi mat nhan (ackSecret, 32 byte tho) - 0x + 64 hex
--   delivered_at / purge_after  vong doi sau khi holder xac nhan da nhan
DROP INDEX IF EXISTS idx_vc_holder;
DROP INDEX IF EXISTS idx_vc_holder_address;
ALTER TABLE credentials   DROP COLUMN IF EXISTS holder_did;
ALTER TABLE credentials   DROP COLUMN IF EXISTS holder_address;
ALTER TABLE presentations DROP COLUMN IF EXISTS vc_ids;
ALTER TABLE vc_envelopes ADD COLUMN IF NOT EXISTS seq          BIGSERIAL;
ALTER TABLE vc_envelopes ADD COLUMN IF NOT EXISTS inbox_tag    TEXT;
ALTER TABLE vc_envelopes ADD COLUMN IF NOT EXISTS ack_hash     TEXT;
ALTER TABLE vc_envelopes ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ;
ALTER TABLE vc_envelopes ADD COLUMN IF NOT EXISTS purge_after  TIMESTAMPTZ;
CREATE UNIQUE INDEX IF NOT EXISTS uq_vc_envelopes_inbox_tag ON vc_envelopes(inbox_tag);
CREATE INDEX IF NOT EXISTS idx_vc_envelopes_seq ON vc_envelopes(seq);
CREATE INDEX IF NOT EXISTS idx_vc_envelopes_purge ON vc_envelopes(purge_after) WHERE purge_after IS NOT NULL;
-- Dọn phong bì chưa ai nhận (delivered_at NULL) theo created_at, khỏi quét toàn bảng.
CREATE INDEX IF NOT EXISTS idx_vc_envelopes_unclaimed ON vc_envelopes(created_at) WHERE delivered_at IS NULL;

-- ---------- GD5 (Phu luc E, E3): chuoi bam nhat ky kiem toan ----------
-- Hang cu (truoc GD5) de NULL va duoc dem la "legacy" khi kiem. Moi hang moi: prev_hash = row_hash
-- cua hang co row_hash lien truoc; row_hash = SHA3-256 tuan tu hoa tat dinh (actor, action, target,
-- detail, created_at ISO mili giay UTC, prev). Ghi tuan tu qua pg_advisory_xact_lock(727274).
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS prev_hash TEXT;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS row_hash  TEXT;

-- ---------- Bản ký của danh sách trạng thái (12/12/2026) ----------
-- Dải bit trạng thái do ĐƠN VỊ CẤP ký (BitstringStatusListCredential, công khai): mỗi (đơn vị, mục
-- đích) một bản mới nhất. Chỉ là bản phát lại; khi phục vụ luôn so lại với dải bit trên chuỗi.
CREATE TABLE IF NOT EXISTS status_list_signed (
  issuer_address TEXT        NOT NULL,
  purpose        TEXT        NOT NULL CHECK (purpose IN ('revocation', 'suspension')),
  document       JSONB       NOT NULL,
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer_address, purpose)
);

-- ---------- Yêu cầu xác minh (12/12/2026): hộp trả lời mù ----------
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
