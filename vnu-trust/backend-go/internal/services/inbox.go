package services

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Hộp thư mù (GĐ4, docs/DESIGN_HOLDER_CUSTODY.md phụ lục D2/D3): máy chủ chỉ biết thẻ hộp
// thư (inbox_tag) và băm bí mật ack — không biết người nhận. Câu SQL phải cho kết quả giống
// hệt backend TypeScript.

// InboxScanItem là một mục quét: số thứ tự, khoá tạm epk của mục holder và thẻ hộp thư.
type InboxScanItem struct {
	Seq int64  `json:"seq"`
	Epk string `json:"epk"`
	Tag string `json:"tag"`
}

// InboxScan trả tối đa limit phong bì chưa xoá có seq > after, theo seq tăng dần.
func (s *Store) InboxScan(ctx context.Context, after int64, limit int) ([]InboxScanItem, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT e.seq, (SELECT r->>'epk' FROM jsonb_array_elements(e.envelope->'recipients') r
		                 WHERE r->>'role' = 'holder' LIMIT 1), e.inbox_tag
		   FROM vc_envelopes e WHERE e.seq > $1 AND e.inbox_tag IS NOT NULL
		  ORDER BY e.seq LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InboxScanItem{}
	for rows.Next() {
		var it InboxScanItem
		var epk *string
		if err := rows.Scan(&it.Seq, &epk, &it.Tag); err != nil {
			return nil, err
		}
		if epk == nil {
			continue
		}
		it.Epk = *epk
		out = append(out, it)
	}
	return out, rows.Err()
}

// InboxMark: mốc quét theo tháng tạo (UTC). Seq = seq nhỏ nhất của phong bì tạo trong tháng
// đó trừ 1, tức giá trị `after` để bắt đầu quét từ đầu tháng.
type InboxMark struct {
	Month string `json:"month"`
	Seq   int64  `json:"seq"`
}

// InboxMarks gom theo tháng, giống nhau cho mọi người gọi. Chỉ tính hàng có inbox_tag vì
// InboxScan chỉ trả những hàng đó.
func (s *Store) InboxMarks(ctx context.Context) ([]InboxMark, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT to_char(date_trunc('month', created_at AT TIME ZONE 'UTC'), 'YYYY-MM') AS m, min(seq) - 1
		   FROM vc_envelopes WHERE inbox_tag IS NOT NULL
		  GROUP BY m ORDER BY m`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InboxMark{}
	for rows.Next() {
		var m InboxMark
		if err := rows.Scan(&m.Month, &m.Seq); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// InboxMeta là siêu dữ liệu D3 trả kèm phong bì; KHÔNG có trường nào về người nhận.
type InboxMeta struct {
	VCID          string     `json:"vcId"`
	IssuerAddress string     `json:"issuerAddress"`
	IssuerDID     string     `json:"issuerDid"`
	VCType        int        `json:"vcType"`
	IssuedAt      time.Time  `json:"issuedAt"`
	ExpiresAt     *time.Time `json:"expiresAt"`
	StatusIndex   *int       `json:"statusIndex"`
	MerkleRoot    *string    `json:"merkleRoot"`
	MerkleProof   []string   `json:"merkleProof"`
	ContentHash   string     `json:"contentHash"`
	ProofValue    string     `json:"proofValue"`
	AnchorTxHash  *string    `json:"anchorTxHash"`
}

// InboxEntry là phong bì + siêu dữ liệu của một mục open-batch (envelope, meta).
type InboxEntry struct {
	Envelope json.RawMessage `json:"envelope"`
	Meta     InboxMeta       `json:"meta"`
}

// InboxOpenRow đọc phong bì, siêu dữ liệu và ack_hash theo thẻ (cho open-batch). Không có thẻ →
// (nil, "", nil): mục đó là not_found, không phải lỗi. ack_hash NULL → chuỗi rỗng.
func (s *Store) InboxOpenRow(ctx context.Context, tag string) (*InboxEntry, string, error) {
	var env []byte
	var m InboxMeta
	var ack *string
	err := s.DB.Pool.QueryRow(ctx,
		`SELECT e.envelope, e.ack_hash, c.vc_id, c.issuer_address, c.issuer_did, c.vc_type, c.issued_at, c.expires_at,
		        c.status_index, c.merkle_root, c.merkle_proof, c.content_hash, c.proof_value, c.anchor_tx_hash
		   FROM vc_envelopes e JOIN credentials c ON c.vc_id = e.vc_id
		  WHERE e.inbox_tag = $1`, tag).Scan(&env, &ack, &m.VCID, &m.IssuerAddress, &m.IssuerDID, &m.VCType,
		&m.IssuedAt, &m.ExpiresAt, &m.StatusIndex, &m.MerkleRoot, &m.MerkleProof, &m.ContentHash,
		&m.ProofValue, &m.AnchorTxHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if m.MerkleProof == nil {
		m.MerkleProof = []string{}
	}
	want := ""
	if ack != nil {
		want = *ack
	}
	return &InboxEntry{Envelope: json.RawMessage(env), Meta: m}, want, nil
}

// InboxAckHash trả ack_hash của phong bì theo thẻ; không có → 404.
func (s *Store) InboxAckHash(ctx context.Context, tag string) (string, error) {
	var h *string
	err := s.DB.Pool.QueryRow(ctx, `SELECT ack_hash FROM vc_envelopes WHERE inbox_tag = $1`, tag).Scan(&h)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", httpx.NotFound("Không tìm thấy hộp thư")
	}
	if err != nil {
		return "", err
	}
	if h == nil {
		return "", nil
	}
	return *h, nil
}

// InboxAck ghi delivered_at (giữ nguyên nếu đã có) và purge_after: keep → NULL, ngược lại
// now() + retentionDays ngày. Gọi lại được (idempotent).
func (s *Store) InboxAck(ctx context.Context, tag string, keep bool, retentionDays int) (deliveredAt time.Time, purgeAfter *time.Time, err error) {
	err = s.DB.Pool.QueryRow(ctx,
		`UPDATE vc_envelopes
		    SET delivered_at = coalesce(delivered_at, now()),
		        purge_after = CASE WHEN $2 THEN NULL ELSE now() + make_interval(days => $3) END
		  WHERE inbox_tag = $1
		  RETURNING delivered_at, purge_after`, tag, keep, retentionDays).Scan(&deliveredAt, &purgeAfter)
	if errors.Is(err, pgx.ErrNoRows) {
		return deliveredAt, nil, httpx.NotFound("Không tìm thấy hộp thư")
	}
	return deliveredAt, purgeAfter, err
}

// PurgeExpiredEnvelopes xoá phong bì đã quá hạn giữ hộ (purge_after < now()).
// Cùng câu lệnh xoá content_hash của văn bằng: sau khi phong bì mất, dịch vụ không còn
// cần băm nội dung, giữ lại chỉ thêm dữ liệu thừa. proof_value giữ (báo cáo máy chủ cần).
func (s *Store) PurgeExpiredEnvelopes(ctx context.Context) (int64, error) {
	tag, err := s.DB.Pool.Exec(ctx,
		`WITH del AS (DELETE FROM vc_envelopes WHERE purge_after < now() RETURNING vc_id)
		 UPDATE credentials SET content_hash = '' WHERE vc_id IN (SELECT vc_id FROM del)`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// PurgeUnclaimedEnvelopes xoá phong bì CHƯA ai nhận (delivered_at NULL) tạo quá `days` ngày
// trước. Phong bì đã nhận hoặc giữ hộ không bị đụng. Trả số hàng đã xoá (= số văn bằng
// được xoá content_hash, cùng lý do như PurgeExpiredEnvelopes).
func (s *Store) PurgeUnclaimedEnvelopes(ctx context.Context, days int) (int64, error) {
	tag, err := s.DB.Pool.Exec(ctx,
		`WITH del AS (DELETE FROM vc_envelopes WHERE delivered_at IS NULL AND created_at < now() - make_interval(days => $1) RETURNING vc_id)
		 UPDATE credentials SET content_hash = '' WHERE vc_id IN (SELECT vc_id FROM del)`, days)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
