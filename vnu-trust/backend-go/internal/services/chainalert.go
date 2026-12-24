package services

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Cảnh báo lô lạ (bảng chain_alerts, chain_watch). Phần quét chuỗi ở handlers/chainwatch.go.

// Trạng thái của một hàng chain_alerts.
const (
	AlertOpen    = "open"
	AlertIndexed = "indexed"
	AlertRevoked = "revoked"
)

// BatchRange là dải chỉ số [Start, Start+Count) của một lô đã có trong chỉ mục.
type BatchRange struct {
	Issuer       string
	Start, Count int64
}

// ChainAlert là một dải chỉ số đã dùng trên chuỗi mà chỉ mục không có. Root, TxHash, AnchoredAt = nil khi chưa tìm
// được giao dịch neo.
type ChainAlert struct {
	ID            int64      `json:"-"`
	IssuerAddress string     `json:"issuerAddress"`
	IssuerLabel   string     `json:"issuerLabel,omitempty"`
	Start         int64      `json:"start"`
	Count         int64      `json:"count"`
	Root          *string    `json:"root"`
	TxHash        *string    `json:"txHash"`
	AnchoredAt    *time.Time `json:"anchoredAt"`
	FirstSeen     time.Time  `json:"firstSeen"`
	State         string     `json:"-"`
}

// ChainWatchState là lượt quét gần nhất của một gói. BatchCount thuộc lượt THÀNH CÔNG gần nhất.
type ChainWatchState struct {
	BatchCount int64
	ScannedAt  time.Time
	OK         bool
}

// IndexedRoot là một lô của đơn vị theo chỉ mục.
type IndexedRoot struct {
	Root       string    `json:"root"`
	AnchoredAt time.Time `json:"anchoredAt"`
}

// IsUndefinedTable nhận diện lỗi thiếu bảng (SQLSTATE 42P01): CSDL chưa áp migration.
func IsUndefinedTable(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "42P01"
}

// BatchRanges trả dải chỉ số của mọi lô trong chỉ mục.
func (s *Store) BatchRanges(ctx context.Context) ([]BatchRange, error) {
	rows, err := s.DB.Pool.Query(ctx, `SELECT issuer_address, start_index, item_count FROM vc_batches`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BatchRange
	for rows.Next() {
		var b BatchRange
		if err := rows.Scan(&b.Issuer, &b.Start, &b.Count); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ChainAlerts trả mọi hàng cảnh báo của gói (mọi trạng thái), cho lượt quét.
func (s *Store) ChainAlerts(ctx context.Context, contract string) ([]ChainAlert, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT id, issuer_address, start_index, item_count, root, tx_hash, anchored_at, first_seen, state
		 FROM chain_alerts WHERE contract = $1`, contract)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChainAlert
	for rows.Next() {
		var a ChainAlert
		if err := rows.Scan(&a.ID, &a.IssuerAddress, &a.Start, &a.Count, &a.Root, &a.TxHash, &a.AnchoredAt,
			&a.FirstSeen, &a.State); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// VisibleChainAlerts trả hàng open đã quá ân hạn tính từ first_seen; issuer "" = mọi đơn vị. Tối đa 500 hàng.
func (s *Store) VisibleChainAlerts(ctx context.Context, contract, issuer string, graceSec int) ([]ChainAlert, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT issuer_address, start_index, item_count, root, tx_hash, anchored_at, first_seen
		 FROM chain_alerts
		 WHERE contract = $1 AND state = 'open' AND first_seen <= now() - make_interval(secs => $2)
		   AND ($3::text = '' OR issuer_address = $3::text)
		 ORDER BY first_seen DESC, issuer_address, start_index LIMIT 500`,
		contract, float64(graceSec), issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ChainAlert{}
	for rows.Next() {
		a := ChainAlert{State: AlertOpen}
		if err := rows.Scan(&a.IssuerAddress, &a.Start, &a.Count, &a.Root, &a.TxHash, &a.AnchoredAt,
			&a.FirstSeen); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ChainWatch trả lượt quét gần nhất của gói, nil nếu chưa quét lần nào.
func (s *Store) ChainWatch(ctx context.Context, contract string) (*ChainWatchState, error) {
	var w ChainWatchState
	err := s.DB.Pool.QueryRow(ctx,
		`SELECT batch_count, scanned_at, ok FROM chain_watch WHERE contract = $1`, contract).
		Scan(&w.BatchCount, &w.ScannedAt, &w.OK)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &w, nil
}

// TouchChainWatch ghi giờ và kết quả một lượt mà KHÔNG đổi batch_count đã lưu (lượt đầu mà hỏng thì -1).
func (s *Store) TouchChainWatch(ctx context.Context, contract string, ok bool) error {
	_, err := s.DB.Pool.Exec(ctx,
		`INSERT INTO chain_watch (contract, batch_count, scanned_at, ok) VALUES ($1, -1, now(), $2)
		 ON CONFLICT (contract) DO UPDATE SET scanned_at = now(), ok = EXCLUDED.ok`, contract, ok)
	return err
}

// SaveChainScan ghi kết quả một lượt quét thành công trong MỘT giao dịch: upsert các dải còn trống, chuyển dải đã
// biến mất sang indexed, rồi mới nhớ batch_count.
func (s *Store) SaveChainScan(ctx context.Context, contract string, batchCount int64, upserts []ChainAlert, indexed []int64) error {
	tx, err := s.DB.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // đã Commit thì Rollback là no-op
	for _, a := range upserts {
		// Dải đổi độ dài thì gốc cũ không còn mô tả đúng dải; dải từng indexed mở lại thì tính ân hạn từ đầu.
		if _, err := tx.Exec(ctx,
			`INSERT INTO chain_alerts AS c (contract, issuer_address, start_index, item_count, root, tx_hash,
			                                anchored_at, state, resolved_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text, CASE WHEN $8::text = 'revoked' THEN now() END)
			 ON CONFLICT (contract, issuer_address, start_index) DO UPDATE SET
			   item_count  = EXCLUDED.item_count,
			   root        = CASE WHEN c.item_count = EXCLUDED.item_count THEN COALESCE(EXCLUDED.root, c.root) ELSE EXCLUDED.root END,
			   tx_hash     = CASE WHEN c.item_count = EXCLUDED.item_count THEN COALESCE(EXCLUDED.tx_hash, c.tx_hash) ELSE EXCLUDED.tx_hash END,
			   anchored_at = CASE WHEN c.item_count = EXCLUDED.item_count THEN COALESCE(EXCLUDED.anchored_at, c.anchored_at) ELSE EXCLUDED.anchored_at END,
			   first_seen  = CASE WHEN c.state = 'indexed' THEN now() ELSE c.first_seen END,
			   resolved_at = CASE WHEN c.state = EXCLUDED.state THEN c.resolved_at ELSE EXCLUDED.resolved_at END,
			   state       = EXCLUDED.state`,
			contract, a.IssuerAddress, a.Start, a.Count, a.Root, a.TxHash, a.AnchoredAt, a.State); err != nil {
			return err
		}
	}
	if len(indexed) > 0 {
		if _, err := tx.Exec(ctx,
			`UPDATE chain_alerts SET state = 'indexed', resolved_at = now() WHERE id = ANY($1)`, indexed); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO chain_watch (contract, batch_count, scanned_at, ok) VALUES ($1, $2, now(), true)
		 ON CONFLICT (contract) DO UPDATE SET batch_count = EXCLUDED.batch_count, scanned_at = now(), ok = true`,
		contract, batchCount); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// IndexedRoots trả các lô mới nhất của một đơn vị (tối đa limit), cho trang đơn vị cấp đối chiếu với két.
func (s *Store) IndexedRoots(ctx context.Context, issuer string, limit int) ([]IndexedRoot, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT merkle_root, anchored_at FROM vc_batches WHERE issuer_address = $1
		 ORDER BY anchored_at DESC, merkle_root LIMIT $2`, issuer, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IndexedRoot{}
	for rows.Next() {
		var r IndexedRoot
		if err := rows.Scan(&r.Root, &r.AnchoredAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
