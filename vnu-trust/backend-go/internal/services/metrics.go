package services

import (
	"context"
	"math"
	"time"
)

// Số đo vận hành (bảng metrics_15m) và các truy vấn gộp của tab "Giám sát". Chỉ có con số theo ô thời gian:
// không IP, ví, đường dẫn hay token.

// MetricBucket là độ rộng một ô lưu trữ.
const MetricBucket = 15 * time.Minute

// LatencyBoundsMs: cận trên (tính cả) của các khoảng độ trễ; khoảng cuối là "lớn hơn cận cuối".
var LatencyBoundsMs = [...]int64{5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000}

// LatencyBins phải bằng len(LatencyBoundsMs) + 1.
const LatencyBins = 12

// MetricCounts là số đếm của một ô.
type MetricCounts struct {
	Requests, ClientErrors, Limited, ServerErrors int64
	Hist                                          [LatencyBins]int64
	ActiveWallets                                 int64
	ChainCalls, ChainErrors                       int64
}

// Add cộng dồn; số ví là kích thước một tập nên lấy lớn nhất, không cộng.
func (c *MetricCounts) Add(o MetricCounts) {
	c.Requests += o.Requests
	c.ClientErrors += o.ClientErrors
	c.Limited += o.Limited
	c.ServerErrors += o.ServerErrors
	for i := range c.Hist {
		c.Hist[i] += o.Hist[i]
	}
	c.ActiveWallets = max(c.ActiveWallets, o.ActiveWallets)
	c.ChainCalls += o.ChainCalls
	c.ChainErrors += o.ChainErrors
}

// MetricRow là số đếm kèm mốc đầu ô.
type MetricRow struct {
	At time.Time
	MetricCounts
}

// Percentile nội suy tuyến tính trong khoảng chứa phân vị q (0..1); nil khi không có mẫu. Khoảng cuối không có cận
// trên nên trả cận cuối.
func Percentile(hist [LatencyBins]int64, q float64) *int64 {
	var total int64
	for _, n := range hist {
		total += n
	}
	if total == 0 {
		return nil
	}
	rank := q * float64(total)
	var seen, lower int64
	for i, upper := range LatencyBoundsMs {
		n := hist[i]
		if n > 0 && float64(seen+n) >= rank {
			v := int64(math.Round(float64(lower) + float64(upper-lower)*(rank-float64(seen))/float64(n)))
			return &v
		}
		seen += n
		lower = upper
	}
	return &lower
}

// SaveMetrics cộng dồn các ô trong MỘT giao dịch: hoặc ghi hết, hoặc không ghi gì (để bên gọi giữ lại mà không
// đếm đôi).
func (s *Store) SaveMetrics(ctx context.Context, rows []MetricRow) error {
	tx, err := s.DB.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // đã Commit thì Rollback là no-op
	for _, r := range rows {
		if _, err := tx.Exec(ctx,
			`INSERT INTO metrics_15m AS m (bucket_start, requests, client_errors, limited, server_errors, latency_hist,
			                              active_wallets, chain_calls, chain_errors)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			 ON CONFLICT (bucket_start) DO UPDATE SET
			   requests       = m.requests + EXCLUDED.requests,
			   client_errors  = m.client_errors + EXCLUDED.client_errors,
			   limited        = m.limited + EXCLUDED.limited,
			   server_errors  = m.server_errors + EXCLUDED.server_errors,
			   latency_hist   = ARRAY(SELECT COALESCE(t.a, 0) + COALESCE(t.b, 0)
			                            FROM unnest(m.latency_hist, EXCLUDED.latency_hist) WITH ORDINALITY AS t(a, b, i)
			                           ORDER BY t.i),
			   active_wallets = GREATEST(m.active_wallets, EXCLUDED.active_wallets),
			   chain_calls    = m.chain_calls + EXCLUDED.chain_calls,
			   chain_errors   = m.chain_errors + EXCLUDED.chain_errors`,
			r.At, r.Requests, r.ClientErrors, r.Limited, r.ServerErrors, r.Hist[:], r.ActiveWallets,
			r.ChainCalls, r.ChainErrors); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// MetricRows trả các ô từ mốc from.
func (s *Store) MetricRows(ctx context.Context, from time.Time) ([]MetricRow, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT bucket_start, requests, client_errors, limited, server_errors, latency_hist, active_wallets,
		        chain_calls, chain_errors
		   FROM metrics_15m WHERE bucket_start >= $1 ORDER BY bucket_start`, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MetricRow
	for rows.Next() {
		var r MetricRow
		var hist []int64
		if err := rows.Scan(&r.At, &r.Requests, &r.ClientErrors, &r.Limited, &r.ServerErrors, &hist,
			&r.ActiveWallets, &r.ChainCalls, &r.ChainErrors); err != nil {
			return nil, err
		}
		copy(r.Hist[:], hist)
		out = append(out, r)
	}
	return out, rows.Err()
}

// PurgeOldMetrics xoá ô quá `days` ngày.
func (s *Store) PurgeOldMetrics(ctx context.Context, days int) (int64, error) {
	tag, err := s.DB.Pool.Exec(ctx,
		`DELETE FROM metrics_15m WHERE bucket_start < now() - make_interval(days => $1)`, days)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// DayEvents là số sự kiện chính của một ngày Việt Nam.
type DayEvents struct {
	Day        string `json:"day"`
	Registered int64  `json:"registered"`
	Issued     int64  `json:"issued"`
	Revoked    int64  `json:"revoked"`
	Verified   int64  `json:"verified"`
	GasDrips   int64  `json:"gasDrips"`
}

// Ngày Việt Nam = UTC+7 cố định, không cần dữ liệu múi giờ của Postgres. Lần cấp phí đếm từ audit_log (chỉ ghi khi
// cấp thành công) vì sổ gas_drips bị dọn sau 7 ngày.
const eventsSQL = `SELECT to_char((t AT TIME ZONE 'UTC' + interval '7 hours')::date, 'YYYY-MM-DD'), k, count(*) FROM (
	SELECT 'registered' AS k, created_at AS t FROM entities WHERE created_at >= $1
	UNION ALL SELECT 'issued', created_at FROM credentials WHERE created_at >= $1
	UNION ALL SELECT 'revoked', updated_at FROM credentials WHERE status = 'revoked' AND updated_at >= $1
	UNION ALL SELECT 'verified', created_at FROM verifications WHERE created_at >= $1
	UNION ALL SELECT 'gas', created_at FROM audit_log WHERE action = '` + AuditGasDrip + `' AND created_at >= $1
) x GROUP BY 1, 2`

// MetricEvents cộng số sự kiện theo ngày từ mốc from vào days (khoá = ngày đã có sẵn trong days).
func (s *Store) MetricEvents(ctx context.Context, from time.Time, days []DayEvents) error {
	rows, err := s.DB.Pool.Query(ctx, eventsSQL, from)
	if err != nil {
		return err
	}
	defer rows.Close()
	index := make(map[string]*DayEvents, len(days))
	for i := range days {
		index[days[i].Day] = &days[i]
	}
	for rows.Next() {
		var day, kind string
		var n int64
		if err := rows.Scan(&day, &kind, &n); err != nil {
			return err
		}
		d := index[day]
		if d == nil {
			continue
		}
		switch kind {
		case "registered":
			d.Registered = n
		case "issued":
			d.Issued = n
		case "revoked":
			d.Revoked = n
		case "verified":
			d.Verified = n
		case "gas":
			d.GasDrips = n
		}
	}
	return rows.Err()
}

// OpenAlertCount đếm cảnh báo lô lạ còn mở và đã quá ân hạn (cùng điều kiện với VisibleChainAlerts).
func (s *Store) OpenAlertCount(ctx context.Context, contract string, graceSec int) (int64, error) {
	var n int64
	err := s.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM chain_alerts
		  WHERE contract = $1 AND state = 'open' AND first_seen <= now() - make_interval(secs => $2)`,
		contract, float64(graceSec)).Scan(&n)
	return n, err
}

// DatabaseSize là dung lượng CSDL đang dùng, tính bằng byte.
func (s *Store) DatabaseSize(ctx context.Context) (int64, error) {
	var n int64
	err := s.DB.Pool.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&n)
	return n, err
}
