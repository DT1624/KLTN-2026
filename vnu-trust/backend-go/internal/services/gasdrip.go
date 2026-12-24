package services

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Vòi phí giao dịch: sổ ghi mỗi lần cấp (bảng gas_drips) để áp hạn mức theo ví / mạng / tổng mỗi ngày UTC.
// Chỉ đếm hàng pending + sent: lần cấp thất bại (failed) không trừ hạn mức của ai.

// Lý do từ chối giữ chỗ (ReserveGasDrip).
const (
	GasDenyPending = "pending" // ví đang có một lần cấp chưa xong
	GasDenyAddr    = "addr"    // ví đã đủ số lần trong ngày
	GasDenyIP      = "ip"      // mạng (ip_hash) đã đủ số lần trong ngày
	GasDenyTotal   = "total"   // vòi đã đủ tổng số lần trong ngày
)

// GasLimits là các hạn mức mỗi ngày UTC.
type GasLimits struct {
	PerAddr, PerIP, Total int
}

// gasDayStartSQL: 00:00 UTC hôm nay, kiểu timestamptz.
const gasDayStartSQL = `(date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')`

// gasStalePending: hàng pending cũ hơn mức này coi là bỏ dở (tiến trình chết giữa chừng, hoặc kết quả không rõ)
// và được đánh dấu failed, để ví không bị chặn mãi bởi chỉ mục UNIQUE từng phần.
const gasStalePending = `5 minutes`

// GasIPHash = HMAC-SHA256(khoá suy từ JWT_SECRET + ngày UTC, IP) cắt 16 byte, dạng hex. Không lưu IP gốc;
// đổi khoá theo ngày nên không liên kết được một mạng qua nhiều ngày.
func GasIPHash(jwtSecret, ip string, now time.Time) string {
	day := now.UTC().Format("2006-01-02")
	k := sha256.Sum256([]byte("vnu-trust/gas-tap/ip/v1\x00" + jwtSecret + "\x00" + day))
	m := hmac.New(sha256.New, k[:])
	m.Write([]byte(ip))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// ReserveGasDrip giữ chỗ một lần cấp trong MỘT giao dịch SQL có khoá cố vấn: kiểm hạn mức rồi chèn hàng pending,
// nên hai yêu cầu song song không cùng lọt qua một hạn mức. Trả (id, "", nil) khi giữ được; (0, lý do, nil)
// khi bị từ chối.
func (s *Store) ReserveGasDrip(ctx context.Context, address, ipHash string, amount int64, lim GasLimits) (int64, string, error) {
	tx, err := s.DB.Pool.Begin(ctx)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727276)`); err != nil {
		return 0, "", err
	}
	if _, err := tx.Exec(ctx,
		`UPDATE gas_drips SET status = 'failed'
		  WHERE status = 'pending' AND created_at < now() - interval '`+gasStalePending+`'`); err != nil {
		return 0, "", err
	}
	var pending bool
	var nAddr, nIP, nAll int
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM gas_drips WHERE address = $1 AND status = 'pending')`,
		address).Scan(&pending); err != nil {
		return 0, "", err
	}
	if err := tx.QueryRow(ctx,
		`SELECT count(*) FILTER (WHERE address = $1), count(*) FILTER (WHERE ip_hash = $2), count(*)
		   FROM gas_drips
		  WHERE status IN ('pending', 'sent') AND created_at >= `+gasDayStartSQL,
		address, ipHash).Scan(&nAddr, &nIP, &nAll); err != nil {
		return 0, "", err
	}
	deny := ""
	switch {
	case pending:
		deny = GasDenyPending
	case nAddr >= lim.PerAddr:
		deny = GasDenyAddr
	case nIP >= lim.PerIP:
		deny = GasDenyIP
	case nAll >= lim.Total:
		deny = GasDenyTotal
	}
	if deny != "" {
		// Vẫn commit: phép đánh dấu bỏ dở ở trên phải được giữ lại.
		if err := tx.Commit(ctx); err != nil {
			return 0, "", err
		}
		return 0, deny, nil
	}
	var id int64
	err = tx.QueryRow(ctx,
		`INSERT INTO gas_drips (address, ip_hash, amount_octas, status)
		 VALUES ($1, $2, $3, 'pending') RETURNING id`, address, ipHash, amount).Scan(&id)
	if err != nil {
		if isUniqueViolation(err) { // chỉ mục từng phần là chốt chặn cuối của "mỗi ví một lần cấp đang chạy"
			return 0, GasDenyPending, nil
		}
		return 0, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, "", err
	}
	return id, "", nil
}

// MarkGasDripSent ghi mã giao dịch và đánh dấu đã cấp.
func (s *Store) MarkGasDripSent(ctx context.Context, id int64, txHash string) error {
	_, err := s.DB.Pool.Exec(ctx, `UPDATE gas_drips SET status = 'sent', tx_hash = $2 WHERE id = $1`, id, txHash)
	return err
}

// MarkGasDripFailed trả lại hạn mức: lần cấp không tới được chuỗi.
func (s *Store) MarkGasDripFailed(ctx context.Context, id int64) error {
	_, err := s.DB.Pool.Exec(ctx, `UPDATE gas_drips SET status = 'failed' WHERE id = $1`, id)
	return err
}

// GasDripsToday là số lần đã cấp (sent) từ 00:00 UTC hôm nay.
func (s *Store) GasDripsToday(ctx context.Context) (int, error) {
	var n int
	err := s.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM gas_drips WHERE status = 'sent' AND created_at >= `+gasDayStartSQL).Scan(&n)
	return n, err
}

// PurgeOldGasDrips xoá sổ cấp quá `days` ngày (hạn mức chỉ tính trong ngày).
func (s *Store) PurgeOldGasDrips(ctx context.Context, days int) (int64, error) {
	tag, err := s.DB.Pool.Exec(ctx,
		`DELETE FROM gas_drips WHERE created_at < now() - make_interval(days => $1)`, days)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
