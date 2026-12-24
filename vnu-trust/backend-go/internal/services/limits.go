package services

import (
	"context"
	"time"
)

// Các phép đếm rẻ cho trần tài nguyên (không đổi lược đồ).

// CountActiveShares đếm liên kết chia sẻ còn hạn, chưa thu hồi của một holder.
func (s *Store) CountActiveShares(ctx context.Context, holderDID string) (n int, err error) {
	err = s.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM share_tokens WHERE holder_did = $1 AND revoked_at IS NULL AND expires_at > now()`,
		holderDID).Scan(&n)
	return n, err
}

// ShareBlobBytes là tổng byte bản mã chia sẻ đang lưu (cỡ lưu trữ, không giải TOAST).
func (s *Store) ShareBlobBytes(ctx context.Context) (n int64, err error) {
	err = s.DB.Pool.QueryRow(ctx, `SELECT coalesce(sum(pg_column_size(blob)), 0)::bigint FROM share_blobs`).Scan(&n)
	return n, err
}

// CountVerificationsSince đếm báo cáo xác minh một ví đã lưu từ thời điểm since.
func (s *Store) CountVerificationsSince(ctx context.Context, verifier string, since time.Time) (n int, err error) {
	err = s.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM verifications WHERE verifier_address = $1 AND created_at >= $2`, verifier, since).Scan(&n)
	return n, err
}

// VPRequestUsage trả số hộp trả lời đang lưu và tổng byte bản mã của chúng.
func (s *Store) VPRequestUsage(ctx context.Context) (boxes int, bytes int64, err error) {
	err = s.DB.Pool.QueryRow(ctx,
		`SELECT count(*), coalesce(sum(pg_column_size(blob)), 0)::bigint FROM vp_requests`).Scan(&boxes, &bytes)
	return boxes, bytes, err
}
