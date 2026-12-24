package services

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Hộp trả lời mù của "Ghép mã sinh viên với ví" (bảng pair_boxes). Máy chủ chỉ biết mã hộp, mã đợt, băm bí mật đọc, hạn và
// bản mã; cố ý không lưu ai tạo đợt và không ghi nhật ký kiểm toán.

// pairReadGrace: trả lời đã nộp trong hạn còn đọc được thêm chừng này (cán bộ có thể nghỉ lễ). Việc nộp không có ân hạn.
const pairReadGrace = 14 * 24 * time.Hour

// PairAnswer là một hộp đã có trả lời.
type PairAnswer struct {
	ID   string         `json:"id"`
	Blob map[string]any `json:"blob"`
}

// CreatePairBatch mở mọi hộp của một đợt trong MỘT câu lệnh: trùng mã đợt hoặc mã hộp thì không ghi gì, trả 409.
func (s *Store) CreatePairBatch(ctx context.Context, batch, readHash string, ids []string, ttl time.Duration) (time.Time, error) {
	expiresAt := time.Now().Add(ttl)
	tx, err := s.DB.Pool.Begin(ctx)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Khoá theo mã đợt: hai lượt tạo cùng mã đợt không chen nhau giữa phép kiểm và phép ghi.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "pair:"+batch); err != nil {
		return time.Time{}, err
	}
	tag, err := tx.Exec(ctx,
		`INSERT INTO pair_boxes (id, batch_id, read_hash, expires_at)
		 SELECT x, $1, $2, $3 FROM unnest($4::text[]) AS x
		 WHERE NOT EXISTS (SELECT 1 FROM pair_boxes WHERE batch_id = $1)
		 ON CONFLICT (id) DO NOTHING`, batch, readHash, expiresAt, ids)
	if err != nil {
		return time.Time{}, err
	}
	if tag.RowsAffected() != int64(len(ids)) {
		return time.Time{}, httpx.Conflict("Mã đợt hoặc mã hộp đã tồn tại, hãy tạo lại")
	}
	return expiresAt, tx.Commit(ctx)
}

// AnswerPairBox nộp trả lời đúng MỘT lần: điều kiện "còn trống, còn hạn" nằm ngay trong câu UPDATE.
func (s *Store) AnswerPairBox(ctx context.Context, id string, blob map[string]any) error {
	tag, err := s.DB.Pool.Exec(ctx,
		`UPDATE pair_boxes SET blob = $2 WHERE id = $1 AND blob IS NULL AND expires_at > now()`, id, blob)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var expired bool
	err = s.DB.Pool.QueryRow(ctx, `SELECT expires_at <= now() FROM pair_boxes WHERE id = $1`, id).Scan(&expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("Liên kết không tồn tại, đã bị huỷ hoặc đã dùng xong")
	}
	if err != nil {
		return err
	}
	if expired {
		return httpx.Gone("Liên kết đã hết hạn")
	}
	return httpx.Conflict("Liên kết này đã được dùng")
}

// PairBatchReadHash trả băm bí mật đọc của đợt; không còn hộp nào → 404.
func (s *Store) PairBatchReadHash(ctx context.Context, batch string) (readHash string, err error) {
	err = s.DB.Pool.QueryRow(ctx,
		`SELECT read_hash FROM pair_boxes WHERE batch_id = $1 AND expires_at > $2 LIMIT 1`,
		batch, time.Now().Add(-pairReadGrace)).Scan(&readHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", httpx.NotFound("Đợt không tồn tại hoặc không còn hộp nào")
	}
	return readHash, err
}

// PairAnswers trả tối đa `limit` hộp đã có trả lời, theo mã hộp tăng dần, sau `after`. KHÔNG xoá: đơn vị cấp lưu xong mới gọi
// ClosePairBoxes, nên trình duyệt đóng giữa chừng không mất trả lời.
func (s *Store) PairAnswers(ctx context.Context, batch, after string, limit int) ([]PairAnswer, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT id, blob FROM pair_boxes WHERE batch_id = $1 AND id > $2 AND blob IS NOT NULL ORDER BY id LIMIT $3`, batch, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PairAnswer{}
	for rows.Next() {
		var a PairAnswer
		if err := rows.Scan(&a.ID, &a.Blob); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ClosePairBoxes xoá các hộp nêu tên, CHỈ trong đợt này (đã lưu trả lời, hoặc huỷ liên kết chưa dùng).
func (s *Store) ClosePairBoxes(ctx context.Context, batch string, ids []string) (int64, error) {
	tag, err := s.DB.Pool.Exec(ctx, `DELETE FROM pair_boxes WHERE batch_id = $1 AND id = ANY($2)`, batch, ids)
	return tag.RowsAffected(), err
}

// PurgeExpiredPairBoxes xoá hộp đã qua cả ân hạn đọc.
func (s *Store) PurgeExpiredPairBoxes(ctx context.Context) (int64, error) {
	tag, err := s.DB.Pool.Exec(ctx, `DELETE FROM pair_boxes WHERE expires_at < $1`, time.Now().Add(-pairReadGrace))
	return tag.RowsAffected(), err
}
