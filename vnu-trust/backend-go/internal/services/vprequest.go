package services

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Hộp trả lời mù của "Yêu cầu xác minh" (bảng vp_requests). Máy chủ chỉ biết mã yêu cầu ngẫu nhiên, băm bí mật đọc,
// hạn và một bản mã; cố ý không lưu ai tạo, ai nộp và không ghi nhật ký kiểm toán.

// CreateVPRequest mở hộp trả lời. Mã đã có → 409.
func (s *Store) CreateVPRequest(ctx context.Context, id, readHash string, ttl time.Duration) (time.Time, error) {
	expiresAt := time.Now().Add(ttl)
	defer s.vpEmpty.Store(false) // kể cả khi lỗi: có thể hàng vẫn đã được ghi
	tag, err := s.DB.Pool.Exec(ctx,
		`INSERT INTO vp_requests (id, read_hash, expires_at) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
		id, readHash, expiresAt)
	if err != nil {
		return time.Time{}, err
	}
	if tag.RowsAffected() == 0 {
		return time.Time{}, httpx.Conflict("Mã yêu cầu này đã tồn tại")
	}
	return expiresAt, nil
}

// AnswerVPRequest nộp trả lời đúng MỘT lần: điều kiện "còn trống, còn hạn" nằm ngay trong câu UPDATE nên hai lượt nộp
// đồng thời chỉ một lượt thành công.
func (s *Store) AnswerVPRequest(ctx context.Context, id string, blob map[string]any) error {
	tag, err := s.DB.Pool.Exec(ctx,
		`UPDATE vp_requests SET blob = $2 WHERE id = $1 AND blob IS NULL AND expires_at > now()`, id, blob)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	// Không ghi được: phân biệt nguyên nhân để báo lỗi cho đúng.
	_, expired, err := s.VPRequestState(ctx, id)
	if err != nil {
		return err
	}
	if expired {
		return httpx.Gone("Yêu cầu đã hết hạn")
	}
	return httpx.Conflict("Yêu cầu này đã được trả lời")
}

// vpAnswerGrace: trả lời đã NỘP trong hạn còn ĐỌC được thêm chừng này (bên xác minh có thể đang khoá ví hoặc ở tab khác).
// Việc nộp không có ân hạn. Khớp ANSWER_GRACE_MS của frontend/src/lib/vpRequest.ts.
const vpAnswerGrace = 10 * time.Minute

// VPRequestState trả băm bí mật đọc và hộp đã quá hạn nộp chưa (theo đồng hồ CSDL); không có → 404.
func (s *Store) VPRequestState(ctx context.Context, id string) (readHash string, expired bool, err error) {
	err = s.DB.Pool.QueryRow(ctx,
		`SELECT read_hash, expires_at <= now() FROM vp_requests WHERE id = $1`, id).Scan(&readHash, &expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, httpx.NotFound("Yêu cầu không tồn tại hoặc trả lời đã được đọc")
	}
	return readHash, expired, err
}

// TakeVPAnswer lấy trả lời và xoá hàng trong MỘT câu lệnh: hai lượt đọc đồng thời chỉ một lượt nhận được bản mã.
// `readHash` là giá trị vừa đối chiếu với bí mật đọc. Có bản mã nghĩa là đã nộp trong hạn (điều kiện của AnswerVPRequest)
// nên còn lấy được trong ân hạn. Không có → nil.
func (s *Store) TakeVPAnswer(ctx context.Context, id, readHash string) (map[string]any, error) {
	var blob map[string]any
	err := s.DB.Pool.QueryRow(ctx,
		`DELETE FROM vp_requests WHERE id = $1 AND read_hash = $2 AND blob IS NOT NULL AND expires_at > $3
		 RETURNING blob`, id, readHash, time.Now().Add(-vpAnswerGrace)).Scan(&blob)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return blob, err
}

// PurgeExpiredVPRequests xoá hộp trả lời đã qua cả ân hạn đọc (main.go gọi mỗi phút). Bảng đã trống thì không chạm CSDL cho tới
// khi có hộp mới: Postgres tự ngủ khi rảnh (Neon) mà bị hỏi mỗi phút thì thức mãi.
func (s *Store) PurgeExpiredVPRequests(ctx context.Context) (n int64, err error) {
	if s.vpEmpty.Load() {
		return 0, nil
	}
	// Đặt cờ TRƯỚC khi hỏi: hộp được tạo xen giữa sẽ hạ cờ lại sau đó.
	s.vpEmpty.Store(true)
	left := true
	defer func() {
		if left {
			s.vpEmpty.Store(false)
		}
	}()
	tag, err := s.DB.Pool.Exec(ctx, `DELETE FROM vp_requests WHERE expires_at < $1`, time.Now().Add(-vpAnswerGrace))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), s.DB.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM vp_requests)`).Scan(&left)
}
