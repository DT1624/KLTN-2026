package services

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Bản dải bit trạng thái do đơn vị cấp ký (bảng status_list_signed): mỗi (đơn vị, mục đích) một
// bản mới nhất. Chỉ là bản phát lại: đúng hay không luôn được đối chiếu lại với chuỗi khi phục vụ.

// SaveSignedStatusList ghi đè bản ký của (issuer, purpose).
func (s *Store) SaveSignedStatusList(ctx context.Context, issuer, purpose string, doc []byte) error {
	_, err := s.DB.Pool.Exec(ctx,
		`INSERT INTO status_list_signed (issuer_address, purpose, document) VALUES ($1, $2, $3)
		 ON CONFLICT (issuer_address, purpose)
		 DO UPDATE SET document = EXCLUDED.document, updated_at = now()`,
		issuer, purpose, doc)
	return err
}

// SignedStatusList trả JSON của bản ký, nil nếu chưa có.
func (s *Store) SignedStatusList(ctx context.Context, issuer, purpose string) ([]byte, error) {
	var doc []byte
	err := s.DB.Pool.QueryRow(ctx,
		`SELECT document FROM status_list_signed WHERE issuer_address = $1 AND purpose = $2`, issuer, purpose).Scan(&doc)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return doc, err
}
