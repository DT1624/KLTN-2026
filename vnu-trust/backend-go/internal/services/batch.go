package services

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Lô văn bằng (bảng vc_batches, gói v3): đăng ký lô TRƯỚC khi tải từng phong bì. Câu SQL đọc/ghi lô
// nằm ở đây; phần tải mục (credentials + vc_envelopes) ở credential.go.

const errBatchDuplicate = "Gốc Merkle hoặc dải chỉ số này đã được ghi nhận"

const batchCols = `merkle_root, issuer_address, issuer_did, vc_type, start_index, item_count,
	anchor_tx_hash, anchored_at, created_at`

// BatchByRoot trả lô theo gốc Merkle (0x + 64 hex chữ thường), nil nếu chưa đăng ký.
func (s *Store) BatchByRoot(ctx context.Context, root string) (*db.VCBatch, error) {
	var b db.VCBatch
	err := s.DB.Pool.QueryRow(ctx, `SELECT `+batchCols+` FROM vc_batches WHERE merkle_root = $1`, root).
		Scan(&b.MerkleRoot, &b.IssuerAddress, &b.IssuerDID, &b.VCType, &b.Start, &b.Count,
			&b.AnchorTxHash, &b.AnchoredAt, &b.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// execFn là Exec của *pgxpool.Pool hoặc của pgx.Tx: cùng một câu INSERT chạy được ở cả hai nơi.
type execFn func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)

func insertBatchRow(ctx context.Context, exec execFn, b *db.VCBatch) error {
	_, err := exec(ctx,
		`INSERT INTO vc_batches (merkle_root, issuer_address, issuer_did, vc_type, start_index, item_count,
		                         anchor_tx_hash, anchored_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		b.MerkleRoot, b.IssuerAddress, b.IssuerDID, b.VCType, b.Start, b.Count, b.AnchorTxHash, b.AnchoredAt)
	return err
}

// InsertBatch đăng ký một lô đã được đối chiếu với chuỗi. Trùng gốc hoặc trùng chỉ số bắt đầu của đơn
// vị → 409.
func (s *Store) InsertBatch(ctx context.Context, b *db.VCBatch) error {
	err := insertBatchRow(ctx, s.DB.Pool.Exec, b)
	if err != nil && isUniqueViolation(err) {
		return httpx.Conflict(errBatchDuplicate)
	}
	return err
}
