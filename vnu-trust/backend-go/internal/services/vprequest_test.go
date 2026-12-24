package services

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/vnu-trust/backend-go/internal/db"
)

// Lượt dọn mỗi phút: bảng đã trống thì không chạm CSDL; có hộp mới (kể cả lỗi giữa chừng) hoặc dọn lỗi thì phải hỏi lại.
func TestVPPurgeSkipsEmptyTable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, "postgres://x:x@127.0.0.1:1/x?connect_timeout=1") // cổng 1: chạm CSDL là lỗi
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := NewStore(&db.DB{Pool: pool})

	if _, err := s.PurgeExpiredVPRequests(ctx); err == nil {
		t.Fatal("mới khởi động, chưa biết bảng trống hay không: phải hỏi CSDL")
	}
	if _, err := s.PurgeExpiredVPRequests(ctx); err == nil {
		t.Fatal("lượt dọn trước lỗi: chưa được coi bảng là trống")
	}
	s.vpEmpty.Store(true)
	if n, err := s.PurgeExpiredVPRequests(ctx); n != 0 || err != nil {
		t.Fatalf("bảng trống thì không được chạm CSDL: %d %v", n, err)
	}
	if _, err := s.CreateVPRequest(ctx, "id", "hash", time.Minute); err == nil {
		t.Fatal("cổng 1 không thể ghi được")
	}
	if _, err := s.PurgeExpiredVPRequests(ctx); err == nil {
		t.Fatal("sau lệnh tạo hộp, lượt dọn phải hỏi CSDL lại")
	}
}
