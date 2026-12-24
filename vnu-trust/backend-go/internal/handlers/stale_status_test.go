package handlers

// TASK 150.13: GET /status khi get_list_meta lỗi chỉ được dùng bản đệm còn mới và chưa bị Invalidate.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

func TestSpamStatusStaleOnMetaError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	cfg := &config.Config{ChainFullnode: srv.URL, ContractAddress: "0x1", VerifyOnChain: true}
	a := &API{Cfg: cfg, Chain: chain.New(cfg)}
	const key = "0xa1|revocation"
	seed := func(readAt time.Time) {
		// at cũ: đã hết TTL 5 giây nên Get tính lại; readAt là lúc chuỗi xác nhận lần cuối.
		a.statusCache().entries[key] = &keyedEntry{valid: true, at: time.Now().Add(-time.Minute),
			value: map[string]any{"version": int64(3), "readAt": readAt}}
	}
	is502 := func(what string) {
		t.Helper()
		var he *httpx.Error
		if v, err := a.statusCache().Get(context.Background(), key); !errors.As(err, &he) || he.Status != 502 {
			t.Fatalf("%s: muốn 502, có %v %v", what, v, err)
		}
	}
	is502("không đệm")
	seed(time.Now())
	v, err := a.statusCache().Get(context.Background(), key)
	if err != nil || v["version"] != int64(3) {
		t.Fatalf("đệm mới phải giữ version: %v %v", v, err)
	}
	seed(time.Now().Add(-chain.StaleListMax - time.Second))
	is502("đệm quá hạn")
	seed(time.Now())
	a.statusCache().Invalidate(key)
	is502("vừa nộp bản ký (Invalidate)")
}
