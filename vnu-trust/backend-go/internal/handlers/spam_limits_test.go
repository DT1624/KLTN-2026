package handlers

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/dataintegrity"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

// TASK 150.13: chỉ chứng thư ký đúng bằng khoá phiên mới được ghim.
func TestSpamSignedByKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	doc := map[string]any{"@context": []any{"https://www.w3.org/ns/credentials/v2"}, "type": []any{"VerifiableCredential", "VNUDelegationCredential"}, "n": float64(1800000000)}
	proof := map[string]any{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022"}
	hd, err := dataintegrity.HashData(doc, proof)
	if err != nil {
		t.Fatal(err)
	}
	proof["proofValue"] = "z" + dataintegrity.Base58Encode(ed25519.Sign(priv, hd))
	doc["proof"] = proof
	if !signedByKey(doc, "0x"+hex.EncodeToString(pub)) {
		t.Fatal("chữ ký đúng khoá phải đạt")
	}
	if signedByKey(doc, "0x"+hex.EncodeToString(other)) || signedByKey(doc, "") {
		t.Fatal("khoá khác phải trượt")
	}
	doc["n"] = float64(1)
	if signedByKey(doc, "0x"+hex.EncodeToString(pub)) {
		t.Fatal("nội dung bị sửa phải trượt")
	}
}

func TestSpamDayQuota(t *testing.T) {
	var q dayQuota
	now := time.Date(2026, 1, 1, 23, 59, 0, 0, time.UTC)
	res := func(k string, at time.Time) (bool, bool) { return q.reserve(k, 2, 3, at) }
	for i := 0; i < 2; i++ {
		if a, b := res("a", now); a || b {
			t.Fatal("trong hạn")
		}
	}
	if a, _ := res("a", now); !a {
		t.Fatal("quá trần theo ví phải chặn")
	}
	res("b", now)
	if a, b := res("c", now); a || !b {
		t.Fatal("quá trần tổng phải chặn")
	}
	q.release("a")
	if a, b := res("c", now); a || b {
		t.Fatal("trả lượt rồi phải giữ được")
	}
	q.release("chua-giu")
	if q.total != 3 {
		t.Fatalf("release khoá chưa giữ làm lệch tổng: %d", q.total)
	}
	if a, b := res("a", now.Add(2*time.Minute)); a || b {
		t.Fatal("sang ngày phải đếm lại")
	}
	if s := secondsToNextDay(now); s < 1 || s > 61 {
		t.Fatalf("secondsToNextDay = %d", s)
	}
}

func TestSpamRouteGate(t *testing.T) {
	a := &API{Cfg: &config.Config{}}
	block := make(chan struct{})
	entered := make(chan struct{}, 8)
	g := a.newRouteGate(0, 0, 0, "bận").limitSlots(1, 0)
	h := g.wrap(func(http.ResponseWriter, *http.Request) error { entered <- struct{}{}; <-block; return nil })
	call := func() error {
		return h(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), "GET", "/", nil))
	}
	done := make(chan struct{})
	go func() { _ = call(); close(done) }()
	<-entered
	var he *httpx.Error
	errc := make(chan error, 1)
	go func() { errc <- call() }()
	select {
	case err := <-errc:
		if !errors.As(err, &he) || he.Status != 503 || he.RetryAfter < 1 || he.Message != "bận" {
			t.Fatalf("đầy chỗ: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("đầy chỗ và đầy hàng đợi mà không báo bận ngay")
	}
	close(block)
	<-done
	if err := call(); err != nil {
		t.Fatalf("nhả chỗ rồi phải phục vụ: %v", err)
	}
	ip := a.newRouteGate(1, 1, 0, "x").wrap(func(http.ResponseWriter, *http.Request) error { return nil })
	req := httptest.NewRequest("GET", "/", nil)
	_ = ip(httptest.NewRecorder(), req)
	if err := ip(httptest.NewRecorder(), req); !errors.As(err, &he) || he.Status != 429 || he.RetryAfter < 1 {
		t.Fatalf("hạn mức theo IP: %v", err)
	}
}

// TASK 150.14b: đệm GET authority/root phải bị xoá sau thao tác ghi thành công ở tuyến đổi quyền.
func TestSpamRootCacheInvalidatedOnWrite(t *testing.T) {
	a := &API{Cfg: &config.Config{}}
	status := http.StatusOK
	h := a.InvalidateRostersOnWrite(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	run := func(method, path string) bool {
		a.rootView.val, a.rootView.at = &rootSnapshot{root: "0x1"}, time.Now()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, path, nil))
		return a.rootView.val == nil
	}
	if len(rosterWritePrefixes) == 0 {
		t.Fatal("thiếu danh sách tuyến ghi")
	}
	for _, p := range rosterWritePrefixes {
		if !run("POST", p) {
			t.Errorf("POST %s thành công mà đệm root còn", p)
		}
	}
	p := rosterWritePrefixes[0]
	if run("GET", p) {
		t.Error("GET không được xoá đệm")
	}
	status = http.StatusForbidden
	if run("POST", p) {
		t.Error("ghi bị từ chối không xoá đệm")
	}
}
