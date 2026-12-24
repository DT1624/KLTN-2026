package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/services"
)

const mSecret = "bi-mat-thu-so-do-van-hanh-0123456789"

// totalOf cộng phần chưa ghi của bộ gom.
func totalOf(m *Metrics) (c services.MetricCounts) {
	rows, _ := m.Merged(func() ([]services.MetricRow, error) { return nil, nil })
	for _, r := range rows {
		c.Add(r.MetricCounts)
	}
	return c
}

func status(code int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
}

func send(h http.Handler, method, path, ip, token string) int {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = ip + ":1"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestMetricsStatusClasses(t *testing.T) {
	m := NewMetrics()
	for _, code := range []int{200, 201, 302, 400, 401, 403, 404, 409, 429, 500, 502, 503} {
		send(m.Wrap(mSecret, status(code)), "GET", "/api/x", "10.0.0.1", "")
	}
	c := totalOf(m)
	if c.Requests != 12 || c.ClientErrors != 5 || c.Limited != 1 || c.ServerErrors != 3 {
		t.Errorf("requests=%d clientErrors=%d limited=%d serverErrors=%d, mong 12/5/1/3", c.Requests, c.ClientErrors, c.Limited, c.ServerErrors)
	}
}

// Thứ tự như cmd/server: Metrics ngoài cùng, rồi xô ví, rồi lưới IP.
func TestMetrics429FromBothLimiters(t *testing.T) {
	m := NewMetrics()
	wallet := NewRateLimiter(1, 1)
	ip := NewRateLimiter(1, 3)
	h := m.Wrap(mSecret, WalletLimit(wallet, mSecret, ip.Wrap(status(200))))
	token, err := auth.Sign(mSecret, time.Hour, "0xa1", "did:vnu:0xa1", "holder", "0x00")
	if err != nil {
		t.Fatal(err)
	}
	var codes []int
	codes = append(codes, send(h, "GET", "/api/x", "10.0.0.2", token)) // 200
	codes = append(codes, send(h, "GET", "/api/x", "10.0.0.2", token)) // 429 xô ví
	codes = append(codes, send(h, "GET", "/api/x", "10.0.0.2", ""))    // 200 (IP còn 1 lượt)
	codes = append(codes, send(h, "GET", "/api/x", "10.0.0.2", ""))    // 200
	codes = append(codes, send(h, "GET", "/api/x", "10.0.0.2", ""))    // 429 lưới IP
	want := []int{200, 429, 200, 200, 429}
	for i := range want {
		if codes[i] != want[i] {
			t.Fatalf("mã trả về %v, mong %v", codes, want)
		}
	}
	c := totalOf(m)
	if c.Requests != 5 || c.Limited != 2 || c.ClientErrors != 0 {
		t.Errorf("requests=%d limited=%d clientErrors=%d, mong 5/2/0 (429 vào limited, không vào 4xx)", c.Requests, c.Limited, c.ClientErrors)
	}
}

func TestMetricsSkippedRoutes(t *testing.T) {
	m := NewMetrics()
	h := m.Wrap(mSecret, status(500))
	send(h, "OPTIONS", "/api/x", "10.0.0.3", "")
	send(h, "GET", "/health", "10.0.0.3", "")
	send(h, "GET", "/api/health", "10.0.0.3", "")
	send(h, "GET", "/api/admin/metrics?range=24h", "10.0.0.3", "")
	if c := totalOf(m); c.Requests != 0 || c.ServerErrors != 0 || len(m.pending) != 0 {
		t.Errorf("health/OPTIONS/metrics bị đếm: %+v", c)
	}
	send(h, "GET", "/api/admin/overview", "10.0.0.3", "")
	if c := totalOf(m); c.Requests != 1 {
		t.Errorf("tuyến thường phải đếm, requests=%d", c.Requests)
	}
}

func TestMetricsLatencyEdges(t *testing.T) {
	for _, c := range []struct {
		took time.Duration
		bin  int
	}{
		{0, 0}, {5 * time.Millisecond, 0}, {5*time.Millisecond + time.Microsecond, 1}, {10 * time.Millisecond, 1},
		{10 * time.Second, 10}, {10*time.Second + time.Microsecond, 11}, {time.Hour, 11},
	} {
		m := NewMetrics()
		m.record(time.Now(), 200, c.took, "")
		got := totalOf(m).Hist
		if got[c.bin] != 1 {
			t.Errorf("%v: histogram %v, mong ô %d", c.took, got, c.bin)
		}
	}
}

func TestMetricsWalletsDistinctAndMax(t *testing.T) {
	m := NewMetrics()
	at := time.Now().UTC().Truncate(services.MetricBucket).Add(-2 * services.MetricBucket)
	for _, w := range []string{"a", "b", "a", "c", "a", ""} {
		m.record(at, 200, time.Millisecond, w)
	}
	m.record(at.Add(services.MetricBucket), 200, time.Millisecond, "a")
	m.record(at.Add(services.MetricBucket), 200, time.Millisecond, "d")
	if c := totalOf(m); c.ActiveWallets != 3 || c.Requests != 8 {
		t.Errorf("activeWallets=%d requests=%d, mong đỉnh 3 (không cộng 3+2) và 8", c.ActiveWallets, c.Requests)
	}
}

func TestMetricsFlushFailureKeepsOnce(t *testing.T) {
	m := NewMetrics()
	ctx := context.Background()
	calls := 0
	fail := func(context.Context, []services.MetricRow) error { calls++; return errors.New("hỏng") }
	var saved services.MetricCounts
	ok := func(_ context.Context, rows []services.MetricRow) error {
		calls++
		for _, r := range rows {
			saved.Add(r.MetricCounts)
		}
		return nil
	}
	if err := m.Flush(ctx, ok); err != nil || calls != 0 {
		t.Fatalf("chưa có gì mà vẫn ghi: calls=%d err=%v", calls, err)
	}
	m.Chain(true) // chỉ lời gọi nền: chưa ghi, để CSDL được ngủ
	if err := m.Flush(ctx, ok); err != nil || calls != 0 {
		t.Fatalf("chỉ có lời gọi chuỗi mà vẫn ghi: calls=%d err=%v", calls, err)
	}
	for range 3 {
		m.record(time.Now(), 200, time.Millisecond, "a")
	}
	if err := m.Flush(ctx, fail); err == nil || calls != 1 {
		t.Fatalf("ghi hỏng phải trả lỗi: calls=%d err=%v", calls, err)
	}
	if c := totalOf(m); c.Requests != 3 || c.ChainCalls != 1 {
		t.Fatalf("sau khi ghi hỏng: requests=%d chainCalls=%d, mong 3/1", c.Requests, c.ChainCalls)
	}
	if err := m.Flush(ctx, ok); err != nil || calls != 2 {
		t.Fatalf("ghi lại: calls=%d err=%v", calls, err)
	}
	if saved.Requests != 3 || saved.ChainCalls != 1 || saved.ChainErrors != 1 || saved.Hist[0] != 3 {
		t.Errorf("đã ghi %+v, mong đúng một lần", saved)
	}
	if err := m.Flush(ctx, ok); err != nil || calls != 2 {
		t.Errorf("không có lượt mới mà vẫn ghi: calls=%d", calls)
	}
}

// Ghi số đo trong lúc yêu cầu vẫn vào: không mất, không đôi (chạy với -race).
func TestMetricsConcurrent(t *testing.T) {
	m := NewMetrics()
	var mu sync.Mutex
	var stored services.MetricCounts
	attempt := 0
	save := func(_ context.Context, rows []services.MetricRow) error {
		mu.Lock()
		defer mu.Unlock()
		attempt++
		if attempt%3 == 0 {
			return errors.New("hỏng")
		}
		for _, r := range rows {
			stored.Add(r.MetricCounts)
		}
		return nil
	}
	const workers, each = 8, 400
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				m.record(time.Now(), []int{200, 429, 404, 500}[i%4], time.Millisecond, "w")
				m.Chain(i%2 == 0)
			}
		}()
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				_ = m.Flush(context.Background(), save)
				m.Minutes(time.Now().Add(-time.Hour))
				m.ChainWindow()
				totalOf(m)
			}
		}
	}()
	wg.Wait()
	close(stop)
	<-done
	got := stored
	rest := totalOf(m)
	got.Add(rest)
	const n = workers * each
	if got.Requests != n || got.Limited != n/4 || got.ClientErrors != n/4 || got.ServerErrors != n/4 || got.ChainCalls != n || got.ChainErrors != n/2 || got.Hist[0] != n {
		t.Errorf("tổng đã ghi + còn giữ = %+v, mong requests=%d", got, n)
	}
}
