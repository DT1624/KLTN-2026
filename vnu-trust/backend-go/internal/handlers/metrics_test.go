package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/middleware"

	"github.com/vnu-trust/backend-go/internal/services"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestMetricsWindowOf(t *testing.T) {
	now := mustTime(t, "2026-12-24T10:07:30Z")
	for _, c := range []struct {
		rng, from string
		bucket    int
		memory    bool
	}{
		{"15m", "2026-12-24T09:53:00Z", 1, true},
		{"1h", "2026-12-24T09:08:00Z", 1, true},
		{"24h", "2026-12-23T10:15:00Z", 15, false},
		{"7d", "2026-12-17T12:00:00Z", 120, false},
		// 30 ngày theo lịch Việt Nam: 24/12 trừ 29 ngày = 25/11, 00:00 VN = 17:00Z hôm trước.
		{"30d", "2026-11-24T17:00:00Z", 1440, false},
	} {
		w := windowOf(c.rng, now)
		if got := w.from.UTC().Format(time.RFC3339); got != c.from || w.bucketMinutes != c.bucket || w.inMemory != c.memory {
			t.Errorf("%s: from=%s bucket=%d memory=%v, mong %s %d %v", c.rng, got, w.bucketMinutes, w.inMemory, c.from, c.bucket, c.memory)
		}
	}
}

func TestMetricsSummarizeMergesHistogram(t *testing.T) {
	now := mustTime(t, "2026-12-24T10:07:30Z")
	row := func(at string, requests int64, bin int, wallets int64) services.MetricRow {
		r := services.MetricRow{At: mustTime(t, at)}
		r.Requests, r.ActiveWallets, r.Hist[bin] = requests, wallets, requests
		return r
	}
	// 1000 lượt <=5 ms và 10 lượt (2500,5000] ms. p95 gộp = 5*(0,95*1010)/1000 = 5; trung bình hai p95 sẽ ra hàng nghìn ms.
	rows := []services.MetricRow{
		row("2026-12-24T08:00:00Z", 1000, 0, 4),
		row("2026-12-24T08:15:00Z", 10, 9, 9),
		{At: mustTime(t, "2026-12-24T08:30:00Z")}, // ô không có số đo: không thành điểm
	}
	points, totals, first := summarize(rows, windowOf("24h", now))
	if len(points) != 2 || *points[0].P95Ms != 5 || *points[1].P95Ms != 4875 {
		t.Fatalf("điểm: %d, mong 2 với p95 5 và 4875", len(points))
	}
	if totals.Requests != 1010 || totals.P95Ms == nil || *totals.P95Ms != 5 || totals.PeakWallets != 9 {
		t.Errorf("tổng: requests=%d p95=%v peak=%d, mong 1010/5/9", totals.Requests, *totals.P95Ms, totals.PeakWallets)
	}
	if first.Format(time.RFC3339) != "2026-12-24T08:00:00Z" {
		t.Errorf("since = %v", first)
	}
	// Ô hiển thị 120 phút gộp hai ô lưu: p95 tính từ histogram gộp, ví lấy lớn nhất.
	points, _, _ = summarize(rows, windowOf("7d", now))
	if len(points) != 1 || points[0].Requests != 1010 || *points[0].P95Ms != 5 || points[0].ActiveWallets != 9 {
		t.Errorf("7d: %+v", points)
	}
	points, totals, first = summarize(nil, windowOf("24h", now))
	if points == nil || len(points) != 0 || totals.P95Ms != nil || totals.P50Ms != nil || !first.IsZero() {
		t.Errorf("rỗng: points=%v p95=%v", points, totals.P95Ms)
	}
}

// Ngày Việt Nam đổi lúc 17:00Z.
func TestMetricsWindow30dVietnamMidnight(t *testing.T) {
	before := windowOf("30d", mustTime(t, "2026-12-24T16:59:59Z")).from.UTC().Format(time.RFC3339)
	after := windowOf("30d", mustTime(t, "2026-12-24T17:00:00Z")).from.UTC().Format(time.RFC3339)
	if before != "2026-11-24T17:00:00Z" || after != "2026-11-25T17:00:00Z" {
		t.Errorf("from: %s rồi %s", before, after)
	}
}

// Postgres thật: ghi cộng dồn vào đúng ô, một lô hỏng thì không ghi gì, ghi lại sau lỗi không mất và không đôi.
func TestMetricsSaveUpsertAtomicRetry(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(services.MetricBucket)
	row := func(at time.Time, requests, wallets int64, bin int) services.MetricRow {
		r := services.MetricRow{At: at}
		r.Requests, r.ClientErrors, r.Limited, r.ServerErrors = requests, 1, 2, 3
		r.ChainCalls, r.ChainErrors, r.ActiveWallets, r.Hist[bin] = 4, 1, wallets, requests
		return r
	}
	for _, r := range []services.MetricRow{row(at, 3, 5, 0), row(at, 2, 2, 11)} {
		if err := store.SaveMetrics(ctx, []services.MetricRow{r}); err != nil {
			t.Fatal(err)
		}
	}
	read := func() []services.MetricRow {
		rows, err := store.MetricRows(ctx, at.Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	got := read()
	want := services.MetricCounts{Requests: 5, ClientErrors: 2, Limited: 4, ServerErrors: 6, ActiveWallets: 5, ChainCalls: 8, ChainErrors: 2}
	want.Hist[0], want.Hist[11] = 3, 2
	if len(got) != 1 || got[0].MetricCounts != want {
		t.Fatalf("ghi hai lần cùng ô = %+v, mong cộng dồn %+v", got, want)
	}
	exec := func(q string) {
		if _, err := store.DB.Pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`ALTER TABLE metrics_15m ADD CONSTRAINT thu_hong CHECK (requests < 100)`)
	older := at.Add(-services.MetricBucket)
	if err := store.SaveMetrics(ctx, []services.MetricRow{row(older, 1, 1, 0), row(at, 200, 1, 0)}); err == nil {
		t.Fatal("lô có hàng hỏng phải trả lỗi")
	}
	if got := read(); len(got) != 1 || got[0].MetricCounts != want {
		t.Fatalf("lô hỏng vẫn ghi một phần: %+v", got)
	}

	m := middleware.NewMetrics()
	h := m.Wrap("bi-mat", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	for range 3 {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/x", nil))
	}
	exec(`ALTER TABLE metrics_15m RENAME TO metrics_tam`)
	if err := m.Flush(ctx, store.SaveMetrics); !services.IsUndefinedTable(err) {
		t.Fatalf("thiếu bảng: err=%v", err)
	}
	exec(`ALTER TABLE metrics_tam RENAME TO metrics_15m`)
	for range 2 { // lần hai không có gì mới
		if err := m.Flush(ctx, store.SaveMetrics); err != nil {
			t.Fatal(err)
		}
	}
	var total int64
	for _, r := range read() {
		total += r.Requests
	}
	if total != 5+3 {
		t.Errorf("tổng requests = %d, mong 8 (3 lượt giữ lại được ghi đúng một lần)", total)
	}
}

// Chỉ staff (quản trị viên hoặc hội đồng) đọc được số đo: ví thường đã đăng nhập nhận 403, chưa đăng nhập 401.
func TestMetricsRouteStaffOnly(t *testing.T) {
	store := testStore(t)
	node := newFakeFullnode(t, map[string]viewFn{
		"is_active_admin": fixed(200, []any{false}),
		"get_root_admin":  fixed(200, []any{"0x1"}),
		"owners":          fixed(200, []any{[]any{}}),
		"get_identity":    identityView(t, nil), // ví không có DID, không có vai trò
	})
	cfg := gasCfg(node.srv.URL)
	a := &API{Cfg: cfg, Store: store, Chain: chain.New(cfg), Metrics: middleware.NewMetrics()}
	h := a.Routes()
	holder := gasAddr(7)
	token, err := auth.Sign(gasSecret, time.Hour, holder, "did:vnu:"+holder, "holder", "0x00")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, token string
		want        int
	}{{"không token", "", 401}, {"ví thường", token, 403}} {
		r := httptest.NewRequest("GET", "/api/admin/metrics", nil)
		if c.token != "" {
			r.Header.Set("Authorization", "Bearer "+c.token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: mã %d (mong %d), Cache-Control %q: %s", c.name, w.Code, c.want, w.Header().Get("Cache-Control"), w.Body.String())
		}
	}
}
