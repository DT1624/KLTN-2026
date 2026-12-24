package middleware

import (
	"context"
	"hash/maphash"
	"net/http"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/services"
)

// Gom số đo vận hành trong bộ nhớ: ô 15 phút UTC (ghi xuống CSDL) và vòng ô 1 phút của 60 phút gần nhất (chỉ trong
// bộ nhớ). Chỉ giữ con số: ví chỉ nằm trong tập băm (hạt giống ngẫu nhiên theo tiến trình) của ô hiện tại để đếm số
// ví khác nhau, không bao giờ ghi ra ngoài.

const (
	// metricsMaxWallets: trần tập ví của một ô; đầy thì số đếm dừng ở trần.
	metricsMaxWallets = 5000
	// metricsKeep: ô chưa ghi được cũ hơn mức này thì bỏ (bằng thời gian giữ trong CSDL).
	metricsKeep = 30 * 24 * time.Hour
	// metricsMinutes: số ô 1 phút giữ lại.
	metricsMinutes = 60
	// chainWindowMin: số phút của cửa sổ trạng thái fullnode.
	chainWindowMin = 15
)

type minuteSlot struct {
	minute int64 // phút Unix
	counts services.MetricCounts
}

// walletSet đếm số ví khác nhau của ô đang chạy.
type walletSet struct {
	at  int64
	set map[uint64]struct{}
}

// add trả số ví của ô at sau khi thêm h; 0 nếu at đã qua (đồng hồ lùi).
func (s *walletSet) add(at int64, h uint64) int64 {
	if at > s.at || s.set == nil {
		s.at, s.set = at, map[uint64]struct{}{}
	}
	if at != s.at {
		return 0
	}
	if len(s.set) < metricsMaxWallets {
		s.set[h] = struct{}{}
	}
	return int64(len(s.set))
}

// Metrics là bộ gom của một tiến trình.
type Metrics struct {
	// flushMu giữ suốt lúc ghi và lúc đọc gộp, để một ô không bị thiếu hay đếm hai lần giữa bộ nhớ và CSDL.
	flushMu sync.Mutex

	mu            sync.Mutex
	pending       map[int64]*services.MetricCounts // khoá: giây Unix của đầu ô; chỉ phần CHƯA ghi
	minutes       [metricsMinutes]minuteSlot
	seed          maphash.Seed
	bucketWallets walletSet
	minuteWallets walletSet
	lastOK        time.Time
	started       time.Time
}

func NewMetrics() *Metrics {
	return &Metrics{
		pending: map[int64]*services.MetricCounts{},
		seed:    maphash.MakeSeed(),
		started: time.Now(),
	}
}

// Uptime là thời gian từ khi tiến trình dựng bộ gom.
func (m *Metrics) Uptime() time.Duration { return time.Since(m.started) }

// Started là lúc bộ gom bắt đầu đo.
func (m *Metrics) Started() time.Time { return m.started }

// Wrap phải đứng NGOÀI các bộ hạn mức để đếm được cả yêu cầu bị chặn. Bỏ qua health, OPTIONS và chính tuyến
// metrics (trang giám sát tự hỏi không được làm đẹp hay bẩn số đo).
func (m *Metrics) Wrap(secret string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodOptions, r.URL.Path == "/health", r.URL.Path == "/api/health",
			r.URL.Path == "/api/admin/metrics":
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		m.record(time.Now(), rec.status, time.Since(start), TokenWallet(r, secret))
	})
}

// bucketOf: gọi khi đã giữ m.mu.
func (m *Metrics) bucketOf(at int64) *services.MetricCounts {
	c := m.pending[at]
	if c == nil {
		c = &services.MetricCounts{}
		m.pending[at] = c
	}
	return c
}

// minuteOf: gọi khi đã giữ m.mu.
func (m *Metrics) minuteOf(minute int64) *services.MetricCounts {
	s := &m.minutes[minute%metricsMinutes]
	if s.minute != minute {
		*s = minuteSlot{minute: minute}
	}
	return &s.counts
}

func (m *Metrics) record(now time.Time, status int, took time.Duration, wallet string) {
	at := now.UTC().Truncate(services.MetricBucket).Unix()
	minute := now.Unix() / 60
	bin := 0
	for bin < len(services.LatencyBoundsMs) && took > time.Duration(services.LatencyBoundsMs[bin])*time.Millisecond {
		bin++
	}
	one := services.MetricCounts{Requests: 1}
	one.Hist[bin] = 1
	switch {
	case status == http.StatusTooManyRequests:
		one.Limited = 1
	case status >= 500:
		one.ServerErrors = 1
	case status >= 400:
		one.ClientErrors = 1
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	bucket, slot := m.bucketOf(at), m.minuteOf(minute)
	bucket.Add(one)
	slot.Add(one)
	if wallet != "" {
		h := maphash.String(m.seed, wallet)
		bucket.ActiveWallets = max(bucket.ActiveWallets, m.bucketWallets.add(at, h))
		slot.ActiveWallets = max(slot.ActiveWallets, m.minuteWallets.add(minute, h))
	}
}

// Chain ghi một lời gọi fullnode; failed = lỗi mạng, 429 hoặc 5xx.
func (m *Metrics) Chain(failed bool) {
	now := time.Now()
	one := services.MetricCounts{ChainCalls: 1}
	if failed {
		one.ChainErrors = 1
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bucketOf(now.UTC().Truncate(services.MetricBucket).Unix()).Add(one)
	m.minuteOf(now.Unix() / 60).Add(one)
	if !failed {
		m.lastOK = now
	}
}

// Minutes trả các ô 1 phút từ mốc from (tối đa 60 phút gần nhất).
func (m *Metrics) Minutes(from time.Time) []services.MetricRow {
	now := time.Now().Unix() / 60
	first := max(from.Unix()/60, now-metricsMinutes+1)
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []services.MetricRow
	for _, s := range m.minutes {
		if s.minute >= first {
			out = append(out, services.MetricRow{At: time.Unix(s.minute*60, 0).UTC(), MetricCounts: s.counts})
		}
	}
	return out
}

// ChainWindow trả số lời gọi, số lỗi trong 15 phút gần nhất và giờ lời gọi thành công cuối (zero = chưa có).
func (m *Metrics) ChainWindow() (calls, errors int64, lastOK time.Time) {
	for _, r := range m.Minutes(time.Now().Add(-(chainWindowMin - 1) * time.Minute)) {
		calls += r.ChainCalls
		errors += r.ChainErrors
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return calls, errors, m.lastOK
}

// snapshot: gọi khi đã giữ m.mu.
func (m *Metrics) snapshot() []services.MetricRow {
	out := make([]services.MetricRow, 0, len(m.pending))
	for at, c := range m.pending {
		out = append(out, services.MetricRow{At: time.Unix(at, 0).UTC(), MetricCounts: *c})
	}
	return out
}

// Flush ghi phần chưa ghi. Chỉ ghi khi có yêu cầu mới, để CSDL được ngủ (riêng lời gọi fullnode của tác vụ nền thì
// chờ lượt sau). Ghi hỏng: trả số đếm về bộ nhớ, lần sau ghi lại.
func (m *Metrics) Flush(ctx context.Context, save func(context.Context, []services.MetricRow) error) error {
	m.flushMu.Lock()
	defer m.flushMu.Unlock()

	cutoff := time.Now().Add(-metricsKeep).Unix()
	m.mu.Lock()
	hasRequests := false
	for at, c := range m.pending {
		if at < cutoff {
			delete(m.pending, at)
		} else if c.Requests > 0 {
			hasRequests = true
		}
	}
	if !hasRequests {
		m.mu.Unlock()
		return nil
	}
	rows := m.snapshot()
	m.pending = map[int64]*services.MetricCounts{}
	m.mu.Unlock()

	err := save(ctx, rows)
	if err != nil {
		m.mu.Lock()
		for _, r := range rows {
			m.bucketOf(r.At.Unix()).Add(r.MetricCounts)
		}
		m.mu.Unlock()
	}
	return err
}

// Merged trả các ô đã ghi (qua load) nối với phần chưa ghi. load lỗi thì vẫn trả phần trong bộ nhớ kèm lỗi.
func (m *Metrics) Merged(load func() ([]services.MetricRow, error)) ([]services.MetricRow, error) {
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	rows, err := load()
	m.mu.Lock()
	defer m.mu.Unlock()
	return append(rows, m.snapshot()...), err
}
