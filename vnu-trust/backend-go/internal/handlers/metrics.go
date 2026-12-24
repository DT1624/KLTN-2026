package handlers

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/services"
)

// GET /api/admin/metrics: số liệu của tab "Giám sát". Cả câu trả lời đệm 10 s (gộp lời gọi trùng); số dư ví vòi và
// sự kiện theo ngày đệm 60 s để trang tự làm mới không tốn thêm lời gọi chuỗi hay truy vấn nặng.

const (
	metricsFlushEvery   = 5 * time.Minute
	metricsAnswerTTL    = 10 * time.Second
	metricsSlowTTL      = 60 * time.Second
	metricsBuildTimeout = 15 * time.Second
	metricsStepTimeout  = 5 * time.Second
)

// vnZone: giờ Việt Nam không có giờ mùa hè nên dùng độ lệch cố định.
var vnZone = time.FixedZone("UTC+7", 7*3600)

var metricsRanges = []string{"15m", "1h", "24h", "7d", "30d"}

type adminMetricsCache struct {
	once    sync.Once
	answers map[string]*ttlCache[map[string]any]
	events  map[int]*ttlCache[[]services.DayEvents]
	balance *ttlCache[*uint64]
	logOnce sync.Once
}

// metricWindow là khoảng thời gian của một range.
type metricWindow struct {
	from          time.Time
	bucketMinutes int
	floor         func(time.Time) time.Time // đưa một thời điểm về đầu ô hiển thị
	inMemory      bool                      // 15m, 1h: ô 1 phút trong bộ nhớ, không đọc CSDL
}

type metricPoint struct {
	At            string `json:"at"`
	Requests      int64  `json:"requests"`
	ClientErrors  int64  `json:"clientErrors"`
	Limited       int64  `json:"limited"`
	ServerErrors  int64  `json:"serverErrors"`
	P50Ms         *int64 `json:"p50Ms"`
	P95Ms         *int64 `json:"p95Ms"`
	ActiveWallets int64  `json:"activeWallets"`
	ChainCalls    int64  `json:"chainCalls"`
	ChainErrors   int64  `json:"chainErrors"`
}

type metricTotals struct {
	Requests     int64  `json:"requests"`
	ClientErrors int64  `json:"clientErrors"`
	Limited      int64  `json:"limited"`
	ServerErrors int64  `json:"serverErrors"`
	P50Ms        *int64 `json:"p50Ms"`
	P95Ms        *int64 `json:"p95Ms"`
	PeakWallets  int64  `json:"peakWallets"`
	ChainCalls   int64  `json:"chainCalls"`
	ChainErrors  int64  `json:"chainErrors"`
}

// RunMetrics ghi số đo xuống CSDL theo chu kỳ, tới khi ctx huỷ.
func (a *API) RunMetrics(ctx context.Context) {
	t := time.NewTicker(metricsFlushEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.FlushMetrics()
		}
	}
}

// FlushMetrics ghi phần chưa ghi; dùng ngữ cảnh riêng để lần ghi lúc tắt không bị huỷ theo tín hiệu dừng.
func (a *API) FlushMetrics() {
	ctx, cancel := context.WithTimeout(context.Background(), metricsStepTimeout)
	defer cancel()
	err := a.Metrics.Flush(ctx, a.Store.SaveMetrics)
	switch {
	case services.IsUndefinedTable(err):
		a.adminMetrics.logOnce.Do(func() {
			slog.Warn("chưa có bảng metrics_15m: áp db/migrations/2026-12-24-metrics.sql; số đo tạm giữ trong bộ nhớ")
		})
	case err != nil:
		slog.Warn("ghi số đo vận hành lỗi, thử lại lượt sau", "err", err)
	}
}

// AdminMetrics: GET /api/admin/metrics?range=15m|1h|24h|7d|30d (mặc định 24h).
func (a *API) AdminMetrics(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	for k := range q {
		if k != "range" {
			return httpx.BadRequest("Tham số không được nhận: %s", k)
		}
	}
	rng := "24h"
	if q.Has("range") {
		rng = q.Get("range")
	}
	if !slices.Contains(metricsRanges, rng) {
		return httpx.BadRequest("range: phải là 15m, 1h, 24h, 7d hoặc 30d")
	}
	a.initMetricsCache()
	data, err := a.adminMetrics.answers[rng].Get(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, data)
	return nil
}

func (a *API) initMetricsCache() {
	c := &a.adminMetrics
	c.once.Do(func() {
		c.answers = map[string]*ttlCache[map[string]any]{}
		for _, rng := range metricsRanges {
			c.answers[rng] = newTTLCache(metricsAnswerTTL, func(ctx context.Context) (map[string]any, error) {
				// Kết quả dùng chung cho mọi người đang chờ: không huỷ theo người gọi đầu tiên.
				ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), metricsBuildTimeout)
				defer cancel()
				return a.buildMetrics(ctx, rng)
			})
		}
		c.events = map[int]*ttlCache[[]services.DayEvents]{}
		for _, n := range []int{7, 30} {
			c.events[n] = newTTLCache(metricsSlowTTL, func(ctx context.Context) ([]services.DayEvents, error) {
				return a.dayEvents(ctx, n, time.Now())
			})
		}
		// Lỗi cũng được đệm (nil = không đọc được), để fullnode đang quá tải không bị hỏi dồn.
		c.balance = newTTLCache(metricsSlowTTL, func(ctx context.Context) (*uint64, error) {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), metricsStepTimeout)
			defer cancel()
			b, err := a.Chain.Balance(ctx, a.Tap.Address())
			if err != nil {
				slog.Warn("giám sát: không đọc được số dư ví vòi", "err", err)
				return nil, nil
			}
			return &b, nil
		})
	})
}

func windowOf(rng string, now time.Time) metricWindow {
	every := func(d time.Duration) func(time.Time) time.Time {
		return func(t time.Time) time.Time { return t.UTC().Truncate(d) }
	}
	// back: ô hiện tại cộng n-1 ô trước nó.
	back := func(d time.Duration, n int, inMemory bool) metricWindow {
		floor := every(d)
		return metricWindow{floor(now).Add(-time.Duration(n-1) * d), int(d / time.Minute), floor, inMemory}
	}
	switch rng {
	case "15m":
		return back(time.Minute, 15, true)
	case "1h":
		return back(time.Minute, 60, true)
	case "7d":
		return back(2*time.Hour, 84, false)
	case "30d":
		floor := func(t time.Time) time.Time {
			y, m, d := t.In(vnZone).Date()
			return time.Date(y, m, d, 0, 0, 0, 0, vnZone).UTC()
		}
		return metricWindow{floor(now).AddDate(0, 0, -29), 1440, floor, false}
	default:
		return back(services.MetricBucket, 96, false)
	}
}

// summarize gộp các ô lưu thành ô hiển thị và tổng cả khoảng: cộng histogram trước rồi mới tính phân vị. Chỉ trả ô
// có số đo. first là mốc ô lưu sớm nhất có số đo (zero = không có).
func summarize(rows []services.MetricRow, w metricWindow) (points []metricPoint, totals metricTotals, first time.Time) {
	sums := map[time.Time]*services.MetricCounts{}
	var all services.MetricCounts
	for _, r := range rows {
		if r.At.Before(w.from) || (r.Requests == 0 && r.ChainCalls == 0) {
			continue
		}
		if first.IsZero() || r.At.Before(first) {
			first = r.At
		}
		at := w.floor(r.At)
		if sums[at] == nil {
			sums[at] = &services.MetricCounts{}
		}
		sums[at].Add(r.MetricCounts)
		all.Add(r.MetricCounts)
	}
	keys := make([]time.Time, 0, len(sums))
	for at := range sums {
		keys = append(keys, at)
	}
	slices.SortFunc(keys, time.Time.Compare)
	points = make([]metricPoint, 0, len(keys))
	var peak int64
	for _, at := range keys {
		c := sums[at]
		// Tổng lấy đỉnh theo ô lưu (đã gộp bằng max), trùng với đỉnh của các ô hiển thị.
		peak = max(peak, c.ActiveWallets)
		points = append(points, metricPoint{
			At:            at.Format(time.RFC3339),
			Requests:      c.Requests,
			ClientErrors:  c.ClientErrors,
			Limited:       c.Limited,
			ServerErrors:  c.ServerErrors,
			P50Ms:         services.Percentile(c.Hist, 0.5),
			P95Ms:         services.Percentile(c.Hist, 0.95),
			ActiveWallets: c.ActiveWallets,
			ChainCalls:    c.ChainCalls,
			ChainErrors:   c.ChainErrors,
		})
	}
	totals = metricTotals{
		Requests:     all.Requests,
		ClientErrors: all.ClientErrors,
		Limited:      all.Limited,
		ServerErrors: all.ServerErrors,
		P50Ms:        services.Percentile(all.Hist, 0.5),
		P95Ms:        services.Percentile(all.Hist, 0.95),
		PeakWallets:  peak,
		ChainCalls:   all.ChainCalls,
		ChainErrors:  all.ChainErrors,
	}
	return points, totals, first
}

// dayEvents trả đủ n ngày Việt Nam tới hôm nay, ngày không có gì thì toàn 0.
func (a *API) dayEvents(ctx context.Context, n int, now time.Time) ([]services.DayEvents, error) {
	y, m, d := now.In(vnZone).Date()
	first := time.Date(y, m, d, 0, 0, 0, 0, vnZone).AddDate(0, 0, 1-n)
	days := make([]services.DayEvents, n)
	for i := range days {
		days[i].Day = first.AddDate(0, 0, i).Format("2006-01-02")
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), metricsStepTimeout)
	defer cancel()
	if err := a.Store.MetricEvents(ctx, first, days); err != nil {
		return nil, err
	}
	return days, nil
}

func (a *API) buildMetrics(ctx context.Context, rng string) (map[string]any, error) {
	now := time.Now()
	win := windowOf(rng, now)

	status := "ok"
	var rows []services.MetricRow
	if win.inMemory {
		rows = a.Metrics.Minutes(win.from)
	} else {
		var err error
		rows, err = a.Metrics.Merged(func() ([]services.MetricRow, error) { return a.Store.MetricRows(ctx, win.from) })
		if services.IsUndefinedTable(err) {
			status = "unavailable"
		} else if err != nil {
			return nil, err
		}
	}
	points, totals, first := summarize(rows, win)

	// since: từ lúc nào trong khoảng thì có số đo, để giao diện nói rõ khoảng chưa đủ dữ liệu.
	var since any
	if win.inMemory {
		start := a.Metrics.Started()
		if start.Before(win.from) {
			start = win.from
		}
		since = start.UTC().Format(time.RFC3339)
	} else if !first.IsZero() {
		since = first.UTC().Format(time.RFC3339)
	}

	nDays := 7
	if rng == "30d" {
		nDays = 30
	}
	events, err := a.adminMetrics.events[nDays].Get(ctx)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"status":        status,
		"generatedAt":   now.UTC().Format(time.RFC3339),
		"from":          win.from.UTC().Format(time.RFC3339),
		"to":            now.UTC().Format(time.RFC3339),
		"since":         since,
		"bucketMinutes": win.bucketMinutes,
		"points":        points,
		"totals":        totals,
		"events":        events,
		"now":           a.metricsNow(ctx),
	}, nil
}

// metricsNow: tình trạng tức thời. Phần nào không đọc được thì null / ok=false, không làm hỏng cả câu trả lời.
func (a *API) metricsNow(ctx context.Context) map[string]any {
	calls, errs, lastOK := a.Metrics.ChainWindow()
	var lastOkAt any
	if !lastOK.IsZero() {
		lastOkAt = lastOK.UTC().Format(time.RFC3339)
	}

	var size any
	n, err := a.Store.DatabaseSize(ctx)
	dbOK := err == nil
	if dbOK {
		size = n
	} else {
		slog.Warn("giám sát: không đọc được dung lượng CSDL", "err", err)
	}

	var openAlerts any
	if c, err := a.Store.OpenAlertCount(ctx, a.watchContract(), a.Cfg.ChainWatchGraceSec); err == nil {
		openAlerts = c
	} else if !services.IsUndefinedTable(err) {
		slog.Warn("giám sát: không đếm được cảnh báo lô lạ", "err", err)
	}

	return map[string]any{
		"uptimeSec": int64(a.Metrics.Uptime().Seconds()),
		// ok: không có lời gọi nào, hoặc chưa tới một nửa bị lỗi.
		"chain":      map[string]any{"ok": calls == 0 || errs*2 < calls, "calls": calls, "errors": errs, "lastOkAt": lastOkAt},
		"db":         map[string]any{"ok": dbOK, "sizeBytes": size},
		"gasTap":     a.metricsGasTap(ctx),
		"openAlerts": openAlerts,
	}
}

func (a *API) metricsGasTap(ctx context.Context) map[string]any {
	cfg := a.Cfg
	out := map[string]any{"enabled": a.Tap != nil, "balanceOctas": nil, "dripsLeft": nil, "dripsToday": 0,
		"dailyMax": cfg.GasTapDailyMax}
	if a.Tap == nil {
		return out
	}
	if b, err := a.adminMetrics.balance.Get(ctx); err == nil && b != nil {
		out["balanceOctas"] = strconv.FormatUint(*b, 10)
		// Số lần cấp mà số dư còn đủ trả, sau khi chừa phần sàn.
		if amount := uint64(cfg.GasTapAmountOctas); amount > 0 {
			floor := uint64(max(cfg.GasTapFloorOctas, 0))
			out["dripsLeft"] = (max(*b, floor) - floor) / amount
		}
	}
	if today, err := a.Store.GasDripsToday(ctx); err == nil {
		out["dripsToday"] = today
	} else if !services.IsUndefinedTable(err) {
		slog.Warn("giám sát: không đếm được số lần cấp phí", "err", err)
	}
	return out
}
