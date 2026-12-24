package handlers

import (
	"context"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/dataintegrity"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
)

// Trần chống gọi spam và cạn tài nguyên. Trần theo IP đặt rộng (cả trường có thể chung một IP);
// dựa chính vào trần theo ví và trần tổng.

// Trần độ dài trường chuỗi được lưu lại (chia sẻ, báo cáo xác minh).
const maxStoredField = 256

// ---------- Hạn ngạch theo ngày, trong bộ nhớ ----------

// dayQuota đếm lượt trong ngày (UTC) theo khoá và tổng; khởi động lại thì đếm lại từ đầu.
type dayQuota struct {
	mu    sync.Mutex
	day   string
	used  map[string]int
	total int
}

// reserve giữ một lượt. overKey/overTotal nói trần nào chặn; trần 0 = tắt.
func (q *dayQuota) reserve(key string, perKey, maxTotal int, now time.Time) (overKey, overTotal bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if d := now.UTC().Format(time.DateOnly); d != q.day {
		q.day, q.used, q.total = d, map[string]int{}, 0
	}
	if perKey > 0 && q.used[key] >= perKey {
		return true, false
	}
	if maxTotal > 0 && q.total >= maxTotal {
		return false, true
	}
	q.used[key]++
	q.total++
	return false, false
}

// release trả lượt khi thao tác không thành.
func (q *dayQuota) release(key string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.used[key] > 0 {
		q.used[key]--
		q.total--
	}
}

func secondsToNextDay(now time.Time) int {
	return int(now.UTC().Truncate(24*time.Hour).Add(24*time.Hour).Sub(now)/time.Second) + 1
}

// ---------- Tổng byte bản mã chia sẻ ----------

// byteTally đệm một tổng đọc từ CSDL 60 giây, cộng dồn phần vừa ghi ở giữa.
type byteTally struct {
	mu sync.Mutex
	n  int64
	at time.Time
}

func (t *byteTally) get(ctx context.Context, read func(context.Context) (int64, error)) (int64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.at.IsZero() && time.Since(t.at) < time.Minute {
		return t.n, nil
	}
	n, err := read(ctx)
	if err != nil {
		return 0, err
	}
	t.n, t.at = n, time.Now()
	return n, nil
}

func (t *byteTally) add(n int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.n += n
}

// ---------- Hạn mức tuyến công khai ----------

// routeGate chặn một nhóm tuyến công khai theo IP, theo tổng, và theo số yêu cầu đang xử lý.
type routeGate struct {
	ip       *middleware.RateLimiter
	total    *rate.Limiter
	totalMsg string
	slots    chan struct{} // nil = không trần đồng thời
	queue    chan struct{}
}

// gateWait: chờ lượt tối đa chừng này rồi báo bận.
const gateWait = 5 * time.Second

func (a *API) newRouteGate(perMinute, burst, totalPerMinute int, totalMsg string) *routeGate {
	g := &routeGate{totalMsg: totalMsg}
	if perMinute > 0 {
		g.ip = middleware.NewRateLimiter(perMinute, max(burst, 1))
		g.ip.TrustProxyHops = a.Cfg.TrustProxyHops
		g.ip.MaxVisitors = a.Cfg.Limits.RateLimitMaxVisitors
	}
	if totalPerMinute > 0 {
		g.total = rate.NewLimiter(rate.Limit(float64(totalPerMinute)/60), max(totalPerMinute/5, 1))
	}
	return g
}

// limitSlots chỉ cho `n` yêu cầu của nhóm chạy cùng lúc (ít hơn số lượt gọi fullnode, để chừa chỗ cho
// đăng nhập và tuyến ghi) và `queue` yêu cầu chờ. Chặn ở cửa, không ở lời gọi chuỗi: lỗi quá tải
// lọt vào trong sẽ bị các view "không có thì nil" hiểu thành "không tồn tại".
func (g *routeGate) limitSlots(n, queue int) *routeGate {
	if n > 0 {
		g.slots = make(chan struct{}, n)
		g.queue = make(chan struct{}, max(queue, 0))
	}
	return g
}

func (g *routeGate) acquire(ctx context.Context) bool {
	select {
	case g.slots <- struct{}{}:
		return true
	default:
	}
	select {
	case g.queue <- struct{}{}:
		defer func() { <-g.queue }()
	default:
		return false
	}
	t := time.NewTimer(gateWait)
	defer t.Stop()
	select {
	case g.slots <- struct{}{}:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	return false
}

func (g *routeGate) wrap(h httpx.Handler) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		if g.ip != nil && !g.ip.Allow(r) {
			return httpx.TooMany(g.ip.RetryAfter(), "Quá nhiều yêu cầu, thử lại sau")
		}
		if g.total != nil && !g.total.Allow() {
			return httpx.Busy(middleware.RetryAfterSeconds(g.total.Limit()), "%s", g.totalMsg)
		}
		if g.slots != nil {
			if !g.acquire(r.Context()) {
				return httpx.Busy(2, "%s", g.totalMsg)
			}
			defer func() { <-g.slots }()
		}
		return h(w, r)
	}
}

// totalBurst đặt mức bùng phát riêng cho trần tổng (0 = giữ totalPerMinute/5).
func (g *routeGate) totalBurst(n int) *routeGate {
	if g.total != nil && n > 0 {
		g.total.SetBurst(n)
	}
	return g
}

// ---------- Hạn mức theo tuyến (ví / IP / mã hộp) ----------

// newLimiter dựng xô theo khoá; nil khi tắt. Bùng phát không vượt số lượt mỗi phút.
func (a *API) newLimiter(r config.Rate) *middleware.RateLimiter {
	if r.PerMin <= 0 {
		return nil
	}
	burst := r.Burst
	if burst <= 0 || burst > r.PerMin {
		burst = r.PerMin
	}
	rl := middleware.NewRateLimiter(r.PerMin, burst)
	rl.TrustProxyHops = a.Cfg.TrustProxyHops
	rl.MaxVisitors = a.Cfg.Limits.RateLimitMaxVisitors
	return rl
}

// limitBy bọc NGOÀI cả xác thực (rẻ trước, đắt sau). key trả "" thì bỏ qua, để tuyến tự báo lỗi (401/400).
func limitBy(rl *middleware.RateLimiter, key func(*http.Request) string, next http.Handler) http.Handler {
	if rl == nil {
		return next
	}
	return httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		if k := key(r); k != "" && !rl.AllowKey(k) {
			return httpx.TooMany(rl.RetryAfter(), "Quá nhiều yêu cầu, thử lại sau")
		}
		next.ServeHTTP(w, r)
		return nil
	})
}

func (a *API) walletKey(r *http.Request) string { return middleware.TokenWallet(r, a.Cfg.JWTSecret) }

func (a *API) ipKey(r *http.Request) string { return middleware.ClientIP(r, a.Cfg.TrustProxyHops) }

// boxKey: xô theo (IP, mã hộp) để người biết mã hộp không chặn được người đọc thật; mã sai dạng thì không tạo xô.
func (a *API) boxKey(kind string) func(*http.Request) string {
	return func(r *http.Request) string {
		if id := r.PathValue("id"); reVPRequestID.MatchString(id) {
			return a.ipKey(r) + "|" + kind + id
		}
		return ""
	}
}

// dailyTotal giữ một lượt trong trần ngày; thao tác không thành thì trả lại.
func dailyTotal(q *dayQuota, maxTotal int, msg string, h httpx.Handler) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		now := time.Now()
		if _, over := q.reserve("", 0, maxTotal, now); over {
			return httpx.Busy(secondsToNextDay(now), "%s", msg)
		}
		err := h(w, r)
		if err != nil {
			q.release("")
		}
		return err
	}
}

// ---------- Người ký chứng thư uỷ quyền ----------

// signedByKey: proof của chứng thư phải ký đúng bằng khoá này. Không so `issuer`: hội đồng ghi địa chỉ
// multisig ở đó còn thành viên ký bằng khoá ví của mình.
func signedByKey(doc map[string]any, pubKeyHex string) bool {
	pub, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(pubKeyHex), "0x"))
	return err == nil && dataintegrity.CheckSignature(doc, pub) == nil
}
