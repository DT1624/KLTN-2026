// Package middleware cung cấp CORS, ghi log, giới hạn tần suất và kiểm quyền.
package middleware

import (
	"container/list"
	"context"
	"errors"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

type ctxKey string

const claimsKey ctxKey = "claims"

func ClaimsFrom(ctx context.Context) *auth.Claims {
	c, _ := ctx.Value(claimsKey).(*auth.Claims)
	return c
}

// KeyLookup trả khoá công khai hiện hành của một địa chỉ trong chỉ mục ("" nếu chưa có tài khoản).
type KeyLookup func(ctx context.Context, address string) (string, error)

// RequireAuth kiểm JWT, đối chiếu khoá của phiên với khoá hiện hành (chủ ví đổi khoá thì phiên mở
// bằng khoá cũ, kể cả của kẻ lấy được khoá, hết hiệu lực) và gắn claims vào context. Chỉ đọc CSDL.
func RequireAuth(secret string, keyOf KeyLookup, next httpx.Handler) httpx.Handler {
	return RequireAuthOnChain(secret, keyOf, nil, next)
}

// isWriteMethod: tuyến GHI, nơi phiên mang khoá cũ phải bị chặn dù chỉ mục chưa kịp cập nhật.
func isWriteMethod(m string) bool {
	switch m {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// RequireAuthOnChain như RequireAuth, thêm: với tuyến GHI, khoá của phiên phải còn là auth_key hiện hành
// trên chuỗi. rotate_key gửi thẳng fullnode không đi qua dịch vụ nên chỉ mục có thể còn khoá cũ; không có
// bước này, phiên mở bằng khoá cũ (kể cả của kẻ lấy được khoá) vẫn ghi được. Dùng get_identity qua đệm 5 s
// (cùng nguồn với kiểm quyền on-chain nên không thêm lời gọi). cc == nil hoặc chế độ không nối chuỗi: bỏ qua.
func RequireAuthOnChain(secret string, keyOf KeyLookup, cc *chain.Client, next httpx.Handler) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") {
			return httpx.Unauthorized("")
		}
		claims, err := auth.Verify(secret, strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")))
		if err != nil {
			return err
		}
		pub, err := keyOf(r.Context(), claims.Address)
		if err != nil {
			return err
		}
		// Chưa có tài khoản: để handler tự trả lỗi như trước.
		if pub != "" && !sessionKeyOK(claims, pub) {
			return httpx.Unauthorized("Khoá của ví đã được đổi, phiên này hết hiệu lực: hãy đăng nhập lại")
		}
		if pub != "" && cc != nil && !cc.Offline() && isWriteMethod(r.Method) {
			id, err := cc.GetIdentity(r.Context(), claims.Address)
			if err != nil {
				return err // 502: không đọc được chuỗi thì không coi khoá là còn hiệu lực
			}
			if id.HasDID {
				if len(id.AuthKey) != 66 {
					return httpx.Upstream("Không đọc được khoá của tài khoản trên chuỗi, thử lại sau")
				}
				if auth.DeriveAddress(pub) != strings.ToLower(id.AuthKey) {
					return httpx.Unauthorized("Khoá của phiên đã bị thay trên chuỗi — hãy đăng nhập lại bằng khoá mới")
				}
			}
		}
		return next(w, r.WithContext(context.WithValue(r.Context(), claimsKey, claims)))
	}
}

// sessionKeyOK: token cấp trước khi có trường kf chỉ còn dùng được với tài khoản chưa từng đổi khoá.
func sessionKeyOK(c *auth.Claims, currentPub string) bool {
	if c.KeyFP == "" {
		return auth.DeriveAddress(currentPub) == c.Address
	}
	return c.KeyFP == auth.KeyFingerprint(currentPub)
}

// RoleLookup trả vai trò hiện hành của một địa chỉ ("" nếu không còn tài khoản).
type RoleLookup func(ctx context.Context, address string) (string, error)

// RequireRole chặn theo vai trò hiện hành trong chỉ mục, không theo JWT: token
// sống tới 8 giờ, admin vừa bị thu hồi không được đọc tiếp dữ liệu.
func RequireRole(roleOf RoleLookup, next httpx.Handler, roles ...string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		c := ClaimsFrom(r.Context())
		if c == nil {
			return httpx.Unauthorized("")
		}
		current, err := roleOf(r.Context(), c.Address)
		if err != nil {
			return err
		}
		if current == "" {
			return httpx.Unauthorized("Tài khoản không còn trong hệ thống")
		}
		c.Role = current
		for _, role := range roles {
			if c.Role == role {
				return next(w, r)
			}
		}
		return httpx.Forbidden("Yêu cầu vai trò: %s", strings.Join(roles, " hoặc "))
	}
}

// Các loại quyền kiểm trên chuỗi (RequireOnChainRole).
const (
	KindAdmin   = "admin"   // quản trị viên đang hoạt động (root dạng ví đơn cũng tính)
	KindIssuer  = "issuer"  // đơn vị cấp đang hoạt động
	KindCouncil = "council" // thành viên hội đồng: người đăng nhập thuộc owners của tài khoản root
	KindStaff   = "staff"   // quản trị viên đang hoạt động HOẶC thành viên hội đồng
)

// IsCouncil: địa chỉ có phải thành viên hội đồng không, tức thuộc owners(root) đọc từ chuỗi (chủ
// sở hữu được đệm 5 s trong chain). Root còn là ví đơn (chưa chuyển cho hội đồng, hoặc chế độ không
// nối chuỗi) thì chính root. Không đọc được hội đồng → lỗi 502, không bao giờ coi là "không có quyền".
// Quyền root KHÔNG suy từ entities.role: multisig không có khoá nên không có hàng nào.
func IsCouncil(ctx context.Context, cc *chain.Client, address string) (bool, error) {
	me, err := chain.NormalizeAddress(address)
	if err != nil {
		return false, nil
	}
	rootRaw, err := cc.GetRootAdmin(ctx)
	if err != nil {
		return false, err
	}
	if rootRaw == "" {
		return false, nil
	}
	root, err := chain.NormalizeAddress(rootRaw)
	if err != nil {
		return false, nil
	}
	if root == me {
		return true, nil
	}
	if cc.Offline() {
		return false, nil
	}
	owners, err := cc.GetMultisigOwners(ctx, root)
	if errors.Is(err, chain.ErrNotMultisig) {
		// Root còn là ví đơn: chỉ chính root là hội đồng (đã xét ở trên), người khác thì không.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, o := range owners {
		if o == me {
			return true, nil
		}
	}
	return false, nil
}

// hasOnChainRole dùng chung đệm get_identity của chain (5 s, không đệm lỗi): một nguồn đệm duy nhất
// cho đăng nhập, /auth/me và middleware. Lỗi view ⇒ 502, lần sau hỏi lại chuỗi.
func hasOnChainRole(ctx context.Context, cc *chain.Client, kind, addr string) (bool, error) {
	if kind == KindCouncil {
		return IsCouncil(ctx, cc, addr)
	}
	id, err := cc.GetIdentity(ctx, addr)
	if err != nil {
		return false, err
	}
	switch kind {
	case KindAdmin:
		return id.AdminActive, nil
	case KindIssuer:
		return id.IssuerActive, nil
	case KindStaff:
		if id.AdminActive {
			return true, nil
		}
		return IsCouncil(ctx, cc, addr)
	}
	return false, nil
}

// CouncilDeniedMsg: câu 403 duy nhất cho mọi chỗ từ chối "không thuộc hội đồng" (middleware lẫn kiểm trong handler).
const CouncilDeniedMsg = "Chỉ thành viên hội đồng (root) mới thực hiện được thao tác này"

// RequireOnChainRole kiểm quyền THẬT trên chuỗi, không chỉ dựa vào JWT.
// JWT chỉ nói người dùng khai là gì; chuỗi mới nói họ thực sự có quyền gì.
func RequireOnChainRole(cc *chain.Client, kind string, next httpx.Handler) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		c := ClaimsFrom(r.Context())
		if c == nil {
			return httpx.Unauthorized("")
		}
		ok, err := hasOnChainRole(r.Context(), cc, kind, c.Address)
		if err != nil {
			return err
		}
		if !ok {
			switch kind {
			case KindAdmin:
				return httpx.Forbidden("Địa chỉ này không phải admin đang hoạt động trên chuỗi")
			case KindCouncil:
				return httpx.Forbidden(CouncilDeniedMsg)
			case KindStaff:
				return httpx.Forbidden("Địa chỉ này không phải admin đang hoạt động hay thành viên hội đồng trên chuỗi")
			}
			return httpx.Forbidden("Địa chỉ này chưa được cấp quyền issuer trên chuỗi hoặc quyền đã hết hiệu lực")
		}
		return next(w, r)
	}
}

// CORS chỉ cho phép đúng các origin đã cấu hình.
func CORS(allowed []string, next http.Handler) http.Handler {
	set := map[string]bool{}
	for _, o := range allowed {
		set[o] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if set[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			// Giao diện khác nguồn chỉ đọc được Retry-After khi được phép rõ.
			w.Header().Set("Access-Control-Expose-Headers", "Retry-After")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SecurityHeaders đặt các tiêu đề phòng thủ cơ bản, tương đương helmet.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		// Như helmet bên TypeScript. Trình duyệt chỉ xét header này qua HTTPS (vd.
		// sau proxy TLS của Render), nên chạy máy nhà qua HTTP không ảnh hưởng.
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

func Logger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		slog.Info("request", "method", r.Method, "path", httpx.SafePath(r.URL.Path),
			"status", rec.status, "ms", time.Since(start).Milliseconds())
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(c int) {
	r.status = c
	r.ResponseWriter.WriteHeader(c)
}

// RateLimiter giới hạn theo địa chỉ IP, dọn định kỳ để không rò bộ nhớ.
type RateLimiter struct {
	mu       sync.Mutex
	visitors map[string]*list.Element
	order    *list.List // đầu = vừa gặp, cuối = lâu nhất
	rps      rate.Limit
	burst    int
	// TrustProxyHops: số proxy tin cậy đứng trước server, xem ClientIP.
	TrustProxyHops int
	// MaxVisitors: trần số IP đang theo dõi, 0 = defaultMaxVisitors. Đầy thì bỏ mục lâu nhất.
	MaxVisitors int
	// DiagMax: trần số dòng nhật ký chẩn đoán proxy (proxydiag.go), 0 = tắt.
	DiagMax int
	diag    proxyDiag
}

const defaultMaxVisitors = 50000

type visitor struct {
	ip      string
	limiter *rate.Limiter
	seen    time.Time
}

func NewRateLimiter(perMinute, burst int) *RateLimiter {
	rl := &RateLimiter{
		visitors: map[string]*list.Element{},
		order:    list.New(),
		rps:      rate.Limit(float64(perMinute) / 60.0),
		burst:    burst,
	}
	go rl.cleanup()
	return rl
}

// RetryAfterSeconds: số giây để một lượt được nạp lại theo tốc độ perSecond, tối thiểu 1.
func RetryAfterSeconds(perSecond rate.Limit) int {
	if perSecond <= 0 {
		return 60
	}
	return max(int(math.Ceil(1/float64(perSecond))), 1)
}

// RetryAfter: giá trị tiêu đề Retry-After của bộ hạn mức này.
func (rl *RateLimiter) RetryAfter() int { return RetryAfterSeconds(rl.rps) }

// drop: gọi khi đã giữ rl.mu.
func (rl *RateLimiter) drop(el *list.Element) {
	rl.order.Remove(el)
	delete(rl.visitors, el.Value.(*visitor).ip)
}

func (rl *RateLimiter) cleanup() {
	for range time.Tick(time.Minute) {
		rl.mu.Lock()
		for el := rl.order.Back(); el != nil && time.Since(el.Value.(*visitor).seen) > 10*time.Minute; el = rl.order.Back() {
			rl.drop(el)
		}
		rl.mu.Unlock()
	}
}

func (rl *RateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	el, ok := rl.visitors[ip]
	if ok {
		rl.order.MoveToFront(el)
	} else {
		limit := rl.MaxVisitors
		if limit <= 0 {
			limit = defaultMaxVisitors
		}
		for rl.order.Len() >= limit {
			rl.drop(rl.order.Back())
		}
		el = rl.order.PushFront(&visitor{ip: ip, limiter: rate.NewLimiter(rl.rps, rl.burst)})
		rl.visitors[ip] = el
	}
	v := el.Value.(*visitor)
	v.seen = time.Now()
	return v.limiter.Allow()
}

// AllowKey lấy một lượt của khoá bất kỳ (ví, mã hộp…).
func (rl *RateLimiter) AllowKey(key string) bool { return rl.allow(key) }

// TokenWallet trả địa chỉ ví của token phiên hợp lệ (chỉ kiểm HMAC và hạn, không chạm CSDL); "" nếu không
// có hoặc sai. Chỉ dùng để chọn xô hạn mức, KHÔNG phải phép xác thực.
func TokenWallet(r *http.Request, secret string) string {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return ""
	}
	c, err := auth.Verify(secret, strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")))
	if err != nil {
		return ""
	}
	return c.Address
}

// WalletLimit đứng TRƯỚC lưới IP: ví vượt mức bị chặn mà không tiêu lượt chung của cả mạng. Token sai thì
// không có xô nào để làm đầy, vẫn chịu lưới IP phía sau. rl == nil = tắt.
func WalletLimit(rl *RateLimiter, secret string, next http.Handler) http.Handler {
	if rl == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := TokenWallet(r, secret); a != "" && !rl.allow(a) {
			w.Header().Set("Retry-After", strconv.Itoa(rl.RetryAfter()))
			httpx.Fail(w, http.StatusTooManyRequests, "Quá nhiều yêu cầu, thử lại sau")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Allow dùng cho tuyến phải kiểm hạn mức IP SAU các phép kiểm rẻ hơn (xác thực, thân yêu cầu) thay vì bọc ngoài bằng Wrap.
func (rl *RateLimiter) Allow(r *http.Request) bool {
	return rl.allow(ClientIP(r, rl.TrustProxyHops))
}

func (rl *RateLimiter) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rl.DiagMax > 0 {
			rl.diag.note(r, rl.TrustProxyHops, rl.DiagMax)
		}
		if !rl.allow(ClientIP(r, rl.TrustProxyHops)) {
			w.Header().Set("Retry-After", strconv.Itoa(rl.RetryAfter()))
			httpx.Fail(w, http.StatusTooManyRequests, "Quá nhiều yêu cầu, thử lại sau")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ClientIP trả IP của người dùng thật. hops = 0: lấy từ kết nối TCP (chạy máy
// nhà, không có proxy). hops = N: tin N proxy đứng trước server và lấy phần tử
// thứ N tính từ cuối X-Forwarded-For — cùng quy tắc với `trust proxy` của
// Express. Không lấy phần tử đầu tiên vì client tự ghi được giá trị đó để né
// hạn mức. IPv6 gộp theo /64 (một thuê bao cầm cả dải); giá trị không phải IP thì
// dùng địa chỉ kết nối.
func ClientIP(r *http.Request, hops int) string {
	if ClientIPHeader != "" {
		if v := r.Header.Values(ClientIPHeader); len(v) > 0 {
			if ip := normalizeIP(v[len(v)-1]); ip != "" {
				return ip
			}
		}
	}
	if hops > 0 {
		if parts := forwardedParts(r); len(parts) > 0 {
			if ip := normalizeIP(parts[forwardedIndex(len(parts), hops)]); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := normalizeIP(host); ip != "" {
		return ip
	}
	return host
}

// ClientIPHeader (CLIENT_IP_HEADER): tiêu đề mà nhà cung cấp tự đặt IP thật; trống = không đọc.
// main gán một lần trước khi phục vụ.
var ClientIPHeader string

// forwardedParts đọc MỌI dòng X-Forwarded-For: proxy có thể thêm dòng mới thay vì nối vào dòng của client.
func forwardedParts(r *http.Request) []string {
	v := r.Header.Values("X-Forwarded-For")
	if len(v) == 0 {
		return nil
	}
	return strings.Split(strings.Join(v, ","), ",")
}

func forwardedIndex(n, hops int) int { return max(n-hops, 0) }

// normalizeIP trả dạng dùng làm khoá hạn mức ("" nếu không phải IP): IPv4-mapped về IPv4, IPv6 về /64.
func normalizeIP(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ""
	}
	return p.String()
}
