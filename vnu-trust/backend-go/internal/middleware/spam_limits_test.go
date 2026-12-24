package middleware

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/auth"
)

func spamReq(remote string, xff ...string) *http.Request {
	r := httptest.NewRequest("GET", "/x", nil)
	r.RemoteAddr = remote
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

// TASK 150.13: khoá hạn mức không được lách bằng tiêu đề giả.
func TestSpamClientIP(t *testing.T) {
	const tcp = "10.0.0.9:5555"
	cases := []struct {
		name string
		r    *http.Request
		hops int
		want string
	}{
		{"nhiều dòng XFF: dòng proxy thêm (cuối) thắng", spamReq(tcp, "6.6.6.6", "203.0.113.5"), 1, "203.0.113.5"},
		{"phần tử đầu giả bị bỏ qua", spamReq(tcp, "6.6.6.6, 7.7.7.7, 203.0.113.5"), 1, "203.0.113.5"},
		{"IPv6 gộp /64", spamReq(tcp, "2001:db8:1:2:aaaa:bbbb:cccc:dddd"), 1, "2001:db8:1:2::/64"},
		{"IPv6 cùng /64 khác host", spamReq(tcp, "2001:db8:1:2::1"), 1, "2001:db8:1:2::/64"},
		{"IPv6 khác /64", spamReq(tcp, "2001:db8:1:3::1"), 1, "2001:db8:1:3::/64"},
		{"IPv4-mapped về IPv4", spamReq(tcp, "::ffff:203.0.113.5"), 1, "203.0.113.5"},
		{"rác thì dùng kết nối TCP", spamReq(tcp, "khong-phai-ip"), 1, "10.0.0.9"},
		{"rác nối sau IP thật không được chọn phần tử trước", spamReq(tcp, "203.0.113.5, rac"), 1, "10.0.0.9"},
		{"RemoteAddr IPv6 gộp /64", spamReq("[2001:db8:9:9::7]:1"), 0, "2001:db8:9:9::/64"},
	}
	for _, c := range cases {
		if got := ClientIP(c.r, c.hops); got != c.want {
			t.Errorf("%s: ClientIP = %q, muốn %q", c.name, got, c.want)
		}
	}
}

func TestSpamClientIPHeader(t *testing.T) {
	old := ClientIPHeader
	defer func() { ClientIPHeader = old }()
	r := spamReq("10.0.0.9:1", "203.0.113.5")
	r.Header.Set("CF-Connecting-IP", "198.51.100.7")
	ClientIPHeader = ""
	if got := ClientIP(r, 1); got != "203.0.113.5" {
		t.Errorf("không cấu hình thì không đọc tiêu đề: %q", got)
	}
	ClientIPHeader = "CF-Connecting-IP"
	if got := ClientIP(r, 1); got != "198.51.100.7" {
		t.Errorf("tiêu đề cấu hình phải thắng: %q", got)
	}
	r.Header.Set("CF-Connecting-IP", "rac")
	if got := ClientIP(r, 1); got != "203.0.113.5" {
		t.Errorf("tiêu đề rác thì rơi về XFF: %q", got)
	}
}

func TestSpamLimiterFullMapStillServes(t *testing.T) {
	rl := NewRateLimiter(1, 1)
	rl.MaxVisitors = 3
	for i := 0; i < 50; i++ {
		if !rl.allow(fmt.Sprintf("198.51.100.%d", i)) {
			t.Fatalf("IP mới thứ %d bị chặn khi bộ đầy", i)
		}
	}
	if len(rl.visitors) != 3 || rl.order.Len() != 3 {
		t.Fatalf("số mục = %d/%d, muốn 3", len(rl.visitors), rl.order.Len())
	}
	if rl.allow("198.51.100.49") {
		t.Fatal("IP còn trong bộ phải giữ hạn mức đã tiêu")
	}
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); rl.allow(fmt.Sprintf("192.0.2.%d", i%20)) }()
	}
	wg.Wait()
}

func TestSpamRetryAfterAndExpose(t *testing.T) {
	for _, c := range []struct{ perMin, min int }{{1, 60}, {100000, 1}} {
		rl := NewRateLimiter(c.perMin, 1)
		h := rl.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		var w *httptest.ResponseRecorder
		for i := 0; i < 3; i++ {
			w = httptest.NewRecorder()
			h.ServeHTTP(w, spamReq("10.1.1.1:1"))
			if w.Code == 429 {
				break
			}
		}
		if c.perMin == 1 {
			n, err := strconv.Atoi(w.Header().Get("Retry-After"))
			if w.Code != 429 || err != nil || n < c.min {
				t.Errorf("perMin=%d: code %d Retry-After %q", c.perMin, w.Code, w.Header().Get("Retry-After"))
			}
		}
		if rl.RetryAfter() < 1 {
			t.Errorf("RetryAfter < 1")
		}
	}
	c := CORS([]string{"https://a.example"}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	r := spamReq("10.1.1.1:1")
	r.Header.Set("Origin", "https://a.example")
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	if got := w.Header().Get("Access-Control-Expose-Headers"); got != "Retry-After" {
		t.Errorf("Access-Control-Expose-Headers = %q", got)
	}
}

// TASK 150.14b: xô theo ví. Token giả (ký bằng bí mật khác) mang địa chỉ nạn nhân không được tiêu xô của nạn nhân.
func TestSpamWalletLimit(t *testing.T) {
	const secret = "bi-mat-dung-bi-mat-dung-bi-mat-dung"
	tok := func(sec, addr string) string {
		s, err := auth.Sign(sec, time.Hour, addr, "did:vnu:"+addr, "holder", "0x"+strings.Repeat("11", 32))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	rl := NewRateLimiter(1, 2)
	h := WalletLimit(rl, secret, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	code := func(bearer string) *httptest.ResponseRecorder {
		r := spamReq("10.0.0.1:1")
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	a, b := "0x"+strings.Repeat("a", 64), "0x"+strings.Repeat("b", 64)
	for i := 0; i < 20; i++ {
		if w := code(tok("bi-mat-khac-bi-mat-khac-bi-mat-khac", a)); w.Code != 200 {
			t.Fatalf("token giả không vào xô ví (tuyến sau tự từ chối): %d", w.Code)
		}
	}
	if len(rl.visitors) != 0 {
		t.Fatalf("token giả đã tạo xô: %d", len(rl.visitors))
	}
	for i := 0; i < 2; i++ {
		if w := code(tok(secret, a)); w.Code != 200 {
			t.Fatalf("ví nạn nhân bị chặn vì token giả: %d", w.Code)
		}
	}
	w := code(tok(secret, a))
	if n, _ := strconv.Atoi(w.Header().Get("Retry-After")); w.Code != 429 || n < 1 {
		t.Fatalf("ví vượt mức: %d Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	if w := code(tok(secret, b)); w.Code != 200 {
		t.Fatalf("ví khác cùng IP bị ảnh hưởng: %d", w.Code)
	}
}
