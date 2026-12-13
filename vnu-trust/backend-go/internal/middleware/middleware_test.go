package middleware

// Unit test cho RequireAuth / RequireRole / RequireOnChainRole (cachedRole) / CORS /
// SecurityHeaders / RateLimiter. Fullnode gia dem so lan goi view. roleCache la bien
// toan cuc nen MOI ca dung mot dia chi rieng (bai hoc: trang thai trong tien trinh).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

const secret = "0123456789abcdef0123456789abcdef"

// node: fullnode gia. mode: "true" | "false" | "error" (view abort 400, khong bi thu lai).
type node struct {
	calls atomic.Int32
	mode  atomic.Value // string
	last  atomic.Value // ham view cuoi cung
}

func newNode(t *testing.T) (*node, *chain.Client) {
	t.Helper()
	n := &node{}
	n.mode.Store("true")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.calls.Add(1)
		var req struct {
			Function  string `json:"function"`
			Arguments []any  `json:"arguments"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		n.last.Store(req.Function)
		switch n.mode.Load().(string) {
		case "error":
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"message":"abort"}`))
		case "false":
			_, _ = w.Write([]byte(`[false]`))
		default:
			_, _ = w.Write([]byte(`[true]`))
		}
	}))
	t.Cleanup(srv.Close)
	cc := chain.New(&config.Config{
		ContractAddress: "0x" + strings.Repeat("a", 64), ChainFullnode: srv.URL, VerifyOnChain: true,
	})
	return n, cc
}

func ok200(w http.ResponseWriter, _ *http.Request) error { w.WriteHeader(200); return nil }

func serve(h httpx.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func withClaims(r *http.Request, addr, role string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), claimsKey, &auth.Claims{Address: addr, Role: role}))
}

func TestCachedRoleTTLAndErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("hit trong TTL: 1 lan goi chuoi", func(t *testing.T) {
		n, cc := newNode(t)
		addr := "0x" + strings.Repeat("0", 60) + "c001"
		for i := 0; i < 3; i++ {
			got, err := cachedRole(ctx, cc, "admin", addr)
			if err != nil || !got {
				t.Fatalf("lan %d: got=%v err=%v", i, got, err)
			}
		}
		if n.calls.Load() != 1 {
			t.Fatalf("mong 1 lan goi, co %d", n.calls.Load())
		}
		if fn, _ := n.last.Load().(string); !strings.HasSuffix(fn, "::authority::is_active_admin") {
			t.Errorf("sai ham view: %s", fn)
		}
	})
	t.Run("het han TTL: goi lai", func(t *testing.T) {
		n, cc := newNode(t)
		addr := "0x" + strings.Repeat("0", 60) + "c002"
		if _, err := cachedRole(ctx, cc, "admin", addr); err != nil {
			t.Fatal(err)
		}
		// gia lap thoi gian troi qua RoleCacheTTL thay vi ngu 5 giay
		roleCache.Store("admin|"+addr, roleEntry{ok: true, at: time.Now().Add(-RoleCacheTTL - time.Second)})
		n.mode.Store("false")
		got, err := cachedRole(ctx, cc, "admin", addr)
		if err != nil || got {
			t.Fatalf("sau TTL phai doc lai: got=%v err=%v", got, err)
		}
		if n.calls.Load() != 2 {
			t.Fatalf("mong 2 lan goi, co %d", n.calls.Load())
		}
	})
	t.Run("ket qua false cung duoc dem", func(t *testing.T) {
		n, cc := newNode(t)
		n.mode.Store("false")
		addr := "0x" + strings.Repeat("0", 60) + "c003"
		for i := 0; i < 2; i++ {
			if got, err := cachedRole(ctx, cc, "issuer", addr); err != nil || got {
				t.Fatalf("got=%v err=%v", got, err)
			}
		}
		if n.calls.Load() != 1 {
			t.Fatalf("mong 1 lan goi, co %d", n.calls.Load())
		}
	})
	t.Run("loi KHONG duoc dem: tra 502 roi hoi lai chuoi", func(t *testing.T) {
		n, cc := newNode(t)
		n.mode.Store("error")
		addr := "0x" + strings.Repeat("0", 60) + "c004"
		for i := 0; i < 2; i++ {
			got, err := cachedRole(ctx, cc, "admin", addr)
			var he *httpx.Error
			if !errors.As(err, &he) || he.Status != 502 || !strings.Contains(he.Message, "Không đọc được quyền trên chuỗi") || got {
				t.Fatalf("lan %d: got=%v err=%v", i, got, err)
			}
		}
		if n.calls.Load() != 2 {
			t.Fatalf("loi bi dem: mong 2 lan goi, co %d", n.calls.Load())
		}
		// chuoi hoi phuc => lan ke tiep doc duoc ngay, khong dinh loi cu
		n.mode.Store("true")
		if got, err := cachedRole(ctx, cc, "admin", addr); err != nil || !got {
			t.Fatalf("sau phuc hoi: got=%v err=%v", got, err)
		}
		if n.calls.Load() != 3 {
			t.Fatalf("mong 3 lan goi, co %d", n.calls.Load())
		}
	})
	t.Run("khoa kind|addr: admin va issuer khong dung chung", func(t *testing.T) {
		n, cc := newNode(t)
		addr := "0x" + strings.Repeat("0", 60) + "c005"
		if got, _ := cachedRole(ctx, cc, "admin", addr); !got {
			t.Fatal("admin phai true")
		}
		n.mode.Store("false")
		got, err := cachedRole(ctx, cc, "issuer", addr)
		if err != nil || got {
			t.Fatalf("issuer khong duoc thua huong ket qua cua admin: got=%v err=%v", got, err)
		}
		if n.calls.Load() != 2 {
			t.Fatalf("mong 2 lan goi, co %d", n.calls.Load())
		}
		if fn, _ := n.last.Load().(string); !strings.HasSuffix(fn, "::authority::is_active_issuer") {
			t.Errorf("sai ham view: %s", fn)
		}
		// va ngược lại: dia chi khac khong dung chung
		other := "0x" + strings.Repeat("0", 60) + "c006"
		if got, _ := cachedRole(ctx, cc, "admin", other); got {
			t.Fatal("dia chi khac khong duoc thua huong")
		}
	})
}

func TestRequireOnChainRole(t *testing.T) {
	addr := "0x" + strings.Repeat("0", 60) + "d001"
	req := func() *http.Request { return httptest.NewRequest("GET", "/", nil) }

	t.Run("khong claims => 401", func(t *testing.T) {
		_, cc := newNode(t)
		w := serve(RequireOnChainRole(cc, "admin", ok200), req())
		if w.Code != 401 {
			t.Fatalf("code %d", w.Code)
		}
	})
	t.Run("JWT noi admin nhung chuoi noi khong => 403 (khong tin JWT)", func(t *testing.T) {
		n, cc := newNode(t)
		n.mode.Store("false")
		w := serve(RequireOnChainRole(cc, "admin", ok200), withClaims(req(), addr, "admin"))
		if w.Code != 403 || !strings.Contains(w.Body.String(), "không phải admin đang hoạt động trên chuỗi") {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
	t.Run("issuer khong co quyen => 403 thong diep issuer", func(t *testing.T) {
		n, cc := newNode(t)
		n.mode.Store("false")
		w := serve(RequireOnChainRole(cc, "issuer", ok200), withClaims(req(), addr[:len(addr)-1]+"1", "issuer"))
		if w.Code != 403 || !strings.Contains(w.Body.String(), "chưa được cấp quyền issuer") {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
	t.Run("chuoi loi => 502, khong phai 403/200", func(t *testing.T) {
		n, cc := newNode(t)
		n.mode.Store("error")
		w := serve(RequireOnChainRole(cc, "admin", ok200), withClaims(req(), addr[:len(addr)-1]+"2", "admin"))
		if w.Code != 502 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
	t.Run("co quyen => goi next", func(t *testing.T) {
		_, cc := newNode(t)
		w := serve(RequireOnChainRole(cc, "admin", ok200), withClaims(req(), addr[:len(addr)-1]+"3", ""))
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
}

func TestRequireRoleUsesLookupNotJWT(t *testing.T) {
	req := func() *http.Request { return httptest.NewRequest("GET", "/", nil) }
	lookup := func(role string, err error) RoleLookup {
		return func(context.Context, string) (string, error) { return role, err }
	}
	called := false
	next := func(w http.ResponseWriter, r *http.Request) error { called = true; w.WriteHeader(200); return nil }

	t.Run("khong claims => 401", func(t *testing.T) {
		if w := serve(RequireRole(lookup("admin", nil), next, "admin"), req()); w.Code != 401 {
			t.Fatalf("%d", w.Code)
		}
	})
	t.Run("JWT admin nhung chi muc la holder => 403", func(t *testing.T) {
		called = false
		w := serve(RequireRole(lookup("holder", nil), next, "admin"), withClaims(req(), "0xa", "admin"))
		if w.Code != 403 || called || !strings.Contains(w.Body.String(), "Yêu cầu vai trò: admin") {
			t.Fatalf("%d %s called=%v", w.Code, w.Body.String(), called)
		}
	})
	t.Run("JWT holder nhung chi muc la admin => qua, va claims.Role duoc cap nhat", func(t *testing.T) {
		called = false
		r := withClaims(req(), "0xa", "holder")
		w := serve(RequireRole(lookup("admin", nil), next, "admin"), r)
		if w.Code != 200 || !called {
			t.Fatalf("%d", w.Code)
		}
		if got := ClaimsFrom(r.Context()).Role; got != "admin" {
			t.Fatalf("Role = %q, mong admin", got)
		}
	})
	t.Run("tai khoan khong con => 401", func(t *testing.T) {
		w := serve(RequireRole(lookup("", nil), next, "admin"), withClaims(req(), "0xa", "admin"))
		if w.Code != 401 || !strings.Contains(w.Body.String(), "Tài khoản không còn trong hệ thống") {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
	t.Run("loi tra cuu duoc chuyen tiep", func(t *testing.T) {
		w := serve(RequireRole(lookup("", httpx.Upstream("db chet")), next, "admin"), withClaims(req(), "0xa", "admin"))
		if w.Code != 502 {
			t.Fatalf("%d", w.Code)
		}
	})
	t.Run("nhieu vai tro: khop mot trong cac vai tro", func(t *testing.T) {
		called = false
		w := serve(RequireRole(lookup("issuer", nil), next, "admin", "issuer"), withClaims(req(), "0xa", "holder"))
		if w.Code != 200 || !called {
			t.Fatalf("%d", w.Code)
		}
		w = serve(RequireRole(lookup("holder", nil), next, "admin", "issuer"), withClaims(req(), "0xa", "holder"))
		if w.Code != 403 || !strings.Contains(w.Body.String(), "admin hoặc issuer") {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
}

func TestRequireAuth(t *testing.T) {
	good, err := auth.Sign(secret, time.Hour, "0xabc", "did:vnu:0xabc", "holder", "")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := auth.Sign("ffffffffffffffffffffffffffffffff", time.Hour, "0xabc", "d", "admin", "")
	expired, _ := auth.Sign(secret, -time.Hour, "0xabc", "d", "admin", "")
	noneTok, _ := jwt.NewWithClaims(jwt.SigningMethodNone, auth.Claims{Address: "0xabc", Role: "admin"}).SignedString(jwt.UnsafeAllowNoneSignatureType)

	var seen *auth.Claims
	next := func(w http.ResponseWriter, r *http.Request) error {
		seen = ClaimsFrom(r.Context())
		w.WriteHeader(200)
		return nil
	}
	h := RequireAuth(secret, func(context.Context, string) (string, error) { return "", nil }, next)
	do := func(authz string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/", nil)
		if authz != "" {
			r.Header.Set("Authorization", authz)
		}
		seen = nil
		return serve(h, r)
	}

	for name, c := range map[string]struct{ hdr, msg string }{
		"thieu Authorization":        {"", "Chưa xác thực"},
		"khong phai Bearer":          {"Basic " + good, "Chưa xác thực"},
		"chi co token khong tien to": {good, "Chưa xác thực"},
		"Bearer rong":                {"Bearer ", "Token không hợp lệ"},
		"token rac":                  {"Bearer abc.def.ghi", "Token không hợp lệ"},
		"ky bang khoa khac":          {"Bearer " + other, "Token không hợp lệ"},
		"da het han":                 {"Bearer " + expired, "Token không hợp lệ"},
		"alg none":                   {"Bearer " + noneTok, "Token không hợp lệ"},
		"bi sua payload":             {"Bearer " + good[:len(good)-2] + "xx", "Token không hợp lệ"},
	} {
		w := do(c.hdr)
		if w.Code != 401 || !strings.Contains(w.Body.String(), c.msg) || seen != nil {
			t.Errorf("%s: %d %s (next=%v)", name, w.Code, w.Body.String(), seen != nil)
		}
	}
	w := do("Bearer " + good)
	if w.Code != 200 || seen == nil || seen.Address != "0xabc" || seen.Role != "holder" || seen.DID != "did:vnu:0xabc" {
		t.Errorf("token dung: %d claims=%+v", w.Code, seen)
	}
	if w := do("Bearer   " + good + "  "); w.Code != 200 {
		t.Errorf("khoang trang thua quanh token: %d", w.Code)
	}
}

// Đổi khoá: phiên gắn với khoá lúc đăng nhập. Khoá hiện hành trong chỉ mục khác đi thì phiên cũ hết hiệu lực.
func TestRequireAuth_SessionKey(t *testing.T) {
	k0, k1 := "0x"+strings.Repeat("11", 32), "0x"+strings.Repeat("22", 32)
	addr := auth.DeriveAddress(k0)
	tok := func(pub string) string {
		s, err := auth.Sign(secret, time.Hour, addr, "did:vnu:"+addr, "holder", pub)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for name, c := range map[string]struct {
		token, current string
		err            error
		want           int
	}{
		"khoá chưa đổi":                            {tok(k0), k0, nil, 200},
		"chỉ mục ghi hoa/thường khác nhau":         {tok(k0), strings.ToUpper(k0[2:]), nil, 200},
		"đã đổi khoá, phiên mở bằng khoá cũ":       {tok(k0), k1, nil, 401},
		"đã đổi khoá, phiên mở bằng khoá mới":      {tok(k1), k1, nil, 200},
		"token cũ không có kf, chưa từng đổi khoá": {tok(""), k0, nil, 200},
		"token cũ không có kf, tài khoản đã đổi":   {tok(""), k1, nil, 401},
		"chưa có tài khoản: để handler tự trả lỗi": {tok(k0), "", nil, 200},
		"không đọc được chỉ mục":                   {tok(k0), "", httpx.Upstream("x"), 502},
	} {
		h := RequireAuth(secret, func(_ context.Context, a string) (string, error) {
			if a != addr {
				t.Errorf("%s: hỏi địa chỉ %s", name, a)
			}
			return c.current, c.err
		}, func(w http.ResponseWriter, _ *http.Request) error { w.WriteHeader(200); return nil })
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+c.token)
		if w := serve(h, r); w.Code != c.want {
			t.Errorf("%s: %d %s, mong %d", name, w.Code, w.Body.String(), c.want)
		}
	}
}

func TestCORS(t *testing.T) {
	var nextCalls int
	h := CORS([]string{"http://localhost:5173", "https://app.example"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalls++
		w.WriteHeader(200)
	}))
	do := func(method, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/", nil)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := do("GET", "https://app.example")
	if w.Header().Get("Access-Control-Allow-Origin") != "https://app.example" || w.Header().Get("Vary") != "Origin" ||
		w.Header().Get("Access-Control-Allow-Credentials") != "true" ||
		!strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "Authorization") ||
		w.Code != 200 || nextCalls != 1 {
		t.Errorf("origin hop le: %v code=%d", w.Header(), w.Code)
	}
	// origin la: khong co tieu de CORS (khong phan chieu origin, khong "*")
	for _, bad := range []string{"https://evil.example", "http://localhost:5173.evil.example", "null", "HTTPS://APP.EXAMPLE", ""} {
		w := do("GET", bad)
		if w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("origin %q khong duoc cap CORS: %v", bad, w.Header())
		}
	}
	// preflight: 204, khong chuyen tiep
	nextCalls = 0
	w = do("OPTIONS", "http://localhost:5173")
	if w.Code != 204 || nextCalls != 0 || w.Header().Get("Access-Control-Allow-Methods") == "" {
		t.Errorf("preflight: %d next=%d %v", w.Code, nextCalls, w.Header())
	}
	w = do("OPTIONS", "https://evil.example")
	if w.Code != 204 || nextCalls != 0 || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("preflight origin la: %d %v", w.Code, w.Header())
	}
}

func TestSecurityHeadersAndRateLimiter(t *testing.T) {
	w := httptest.NewRecorder()
	SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })).
		ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	for k, v := range map[string]string{
		"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
	} {
		if w.Header().Get(k) != v {
			t.Errorf("%s = %q", k, w.Header().Get(k))
		}
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") ||
		!strings.Contains(w.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Errorf("thieu CSP/HSTS: %v", w.Header())
	}

	// burst 2, nap 1 request/phut: yeu cau thu 3 cua cung IP bi 429; IP khac khong bi anh huong
	rl := NewRateLimiter(1, 2)
	h := rl.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	do := func(addr string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = addr
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	codes := []int{do("10.0.0.1:1").Code, do("10.0.0.1:2").Code, do("10.0.0.1:3").Code, do("10.0.0.2:1").Code}
	if codes[0] != 200 || codes[1] != 200 || codes[2] != 429 || codes[3] != 200 {
		t.Errorf("ma tra ve %v, mong [200 200 429 200]", codes)
	}
	if w := do("10.0.0.1:4"); !strings.Contains(w.Body.String(), "Quá nhiều yêu cầu") {
		t.Errorf("thong diep 429: %s", w.Body.String())
	}
	// khong tin X-Forwarded-For khi TrustProxyHops = 0: gia IP khong ne duoc han muc
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:9"
	r.Header.Set("X-Forwarded-For", "9.9.9.9")
	wr := httptest.NewRecorder()
	h.ServeHTTP(wr, r)
	if wr.Code != 429 {
		t.Errorf("X-Forwarded-For gia ne duoc han muc: %d", wr.Code)
	}
}
