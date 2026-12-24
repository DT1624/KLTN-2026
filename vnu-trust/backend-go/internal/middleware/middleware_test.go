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
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

const secret = "0123456789abcdef0123456789abcdef"

// node: fullnode gia theo JSON THAT (tests/fixtures/v3-chain). Doc quyen bang get_identity (1 loi goi,
// dem 5 s dung chung trong chain), root bang get_root_admin, hoi dong bang 0x1::multisig_account::owners.
// Dac ta: THIET-KE-V3 muc 4.3 (get_identity + dem dung chung), p2-ban-do-go (kind "council" doc tu chuoi).
// mode: "ok" | "error" (view abort 400, khong bi thu lai).
type node struct {
	mu     sync.Mutex
	calls  map[string]int
	ident  map[string]string // dia chi (64 hex) -> than JSON cua get_identity
	root   string
	owners []string
	mode   string
}

func fxIdentity(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile("../../../tests/fixtures/v3-chain/" + rel)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Response json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return string(f.Response)
}

// Dia chi trong fixture get_identity (chep tu truong request.arguments cua tung tep).
const (
	addrAdmin    = "0xcae69bb4265075ea0c6f33ebaa51ccfc121d5048a117dc3f6f3a2559221395f6" // admin-active
	addrAdminSus = "0x4231e3f5c507f6c8b4a927b12d8bec8ba2fe46dd570986c130406597fecd8d79" // admin-suspended
	addrIssuer   = "0xefc9c394d9c94ffe99c83be72f1a477ded06797a41c0c0d3fdcb7ebaa18d53c3" // issuer-active
	addrHolder   = "0x18ddb510f7199de2230b507c64a8fdd11822ba090332e7b0a294e9489f71f4ba" // nguoi-hoc
	addrRoot     = "0x4a9f91b05d253b59755f6a38a75f35f1e8d0d624b25746a9747fffcc55812265" // root (la, khong co DID)
	addrOwner    = "0xc3096fd0dfcf10f3479cbd4f77da92ff4a178667ae7737fb94841d196e6fe3dd" // chu so huu hoi dong
	addrMulti    = "0x6049f76df9ef88704c260ccc282a1e09ce1f0972a3993df2d016d5489e7e3387" // tai khoan multisig
)

func newNode(t *testing.T) (*node, *chain.Client) {
	t.Helper()
	n := &node{calls: map[string]int{}, mode: "ok", root: addrMulti, owners: []string{addrOwner}, ident: map[string]string{
		addrAdmin:    fxIdentity(t, "view-get_identity-admin-active.json"),
		addrAdminSus: fxIdentity(t, "view-get_identity-admin-suspended.json"),
		addrIssuer:   fxIdentity(t, "view-get_identity-issuer-active.json"),
		addrHolder:   fxIdentity(t, "view-get_identity-nguoi-hoc.json"),
		addrRoot:     fxIdentity(t, "view-get_identity-root.json"),
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Function  string `json:"function"`
			Arguments []any  `json:"arguments"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		parts := strings.Split(req.Function, "::")
		key := strings.Join(parts[len(parts)-2:], "::")
		n.mu.Lock()
		defer n.mu.Unlock()
		n.calls[key]++
		if n.mode == "error" {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"message":"abort"}`))
			return
		}
		switch key {
		case "verifier_view::get_identity":
			a, _ := req.Arguments[0].(string)
			if body, ok := n.ident[a]; ok {
				_, _ = w.Write([]byte(body))
				return
			}
			_, _ = w.Write([]byte(fxIdentityStrange))
		case "authority::get_root_admin":
			_, _ = w.Write([]byte(`["` + n.root + `"]`))
		case "multisig_account::owners":
			b, _ := json.Marshal([][]string{n.owners})
			_, _ = w.Write(b)
		default:
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"message":"could not find entry function by ` + req.Function + `"}`))
		}
	}))
	t.Cleanup(srv.Close)
	cc := chain.New(&config.Config{
		ContractAddress: "0x" + strings.Repeat("a", 64), ChainFullnode: srv.URL, VerifyOnChain: true,
	})
	return n, cc
}

// Dia chi khong co tren chuoi: get_identity van tra mot struct, moi co hieu bang false.
const fxIdentityStrange = `[{"admin_active":false,"admin_status":0,"auth_key":"0x0","can_delegate":false,"did_active":false,"did_status":0,"did_string":"0x","expires_at":"0","has_did":false,"is_root":false,"issuer_active":false,"issuer_status":0,"key_state":0,"parent":"0x0","public_key":"0x","vc_type_mask":"0"}]`

func (n *node) count(key string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.calls[key]
}

func (n *node) total() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	t := 0
	for _, v := range n.calls {
		t += v
	}
	return t
}

func (n *node) setMode(m string) { n.mu.Lock(); n.mode = m; n.mu.Unlock() }

func ok200(w http.ResponseWriter, _ *http.Request) error { w.WriteHeader(200); return nil }

func serve(h httpx.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func withClaims(r *http.Request, addr, role string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), claimsKey, &auth.Claims{Address: addr, Role: role}))
}

// Quyen on-chain: MOT nguon dem (get_identity 5 s trong chain) cho moi kind; loi khong duoc dem.
func TestHasOnChainRole(t *testing.T) {
	ctx := context.Background()
	const gi = "verifier_view::get_identity"

	t.Run("admin: get_identity 1 lan, goi lai trong TTL khong tang", func(t *testing.T) {
		n, cc := newNode(t)
		for i := 0; i < 3; i++ {
			got, err := hasOnChainRole(ctx, cc, KindAdmin, addrAdmin)
			if err != nil || !got {
				t.Fatalf("lan %d: got=%v err=%v", i, got, err)
			}
		}
		if n.count(gi) != 1 || n.total() != 1 {
			t.Fatalf("mong dung 1 loi goi get_identity, co %d (tong %d)", n.count(gi), n.total())
		}
	})
	t.Run("admin dung chung dem voi issuer cung dia chi (1 loi goi cho 2 kind)", func(t *testing.T) {
		n, cc := newNode(t)
		if a, _ := hasOnChainRole(ctx, cc, KindAdmin, addrAdmin); !a {
			t.Fatal("admin-active phai co quyen admin")
		}
		if i, err := hasOnChainRole(ctx, cc, KindIssuer, addrAdmin); err != nil || i {
			t.Fatalf("admin khong phai issuer: %v %v", i, err)
		}
		if n.total() != 1 {
			t.Fatalf("mong 1 loi goi, co %d", n.total())
		}
	})
	t.Run("kind theo get_identity: admin / issuer / staff / holder", func(t *testing.T) {
		_, cc := newNode(t)
		type c struct {
			kind, addr string
			want       bool
		}
		for _, x := range []c{
			{KindAdmin, addrAdmin, true}, {KindAdmin, addrIssuer, false}, {KindAdmin, addrHolder, false},
			{KindIssuer, addrIssuer, true}, {KindIssuer, addrAdmin, false},
			{KindStaff, addrAdmin, true}, {KindStaff, addrIssuer, false}, {KindStaff, addrHolder, false},
			// admin dang tam ngung (admin_status 3, admin_active false) khong co quyen
			{KindAdmin, addrAdminSus, false}, {KindStaff, addrAdminSus, false},
		} {
			got, err := hasOnChainRole(ctx, cc, x.kind, x.addr)
			if err != nil || got != x.want {
				t.Errorf("%s %s: got=%v err=%v, mong %v", x.kind, x.addr[:10], got, err, x.want)
			}
		}
	})
	t.Run("council: root = owners(multisig), doc tu chuoi, khong tu entities.role", func(t *testing.T) {
		n, cc := newNode(t)
		if got, err := hasOnChainRole(ctx, cc, KindCouncil, addrOwner); err != nil || !got {
			t.Fatalf("chu so huu hoi dong: got=%v err=%v", got, err)
		}
		// admin dang hoat dong nhung KHONG thuoc owners => khong phai hoi dong
		if got, err := hasOnChainRole(ctx, cc, KindCouncil, addrAdmin); err != nil || got {
			t.Fatalf("admin khong thuoc owners: got=%v err=%v", got, err)
		}
		if n.count("multisig_account::owners") != 1 {
			t.Fatalf("owners dem 5 s: mong 1 loi goi, co %d", n.count("multisig_account::owners"))
		}
		// dia chi viet hoa / bo so 0 dau van khop
		if got, err := hasOnChainRole(ctx, cc, KindCouncil, strings.ToUpper(addrOwner[2:])); err != nil || !got {
			t.Fatalf("chuan hoa dia chi: got=%v err=%v", got, err)
		}
	})
	t.Run("council: root con la vi don thi chinh root, khong doc owners", func(t *testing.T) {
		n, cc := newNode(t)
		n.root = addrRoot
		if got, err := hasOnChainRole(ctx, cc, KindCouncil, addrRoot); err != nil || !got {
			t.Fatalf("root vi don: got=%v err=%v", got, err)
		}
		if n.count("multisig_account::owners") != 0 {
			t.Fatal("root la vi don: khong can doc owners")
		}
	})
	t.Run("staff = admin hoat dong HOAC thanh vien hoi dong", func(t *testing.T) {
		_, cc := newNode(t)
		if got, err := hasOnChainRole(ctx, cc, KindStaff, addrOwner); err != nil || !got {
			t.Fatalf("thanh vien hoi dong la staff: got=%v err=%v", got, err)
		}
	})
	t.Run("loi KHONG duoc dem: tra 502 roi hoi lai chuoi", func(t *testing.T) {
		n, cc := newNode(t)
		n.setMode("error")
		addr := addrAdmin
		for i := 0; i < 2; i++ {
			got, err := hasOnChainRole(ctx, cc, KindAdmin, addr)
			var he *httpx.Error
			if !errors.As(err, &he) || he.Status != 502 || !strings.Contains(he.Message, "Không đọc được quyền trên chuỗi") || got {
				t.Fatalf("lan %d: got=%v err=%v", i, got, err)
			}
		}
		if n.count(gi) != 2 {
			t.Fatalf("loi bi dem: mong 2 lan goi, co %d", n.count(gi))
		}
		n.setMode("ok")
		if got, err := hasOnChainRole(ctx, cc, KindAdmin, addr); err != nil || !got {
			t.Fatalf("sau phuc hoi: got=%v err=%v", got, err)
		}
		if n.count(gi) != 3 {
			t.Fatalf("mong 3 lan goi, co %d", n.count(gi))
		}
	})
	t.Run("council: khong doc duoc owners => 502, khong coi la khong co quyen", func(t *testing.T) {
		n, cc := newNode(t)
		n.setMode("error")
		_, err := hasOnChainRole(ctx, cc, KindCouncil, addrOwner)
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != 502 {
			t.Fatalf("err=%v", err)
		}
	})
}

func TestRequireOnChainRole(t *testing.T) {
	req := func() *http.Request { return httptest.NewRequest("GET", "/", nil) }

	t.Run("khong claims => 401", func(t *testing.T) {
		_, cc := newNode(t)
		w := serve(RequireOnChainRole(cc, KindAdmin, ok200), req())
		if w.Code != 401 {
			t.Fatalf("code %d", w.Code)
		}
	})
	t.Run("JWT noi admin nhung chuoi noi khong => 403 (khong tin JWT)", func(t *testing.T) {
		_, cc := newNode(t)
		w := serve(RequireOnChainRole(cc, KindAdmin, ok200), withClaims(req(), addrHolder, "admin"))
		if w.Code != 403 || !strings.Contains(w.Body.String(), "không phải admin đang hoạt động trên chuỗi") {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
	t.Run("admin tam ngung => 403", func(t *testing.T) {
		_, cc := newNode(t)
		w := serve(RequireOnChainRole(cc, KindAdmin, ok200), withClaims(req(), addrAdminSus, "admin"))
		if w.Code != 403 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
	t.Run("issuer khong co quyen => 403 thong diep issuer", func(t *testing.T) {
		_, cc := newNode(t)
		w := serve(RequireOnChainRole(cc, KindIssuer, ok200), withClaims(req(), addrAdmin, "issuer"))
		if w.Code != 403 || !strings.Contains(w.Body.String(), "chưa được cấp quyền issuer") {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
	t.Run("council: admin thuong => 403 thong diep hoi dong; owner => qua", func(t *testing.T) {
		_, cc := newNode(t)
		w := serve(RequireOnChainRole(cc, KindCouncil, ok200), withClaims(req(), addrAdmin, "admin"))
		if w.Code != 403 || !strings.Contains(w.Body.String(), "Chỉ thành viên hội đồng") {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		w = serve(RequireOnChainRole(cc, KindCouncil, ok200), withClaims(req(), addrOwner, ""))
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
	t.Run("staff: holder => 403 thong diep staff", func(t *testing.T) {
		_, cc := newNode(t)
		w := serve(RequireOnChainRole(cc, KindStaff, ok200), withClaims(req(), addrHolder, ""))
		if w.Code != 403 || !strings.Contains(w.Body.String(), "không phải admin đang hoạt động hay thành viên hội đồng") {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
	t.Run("chuoi loi => 502, khong phai 403/200", func(t *testing.T) {
		n, cc := newNode(t)
		n.setMode("error")
		w := serve(RequireOnChainRole(cc, KindAdmin, ok200), withClaims(req(), addrAdmin, "admin"))
		if w.Code != 502 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
	t.Run("co quyen => goi next", func(t *testing.T) {
		_, cc := newNode(t)
		w := serve(RequireOnChainRole(cc, KindAdmin, ok200), withClaims(req(), addrAdmin, ""))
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
	// Moi phuong thuc dang co trong bang tuyen phai duoc cap cho giao dien khac ten mien. 24/12/2026: PUT /api/issuer/majors thieu
	// trong danh sach nen luu danh muc nganh hong tren production ma moi bo kiem cung nguon van xanh.
	src, err := os.ReadFile("../handlers/router.go")
	if err != nil {
		t.Fatal(err)
	}
	granted := map[string]bool{}
	for _, m := range strings.Split(w.Header().Get("Access-Control-Allow-Methods"), ",") {
		granted[strings.TrimSpace(m)] = true
	}
	used := map[string]bool{}
	for _, m := range regexp.MustCompile(`"([A-Z]+) (?:/|"\+)`).FindAllStringSubmatch(string(src), -1) {
		used[m[1]] = true
	}
	if !used["GET"] || !used["POST"] || !used["PUT"] || !used["DELETE"] {
		t.Fatalf("khong doc duoc bang tuyen: %v", used)
	}
	for m := range used {
		if !granted[m] {
			t.Errorf("router co tuyen %s nhung CORS khong cho phep", m)
		}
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
