package handlers

import (
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
)

// Store = nil: nhánh nào GHI CSDL sẽ panic, nên các ca dưới cũng khẳng định "không ghi". Nhánh ghi (khoá mới
// được chuỗi xác nhận) kiểm ở tests/api/key-rotation.mjs.

var (
	keyOld  = "0x" + strings.Repeat("11", 32)
	keyNew  = "0x" + strings.Repeat("22", 32)
	addrOld = auth.DeriveAddress(keyOld)
)

func currentKeyView(authKey string) viewFn { return fixed(200, []any{1, "0x", authKey}) }

func missingModule() viewFn {
	return fixed(400, map[string]any{"message": `Module ModuleId { address: 9ef9, name: Identifier("key_history") } can't be found`})
}

func TestConfirmLoginKey(t *testing.T) {
	boom := fixed(500, "x")
	cases := []struct {
		name     string
		view     viewFn
		pub      string
		wantCode int
		want     string
	}{
		{"khoá đã ghi danh là khoá hiện hành", currentKeyView(auth.DeriveAddress(keyOld)), keyOld, 0, ""},
		{"khoá cũ sau khi đổi, chỉ mục chưa cập nhật", currentKeyView(auth.DeriveAddress(keyNew)), keyOld, 401, "đã được thay"},
		{"khoá lạ", currentKeyView(auth.DeriveAddress(keyOld)), keyNew, 401, "đã được thay"},
		{"chuỗi im lặng, khoá đã ghi danh", boom, keyOld, 0, ""},
		{"chuỗi im lặng, khoá chưa xác nhận", boom, keyNew, 502, "Không đọc được khoá"},
		{"gói chưa có module, khoá đã ghi danh", missingModule(), keyOld, 0, ""},
		{"gói chưa có module, khoá khác", missingModule(), keyNew, 401, "Chữ ký không hợp lệ"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := newChainAPI(t, map[string]viewFn{"get_current_key": c.view})
			err := a.confirmLoginKey(ctx(), &db.Entity{Address: addrOld, PublicKeyHex: keyOld}, c.pub)
			if c.wantCode == 0 {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			mustErr(t, err, c.wantCode, c.want)
		})
	}
}

func TestIsKeyOfAddress(t *testing.T) {
	// Khoá suy ra đúng địa chỉ: không hỏi chuỗi (ghi danh thường ngày không tốn thêm lời gọi).
	a, f := newChainAPI(t, nil)
	if ok, err := a.isKeyOfAddress(ctx(), addrOld, keyOld); !ok || err != nil || len(f.calls) != 0 {
		t.Fatalf("%v %v, lời gọi %v", ok, err, f.calls)
	}
	for name, c := range map[string]struct {
		view viewFn
		ok   bool
		err  bool
	}{
		"khoá mới theo chuỗi": {currentKeyView(auth.DeriveAddress(keyNew)), true, false},
		"khoá người khác":     {currentKeyView(addrOld), false, false},
		"gói chưa có module":  {missingModule(), false, false},
		"chuỗi im lặng":       {fixed(500, "x"), false, true},
	} {
		a, _ := newChainAPI(t, map[string]viewFn{"get_current_key": c.view})
		if ok, err := a.isKeyOfAddress(ctx(), addrOld, keyNew); ok != c.ok || (err != nil) != c.err {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
}

// Đăng nhập trước đây hỏi chuỗi 3 lần (root, admin, issuer). Thêm phép hỏi khoá thì tổng không được tăng.
func TestLoginChainCallsDoNotGrow(t *testing.T) {
	no := fixed(200, []any{false})
	run := func(key, admin viewFn, role string) *fakeFullnode {
		a, f := newChainAPI(t, map[string]viewFn{"get_current_key": key,
			"get_root_admin": fixed(200, []any{"0xb2"}), "is_active_admin": admin, "is_active_issuer": no})
		for range 10 {
			e := &db.Entity{Address: addrOld, PublicKeyHex: keyOld, Role: role}
			if err := a.confirmLoginKey(ctx(), e, keyOld); err != nil {
				t.Fatal(err)
			}
			a.resolveRole(ctx(), e)
		}
		return f
	}
	f := run(currentKeyView(addrOld), no, "holder")
	if f.count("get_root_admin") != 0 || f.count("get_current_key") != 10 || f.count("is_active_admin") != 10 || f.count("is_active_issuer") != 10 {
		t.Errorf("10 lần đăng nhập của người học: %v (mong 30 lời gọi như trước, không hỏi root)", f.calls)
	}
	f = run(currentKeyView(addrOld), fixed(200, []any{true}), "admin")
	if f.count("get_root_admin") != 10 || f.count("is_active_issuer") != 0 || f.count("get_current_key") != 10 {
		t.Errorf("10 lần đăng nhập của quản trị viên: %v (mong 30 lời gọi)", f.calls)
	}
	if f := run(missingModule(), no, "holder"); f.count("get_current_key") != 1 {
		t.Errorf("gói chưa có module: hỏi %d lần, mong 1", f.count("get_current_key"))
	}
}

func TestIssuerKeysAt(t *testing.T) {
	e := &db.Entity{Address: addrOld, PublicKeyHex: keyNew}
	k3 := "0x" + strings.Repeat("33", 32)
	hist := []chain.KeyPeriod{{PublicKey: keyOld, From: 0, To: 100, Exact: true}, {PublicKey: k3, From: 100, To: 200, Exact: true}, {PublicKey: keyNew, From: 200, To: 0, Exact: true}}
	for _, c := range []struct {
		at   int64
		want string
	}{{1, keyOld}, {100, keyOld + k3}, {150, k3}, {200, k3 + keyNew}, {900, keyNew}} {
		if got := strings.Join(issuerKeysAt(e, hist, "", c.at), ""); got != c.want {
			t.Errorf("lúc %d: %s", c.at, got)
		}
	}
	if got := issuerKeysAt(e, nil, "", 5); len(got) != 1 || got[0] != keyNew {
		t.Errorf("không có lịch sử: %v", got)
	}
	if issuerKeysAt(nil, hist, "", 5) != nil {
		t.Error("không có tài khoản thì không có khoá")
	}
	if rotatedKey(nil) || rotatedKey(&db.Entity{Address: addrOld, PublicKeyHex: keyOld}) || !rotatedKey(e) {
		t.Error("rotatedKey")
	}
}

// Hai nhánh cuối của key_history::check_key_at, cho tài khoản có lúc đổi khoá NGOÀI hệ thống.
func TestIssuerKeysAt_RotatedOutside(t *testing.T) {
	k3 := "0x" + strings.Repeat("33", 32)
	join := func(k []string) string { return strings.Join(k, "") }
	// Khoá gốc, đổi ngoài sang k3, đổi trong hệ thống về lại khoá gốc: khoá gốc cũng đã dùng trước mốc đầu tiên.
	e := &db.Entity{Address: addrOld, PublicKeyHex: keyNew}
	hist := []chain.KeyPeriod{{PublicKey: k3, From: 50, To: 100}, {PublicKey: keyOld, From: 100, To: 200, Exact: true}, {PublicKey: keyNew, From: 200, Exact: true}}
	for at, want := range map[int64]string{20: keyOld, 70: k3 + keyOld, 100: k3 + keyOld, 150: keyOld, 250: keyNew} {
		if got := join(issuerKeysAt(e, hist, "", at)); got != want {
			t.Errorf("khoá gốc, lúc %d: %s", at, got)
		}
	}
	// Sau lần ghi cuối lại đổi ngoài sang keyNew: chuỗi đang dùng keyNew, lịch sử chưa biết.
	hist = []chain.KeyPeriod{{PublicKey: keyOld, To: 100, Exact: true}, {PublicKey: k3, From: 100}}
	for at, want := range map[int64]string{50: keyOld, 100: keyOld + k3 + keyNew, 300: k3 + keyNew} {
		if got := join(issuerKeysAt(e, hist, auth.DeriveAddress(keyNew), at)); got != want {
			t.Errorf("khoá hiện hành chưa có trong lịch sử, lúc %d: %s", at, got)
		}
	}
	// Khoá trong chỉ mục không còn là khoá trên chuỗi: không được tính.
	if got := join(issuerKeysAt(e, hist, auth.DeriveAddress("0x"+strings.Repeat("44", 32)), 300)); got != k3 {
		t.Errorf("khoá chỉ mục đã bị thay: %s", got)
	}
}

func TestIssuerKeyHistory_CurrentKeyOnlyWhenNeeded(t *testing.T) {
	row := func(k, to string) map[string]any {
		return map[string]any{"public_key": k, "from": "0", "to": to, "exact": true}
	}
	hist := fixed(200, []any{[]any{row(keyOld, "100"), row(keyNew, "0")}})
	e := &db.Entity{Address: addrOld, PublicKeyHex: keyNew}
	a, f := newChainAPI(t, map[string]viewFn{"get_key_history": hist})
	if h, cur, err := a.issuerKeyHistory(ctx(), e); len(h) != 2 || cur != "" || err != nil || len(f.calls) != 1 {
		t.Errorf("khoá chỉ mục có trong lịch sử: %v %q %v, lời gọi %v", h, cur, err, f.calls)
	}
	e.PublicKeyHex = "0x" + strings.Repeat("33", 32)
	a, f = newChainAPI(t, map[string]viewFn{"get_key_history": hist, "get_current_key": currentKeyView(auth.DeriveAddress(e.PublicKeyHex))})
	if _, cur, err := a.issuerKeyHistory(ctx(), e); cur != auth.DeriveAddress(e.PublicKeyHex) || err != nil || len(f.calls) != 2 {
		t.Errorf("khoá chỉ mục chưa có trong lịch sử: %q %v, lời gọi %v", cur, err, f.calls)
	}
	a, _ = newChainAPI(t, map[string]viewFn{"get_key_history": hist, "get_current_key": fixed(500, "x")})
	if _, _, err := a.issuerKeyHistory(ctx(), e); err == nil {
		t.Error("không đọc được khoá hiện hành thì phải báo lỗi, không bỏ qua")
	}
}

// Văn bằng ký bằng khoá cũ chỉ đạt khi được neo lúc khoá đó còn dùng.
func TestBindingProblem_RotatedIssuer(t *testing.T) {
	f := newBP(t, nil)
	hist := []chain.KeyPeriod{{PublicKey: f.issuer.PublicKeyHex, From: 0, To: 100}, {PublicKey: keyNew, From: 100}}
	now := &db.Entity{Address: issuerA, PublicKeyHex: keyNew}
	if p := bindingProblem(f.doc, f.vc, issuerKeysAt(now, hist, "", 50), f.holder); p != "" {
		t.Errorf("neo trước khi đổi: %s", p)
	}
	if p := bindingProblem(f.doc, f.vc, issuerKeysAt(now, hist, "", 150), f.holder); !strings.Contains(p, "chữ ký của đơn vị cấp") {
		t.Errorf("khoá cũ ký, neo sau khi đổi: %q", p)
	}
}

func TestHolderKeyProblem(t *testing.T) {
	e := &db.Entity{Address: addrOld, PublicKeyHex: keyOld}
	for name, c := range map[string]struct {
		view viewFn
		want string
	}{
		"khoá hiện hành":     {currentKeyView(auth.DeriveAddress(keyOld)), ""},
		"đã đổi khoá":        {currentKeyView(auth.DeriveAddress(keyNew)), "đã đổi khoá"},
		"chuỗi im lặng":      {fixed(500, "x"), "Không đọc được khoá"},
		"gói chưa có module": {missingModule(), ""},
	} {
		a, _ := newChainAPI(t, map[string]viewFn{"get_current_key": c.view})
		if got := a.holderKeyProblem(ctx(), e); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}
