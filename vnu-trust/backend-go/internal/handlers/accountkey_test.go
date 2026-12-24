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

// identityKeyView: get_identity (JSON that cua nguoi hoc trong v3-chain) voi auth_key thay bang authKey.
// Doi ky vong (v3): khoa hien hanh lay tu get_identity, cung dem voi resolveRole va /auth/me, thay vi
// key_history::get_current_key rieng (THIET-KE-V3 muc 3.4, 4.3).
func identityKeyView(t *testing.T, authKey string) viewFn {
	_, body := fxV3(t, "v3-chain/view-get_identity-nguoi-hoc.json")(nil)
	rec := map[string]any{}
	for k, v := range body.([]any)[0].(map[string]any) {
		rec[k] = v
	}
	rec["auth_key"] = authKey
	return fixed(200, []any{rec})
}

func missingModule() viewFn {
	return fixed(400, map[string]any{"message": `Module ModuleId { address: 9ef9, name: Identifier("key_history") } can't be found`})
}

func TestConfirmLoginKey(t *testing.T) {
	boom := fixed(500, "x")
	cases := []struct {
		name     string
		view     func(t *testing.T) viewFn
		pub      string
		wantCode int
		want     string
	}{
		{"khoá đã ghi danh là khoá hiện hành", func(t *testing.T) viewFn { return identityKeyView(t, auth.DeriveAddress(keyOld)) }, keyOld, 0, ""},
		{"khoá cũ sau khi đổi, chỉ mục chưa cập nhật", func(t *testing.T) viewFn { return identityKeyView(t, auth.DeriveAddress(keyNew)) }, keyOld, 401, "đã được thay"},
		{"khoá lạ", func(t *testing.T) viewFn { return identityKeyView(t, auth.DeriveAddress(keyOld)) }, keyNew, 401, "đã được thay"},
		// Doi ky vong (145.78 muc 5, dac ta moi): khong xac nhan duoc khoa voi chuoi => tu choi 502, KE CA khoa da ghi danh
		// (ca cu cho vao, khoa hanh vi "mo phien khi chuoi im lang").
		{"chuỗi im lặng, khoá đã ghi danh", func(*testing.T) viewFn { return boom }, keyOld, 502, "Không đọc được"},
		// Doi ky vong: thong diep la thong diep cua get_identity khong doc duoc (nguon doc duy nhat), van 502.
		{"chuỗi im lặng, khoá chưa xác nhận", func(*testing.T) viewFn { return boom }, keyNew, 502, "Không đọc được quyền trên chuỗi"},
		// auth_key khong du 66 ky tu (fullnode tra "0x"): khong doan, 502 voi khoa chua xac nhan.
		{"auth_key rỗng, khoá chưa xác nhận", func(t *testing.T) viewFn { return identityKeyView(t, "0x") }, keyNew, 502, "Không đọc được khoá của tài khoản"},
		{"auth_key rỗng, khoá đã ghi danh", func(t *testing.T) viewFn { return identityKeyView(t, "0x") }, keyOld, 502, "Không đọc được khoá của tài khoản"}, // 145.78 muc 5
		// Doi ky vong (THIET-KE-V3 muc 1): khong con duong roi ve khi thieu module (isFunctionMissing da go); fullnode
		// bao thieu ham = loi doc => khoa da ghi danh van vao, khoa khac => 502 chu KHONG phai 401 "Chu ky khong hop le".
		{"gói thiếu hàm, khoá đã ghi danh", func(*testing.T) viewFn { return missingModule() }, keyOld, 502, "Không đọc được quyền trên chuỗi"}, // 145.78 muc 5
		{"gói thiếu hàm, khoá khác", func(*testing.T) viewFn { return missingModule() }, keyNew, 502, "Không đọc được quyền trên chuỗi"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := newChainAPI(t, map[string]viewFn{"get_identity": c.view(t)})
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
		// Doi ky vong (v3): khong con "goi chua co module => khong loi"; thieu ham la loi doc => 502 (err != nil), ok=false.
		"gói thiếu hàm": {missingModule(), false, true},
		"chuỗi im lặng": {fixed(500, "x"), false, true},
	} {
		a, _ := newChainAPI(t, map[string]viewFn{"get_current_key": c.view})
		if ok, err := a.isKeyOfAddress(ctx(), addrOld, keyNew); ok != c.ok || (err != nil) != c.err {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
}

// Dac ta doi (145.65, bao mat): moi lan dang nhap doc get_identity TUOI (bo dem khi doc) vi rotate_key gui thang
// fullnode khong xoa dem 5 s; doc qua dem thi khoa cu van vao duoc, khoa moi bi tu choi. Ket qua ghi lai vao dem
// nen resolveRole (va /auth/me) ngay sau KHONG ton them. => moi lan dang nhap dung 1 get_identity, khong hon
// (truoc day: 10 lan dang nhap = 1 loi goi). Van khong con hoi get_current_key / get_root_admin / is_active_*.
func TestLoginChainCallsDoNotGrow(t *testing.T) {
	run := func(identityRel, role string) *fakeFullnode {
		a, f := newChainAPI(t, map[string]viewFn{"get_identity": func(args []any) (int, any) {
			_, body := fxV3(t, identityRel)(args)
			rec := map[string]any{}
			for k, v := range body.([]any)[0].(map[string]any) {
				rec[k] = v
			}
			rec["auth_key"] = addrOld
			return 200, []any{rec}
		}})
		for range 10 {
			e := &db.Entity{Address: addrOld, PublicKeyHex: keyOld, Role: role}
			before := f.count("get_identity")
			if err := a.confirmLoginKey(ctx(), e, keyOld); err != nil {
				t.Fatal(err)
			}
			if d := f.count("get_identity") - before; d != 1 {
				t.Fatalf("confirmLoginKey: %d get_identity, mong dung 1 (doc tuoi)", d)
			}
			a.resolveRole(ctx(), e)
			if d := f.count("get_identity") - before; d != 1 {
				t.Fatalf("resolveRole sau dang nhap phai dung lai dem (0 them): tong %d", d)
			}
		}
		return f
	}
	for role, rel := range map[string]string{"holder": "v3-chain/view-get_identity-nguoi-hoc.json", "admin": "v3-chain/view-get_identity-admin-active.json"} {
		f := run(rel, role)
		if f.count("get_identity") != 10 {
			t.Errorf("10 lần đăng nhập (%s): %v, mong đúng 10 get_identity (mỗi lần 1, đọc tươi)", role, f.calls)
		}
		for _, old := range []string{"get_current_key", "get_root_admin", "is_active_admin", "is_active_issuer", "get_role", "get_info"} {
			if f.count(old) != 0 {
				t.Errorf("%s: không còn gọi %s: %v", role, old, f.calls)
			}
		}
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
		"khoá hiện hành": {identityKeyView(t, auth.DeriveAddress(keyOld)), ""},
		"đã đổi khoá":    {identityKeyView(t, auth.DeriveAddress(keyNew)), "đã đổi khoá"},
		"chuỗi im lặng":  {fixed(500, "x"), "Không đọc được khoá"},
		// Doi ky vong (v3): thieu ham khong con duoc coi la "chua co module => bo qua"; chua kiem duoc => bao.
		"gói thiếu hàm": {missingModule(), "Không đọc được khoá"},
		"auth_key rỗng": {identityKeyView(t, "0x"), "Không đọc được khoá"},
	} {
		a, _ := newChainAPI(t, map[string]viewFn{"get_identity": c.view})
		if got := a.holderKeyProblem(ctx(), e); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}
