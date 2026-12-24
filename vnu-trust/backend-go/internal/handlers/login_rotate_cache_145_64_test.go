package handlers

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/services"
)

// TASK 145.64 (chan doan 145.62): confirmLoginKey doc get_identity QUA DEM 5 s; giao dich rotate_key gui thang
// fullnode nen khong xoa dem. Dang nhap bang khoa moi ngay sau mot yeu cau co xac thuc (lam am dem) bi 401
// "Khoa nay da duoc thay". Dac ta: chuoi la nguon su that cho khoa hien hanh (THIET-KE-V3 muc 3.4;
// accountkey.go: "CHI khoa hien hanh duoc vao").

type rotKey struct {
	pub  string
	priv ed25519.PrivateKey
}

func newRotKey() rotKey {
	p, k, _ := ed25519.GenerateKey(rand.Reader)
	return rotKey{"0x" + hex.EncodeToString(p), k}
}

// rotEnv: tai khoan dang nhap bang khoa cu, chuoi gia CO TRANG THAI (auth_key doi duoc), dem da am.
func rotEnv(t *testing.T) (e *env, addr string, oldK rotKey, cur *atomicString) {
	oldK = newRotKey()
	addr = auth.DeriveAddress(oldK.pub)
	cur = &atomicString{}
	cur.Store(addr) // khoa hien hanh = khoa suy ra dia chi
	_, holder := fxV3(t, "v3-chain/view-get_identity-nguoi-hoc.json")(nil)
	e = newEnv(t, v3Pkg, map[string]viewFn{"get_identity": func(args []any) (int, any) {
		rec := map[string]any{}
		for k, v := range holder.([]any)[0].(map[string]any) {
			rec[k] = v
		}
		rec["auth_key"] = cur.Load()
		return 200, []any{rec}
	}})
	if _, err := e.st.RegisterEntity(ctx(), services.RegisterEntityInput{Address: addr, PublicKeyHex: oldK.pub,
		DID: "did:vnu:" + addr, Role: "holder", Label: "doi khoa"}); err != nil {
		t.Fatal(err)
	}
	if tok := rotLogin(t, e, addr, oldK, 200, ""); tok == "" {
		t.Fatal("khong co token dang nhap dau")
	} else {
		e.token[addr] = tok
	}
	e.want(200, "", "GET", "/api/auth/me", addr, "") // yeu cau co xac thuc: lam am dem get_identity
	return
}

func rotLogin(t *testing.T, e *env, addr string, k rotKey, wantCode int, wantSub string) string {
	t.Helper()
	var ch struct{ Nonce, Message string }
	_ = json.Unmarshal(e.want(200, "", "POST", "/api/auth/challenge", "", `{"address":"`+addr+`"}`), &ch)
	sig := "0x" + hex.EncodeToString(ed25519.Sign(k.priv, []byte(ch.Message)))
	body := `{"address":"` + addr + `","nonce":"` + ch.Nonce + `","signature":"` + sig + `","publicKeyHex":"` + k.pub + `"}`
	code, msg, data := e.do("POST", "/api/auth/verify", "", body)
	if code != wantCode || !strings.Contains(msg, wantSub) {
		t.Fatalf("verify: %d %q, mong %d chua %q", code, msg, wantCode, wantSub)
	}
	var out struct{ Token string }
	_ = json.Unmarshal(data, &out)
	return out.Token
}

// Doi khoa xong, NGAY LAP TUC dang nhap bang khoa moi phai duoc (chuoi da noi khoa moi la khoa hien hanh).
func TestLoginNewKeyImmediatelyAfterRotateIgnoresWarmCache(t *testing.T) {
	e, addr, _, cur := rotEnv(t)
	newK := newRotKey()
	cur.Store(auth.DeriveAddress(newK.pub)) // rotate_key da duoc chap nhan tren chuoi gia
	if tok := rotLogin(t, e, addr, newK, 200, ""); tok == "" {
		t.Fatal("dang nhap khoa moi khong co token")
	}
	en, err := e.st.EntityByAddress(ctx(), addr)
	if err != nil || en == nil || !strings.EqualFold(en.PublicKeyHex, newK.pub) {
		t.Errorf("chi muc phai cap nhat sang khoa moi, co %+v (%v)", en, err)
	}
}

// Giu: sau khi doi, khoa CU ky dung challenge van bi tu choi (chi khoa hien hanh duoc vao), ke ca khi dem con am.
func TestLoginOldKeyAfterRotateStillRejected(t *testing.T) {
	e, addr, oldK, cur := rotEnv(t)
	cur.Store(auth.DeriveAddress(newRotKey().pub))
	rotLogin(t, e, addr, oldK, 401, "Khoá này đã được thay")
}

// Giu: khoa la ky dung challenge bi 401, va viec do chi ton toi da 1 loi goi get_identity them.
func TestLoginUnknownKeyRejectedWithAtMostOneExtraRead(t *testing.T) {
	e, addr, _, _ := rotEnv(t)
	before := e.f.count("get_identity")
	rotLogin(t, e, addr, newRotKey(), 401, "Khoá này đã được thay")
	if d := e.f.count("get_identity") - before; d > 1 {
		t.Errorf("khoa la: %d loi goi get_identity them, mong <= 1", d)
	}
}
