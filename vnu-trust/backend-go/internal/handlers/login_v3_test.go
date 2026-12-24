package handlers

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Dang nhap day du (challenge -> verify -> /auth/me) qua router + CSDL: chuoi chi bi hoi bang get_identity, MOT lan
// (dem 5 s dung chung: khoa hien hanh + vai tro), khong con get_current_key / get_root_admin / is_active_* / get_role.
// Dac ta: THIET-KE-V3 muc 3.4 (get_identity thay 9 loi goi) va 4.3.
// Doi (145.65, bao mat): dang nhap doc get_identity TUOI (khong tin dem, vi doi khoa khong xoa dem) va ghi lai dem,
// nen /auth/me ngay sau dung dem: tong = dung 1 get_identity cho dang nhap, 0 them cho 3 lan /auth/me.
func TestLoginAndMeUseOnlyGetIdentity(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pubHex := "0x" + hex.EncodeToString(pub)
	addr := auth.DeriveAddress(pubHex)
	_, holder := fxV3(t, "v3-chain/view-get_identity-nguoi-hoc.json")(nil)
	e := newEnv(t, v3Pkg, map[string]viewFn{"get_identity": func(args []any) (int, any) {
		rec := map[string]any{}
		for k, v := range holder.([]any)[0].(map[string]any) {
			rec[k] = v
		}
		rec["auth_key"] = args[0] // khoa hien hanh = khoa suy ra dia chi
		return 200, []any{rec}
	}})
	if _, err := e.st.RegisterEntity(ctx(), services.RegisterEntityInput{Address: addr, PublicKeyHex: pubHex, DID: "did:vnu:" + addr, Role: "holder", Label: "nguoi dung thu"}); err != nil {
		t.Fatal(err)
	}
	var ch struct{ Nonce, Message string }
	d := e.want(200, "", "POST", "/api/auth/challenge", "", `{"address":"`+addr+`"}`)
	_ = json.Unmarshal(d, &ch)
	sig := "0x" + hex.EncodeToString(ed25519.Sign(priv, []byte(ch.Message)))
	d = e.want(200, "", "POST", "/api/auth/verify", "", `{"address":"`+addr+`","nonce":"`+ch.Nonce+`","signature":"`+sig+`"}`)
	var login struct{ Token string }
	_ = json.Unmarshal(d, &login)
	if login.Token == "" {
		t.Fatalf("khong co token: %s", d)
	}
	e.token[addr] = login.Token
	if n := e.f.count("get_identity"); n != 1 {
		t.Errorf("sau dang nhap: get_identity %d lan, mong dung 1 (doc tuoi)", n)
	}
	for i := 0; i < 3; i++ {
		d = e.want(200, "", "GET", "/api/auth/me", addr, "")
	}
	var me struct {
		OnChain    map[string]any
		Consistent bool
	}
	_ = json.Unmarshal(d, &me)
	if me.OnChain["hasActiveDid"] != true || me.OnChain["isActiveAdmin"] != false || !me.Consistent {
		t.Errorf("/auth/me: %s", d)
	}
	if n := e.f.count("get_identity"); n != 1 {
		t.Errorf("dang nhap + 3 lan /auth/me: get_identity %d lan, mong 1 (dem 5 s)", n)
	}
	for _, old := range []string{"get_current_key", "get_root_admin", "is_active_admin", "is_active_issuer", "get_role", "get_info", "can_delegate", "get_did", "resolve_did"} {
		if e.f.count(old) != 0 {
			t.Errorf("khong con goi %s: %v", old, e.f.calls)
		}
	}
}
