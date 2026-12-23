package handlers

// TASK 145.79 (buoc DO cho ra soat doc lap 145.78, .run/145/p4-ra-soat-doc-lap.md muc 5, 6, 7).
// Dac ta moi (khong phai nan test cho khop ma):
//  5a. Khong xac nhan duoc khoa voi chuoi (GetIdentityFresh loi 429/5xx) => /auth/verify tu choi 502, KE CA khi khoa khop CSDL.
//  5b. Tuyen GHI trong RequireAuth so khoa phien voi auth_key hien hanh tren chuoi (dem 5 s): phien khoa cu => 401.
//  6.  RegisterEntity: dia chi co DID hoat dong tren chuoi thi khoa dang ky phai la khoa hien hanh (auth_key), khoa cu bi tu choi.
//  7.  AuthorityAdminStatus: chi chan "tu doi" khi giao dich thuong; thuc thi multisig nham toi chinh nguoi thuc thi thi khong bi 400 "tu doi".

import (
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/services"
)

// p4Env: nhu rotEnv nhung chuoi gia co the "loi" (429) theo co, va tuy chon KHONG ghi danh san.
func p4Env(t *testing.T, register bool) (e *env, addr string, oldK rotKey, cur *atomicString, down *atomic.Bool) {
	oldK = newRotKey()
	addr = auth.DeriveAddress(oldK.pub)
	cur = &atomicString{}
	cur.Store(addr)
	down = &atomic.Bool{}
	_, holder := fxV3(t, "v3-chain/view-get_identity-nguoi-hoc.json")(nil)
	e = newEnv(t, v3Pkg, map[string]viewFn{"get_identity": func(args []any) (int, any) {
		if down.Load() {
			return 429, map[string]any{"message": "Too Many Requests"}
		}
		rec := map[string]any{}
		for k, v := range holder.([]any)[0].(map[string]any) {
			rec[k] = v
		}
		rec["auth_key"] = cur.Load()
		return 200, []any{rec}
	}})
	if register {
		if _, err := e.st.RegisterEntity(ctx(), services.RegisterEntityInput{Address: addr, PublicKeyHex: oldK.pub,
			DID: "did:vnu:" + addr, Role: "holder", Label: "p4 doi khoa"}); err != nil {
			t.Fatal(err)
		}
	}
	return
}

// 5a: khoa khop CSDL, chuoi tra 429 => PHAI 502 (hien tai 200: mo phien khong xac nhan duoc khoa).
func TestP4LoginChainDownKnownKeyMustBe502(t *testing.T) {
	e, addr, oldK, _, down := p4Env(t, true)
	down.Store(true)
	rotLogin(t, e, addr, oldK, 502, "Không đọc được")
}

// 5a doi chung: chuoi tra loi + khoa hien hanh khop => 200 (de bao dam ca tren do vi dung ly do).
func TestP4LoginChainUpKnownKeyStill200(t *testing.T) {
	e, addr, oldK, _, _ := p4Env(t, true)
	if tok := rotLogin(t, e, addr, oldK, 200, ""); tok == "" {
		t.Fatal("khong co token")
	}
}

// 5b: phien mo bang khoa cu; sau do auth_key tren chuoi doi (ngoai he thong), dem het han => tuyen GHI 401.
func TestP4WriteRouteRejectsSessionOfRotatedKey(t *testing.T) {
	e, addr, oldK, cur, _ := p4Env(t, true)
	e.token[addr] = rotLogin(t, e, addr, oldK, 200, "")
	// doi chung: chua doi khoa => tuyen ghi qua duoc buoc xac thuc (loi khac 401, vd 400 do than rong)
	if code, msg, _ := e.do("POST", "/api/did/save", addr, `{}`); code == 401 {
		t.Fatalf("khoa chua doi ma tuyen ghi bi 401 (%q): doi chung hong", msg)
	}
	cur.Store(auth.DeriveAddress(newRotKey().pub)) // rotate_key gui thang fullnode
	e.a.Chain.InvalidateCaches()                   // dem 5 s het han
	code, msg, _ := e.do("POST", "/api/did/save", addr, `{}`)
	if code != 401 || !strings.Contains(msg, "Khoá") {
		t.Fatalf("tuyen GHI voi phien khoa cu: %d %q, mong 401 chua %q", code, msg, "Khoá")
	}
}

// 6: dia chi co DID hoat dong tren chuoi, khoa dang ky = khoa cu (auth_key tren chuoi khac) => tu choi.
func TestP4RegisterEntityRejectsStaleKeyOfActiveDID(t *testing.T) {
	e, addr, oldK, cur, _ := p4Env(t, false)
	cur.Store(auth.DeriveAddress(newRotKey().pub))
	body, _ := json.Marshal(map[string]any{"address": addr, "publicKeyHex": oldK.pub, "did": "did:vnu:" + addr, "label": "khoa cu"})
	code, msg, _ := e.do("POST", "/api/entities/register", "", string(body))
	if code < 400 || code >= 500 || msg == "" || strings.Contains(msg, "đã được đăng ký") {
		t.Fatalf("dang ky khoa cu cua DID hoat dong: %d %q, mong 4xx kem thong diep ve khoa", code, msg)
	}
}

// 6 doi chung: khoa dang ky = khoa hien hanh tren chuoi => 201.
func TestP4RegisterEntityCurrentKeyStill201(t *testing.T) {
	e, addr, oldK, _, _ := p4Env(t, false)
	body, _ := json.Marshal(map[string]any{"address": addr, "publicKeyHex": oldK.pub, "did": "did:vnu:" + addr, "label": "khoa hien hanh"})
	e.want(201, "", "POST", "/api/entities/register", "", string(body))
}

// 7: thuc thi multisig nham toi chinh nguoi thuc thi (thanh vien hoi dong cung la quan tri vien) => khong 400 "tu doi".
func TestP4MultisigExecutorMayTargetSelf(t *testing.T) {
	e := adminStatusEnv(t, map[string]int{fxMsOwner2: 2}) // chuoi: nguoi thuc thi da bi thu hoi sau giao dich
	tx := msAuthorityTx(t, "revoke_admin", []any{fxMsOwner2, 0}, fxMsOwner2, nil)
	h := putTx(t, e.f, tx)
	code, msg, _ := e.do("POST", adminURL(fxMsOwner2), fxMsOwner2, adminBody("revoked", 0, h))
	if strings.Contains(msg, "tự đổi") {
		t.Fatalf("thuc thi multisig nham chinh nguoi thuc thi van bi chan: %d %q", code, msg)
	}
}

// 7 giu: giao dich THUONG nham chinh minh van bi 400 "tu doi" (da co o TestAdminStatusRoute, nhac lai bang tuyen council).
func TestP4PlainTxSelfStillBlocked(t *testing.T) {
	e := adminStatusEnv(t, nil)
	tx := fxTxJSON(t, "v3-chain/tx-suspend_admin.json")
	tx["sender"] = fxAdminAddr
	h := putTx(t, e.f, tx)
	e.want(400, "Không thể tự đổi trạng thái quản trị viên của chính mình", "POST", adminURL(fxAdminAddr), fxAdminAddr, adminBody("suspended", 0, h))
}
