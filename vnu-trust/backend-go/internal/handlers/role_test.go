package handlers

import (
	"testing"

	"github.com/vnu-trust/backend-go/internal/db"
)

// ---- 7. resolveRole, các nhánh KHÔNG ghi CSDL (role.go:15-57) ----
// Nhánh khác vai trò CSDL gọi a.Store.UpdateEntityRole (Store = nil ⇒ panic) nên KHÔNG được test
// ở đây; cần CSDL.

// rolesAPI: fullnode gia tra get_identity theo dia chi (JSON THAT trong tests/fixtures/v3-chain).
func rolesAPI(t *testing.T, ident viewFn) *API {
	a, _ := newChainAPI(t, map[string]viewFn{"get_identity": ident})
	return a
}

// Doi ky vong (v3): resolveRole doc MOT lan get_identity (thay get_root_admin + is_active_admin + is_active_issuer).
func TestResolveRole_ChainFailureKeepsDBRole(t *testing.T) {
	a := rolesAPI(t, fixed(500, map[string]any{"message": "boom"}))
	// Vai tro CSDL = "admin": loi chuoi KHONG duoc ha (va khong ghi, Store = nil se panic neu ghi).
	e := &db.Entity{Address: fxAdminAddr, Role: "admin"}
	if got := a.resolveRole(ctx(), e); got != "admin" || e.Role != "admin" {
		t.Fatalf("got %q / e.Role=%q, mong giu admin", got, e.Role)
	}
}

func TestResolveRole_UnchangedDoesNotWrite(t *testing.T) {
	a := rolesAPI(t, identityView(t, map[string]string{
		fxRootAddr:    "v3-chain/view-get_identity-root.json",
		fxAdminAddr:   "v3-chain/view-get_identity-admin-active.json",
		fxIssuer1Addr: "v3-chain/view-get_identity-issuer-active.json",
		fxHolderAddr:  "v3-chain/view-get_identity-nguoi-hoc.json",
	}))
	for _, c := range []struct{ addr, role string }{
		{fxRootAddr, "root"}, {fxAdminAddr, "admin"}, {fxIssuer1Addr, "issuer"}, {fxHolderAddr, "holder"},
	} {
		if got := a.resolveRole(ctx(), &db.Entity{Address: c.addr, Role: c.role}); got != c.role {
			t.Errorf("%s: %q, mong %q (khong ghi CSDL)", c.role, got, c.role)
		}
	}
}

// Dem loi goi: dang nhap/quyen = DUNG MOT get_identity cho moi lan (dem 5 s trong chain dung chung).
func TestResolveRole_OneIdentityCallAndCached(t *testing.T) {
	a, f := newChainAPI(t, map[string]viewFn{"get_identity": fxV3(t, "v3-chain/view-get_identity-admin-active.json")})
	for i := 0; i < 3; i++ {
		if got := a.resolveRole(ctx(), &db.Entity{Address: fxAdminAddr, Role: "admin"}); got != "admin" {
			t.Fatalf("lan %d: %q", i, got)
		}
	}
	if n := f.count("get_identity"); n != 1 {
		t.Fatalf("get_identity %d lan, mong 1 (dem 5 s)", n)
	}
	for _, old := range []string{"get_root_admin", "is_active_admin", "is_active_issuer", "get_role", "get_info"} {
		if f.count(old) != 0 {
			t.Errorf("khong duoc goi %s", old)
		}
	}
}

func TestResolveRole_Offline(t *testing.T) {
	a, f := newChainAPI(t, nil)
	a.Cfg.VerifyOnChain = false
	a.Chain.UseOfflineSource(nil)
	if got := a.resolveRole(ctx(), &db.Entity{Address: issuerA, Role: "issuer"}); got != "issuer" {
		t.Errorf("offline: %q", got)
	}
	if len(f.calls) != 0 {
		t.Errorf("offline không được gọi fullnode: %v", f.calls)
	}
}
