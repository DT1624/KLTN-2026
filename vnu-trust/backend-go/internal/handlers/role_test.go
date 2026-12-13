package handlers

import (
	"testing"

	"github.com/vnu-trust/backend-go/internal/db"
)

// ---- 7. resolveRole, các nhánh KHÔNG ghi CSDL (role.go:15-57) ----
// Nhánh khác vai trò CSDL gọi a.Store.UpdateEntityRole (Store = nil ⇒ panic) nên KHÔNG được test
// ở đây; cần CSDL.

func rolesAPI(t *testing.T, root viewFn, admin, issuer viewFn) *API {
	a, _ := newChainAPI(t, map[string]viewFn{"get_root_admin": root, "is_active_admin": admin, "is_active_issuer": issuer})
	return a
}

func TestResolveRole_ChainFailureKeepsDBRole(t *testing.T) {
	boom := fixed(500, "x")
	yes, no := fixed(200, []any{true}), fixed(200, []any{false})
	cases := []struct {
		name string
		a    *API
	}{
		{"get_root_admin 500", rolesAPI(t, boom, yes, yes)},
		{"is_active_admin 500", rolesAPI(t, fixed(200, []any{"0x1"}), boom, yes)},
		{"is_active_issuer 500 (khong nang len holder/issuer)", rolesAPI(t, fixed(200, []any{"0x1"}), no, boom)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Vai trò CSDL = "admin": lỗi chuỗi KHÔNG được hạ (và không ghi, Store = nil sẽ panic nếu ghi).
			e := &db.Entity{Address: issuerA, Role: "admin"}
			if got := c.a.resolveRole(ctx(), e); got != "admin" || e.Role != "admin" {
				t.Fatalf("got %q / e.Role=%q, mong giu admin", got, e.Role)
			}
		})
	}
}

func TestResolveRole_UnchangedDoesNotWrite(t *testing.T) {
	yes, no := fixed(200, []any{true}), fixed(200, []any{false})
	// root: get_root_admin == địa chỉ (so sau chuẩn hoá: "0xa1" ≡ dạng đầy đủ). Như hợp đồng, is_active_admin(root) = true.
	a := rolesAPI(t, fixed(200, []any{"0xa1"}), yes, no)
	if got := a.resolveRole(ctx(), &db.Entity{Address: issuerA, Role: "root"}); got != "root" {
		t.Errorf("root: %q", got)
	}
	// root được ưu tiên trên admin/issuer.
	a = rolesAPI(t, fixed(200, []any{"0xa1"}), yes, yes)
	if got := a.resolveRole(ctx(), &db.Entity{Address: issuerA, Role: "root"}); got != "root" {
		t.Errorf("root uu tien: %q", got)
	}
	a = rolesAPI(t, fixed(200, []any{"0xb2"}), yes, no)
	if got := a.resolveRole(ctx(), &db.Entity{Address: issuerA, Role: "admin"}); got != "admin" {
		t.Errorf("admin: %q", got)
	}
	a = rolesAPI(t, fixed(200, []any{"0xb2"}), no, yes)
	if got := a.resolveRole(ctx(), &db.Entity{Address: issuerA, Role: "issuer"}); got != "issuer" {
		t.Errorf("issuer: %q", got)
	}
	a = rolesAPI(t, fixed(200, []any{"0xb2"}), no, no)
	if got := a.resolveRole(ctx(), &db.Entity{Address: issuerA, Role: "holder"}); got != "holder" {
		t.Errorf("holder: %q", got)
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
