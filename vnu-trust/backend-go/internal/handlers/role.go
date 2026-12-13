package handlers

import (
	"context"
	"log/slog"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
)

// resolveRole tính vai trò hiệu lực của một tài khoản theo chuỗi (DESIGN_ROLE_UNIFY S2): root, admin,
// issuer, còn lại holder. is_active_admin luôn đúng với root (authority.move, admin_error) nên hỏi nó
// trước và chỉ hỏi địa chỉ root khi nó đúng: mỗi tài khoản tốn đúng hai lời gọi. Offline thì giữ vai trò
// CSDL. Lỗi chuỗi thì giữ vai trò CSDL (không nâng, không ghi). Khác CSDL thì ghi đệm và cập nhật e.Role.
func (a *API) resolveRole(ctx context.Context, e *db.Entity) string {
	if a.Chain.Offline() {
		return e.Role
	}
	isAdmin, err := a.Chain.IsActiveAdmin(ctx, e.Address)
	if err != nil {
		slog.Warn("resolveRole: không đọc được is_active_admin, giữ vai trò CSDL", "address", e.Address, "err", err)
		return e.Role
	}
	want := "holder"
	if isAdmin {
		want = "admin"
		root, err := a.Chain.GetRootAdmin(ctx)
		if err != nil {
			slog.Warn("resolveRole: không đọc được root trên chuỗi, giữ vai trò CSDL", "address", e.Address, "err", err)
			return e.Role
		}
		gotRoot, rootErr := chain.NormalizeAddress(root)
		self, selfErr := chain.NormalizeAddress(e.Address)
		if root != "" && rootErr == nil && selfErr == nil && gotRoot == self {
			want = "root"
		}
	} else {
		isIssuer, err := a.Chain.IsActiveIssuer(ctx, e.Address)
		if err != nil {
			slog.Warn("resolveRole: không đọc được is_active_issuer, giữ vai trò CSDL", "address", e.Address, "err", err)
			return e.Role
		}
		if isIssuer {
			want = "issuer"
		}
	}
	if want == e.Role {
		return e.Role
	}
	if _, err := a.Store.UpdateEntityRole(ctx, e.Address, want); err != nil {
		slog.Warn("resolveRole: không ghi được vai trò mới, giữ vai trò CSDL", "address", e.Address, "err", err)
		return e.Role
	}
	e.Role = want
	return want
}
