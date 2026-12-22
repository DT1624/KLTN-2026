package handlers

import (
	"context"
	"log/slog"

	"github.com/vnu-trust/backend-go/internal/db"
)

// resolveRole tính vai trò hiệu lực của một tài khoản theo chuỗi (DESIGN_ROLE_UNIFY S2): root, admin,
// issuer, còn lại holder. Một lời gọi get_identity (đệm 5 s dùng chung với middleware và /auth/me) thay
// chuỗi view lẻ. "root" chỉ cho địa chỉ chính là root (ví đơn); thành viên hội đồng KHÔNG mang vai trò
// root trong chỉ mục — quyền hội đồng luôn đọc từ chuỗi (middleware.IsCouncil). Offline thì giữ vai trò
// CSDL. Lỗi chuỗi thì giữ vai trò CSDL (không nâng, không ghi). Khác CSDL thì ghi đệm và cập nhật e.Role.
func (a *API) resolveRole(ctx context.Context, e *db.Entity) string {
	if a.Chain.Offline() {
		return e.Role
	}
	id, err := a.Chain.GetIdentity(ctx, e.Address)
	if err != nil {
		slog.Warn("resolveRole: không đọc được get_identity, giữ vai trò CSDL", "address", e.Address, "err", err)
		return e.Role
	}
	want := "holder"
	switch {
	case id.IsRoot:
		want = "root"
	case id.AdminActive:
		want = "admin"
	case id.IssuerActive:
		want = "issuer"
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
