package handlers

import (
	"math"
	"net/http"
	"time"

	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

func (a *API) AdminOverview(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	// Một lời gọi get_overview (bộ đếm O(1)) thay đếm riêng + get_root_admin.
	ov, err := a.Chain.GetOverview(ctx)
	if err != nil {
		return err
	}
	admins := int(ov.AdminActive + ov.AdminSuspended + ov.AdminRevoked)
	issuers := int(ov.IssuerActive + ov.IssuerSuspended + ov.IssuerRevoked)
	inApp, err := a.Store.CountEntitiesByRole(ctx)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{
		"onChain": map[string]any{
			// admins/issuers = tổng ba trạng thái; active* = đang hoạt động theo bộ đếm.
			"admins": admins, "issuers": issuers, "rootAdmin": ov.Root,
			"activeAdmins": ov.AdminActive, "activeIssuers": ov.IssuerActive,
			"rosterVersion": ov.RosterVersion,
		},
		"inApp":       inApp,
		"issuerDrift": issuers - inApp["issuer"],
		// Vòng 140: số liệu theo trạng thái thật trên chuỗi (giao diện mới chỉ dùng phần này;
		// onChain/inApp/issuerDrift giữ cho bản giao diện cũ trong lúc chuyển giao).
		"roster": map[string]any{
			"admins":  a.rosterSummary(ctx, "admins", rosterAdminMaxAge),
			"issuers": a.rosterSummary(ctx, "issuers", rosterAdminMaxAge),
			"dids":    a.rosterSummary(ctx, "dids", rosterAdminMaxAge),
		},
	})
	return nil
}

// AdminAnalytics trả số liệu cho biểu đồ của màn hình quản trị.
func (a *API) AdminAnalytics(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	creds, err := a.Store.CredentialBreakdown(ctx, "")
	if err != nil {
		return err
	}
	top, err := a.Store.TopIssuers(ctx)
	if err != nil {
		return err
	}
	total, valid, err := a.Store.VerificationCounts(ctx)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{
		"credentials":   withTypeLabels(creds),
		"topIssuers":    top,
		"verifications": map[string]int{"total": total, "valid": valid},
	})
	return nil
}

func (a *API) listRoleWithChain(role string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		limit, err := queryInt(r, "limit", 20, 1, 100)
		if err != nil {
			return err
		}
		offset, err := queryInt(r, "offset", 0, 0, math.MaxInt32)
		if err != nil {
			return err
		}
		rows, err := a.Store.ListEntitiesByRole(r.Context(), role, limit, offset)
		if err != nil {
			return err
		}
		// Một lời gọi get_roles cho mỗi cụm 64 địa chỉ, không hỏi theo từng địa chỉ.
		addrs := make([]string, len(rows))
		for i, e := range rows {
			addrs[i] = e.Address
		}
		briefs, err := a.Chain.GetRoles(r.Context(), addrs)
		if err != nil {
			return err
		}
		now := time.Now().Unix()
		out := make([]map[string]any, 0, len(rows))
		for i, e := range rows {
			b := briefs[i]
			active := b.Exists && b.IsAdmin == (role == "admin") && b.Status == "active" &&
				(b.ExpiresAt == 0 || b.ExpiresAt > now)
			out = append(out, map[string]any{
				"address": e.Address, "did": e.DID, "label": e.Label,
				"createdAt": e.CreatedAt, "activeOnChain": active,
			})
		}
		httpx.OK(w, http.StatusOK, out)
		return nil
	}
}

func (a *API) AdminIssuers() httpx.Handler { return a.listRoleWithChain("issuer") }
func (a *API) AdminAdmins() httpx.Handler  { return a.listRoleWithChain("admin") }

func (a *API) AdminCheckAddress(w http.ResponseWriter, r *http.Request) error {
	address, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}
	id, err := a.Chain.GetIdentity(r.Context(), address)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{
		"address":        address,
		"isActiveAdmin":  id.AdminActive,
		"isActiveIssuer": id.IssuerActive,
	})
	return nil
}

// AdminAudit trả nhật ký kiểm toán, mới nhất trước. Tuyến này trước đây chỉ có
// ở backend TypeScript — thiếu ở Go là một lệch thật mà bộ parity chưa chạm tới
// vì nó đối chiếu bằng tài khoản holder.
func (a *API) AdminAudit(w http.ResponseWriter, r *http.Request) error {
	limit, err := queryInt(r, "limit", 20, 1, 100)
	if err != nil {
		return err
	}
	offset, err := queryInt(r, "offset", 0, 0, math.MaxInt32)
	if err != nil {
		return err
	}
	rows, err := a.Store.AuditList(r.Context(), limit, offset)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, rows)
	return nil
}

// AdminAuditVerify duyệt chuỗi băm của audit_log (GĐ5 E3). Chỉ đọc.
func (a *API) AdminAuditVerify(w http.ResponseWriter, r *http.Request) error {
	res, err := a.Store.AuditVerify(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, res)
	return nil
}

// reconcileDrift là một văn bằng mà CSDL và chuỗi nói khác nhau.
type reconcileDrift struct {
	VCID  string `json:"vcId"`
	DB    string `json:"db"`
	Chain string `json:"chain"`
}

// AdminReconcile đối soát chỉ mục CSDL với chuỗi (GĐ5 E2). Chỉ đọc; offline thì 409.
func (a *API) AdminReconcile(w http.ResponseWriter, r *http.Request) error {
	if a.Chain.Offline() {
		return httpx.Conflict("Đối soát cần chế độ on-chain")
	}
	ctx := r.Context()
	rows, err := a.Store.IndexedVCs(ctx)
	if err != nil {
		return err
	}
	ptrs := make([]*db.Credential, len(rows))
	for i := range rows {
		ptrs[i] = &rows[i]
	}
	effs := a.effectiveStatuses(ctx, ptrs)
	drift := []reconcileDrift{}
	unreadable := []string{}
	for _, c := range ptrs {
		e := effs[c.VCID]
		switch {
		case e.Source != "chain":
		case e.Status == "unknown":
			unreadable = append(unreadable, c.VCID)
		case e.Drift:
			drift = append(drift, reconcileDrift{VCID: c.VCID, DB: c.Status, Chain: e.Status})
		}
	}
	httpx.OK(w, http.StatusOK, map[string]any{"checked": len(ptrs), "drift": drift, "unreadable": unreadable})
	return nil
}
