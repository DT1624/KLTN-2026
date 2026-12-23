package handlers

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/services"
)

// ---- POST /api/admin/authority/admins/{address}/status {status, reasonCode, txHash} (thay /revoke) ----
// suspended: quan tri vien dang hoat dong KHAC (khong chinh minh) hoac hoi dong; active / revoked: chi hoi dong.
// Dac ta: THIET-KE-V3 muc 3.1, p2-ban-do-go ("suspend/reactivate/revoke admin ..."), docs/API.md.

// rolesViewFx tra get_roles theo thu tu dia chi hoi (nhu fullnode that), ban ghi chep tu fixture view-get_roles.json;
// override[addr] thay trang thai (status 1 active, 2 revoked, 3 suspended).
func rolesViewFx(t *testing.T, override map[string]int) viewFn {
	b, err := os.ReadFile("../../../tests/fixtures/v3-chain/view-get_roles.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Response [][]map[string]any `json:"response"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	byAddr := map[string]map[string]any{}
	for _, r := range f.Response[0] {
		byAddr[r["addr"].(string)] = r
	}
	return func(args []any) (int, any) {
		req := args[0].([]any)
		out := make([]any, len(req))
		for i, a := range req {
			rec, ok := byAddr[a.(string)]
			if !ok {
				rec = byAddr[fxHolderAddr] // dia chi khong co vai tro: exists=false
			}
			cp := map[string]any{}
			for k, v := range rec {
				cp[k] = v
			}
			cp["addr"] = a
			if s, ok := override[a.(string)]; ok {
				cp["status"], cp["exists"] = s, true
			}
			out[i] = cp
		}
		return 200, []any{out}
	}
}

func adminStatusEnv(t *testing.T, override map[string]int) *env {
	v := statusViews(t)
	v["get_roles"] = rolesViewFx(t, override)
	e := newEnv(t, v3Pkg, v)
	e.entity(fxAdminAddr, "admin")
	e.entity(fxAdmin2Sus, "admin")
	e.entity(fxMsOwner2, "holder")
	e.entity(fxHolderAddr, "holder")
	e.entity(fxIssuer1Addr, "issuer")
	return e
}

func msAuthorityTx(t *testing.T, fn string, args []any, sender string, ev map[string]any) map[string]any {
	tx := msStatusTx(t, "x", args, sender, nil)
	p := tx["payload"].(map[string]any)["transaction_payload"].(map[string]any)
	p["function"] = v3Pkg + "::authority::" + fn
	if ev != nil {
		tx["events"] = append(tx["events"].([]any), map[string]any{"type": v3Pkg + "::authority::AdminStatusChangedEvent", "data": ev, "guid": map[string]any{}, "sequence_number": "0"})
	}
	return tx
}

func adminURL(addr string) string { return "/api/admin/authority/admins/" + addr + "/status" }

func adminBody(status string, code any, tx string) string {
	return fmt.Sprintf(`{"status":%q,"reasonCode":%v,"txHash":%q}`, status, code, tx)
}

func entityRole(t *testing.T, e *env, addr string) string {
	t.Helper()
	en, err := e.st.EntityByAddress(ctx(), addr)
	if err != nil || en == nil {
		t.Fatal(err)
	}
	return en.Role
}

func TestAdminStatusRoute(t *testing.T) {
	t.Run("tam ngung boi quan tri vien KHAC: 200, chi muc ha ve holder, nhat ky admin.suspended", func(t *testing.T) {
		e := adminStatusEnv(t, nil) // chuoi: 4231... dang suspended (fixture get_roles)
		tx := fxTxJSON(t, "v3-chain/tx-suspend_admin.json")
		tx["sender"] = fxAdminAddr
		eventOf(t, tx, "::AdminStatusChangedEvent")["by"] = fxAdminAddr
		h := putTx(t, e.f, tx)
		d := e.want(200, "", "POST", adminURL(fxAdmin2Sus), fxAdminAddr, adminBody("suspended", 0, h))
		if !strings.Contains(string(d), `"appRole":"holder"`) {
			t.Errorf("than: %s", d)
		}
		if got := entityRole(t, e, fxAdmin2Sus); got != "holder" {
			t.Errorf("vai tro chi muc = %s, mong holder", got)
		}
		var n int
		_ = e.st.DB.Pool.QueryRow(ctx(), `SELECT count(*) FROM audit_log WHERE action=$1 AND detail->>'reason'='RC00'`, services.AuditAdminSuspended).Scan(&n)
		if n != 1 {
			t.Errorf("nhat ky: %d", n)
		}
	})
	t.Run("tam ngung boi hoi dong (multisig) => 200", func(t *testing.T) {
		e := adminStatusEnv(t, nil)
		tx := msAuthorityTx(t, "suspend_admin", []any{fxAdmin2Sus, 0}, fxMsOwner2, nil)
		h := putTx(t, e.f, tx)
		e.want(200, "", "POST", adminURL(fxAdmin2Sus), fxMsOwner2, adminBody("suspended", 0, h))
	})
	t.Run("tu minh => 400, khong cham chuoi them", func(t *testing.T) {
		e := adminStatusEnv(t, nil)
		tx := fxTxJSON(t, "v3-chain/tx-suspend_admin.json")
		tx["sender"] = fxAdminAddr
		h := putTx(t, e.f, tx)
		e.want(400, "Không thể tự đổi trạng thái quản trị viên của chính mình", "POST", adminURL(fxAdminAddr), fxAdminAddr, adminBody("suspended", 0, h))
		// Doi dac ta 145.78 muc 7: chi chan "tu doi" khi giao dich THUONG, nen nhanh hiem nay doc giao dich DUNG MOT lan
		// (de biet co phai thuc thi multisig); moi yeu cau khac van khong doc o buoc nay.
		if e.f.count("tx") != 1 {
			t.Errorf("nhanh tu doi phai doc giao dich dung 1 lan: %d", e.f.count("tx"))
		}
	})
	t.Run("active / revoked boi quan tri vien khong phai hoi dong => 403", func(t *testing.T) {
		e := adminStatusEnv(t, nil)
		h := "0x" + strings.Repeat("ab", 32)
		// Doi dac ta 145.35 muc 5: dung cau cua middleware council() (truoc day: "Chỉ root_admin (hội đồng) trên chuỗi mới thực hiện được thao tác này").
		for _, st := range []string{"active", "revoked"} {
			e.want(403, councilMsg, "POST", adminURL(fxAdmin2Sus), fxAdminAddr, adminBody(st, 0, h))
		}
		// Nguoi hoc / issuer khong qua duoc middleware staff.
		e.want(403, "không phải admin đang hoạt động hay thành viên hội đồng", "POST", adminURL(fxAdmin2Sus), fxHolderAddr, adminBody("suspended", 0, h))
		e.want(403, "không phải admin đang hoạt động hay thành viên hội đồng", "POST", adminURL(fxAdmin2Sus), fxIssuer1Addr, adminBody("suspended", 0, h))
		if e.f.count("tx") != 0 {
			t.Errorf("khong duoc doc giao dich: %d", e.f.count("tx"))
		}
	})
	t.Run("kich hoat lai boi hoi dong: 200 khi chuoi dung la active; 409 khi giao dich da cu", func(t *testing.T) {
		tx := msAuthorityTx(t, "reactivate_admin", []any{fxAdmin2Sus, 0}, fxMsOwner2, nil)
		// chuoi: admin2 dang ACTIVE (override) => hop le, chi muc ve admin
		e := adminStatusEnv(t, map[string]int{fxAdmin2Sus: 1})
		if _, err := e.st.UpdateEntityRole(ctx(), fxAdmin2Sus, "holder"); err != nil {
			t.Fatal(err)
		}
		h := putTx(t, e.f, tx)
		e.want(200, "", "POST", adminURL(fxAdmin2Sus), fxMsOwner2, adminBody("active", 0, h))
		if got := entityRole(t, e, fxAdmin2Sus); got != "admin" {
			t.Errorf("vai tro = %s, mong admin", got)
		}
		// chuoi van la suspended (fixture) => 409, chi muc khong doi
		e2 := adminStatusEnv(t, nil)
		h2 := putTx(t, e2.f, tx)
		e2.want(409, `Trên chuỗi vai trò của địa chỉ này đang "suspended", không khớp thao tác — giao dịch đã cũ`, "POST", adminURL(fxAdmin2Sus), fxMsOwner2, adminBody("active", 0, h2))
		if got := entityRole(t, e2, fxAdmin2Sus); got != "admin" {
			t.Errorf("409 nhung chi muc doi thanh %s", got)
		}
	})
	t.Run("thu hoi boi hoi dong: dung ham revoke_admin; chuoi chua thu hoi => 409", func(t *testing.T) {
		tx := msAuthorityTx(t, "revoke_admin", []any{fxAdmin2Sus, 0}, fxMsOwner2, nil)
		e := adminStatusEnv(t, map[string]int{fxAdmin2Sus: 2})
		h := putTx(t, e.f, tx)
		e.want(200, "", "POST", adminURL(fxAdmin2Sus), fxMsOwner2, adminBody("revoked", 0, h))
		if got := entityRole(t, e, fxAdmin2Sus); got != "holder" {
			t.Errorf("vai tro = %s, mong holder", got)
		}
		// Giao dich suspend_admin dung cho yeu cau "revoked" => 400 sai ham.
		wrong := msAuthorityTx(t, "suspend_admin", []any{fxAdmin2Sus, 0}, fxMsOwner2, nil)
		e2 := adminStatusEnv(t, map[string]int{fxAdmin2Sus: 2})
		hw := putTx(t, e2.f, wrong)
		e2.want(400, "Giao dịch gọi hàm", "POST", adminURL(fxAdmin2Sus), fxMsOwner2, adminBody("revoked", 0, hw))
	})
	t.Run("hinh dang: reason chu => 400 truong la; thieu/sai reasonCode; status la; tuyen /revoke cu da go", func(t *testing.T) {
		e := adminStatusEnv(t, nil)
		h := "0x" + strings.Repeat("ab", 32)
		e.want(400, `unknown field "reason"`, "POST", adminURL(fxAdmin2Sus), fxAdminAddr, fmt.Sprintf(`{"status":"suspended","reason":"abc","txHash":%q}`, h))
		e.want(400, "Thiếu reasonCode", "POST", adminURL(fxAdmin2Sus), fxAdminAddr, fmt.Sprintf(`{"status":"suspended","txHash":%q}`, h))
		e.want(400, "reasonCode: phải là số nguyên trong khoảng 0..8", "POST", adminURL(fxAdmin2Sus), fxAdminAddr, adminBody("suspended", 9, h))
		e.want(400, "status: phải là suspended, active hoặc revoked", "POST", adminURL(fxAdmin2Sus), fxAdminAddr, adminBody("xoa", 0, h))
		e.want(400, "address", "POST", adminURL("0xnope"), fxAdminAddr, adminBody("suspended", 0, h))
		c, _, _ := e.do("POST", "/api/admin/authority/admins/"+fxAdmin2Sus+"/revoke", fxAdminAddr, fmt.Sprintf(`{"reasonCode":0,"txHash":%q}`, h))
		if c != 404 && c != 405 {
			t.Errorf("tuyen /revoke cu con ton tai: %d", c)
		}
	})
	t.Run("tham so cua giao dich lech (dia chi dich / ma ly do) => 400", func(t *testing.T) {
		e := adminStatusEnv(t, nil)
		tx := msAuthorityTx(t, "suspend_admin", []any{fxAdmin2Sus, 3}, fxMsOwner2, nil)
		h := putTx(t, e.f, tx)
		e.want(400, "Tham số thứ 2 của giao dịch không khớp", "POST", adminURL(fxAdmin2Sus), fxMsOwner2, adminBody("suspended", 0, h))
		e.want(400, "Tham số thứ 1 của giao dịch không khớp", "POST", adminURL(fxAdminAddr), fxMsOwner2, adminBody("suspended", 3, h))
	})
}

var _ = db.Entity{}
